package sync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Dok razmjena s jednim računalom traje, automatski krug i dalje zove ostala,
// a to računalo ne zove ponovno.
func TestSporaRazmjenaNeZadrzavaOstale(t *testing.T) {
	c := clanovi(t, "laptop-teren", "ured", "rezervno-racunalo")
	laptop, ured, sporo := c[0], c[1], c[2]
	upoznaj(t, laptop, ured, "10.0.2.7:4710")
	upoznaj(t, laptop, sporo, "10.0.2.8:4710")

	ctx, otkazi := context.WithCancel(ctxRub)
	var poziviSporom, poziviUredu atomic.Int32
	sporoPozvano, uredTriput := make(chan struct{}), make(chan struct{})
	laptop.dial = func(_ context.Context, kamo string) (net.Conn, error) {
		if kamo == "10.0.2.8:4710" {
			if poziviSporom.Add(1) == 1 {
				close(sporoPozvano)
			}
			<-ctx.Done() // traje do kraja testa
			return nil, ctx.Err()
		}
		if poziviUredu.Add(1) == 3 {
			close(uredTriput)
		}
		return nil, errors.New("veza odbijena")
	}
	gotovo := make(chan struct{})
	go func() {
		laptop.RunAutoSync(ctx, 10*time.Millisecond)
		close(gotovo)
	}()
	rok := time.After(30 * time.Second)
	for _, dogodilo := range []chan struct{}{sporoPozvano, uredTriput} {
		select {
		case <-dogodilo:
		case <-rok:
			t.Errorf("ured je pozvan %d puta dok traje razmjena s drugim računalom", poziviUredu.Load())
		}
	}
	if n := poziviSporom.Load(); n != 1 {
		t.Errorf("računalo s kojim razmjena traje pozvano je %d puta", n)
	}
	otkazi()
	<-gotovo
	if !laptop.uRazmjeni.zauzmi(sporo.node.ID) {
		t.Error("nakon kraja razmjene računalo i dalje vrijedi kao zauzeto")
	}
}

// Krugovi koji se preklope zajedno vode najviše najviseOdlaznih razmjena, a
// računalo koje čeka dođe na red čim se jedna oslobodi.
func TestAutomatskiKrugoviDijeleMjesta(t *testing.T) {
	c := clanovi(t, "laptop-teren", "ured-1", "ured-2", "ured-3", "ured-4", "ured-5", "ured-6")
	laptop := c[0]
	for i, s := range c[1:] {
		upoznaj(t, laptop, s, fmt.Sprintf("10.0.2.%d:4710", i+1))
	}
	ctx, otkazi := context.WithCancel(ctxRub)
	pozvani := make(chan string, 100)
	pusti := make(chan struct{})
	laptop.dial = func(_ context.Context, kamo string) (net.Conn, error) {
		pozvani <- kamo
		select {
		case <-pusti:
		case <-ctx.Done():
		}
		return nil, errors.New("veza odbijena")
	}
	// dva računala dođu na red tek kad su sva mjesta zauzeta
	kasniji := c[1+najviseOdlaznih:]
	for _, s := range kasniji {
		laptop.uRazmjeni.dodaj(s.node.ID)
	}
	gotovo := make(chan struct{})
	go func() {
		laptop.RunAutoSync(ctx, 10*time.Millisecond)
		close(gotovo)
	}()
	for range najviseOdlaznih {
		<-pozvani
	}
	for _, s := range kasniji {
		laptop.uRazmjeni.pusti(s.node.ID)
	}
	select {
	case kamo := <-pozvani:
		t.Errorf("uz %d razmjene koje traju pozvan je i %s", najviseOdlaznih, kamo)
	case <-time.After(200 * time.Millisecond): // dvadesetak krugova
	}
	pusti <- struct{}{}
	select {
	case <-pozvani:
	case <-time.After(30 * time.Second):
		t.Error("oslobođeno mjesto nitko nije zauzeo")
	}
	otkazi()
	<-gotovo
}

// Računalo koje treba više razgovora zaredom između njih pušta mjesto
// drugome.
func TestMjestoSePustaNakonSvakogRazgovora(t *testing.T) {
	c := clanovi(t, "ured", "laptop-teren", "rezervno-racunalo")
	for _, s := range c {
		s.SetWantsAll(true)
	}
	ured := c[0]
	defer SuziDeltu(300)()
	for i := 1; i <= 3; i++ {
		upisiStalno(t, ured, stalnaVerzija(oznakaVremena(time.Now().Add(-time.Minute), i), ured.node.ID, "ocitanja/16/2026", fmt.Sprint("z", i), `{"cm":1}`))
	}
	var mu sync.Mutex
	var pozvani []string
	ured.dial = func(ctx context.Context, kamo string) (net.Conn, error) {
		mu.Lock()
		pozvani = append(pozvani, kamo)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, "tcp", kamo)
	}
	list, err := ured.ListPeers(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	list = slices.DeleteFunc(list, func(p Peer) bool { return p.NodeID != c[1].node.ID && p.NodeID != c[2].node.ID })
	for _, p := range list {
		ured.uRazmjeni.dodaj(p.NodeID)
	}
	for id, ishod := range ured.razmijeniSa(ctxRub, list, make(chan struct{}, 1)) {
		if ishod.Greska != nil || ishod.Krugova < 3 {
			t.Fatalf("%s: %+v", id, ishod)
		}
	}
	if len(slices.Compact(slices.Clone(pozvani))) < 4 {
		t.Errorf("razgovori nisu išli naizmjence: %v", pozvani)
	}
}

// Računalo s kojim traje ručno pokrenuta razmjena automatski krug preskoči, a
// razmjena koja čeka mjesto stane kad se otkaže.
func TestAutomatskiKrugPreskaceRucnuRazmjenu(t *testing.T) {
	c := clanovi(t, "laptop-teren", "rezervno-racunalo")
	laptop, sporo := c[0], c[1]
	upoznaj(t, laptop, sporo, "10.0.2.8:4710")
	ctx, otkazi := context.WithCancel(ctxRub)
	pozvano := make(chan struct{}, 10)
	laptop.dial = func(poziv context.Context, _ string) (net.Conn, error) {
		pozvano <- struct{}{}
		<-poziv.Done()
		return nil, poziv.Err()
	}
	gotovo := make(chan error)
	go func() {
		_, _, err := laptop.SyncWith(ctx, sporo.node.ID)
		gotovo <- err
	}()
	<-pozvano
	krug, zavrsi := context.WithTimeout(ctx, 2*time.Second)
	defer zavrsi()
	if ishodi := laptop.SyncDue(krug); len(ishodi) != 0 || len(pozvano) != 0 {
		t.Errorf("krug uz ručnu razmjenu: %v, novih poziva %d", ishodi, len(pozvano))
	}
	otkazi()
	if err := <-gotovo; err == nil {
		t.Error("otkazana razmjena je uspjela")
	}
	if _, _, err := laptop.naMjestu(ctx, sporo.node.ID, make(chan struct{})); !errors.Is(err, context.Canceled) {
		t.Errorf("čekanje mjesta nakon otkazivanja: %v", err)
	}
}
