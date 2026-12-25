package sync

// Čvorovi koji razmjenjuju preko loopbacka, bez uparivanja: članstvo izda
// izmišljeni osnivač mreže (primiIzravno), a adresu drugoga test upiše sam.

import (
	"context"
	"fmt"
	"maps"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// slobodanPort je TCP port na loopbacku koji je upravo bio slobodan
func slobodanPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// cekajPort čeka da port na loopbacku primi vezu, najviše 30 s
func cekajPort(t *testing.T, port int) {
	t.Helper()
	adresa := fmt.Sprintf("127.0.0.1:%d", port)
	kraj := time.Now().Add(30 * time.Second)
	for time.Now().Before(kraj) {
		if c, err := net.Dial("tcp", adresa); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("port %d ne prima veze", port)
}

// naPetlji pokreće razmjenu čvora na loopbacku dok test traje. Slušalicu
// otvara test i drži je do kraja, kao SlusajNa: port koji bi test zatvorio
// da ga čvor poslije otvori zna u međuvremenu uzeti drugi proces, a
// ponovno pokretanje razmjene na drugom portu zatvorilo bi tunel čvora
// (Serve ga zatvara kad prvo pokretanje stane), pa bi svaka veza kroz
// tunel odmah dobila EOF.
func naPetlji(t *testing.T, s *Service) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.slusalica = ln
	s.ports.Exchange = ln.Addr().(*net.TCPAddr).Port
	pricekaj := pratiPoslove(s)
	ctx, otkazi := context.WithCancel(ctxRub)
	stala := make(chan error, 1)
	go func() {
		err := s.Serve(ctx)
		// razmjena koja stane prije kraja testa ostavila bi slušalicu bez
		// ikoga tko prima, pa bi svaki poziv visio do roka; zatvorena daje
		// odbijanje odmah
		_ = ln.Close()
		stala <- err
	}()
	t.Cleanup(func() {
		otkazi()
		if err := <-stala; err != nil {
			t.Errorf("%s: razmjena je stala: %v", s.node.ID, err)
		}
		pricekaj()
	})
}

// pratiPoslove broji poslove razmjene čvora koji su u tijeku (omot posla)
// i vraća funkciju koja čeka da završe. Serve pri gašenju zatvori samo
// slušalicu, a ne čeka veze koje je već primio: bez čekanja bi obrada
// zadnje veze (put razmjene, bilješka razgovora) pisala u bazu nakon što
// je test zatvori, a TempDir se ne bi dao obrisati. Posao koji krene tek
// nakon čekanja ne radi ništa: test je gotov, a baza se zatvara.
func pratiPoslove(s *Service) func() {
	var mu sync.Mutex
	gotovo := sync.NewCond(&mu)
	u, gotov := 0, false
	s.PostaviOmotPosla(func(ctx context.Context, _ string, f func(context.Context)) {
		mu.Lock()
		if gotov {
			mu.Unlock()
			return
		}
		u++
		mu.Unlock()
		defer func() {
			mu.Lock()
			u--
			gotovo.Broadcast()
			mu.Unlock()
		}()
		f(ctx)
	})
	return func() {
		mu.Lock()
		defer mu.Unlock()
		gotov = true
		for u > 0 {
			gotovo.Wait()
		}
	}
}

// adresaNaPetlji je adresa porta razmjene čvora na loopbacku
func adresaNaPetlji(s *Service) string {
	return fmt.Sprintf("127.0.0.1:%d", s.ports.Exchange)
}

// upoznaj upisuje čvoru a čvor b sa zadanim adresama
func upoznaj(t *testing.T, a, b *Service, adrese ...string) {
	t.Helper()
	if err := a.SavePeer(ctxRub, Peer{NodeID: b.node.ID, Name: b.node.Name, PublicKey: b.node.PublicKey(), Addresses: adrese}); err != nil {
		t.Fatal(err)
	}
}

// clanovi su čvorovi iste mreže koji znaju jedan za drugoga i za članstvo
// drugoga, a razmjene primaju na loopbacku
func clanovi(t *testing.T, ids ...string) []*Service {
	t.Helper()
	return clanoviMreze(t, true, ids...)
}

// clanoviMreze su čvorovi iste mreže koji znaju jedan za drugoga i za
// članstvo drugoga. Uz slusaju razmjene primaju na loopbacku; bez toga ne
// slušaju nigdje i razgovaraju samo kroz razgovaraj, a adresa drugoga je
// izmišljena.
func clanoviMreze(t *testing.T, slusaju bool, ids ...string) []*Service {
	t.Helper()
	osnivac := rubnaMreza(t, "osnivac-mreze")
	var out []*Service
	var clanstva []syncnet.Membership
	for _, id := range ids {
		s := rubniCvor(t, id)
		clanstva = append(clanstva, primiIzravno(t, osnivac, s))
		if slusaju {
			naPetlji(t, s)
		}
		out = append(out, s)
	}
	for i, a := range out {
		for j, b := range out {
			if i == j {
				continue
			}
			if err := a.saveMembership(ctxRub, clanstva[j]); err != nil {
				t.Fatal(err)
			}
			upoznaj(t, a, b, adresaNaPetlji(b))
		}
	}
	return out
}

// prerusenaSlusalica predaje veze koje izgledaju kao da su stigle na adresu
// lokalna i s adrese udaljena (npr. Tailscale), a idu loopbackom
type prerusenaSlusalica struct {
	net.Listener
	lokalna, udaljena net.Addr
}

func (l prerusenaSlusalica) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return prerusenaVeza{Conn: c, lokalna: l.lokalna, udaljena: l.udaljena}, nil
}

type prerusenaVeza struct {
	net.Conn
	lokalna, udaljena net.Addr
}

func (v prerusenaVeza) LocalAddr() net.Addr {
	if v.lokalna != nil {
		return v.lokalna
	}
	return v.Conn.LocalAddr()
}

func (v prerusenaVeza) RemoteAddr() net.Addr {
	if v.udaljena != nil {
		return v.udaljena
	}
	return v.Conn.RemoteAddr()
}

// tcpAdresa je adresa veze za prerušenu slušalicu
func tcpAdresa(t *testing.T, a string) net.Addr {
	t.Helper()
	ap, err := net.ResolveTCPAddr("tcp", a)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

// prerusenaRazmjena: čvor s prima razmjene i na drugom portu, preko
// prerušene slušalice; vraća adresu tog porta na loopbacku
func prerusenaRazmjena(t *testing.T, s *Service, lokalna, udaljena net.Addr) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, otkazi := context.WithCancel(ctxRub)
	t.Cleanup(otkazi)
	sl := prerusenaSlusalica{Listener: ln, lokalna: lokalna, udaljena: udaljena}
	go func() {
		_ = syncnet.ServeExchangeOn(ctx, s.node.key, Protocol, s.vjerodajnice, sl, s.trusted, s.primi(ctx, syncnet.PutAdresa)) // staje kad test završi, a vrata koja se ne otvore test vidi kao šutnju druge strane
	}()
	return ln.Addr().String()
}

// cekajDa čeka uvjet koji druga strana ispuni u svojoj gorutini (npr.
// bilješku o razmjeni nakon što je pozivatelj već završio)
func cekajDa(t *testing.T, opis string, uvjet func() bool) {
	t.Helper()
	for i := 0; i < 250; i++ {
		if uvjet() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("nije se dogodilo: %s", opis)
}

// izmisljeniTailnet spaja čvorove u izmišljenu Tailscale mrežu. Čvor i
// dobije adresu 100.101.0.(i+1). Veza na Tailscale adresu drugog čvora ide
// loopbackom, prerušena tako da obje strane vide Tailscale adrese, kao da je
// stigla preko Tailscalea. Ostale adrese čvor zove kao i inače, a Tailscale
// adresu izvan ove mreže ne može nazvati. Port uparivanja je onaj koji
// čvor ima kad ga drugi zove (bira ga zapocniUparivanje).
func izmisljeniTailnet(t *testing.T, cvorovi ...*Service) {
	t.Helper()
	ip := map[*Service]string{}
	for i, s := range cvorovi {
		ip[s] = fmt.Sprintf("100.101.0.%d", i+1)
		s.ZadajTailscale(adresa(ip[s]))
	}
	for _, a := range cvorovi {
		lokalna := tcpAdresa(t, ip[a]+":50000")
		putevi := map[string]string{}  // Tailscale adresa s portom → loopback
		drugi := map[string]*Service{} // Tailscale adresa → čvor
		for _, b := range cvorovi {
			if a == b {
				continue
			}
			naB := fmt.Sprintf("%s:%d", ip[b], b.ports.Exchange)
			putevi[naB] = prerusenaRazmjena(t, b, tcpAdresa(t, naB), lokalna)
			drugi[ip[b]] = b
		}
		a.dial = func(ctx context.Context, adresa string) (net.Conn, error) {
			return nazoviUTailnetu(ctx, adresa, sUparivanjem(putevi, drugi), lokalna)
		}
	}
}

// sUparivanjem su putevi izmišljene Tailscale mreže s portom uparivanja
// svakog čvora, kakav je kad ga drugi zove
func sUparivanjem(putevi map[string]string, drugi map[string]*Service) map[string]string {
	out := maps.Clone(putevi)
	for ip, b := range drugi {
		if p := portUparivanja(b); p > 0 {
			out[fmt.Sprintf("%s:%d", ip, p)] = fmt.Sprintf("127.0.0.1:%d", p)
		}
	}
	return out
}

// portUparivanja i zadajPortUparivanja čitaju i mijenjaju port uparivanja
// čvora pod njegovom bravom: zapocniUparivanje ga mijenja, a izmišljena
// Tailscale mreža čita kad netko zove
func portUparivanja(s *Service) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ports.Pair
}

func zadajPortUparivanja(s *Service, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ports.Pair = port
}

// nazoviUTailnetu otvara vezu za čvor u izmišljenoj Tailscale mreži
func nazoviUTailnetu(ctx context.Context, adresa string, putevi map[string]string, lokalna net.Addr) (net.Conn, error) {
	var d net.Dialer
	cilj, ok := putevi[adresa]
	if !ok && jeTailscaleAdresa(adresa) {
		return nil, fmt.Errorf("dial tcp %s: i/o timeout", adresa)
	}
	if !ok {
		return d.DialContext(ctx, "tcp", adresa)
	}
	c, err := d.DialContext(ctx, "tcp", cilj)
	if err != nil {
		return nil, err
	}
	udaljena, _ := net.ResolveTCPAddr("tcp", adresa)
	return prerusenaVeza{Conn: c, lokalna: lokalna, udaljena: udaljena}, nil
}

// zapocniUparivanje: b čeka uparivanje na slobodnom portu, a ga nazove na
// adresi host i tom portu, a zatim čeka da b vidi kod. Port je slobodan kad
// ga test izabere, ali ga do pokretanja može uzeti test iz drugog paketa, a
// slušanje stane i kad se javi netko s kim rukovanje ne uspije. Tada b više
// ne čeka, pa se bira drugi port.
func zapocniUparivanje(t *testing.T, a, b *Service, host string) {
	t.Helper()
	var err error
	for pokusaj := 0; pokusaj < 5; pokusaj++ {
		zadajPortUparivanja(b, slobodanPort(t))
		if err = b.StartListening(); err != nil {
			t.Fatal(err)
		}
		if err = nazoviDokCeka(a, b, net.JoinHostPort(host, fmt.Sprint(portUparivanja(b)))); err == nil {
			cekajDa(t, "b vidi kod uparivanja", func() bool { return b.PairStatus().Pending })
			return
		}
		t.Logf("uparivanje ide na drugi port: %v", err)
	}
	t.Fatalf("nazivanje uparivanja: %v", err)
}

// nazoviDokCeka: a zove b na adresi dok b ne počne slušati, najviše 10 s.
// Odustaje kad b prestane čekati i javlja zašto je stao.
func nazoviDokCeka(a, b *Service, adresa string) error {
	var err error
	for i := 0; i < 200; i++ {
		if err = a.DialPair(ctxRub, adresa); err == nil {
			return nil
		}
		if st := b.PairStatus(); !st.Waiting && !st.Pending {
			return fmt.Errorf("%w; %s više ne čeka uparivanje: %q", err, b.node.ID, st.Error)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%w; %s: %+v", err, b.node.ID, b.PairStatus())
}

// upari: a nazove b na adresi host i oba čovjeka potvrde kod
func upari(t *testing.T, a, b *Service, host string) {
	t.Helper()
	zapocniUparivanje(t, a, b, host)
	ishodB := make(chan PairOutcome, 1)
	go func() {
		o, err := b.ConfirmPair(ctxRub, b.PairStatus().SAS, true, true)
		if err != nil {
			t.Error(err)
		}
		ishodB <- o
	}()
	o, err := a.ConfirmPair(ctxRub, a.PairStatus().SAS, true, true)
	if err != nil || !o.Paired {
		t.Fatalf("potvrda na %s: %+v %v", a.node.ID, o, err)
	}
	if o := <-ishodB; !o.Paired {
		t.Fatalf("potvrda na %s: %+v", b.node.ID, o)
	}
}
