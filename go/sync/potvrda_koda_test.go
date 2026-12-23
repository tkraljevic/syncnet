package sync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// cekaPoziv pokrene čekanje uparivanja na slušalici koju test drži i vrati
// njezinu adresu
func cekaPoziv(t *testing.T, s *Service) string {
	t.Helper()
	port, prihvati := slusalicaUparivanja(t, s)
	s.slusaj = prihvati
	if err := s.StartListening(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.StopListening)
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func naOdluci(t *testing.T, s *Service) PairStatus {
	t.Helper()
	cekajDa(t, s.node.ID+" ima uparivanje na odluci", func() bool { return s.PairStatus().Pending })
	return s.PairStatus()
}

// ishodPotvrde je što je ConfirmPair vratio
type ishodPotvrde struct {
	out PairOutcome
	err error
}

// potvrdi pokrene ConfirmPair u svojoj gorutini, jer on čeka i drugu stranu
func potvrdi(s *Service, kod string, approved, primi bool) <-chan ishodPotvrde {
	gotovo := make(chan ishodPotvrde, 1)
	go func() {
		out, err := s.ConfirmPair(ctxRub, kod, approved, primi)
		gotovo <- ishodPotvrde{out, err}
	}()
	return gotovo
}

// docekaj čeka ishod najviše 30 s; bez toga bi test u kojem druga strana ne
// odgovori stajao dok veza uparivanja ne istekne
func docekaj(t *testing.T, potvrda <-chan ishodPotvrde) (PairOutcome, error) {
	t.Helper()
	select {
	case i := <-potvrda:
		return i.out, i.err
	case <-time.After(30 * time.Second):
		t.Fatal("potvrda uparivanja nije završila za 30 s")
		return PairOutcome{}, nil
	}
}

// ConfirmPair primi u mrežu samo računalo čiji je kod čovjek potvrdio.
// Krivi kod i potvrda bez koda ne diraju uparivanje: ono čeka dalje i
// pravim kodom prođe.
func TestPotvrdaVrijediSamoZaPrikazaniKod(t *testing.T) {
	a, b := rubnaMreza(t, "cvor-a"), rubniCvor(t, "cvor-b")
	if err := b.DialPair(ctxRub, cekaPoziv(t, a)); err != nil {
		t.Fatal(err)
	}
	kod := naOdluci(t, a).SAS
	for _, krivi := range []string{"", kod + "0", "x" + kod[1:]} {
		if out, err := docekaj(t, potvrdi(a, krivi, true, true)); !errors.Is(err, ErrDrugiKod) || out.Paired {
			t.Fatalf("potvrda s kodom %q umjesto %q: %+v, %v", krivi, kod, out, err)
		}
		if st := a.PairStatus(); !st.Pending || st.SAS != kod {
			t.Fatalf("krivi kod dirao je uparivanje: %+v", st)
		}
	}
	drugi := potvrdi(b, kod, true, false)
	out, err := docekaj(t, potvrdi(a, kod, true, true))
	if err != nil || !out.Primljen || out.Racunalo != "cvor-b" {
		t.Errorf("potvrda pravim kodom: %+v, %v", out, err)
	}
	if out, err := docekaj(t, drugi); err != nil || !out.Member {
		t.Errorf("druga strana: %+v, %v", out, err)
	}
}

// Odbiti se može i bez koda
func TestOdbijanjeNeTraziKod(t *testing.T) {
	a, b := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b")
	if err := b.DialPair(ctxRub, cekaPoziv(t, a)); err != nil {
		t.Fatal(err)
	}
	naOdluci(t, a)
	drugi := potvrdi(b, b.PairStatus().SAS, true, false)
	if out, err := docekaj(t, potvrdi(a, "", false, false)); err != nil || out.Ishod != IshodOdbijeno {
		t.Errorf("odbijanje bez koda: %+v, %v", out, err)
	}
	if out, err := docekaj(t, drugi); err != nil || out.Paired {
		t.Errorf("druga strana nakon odbijanja: %+v, %v", out, err)
	}
}

// Računalo koje čeka poziv i samo nazove drugo više ne čeka: poziv trećeg
// se ne prima, a uparivanje na odluci ostaje isto
func TestVlastitiPozivGasiCekanje(t *testing.T) {
	a, b, c := rubnaMreza(t, "cvor-a"), rubniCvor(t, "cvor-b"), rubniCvor(t, "cvor-c")
	adresaA := cekaPoziv(t, a)
	if err := a.DialPair(ctxRub, cekaPoziv(t, b)); err != nil {
		t.Fatal(err)
	}
	prije := a.PairStatus()
	if prije.Waiting || !prije.Pending || prije.Peer.DeviceID != "cvor-b" {
		t.Fatalf("nakon vlastitog poziva: %+v", prije)
	}
	// port prvog čekanja je još otvoren (drži ga test), ali nitko ne prima
	c.dial = func(ctx context.Context, adresa string) (net.Conn, error) {
		veza, err := (&net.Dialer{}).DialContext(ctx, "tcp", adresa)
		if err == nil {
			time.AfterFunc(time.Second, func() { veza.Close() })
		}
		return veza, err
	}
	if err := c.DialPair(ctxRub, adresaA); err == nil {
		t.Error("ugašeno čekanje primilo je poziv")
	}
	if st := a.PairStatus(); st.SAS != prije.SAS || st.Peer.DeviceID != "cvor-b" {
		t.Errorf("uparivanje na odluci je zamijenjeno: prije %+v, poslije %+v", prije, st)
	}
}

// Poziv koji stigne dok neko uparivanje čeka odluku odbija se, i kad ga je
// dočekalo zadnje čekanje
func TestPozivNeZamjenjujeUparivanjeNaOdluci(t *testing.T) {
	a, b, c := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b"), rubniCvor(t, "cvor-c")
	if err := b.DialPair(ctxRub, cekaPoziv(t, a)); err != nil {
		t.Fatal(err)
	}
	prije := naOdluci(t, a)

	port, prihvati := slusalicaUparivanja(t, a)
	stigao := make(chan *syncnet.PairResult, 1)
	go func() {
		res, err := prihvati(ctxRub)
		if err != nil {
			t.Errorf("primanje poziva: %v", err)
		}
		stigao <- res
	}()
	if err := c.DialPair(ctxRub, fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Fatal(err)
	}
	a.zavrsiCekanje(a.cekanje, <-stigao, nil)
	if st := a.PairStatus(); st.SAS != prije.SAS || st.Peer.DeviceID != "cvor-b" {
		t.Errorf("uparivanje na odluci je zamijenjeno: %+v", st)
	}
	if out, err := docekaj(t, potvrdi(c, c.PairStatus().SAS, true, false)); err != nil || out.Ishod != IshodOdbijeno {
		t.Errorf("drugi poziv nije odbijen: %+v, %v", out, err)
	}
}

// Dok DialPair zove, na ovom se računalu osnuje mreža, počne novo čekanje
// ili novi poziv. Prvi poziv tada ne dolazi na odluku, a druga strana
// dobije odbijanje.
func TestPozivPrekinutDokTraje(t *testing.T) {
	for ime, prekid := range map[string]func(*testing.T, *Service){
		"osnivanje mreže": func(t *testing.T, a *Service) {
			if err := a.CreateNetwork(ctxRub, "Probna mreža"); err != nil {
				t.Error(err)
			}
		},
		"novo čekanje": func(t *testing.T, a *Service) { cekaPoziv(t, a) },
		"novi poziv": func(_ *testing.T, a *Service) {
			a.dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("nema veze") }
			if err := a.DialPair(ctxRub, "127.0.0.1:1"); err == nil {
				t.Error("poziv bez veze je uspio")
			}
		},
	} {
		t.Run(ime, func(t *testing.T) {
			a, b := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b")
			adresaB := cekaPoziv(t, b)
			a.dial = func(ctx context.Context, adresa string) (net.Conn, error) {
				prekid(t, a)
				return (&net.Dialer{}).DialContext(ctx, "tcp", adresa)
			}
			if err := a.DialPair(ctxRub, adresaB); !errors.Is(err, ErrUparivanjePrekinuto) {
				t.Fatalf("prekinuti poziv: %v", err)
			}
			if st := a.PairStatus(); st.Pending {
				t.Errorf("prekinuti poziv čeka odluku: %+v", st)
			}
			naOdluci(t, b)
			if out, err := docekaj(t, potvrdi(b, b.PairStatus().SAS, true, false)); err != nil || out.Ishod != IshodOdbijeno {
				t.Errorf("druga strana: %+v, %v", out, err)
			}
		})
	}
}

// Nakon primljenog poziva računalo više ne čeka. Dok uparivanje čeka odluku,
// novi poziv ni novo čekanje ne počinju, a kod na ekranu ostaje isti.
func TestUzUparivanjeNaOdluciNemaNovogPoziva(t *testing.T) {
	a, b, c := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b"), rubniCvor(t, "cvor-c")
	if err := b.DialPair(ctxRub, cekaPoziv(t, a)); err != nil {
		t.Fatal(err)
	}
	prije := naOdluci(t, a)
	if prije.Waiting {
		t.Errorf("nakon primljenog poziva računalo i dalje čeka: %+v", prije)
	}
	if err := a.DialPair(ctxRub, cekaPoziv(t, c)); !errors.Is(err, ErrUparivanjeUTijeku) {
		t.Errorf("poziv uz uparivanje na odluci: %v", err)
	}
	if err := a.StartListening(); !errors.Is(err, ErrUparivanjeUTijeku) {
		t.Errorf("čekanje uz uparivanje na odluci: %v", err)
	}
	if st := a.PairStatus(); st.SAS != prije.SAS || st.Peer.DeviceID != prije.Peer.DeviceID || st.Waiting {
		t.Errorf("uparivanje na odluci promijenilo se: prije %+v, poslije %+v", prije, st)
	}
}

// sporaVeza kasni prije svakog čitanja, kao veza preko interneta
type sporaVeza struct{ net.Conn }

func (v sporaVeza) Read(p []byte) (int, error) {
	time.Sleep(50 * time.Millisecond)
	return v.Conn.Read(p)
}

// Drugi klik na „Nazovi” dok prvi poziv traje na sporoj vezi ne prekida ga:
// drugi se odbije, a prvi na obje strane dođe na odluku s istim kodom. Nakon
// poziva koji nije uspio ista se adresa smije zvati ponovno.
func TestDrugiPozivNaIstuAdresuNePrekidaPrvi(t *testing.T) {
	a, b := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b")
	adresaB := cekaPoziv(t, b)
	a.dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("nema veze") }
	if err := a.DialPair(ctxRub, adresaB); err == nil || errors.Is(err, ErrPozivTraje) {
		t.Fatalf("poziv bez veze: %v", err)
	}
	spojen := make(chan struct{}, 2)
	a.dial = func(ctx context.Context, adresa string) (net.Conn, error) {
		veza, err := (&net.Dialer{}).DialContext(ctx, "tcp", adresa)
		if err != nil {
			return nil, err
		}
		spojen <- struct{}{}
		return sporaVeza{veza}, nil
	}
	prvi := make(chan error, 1)
	go func() { prvi <- a.DialPair(ctxRub, adresaB) }()
	select {
	case <-spojen:
	case err := <-prvi:
		t.Fatalf("prvi poziv: %v", err)
	}
	if err := a.DialPair(ctxRub, adresaB); !errors.Is(err, ErrPozivTraje) {
		t.Errorf("drugi poziv na istu adresu: %v", err)
	}
	select {
	case err := <-prvi:
		if err != nil {
			t.Fatalf("prvi poziv nakon drugog klika: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("prvi poziv nije završio za 30 s")
	}
	if na, nb := naOdluci(t, a), naOdluci(t, b); na.SAS != nb.SAS {
		t.Errorf("kodovi se razlikuju: %q i %q", na.SAS, nb.SAS)
	}
}

// pozivKojiTraje je poziv koji test drži otvorenim dok ga ne pusti
type pozivKojiTraje struct {
	adresa string
	pusti  chan struct{}
	ishod  chan error
}

// zavrsi pusti poziv i pričeka da DialPair vrati grešku
func (p *pozivKojiTraje) zavrsi(t *testing.T) {
	t.Helper()
	close(p.pusti)
	select {
	case <-p.ishod:
	case <-time.After(30 * time.Second):
		t.Fatal("poziv na " + p.adresa + " nije završio za 30 s")
	}
}

// Ista je adresa zauzeta samo dok poziv na nju traje i dok je on zadnji:
// novo čekanje je oslobodi, a kraj starog poziva ne dira adresu novog.
// Adresa bez porta i ista adresa sa zadanim portom su jedna adresa.
func TestAdresaJeZauzetaDokZadnjiPozivTraje(t *testing.T) {
	a := rubniCvor(t, "cvor-a")
	a.ports.Pair = 4711
	zove := make(chan *pozivKojiTraje)
	a.dial = func(_ context.Context, adresa string) (net.Conn, error) {
		p := &pozivKojiTraje{adresa: adresa, pusti: make(chan struct{})}
		zove <- p
		<-p.pusti
		return nil, errors.New("nema veze")
	}
	a.slusaj = func(ctx context.Context) (*syncnet.PairResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	t.Cleanup(a.StopListening)
	// nazovi vrati poziv koji traje, ili nil i grešku kad je odmah odbijen
	nazovi := func(adresa string) (*pozivKojiTraje, error) {
		t.Helper()
		ishod := make(chan error, 1)
		go func() { ishod <- a.DialPair(ctxRub, adresa) }()
		select {
		case p := <-zove:
			p.ishod = ishod
			return p, nil
		case err := <-ishod:
			return nil, err
		case <-time.After(30 * time.Second):
			t.Fatal("poziv na " + adresa + " nije ni počeo ni odbijen za 30 s")
			return nil, nil
		}
	}
	traje := func(adresa string) *pozivKojiTraje {
		t.Helper()
		p, err := nazovi(adresa)
		if err != nil {
			t.Fatalf("poziv na %s: %v", adresa, err)
		}
		return p
	}
	odbijen := func(adresa string) {
		t.Helper()
		p, err := nazovi(adresa)
		if p != nil {
			close(p.pusti)
		}
		if !errors.Is(err, ErrPozivTraje) {
			t.Errorf("poziv na %s dok isti traje: %v", adresa, err)
		}
	}

	prvi := traje("192.0.2.7")
	odbijen("192.0.2.7:4711")
	if err := a.StartListening(); err != nil {
		t.Fatal(err)
	}
	drugi := traje("192.0.2.7:4711")
	prvi.zavrsi(t)
	odbijen("192.0.2.7")

	treci := traje("192.0.2.8")
	drugi.zavrsi(t)
	odbijen("192.0.2.8")
	treci.zavrsi(t)
	traje("192.0.2.8").zavrsi(t)
}

// Poziv koji stigne baš kad čovjek prekine čekanje ne dolazi na odluku, a
// računalo koje je nazvalo dobije odbijanje. Prekid bez čekanja ne dira
// vlastiti poziv koji traje.
func TestPrekidCekanjaOdbijaKasniPoziv(t *testing.T) {
	a, b := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b")
	port, prihvati := slusalicaUparivanja(t, a)
	pusti, zavrsilo := make(chan struct{}), make(chan struct{})
	a.slusaj = func(context.Context) (*syncnet.PairResult, error) {
		defer close(zavrsilo)
		res, err := prihvati(ctxRub)
		<-pusti // poziv je stigao, a čovjek u međuvremenu prekida čekanje
		return res, err
	}
	if err := a.StartListening(); err != nil {
		t.Fatal(err)
	}
	if err := b.DialPair(ctxRub, fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Fatal(err)
	}
	a.StopListening()
	close(pusti)
	<-zavrsilo
	if out, err := docekaj(t, potvrdi(b, b.PairStatus().SAS, true, false)); err != nil || out.Ishod != IshodOdbijeno {
		t.Errorf("računalo koje je nazvalo: %+v, %v", out, err)
	}
	if st := a.PairStatus(); st.Pending || st.Waiting {
		t.Errorf("poziv je nakon prekida došao na odluku: %+v", st)
	}

	c := rubniCvor(t, "cvor-c")
	a.dial = func(ctx context.Context, adresa string) (net.Conn, error) {
		a.StopListening()
		return (&net.Dialer{}).DialContext(ctx, "tcp", adresa)
	}
	if err := a.DialPair(ctxRub, cekaPoziv(t, c)); err != nil {
		t.Errorf("prekid bez čekanja prekinuo je vlastiti poziv: %v", err)
	}
}
