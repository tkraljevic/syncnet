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
		if out, err := a.ConfirmPair(ctxRub, krivi, true, true); !errors.Is(err, ErrDrugiKod) || out.Paired {
			t.Fatalf("potvrda s kodom %q umjesto %q: %+v, %v", krivi, kod, out, err)
		}
		if st := a.PairStatus(); !st.Pending || st.SAS != kod {
			t.Fatalf("krivi kod dirao je uparivanje: %+v", st)
		}
	}
	ishodB := make(chan PairOutcome, 1)
	go func() {
		out, _ := b.ConfirmPair(ctxRub, kod, true, false)
		ishodB <- out
	}()
	out, err := a.ConfirmPair(ctxRub, kod, true, true)
	if err != nil || !out.Primljen || out.Racunalo != "cvor-b" {
		t.Errorf("potvrda pravim kodom: %+v, %v", out, err)
	}
	if out := <-ishodB; !out.Member {
		t.Errorf("druga strana: %+v", out)
	}
}

// Odbiti se može i bez koda
func TestOdbijanjeNeTraziKod(t *testing.T) {
	a, b := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b")
	if err := b.DialPair(ctxRub, cekaPoziv(t, a)); err != nil {
		t.Fatal(err)
	}
	naOdluci(t, a)
	go func() { _, _ = b.ConfirmPair(ctxRub, b.PairStatus().SAS, true, false) }()
	if out, err := a.ConfirmPair(ctxRub, "", false, false); err != nil || out.Ishod != IshodOdbijeno {
		t.Errorf("odbijanje bez koda: %+v, %v", out, err)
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
		res, _ := prihvati(ctxRub)
		stigao <- res
	}()
	if err := c.DialPair(ctxRub, fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Fatal(err)
	}
	a.zavrsiCekanje(a.cekanje, <-stigao, nil)
	if st := a.PairStatus(); st.SAS != prije.SAS || st.Peer.DeviceID != "cvor-b" {
		t.Errorf("uparivanje na odluci je zamijenjeno: %+v", st)
	}
	if out, err := c.ConfirmPair(ctxRub, c.PairStatus().SAS, true, false); err != nil || out.Ishod != IshodOdbijeno {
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
			if out, err := b.ConfirmPair(ctxRub, b.PairStatus().SAS, true, false); err != nil || out.Ishod != IshodOdbijeno {
				t.Errorf("druga strana: %+v, %v", out, err)
			}
		})
	}
}
