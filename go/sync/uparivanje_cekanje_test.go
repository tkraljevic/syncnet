package sync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// Čekanje na uparivanje prekine se i odmah pokrene novo, prije nego što je
// prekinuto stiglo završiti. Prekinuto čekanje na kraju ne smije obrisati
// zapis novog: čvor i dalje javlja da čeka, a sljedeći prekid gasi baš novo
// čekanje. Čekanje je izmišljeno (s.slusaj), bez mreže, a synctest.Wait
// čeka da prekinuto čekanje stvarno završi.
func TestNovoCekanjeNakonPrekida(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	synctest.Test(t, func(t *testing.T) {
		pusti := make(chan struct{})
		prekinuto := make(chan struct{}, 2)
		s.slusaj = func(ctx context.Context) (*syncnet.PairResult, error) {
			<-ctx.Done()
			<-pusti // prekinuto čekanje završava tek kad novo već traje
			prekinuto <- struct{}{}
			return nil, ctx.Err()
		}
		if err := s.StartListening(); err != nil {
			t.Fatal(err)
		}
		s.StopListening()
		if err := s.StartListening(); err != nil {
			t.Fatalf("novo čekanje nakon prekida: %v", err)
		}
		close(pusti)
		synctest.Wait()
		if len(prekinuto) != 1 || !s.PairStatus().Waiting {
			t.Errorf("prekinuto čekanje obrisalo je novo: završilo %d, %+v", len(prekinuto), s.PairStatus())
			time.Sleep(time.Hour) // novo čekanje tada ne gasi ništa osim isteka roka
			return
		}
		s.StopListening()
		synctest.Wait()
		if st := s.PairStatus(); len(prekinuto) != 2 || st.Waiting || st.Error != "" {
			t.Errorf("prekid novog čekanja: završilo %d, %+v", len(prekinuto), st)
		}
	})
}

// Prekinuto čekanje baš je dočekalo poziv kad je novo čekanje već počelo.
// Taj se poziv ne nudi na potvrdu, ali računalo koje je nazvalo odmah dobije
// odbijanje i može nazvati ponovno; ne čeka dvije minute da veza istekne.
// Veza je na loopbacku, a izmišljeno čekanje (s.slusaj) drži primljeni poziv
// dok novo čekanje ne počne.
func TestPozivPrekinutogCekanjaDobijeOdbijanje(t *testing.T) {
	a, b := rubniCvor(t, "cvor-a"), rubniCvor(t, "cvor-b")
	port, prihvati := slusalicaUparivanja(t, a)
	prvo, pusti := make(chan struct{}, 1), make(chan struct{})
	prvo <- struct{}{}
	a.slusaj = func(ctx context.Context) (*syncnet.PairResult, error) {
		select {
		case <-prvo:
			res, err := prihvati(context.Background())
			<-pusti // poziv je stigao, a čekanje se u međuvremenu prekida i počinje novo
			return res, err
		default:
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	if err := a.StartListening(); err != nil {
		t.Fatal(err)
	}
	cekajPort(t, port)
	if err := b.DialPair(ctxRub, fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Fatalf("nazivanje: %v", err)
	}
	a.StopListening()
	if err := a.StartListening(); err != nil {
		t.Fatalf("novo čekanje nakon prekida: %v", err)
	}
	t.Cleanup(a.StopListening)
	close(pusti)

	gotovo := make(chan PairOutcome, 1)
	go func() {
		out, err := b.ConfirmPair(ctxRub, b.PairStatus().SAS, true, false)
		if err != nil {
			out = PairOutcome{Ishod: IshodGreska, Greska: err}
		}
		gotovo <- out
	}()
	select {
	case out := <-gotovo:
		if out.Paired || out.Ishod != IshodOdbijeno {
			t.Errorf("računalo koje je nazvalo: %+v", out)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("računalo koje je nazvalo nije dobilo odbijanje")
	}
	if st := a.PairStatus(); !st.Waiting || st.Pending {
		t.Errorf("novo čekanje: %+v", st)
	}
}

// slusalicaUparivanja otvori slušalicu na loopbacku koju test drži do
// kraja i vrati njezin port i čekanje uparivanja na njoj, kao
// syncnet.Listen: veza bez rukovanja (cekajPort) se preskoči. Port koji
// bi test zatvorio da ga Listen poslije otvori zna u međuvremenu uzeti
// drugi proces. Veze čekaju u redu, pa se ne gubi ni ona koja stigne dok
// se prethodna još obrađuje.
func slusalicaUparivanja(t *testing.T, s *Service) (int, func(context.Context) (*syncnet.PairResult, error)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	kraj := make(chan struct{})
	t.Cleanup(func() {
		close(kraj)
		ln.Close()
	})
	veze := make(chan net.Conn)
	go func() {
		for {
			v, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case veze <- v:
			case <-kraj:
				v.Close()
				return
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func(ctx context.Context) (*syncnet.PairResult, error) {
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case v := <-veze:
				res, err := syncnet.AcceptOn(v, s.node.key, s.identity())
				if !errors.Is(err, syncnet.ErrNotAPeer) {
					return res, err
				}
			}
		}
	}
}
