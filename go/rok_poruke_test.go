package syncnet

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/nettest"
)

// Rokovi poruke u mjehuru, po probnom satu: test ne čeka stvarne minute.

// sporiPar su dvije strane veze razmjene na mreži brzine bajtova u sekundi
func sporiPar(t *testing.T, brzina int) (pozivatelj, primatelj *Conn) {
	t.Helper()
	m := nettest.NovaMreza()
	m.Kasnjenje, m.Brzina = 25*time.Millisecond, brzina
	kljucA, kljucB := newKey(t), newKey(t)
	stigla, kraj := make(chan *Conn), make(chan struct{})
	var b brojac
	slusalicaUMemoriji(t, m, kljucB, "testproto", NovaOgrada(), b.vjeruje, func(c *Conn) {
		stigla <- c
		<-kraj
	})
	raw, err := m.DialContext(t.Context(), "tcp", adresaPorta)
	bezGreske(t, err)
	c, err := DialExchangeOn(t.Context(), raw, kljucA, "testproto", nil, adresaPorta, kljucB.Public().(ed25519.PublicKey))
	bezGreske(t, err)
	d := <-stigla
	t.Cleanup(func() {
		for _, veza := range []*Conn{c, d} {
			if err := veza.Close(); err != nil {
				t.Logf("zatvaranje nakon isteklog roka: %v", err)
			}
		}
		close(kraj)
	})
	return c, d
}

// pomalo ponavlja čitanje ili pisanje svakih razmak do greške ili kraja testa
func pomalo(t *testing.T, razmak time.Duration, radnja func() (int, error)) {
	t.Helper()
	kraj := make(chan struct{})
	t.Cleanup(func() { close(kraj) })
	go func() {
		for {
			if _, err := radnja(); err != nil {
				return // druga strana je prekinula vezu; ishod provjerava ona
			}
			select {
			case <-kraj:
				return
			case <-time.After(razmak):
			}
		}
	}()
}

// velikaPoruka je poruka od najmanje n bajtova
func velikaPoruka(t *testing.T, n int) Envelope {
	t.Helper()
	e, err := NewEnvelope("delta", strings.Repeat("a", n))
	bezGreske(t, err)
	return e
}

// Poruka koja teče cijelo vrijeme prođe i kad traje dulje od 60 s pisanja i
// 120 s čitanja, u oba smjera iste veze.
func TestVelikaPorukaSporomVezom(t *testing.T) {
	uMjehuru(t, func(t *testing.T) {
		const megabitUSekundi = 1_000_000 / 8
		a, b := sporiPar(t, megabitUSekundi)
		poruka := velikaPoruka(t, 20<<20)
		pocetak := time.Now()
		for smjer, par := range map[string][2]*Conn{"pozivatelj šalje": {a, b}, "primatelj šalje": {b, a}} {
			poslano := make(chan error, 1)
			go func() { poslano <- par[0].Send(poruka) }()
			e, err := par[1].Receive()
			if err != nil || len(e.Payload) != len(poruka.Payload) {
				t.Fatalf("%s: stiglo %d od %d bajtova, greška %v nakon %v", smjer, len(e.Payload), len(poruka.Payload), err, time.Since(pocetak))
			}
			if err := <-poslano; err != nil {
				t.Fatalf("%s: %v", smjer, err)
			}
		}
		if proslo := time.Since(pocetak); proslo < 2*mirCitanja {
			t.Errorf("poruke su prošle za %v, pa test ne ispituje sporu vezu", proslo)
		}
	})
}

// Strana koja stane usred poruke gubi vezu nakon istog roka kao i prije: 60 s
// kad ne čita, 120 s kad ne šalje.
func TestStranaKojaStaneGubiVezu(t *testing.T) {
	uMjehuru(t, func(t *testing.T) {
		a, _ := sporiPar(t, 0)
		pocetak := time.Now()
		if err := a.Send(velikaPoruka(t, 1<<20)); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(pocetak) != mirPisanja {
			t.Errorf("slanje strani koja ne čita: %v nakon %v", err, time.Since(pocetak))
		}
	})
	uMjehuru(t, func(t *testing.T) {
		a, b := sporiPar(t, 0)
		if _, err := b.raw.Write([]byte(`{"kind":"delta","payload":"`)); err != nil {
			t.Fatal(err)
		}
		pocetak := time.Now()
		_, err := a.Receive()
		if proslo := time.Since(pocetak).Round(time.Second); !errors.Is(err, os.ErrDeadlineExceeded) || proslo != mirCitanja {
			t.Errorf("primanje od strane koja je stala: %v nakon %v", err, proslo)
		}
	})
}

// Strana koja stalno pomalo šalje ili čita drži mjesto razmjene najdulje do
// najduljegRazgovora, brojeno od početka razgovora, a ne od zadnje poruke.
func TestRazgovorImaNajduljeTrajanje(t *testing.T) {
	uMjehuru(t, func(t *testing.T) {
		a, b := sporiPar(t, 0)
		pocetak := time.Now()
		pomalo(t, mirCitanja/2, func() (int, error) { return b.raw.Write([]byte(" ")) })
		_, err := a.Receive()
		if proslo := time.Since(pocetak).Round(time.Second); !errors.Is(err, os.ErrDeadlineExceeded) || proslo != najduljiRazgovor {
			t.Errorf("primanje: %v nakon %v", err, proslo)
		}
	})
	uMjehuru(t, func(t *testing.T) {
		a, b := sporiPar(t, 0)
		pocetak := time.Now()
		komad := make([]byte, 3*komadPisanja) // TLS čita unaprijed, pa manji komad ne bi oslobodio mjesto svaki put
		pomalo(t, mirPisanja/2, func() (int, error) { return io.ReadFull(b.raw, komad) })
		err := a.Send(velikaPoruka(t, 16<<20))
		if proslo := time.Since(pocetak).Round(time.Second); !errors.Is(err, os.ErrDeadlineExceeded) || proslo != najduljiRazgovor {
			t.Errorf("slanje: %v nakon %v", err, proslo)
		}
	})
}

// Odbijanje čeka granicu druge strane najviše zadani rok, i kad ona šalje
// pomalo: rok poruke koji se produžuje vrijedi samo za Send i PrimiDo.
func TestOdbijanjeNeProduzujeRok(t *testing.T) {
	uMjehuru(t, func(t *testing.T) {
		a, b := sporiPar(t, 0)
		pomalo(t, time.Second, func() (int, error) { return b.raw.Write([]byte(" ")) })
		pocetak := time.Now()
		odbijURoku(a, KodZauzet, RazlogZauzet, 10*time.Second)
		if proslo := time.Since(pocetak).Round(time.Second); proslo != 10*time.Second {
			t.Errorf("odbijanje je trajalo %v", proslo)
		}
	})
}
