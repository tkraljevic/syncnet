package sync

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
)

// Kad baza više nije dostupna (računalo se gasi dok razmjena završava),
// stanje razmjene se ne spremi: program se ne sruši, nego zabilježi da
// put razmjene s tim čvorom nije spremljen, i kod uspjeha i kod pukle
// razmjene.
func TestStanjeRazmjeneBezBaze(t *testing.T) {
	s := servisZaTest(t)
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	d := uhvatiDnevnik(t)
	s.recordSyncState(context.Background(), "laptop", syncOutcome{program: "0.0.24-alfa"})
	s.recordSyncState(context.Background(), "server", syncOutcome{err: errors.New("veza prekinuta")})
	ispis := d.tekst()
	for _, cvor := range []string{"laptop", "server"} {
		if !strings.Contains(ispis, "put razmjene s "+cvor+" nije spremljen") {
			t.Errorf("za %s nema zapisa o nespremljenom stanju; dnevnik %q", cvor, ispis)
		}
	}
}

// dnevnikPodBravom skuplja dnevnik pod bravom: razmjene iz ranijih testova
// mogu još pisati u njega dok ga test čita
type dnevnikPodBravom struct {
	mu sync.Mutex
	b  strings.Builder
}

func (d *dnevnikPodBravom) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.b.Write(p)
}

func (d *dnevnikPodBravom) tekst() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.b.String()
}

// uhvatiDnevnik preusmjeri dnevnik do kraja testa
func uhvatiDnevnik(t *testing.T) *dnevnikPodBravom {
	t.Helper()
	d := &dnevnikPodBravom{}
	stari := log.Writer()
	log.SetOutput(d)
	t.Cleanup(func() { log.SetOutput(stari) })
	return d
}
