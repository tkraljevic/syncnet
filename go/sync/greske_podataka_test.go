package sync

import (
	"errors"
	"testing"
	"time"
)

// Datoteka koja nije zahtjev, potvrda ili kopija ključa daje grešku koju
// aplikacija prepozna (errors.Is) i za nju napiše svoju rečenicu
func TestGreskePodataka(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "laptop-a")
	if _, err := a.ProcitajZahtjev([]byte(`{"v":"nesto-drugo"}`)); !errors.Is(err, ErrNijeZahtjev) {
		t.Errorf("zahtjev: %v", err)
	}
	if _, err := b.UveziPotvrdu(ctxRub, []byte(`{"v":"nesto-drugo"}`)); !errors.Is(err, ErrNijePotvrda) {
		t.Errorf("potvrda: %v", err)
	}
	if _, err := procitajKopiju([]byte(`{"v":"nesto-drugo"}`), nil); !errors.Is(err, ErrNijeKopijaKljuca) {
		t.Errorf("kopija ključa: %v", err)
	}

	n := &NovijiPaketError{Inacica: 5, CitaDo: 4}
	if n.Error() != "inačica paketa 5, čita se do 4" {
		t.Errorf("noviji paket: %q", n.Error())
	}
	do := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	p := &NeProduzujeError{Racunalo: "ured-b", Do: do, NovoDo: do}
	if p.Error() != "obnova ne bi produljila članstvo: ured-b do 2027-03-01, novo do 2027-03-01" || !errors.Is(p, errNeProduzuje) {
		t.Errorf("obnova: %q", p.Error())
	}
}
