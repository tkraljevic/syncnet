package sync

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// Odbijanje koje se drugoj strani ne da poslati vraća grešku, ne ishod.
func TestOdbijanjePrekoPrekinuteVeze(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	_, _, veza := dogovorenoUzVezu(t, a, b, b.identityPozivatelja(ctxRub))
	if err := veza.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := a.ConfirmPair(ctxRub, "", false, true); err == nil || out.Ishod != IshodNepoznat {
		t.Errorf("odbijanje preko prekinute veze: %+v, %v", out, err)
	}
}

// Kad se opozivi ne daju pročitati, nitko se ne prima, a druga strana dobije
// odbijanje.
func TestPrimanjeBezPopisaOpoziva(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	naA, naB := dogovoreno(t, a, b)
	pokvariTablicu(t, a, "opozivi")
	greska := make(chan error, 1)
	go func() {
		p, err := a.izmijeniPakete(ctxRub, naA, nil)
		if p.ok || p.primljen() {
			err = nil
		}
		greska <- err
	}()
	if ok, raw, err := naB.Finish(true, nil); ok || raw != nil || err != nil {
		t.Errorf("druga strana: %v %s %v", ok, raw, err)
	}
	if err := <-greska; err == nil {
		t.Error("primanje bez popisa opoziva nije javilo grešku")
	}
	bezTraga(t, a, "laptop-b")
}

// Greška upisa potvrda zaustavi i razmjenu i uvoz arhive prije upisa
// verzija, pa će iste verzije stići opet.
func TestGreskaPotvrdaZaustaviUpisVerzija(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	razgovaraj(t, b, osn)
	if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
		t.Fatal(err)
	}
	opozivi := verzijeEntiteta(t, osn, EntityOpozivi)
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := osn.ExportFile(ctxRub, put, []string{""}); err != nil {
		t.Fatal(err)
	}
	zauzmi(t, b, x, opozivi) // oznaka verzije je zauzeta, pa se opoziv upisuje zasebno
	kvarUpisa(t, b, "INSERT", "opozivi", "")
	prije := sadrzajKnjige(t, b)
	r := razgovorZaCekanje(t, b)
	r.myWants.All = true
	if err := r.upisiPrimljeno(ctxRub, opozivi); err == nil || errors.Is(err, errUpisZauzet) {
		t.Errorf("razmjena: %v", err)
	}
	if rep, err := b.ImportFile(ctxRub, put); err == nil || rep.Applied != 0 {
		t.Errorf("uvoz arhive: %+v, %v", rep, err)
	}
	if poslije := sadrzajKnjige(t, b); len(poslije) != len(prije) {
		t.Errorf("u knjigu je upisano: %d verzija, prije %d", len(poslije), len(prije))
	}
}

// Greška čitanja članstava i čvorova nije „nema ih”, a greška upisa čvora se
// javi.
func TestGreskaCitanjaClanstavaICvorova(t *testing.T) {
	a := rubnaMreza(t, "ured-a")
	prekinut, prekini := context.WithCancel(ctxRub)
	prekini()
	if out, err := a.clanstvaKojihNema(prekinut, a.network.Public, nil, nil); err == nil {
		t.Errorf("članstva: %v", out)
	}
	if err := a.spremiSamoOvdje(prekinut, Peer{NodeID: "laptop-b"}, nil); err == nil {
		t.Error("čvor je spremljen bez zatečenog zapisa")
	}
	kvarUpisa(t, a, "INSERT", "peers", "")
	if err := a.spremiSamoOvdje(ctxRub, Peer{NodeID: "laptop-b"}, nil); err == nil {
		t.Error("čvor koji se ne da zapisati nije javio grešku")
	}
	pokvariTablicu(t, a, "memberships")
	if out, err := a.cvoroviZaPotvrdu(ctxRub); err == nil {
		t.Errorf("čvorovi za potvrdu: %v", out)
	}
}
