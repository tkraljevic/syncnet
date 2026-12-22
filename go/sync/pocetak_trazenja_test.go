package sync

import (
	"fmt"
	"maps"
	"testing"
)

// trajnoTrazi upiše čvoru n traženih rupa koje druga strana ne može
// popuniti jer tih autora nema. Ključevi su im ispred svih ostalih.
func trajnoTrazi(t *testing.T, s *Service, n int) {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range n {
		if _, err := tx.Exec(`INSERT INTO rupe_knjige (node_id, channel, trazi_od, trazi_do, trazi_nastalo) VALUES (?, '', '', ?, ?)`,
			fmt.Sprintf("autor-%05d", i), rupaStaroA.VersionID, stalnoVrijeme); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestZaPoruku(t *testing.T) {
	sve := map[string]raspon{}
	kljuc := func(i int) string { return fmt.Sprintf("ured-%05d", i) }
	for i := range najviseTrazenih {
		sve[kljuc(i)] = r("a", "b")
	}
	if got, iduci := zaPoruku(sve, kljuc(7)); len(got) != najviseTrazenih || iduci != "" {
		t.Errorf("sve stane: %d, dalje %q", len(got), iduci)
	}
	for i := range 5 {
		sve[kljuc(najviseTrazenih+i)] = r("a", "b")
	}
	pocetak, zatrazeno := "", map[string]raspon{}
	for i, zelim := range []string{kljuc(najviseTrazenih - 1), kljuc(najviseTrazenih - 6)} {
		var got map[string]raspon
		if got, pocetak = zaPoruku(sve, pocetak); len(got) != najviseTrazenih || pocetak != zelim {
			t.Errorf("poruka %d: %d ključeva, dalje %q, želim %q", i+1, len(got), pocetak, zelim)
		}
		maps.Copy(zatrazeno, got)
	}
	if len(zatrazeno) != len(sve) {
		t.Errorf("u dvije poruke zatraženo %d od %d", len(zatrazeno), len(sve))
	}
}

// Traženo se u svakom razgovoru okrene, ali to nije napredak: razmjena u
// kojoj samo stoje verzije koje čekaju i dalje stane nakon tri razgovora,
// tko god tražio
func TestOkretanjeTrazenogNijeNapredak(t *testing.T) {
	for _, traziPozivatelj := range []bool{true, false} {
		t.Run(fmt.Sprintf("traži pozivatelj %v", traziPozivatelj), func(t *testing.T) {
			par := clanovi(t, "cvor-a", "laptop-a")
			a, b := par[0], par[1]
			cekaClanstvo(t, a, b)
			tko := b
			if traziPozivatelj {
				tko = a
			}
			trajnoTrazi(t, tko, najviseTrazenih+5)
			if ishod := jednaRazmjena(t, a, b); ishod.Krugova != 3 {
				t.Errorf("razgovora %d, želim 3", ishod.Krugova)
			}
		})
	}
}

// U poruku rupa stane 4096 ključeva. Kad ih toliko trajno ostaje
// nepopunjeno, ključ iza njih mora svejedno doći na red. Vrijedi u obje
// uloge.
func TestTrazenaRupaIzaPunePoruke(t *testing.T) {
	for _, zoveServer := range []bool{true, false} {
		t.Run(fmt.Sprintf("zove tko traži %v", zoveServer), func(t *testing.T) {
			cv := mrezaRupe(t, nil, "cvor-a", "laptop-drugi", "uredsko-a")
			a, d, c := cv[0], cv[1], cv[2]
			d.Accept(odbijaStaro)
			upisiStalno(t, c, rupaNovo1, rupaStaroA, rupaNovo2)
			upisaoPrimatelj(t, d, c, true)
			upisaoPrimatelj(t, a, d, true)
			trajnoTrazi(t, a, najviseTrazenih)
			for range 2 {
				upisaoPrimatelj(t, a, c, zoveServer)
			}
			if !imaVerziju(t, a, rupaStaroA.VersionID) {
				t.Error("verzija iz rupe iza 4096 trajno traženih nije stigla")
			}
		})
	}
}
