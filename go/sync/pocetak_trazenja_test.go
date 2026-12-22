package sync

import (
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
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
	if got, iduci := zaPoruku(sve, new(kljuc(7))); len(got) != najviseTrazenih || iduci != nil {
		t.Errorf("sve stane: %d, dalje %s", len(got), opisPocetka(iduci))
	}
	for i := range 5 {
		sve[kljuc(najviseTrazenih+i)] = r("a", "b")
	}
	pocetak, zatrazeno := (*string)(nil), map[string]raspon{}
	for i, zelim := range []string{kljuc(najviseTrazenih - 1), kljuc(najviseTrazenih - 6)} {
		var got map[string]raspon
		if got, pocetak = zaPoruku(sve, pocetak); len(got) != najviseTrazenih || opisPocetka(pocetak) != opisPocetka(&zelim) {
			t.Errorf("poruka %d: %d ključeva, dalje %s, želim %q", i+1, len(got), opisPocetka(pocetak), zelim)
		}
		maps.Copy(zatrazeno, got)
	}
	if len(zatrazeno) != len(sve) {
		t.Errorf("u dvije poruke zatraženo %d od %d", len(zatrazeno), len(sve))
	}
	// poruka koja stane na ključu autora bez imena: iduća kreće iza njega
	sve = map[string]raspon{"": r("a", "b")}
	for i := range najviseTrazenih {
		sve[kljuc(i)] = r("a", "b")
	}
	if _, iduci := zaPoruku(sve, new(kljuc(0))); opisPocetka(iduci) != opisPocetka(new("")) {
		t.Errorf("zadnji je prazan ključ, a dalje %s", opisPocetka(iduci))
	}
	if got, _ := zaPoruku(sve, new("")); len(got) != najviseTrazenih || got[""] != (raspon{}) {
		t.Errorf("iza praznog ključa: %d ključeva, prazan %+v", len(got), got[""])
	}
}

func opisTrazenja(z zapamcenoTrazenje) string {
	return fmt.Sprintf("%s, ponovljeno %v", opisPocetka(z.iza), z.ponovljeno)
}

func TestZapamtiTrazenje(t *testing.T) {
	bilo := zapamcenoTrazenje{iza: new("ured-a")}
	ponovno := zapamcenoTrazenje{iza: new("ured-a"), ponovljeno: true}
	for _, c := range []struct {
		opis              string
		bilo              zapamcenoTrazenje
		dogovor, skraceno bool
		iduce             *string
		zelim             zapamcenoTrazenje
	}{
		{"idući ključevi", bilo, true, false, new("ured-b"), zapamcenoTrazenje{iza: new("ured-b")}},
		{"skraćena delta: isti još jednom", bilo, true, true, new("ured-b"), ponovno},
		{"skraćena drugi put", ponovno, true, true, new("ured-b"), zapamcenoTrazenje{iza: new("ured-b")}},
		{"stalo je sve", ponovno, true, true, nil, zapamcenoTrazenje{}},
		{"bez dogovora ništa nije traženo", bilo, false, false, new("ured-b"), bilo},
	} {
		s := &Service{}
		s.poceciTrazenja.Store("kljuc", c.bilo)
		r := &razgovorSCvorom{s: s, trazenje: c.bilo, iduceTrazenje: c.iduce, stiglaSkracena: c.skraceno}
		r.odbijene.kljuc, r.rupe.dogovor = "kljuc", c.dogovor
		r.zapamtiTrazenje()
		if got := s.pocetakTrazenja("kljuc"); opisTrazenja(got) != opisTrazenja(c.zelim) {
			t.Errorf("%s: %s, želim %s", c.opis, opisTrazenja(got), opisTrazenja(c.zelim))
		}
	}
}

// Što zbog zauzetog upisa propadne, traži se odmah ponovno, a ne tek kad
// krug obiđe sve ključeve
func TestTrazenjeUzZauzetUpis(t *testing.T) {
	postaviRok(t, 20*time.Millisecond)
	a, b := serverILaptop(t)
	trajnoTrazi(t, b, najviseTrazenih+5)
	upisiStalno(t, a, ocitanjeNovo)
	kljuc := syncnet.PublicKeyString(a.javni())
	if err := b.uzmiBravu(ctxRub); err != nil {
		t.Fatal(err)
	}
	if p, _ := razgovarajIzravno(t, b, a); !errors.Is(p.err, errUpisZauzet) {
		t.Fatalf("uz zauzet upis: %v", p.err)
	}
	b.pustiBravu()
	if z := b.pocetakTrazenja(kljuc); z != (zapamcenoTrazenje{}) {
		t.Errorf("nakon zauzetog upisa traženje kreće %s", opisTrazenja(z))
	}
	razgovaraj(t, b, a)
	if z, zelim := b.pocetakTrazenja(kljuc), fmt.Sprintf("autor-%05d", najviseTrazenih-1); opisPocetka(z.iza) != opisPocetka(&zelim) {
		t.Errorf("nakon upisa traženje kreće %s, želim iza %s", opisTrazenja(z), zelim)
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
