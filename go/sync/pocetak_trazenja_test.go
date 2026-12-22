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

func TestSljedeceTrazenje(t *testing.T) {
	prvo := zapamcenoTrazenje{iza: new("ured-a")}
	ponovno := zapamcenoTrazenje{iza: new("ured-a"), ponovljeno: true}
	dalje := zapamcenoTrazenje{iza: new("ured-b")}
	for _, c := range []struct {
		opis           string
		bilo           zapamcenoTrazenje
		imaJos, suzeno bool
		zelim          zapamcenoTrazenje
	}{
		{"stiglo je sve", prvo, false, false, dalje},
		{"stiglo je sve i rupa je manja", ponovno, false, true, dalje},
		{"ima još, bez pomaka: isti još jednom", prvo, true, false, ponovno},
		{"ima još, opet bez pomaka", ponovno, true, false, dalje},
		{"ima još, a rupa je manja: isti", prvo, true, true, prvo},
		{"rupa je manja tek u ponovljenom", ponovno, true, true, prvo},
	} {
		if got := c.bilo.sljedece(new("ured-b"), c.imaJos, c.suzeno); opisTrazenja(got) != opisTrazenja(c.zelim) {
			t.Errorf("%s: %s, želim %s", c.opis, opisTrazenja(got), opisTrazenja(c.zelim))
		}
	}
}

func TestZapamtiTrazenje(t *testing.T) {
	bilo := zapamcenoTrazenje{iza: new("ured-a"), ponovljeno: true}
	for _, c := range []struct {
		opis    string
		dogovor bool
		iduce   *string
		zelim   zapamcenoTrazenje
	}{
		{"idući ključevi", true, new("ured-b"), zapamcenoTrazenje{iza: new("ured-b")}},
		{"stalo je sve", true, nil, zapamcenoTrazenje{}},
		{"bez dogovora ništa nije traženo", false, new("ured-b"), bilo},
	} {
		s := &Service{}
		s.poceciTrazenja.Store("kljuc", bilo)
		r := &razgovorSCvorom{s: s, trazenje: bilo, iduceTrazenje: c.iduce}
		r.odbijene.kljuc, r.rupe.dogovor = "kljuc", c.dogovor
		r.zapamtiTrazenje(ctxRub)
		if got := s.pocetakTrazenja("kljuc"); opisTrazenja(got) != opisTrazenja(c.zelim) {
			t.Errorf("%s: %s, želim %s", c.opis, opisTrazenja(got), opisTrazenja(c.zelim))
		}
	}
}

// Velika rupa stigne cijela u jednoj razmjeni koju počne računalo koje je
// traži, i kad uz nju traži toliko rupa da mu treba više poruka. Kad počne
// druga strana, uz punu poruku stiže dio po dio.
func TestVelikaRupaUJednojRazmjeni(t *testing.T) {
	const uRupi = 12
	for _, c := range []struct {
		trajno    int
		zoveTrazi bool
		uJednoj   bool
	}{
		{najviseTrazenih - 2, true, true}, {najviseTrazenih - 2, false, true},
		{najviseTrazenih - 1, true, true}, {najviseTrazenih - 1, false, false},
		{najviseTrazenih, true, true}, {2 * najviseTrazenih, true, true}, {2 * najviseTrazenih, false, false},
		{3 * najviseTrazenih, true, true},
	} {
		t.Run(fmt.Sprintf("traženih %d, zove tko traži %v", c.trajno+1, c.zoveTrazi), func(t *testing.T) {
			par := clanovi(t, "cvor-a", "laptop-a")
			a, b := par[0], par[1]
			a.SetWantsAll(true)
			b.SetWantsAll(true)
			izjednaci(t, a, b)
			prije, err := a.rec.Frontier(ctxRub)
			if err != nil {
				t.Fatal(err)
			}
			for i := range uRupi + 1 {
				if _, err := a.rec.Record(ctxRub, a.db, entitetProbe, fmt.Sprint("rupa-", i), map[string]int{"n": i}); err != nil {
					t.Fatal(err)
				}
			}
			nove, err := a.rec.SinceByNode(ctxRub, a.node.ID, "", prije[a.node.ID], uRupi+1)
			if err != nil || len(nove) != uRupi+1 {
				t.Fatalf("priprema: %d, %v", len(nove), err)
			}
			if _, err := b.rec.Apply(ctxRub, nove[uRupi:]); err != nil {
				t.Fatal(err)
			}
			upisiRupuTrazi(t, b, a.node.ID, raspon{Od: prije[a.node.ID], Do: nove[uRupi-1].VersionID})
			trajnoTrazi(t, b, c.trajno)
			// rupa koja se da popuniti prva je u poruci
			b.poceciTrazenja.Store(syncnet.PublicKeyString(a.javni()), zapamcenoTrazenje{iza: new(fmt.Sprintf("autor-%05d", c.trajno-1))})
			t.Cleanup(SuziDeltu(1))
			stiglo := func() (n int) {
				for _, v := range nove[:uRupi] {
					if imaVerziju(t, b, v.VersionID) {
						n++
					}
				}
				return n
			}
			zove, slusa := a, b
			if c.zoveTrazi {
				zove, slusa = b, a
			}
			jednaRazmjena(t, zove, slusa)
			if n := stiglo(); (n == uRupi) != c.uJednoj || n == 0 {
				t.Errorf("u prvoj razmjeni stiglo %d od %d", n, uRupi)
			}
			for i := 0; i < uRupi && stiglo() < uRupi; i++ {
				jednaRazmjena(t, zove, slusa)
			}
			if n := stiglo(); n != uRupi {
				t.Errorf("stiglo %d od %d", n, uRupi)
			}
		})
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
