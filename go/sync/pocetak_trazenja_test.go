package sync

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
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
	return fmt.Sprintf("%s, popunjeno %q, ponovljeno %v", opisPocetka(z.iza), slices.Sorted(maps.Keys(z.popunjeno)), z.ponovljeno)
}

func TestTrazenjeNakonPuneDelte(t *testing.T) {
	z := func(iza string, ponovljeno bool, popunjeno ...string) zapamcenoTrazenje {
		out := zapamcenoTrazenje{iza: &iza, popunjeno: map[string]bool{}, ponovljeno: ponovljeno}
		for _, k := range popunjeno {
			out.popunjeno[k] = true
		}
		return out
	}
	for _, c := range []struct {
		opis   string
		bilo   zapamcenoTrazenje
		popuna []string
		suzeno bool
		zelim  zapamcenoTrazenje
	}{
		{"bez pomaka: odavde još jednom", z("ured-a", false), nil, false, z("ured-a", true)},
		{"opet bez pomaka: dalje", z("ured-a", true, "ured-c"), nil, false, z("ured-b", false)},
		{"rupa je manja", z("ured-a", false), nil, true, z("ured-a", false)},
		{"rupa je manja tek u ponovljenom", z("ured-a", true, "ured-c"), nil, true, z("ured-a", false, "ured-c")},
		{"popuna novog ključa", z("ured-a", false), []string{"ured-c"}, false, z("ured-a", false, "ured-c")},
		{"popuna novog ključa tek u ponovljenom", z("ured-a", true, "ured-c"), []string{"ured-c", ""}, false, z("ured-a", false, "", "ured-c")},
		{"popuna ključa koji je već stigao", z("ured-a", false, "ured-c"), []string{"ured-c"}, false, z("ured-a", true, "ured-c")},
		{"popuna ključa koji je već stigao, opet", z("ured-a", true, "ured-c"), []string{"ured-c"}, false, z("ured-b", false)},
	} {
		prije := opisTrazenja(c.bilo)
		if got := c.bilo.nakonPune(new("ured-b"), c.popuna, c.suzeno); opisTrazenja(got) != opisTrazenja(c.zelim) {
			t.Errorf("%s: %s, želim %s", c.opis, opisTrazenja(got), opisTrazenja(c.zelim))
		}
		if opisTrazenja(c.bilo) != prije {
			t.Errorf("%s: zapamćeno je promijenjeno na mjestu: %s, bilo %s", c.opis, opisTrazenja(c.bilo), prije)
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
		{"idući je autor bez imena", true, new(""), zapamcenoTrazenje{iza: new("")}},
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

// Puna je i delta koju ograda bajtova nije skratila, ali je iz nje upisano
// najviše verzija po ključu: ostatak iste rupe stiže odmah iza nje
func TestRupaVecaOdPuneDelte(t *testing.T) {
	const uRupi = NajviseVerzijaPoRazmjeni + 1
	par := clanovi(t, "cvor-a", "laptop-a")
	a, b := par[0], par[1]
	a.SetWantsAll(true)
	b.SetWantsAll(true)
	izjednaci(t, a, b)
	id := func(i int) string { return fmt.Sprintf("0190a000-0000-7000-8000-%012d", i+1) }
	tx, err := a.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range uRupi + 1 {
		if _, err := tx.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'probni', ?, 'cvor-c', '', 0, '{"n":1}', ?, 1, '')`, id(i), fmt.Sprint("r", i), stalnoVrijeme); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	upisiStalno(t, b, stalnaVerzija(id(uRupi), "cvor-c", "", fmt.Sprint("r", uRupi), `{"n":1}`))
	upisiRupuTrazi(t, b, "cvor-c", raspon{Do: id(uRupi - 1)})
	trajnoTrazi(t, b, 2*najviseTrazenih)
	zadnji := fmt.Sprintf("autor-%05d", 2*najviseTrazenih-1)
	b.poceciTrazenja.Store(syncnet.PublicKeyString(a.javni()), zapamcenoTrazenje{iza: &zadnji})
	jednaRazmjena(t, b, a)
	var n int
	if err := b.db.QueryRow(`SELECT count(*) FROM record_versions WHERE node_id = 'cvor-c' AND version_id < ?`, id(uRupi)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != uRupi {
		t.Errorf("u jednoj razmjeni stiglo %d od %d", n, uRupi)
	}
}

// Suženo gleda samo ono što je u ovom razgovoru traženo: rupu koju je
// popunio netko treći ova poruka nije suzila
func TestSuzenoGledaSamoTrazeno(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	upisiRupuTrazi(t, s, "ured-a", raspon{Od: "b", Do: "f"})
	upisiRupuTrazi(t, s, "ured-b", raspon{Od: "d", Do: "f"})
	sve := map[string]raspon{"ured-a": {Od: "b", Do: "f"}, "ured-b": {Od: "b", Do: "f"}, "ured-c": {Od: "b", Do: "f"}}
	for k, zelim := range map[string]bool{"ured-a": false, "ured-b": true, "ured-c": true} {
		r := &razgovorSCvorom{s: s, svaTrazenja: sve, trazeno: map[string]raspon{k: sve[k]}}
		if got := r.suzeno(ctxRub); got != zelim {
			t.Errorf("%s: suženo %v, želim %v", k, got, zelim)
		}
	}
}

// Popuna se broji samo za ključ koji je tražen i za koji je druga strana
// javila valjan raspon. Inače bi traženje ostalo na skupini i kad nove
// popune nema.
func TestStiglaPopuna(t *testing.T) {
	r := &razgovorSCvorom{
		trazeno: map[string]raspon{"": {Od: "b", Do: "f"}, "ured-a": {Od: "b", Do: "f"}, "ured-b": {Od: "b", Do: "f"},
			"ured-c": {Od: "b", Do: "f"}, "ured-d": {Od: "b", Do: "f"}, "ured-e": {Od: "b", Do: "f"}},
		njihovaPopuna: map[string]raspon{
			"":       {Od: "b", Do: "d"},
			"ured-a": {Od: "b", Do: "f"},
			"ured-b": {Od: "c", Do: "f"}, // ne počinje gdje i tražena rupa
			"ured-c": {Od: "b", Do: "g"}, // ide iza kraja rupe
			"ured-d": {Od: "b", Do: "b"}, // prazna
			"ured-f": {Od: "b", Do: "f"}, // nije tražen
		}, // za ured-e popune nema
	}
	if got, zelim := slices.Sorted(slices.Values(r.stiglaPopuna())), []string{"", "ured-a"}; !slices.Equal(got, zelim) {
		t.Errorf("stigla popuna za %q, želim %q", got, zelim)
	}
}

// Najgori slučaj bez mreže: popuna svih zadanih ključeva čeka zauvijek i
// puni deltu, a uz nju i redovni dio. Kako god ključevi pali u poruke,
// popuna svakoga mora stizati opet i opet.
func TestPopunaSvakogKljucaDodjeNaRed(t *testing.T) {
	const razgovora = 160
	kljuc := func(i int) string { return fmt.Sprintf("ured-%05d", i) }
	for _, c := range []struct {
		opis              string
		trazenih, redovno int
		cekaju            []int
	}{
		{"svi u istoj poruci", 2*najviseTrazenih + 3, 0, []int{4100, 4101, 4102, 4103}},
		{"u više poruka", 2 * najviseTrazenih, 0, []int{0, 1, 5000, 5001, 5002}},
		{"u više poruka, uz redovni dio", 2 * najviseTrazenih, 2, []int{0, 1, 5000, 5001, 5002}},
		{"poruke se svaki put drukčije slože", 2*najviseTrazenih + 1000, 1, []int{0, 999, 1000, 4095, 4096, 8191, 9191}},
	} {
		for uDeltu := 1; uDeltu <= 3; uDeltu++ {
			t.Run(fmt.Sprintf("%s, u deltu stane %d", c.opis, uDeltu), func(t *testing.T) {
				sve, zadnji := map[string]raspon{}, map[string]int{}
				for i := range c.trazenih {
					sve[kljuc(i)] = r("a", "f")
				}
				for _, i := range c.cekaju {
					zadnji[kljuc(i)] = 0
				}
				var redovniKljucevi []string
				for i := range c.redovno {
					redovniKljucevi = append(redovniKljucevi, fmt.Sprint("zadnji-", i))
				}
				trazi, salje, najdulje := zapamcenoTrazenje{}, pocetciDelte{}, 0
				for n := 1; n <= razgovora; n++ {
					trazeno, iduci := zaPoruku(sve, trazi.iza)
					plan := popunaDelte{kljucevi: map[string]popunaKljuca{}}
					var popuna, redovno []ledger.Version
					for _, k := range ledger.Ukrug(slices.Sorted(maps.Keys(zadnji)), salje.popuna) {
						if _, ima := trazeno[k]; ima {
							plan.kljucevi[k] = popunaKljuca{granica: "f", broj: 1}
							popuna = append(popuna, ledger.Version{NodeID: k, VersionID: "c"})
						}
					}
					for _, k := range ledger.Ukrug(redovniKljucevi, salje.redovni) {
						redovno = append(redovno, ledger.Version{NodeID: k, VersionID: "h"})
					}
					delta := append(redovno, popuna...)
					if salje.popunaPrva {
						delta = append(popuna, redovno...)
					}
					poslano := delta[:min(uDeltu, len(delta))]
					skraceno := len(poslano) < len(delta)
					salje = salje.iduci(plan, poslano, skraceno)
					var stigla []string
					for _, v := range poslano {
						if plan.jePopuna(v) {
							najdulje = max(najdulje, n-zadnji[v.NodeID])
							zadnji[v.NodeID] = n
							stigla = append(stigla, v.NodeID)
						}
					}
					if skraceno {
						trazi = trazi.nakonPune(iduci, stigla, false)
					} else {
						trazi = zapamcenoTrazenje{iza: iduci}
					}
				}
				for k, n := range zadnji {
					if n == 0 || razgovora-n > 40 {
						t.Errorf("popuna ključa %s zadnji je put stigla u razgovoru %d od %d", k, n, razgovora)
					}
				}
				t.Logf("najdulje čekanje: %d razgovora", najdulje)
			})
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
	if z := b.pocetakTrazenja(kljuc); opisTrazenja(z) != opisTrazenja(zapamcenoTrazenje{}) {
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
	for _, zoveA := range []bool{true, false} {
		t.Run(fmt.Sprintf("zove tko traži %v", zoveA), func(t *testing.T) {
			cv := mrezaRupe(t, nil, "cvor-a", "laptop-drugi", "uredsko-a")
			a, d, c := cv[0], cv[1], cv[2]
			d.Accept(odbijaStaro)
			upisiStalno(t, c, rupaNovo1, rupaStaroA, rupaNovo2)
			upisaoPrimatelj(t, d, c, true)
			upisaoPrimatelj(t, a, d, true)
			trajnoTrazi(t, a, najviseTrazenih)
			for range 2 {
				upisaoPrimatelj(t, a, c, zoveA)
			}
			if !imaVerziju(t, a, rupaStaroA.VersionID) {
				t.Error("verzija iz rupe iza 4096 trajno traženih nije stigla")
			}
		})
	}
}
