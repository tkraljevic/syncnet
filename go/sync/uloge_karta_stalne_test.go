package sync

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go"
)

// Testovi u ovoj datoteci zamrzavaju uloge i kartu u znanju granice. Ništa od
// ovoga ne ide u vektori-*.json.

// otisakProbneKarte je izmišljen otisak karte od 64 heksadekadna znaka
var otisakProbneKarte = strings.Repeat("ab", 32)

// prijaviProbnoPoljeKarte prijavi polje znanja karta, kao aplikacija koja
// nosi kartu, da čvor pamti tuđu kartu u peer_sync.karta. Ovo računalo kartu javlja
// kad je moja zadana (*moja, JSON kakav daje prijenos karte), a bez nje
// ne javlja ništa.
func prijaviProbnoPoljeKarte(t *testing.T, s *Service, moja ...*string) {
	t.Helper()
	type znanjeKarte struct {
		Otisak   string `json:"otisak"`
		Slozena  bool   `json:"slozena,omitempty"`
		Dijelova int    `json:"dijelova,omitempty"`
		Svih     int    `json:"svih,omitempty"`
	}
	ocisti := func(v json.RawMessage) (json.RawMessage, error) {
		var k *znanjeKarte
		if err := json.Unmarshal(v, &k); err != nil && !errors.As(err, new(*json.UnmarshalTypeError)) {
			return nil, err
		}
		if k == nil || k.Otisak != "" && (len(k.Otisak) != 64 || strings.Trim(k.Otisak, "0123456789abcdef") != "") {
			return nil, nil
		}
		svih := min(max(k.Svih, 0), 4096)
		return json.Marshal(znanjeKarte{Otisak: k.Otisak, Slozena: k.Slozena && k.Otisak != "", Dijelova: min(max(k.Dijelova, 0), svih), Svih: svih})
	}
	daj := func() json.RawMessage {
		if len(moja) == 0 || *moja[0] == "" {
			return nil
		}
		return json.RawMessage(*moja[0])
	}
	if err := s.PrijaviPoljeZnanja(PrijavaPoljaZnanja{Ime: "karta", Daj: daj, Ocisti: ocisti}); err != nil {
		t.Fatal(err)
	}
}

// Uloge su u ovim testovima doslovni nizovi "izdaje" i "preuzima", jer to ide
// žicom i u bazu.

// postaviProbneUloge postavi uloge čvora kao na stranici Postavke; jedino
// mjesto u ovim testovima koje zna kako se uloge zadaju
func postaviProbneUloge(t *testing.T, s *Service, izdaje, preuzima bool) {
	t.Helper()
	var uloge []string
	for oznaka, da := range map[string]bool{"izdaje": izdaje, "preuzima": preuzima} {
		if da {
			uloge = append(uloge, oznaka)
		}
	}
	if err := s.PostaviUloge(ctxRub, uloge); err != nil {
		t.Fatal(err)
	}
}

// Zaključava bajtove granice i znanja u pozdravu WEB synca kako rastu:
// bez uloga, s obje uloge (poredane: izdaje, preuzima), s poljem karta bez
// karte ({"otisak":""}) i sa složenom kartom. Polje uloge ide iza
// mogucnosti, a karta iza uloga. Mogućnosti su zadane, da test gleda samo
// uloge i kartu.
func TestUlogeIKartaUZnanjuStalne(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	s.ZadajMogucnosti(syncnet.OznakaRazmjena)
	s.PostaviProgram("0.0.75-alfa", "0.0.75-alfa (fa8d5139)")
	r := &razgovorSCvorom{s: s, myWants: Wants{All: true}}
	const granica = `{"frontier":{},"wants":{"all":true},"program":"0.0.75-alfa","gradnja":"0.0.75-alfa (fa8d5139)",`
	provjeri := func(ime, znanje string) {
		t.Helper()
		e, err := syncnet.NewEnvelope(kindFrontier, r.mojaGranica(map[string]string{}, s.mojeZnanje(ctxRub)))
		if err != nil {
			t.Fatal(err)
		}
		if g, treba := string(e.Payload), granica+znanje[1:]; g != treba {
			t.Errorf("%s, granica:\n  %s\ntreba\n  %s", ime, g, treba)
		}
		pozdrav, err := json.Marshal(s.znanjeZaPozdrav())
		if err != nil {
			t.Fatal(err)
		}
		if string(pozdrav) != znanje {
			t.Errorf("%s, znanje u pozdravu:\n  %s\ntreba\n  %s", ime, pozdrav, znanje)
		}
	}

	provjeri("bez uloga", `{"mogucnosti":["razmjena/1"]}`)
	postaviProbneUloge(t, s, true, true)
	provjeri("obje uloge", `{"mogucnosti":["razmjena/1"],"uloge":["izdaje","preuzima"]}`)
	moja := `{"otisak":""}`
	prijaviProbnoPoljeKarte(t, s, &moja)
	provjeri("polje karta bez karte", `{"mogucnosti":["razmjena/1"],"uloge":["izdaje","preuzima"],"karta":{"otisak":""}}`)
	moja = `{"otisak":"` + otisakProbneKarte + `","slozena":true,"dijelova":3,"svih":5}`
	provjeri("polje karta sa složenom kartom", `{"mogucnosti":["razmjena/1"],"uloge":["izdaje","preuzima"],"karta":{"otisak":"`+
		otisakProbneKarte+`","slozena":true,"dijelova":3,"svih":5}}`)
}

// Zaključava retke uloge_cvora nakon PostaviUloge: uvijek oba ključa, s
// tekstom '1' ili '0', i druga promjena prepiše oba
func TestUlogeCvoraURetcimaStalne(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	retci := func() []string {
		t.Helper()
		rows, err := s.db.Query(`SELECT kljuc, vrijednost, typeof(vrijednost) FROM uloge_cvora ORDER BY kljuc`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var k, v, tip string
			if err := rows.Scan(&k, &v, &tip); err != nil {
				t.Fatal(err)
			}
			out = append(out, k+"|"+v+"|"+tip)
		}
		return out
	}
	if r := retci(); r != nil {
		t.Fatalf("prije PostaviUloge: %q", r)
	}
	for _, x := range []struct {
		izdaje, preuzima bool
		treba            []string
	}{
		{false, true, []string{"izdaje|0|text", "preuzima|1|text"}},
		{true, false, []string{"izdaje|1|text", "preuzima|0|text"}},
		{false, false, []string{"izdaje|0|text", "preuzima|0|text"}},
	} {
		postaviProbneUloge(t, s, x.izdaje, x.preuzima)
		if r := retci(); !slices.Equal(r, x.treba) {
			t.Errorf("izdaje=%v preuzima=%v: %q, treba %q", x.izdaje, x.preuzima, r, x.treba)
		}
	}
}

// stupciUlogaIKarte su sirovi stupci uloge i karta u peer_sync za čvor
func stupciUlogaIKarte(t *testing.T, s *Service, cvor string) string {
	t.Helper()
	var uloge, karta string
	if err := s.db.QueryRow(`SELECT uloge, karta FROM peer_sync WHERE node_id = ?`, cvor).Scan(&uloge, &karta); err != nil {
		t.Fatal(err)
	}
	return uloge + " | " + karta
}

// Zaključava sirove stupce peer_sync.uloge i peer_sync.karta: JSON kakav
// je stigao, očišćen, a prazno je prazan tekst. Brisanje zapisa računala
// (obrisiZapisCvora) briše uloge, a kartu ostavlja. Što uloge znače i da
// nestanu nakon brisanja već drži TestZapamceneUlogeDrugogCvora, a bajtove
// stupca karta TestKartaUStupcuRazmjene. Ovaj test dodaje sirov stupac
// uloge, ograđen broj dijelova, kriv otisak i to da karta ostaje nakon
// obrisiZapisCvora.
func TestUlogeIKartaDrugogCvoraUStupcima(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	prijaviProbnoPoljeKarte(t, s)
	javi := func(uloge []string, karta string) {
		t.Helper()
		z := syncnet.Znanje{Uloge: uloge, Dodatno: []syncnet.PoljeZnanja{{Ime: "karta", Vrijednost: json.RawMessage(karta)}}}
		zica, err := json.Marshal(z) // kartu nosi polje znanja, kao na žici
		if err != nil {
			t.Fatal(err)
		}
		s.zapamtiZnanje(ctxRub, "laptop-a", syncOutcome{program: "0.0.75-alfa", znanje: z, dodatno: syncnet.DodatnaPolja(zica)})
	}
	javi([]string{"preuzima", "nepoznata", "izdaje"}, `{"otisak":"`+otisakProbneKarte+`","slozena":true,"dijelova":7,"svih":5}`)
	if g, treba := stupciUlogaIKarte(t, s, "laptop-a"),
		`["izdaje","preuzima"] | {"otisak":"`+otisakProbneKarte+`","slozena":true,"dijelova":5,"svih":5}`; g != treba {
		t.Errorf("uloge i karta:\n  %s\ntreba\n  %s", g, treba)
	}
	javi(nil, `{"otisak":""}`)
	if g, treba := stupciUlogaIKarte(t, s, "laptop-a"), ` | {"otisak":""}`; g != treba {
		t.Errorf("bez uloga, bez karte: %q, treba %q", g, treba)
	}
	javi([]string{"izdaje"}, `{"otisak":"kriv"}`)
	if g, treba := stupciUlogaIKarte(t, s, "laptop-a"), `["izdaje"] | `; g != treba {
		t.Errorf("kriv otisak: %q, treba %q", g, treba)
	}
	javi([]string{"izdaje"}, `{"otisak":"`+otisakProbneKarte+`"}`)

	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := obrisiZapisCvora(ctxRub, tx, "laptop-a"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if g, treba := stupciUlogaIKarte(t, s, "laptop-a"), ` | {"otisak":"`+otisakProbneKarte+`"}`; g != treba {
		t.Errorf("nakon brisanja zapisa računala: %q, treba %q", g, treba)
	}
}

// Zaključava da kriv tip polja uloge u tuđoj granici sruši razgovor
// odmah, za obje uloge (čvor nakon nje ne pošalje ništa i ne upiše ništa u
// knjigu), a ostatak granice ipak ide u bilješku: granica koju razgovor
// vrati i ono što se zapamti o drugom čvoru (peer_sync). Tekst greške nije
// zaključan. Kriv tip polja karta razgovor više ne ruši
// (TestKrivTipKarteNeRusiGranicu).
func TestKrivTipUlogaRusiGranicu(t *testing.T) {
	for _, x := range []struct {
		ime, payload, granica, stupci string
	}{
		{"uloge", `{"frontier":{},"wants":{"all":true},"program":"0.0.75-alfa","mogucnosti":["razmjena/1","rupe/1"],"uloge":"x","karta":{"otisak":""}}`,
			`granica {"frontier":{},"wants":{"all":true},"program":"0.0.75-alfa","mogucnosti":["razmjena/1","rupe/1"],"karta":{"otisak":""}}`,
			`["razmjena/1","rupe/1"] |  | {"otisak":""}`},
	} {
		a, b := cistiPar(t)
		prijaviProbnoPoljeKarte(t, b)
		losa := syncnet.Envelope{Kind: kindFrontier, Payload: json.RawMessage(x.payload)}
		for _, pozivatelj := range []bool{true, false} {
			samoV1(t, b)
			b.SetSpremiste(nil)
			potezi := []potez{saljeSirovo("granica s krivim tipom", losa), cita(krajVeze)}
			if pozivatelj {
				potezi = append([]potez{cita(granicaV1)}, potezi...)
			}
			dobiveno := snimiTijek(t, b, a, razgovor{pozivatelj: pozivatelj, potezi: potezi})
			var ocekivano []string
			for _, p := range potezi {
				ocekivano = append(ocekivano, p.ocekuje)
			}
			ocekivano = append(ocekivano, "ishod applied=0 sent=0 err=(greška)", x.granica, obicno, "knjiga v1")
			const ishod = "ishod applied=0 sent=0 err="
			if i := len(potezi); len(dobiveno) > i && strings.HasPrefix(dobiveno[i], ishod) &&
				dobiveno[i] != ishod+"nil" && !strings.HasPrefix(dobiveno[i], ishod+"kraj veze") {
				dobiveno[i] = ocekivano[i]
			}
			if !slices.Equal(dobiveno, ocekivano) {
				t.Errorf("%s, %s: zapis razgovora se razlikuje (- očekivano, + dobiveno)\n%s", x.ime, uloga(pozivatelj), razlikaZapisa(ocekivano, dobiveno))
			}
		}

		// bilješka: granica dekodirana kao u razgovoru (ocekujDo), pa
		// ishod i znanje kao nakon razgovora koji je pukao
		var f frontierMsg
		err := losa.Decode(&f)
		if err == nil {
			t.Fatalf("%s: granica se dekodirala bez greške", x.ime)
		}
		b.zapamtiZnanje(ctxRub, "cvor-a", ishodRazmjene(0, 0, f, b.prednost(), b.poznateUloge(), 0, err))
		var mogucnosti string
		if err := b.db.QueryRow(`SELECT mogucnosti FROM peer_sync WHERE node_id = 'cvor-a'`).Scan(&mogucnosti); err != nil {
			t.Fatal(err)
		}
		if g := mogucnosti + " | " + stupciUlogaIKarte(t, b, "cvor-a"); g != x.stupci {
			t.Errorf("%s, bilješka: %s, treba %s", x.ime, g, x.stupci)
		}
	}
}

// Karta je polje znanja aplikacije, a ne polje razmjene, pa kriv tip
// ("karta":"x") ne ruši razgovor: pokvarena karta druge strane ne smije
// prekinuti razmjenu. U peer_sync.karta ide karta s praznim otiskom.
func TestKrivTipKarteNeRusiGranicu(t *testing.T) {
	_, b := cistiPar(t)
	prijaviProbnoPoljeKarte(t, b)
	losa := syncnet.Envelope{Kind: kindFrontier, Payload: json.RawMessage(
		`{"frontier":{},"wants":{"all":true},"program":"0.0.75-alfa","mogucnosti":["razmjena/1"],"uloge":["preuzima"],"karta":"x"}`)}
	var f frontierMsg
	if err := losa.Decode(&f); err != nil {
		t.Fatalf("granica s kartom krivog tipa: %v", err)
	}
	b.zapamtiZnanje(ctxRub, "cvor-a", ishodRazmjene(0, 0, f, b.prednost(), b.poznateUloge(), 0, nil))
	var mogucnosti string
	if err := b.db.QueryRow(`SELECT mogucnosti FROM peer_sync WHERE node_id = 'cvor-a'`).Scan(&mogucnosti); err != nil {
		t.Fatal(err)
	}
	if g, treba := mogucnosti+" | "+stupciUlogaIKarte(t, b, "cvor-a"), `["razmjena/1"] | ["preuzima"] | {"otisak":""}`; g != treba {
		t.Errorf("bilješka: %s, treba %s", g, treba)
	}
}

// Isto kao TestKrivTipKarteNeRusiGranicu, ali cijelim razgovorom, za obje
// uloge: druga strana pošalje granicu s "karta":"x", a delta, želje, sadržaj i
// kraj idu kao u pravilnom razgovoru.
func TestKrivTipKarteRazgovorIdeDoKraja(t *testing.T) {
	a, b := cistiPar(t)
	prijaviProbnoPoljeKarte(t, b)
	losa := syncnet.Envelope{Kind: kindFrontier, Payload: json.RawMessage(
		`{"frontier":{},"wants":{"all":true},"program":"0.0.38-alfa","karta":"x"}`)}
	for _, pozivatelj := range []bool{true, false} {
		samoV1(t, b)
		b.SetSpremiste(nil)
		potezi := zamijeni(tokPozivatelja(), 1, saljeSirovo("granica s kartom krivog tipa", losa))
		if !pozivatelj {
			potezi = zamijeni(tokPozvanog(), 0, saljeSirovo("granica s kartom krivog tipa", losa))
		}
		potezi = append(potezi, cita(krajVeze))
		dobiveno := snimiTijek(t, b, a, razgovor{pozivatelj: pozivatelj, potezi: potezi})
		var ocekivano []string
		for _, p := range potezi {
			ocekivano = append(ocekivano, p.ocekuje)
		}
		// granica druge strane kakvu exchange vrati: karta ostaje u
		// dodatnim poljima, a čisti je tek bilješka
		ocekivano = append(ocekivano, "ishod applied=1 sent=1 err=nil",
			`granica {"frontier":{"laptop-a|ocitanja/16/2026":"`+tijekV1+`"},"wants":{"all":true},"program":"0.0.38-alfa","karta":"x"}`,
			obicno, "knjiga v1 d1")
		if !slices.Equal(dobiveno, ocekivano) {
			t.Errorf("%s: zapis razgovora se razlikuje (- očekivano, + dobiveno)\n%s", uloga(pozivatelj), razlikaZapisa(ocekivano, dobiveno))
		}
	}
}
