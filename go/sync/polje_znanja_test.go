package sync

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go"
)

// probnoPolje je polje znanja koje daje v, a čisti tako da odbije "krivo"
// (greška) i "prazno" (bez polja); ostalo ostane
func probnoPolje(ime string, v string) PrijavaPoljaZnanja {
	return PrijavaPoljaZnanja{Ime: ime,
		Daj: func() json.RawMessage {
			if v == "" {
				return nil
			}
			return json.RawMessage(v)
		},
		Ocisti: func(r json.RawMessage) (json.RawMessage, error) {
			switch string(r) {
			case `"krivo"`:
				return nil, errors.New("probna greška")
			case `"prazno"`:
				return json.RawMessage(`null`), nil
			}
			return r, nil
		}}
}

// Prijava polja znanja: ime po pravilu razmjene, bez ključeva granice,
// s Daj i Ocisti, jednom po imenu i najviše osam polja
func TestPrijaviPoljeZnanja(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	for _, p := range []PrijavaPoljaZnanja{
		probnoPolje("", "1"), probnoPolje("Stanje", "1"), probnoPolje("uloge", "1"), probnoPolje("wants", "1"), probnoPolje("Program", "1"),
		{Ime: "bez-daj", Ocisti: probnoPolje("x", "").Ocisti}, {Ime: "bez-ocisti", Daj: probnoPolje("x", "1").Daj},
	} {
		if err := s.PrijaviPoljeZnanja(p); !errors.Is(err, syncnet.ErrNeispravnoPolje) {
			t.Errorf("%q: %v", p.Ime, err)
		}
	}
	if err := s.PrijaviPoljeZnanja(probnoPolje("stanje", "1")); err != nil {
		t.Fatal(err)
	}
	if err := s.PrijaviPoljeZnanja(probnoPolje("stanje", "2")); !errors.Is(err, ErrPoljePrijavljeno) {
		t.Errorf("isto ime: %v", err)
	}
	for i := range najvisePoljaZnanja - 1 {
		if err := s.PrijaviPoljeZnanja(probnoPolje(fmt.Sprintf("polje-%d", i), "")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PrijaviPoljeZnanja(probnoPolje("deveto", "1")); !errors.Is(err, syncnet.ErrNeispravnoPolje) {
		t.Errorf("deveto polje: %v", err)
	}
	if n := len(s.poljaZnanja()); n != najvisePoljaZnanja {
		t.Errorf("prijavljeno %d polja", n)
	}

	zatvoren := rubniCvor(t, "laptop-a")
	if err := zatvoren.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zatvoren.PrijaviPoljeZnanja(probnoPolje("stanje", "1")); err == nil || len(zatvoren.poljaZnanja()) != 0 {
		t.Errorf("prijava uz zatvorenu bazu: %v", err)
	}
}

// Polja ovog računala idu u granicu i u pozdrav redom prijave, očišćena;
// polje bez vrijednosti, s neispravnim JSON-om, odbačeno ili s greškom
// čišćenja izostaje, a greška ide u dnevnik
func TestMojaPoljaZnanja(t *testing.T) {
	var dnevnik bytes.Buffer
	stari := log.Writer()
	log.SetOutput(&dnevnik)
	t.Cleanup(func() { log.SetOutput(stari) })
	s := rubniCvor(t, "cvor-a")
	s.ZadajMogucnosti(syncnet.OznakaRazmjena)
	for _, p := range []PrijavaPoljaZnanja{
		probnoPolje("drugo", `{"a":1}`), probnoPolje("nema", ""), probnoPolje("neispravno", `{`),
		probnoPolje("odbaceno", `"prazno"`), probnoPolje("greska", `"krivo"`), probnoPolje("prvo", `2`),
	} {
		if err := s.PrijaviPoljeZnanja(p); err != nil {
			t.Fatal(err)
		}
	}
	treba := `{"mogucnosti":["razmjena/1"],"drugo":{"a":1},"prvo":2}`
	if b, err := json.Marshal(s.mojeZnanje(ctxRub)); err != nil || string(b) != treba {
		t.Errorf("granica: %s (%v), treba %s", b, err, treba)
	}
	if b, err := json.Marshal(s.znanjeZaPozdrav()); err != nil || string(b) != treba {
		t.Errorf("pozdrav: %s (%v), treba %s", b, err, treba)
	}
	if !strings.Contains(dnevnik.String(), "polje znanja greska je odbačeno: probna greška") {
		t.Errorf("dnevnik: %s", dnevnik.String())
	}
}

// Od polja druge strane ostaju samo prijavljena, očišćena, redom prijave;
// za isto ime vrijedi prvo. U peer_sync ide samo polje s istoimenim
// stupcem, a stanje razmjene ga nosi pod istim ključem, iza svih ostalih.
func TestTudjaPoljaZnanja(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	prijaviProbnoPoljeKarte(t, s)
	if err := s.PrijaviPoljeZnanja(probnoPolje("stanje", "")); err != nil {
		t.Fatal(err)
	}
	stiglo := []syncnet.PoljeZnanja{
		{Ime: "nepoznato", Vrijednost: json.RawMessage(`1`)},
		{Ime: "stanje", Vrijednost: json.RawMessage(`"krivo"`)},
		{Ime: "karta", Vrijednost: json.RawMessage(`{"otisak":""}`)},
		{Ime: "karta", Vrijednost: json.RawMessage(`{"otisak":"kriv"}`)},
	}
	if got := s.ocisceniDodatni(stiglo); len(got) != 1 || got[0].Ime != "karta" || string(got[0].Vrijednost) != `{"otisak":""}` {
		t.Errorf("očišćeno: %+v", got)
	}
	s.zapamtiZnanje(ctxRub, "laptop-a", syncOutcome{program: "0.0.85-alfa", dodatno: stiglo})
	stanja, err := s.syncStates(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	st := stanja["laptop-a"]
	if len(st.Dodatno) != 1 || st.Dodatno[0].Ime != "karta" {
		t.Fatalf("stanje: %+v", st.Dodatno)
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(b), `,"karta":{"otisak":""}}`) {
		t.Errorf("stanje za stranicu: %s", b)
	}

	// polje bez stupca ne ide u peer_sync, pa ni u stanje
	bez := rubniCvor(t, "laptop-a")
	if err := bez.PrijaviPoljeZnanja(probnoPolje("stanje", "")); err != nil {
		t.Fatal(err)
	}
	bez.zapamtiZnanje(ctxRub, "cvor-a", syncOutcome{program: "0.0.85-alfa", dodatno: []syncnet.PoljeZnanja{{Ime: "stanje", Vrijednost: json.RawMessage(`1`)}}})
	if stanja, err := bez.syncStates(ctxRub); err != nil || stanja["cvor-a"].Dodatno != nil {
		t.Errorf("polje bez stupca: %+v (%v)", stanja["cvor-a"].Dodatno, err)
	}
}

// Granica: null ne mijenja ništa, ključevi granice ne idu u dodatna polja,
// a ostali ključevi idu, poredani po imenu
func TestGranicaSDodatnimPoljima(t *testing.T) {
	g := frontierMsg{Program: "0.0.85-alfa", tailscale: []string{"100.64.0.1"}}
	if err := json.Unmarshal([]byte(`null`), &g); err != nil || g.Program != "0.0.85-alfa" || len(g.tailscale) != 1 {
		t.Errorf("null: %+v (%v)", g, err)
	}
	if err := json.Unmarshal([]byte(`{"frontier":{},"wants":{"all":true},"program":"x","gradnja":"y","uloge":["izdaje"],"zadnje":1,"karta":{"otisak":""}}`), &g); err != nil {
		t.Fatal(err)
	}
	var imena []string
	for _, p := range g.Dodatno {
		imena = append(imena, p.Ime)
	}
	if strings.Join(imena, ",") != "karta,zadnje" || len(g.tailscale) != 1 {
		t.Errorf("dodatna polja granice: %v, tailscale %v", imena, g.tailscale)
	}
	if b, err := json.Marshal(frontierMsg{Wants: &Wants{Rules: json.RawMessage(`{`)}}); err == nil {
		t.Errorf("granica s neispravnim pravilima: %s", b)
	}
}
