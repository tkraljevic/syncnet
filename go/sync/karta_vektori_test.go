package sync

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/tkraljevic/syncnet/go"
)

// Granice iz vektora razgovora u kojima je karta: karta stigne u stupac
// peer_sync.karta, a granica pročitana i ponovno zapisana ostane bajt po bajt
// ista. Granica i pozdrav u kojima je karta polje znanja aplikacije daju iste
// bajtove kao vektori.
func TestKartaIzVektoraGranice(t *testing.T) {
	b, err := os.ReadFile(datotekaVektoraRazgovora)
	if err != nil {
		t.Fatal(err)
	}
	var v vektoriRazgovora
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	karta := `{"otisak":"` + otisakProbneKarte + `","slozena":true,"dijelova":5,"svih":5}`
	for _, c := range []struct{ ime, redak, stupac string }{
		{"bez karte", v.Granica, ""},
		{"složena karta", v.GranicaSKartom, karta},
		{"prazna karta", v.GranicaBezKarte, `{"otisak":""}`},
	} {
		t.Run(c.ime, func(t *testing.T) {
			var e syncnet.Envelope
			if err := json.Unmarshal([]byte(c.redak), &e); err != nil {
				t.Fatal(err)
			}
			var g frontierMsg
			if err := e.Decode(&g); err != nil {
				t.Fatal(err)
			}
			ponovno, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			if string(ponovno) != string(e.Payload) {
				t.Errorf("granica ponovno zapisana:\n  %s\ntreba\n  %s", ponovno, e.Payload)
			}

			s := rubniCvor(t, "laptop-a")
			prijaviProbneUloge(t, s)
			prijaviProbnoPoljeKarte(t, s)
			s.zapamtiZnanje(ctxRub, "admin-1", ishodRazmjene(0, 0, g, s.prednost(), s.poznateUloge(), 0, nil))
			var stupac string
			if err := s.db.QueryRowContext(ctxRub, `SELECT karta FROM peer_sync WHERE node_id = 'admin-1'`).Scan(&stupac); err != nil {
				t.Fatal(err)
			}
			if stupac != c.stupac {
				t.Errorf("peer_sync.karta = %q, treba %q", stupac, c.stupac)
			}
		})
	}

	// novi čvor: karta kao polje znanja aplikacije, a ne polje razmjene,
	// daje iste bajtove granice i pozdrava
	var stara frontierMsg
	var e syncnet.Envelope
	if err := json.Unmarshal([]byte(v.Granica), &e); err != nil {
		t.Fatal(err)
	}
	if err := e.Decode(&stara); err != nil {
		t.Fatal(err)
	}
	granica := stara.Frontier
	novo := func(karta string) syncnet.Znanje {
		return syncnet.Znanje{Mogucnosti: []string{syncnet.OznakaRazmjena}, Uloge: []string{"izdaje", "preuzima"},
			Dodatno: []syncnet.PoljeZnanja{{Ime: "karta", Vrijednost: json.RawMessage(karta)}}}
	}
	for _, c := range []struct{ ime, karta, redak string }{
		{"složena karta", karta, v.GranicaSKartom},
		{"prazna karta", `{"otisak":""}`, v.GranicaBezKarte},
	} {
		got := redakPoruke(t, v.Posiljatelj, kindFrontier, frontierMsg{Frontier: granica, Wants: &Wants{All: true}, Program: "1.0.0", Gradnja: "1.0.0+abc1234", Znanje: novo(c.karta)})
		if got != c.redak {
			t.Errorf("%s, granica novog čvora:\n  %s\ntreba\n  %s", c.ime, got, c.redak)
		}
	}
	pozdrav := novo(karta)
	if b, err := json.Marshal(&pozdrav); err != nil || string(b) != v.ZnanjeSKartom {
		t.Errorf("pozdrav novog čvora: %s (%v), treba %s", b, err, v.ZnanjeSKartom)
	}

	var z syncnet.Znanje
	if err := json.Unmarshal([]byte(v.ZnanjeSKartom), &z); err != nil {
		t.Fatal(err)
	}
	z.Dodatno = syncnet.DodatnaPolja([]byte(v.ZnanjeSKartom)) // karta je polje aplikacije
	if ponovno, err := json.Marshal(&z); err != nil || string(ponovno) != v.ZnanjeSKartom {
		t.Errorf("znanje pozdrava ponovno zapisano: %s (%v), treba %s", ponovno, err, v.ZnanjeSKartom)
	}
}
