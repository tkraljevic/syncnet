package sync

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go"
)

// Granica nosi uloge ovog računala, samo za prikaz. Dok ih nema, granica je
// ista kao prije, a čvor 0.0.38 čita i granicu s ulogama.
func TestMojeZnanjeNosiUloge(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	if z := s.mojeZnanje(ctxRub); z.Uloge != nil {
		t.Fatalf("prije učitavanja uloga: %+v", z)
	}
	if err := s.PostaviUloge(ctxRub, []string{"preuzima"}); err != nil {
		t.Fatal(err)
	}
	z := s.mojeZnanje(ctxRub)
	if !slices.Equal(z.Uloge, []string{"preuzima"}) {
		t.Fatalf("uloge u znanju: %+v", z)
	}
	r := &razgovorSCvorom{s: s, myWants: Wants{All: true}}
	e, err := syncnet.NewEnvelope(kindFrontier, r.mojaGranica(map[string]string{}, z))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(e.Payload), `,"uloge":["preuzima"]}`) {
		t.Errorf("granica na žici: %s", e.Payload)
	}
	var stara granica0038
	if err := json.Unmarshal(e.Payload, &stara); err != nil {
		t.Errorf("0.0.38 ne pročita granicu s ulogama: %v", err)
	}
}

// Uloge drugog čvora pamte se uz stanje razmjene, očišćene, i stoje na
// ploči. Program koji ih ne javlja briše zapamćene, a brisanje zapisa
// računala briše i njih.
func TestZapamceneUlogeDrugogCvora(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	uloge := func() []string {
		t.Helper()
		states, err := s.syncStates(ctxRub)
		if err != nil {
			t.Fatal(err)
		}
		return states["laptop-a"].Uloge
	}
	javi := func(z syncnet.Znanje) {
		s.zapamtiZnanje(ctxRub, "laptop-a", syncOutcome{program: "0.0.47-alfa", znanje: z})
	}
	javi(syncnet.Znanje{Uloge: []string{"preuzima", "nepoznata", "izdaje"}})
	if u := uloge(); !slices.Equal(u, []string{"izdaje", "preuzima"}) {
		t.Fatalf("zapamćeno: %q", u)
	}
	ploca, err := json.Marshal(PeerStatus{State: SyncState{Uloge: uloge()}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ploca), `"uloge":["izdaje","preuzima"]`) {
		t.Errorf("ploča: %s", ploca)
	}

	javi(syncnet.Znanje{})
	if u := uloge(); u != nil {
		t.Errorf("program koji ih ne javlja: %q", u)
	}

	javi(syncnet.Znanje{Uloge: []string{"izdaje"}})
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
	if u := uloge(); u != nil {
		t.Errorf("nakon brisanja zapisa računala: %q", u)
	}
}
