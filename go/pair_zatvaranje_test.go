package syncnet

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// Druga strana potvrdi pa zatvori vezu: prije slaganja se tada ništa ne
// složi, a nakon njega uparivanje nije završeno. Isto vrijedi kad vezu
// nikad ne zatvori.
func TestDrugaStranaPotvrdiPaOde(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, p := range []struct {
		opis               string
		prije, tijekom     bool
		slaganja, najmanje int
	}{
		{"ode prije slaganja", true, false, 0, 0},
		{"ode dok se slaže", false, true, 1, 0},
		{"ne zatvori vezu", false, false, 1, int(cekanjeZatvaranja / time.Second)},
	} {
		ceka, adresa := cekajUparivanje(t, ctx, newKey(t), Identity{Protocol: "proba", DeviceID: "A"})
		druga, err := Dial(ctx, newKey(t), Identity{Protocol: "proba", DeviceID: "B"}, adresa)
		if err != nil {
			t.Fatal(err)
		}
		prva := <-ceka
		if prva.err != nil {
			t.Fatal(prva.err)
		}
		if err := druga.posaljiPotvrdu(true, nil); err != nil {
			t.Fatal(err)
		}
		if p.prije {
			druga.conn.Close()
		}
		slaganja, pocetak := 0, time.Now()
		ok, _, err := prva.res.FinishNakonDruge(func(json.RawMessage) (any, error) {
			slaganja++
			if p.tijekom {
				druga.conn.Close()
			}
			return "paket", nil
		})
		if ok || err == nil || slaganja != p.slaganja || time.Since(pocetak) < time.Duration(p.najmanje)*time.Second {
			t.Errorf("%s: %v, %v, slaganja %d", p.opis, ok, err, slaganja)
		}
		druga.conn.Close()
	}
}
