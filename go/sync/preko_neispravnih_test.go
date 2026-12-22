package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Ključ sa samim neispravnim verzijama čita se najviše zadani broj krugova,
// a prestaje čim se nađe ispravna.
func TestPrekoNeispravnihStaje(t *testing.T) {
	verzija := func(broj int, sadrzaj string) ledger.Version {
		return ledger.Version{VersionID: oznakaU(0, broj), Entity: "stavke", EntityID: fmt.Sprint("s-", broj),
			NodeID: "racunalo-b", Payload: json.RawMessage(sadrzaj), CreatedAt: vrijemeVektora, SchemaVersion: 1}
	}
	for _, sl := range []struct {
		opis              string
		ispravna, krugova int // redni broj ispravne verzije; 0 kad je nema
	}{
		{"nijedna ispravna", 0, najviseKrugovaPrekoNeispravnih},
		{"ispravna u trećem krugu", 4, 3},
		{"ispravna u zadnjem krugu", najviseKrugovaPrekoNeispravnih + 1, najviseKrugovaPrekoNeispravnih},
	} {
		t.Run(sl.opis, func(t *testing.T) {
			krugova := 0
			citaj := func(context.Context, string, string, string, int) ([]ledger.Version, error) {
				krugova++
				if broj := krugova + 1; broj != sl.ispravna {
					return []ledger.Version{verzija(broj, "nije json")}, nil
				}
				return []ledger.Version{verzija(sl.ispravna, `{}`)}, nil
			}
			delta, err := prekoNeispravnih(context.Background(), []ledger.Version{verzija(1, "nije json")}, 1, citaj)
			if err != nil || krugova != sl.krugova || len(delta) != sl.krugova+1 {
				t.Errorf("%d krugova i %d verzija (%v), želim %d i %d", krugova, len(delta), err, sl.krugova, sl.krugova+1)
			}
		})
	}
	if najviseKrugovaPrekoNeispravnih != 20 {
		t.Errorf("opis vektora kaže najviše 20 krugova, a u kodu je %d", najviseKrugovaPrekoNeispravnih)
	}
}
