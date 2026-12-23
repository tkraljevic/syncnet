package sync

import (
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

const kanalSata = "ocitanja/16/2026"

// satUnaprijed upisuje verziju koju je autor napisao dok mu je sat išao tri
// minute naprijed
func satUnaprijed(t *testing.T, s *Service, zapis string) {
	t.Helper()
	kad := time.Now().Add(3 * time.Minute)
	upisiStalno(t, s, ledger.Version{VersionID: oznakaNa(kad, 1), Entity: entitetProbe, EntityID: zapis, NodeID: s.node.ID,
		Payload: json.RawMessage(`{"a":"prije"}`), CreatedAt: kad.UTC(), Channel: kanalSata})
}

func uKanalSata(t *testing.T, s *Service, upis func(*sql.Tx) (string, error)) string {
	t.Helper()
	var id string
	if err := s.uTransakciji(ctxRub, func(tx *sql.Tx) (err error) {
		id, err = upis(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// Zapis primljen s računala kojem sat ide naprijed: ispravak i brisanje s
// drugog računala vrijede svuda, i na trećem i kod autora, a idući zapis
// istog računala stigne svima.
func TestIspravakZapisaIspredSataVrijediSvuda(t *testing.T) {
	for _, brisanje := range []bool{false, true} {
		cv := clanovi(t, "cvor-x", "laptop-b", "laptop-c")
		x, b, c := cv[0], cv[1], cv[2]
		for _, s := range cv {
			s.SetWantsAll(true)
		}
		satUnaprijed(t, x, "z-1")
		razgovaraj(t, x, b)
		izmjena := uKanalSata(t, b, func(tx *sql.Tx) (string, error) {
			if brisanje {
				return b.rec.ArchiveIn(ctxRub, tx, kanalSata, entitetProbe, "z-1", map[string]string{"a": "obrisano"})
			}
			return b.rec.RecordIn(ctxRub, tx, kanalSata, entitetProbe, "z-1", map[string]string{"a": "ispravak"})
		})
		razgovaraj(t, b, c)
		razgovaraj(t, b, x)
		iduci := uKanalSata(t, b, func(tx *sql.Tx) (string, error) {
			return b.rec.RecordIn(ctxRub, tx, kanalSata, entitetProbe, "z-2", map[string]string{"a": "drugi"})
		})
		razgovaraj(t, b, c)
		razgovaraj(t, b, x)
		for _, s := range cv {
			for zapis, ocekivana := range map[string]string{"z-1": izmjena, "z-2": iduci} {
				v, err := s.rec.Latest(ctxRub, entitetProbe, zapis)
				if err != nil {
					t.Errorf("brisanje %v, %s, %s: %v", brisanje, s.node.ID, zapis, err)
				} else if v.VersionID != ocekivana || v.Archived != (brisanje && zapis == "z-1") {
					t.Errorf("brisanje %v, %s, %s: zadnja je %s, arhivirana %v", brisanje, s.node.ID, zapis, v.VersionID, v.Archived)
				}
			}
		}
	}
}

// Računalo kojem je sat bio naprijed, pa je ispravljen i program ponovno
// pokrenut: zapisi napisani poslije stignu drugom računalu.
func TestZapisNakonIspravljenogSataStigne(t *testing.T) {
	cv := clanovi(t, "laptop-a", "laptop-b")
	a, b := cv[0], cv[1]
	a.SetWantsAll(true)
	b.SetWantsAll(true)
	satUnaprijed(t, a, "z-1")
	razgovaraj(t, a, b)
	novi := uKanalSata(t, a, func(tx *sql.Tx) (string, error) {
		return a.rec.RecordIn(ctxRub, tx, kanalSata, entitetProbe, "z-2", map[string]string{"a": "poslije"})
	})
	ispravak := uKanalSata(t, a, func(tx *sql.Tx) (string, error) {
		return a.rec.RecordIn(ctxRub, tx, kanalSata, entitetProbe, "z-1", map[string]string{"a": "ispravak"})
	})
	razgovaraj(t, a, b)
	for zapis, ocekivana := range map[string]string{"z-1": ispravak, "z-2": novi} {
		if v, err := b.rec.Latest(ctxRub, entitetProbe, zapis); err != nil || v.VersionID != ocekivana {
			t.Errorf("%s: %+v %v", zapis, v, err)
		}
	}
}
