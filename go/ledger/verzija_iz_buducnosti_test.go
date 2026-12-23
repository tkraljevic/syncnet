package ledger

import (
	"context"
	"testing"
	"time"
)

// obrisiNeispravne je ObrisiNeispravne kojem test gleda samo broj obrisanih
func obrisiNeispravne(r *Recorder, ctx context.Context, sada time.Time, satJeTocan bool) (int, error) {
	obrisane, err := r.ObrisiNeispravne(ctx, sada, satJeTocan)
	return len(obrisane), err
}

// uVremenu upiše verziju zapisa iz vremena oznake, a nastala je prije 200
// dana, pa je sažimanje smije obrisati
func uVremenu(t *testing.T, r *Recorder, autor, zapis, sadrzaj string, brisanje bool, kad time.Time) string {
	t.Helper()
	id := oznakaU(kad, "000000000001")
	if _, err := r.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, archived, payload, created_at, channel)
		VALUES (?, 'proba', ?, ?, ?, ?, ?, ?)`, id, zapis, autor, brisanje, sadrzaj, time.Now().AddDate(0, 0, -200).UTC(), kanalSata); err != nil {
		t.Fatal(err)
	}
	return id
}

// Brisanje vraća obrisane verzije sa sadržajem, da se zapisi po njima obnove
func TestObrisiNeispravneVracaObrisane(t *testing.T) {
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	uVremenu(t, r, "laptop-b", "z", `{"a":"1"}`, false, sada.Add(-time.Hour))
	prva := uVremenu(t, r, "laptop-b", "z", `{"a":"2"}`, false, sada.Add(48*time.Hour))
	druga := uVremenu(t, r, "laptop-b", "z", `{"a":"3"}`, true, sada.Add(72*time.Hour))
	o, err := r.ObrisiNeispravne(t.Context(), sada, true)
	if err != nil || len(o) != 2 {
		t.Fatalf("obrisano %d, %v", len(o), err)
	}
	if o[0].VersionID != prva || o[1].VersionID != druga || o[1].EntityID != "z" || !o[1].Archived || string(o[1].Payload) != `{"a":"3"}` {
		t.Errorf("obrisane %+v", o)
	}
	if o, err := r.ObrisiNeispravne(t.Context(), sada, true); err != nil || len(o) != 0 {
		t.Errorf("drugi put obrisano %d, %v", len(o), err)
	}
}
