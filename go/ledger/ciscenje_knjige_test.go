package ledger

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Čišćenje briše samo verzije koje razmjena danas ne bi primila; ispravne,
// i one malo ispred sata, ostaju
func TestObrisiNeispravne(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "laptop-a")
	ctx := context.Background()
	sada := time.Now()
	ubaci := func(id, autor string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'stations', ?, ?, '', 0, '{}', ?, 1, '')`, id, id, autor, sada.UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := rec.ObrisiNeispravne(ctx, sada); err != nil || n != 0 {
		t.Fatalf("prazna knjiga: %d %v", n, err)
	}
	dobra := oznakaU(sada.Add(-time.Hour), "000000000001")
	ubaci(dobra, "cvor-a")
	ubaci(oznakaU(sada.Add(NajviseUnaprijed-time.Second), "000000000002"), "cvor-a")
	ubaci("~", "cvor-a")
	ubaci("ffffffff-ffff-7fff-bfff-ffffffffffff", "cvor-a")
	ubaci(oznakaU(sada.Add(-2*time.Hour), "000000000003"), "cvor|a")
	n, err := rec.ObrisiNeispravne(ctx, sada)
	if err != nil || n != 3 {
		t.Fatalf("obrisano %d, %v; očekivano 3", n, err)
	}
	if n := brojVerzija(t, db); n != 2 {
		t.Errorf("u knjizi %d verzija, očekivano 2", n)
	}
	if ostalo, _, err := rec.NeispravneUKnjizi(ctx, sada, 0); err != nil || ostalo != 0 {
		t.Errorf("nakon čišćenja neispravnih %d, %v", ostalo, err)
	}
	if v, err := rec.Latest(ctx, "stations", dobra); err != nil || v == nil {
		t.Errorf("ispravna verzija je obrisana: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.ObrisiNeispravne(ctx, sada); err == nil {
		t.Error("zatvorena baza mora javiti grešku")
	}
}

// Kad brisanje ne prođe, knjiga ostaje kakva je bila
func TestObrisiNeispravneKadBrisanjeNeProde(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "laptop-a")
	if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
		VALUES ('~', 'stations', 's1', 'cvor-a', '', 0, '{}', ?, 1, '')`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER bez_brisanja BEFORE DELETE ON record_versions BEGIN SELECT RAISE(ABORT, 'zabranjeno'); END`); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.ObrisiNeispravne(context.Background(), time.Now()); err == nil || n != 0 {
		t.Fatalf("obrisano %d, %v; očekivana greška", n, err)
	}
	if n := brojVerzija(t, db); n != 1 {
		t.Errorf("u knjizi %d verzija, očekivano 1", n)
	}
}

// Čišćenje neispravnih briše verzije iz krive godine, a ne one koje samo
// čekaju svoje vrijeme: ispravak napisan iza takve ostaje i vrijedi.
func TestCiscenjeNeDiraIspravakIspredSata(t *testing.T) {
	ctx := context.Background()
	r := New(openTestDB(t), "laptop-a")
	uSat(t, r.db, "laptop-a", kanalSata, "z", time.Now().Add(2*time.Hour))
	uSat(t, r.db, "laptop-a", kanalSata, "drugi", time.Now().Add(25*time.Hour))
	ispravak := pisiSat(t, r, kanalSata, "z", "ispravak")
	if n, _, err := r.NeispravneUKnjizi(ctx, time.Now(), 0); n != 1 || err != nil {
		t.Errorf("neispravnih %d, %v", n, err)
	}
	if n, err := r.ObrisiNeispravne(ctx, time.Now()); n != 1 || err != nil {
		t.Errorf("obrisano %d, %v", n, err)
	}
	if z := zadnjaSat(t, r, "z"); z != ispravak {
		t.Errorf("zadnja je %s, a ne ispravak %s", z, ispravak)
	}
}

// Kad sat ovog računala kasni, uredne verzije drugih i vlastite izgledaju kao
// da su iz budućnosti: čišćenje tada ne briše ništa. Verzije iz krive godine
// s jednog računala i dalje se brišu.
func TestCiscenjeUzSatKojiKasni(t *testing.T) {
	ctx := context.Background()
	r := New(openTestDB(t), "laptop-a")
	uSat(t, r.db, "laptop-a", kanalSata, "z1", time.Now().Add(-2*time.Hour))
	uSat(t, r.db, "laptop-b", kanalSata, "z2", time.Now().Add(-time.Hour))
	uSat(t, r.db, "laptop-b", kanalSata, "z3", time.Now().AddDate(1, 0, 0))
	if n, err := r.ObrisiNeispravne(ctx, time.Now().AddDate(0, -3, 0)); n != 0 || !errors.Is(err, ErrSatKasni) {
		t.Errorf("uz sat koji kasni obrisano %d, %v", n, err)
	}
	if n := brojVerzija(t, r.db); n != 3 {
		t.Errorf("u knjizi %d verzija, očekivano 3", n)
	}
	if n, err := r.ObrisiNeispravne(ctx, time.Now()); n != 1 || err != nil {
		t.Errorf("uz točan sat obrisano %d, %v", n, err)
	}
}
