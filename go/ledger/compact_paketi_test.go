package ledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"
)

// stareVerzije upiše n verzija istog zapisa, sve starije od roka sažimanja
func stareVerzije(t *testing.T, rec *Recorder, db *sql.DB, id string, n int) []string {
	t.Helper()
	var out []string
	for i := range n {
		v, err := rec.Record(context.Background(), db, "stations", id, probni{"Postaja A", i})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if _, err := db.Exec(`UPDATE record_versions SET created_at = ?`, time.Now().AddDate(0, 0, -200).UTC()); err != nil {
		t.Fatal(err)
	}
	return out
}

// verzijeU su oznake verzija zapisa koje su ostale u knjizi
func verzijeU(t *testing.T, rec *Recorder, id string) []string {
	t.Helper()
	povijest, err := rec.History(context.Background(), "stations", id)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range povijest {
		out = append(out, v.VersionID)
	}
	slices.Sort(out)
	return out
}

// walBaza je knjiga u načinu u kojem čitanje ne zaustavlja upis
func walBaza(t *testing.T) *sql.DB {
	t.Helper()
	db := openTestDB(t)
	if _, err := db.Exec(`PRAGMA journal_mode = WAL`); err != nil {
		t.Fatal(err)
	}
	return db
}

func rokSazimanja() time.Time { return time.Now().AddDate(0, 0, -90) }

// Popis se slaže u transakciji pozivatelja, a brisanje ide u više paketa i
// ostavi samo zadnju verziju.
func TestSazimanjeUPaketima(t *testing.T) {
	db := walBaza(t)
	rec, ctx := New(db, "ured"), context.Background()
	v := stareVerzije(t, rec, db, "st-1", 6)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := rec.PopisSazimljivih(ctx, tx, rokSazimanja(), nil)
	if err != nil || len(ids) != 5 {
		t.Fatalf("popis: %d %v", len(ids), err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.obrisiVerzijeUPaketima(ctx, ids, 2, time.Millisecond); err != nil || n != 5 {
		t.Fatalf("obrisano %d, %v", n, err)
	}
	if got := verzijeU(t, rec, "st-1"); !slices.Equal(got, v[5:]) {
		t.Errorf("ostalo je %v, treba %v", got, v[5:])
	}
	if n, err := rec.ObrisiVerzijeUPaketima(ctx, nil); err != nil || n != 0 {
		t.Errorf("prazan popis: %d %v", n, err)
	}
}

// Dok sažimanje traje, drugi upis dobije bazu između dva paketa. U jednoj
// dugoj transakciji dobio bi je tek na kraju.
func TestUpisUzSazimanje(t *testing.T) {
	db := walBaza(t)
	rec, ctx := New(db, "ured"), context.Background()
	stareVerzije(t, rec, db, "st-1", 4)
	ids, err := rec.PopisSazimljivih(ctx, db, rokSazimanja(), nil)
	if err != nil || len(ids) != 3 {
		t.Fatalf("popis: %d %v", len(ids), err)
	}
	prekid, prekini := context.WithCancel(ctx)
	defer prekini()
	var obrisano int64
	gotovo := make(chan error, 1)
	go func() {
		var err error
		obrisano, err = rec.obrisiVerzijeUPaketima(prekid, ids, 1, time.Minute)
		gotovo <- err
	}()
	for kraj := time.Now().Add(20 * time.Second); len(verzijeU(t, rec, "st-1")) == 4; time.Sleep(time.Millisecond) {
		if time.Now().After(kraj) {
			t.Fatal("prvi paket nije obrisan")
		}
	}
	if _, err := rec.Record(ctx, db, "stations", "st-2", probni{"Postaja B", 1}); err != nil {
		t.Errorf("upis između paketa: %v", err)
	}
	// prekid u predahu: obrisano je točno ono što je i javljeno
	prekini()
	if err := <-gotovo; !errors.Is(err, context.Canceled) || obrisano != 1 {
		t.Errorf("prekid: obrisano %d, %v", obrisano, err)
	}
	if n := len(verzijeU(t, rec, "st-1")); n != 3 {
		t.Errorf("nakon prekida ostalo je %d verzija, treba 3", n)
	}
	if n, err := rec.ObrisiVerzijeUPaketima(prekid, ids); !errors.Is(err, context.Canceled) || n != 0 {
		t.Errorf("otkazano prije prvog paketa: %d %v", n, err)
	}
	// ostatak ode pri idućem sažimanju
	if n, err := rec.Compact(ctx, rokSazimanja()); err != nil || n != 2 {
		t.Errorf("iduće sažimanje: %d %v", n, err)
	}
}

// Što se između popisa i brisanja promijeni, gleda se ponovno: verzija koja je
// postala zadnja ostaje, i nestao ispravak koji nitko nije pregledao.
func TestSazimanjeGledaStanjePriBrisanju(t *testing.T) {
	db := walBaza(t)
	rec, ctx := New(db, "ured"), context.Background()
	v := stareVerzije(t, rec, db, "st-1", 4)
	// v[1] kao da je napisan iza v[2] uz sat koji kasni
	if _, err := db.Exec(`UPDATE record_versions SET supersedes = ? WHERE version_id = ?`, v[2], v[1]); err != nil {
		t.Fatal(err)
	}
	ids, err := rec.PopisSazimljivih(ctx, db, rokSazimanja(), nil)
	if err != nil || len(ids) != 3 {
		t.Fatalf("popis: %v %v", ids, err)
	}
	if _, err := db.Exec(`DELETE FROM record_versions WHERE version_id = ?`, v[3]); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.ObrisiVerzijeUPaketima(ctx, ids); err != nil || n != 1 {
		t.Errorf("obrisano %d, %v; treba samo prva", n, err)
	}
	if got := verzijeU(t, rec, "st-1"); !slices.Equal(got, v[1:3]) {
		t.Errorf("ostalo je %v, treba %v", got, v[1:3])
	}
}

// Sažimanje obriše točno ono što kaže pregled, a granica svakog autora u
// kanalu i zadnja verzija svakog zapisa ostaju iste.
func TestSazimanjeSlucajneKnjige(t *testing.T) {
	for sjeme := int64(1); sjeme <= 10; sjeme++ {
		r, db, ctx := rand.New(rand.NewSource(sjeme)), walBaza(t), context.Background()
		autori := []*Recorder{New(db, "ured"), New(db, "laptop"), New(db, "posluzitelj")}
		zadnje := map[string]string{}
		for range 120 {
			id := fmt.Sprintf("z-%d", r.Intn(15))
			pisi := autori[r.Intn(3)].RecordIn
			if r.Intn(5) == 0 {
				pisi = autori[r.Intn(3)].ArchiveIn
			}
			v, err := pisi(ctx, db, fmt.Sprintf("kanal/%d/2026", r.Intn(3)), "stations", id, probni{"Postaja A", r.Intn(9)})
			if err != nil {
				t.Fatal(err)
			}
			zadnje[id] = v
		}
		rec := autori[0]
		prije, err := rec.Frontier(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rok := time.Now().Add(time.Hour)
		broj, err := rec.Compactable(ctx, rok)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := rec.PopisSazimljivih(ctx, db, rok, nil)
		if err != nil || len(ids) != broj {
			t.Errorf("sjeme %d: popis %d, pregled %d, %v", sjeme, len(ids), broj, err)
		}
		if n, err := rec.obrisiVerzijeUPaketima(ctx, ids, 1+r.Intn(20), 0); err != nil || int(n) != broj {
			t.Errorf("sjeme %d: obrisano %d, pregled %d, %v", sjeme, n, broj, err)
		}
		poslije, err := rec.Frontier(ctx)
		if err != nil || fmt.Sprint(prije) != fmt.Sprint(poslije) {
			t.Errorf("sjeme %d: granica se promijenila (%v)", sjeme, err)
		}
		for id, v := range zadnje {
			if got := verzijeU(t, rec, id); len(got) == 0 || got[len(got)-1] != v {
				t.Errorf("sjeme %d, %s: ostalo %v, treba zadnja %s", sjeme, id, got, v)
			}
		}
	}
}

// Greška baze vrati se pozivatelju i pri slaganju popisa i pri brisanju
func TestSazimanjeGreskeBaze(t *testing.T) {
	db := walBaza(t)
	rec, ctx := New(db, "ured"), context.Background()
	stareVerzije(t, rec, db, "st-1", 3)
	ids, err := rec.PopisSazimljivih(ctx, db, rokSazimanja(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER odbij BEFORE DELETE ON record_versions BEGIN SELECT RAISE(ABORT, 'ne'); END`); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.ObrisiVerzijeUPaketima(ctx, ids); err == nil || n != 0 {
		t.Errorf("odbijeno brisanje: %d %v", n, err)
	}
	if n, err := rec.Compact(ctx, rokSazimanja()); err == nil || n != 0 {
		t.Errorf("odbijeno sažimanje: %d %v", n, err)
	}
	db.Close()
	if _, err := rec.PopisSazimljivih(ctx, db, rokSazimanja(), nil); err == nil {
		t.Error("popis iz zatvorene baze")
	}
	if _, err := rec.ObrisiVerzijeUPaketima(ctx, ids); err == nil {
		t.Error("brisanje iz zatvorene baze")
	}
}
