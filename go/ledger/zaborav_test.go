package ledger

import (
	"context"
	"database/sql"
	"testing"
)

// Brisanje verzija zadanih zapisa ne dira druge zapise ni drugi entitet, a
// najveća verzija autora u kanalu ostaje, pa se granica ne pomiče.
func TestObrisiVerzijeZapisa(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	for _, id := range []string{"o-1", "o-2", "o-3"} {
		for i := 0; i < 2; i++ {
			if _, err := rec.Record(ctx, db, "readings", id, probni{id, i}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := rec.Record(ctx, db, "stations", "o-1", probni{"Lipovac", 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Record(ctx, db, "readings", "o-4", probni{"o-4", 1}); err != nil {
		t.Fatal(err)
	}
	prije, err := rec.Frontier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	if n, err = rec.ObrisiVerzijeZapisa(ctx, "readings", nil); err != nil || n != 0 {
		t.Fatalf("prazan popis: %d, %v", n, err)
	}
	n, err = rec.ObrisiVerzijeZapisa(ctx, "readings", []string{"o-1", "o-2", "o-4"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 { // o-4 je najveća verzija autora u kanalu
		t.Errorf("obrisano %d verzija, očekivano 4", n)
	}
	for id, ostaje := range map[string]int{"o-1": 0, "o-2": 0, "o-3": 2, "o-4": 1} {
		h, err := rec.History(ctx, "readings", id)
		if err != nil {
			t.Fatal(err)
		}
		if len(h) != ostaje {
			t.Errorf("%s: %d verzija, očekivano %d", id, len(h), ostaje)
		}
	}
	if h, err := rec.History(ctx, "stations", "o-1"); err != nil || len(h) != 1 {
		t.Error("dirnut je drugi entitet istog identiteta")
	}
	if poslije, err := rec.Frontier(ctx); err != nil || prije["ured"] != poslije["ured"] {
		t.Error("granica se pomaknula")
	}
}

// Greška veze, sastavljanja verzija koje ostaju i samog brisanja javi se.
func TestObrisiVerzijeZapisaGreske(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	if _, err := rec.Record(ctx, db, "readings", "o-1", probni{"o-1", 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER ne_brisi BEFORE DELETE ON record_versions
		BEGIN SELECT RAISE(ABORT, 'brisanje zabranjeno'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Record(ctx, db, "readings", "o-1", probni{"o-1", 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.ObrisiVerzijeZapisa(ctx, "readings", []string{"o-1"}); err == nil {
		t.Error("brisanje koje je baza odbila prošlo je bez greške")
	}
	if _, err := db.Exec(`DROP TABLE record_versions`); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.ObrisiVerzijeZapisa(ctx, "readings", []string{"o-1"}); err == nil {
		t.Error("bez knjige brisanje je prošlo bez greške")
	}
	db.Close()
	if _, err := rec.ObrisiVerzijeZapisa(ctx, "readings", []string{"o-1"}); err == nil {
		t.Error("zatvorena baza prošla je bez greške")
	}
}

// Zapisi i verzije jednog dijela brišu se zajedno: kad brisanje verzija
// padne, zapisi ostaju na površini, a kad padne brisanje površine, verzije
// ostaju u knjizi.
func TestObrisiSVerzijamaZajedno(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE povrsina (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"o-1", "o-2", "o-3"} {
		if _, err := db.Exec(`INSERT INTO povrsina VALUES (?)`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Record(ctx, db, "readings", id, probni{id, 1}); err != nil {
			t.Fatal(err)
		}
	}
	obrisiPovrsinu := func(ctx context.Context, tx *sql.Tx, ids []string) (int64, error) {
		var n int64
		for _, id := range ids {
			res, err := tx.ExecContext(ctx, `DELETE FROM povrsina WHERE id = ?`, id)
			if err != nil {
				return n, err
			}
			m, err := res.RowsAffected()
			if err != nil {
				return n, err
			}
			n += m
		}
		return n, nil
	}
	stanje := func() (povrsina, verzija int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM povrsina`).Scan(&povrsina); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT count(*) FROM record_versions WHERE entity_id IN ('o-1', 'o-2')`).Scan(&verzija); err != nil {
			t.Fatal(err)
		}
		return povrsina, verzija
	}

	if _, err := db.Exec(`CREATE TRIGGER ne_brisi BEFORE DELETE ON record_versions
		BEGIN SELECT RAISE(ABORT, 'zauzeto'); END`); err != nil {
		t.Fatal(err)
	}
	o, err := rec.ObrisiSVerzijama(ctx, "readings", []string{"o-1", "o-2"}, obrisiPovrsinu)
	if p, v := stanje(); err == nil || o != (Obrisano{}) || p != 3 || v != 2 {
		t.Fatalf("pad knjige: %+v, %v; površina %d, verzija %d", o, err, p, v)
	}
	if _, err := db.Exec(`DROP TRIGGER ne_brisi; CREATE TRIGGER ne_brisi BEFORE DELETE ON povrsina
		BEGIN SELECT RAISE(ABORT, 'zauzeto'); END`); err != nil {
		t.Fatal(err)
	}
	o, err = rec.ObrisiSVerzijama(ctx, "readings", []string{"o-1", "o-2"}, obrisiPovrsinu)
	if p, v := stanje(); err == nil || o != (Obrisano{}) || p != 3 || v != 2 {
		t.Fatalf("pad površine: %+v, %v; površina %d, verzija %d", o, err, p, v)
	}
	if _, err := db.Exec(`DROP TRIGGER ne_brisi`); err != nil {
		t.Fatal(err)
	}
	o, err = rec.ObrisiSVerzijama(ctx, "readings", []string{"o-1", "o-2"}, obrisiPovrsinu)
	if p, v := stanje(); err != nil || o != (Obrisano{Zapisa: 2, Verzija: 2}) || p != 1 || v != 0 {
		t.Errorf("brisanje: %+v, %v; površina %d, verzija %d", o, err, p, v)
	}
}

// Kad se transakcija dijela ne može ni otvoriti, ništa se ne briše, a
// greška se javi.
func TestObrisiDioSVerzijamaBezTransakcije(t *testing.T) {
	db := openTestDB(t)
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	o, err := obrisiDioSVerzijama(context.Background(), conn, "readings", []string{"o-1"}, nil)
	if err == nil || o != (Obrisano{}) {
		t.Errorf("brisanje na zatvorenoj vezi: %+v, %v", o, err)
	}
}
