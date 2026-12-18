package ledger

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// ZadnjeZapisa daje verziju na površini za mnogo zapisa odjednom, i preko
// granice od 500 zapisa po upitu: zapis s izmjenom njegovu zadnju verziju,
// obrisan zapis spomenik, obrisan pa vraćen zapis živu verziju, a zapisa
// kojeg nema u knjizi u mapi nema
func TestZadnjeZapisa(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "cop-osijek")
	ctx := context.Background()
	upisi := func(id string, prag int) {
		t.Helper()
		if _, err := rec.Record(ctx, db, "readings", id, probni{"Primjerovo", prag}); err != nil {
			t.Fatal(err)
		}
	}
	obrisi := func(id string) {
		t.Helper()
		if _, err := rec.Archive(ctx, db, "readings", id, probni{"Primjerovo", 0}); err != nil {
			t.Fatal(err)
		}
	}
	upisi("izmijenjeno", 1)
	upisi("izmijenjeno", 2)
	upisi("obrisano", 3)
	obrisi("obrisano")
	upisi("vraceno", 4)
	obrisi("vraceno")
	upisi("vraceno", 5)
	if _, err := rec.Record(ctx, db, "stations", "obrisano", probni{"Druga vrsta", 9}); err != nil {
		t.Fatal(err)
	}
	ids := []string{"izmijenjeno", "obrisano", "nema"}
	for i := range 500 {
		ids = append(ids, fmt.Sprintf("prazno-%d", i))
	}
	ids = append(ids, "vraceno") // u drugom upitu
	zadnje, err := rec.ZadnjeZapisa(ctx, "readings", ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(zadnje) != 3 {
		t.Fatalf("zapisa %d, očekivana 3: %v", len(zadnje), zadnje)
	}
	for id, want := range map[string]struct {
		obrisan bool
		prag    string
	}{"izmijenjeno": {false, `"prag":2`}, "obrisano": {true, `"prag":0`}, "vraceno": {false, `"prag":5`}} {
		v := zadnje[id]
		if v.Archived != want.obrisan || v.Entity != "readings" || !strings.Contains(string(v.Payload), want.prag) {
			t.Errorf("%s: obrisan %v, sadržaj %s", id, v.Archived, v.Payload)
		}
	}
	if prazno, err := rec.ZadnjeZapisa(ctx, "readings", nil); err != nil || len(prazno) != 0 {
		t.Errorf("bez zapisa: %v %v", prazno, err)
	}
	db.Close()
	if _, err := rec.ZadnjeZapisa(ctx, "readings", []string{"obrisano"}); err == nil {
		t.Error("zatvorena baza bez greške")
	}
}
