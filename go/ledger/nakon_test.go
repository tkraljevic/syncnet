package ledger

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/google/uuid"
)

// msVerzije je vrijeme nastanka verzije u milisekundama, iz UUIDv7
func msVerzije(t *testing.T, id string) int64 {
	t.Helper()
	u, err := uuid.Parse(id)
	if err != nil || u.Version() != 7 || u.Variant() != uuid.RFC4122 {
		t.Fatalf("oznaka %s nije UUIDv7: %v", id, err)
	}
	var ms int64
	for _, b := range u[:6] {
		ms = ms<<8 | int64(b)
	}
	return ms
}

// Brisanje koje ponavlja tuđe brisanje stoji u poretku milisekundu iza
// njega, a ne s današnjim vremenom: starije je od svega što je drugi čvor
// napisao poslije, pa razmjenom ne pregazi to. Dva takva brisanja dobiju
// različite oznake. Bez zadane verzije ili s verzijom bez vremena nastanka
// ne upisuje se ništa.
func TestBrisanjeIzaZadaneVerzije(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	ured := New(db, "ured")
	laptop := New(db, "laptop")
	kanal := "vodocuvarski/16/2026"
	uredovo, err := ured.ArchiveIn(ctx, db, kanal, "vodocuvarski_listovi", "l-ivo", probni{"Ivin list", 1})
	if err != nil {
		t.Fatal(err)
	}

	vlastito, err := laptop.ArchiveNakon(ctx, db, kanal, "vodocuvarski_listovi", "l-ivo", probni{"Ivin list", 1}, uredovo)
	if err != nil {
		t.Fatal(err)
	}
	if vlastito <= uredovo || msVerzije(t, vlastito)-msVerzije(t, uredovo) != 1 {
		t.Errorf("vlastito brisanje %s nije milisekundu iza uredova %s", vlastito, uredovo)
	}
	if v, err := laptop.Latest(ctx, "vodocuvarski_listovi", "l-ivo"); err != nil || v.Supersedes != uredovo || v.NodeID != "laptop" || !v.Archived {
		t.Errorf("vlastito brisanje: %+v %v", v, err)
	}
	drugo, err := laptop.ArchiveNakon(ctx, db, kanal, "vodocuvarski_listovi", "l-ivo", probni{"Ivin list", 1}, uredovo)
	if err != nil || drugo == vlastito || msVerzije(t, drugo) != msVerzije(t, vlastito) {
		t.Errorf("drugo brisanje iza iste verzije: %s (prvo %s), %v", drugo, vlastito, err)
	}

	for _, nakon := range []string{"", "nije-oznaka", uuid.NewString()} {
		if id, err := laptop.ArchiveNakon(ctx, db, kanal, "vodocuvarski_listovi", "l-pero", probni{"Perin list", 1}, nakon); err == nil {
			t.Errorf("brisanje iza %q upisano kao %s", nakon, id)
		}
	}
	if n, err := laptop.History(ctx, "vodocuvarski_listovi", "l-pero"); err != nil || len(n) != 0 {
		t.Errorf("neuspjela brisanja ostavila su verzije: %v %v", n, err)
	}
}

// uuid7UMs slaže kanonski UUIDv7 sa zadanim milisekundama i zadnjim bajtom
func uuid7UMs(ms uint64, zadnji byte) string {
	var u uuid.UUID
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], ms)
	copy(u[:6], b[2:])
	u[6] = 0x70
	u[8] = 0x80
	u[15] = zadnji
	return u.String()
}

// ArchiveIzmedu ponavlja tuđe brisanje spomenikom koji stoji iza zadane
// verzije, a strogo ispred tog brisanja i svega iza njega, i kad je sve nastalo
// u istoj milisekundi. Zamjenjuje brisanje, pa se ne vodi kao nestao ispravak,
// a novija verzija iza brisanja, i novije sheme, ne smeta.
func TestArchiveIzmedu(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	laptop := New(db, "laptop")
	const kanal, entitet, bazaMs = "listovi/16/2026", "listovi", uint64(1_780_000_000_000)
	upisi := func(id, oznaka string, obrisan bool, shema int) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO record_versions
			(version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, ?, ?, 'ured', '', ?, '{"id":"x"}', '2026-05-10T08:00:00Z', ?, ?)`, oznaka, entitet, id, obrisan, shema, kanal); err != nil {
			t.Fatal(err)
		}
	}

	for i, sc := range []struct {
		ime             string
		nakon, brisanje string
		od, do          int64 // vrijeme spomenika, u milisekundama iza bazaMs
	}{
		{"razmak veći od milisekunde", uuid7UMs(bazaMs+10, 1), uuid7UMs(bazaMs+15, 1), 11, 11},
		{"susjedna milisekunda", uuid7UMs(bazaMs+20, 1), uuid7UMs(bazaMs+21, 1), 20, 21},
		{"ista milisekunda", uuid7UMs(bazaMs+30, 0x10), uuid7UMs(bazaMs+30, 0x12), 30, 30},
		{"bez verzije ispred brisanja", "", uuid7UMs(bazaMs+40, 1), 39, 39},
	} {
		t.Run(sc.ime, func(t *testing.T) {
			id := "l-" + sc.ime
			if sc.nakon != "" {
				upisi(id, sc.nakon, false, 1)
			}
			upisi(id, sc.brisanje, true, 1)
			upisi(id, uuid7UMs(bazaMs+50, byte(i)), false, 99)
			v, err := laptop.ArchiveIzmedu(ctx, db, kanal, entitet, id, probni{"nacrt", 1}, sc.nakon, sc.brisanje)
			if err != nil {
				t.Fatal(err)
			}
			if ms := msVerzije(t, v) - int64(bazaMs); !IspravnaOznaka(v) || v <= sc.nakon || v >= sc.brisanje || ms < sc.od || ms > sc.do {
				t.Errorf("oznaka %s nije između %q i %q", v, sc.nakon, sc.brisanje)
			}
			var zamjenjuje string
			if err := db.QueryRowContext(ctx, `SELECT supersedes FROM record_versions WHERE version_id = ? AND archived = 1 AND node_id = 'laptop'`, v).Scan(&zamjenjuje); err != nil || zamjenjuje != sc.brisanje {
				t.Errorf("spomenik zamjenjuje %q (%v), očekivano %q", zamjenjuje, err, sc.brisanje)
			}
		})
	}
	if nestali, err := NepregledaniZapisi(ctx, db, entitet); err != nil || len(nestali) != 0 {
		t.Errorf("ponovljena brisanja vode se kao nestali ispravci: %v %v", nestali, err)
	}

	obrisan, ziv, noviji, prvi, kriv := uuid7UMs(bazaMs+60, 5), uuid7UMs(bazaMs+61, 1), uuid7UMs(bazaMs+62, 1), uuid7UMs(0, 1), "nije-uuid"
	for oznaka, obrisan := range map[string]bool{obrisan: true, ziv: false, prvi: true, kriv: true} {
		upisi("l-greska", oznaka, obrisan, 1)
	}
	upisi("l-greska", noviji, true, 99)
	for _, g := range []struct{ zasto, nakon, brisanje string }{
		{"brisanja nema u knjizi", "", uuid7UMs(bazaMs+70, 1)},
		{"verzija nije brisanje", "", ziv},
		{"brisao je noviji program", "", noviji},
		{"brisanje bez vremena u oznaci", "", kriv},
		{"ispred najranijeg vremena", "", prvi},
		{"verzija ispred brisanja bez vremena u oznaci", kriv, obrisan},
		{"ista oznaka", obrisan, obrisan},
		{"krivi redoslijed", uuid7UMs(bazaMs+60, 6), obrisan},
		{"nema mjesta", uuid7UMs(bazaMs+60, 4), obrisan},
	} {
		if _, err := laptop.ArchiveIzmedu(ctx, db, kanal, entitet, "l-greska", probni{"x", 1}, g.nakon, g.brisanje); err == nil {
			t.Errorf("%s: spomenik je upisan", g.zasto)
		}
	}
	if _, err := laptop.ArchiveIzmedu(ctx, db, kanal, entitet, "l-greska", make(chan int), "", obrisan); err == nil {
		t.Error("upisan je sadržaj koji se ne da zapisati")
	}
}
