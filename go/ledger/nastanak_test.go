package ledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	syncnet "github.com/tkraljevic/syncnet/go"
)

// iznova je verzija s vremenom iz oznake
func iznova(v Version) Version {
	v, _ = SNastankomIzOznake(v)
	return v
}

// Popravak mijenja samo vrijeme nastanka, i to samo zadanim vrstama i
// samo kad je izvan godina od 1. do 9999.: živoj verziji i brisanju. Novo je
// vrijeme iz oznake. Vlastitoj briše vrijeme primanja, pa je naknadni potpis
// prepozna; potpisanoj skida potpis i javi je. Verzija koja je pod imenom
// ovog računala stigla izvana ne potpiše se ni kad joj je vrijeme primanja
// jednako onome iz oznake, a ni ona koja vremena primanja nema.
func TestPopraviNastanak(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx, db := context.Background(), openTestDB(t)
		rec := New(db, "ured-a")
		prije := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Millisecond)
		upisi := func(n int, entitet, autor, potpis string, spomenik bool, nastala time.Time, primljena any) string {
			id := oznakaU(prije.Add(time.Duration(n)*time.Second), fmt.Sprintf("%012d", n))
			if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, archived, payload, created_at, primljeno, potpis, kljuc_autora)
				VALUES (?, ?, ?, ?, ?, '{"a":1}', ?, ?, ?, ?)`, id, entitet, fmt.Sprint("z", n), autor, spomenik, nastala, primljena, potpis, potpis); err != nil {
				t.Fatal(err)
			}
			return id
		}
		vlastita := upisi(1, "racuni", "ured-a", "", false, nemoguce, nemoguce)
		tudja := upisi(2, "racuni", "laptop-a", "", false, nemoguce, prije)
		brisanje := upisi(3, "zaduzenja", "laptop-a", "", true, nemoguce, prije)
		potpisana := upisi(4, "zaduzenja", "laptop-a", "UA==", false, nemoguce, prije)
		ispravna := upisi(5, "racuni", "laptop-a", "UA==", false, prije, prije)
		druga := upisi(6, "mjerila", "laptop-a", "", false, nemoguce, prije)
		// pod imenom ovog računala stigla izvana, i to baš u trenutku iz oznake
		stigla := upisi(7, "racuni", "ured-a", "", false, nemoguce, prije.Add(7*time.Second))
		tudjaJednaka := upisi(8, "racuni", "laptop-a", "", false, nemoguce, nemoguce)
		bezPrimanja := upisi(9, "zaduzenja", "ured-a", "", false, nemoguce, nil)
		tekst := func(id, stupac string) (v string) {
			if err := db.QueryRow(`SELECT COALESCE(CAST(`+stupac+` AS TEXT), '') FROM record_versions WHERE version_id = ?`, id).Scan(&v); err != nil {
				t.Fatal(err)
			}
			return v
		}
		ostalo := `entity || entity_id || node_id || supersedes || archived || payload || schema_version || channel`
		sve := []string{vlastita, tudja, brisanje, potpisana, ispravna, druga, stigla, tudjaJednaka, bezPrimanja}
		bilo, primljeno := map[string]string{}, map[string]string{}
		for _, id := range sve {
			bilo[id], primljeno[id] = tekst(id, ostalo), tekst(id, "primljeno")
		}
		nedirnuto := tekst(ispravna, "created_at") + tekst(ispravna, "potpis") + tekst(druga, "created_at")

		if n, bez, err := rec.PopraviNastanak(ctx); n != 0 || bez != nil || err != nil {
			t.Errorf("bez vrsta: %d %v %v", n, bez, err)
		}
		var dnevnik bytes.Buffer
		log.SetOutput(&dnevnik)
		n, bez, err := rec.PopraviNastanak(ctx, "racuni", "zaduzenja")
		log.SetOutput(os.Stderr)
		if zapis := dnevnik.String(); strings.Count(zapis, "ostaje bez potpisa") != 2 || !strings.Contains(zapis, stigla) || !strings.Contains(zapis, bezPrimanja) {
			t.Errorf("dnevnik: %s", zapis)
		}
		if err != nil || n != 7 || !slices.Equal(bez, []string{potpisana}) {
			t.Fatalf("popravljeno %d, bez potpisa %v (%v)", n, bez, err)
		}
		for i, id := range sve[:4] {
			v := redakStarih(t, rec, id)
			if !v.CreatedAt.Equal(prije.Add(time.Duration(i+1)*time.Second)) || v.Potpis != "" || v.KljucAutora != "" {
				t.Errorf("verzija %d: nastala %v, potpis %q", i+1, v.CreatedAt, v.Potpis)
			}
			zelim := primljeno[id]
			if id == vlastita {
				zelim = ""
			}
			if kasnije := tekst(id, "primljeno"); kasnije != zelim {
				t.Errorf("verzija %d: primljena %q, a treba %q", i+1, kasnije, zelim)
			}
		}
		for _, id := range sve {
			if tekst(id, ostalo) != bilo[id] {
				t.Errorf("verzija %s promijenjena: %s", id, tekst(id, ostalo))
			}
		}
		if tekst(ispravna, "created_at")+tekst(ispravna, "potpis")+tekst(druga, "created_at") != nedirnuto {
			t.Error("promijenjena je ispravna verzija ili verzija druge vrste")
		}
		if tekst(stigla, "primljeno") == tekst(stigla, "created_at") || tekst(tudjaJednaka, "primljeno") != primljeno[tudjaJednaka] {
			t.Errorf("vrijeme primanja: stigla %s, tuđa %s", tekst(stigla, "primljeno"), tekst(tudjaJednaka, "primljeno"))
		}
		if n, bez, err := rec.PopraviNastanak(ctx, "racuni", "zaduzenja"); n != 0 || bez != nil || err != nil {
			t.Errorf("drugi put: %d %v %v", n, bez, err)
		}

		// vlastita se nakon popravka potpiše, potpisom koji vrijedi i nad
		// istom verzijom popravljenom na drugom računalu
		_, kljuc, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rec.PostaviPotpisnika(func(v Version) (string, string, error) {
			return syncnet.PotpisiVerziju(kljuc, protokolStarih, podaciStarih(v))
		})
		if n, err := rec.PotpisiVlastiteStare(ctx, []string{"racuni", "zaduzenja"}, func(Version) {}); n != 1 || err != nil {
			t.Fatalf("potpisano %d (%v)", n, err)
		}
		for _, id := range []string{stigla, bezPrimanja} {
			if redakStarih(t, rec, id).Potpis != "" {
				t.Errorf("potpisana je verzija %s, za koju se ne zna je li napisana ovdje", id)
			}
		}
		v := redakStarih(t, rec, vlastita)
		drugdje := v
		drugdje.CreatedAt = nemoguce
		if err := syncnet.ProvjeriPotpisVerzije(protokolStarih, podaciStarih(iznova(drugdje)), v.Potpis, v.KljucAutora); err != nil {
			t.Errorf("potpis ne vrijedi nad istom verzijom drugog računala: %v", err)
		}
	})
}

// Vrijeme iz oznake ne ovisi o satu računala, pa ni oznaka ispred sata ne daje
// svakom računalu drugo vrijeme. Ispravnoj se verziji ne mijenja ništa, ni
// onoj iz čije se oznake vrijeme ne da uzeti.
func TestSNastankomIzOznake(t *testing.T) {
	buduca := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Millisecond)
	nemoguce := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, r := range []struct {
		opis, id       string
		nastala, zelim time.Time
		popravljena    bool
	}{
		{"oznaka ispred sata", oznakaU(buduca, "000000000001"), nemoguce, buduca, true},
		{"godina 0", oznakaU(buduca, "000000000001"), time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC), buduca, true},
		{"ispravno vrijeme", oznakaU(buduca, "000000000001"), time.Unix(1, 0), time.Unix(1, 0), false},
		{"kriva oznaka", "nije-oznaka", nemoguce, nemoguce, false},
		{"oznaka iza godine 9999", "ffffffff-ffff-7fff-bfff-ffffffffffff", nemoguce, nemoguce, false},
	} {
		v, da := SNastankomIzOznake(Version{VersionID: r.id, CreatedAt: r.nastala, Potpis: "p", KljucAutora: "k"})
		if da != r.popravljena || !v.CreatedAt.Equal(r.zelim) || (v.Potpis == "") != r.popravljena || (v.KljucAutora == "") != r.popravljena {
			t.Errorf("%s: %+v, popravljena %v", r.opis, v, da)
		}
	}
}

// Verzija kojoj ni oznaka ne valja ostaje kakva jest: s novim bi vremenom
// ovdje odlučivala o zapisu, a drugo je računalo ne bi primilo
func TestPopraviNastanakKrivaOznaka(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at) VALUES ('nije-oznaka', 'racuni', 'z', 'a', '{}', ?)`,
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if n, bez, err := New(db, "a").PopraviNastanak(context.Background(), "racuni"); n != 0 || bez != nil || err != nil {
		t.Errorf("%d %v %v", n, bez, err)
	}
}

// Vrijeme izvan godina čita se iz stupca onakvo kakvo je upisano, jer ga
// potpis pokriva
func TestNemoguceVrijemeIzBaze(t *testing.T) {
	db := openTestDB(t)
	for _, kad := range []time.Time{
		time.Date(10000, 1, 1, 4, 30, 0, 0, time.UTC), time.Date(10000, 2, 29, 4, 30, 0, 123456789, time.UTC),
		time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC), time.Date(-1, 12, 31, 23, 0, 0, 0, time.UTC),
	} {
		var x time.Time
		v := VrijemeIzBaze{T: &x}
		if err := db.QueryRow(`SELECT created_at FROM (SELECT ? AS created_at)`, kad).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if ima, da := v.Nemoguce(); !da || !ima.Equal(kad) {
			t.Errorf("%v: %v %v (%q)", kad, ima, da, v.Necitljivo)
		}
	}
	for _, tekst := range []string{"", "-", "10000", "10000-", "10000-01-01", "10000-13-01 00:00:00 +0000 UTC", "2026-01-01 00:00:00 +0000 UTC", "nešto drugo", "99999999999999999999-01-01 00:00:00 +0000 UTC"} {
		if ima, da := (VrijemeIzBaze{Necitljivo: tekst}).Nemoguce(); da {
			t.Errorf("%q: %v", tekst, ima)
		}
	}
}

// Greška baze ne ostavi knjigu napola popravljenu
func TestPopraviNastanakGreske(t *testing.T) {
	ctx := context.Background()
	for opis, kvar := range map[string]string{
		"upis": `CREATE TRIGGER kvar BEFORE UPDATE ON record_versions WHEN old.entity_id = 'z2' AND new.created_at <> old.created_at BEGIN SELECT RAISE(ABORT, 'kvar'); END`,
		"primanje": `CREATE TRIGGER kvar BEFORE UPDATE OF primljeno ON record_versions WHEN old.entity_id = 'z2' AND new.created_at = old.created_at
			BEGIN SELECT RAISE(ABORT, 'kvar'); END`,
		"čitanje": `ALTER TABLE record_versions RENAME COLUMN potpis TO x`,
	} {
		db := openTestDB(t)
		rec := New(db, "a")
		for i, z := range []string{"z1", "z2"} {
			id := oznakaU(time.Now(), fmt.Sprintf("%012d", i))
			if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at, primljeno) VALUES (?, 'racuni', ?, 'a', '{}', ?, ?)`,
				id, z, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), vrijemeIz(id)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(kvar); err != nil {
			t.Fatal(err)
		}
		if n, _, err := rec.PopraviNastanak(ctx, "racuni"); err == nil || n != 0 {
			t.Errorf("%s: %d, %v", opis, n, err)
		}
		var ostalo int
		if err := db.QueryRow(`SELECT count(*) FROM record_versions WHERE ` + izvanGodina).Scan(&ostalo); err != nil || ostalo != 2 {
			t.Errorf("%s: nepopravljenih %d (%v)", opis, ostalo, err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if _, _, err := rec.PopraviNastanak(ctx, "racuni"); err == nil {
			t.Error("zatvorena baza bez greške")
		}
	}
}

// vrijemeIz je vrijeme iz oznake
func vrijemeIz(id string) time.Time {
	t, _ := VrijemeOznake(id)
	return t
}
