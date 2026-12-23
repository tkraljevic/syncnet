package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

const protokolStarih = "gocop-proba"

// podaciStarih su podaci verzije koje potpis pokriva, kao peers.PodaciVerzije
func podaciStarih(v Version) syncnet.PodaciVerzije {
	return syncnet.PodaciVerzije{
		VersionID: v.VersionID, Entity: v.Entity, EntityID: v.EntityID, NodeID: v.NodeID,
		Supersedes: v.Supersedes, Archived: v.Archived, Channel: v.Channel,
		SchemaVersion: v.SchemaVersion, CreatedAt: v.CreatedAt, Payload: v.Payload,
	}
}

// redakStarih je verzija iz knjige s tom oznakom
func redakStarih(t *testing.T, rec *Recorder, id string) Version {
	t.Helper()
	vv, err := rec.Verzije(context.Background(), []string{id})
	if err != nil || len(vv) != 1 {
		t.Fatalf("verzija %s: %v, %v", id, vv, err)
	}
	return vv[0]
}

// Stare vlastite verzije strogih entiteta dobiju potpis koji vrijedi nad
// retkom iz knjige. Tuđi redak, nestrog entitet, već potpisan redak,
// vlastiti redak primljen od drugih i redak koji razmjena ne bi primila
// ostaju kakvi jesu. Potpisuje se samo uz prijePrimanja, i ono se pozove za
// svaku potpisanu verziju. Drugi poziv i poziv bez potpisnika ne rade ništa.
func TestPotpisiVlastiteStare(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	rec := New(db, "cvor-a")
	stroge := []string{"users", "duties"}
	upisi := func(kanal, entitet, zapis string) string {
		t.Helper()
		id, err := rec.RecordIn(ctx, db, kanal, entitet, zapis, map[string]string{"ime": "Ana <Horvat> & sin "})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// bez potpisnika, pa i bez vremena primanja
	korisnik := upisi("", "users", "u1")
	duznost := upisi("", "duties", "d1")
	nestrog := upisi("", "stations", "st1")
	krivKanal := upisi("a|b", "users", "u2")
	tudja := fiksna("01950000-0000-7000-8000-000000000001", "users", "u3", "laptop-a", "", pocetak)
	primljenaVlastita := fiksna("01950000-0000-7000-8000-000000000002", "users", "u4", "cvor-a", "", pocetak)
	if _, err := rec.Apply(ctx, []Version{tudja, primljenaVlastita}); err != nil {
		t.Fatal(err)
	}
	// tuđa verzija primljena prije 0.0.70, bez vremena primanja
	if _, err := db.Exec(`UPDATE record_versions SET primljeno = NULL WHERE version_id = ?`, tudja.VersionID); err != nil {
		t.Fatal(err)
	}
	// vlastita verzija s oznakom ispred sata (ErrVlastitaUnaprijed)
	buduca := fiksna(oznakaZa(time.Now().Add(time.Hour)), "users", "u5", "cvor-a", "", pocetak)
	if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, buduca.VersionID, buduca.Entity, buduca.EntityID, buduca.NodeID, string(buduca.Payload), pocetak); err != nil {
		t.Fatal(err)
	}

	var prijePrimanja []string
	zabiljezi := func(v Version) { prijePrimanja = append(prijePrimanja, v.VersionID) }
	if n, err := rec.PotpisiVlastiteStare(ctx, stroge, zabiljezi); err != nil || n != 0 {
		t.Fatalf("bez potpisnika: %d, %v", n, err)
	}
	if v := redakStarih(t, rec, korisnik); v.Potpis != "" {
		t.Fatalf("bez potpisnika potpisano: %+v", v)
	}

	// već potpisana verzija, drugim potpisnikom: potpis joj ostaje
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "UA==", "Sw==", nil })
	potpisan := upisi("", "users", "u6")
	_, kljuc, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec.PostaviPotpisnika(func(v Version) (string, string, error) {
		return syncnet.PotpisiVerziju(kljuc, protokolStarih, podaciStarih(v))
	})
	prije := map[string]Version{}
	for _, id := range []string{nestrog, krivKanal, tudja.VersionID, primljenaVlastita.VersionID, buduca.VersionID, potpisan} {
		prije[id] = redakStarih(t, rec, id)
	}

	if n, err := rec.PotpisiVlastiteStare(ctx, stroge, nil); err != nil || n != 0 {
		t.Fatalf("bez prijePrimanja: potpisano %d, %v", n, err)
	}
	if v := redakStarih(t, rec, korisnik); v.Potpis != "" {
		t.Error("verzija potpisana bez prijePrimanja")
	}
	if n, err := rec.PotpisiVlastiteStare(ctx, stroge, zabiljezi); err != nil || n != 2 {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	if fmt.Sprint(prijePrimanja) != fmt.Sprint([]string{korisnik, duznost}) {
		t.Errorf("javljene verzije %v, a potpisane su %s i %s", prijePrimanja, korisnik, duznost)
	}
	for _, id := range []string{korisnik, duznost} {
		v := redakStarih(t, rec, id)
		if v.Potpis == "" {
			t.Fatalf("%s/%s nije potpisana", v.Entity, v.EntityID)
		}
		if err := syncnet.ProvjeriPotpisVerzije(protokolStarih, podaciStarih(v), v.Potpis, v.KljucAutora); err != nil {
			t.Errorf("%s/%s: potpis ne vrijedi nad retkom iz knjige: %v", v.Entity, v.EntityID, err)
		}
	}
	for id, bilo := range prije {
		if sad := redakStarih(t, rec, id); fmt.Sprintf("%+v", sad) != fmt.Sprintf("%+v", bilo) {
			t.Errorf("redak se promijenio:\n%+v\n%+v", bilo, sad)
		}
	}
	if n, err := rec.PotpisiVlastiteStare(ctx, stroge, zabiljezi); err != nil || n != 0 || len(prijePrimanja) != 2 {
		t.Errorf("drugi poziv: %d, %v, javljeno %v", n, err, prijePrimanja)
	}
}

// Više od jedne serije: sve se potpiše. Redak koji potpisnik ne može
// potpisati ostane bez potpisa i javi se u grešci, a ostali se potpišu.
// Cijela serija takvih redaka ne zaustavlja poziv: sljedeća serija čita
// iza zadnje pročitane oznake.
func TestPotpisiVlastiteStareUSerijama(t *testing.T) {
	for _, tc := range []struct {
		ime      string
		ukupno   int
		nevaljan func(i int) bool
	}{
		{"jedan redak se ne da potpisati", serijaStarih + 7, func(i int) bool { return i == 3 }},
		{"cijela serija se ne da potpisati", serijaStarih + 7, func(i int) bool { return i < serijaStarih+3 }},
	} {
		t.Run(tc.ime, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			db := openTestDB(t)
			rec := New(db, "cvor-a")
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			nevaljanih := 0
			for i := range tc.ukupno {
				if _, err := rec.Record(ctx, tx, "users", fmt.Sprintf("u%d", i), map[string]int{"i": i}); err != nil {
					t.Fatal(err)
				}
				if tc.nevaljan(i) {
					nevaljanih++
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			kvar := errors.New("ključ nije dostupan")
			rec.PostaviPotpisnika(func(v Version) (string, string, error) {
				var i int
				fmt.Sscanf(v.EntityID, "u%d", &i) //nolint:errcheck // oznake su iz petlje iznad
				if tc.nevaljan(i) {
					return "", "", kvar
				}
				return "UA==", "Sw==", nil
			})
			n, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) {})
			if n != tc.ukupno-nevaljanih || !errors.Is(err, kvar) {
				t.Fatalf("potpisano %d od %d, %v", n, tc.ukupno-nevaljanih, err)
			}
			if pocetak := fmt.Sprintf("%d starih verzija ", nevaljanih); !strings.HasPrefix(err.Error(), pocetak) {
				t.Errorf("greška %q, a treba početi s %q", err, pocetak)
			}
			var bez int
			if err := db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE potpis = ''`).Scan(&bez); err != nil || bez != nevaljanih {
				t.Errorf("bez potpisa %d od %d, %v", bez, nevaljanih, err)
			}
		})
	}
}

// Greška baze prekine poziv i javi se: kad se transakcija ne da otvoriti,
// kad se stare verzije ne daju pročitati ili kad se potpis ne da upisati.
// Ništa se ne potpiše.
func TestPotpisiVlastiteStareGreskeBaze(t *testing.T) {
	potpisnik := func(Version) (string, string, error) { return "UA==", "Sw==", nil }
	for _, tc := range []struct {
		ime     string
		pokvari func(t *testing.T, db *sql.DB)
		greska  string
	}{
		{"zatvorena baza", func(t *testing.T, db *sql.DB) { db.Close() }, "closed"},
		{"stare se ne daju pročitati", func(t *testing.T, db *sql.DB) {
			for _, upit := range []string{
				`ALTER TABLE record_versions RENAME TO prave_verzije`,
				`CREATE VIEW record_versions AS SELECT version_id, entity, entity_id, node_id, supersedes, archived,
					payload, created_at, schema_version, channel, potpis, kljuc_autora FROM prave_verzije`,
			} {
				if _, err := db.Exec(upit); err != nil {
					t.Fatal(err)
				}
			}
		}, "čitanje starih vlastitih verzija"},
		{"redak se ne da pročitati", func(t *testing.T, db *sql.DB) {
			if _, err := db.Exec(`UPDATE record_versions SET archived = 'nije broj'`); err != nil {
				t.Fatal(err)
			}
		}, "archived"},
		{"potpis se ne da upisati", func(t *testing.T, db *sql.DB) {
			if _, err := db.Exec(`CREATE TRIGGER bez_potpisa BEFORE UPDATE ON record_versions
				BEGIN SELECT RAISE(ABORT, 'upis zabranjen'); END`); err != nil {
				t.Fatal(err)
			}
		}, "upis zabranjen"},
	} {
		t.Run(tc.ime, func(t *testing.T) {
			ctx := context.Background()
			db := openTestDB(t)
			rec := New(db, "cvor-a")
			if _, err := rec.Record(ctx, db, "users", "u1", map[string]string{"ime": "Ana Horvat"}); err != nil {
				t.Fatal(err)
			}
			rec.PostaviPotpisnika(potpisnik)
			tc.pokvari(t, db)
			n, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) {})
			if n != 0 || err == nil || !strings.Contains(err.Error(), tc.greska) {
				t.Fatalf("potpisano %d, %v; treba greška s %q", n, err, tc.greska)
			}
		})
	}
}

// Potpisnik koji vrati prazan potpis ili ključ bez greške ne upiše ništa:
// redak ostaje bez potpisa i javi se u grešci
func TestPotpisiVlastiteStarePrazanPotpis(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	rec := New(db, "cvor-a")
	id, err := rec.Record(ctx, db, "users", "u1", map[string]string{"ime": "Ana Horvat"})
	if err != nil {
		t.Fatal(err)
	}
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "UA==", "", nil })
	n, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) {})
	if n != 0 || err == nil || !strings.Contains(err.Error(), `"users"/"u1" je prazan`) {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	if v := redakStarih(t, rec, id); v.Potpis != "" || v.KljucAutora != "" {
		t.Errorf("prazan potpis upisan: %+v", v)
	}
}

// Primljena verzija ne dobije naknadni potpis, bez obzira na vrijeme
// nastanka.
func TestNaknadniPotpisNeDiraPrimljene(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	rec := New(db, "cvor-a")
	if _, err := db.Exec(`CREATE TRIGGER isto_vrijeme AFTER INSERT ON record_versions
		BEGIN UPDATE record_versions SET created_at = NEW.primljeno WHERE version_id = NEW.version_id; END`); err != nil {
		t.Fatal(err)
	}
	v := fiksna("01950000-0000-7000-8000-000000000001", "users", "u1", "cvor-a", "", pocetak)
	if n, err := rec.Apply(ctx, []Version{v}); err != nil || n != 1 {
		t.Fatalf("primanje: %d, %v", n, err)
	}
	var isto int
	if err := db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE primljeno = created_at`).Scan(&isto); err != nil || isto != 1 {
		t.Fatalf("vrijeme nastanka i primanja nije isto, test ne vrijedi: %d, %v", isto, err)
	}
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "UA==", "Sw==", nil })
	if n, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) {}); err != nil || n != 0 {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	if r := redakStarih(t, rec, v.VersionID); r.Potpis != "" || r.KljucAutora != "" {
		t.Errorf("primljena verzija je potpisana: %+v", r)
	}
}

// Baza iz programa bez potpisa: nakon dodavanja stupaca stare verzije
// nemaju vrijeme primanja, pa vlastita dobije naknadni potpis
func TestNaknadniPotpisNakonNadogradnje(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "stara.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = "01950000-0000-7000-8000-000000000001"
	for _, q := range []string{
		`CREATE TABLE record_versions (version_id TEXT PRIMARY KEY, entity TEXT NOT NULL, entity_id TEXT NOT NULL,
			node_id TEXT NOT NULL, supersedes TEXT NOT NULL DEFAULT '', archived INTEGER NOT NULL DEFAULT 0,
			payload TEXT NOT NULL, created_at DATETIME NOT NULL, schema_version INTEGER NOT NULL DEFAULT 1,
			channel TEXT NOT NULL DEFAULT '')`,
		`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at)
			VALUES ('` + id + `', 'users', 'u1', 'cvor-a', '{"ime":"Ana Horvat"}', '2025-10-09 08:53:20 +0000 UTC')`,
		`ALTER TABLE record_versions ADD COLUMN potpis TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE record_versions ADD COLUMN kljuc_autora TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE record_versions ADD COLUMN primljeno DATETIME`,
		Schema,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rec := New(db, "cvor-a")
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "UA==", "Sw==", nil })
	if n, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) {}); err != nil || n != 1 {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	if v := redakStarih(t, rec, id); v.Potpis != "UA==" || v.KljucAutora != "Sw==" {
		t.Errorf("stara verzija bez potpisa: %+v", v)
	}
}

// Kad se potpisi ne daju potvrditi u bazi, nijedna se verzija ne javi kao
// potpisana i u knjizi ostaju bez potpisa. Potvrdu ruši strani ključ koji
// se provjerava tek na kraju transakcije.
func TestNaknadniPotpisBezPotvrdeBaze(t *testing.T) {
	ctx := context.Background()
	put := filepath.Join(t.TempDir(), "knjiga.db")
	db, err := sql.Open("sqlite", put+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		Schema,
		`CREATE TABLE roditelj (id TEXT PRIMARY KEY)`,
		`CREATE TABLE dijete (id TEXT REFERENCES roditelj(id) DEFERRABLE INITIALLY DEFERRED)`,
		`CREATE TRIGGER bez_roditelja AFTER UPDATE OF potpis ON record_versions
			BEGIN INSERT INTO dijete (id) VALUES (NEW.version_id); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rec := New(db, "cvor-a")
	id, err := rec.Record(ctx, db, "users", "u1", map[string]string{"ime": "Ana Horvat"})
	if err != nil {
		t.Fatal(err)
	}
	potpisa, javljeno := 0, 0
	rec.PostaviPotpisnika(func(Version) (string, string, error) { potpisa++; return "UA==", "Sw==", nil })
	n, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) { javljeno++ })
	if n != 0 || err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Errorf("potpisano %d, %v", n, err)
	}
	if potpisa != 1 || javljeno != 0 {
		t.Errorf("potpisnik pozvan %d puta, javljeno %d verzija", potpisa, javljeno)
	}
	db.Close()
	ponovno, err := sql.Open("sqlite", put)
	if err != nil {
		t.Fatal(err)
	}
	defer ponovno.Close()
	if v := redakStarih(t, New(ponovno, "cvor-a"), id); v.Potpis != "" {
		t.Errorf("potpis je ostao u knjizi: %+v", v)
	}
}

// Broje se samo vlastite nepotpisane verzije zadanih entiteta bez vremena
// primanja
func TestBrojStarihBezPotpisa(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	rec := New(db, "cvor-a")
	broj := func(entiteti ...string) int {
		t.Helper()
		n, err := rec.BrojStarihBezPotpisa(ctx, entiteti)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, e := range []string{"users", "duties", "stations"} {
		if _, err := rec.Record(ctx, db, e, "z1", map[string]string{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rec.Apply(ctx, []Version{fiksna("01950000-0000-7000-8000-000000000001", "users", "u2", "cvor-a", "", pocetak)}); err != nil {
		t.Fatal(err)
	}
	if n := broj("users", "duties"); n != 0 {
		t.Errorf("bez potpisnika: %d", n)
	}
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "UA==", "Sw==", nil })
	if n := broj("users", "duties"); n != 2 {
		t.Errorf("users i duties: %d", n)
	}
	if n := broj(); n != 0 {
		t.Errorf("bez entiteta: %d", n)
	}
	if _, err := rec.PotpisiVlastiteStare(ctx, []string{"users"}, func(Version) {}); err != nil {
		t.Fatal(err)
	}
	if n := broj("users", "duties"); n != 1 {
		t.Errorf("nakon potpisa users: %d", n)
	}

	// kao u 0.0.70–0.0.92: bez potpisa, a s vremenom primanja. Naknadni
	// potpis je ne dira, a broji se dok zapis ne dobije noviju verziju.
	if _, err := db.Exec(`UPDATE record_versions SET primljeno = created_at WHERE entity = 'duties'`); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.PotpisiVlastiteStare(ctx, []string{"duties"}, func(Version) {}); err != nil || n != 0 {
		t.Fatalf("verzija s vremenom primanja potpisana: %d, %v", n, err)
	}
	if n := broj("users", "duties"); n != 1 {
		t.Errorf("verzija s vremenom primanja: %d", n)
	}
	if _, err := rec.Record(ctx, db, "duties", "z1", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if n := broj("users", "duties"); n != 0 {
		t.Errorf("nakon ponovnog spremanja: %d", n)
	}

	// obrisan zapis se ne broji, i kad brisanje nema potpis
	if _, err := db.Exec(`UPDATE record_versions SET potpis = '', kljuc_autora = '' WHERE entity = 'duties'`); err != nil {
		t.Fatal(err)
	}
	if n := broj("users", "duties"); n != 1 {
		t.Errorf("zapis bez potpisa: %d", n)
	}
	rec.PostaviPotpisnika(nil)
	if _, err := rec.Archive(ctx, db, "duties", "z1", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "UA==", "Sw==", nil })
	if n := broj("users", "duties"); n != 0 {
		t.Errorf("obrisan zapis: %d", n)
	}
	db.Close()
	if _, err := rec.BrojStarihBezPotpisa(ctx, []string{"users"}); err == nil {
		t.Error("greška baze nije javljena")
	}
}

// Oznaka zapisa u greškama potpisa ide u navodnicima i ograničene duljine,
// pa prijelom retka u njoj ne napravi novi redak u dnevniku
func TestGreskaPotpisaBezPrijelomaRetka(t *testing.T) {
	rec := New(openTestDB(t), "cvor-a")
	v := Version{Entity: "users", EntityID: "u1\nlažan redak " + strings.Repeat("x", 200)}
	provjeri := func(sto string, err error) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `"users"/"u1\nlažan redak`) || len(err.Error()) > 200 {
			t.Errorf("%s: %v", sto, err)
		}
	}
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "", "", errors.New("nema ključa") })
	_, _, err := rec.potpisi(v)
	provjeri("potpisnik vrati grešku", err)
	rec.PostaviPotpisnika(func(Version) (string, string, error) { return "", "", nil })
	_, _, err = rec.potpisiStaru(v)
	provjeri("prazan potpis", err)
	rec.PostaviPotpisnika(nil)
	db := openTestDB(t)
	db.Close()
	provjeri("upis u knjigu", rec.upisiVlastitu(context.Background(), db, v))
}
