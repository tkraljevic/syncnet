package sync

// Rubovi arhive na disku (SQLite datoteka s kanalima): izvoz bez verzija ili
// mjesta za datoteku, i uvoz datoteke kojoj nedostaje knjiga, čiji se zapis
// ne da pročitati, koja je prazna ili čije verzije čvor ne može upisati.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Izvoz bez ijedne verzije, s otkazanim čitanjem knjige ili u mapu koje nema
// ne ostavlja datoteku s verzijama.
func TestIzvozArhiveOdbija(t *testing.T) {
	s := rubniCvor(t, "ured-b")
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := s.ExportFile(ctxRub, put, []string{"ocitanja/16/2026"}); err == nil || !strings.Contains(err.Error(), "nema nijedne verzije") {
		t.Errorf("prazan kanal: %v", err)
	}
	upisiOcitanja(t, s, "ocitanja/16/2026", "r-1")
	otkazan, otkazi := context.WithCancel(ctxRub)
	otkazi()
	if _, err := s.ExportFile(otkazan, put, []string{"ocitanja/16/2026"}); err == nil {
		t.Error("otkazan izvoz je prošao")
	}
	if _, err := s.ExportFile(ctxRub, filepath.Join(t.TempDir(), "nema", "mape", "arhiva.db"), []string{"ocitanja/16/2026"}); err == nil || !strings.Contains(err.Error(), "shema arhive") {
		t.Errorf("izvoz u mapu koje nema: %v", err)
	}
}

// arhivaSaShemom slaže datoteku arhive s oznakom goCOP-a i zadanom tablicom
// knjige (prazno: bez knjige)
func arhivaSaShemom(t *testing.T, tablica string, upiti ...string) string {
	t.Helper()
	put := filepath.Join(t.TempDir(), "arhiva.db")
	baza, err := sql.Open("sqlite", put)
	if err != nil {
		t.Fatal(err)
	}
	defer baza.Close()
	q := append([]string{`CREATE TABLE archive_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO archive_meta (key, value) VALUES ('program', 'goCOP'), ('node_id', 'ured-b')`}, upiti...)
	if tablica != "" {
		q = append([]string{tablica}, q...)
	}
	for _, u := range q {
		if _, err := baza.Exec(u); err != nil {
			t.Fatal(err)
		}
	}
	return put
}

// Arhiva bez knjige, sa zapisom koji se ne da pročitati ili bez ijedne
// verzije se ne uvozi i ne mijenja knjigu čvora.
func TestUvozArhiveOdbija(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	labava := `CREATE TABLE record_versions (version_id TEXT, entity TEXT, entity_id TEXT, node_id TEXT, supersedes TEXT,
		archived INTEGER, payload TEXT, created_at DATETIME, schema_version INTEGER, channel TEXT)`
	for _, p := range []struct {
		ime    string
		put    string
		greska string
	}{
		{"bez knjige", arhivaSaShemom(t, ""), "čitanje arhive"},
		{"prazna", arhivaSaShemom(t, ledger.Schema), "arhiva je prazna"},
		{"zapis bez entiteta", arhivaSaShemom(t, labava, `INSERT INTO record_versions VALUES
			('0190a000-0000-7000-8000-000000000001', NULL, 'r-1', 'ured-b', '', 0, '{}', '2026-10-13 08:00:00', 1, 'ocitanja/16/2026')`), "entity"},
	} {
		rep, err := s.ImportFile(ctxRub, p.put)
		if err == nil || !strings.Contains(err.Error(), p.greska) {
			t.Errorf("%s: %v, očekivano %q", p.ime, err, p.greska)
		}
		if rep.Applied != 0 {
			t.Errorf("%s: primijenjeno %d", p.ime, rep.Applied)
		}
	}
	if c, _ := s.rec.CountByChannel(ctxRub); len(c) != 0 {
		t.Errorf("knjiga nakon odbijenih arhiva: %v", c)
	}
}

// Arhiva kojoj se čitanje prekine nakon prvog retka se ne uvozi: uvoz javi
// da datoteka možda nije cijela, a u knjigu ne uđe ni redak koji je
// pročitan. Ista arhiva bez pokvarenog retka se uvozi.
func TestUvozArhiveKojaSeNeProcitaDoKraja(t *testing.T) {
	// sadržaj se računa pri čitanju, pa red s neispravnim izvorom prekine
	// čitanje usred redaka
	tablica := `CREATE TABLE record_versions (version_id TEXT PRIMARY KEY, entity TEXT, entity_id TEXT, node_id TEXT, supersedes TEXT,
		archived INTEGER, izvor TEXT, created_at DATETIME, schema_version INTEGER, channel TEXT)`
	const sadrzaj = `ALTER TABLE record_versions ADD COLUMN payload TEXT AS (json(izvor))`
	redak := func(broj, izvor string) string {
		return `INSERT INTO record_versions VALUES ('0190a000-0000-7000-8000-00000000000` + broj + `', 'ocitanja', 'r-` + broj + `', 'ured-b', '', 0, '` +
			izvor + `', '2026-10-13 08:00:00', 1, 'ocitanja/16/2026')`
	}
	cijeli, pokvaren := redak("1", `{"id":"r-1"}`), redak("2", `{`)
	s := rubniCvor(t, "laptop-a")
	rep, err := s.ImportFile(ctxRub, arhivaSaShemom(t, tablica, cijeli, pokvaren, sadrzaj))
	if err == nil || !strings.Contains(err.Error(), "ne da pročitati do kraja") || rep.Applied != 0 {
		t.Errorf("uvoz: %+v %v", rep, err)
	}
	if c, err := s.rec.CountByChannel(ctxRub); err != nil || len(c) != 0 {
		t.Errorf("knjiga nakon prekinutog čitanja: %v %v", c, err)
	}
	if rep, err := s.ImportFile(ctxRub, arhivaSaShemom(t, tablica, cijeli, sadrzaj)); err != nil || rep.Applied != 1 {
		t.Errorf("uvoz bez pokvarenog retka: %+v %v", rep, err)
	}
}

// Kad čvor verzije iz arhive ne može upisati, uvoz javi grešku, a izvješće
// kaže koliko ih je u datoteci.
func TestUvozArhiveKadUpisPadne(t *testing.T) {
	ured := rubniCvor(t, "ured-b")
	upisiOcitanja(t, ured, "ocitanja/16/2026", "r-1", "r-2")
	put := filepath.Join(t.TempDir(), "gocop-ocitanja-bp16-2026.db")
	if n, err := ured.ExportFile(ctxRub, put, []string{"ocitanja/16/2026"}); err != nil || n != 2 {
		t.Fatalf("izvoz: %d %v", n, err)
	}
	laptop := rubniCvor(t, "laptop-a")
	kvarUpisa(t, laptop, "INSERT", "record_versions", "")
	rep, err := laptop.ImportFile(ctxRub, put)
	if err == nil || rep.Versions != 2 || rep.Applied != 0 || rep.From != "ured-b" || rep.Channels["ocitanja/16/2026"] != 2 {
		t.Errorf("uvoz koji padne: %+v %v", rep, err)
	}
}

// Izvoz na mjesto gdje već stoji arhiva koja se ne da ni obrisati ni
// pisati (npr. štapić zaštićen od pisanja) javlja grešku, s oznakom
// arhive ili bez nje.
func TestIzvozArhivePrekoZaticeneDatotekeSamoZaCitanje(t *testing.T) {
	s := rubniCvor(t, "ured-b")
	upisiOcitanja(t, s, "ocitanja/16/2026", "r-1")
	for _, sOznakom := range []bool{false, true} {
		mapa := filepath.Join(t.TempDir(), "stapic")
		if err := os.Mkdir(mapa, 0o755); err != nil {
			t.Fatal(err)
		}
		put := filepath.Join(mapa, "gocop-ocitanja-bp16-2026.db")
		baza, err := sql.Open("sqlite", put)
		if err != nil {
			t.Fatal(err)
		}
		upiti := []string{ledger.Schema}
		if sOznakom {
			upiti = append(upiti, `CREATE TABLE archive_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`)
		}
		for _, u := range upiti {
			if _, err := baza.Exec(u); err != nil {
				t.Fatal(err)
			}
		}
		baza.Close()
		if err := os.Chmod(put, 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(mapa, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(mapa, 0o755) })
		if f, err := os.Create(filepath.Join(mapa, "proba")); err == nil {
			f.Close()
			t.Skip("mapa samo za čitanje ipak prima datoteke (pokrenuto kao root?)")
		}
		if n, err := s.ExportFile(ctxRub, put, []string{"ocitanja/16/2026"}); err == nil || n != 0 || !strings.Contains(err.Error(), "readonly") {
			t.Errorf("s oznakom %v: %d %v", sOznakom, n, err)
		}
	}
}
