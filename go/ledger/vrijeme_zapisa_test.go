package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"
)

// vrijemeProbe zada vrsti „proba” vrijeme iz polja kad, do kraja testa
func vrijemeProbe(t *testing.T) {
	t.Helper()
	PostaviVrijemeZapisa("proba", func(v Version) time.Time {
		var p struct {
			Kad time.Time `json:"kad"`
		}
		if json.Unmarshal(v.Payload, &p) != nil {
			return time.Time{}
		}
		return p.Kad
	})
	t.Cleanup(func() { PostaviVrijemeZapisa("proba", nil) })
}

func sKad(kad time.Time) string {
	return `{"kad":"` + kad.UTC().Format(time.RFC3339Nano) + `"}`
}

// Verzija kojoj je vrijeme u sadržaju više od pet minuta ispred oznake ne
// ulazi ni danas ni kad to vrijeme dođe. Vrsta bez zadanog vremena i vrijeme
// koje se ne da pročitati prolaze.
func TestVrijemeUZapisu(t *testing.T) {
	vrijemeProbe(t)
	db := openTestDB(t)
	rec := New(db, "laptop-a")
	sada := time.Now()
	napisana := sada.Add(-time.Hour).Truncate(time.Millisecond)
	verzija := func(red, entitet, sadrzaj string) Version {
		return Version{VersionID: oznakaU(napisana, red), Entity: entitet, EntityID: red, NodeID: "ured-a", Payload: json.RawMessage(sadrzaj)}
	}
	var sve []Version
	for _, p := range []struct {
		v      Version
		razlog error
	}{
		{verzija("000000000001", "proba", sKad(napisana.Add(-time.Minute))), nil},
		{verzija("000000000002", "proba", sKad(napisana.Add(NajviseUnaprijed))), nil},
		{verzija("000000000003", "proba", sKad(napisana.Add(NajviseUnaprijed+time.Nanosecond))), ErrZapisIspredOznake},
		{verzija("000000000004", "proba", `{"kad":"nije vrijeme"}`), nil},
		{verzija("000000000005", "druga", sKad(napisana.Add(24*time.Hour))), nil},
		{verzija("000000000006", "proba", `{}`), nil},
	} {
		for _, sat := range []time.Time{sada, sada.AddDate(0, 1, 0)} {
			if err := ProvjeriPrimljenu(p.v, "laptop-a", sat); !errors.Is(err, p.razlog) {
				t.Errorf("%s %s, sat %s: %v, očekivano %v", p.v.Entity, p.v.Payload, sat, err, p.razlog)
			}
		}
		sve = append(sve, p.v)
	}
	if n, err := rec.Apply(t.Context(), sve); err != nil || n != 5 {
		t.Fatalf("upisano %d, %v; očekivano 5", n, err)
	}
	// u knjigu je mogla ući prije ove provjere
	losa := uVremenu(t, rec, "ured-a", "stara", sKad(sada.Add(24*time.Hour)), false, napisana.Add(time.Millisecond))
	if n, primjeri, err := rec.NeispravneUKnjizi(t.Context(), sada, 5); err != nil || n != 1 || len(primjeri) != 1 || primjeri[0].VersionID != losa {
		t.Errorf("neispravnih %d %v, %v", n, primjeri, err)
	}
	if n, err := obrisiNeispravne(rec, t.Context(), sada, false); err != nil || n != 1 {
		t.Errorf("obrisano %d, %v; očekivana 1", n, err)
	}
	if n := brojVerzija(t, db); n != 5 {
		t.Errorf("u knjizi %d verzija, očekivano 5", n)
	}
}

// Razlozi idu redom: dok oznaka ne valja ili joj vrijeme tek dolazi, vrijeme
// u sadržaju se ne javlja, jer takvu verziju primatelj ne smije zapamtiti kao
// odbijenu
func TestVrijemeUZapisuUzKrivuOznaku(t *testing.T) {
	vrijemeProbe(t)
	sada := time.Now()
	daleko := json.RawMessage(sKad(sada.AddDate(1, 0, 0)))
	for _, p := range []struct {
		id, autor string
		razlog    error
	}{
		{"x", "ured-a", ErrOblikOznake},
		{oznakaU(sada, "000000000001"), "ured|a", ErrOblikAutora},
		{oznakaU(sada.Add(time.Hour), "000000000001"), "ured-a", ErrIzBuducnosti},
		{oznakaU(sada.Add(time.Hour), "000000000001"), "laptop-a", ErrVlastitaUnaprijed},
		{oznakaU(sada, "000000000001"), "ured-a", ErrZapisIspredOznake},
	} {
		v := Version{VersionID: p.id, Entity: "proba", EntityID: "z", NodeID: p.autor, Payload: daleko}
		err := ProvjeriPrimljenu(v, "laptop-a", sada)
		if !errors.Is(err, p.razlog) || NeispravnaSOznakom(err) != (p.razlog == ErrZapisIspredOznake) {
			t.Errorf("%s %s: %v, očekivano %v", p.id, p.autor, err, p.razlog)
		}
	}
}

// Ni vlastita se ne upiše: druga računala je ne bi primila nikad
func TestVlastitaSVremenomIspred(t *testing.T) {
	vrijemeProbe(t)
	db := openTestDB(t)
	rec := New(db, "laptop-a")
	upisi := func(kad time.Time) error {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck // nakon Commita ne radi ništa
		if _, err := rec.Record(t.Context(), tx, "proba", "z", map[string]any{"kad": kad}); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := upisi(time.Now().Add(time.Hour)); !errors.Is(err, ErrZapisIspredOznake) {
		t.Errorf("upis: %v", err)
	}
	if err := upisi(time.Now()); err != nil {
		t.Error(err)
	}
	if n := brojVerzija(t, db); n != 1 {
		t.Errorf("u knjizi %d verzija, očekivana 1", n)
	}
}

// Kad je zadnja verzija zapisa neispravna po vremenu u sadržaju, sažimanje i
// brisanja uz nju čuvaju zadnju ispravnu, i zadnju ispravnu autora u kanalu.
// Bez toga bi brisanje neispravnih odnijelo zapis, a granica bi pala.
func TestSazimanjeUzVrijemeUZapisu(t *testing.T) {
	vrijemeProbe(t)
	brisanja := map[string]func(*Recorder) error{
		"sažimanje": func(r *Recorder) error {
			_, err := r.Compact(t.Context(), time.Now().AddDate(0, 0, -90))
			return err
		},
		"sažimanje po ključu": func(r *Recorder) error {
			_, err := r.Compact(t.Context(), time.Now().AddDate(0, 0, -90), ZadrziPo{"proba", "$.kod"})
			return err
		},
		"prorjeđivanje zamijenjenih": func(r *Recorder) error {
			_, err := r.ProrijediZamijenjene(t.Context(), "proba")
			return err
		},
		"prorjeđivanje": func(r *Recorder) error {
			_, err := r.Prorijedi(t.Context(), "proba", time.Now())
			return err
		},
		"brisanje zapisa": func(r *Recorder) error {
			_, err := r.ObrisiSVerzijama(t.Context(), "proba", []string{"z"}, nil)
			return err
		},
	}
	for ime, obrisi := range brisanja {
		r := New(openTestDB(t), "laptop-a")
		sada := time.Now()
		uVremenu(t, r, "laptop-b", "z", `{"a":"0"}`, false, sada.Add(-4*time.Hour))
		ispravna := uVremenu(t, r, "laptop-b", "z", `{"a":"1"}`, false, sada.Add(-3*time.Hour))
		losa := uVremenu(t, r, "laptop-b", "z", sKad(sada.Add(48*time.Hour)), false, sada.Add(-2*time.Hour))
		if err := obrisi(r); err != nil {
			t.Fatalf("%s: %v", ime, err)
		}
		if h := povijestZapisa(t, r, "z"); !slices.Equal(h, []string{losa, ispravna}) {
			t.Errorf("%s: ostale su %v, a ne %v", ime, h, []string{losa, ispravna})
		}
		// granica sadržaj ne gleda, pa je pomiče i neispravna
		if g, err := r.Frontier(t.Context()); err != nil || len(g) != 1 || !slices.Contains(slices.Collect(maps.Values(g)), losa) {
			t.Errorf("%s: granica %v, %v", ime, g, err)
		}
		if err := r.DeleteVersion(t.Context(), ispravna); !errors.Is(err, ErrVazecaVerzija) {
			t.Errorf("%s: brisanje zadnje ispravne: %v", ime, err)
		}
	}
}

// Isto za verziju koju čuva pravilo: uz neispravnu s istim ključem ostaje i
// zadnja ispravna s njim
func TestSazimanjePoKljucuUzVrijemeUZapisu(t *testing.T) {
	vrijemeProbe(t)
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	uVremenu(t, r, "laptop-b", "z", `{"kod":"K1","a":1}`, false, sada.Add(-5*time.Hour))
	ispravna := uVremenu(t, r, "laptop-b", "z", `{"kod":"K1","a":2}`, false, sada.Add(-4*time.Hour))
	losa := uVremenu(t, r, "laptop-b", "z", `{"kod":"K1",`+sKad(sada.Add(48 * time.Hour))[1:], false, sada.Add(-3*time.Hour))
	nacrt := uVremenu(t, r, "laptop-b", "z", `{"kod":""}`, false, sada.Add(-2*time.Hour))
	if _, err := r.Compact(t.Context(), sada, ZadrziPo{"proba", "$.kod"}); err != nil {
		t.Fatal(err)
	}
	if h := povijestZapisa(t, r, "z"); !slices.Equal(h, []string{nacrt, losa, ispravna}) {
		t.Errorf("ostale su %v", h)
	}
}

// Spomenik na kojem stoji zadnje ispravno od autora ostaje i kad je iza njega
// neispravna verzija
func TestBrisanjeSpomenikaUzVrijemeUZapisu(t *testing.T) {
	vrijemeProbe(t)
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	uVremenu(t, r, "laptop-b", "stari", `{}`, true, sada.Add(-4*time.Hour))
	spomenik := uVremenu(t, r, "laptop-b", "z", `{}`, true, sada.Add(-3*time.Hour))
	uVremenu(t, r, "laptop-b", "drugi", sKad(sada.Add(48*time.Hour)), false, sada.Add(-2*time.Hour))
	if n, err := r.SpomeniciZaBrisanje(t.Context()); err != nil || n != 1 {
		t.Errorf("za brisanje %d, %v; očekivan 1", n, err)
	}
	if n, err := r.PurgeArchived(t.Context()); err != nil || n != 1 {
		t.Errorf("obrisano %d, %v; očekivan 1", n, err)
	}
	if h := povijestZapisa(t, r, "z"); !slices.Equal(h, []string{spomenik}) {
		t.Errorf("ostale su %v", h)
	}
}

// Kad se knjiga ne da pročitati, nijedno brisanje ne nastavlja bez popisa
// neispravnih
func TestBrisanjaKadSeVrijemeNeDaProcitati(t *testing.T) {
	vrijemeProbe(t)
	db := openTestDB(t)
	r := New(db, "laptop-a")
	id := uVremenu(t, r, "laptop-b", "z", `{}`, false, time.Now().Add(-time.Hour))
	uVremenu(t, r, "laptop-b", "z", `{}`, false, time.Now())
	if _, err := db.Exec(`UPDATE record_versions SET schema_version = 'x' WHERE version_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for ime, f := range map[string]func() error{
		"Compact":              func() error { _, err := r.Compact(ctx, time.Now()); return err },
		"Compactable":          func() error { _, err := r.Compactable(ctx, time.Now()); return err },
		"Prorijedi":            func() error { _, err := r.Prorijedi(ctx, "proba", time.Now()); return err },
		"ProrijediZamijenjene": func() error { _, err := r.ProrijediZamijenjene(ctx, "proba"); return err },
		"PurgeArchived":        func() error { _, err := r.PurgeArchived(ctx); return err },
		"SpomeniciZaBrisanje":  func() error { _, err := r.SpomeniciZaBrisanje(ctx); return err },
		"DeleteVersion":        func() error { return r.DeleteVersion(ctx, id) },
		"ObrisiSVerzijama": func() error {
			_, err := r.ObrisiSVerzijama(ctx, "proba", []string{"z"}, func(context.Context, *sql.Tx, []string) (int64, error) { return 0, nil })
			return err
		},
	} {
		if err := f(); err == nil {
			t.Errorf("%s: nema greške", ime)
		}
	}
	if n := brojVerzija(t, db); n != 2 {
		t.Errorf("u knjizi %d verzija, očekivane 2", n)
	}
}

// Zadnji ispravni upis autora u kanalu ne briše se ni kad je iza njega
// njegova neispravna verzija drugog zapisa
func TestBrisanjeZadnjegIspravnogUpisa(t *testing.T) {
	vrijemeProbe(t)
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	zadnji := uVremenu(t, r, "laptop-b", "z", `{"a":1}`, false, sada.Add(-4*time.Hour))
	uVremenu(t, r, "laptop-c", "z", `{"a":2}`, false, sada.Add(-3*time.Hour))
	uVremenu(t, r, "laptop-b", "drugi", sKad(sada.Add(48*time.Hour)), false, sada.Add(-2*time.Hour))
	if err := r.DeleteVersion(t.Context(), zadnji); !errors.Is(err, ErrZadnjiUpisCvora) {
		t.Errorf("brisanje: %v", err)
	}
}
