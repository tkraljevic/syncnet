package ledger

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// nestaoSat je knjiga u kojoj zapis z pokazuje verziju s računala kojem je
// sat bio dva dana naprijed, a ispravak s ovog računala stoji iza nje samo
// po vremenu pisanja. Zapis drugi je uredan i drži zadnju verziju oba
// autora u kanalu, da je ne čuva granica razmjene.
func nestaoSat(t *testing.T) (r *Recorder, stara, ispravak, vidljiva string) {
	t.Helper()
	r = New(openTestDB(t), "laptop-a")
	sad := time.Now()
	davno := sad.AddDate(0, 0, -200)
	ubaci := func(kad time.Time, n, autor, zapis, prije string) string {
		t.Helper()
		id := oznakaU(kad, n)
		uSatPod(t, r.db, id, autor, kanalSata, zapis, davno.UTC())
		if _, err := r.db.Exec(`UPDATE record_versions SET supersedes = ? WHERE version_id = ?`, prije, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	stara = ubaci(davno, "000000000001", "laptop-a", "z", "")
	vidljiva = ubaci(davno.Add(48*time.Hour), "000000000002", "laptop-b", "z", stara)
	ispravak = ubaci(davno.Add(time.Hour), "000000000003", "laptop-a", "z", vidljiva)
	ubaci(davno.Add(72*time.Hour), "000000000004", "laptop-a", "drugi", "")
	ubaci(davno.Add(73*time.Hour), "000000000005", "laptop-b", "treci", "")
	return r, stara, ispravak, vidljiva
}

func imaVerziju(t *testing.T, r *Recorder, id string) bool {
	t.Helper()
	var ima bool
	if err := r.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM record_versions WHERE version_id = ?)`, id).Scan(&ima); err != nil {
		t.Fatal(err)
	}
	return ima
}

// Sažimanje i brisanje jedne verzije ostavljaju nestao ispravak dok ga
// administrator ne pregleda; pregled prije sažimanja broji isto. Poslije
// pregleda ispravak odlazi kao i druge stare verzije.
func TestNestaoIspravakOstajeDoPregleda(t *testing.T) {
	ctx := context.Background()
	r, stara, ispravak, _ := nestaoSat(t)
	rok := time.Now().AddDate(0, 0, -90)
	if err := r.DeleteVersion(ctx, ispravak); !errors.Is(err, ErrNepregledanIspravak) {
		t.Errorf("brisanje nestalog ispravka: %v", err)
	}
	sazmi := func(ocekivano int) {
		t.Helper()
		if n, err := r.Compactable(ctx, rok); err != nil || n != ocekivano {
			t.Errorf("za sažimanje %d, %v; očekivano %d", n, err, ocekivano)
		}
		if n, err := r.Compact(ctx, rok); err != nil || int(n) != ocekivano {
			t.Errorf("sažeto %d, %v; očekivano %d", n, err, ocekivano)
		}
	}
	sazmi(1)
	if imaVerziju(t, r, stara) || !imaVerziju(t, r, ispravak) {
		t.Error("sažimanje mora obrisati staru verziju, a ostaviti nestao ispravak")
	}
	if err := r.OznaciPregledanim(ctx, ispravak, "Ana Anić"); err != nil {
		t.Fatal(err)
	}
	if err := r.OznaciPregledanim(ctx, ispravak, "Ana Anić"); !errors.Is(err, ErrNijeNestao) {
		t.Errorf("drugo označavanje: %v", err)
	}
	sazmi(1)
	if imaVerziju(t, r, ispravak) {
		t.Error("pregledan ispravak nije sažet")
	}
}

// Ispravak prestaje biti nestao kad se zapis ponovno upiše, a uredne
// verzije to nikad nisu, pa ih se ne može ni označiti.
func TestNestaoIspravakNakonPonovnogUpisa(t *testing.T) {
	ctx := context.Background()
	r, stara, ispravak, vidljiva := nestaoSat(t)
	zapisi := func() map[string]bool {
		t.Helper()
		m, err := NepregledaniZapisi(ctx, r.db, "proba")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := zapisi(); len(m) != 1 || !m["z"] {
		t.Errorf("zapisi s nestalim ispravkom: %v", m)
	}
	if m, err := NepregledaniZapisi(ctx, r.db, "stations"); err != nil || len(m) != 0 {
		t.Errorf("drugi entitet: %v, %v", m, err)
	}
	for _, id := range []string{stara, vidljiva, "nema je"} {
		if err := r.OznaciPregledanim(ctx, id, "Ana Anić"); !errors.Is(err, ErrNijeNestao) {
			t.Errorf("%s označena: %v", id, err)
		}
	}
	popis := func() []Version {
		t.Helper()
		v, err := r.NepregledaniIspravci(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := popis(); len(v) != 1 || v[0].VersionID != ispravak || v[0].Supersedes != vidljiva {
		t.Errorf("popis: %+v", v)
	}
	pisiSat(t, r, kanalSata, "z", "ponovno")
	if v := popis(); len(v) != 0 {
		t.Errorf("popis nakon ponovnog upisa: %+v", v)
	}
	if m := zapisi(); len(m) != 0 {
		t.Errorf("nakon ponovnog upisa: %v", m)
	}
	if err := r.DeleteVersion(ctx, ispravak); err != nil {
		t.Errorf("brisanje verzije koja više nije nestala: %v", err)
	}
}

// Brisanje kanala broji tuđe nepregledane ispravke; vlastiti ostaju u knjizi
func TestNepregledanihUKanalu(t *testing.T) {
	ctx := context.Background()
	r, _, ispravak, _ := nestaoSat(t)
	for autor, ocekivano := range map[string]int{"laptop-a": 0, "laptop-c": 1} {
		if n, err := New(r.db, autor).NepregledanihUKanalu(ctx, r.db, kanalSata); err != nil || n != ocekivano {
			t.Errorf("%s: %d, %v; očekivano %d", autor, n, err, ocekivano)
		}
	}
	if n, err := New(r.db, "laptop-c").NepregledanihUKanalu(ctx, r.db, "ocitanja/16/2025"); err != nil || n != 0 {
		t.Errorf("drugi kanal: %d, %v", n, err)
	}
	if err := r.OznaciPregledanim(ctx, ispravak, "Ana Anić"); err != nil {
		t.Fatal(err)
	}
	if n, err := New(r.db, "laptop-c").NepregledanihUKanalu(ctx, r.db, kanalSata); err != nil || n != 0 {
		t.Errorf("nakon pregleda: %d, %v", n, err)
	}
}

// Traženje nestalih ispravaka ide svojim indeksom, a ne kroz cijelu knjigu
func TestNestaliIdeSvojimIndeksom(t *testing.T) {
	r, _, _, _ := nestaoSat(t)
	mozda, _, err := mozdaNepregledan(context.Background(), r.db, "record_versions")
	if err != nil {
		t.Fatal(err)
	}
	// prolazak ovog indeksa čita samo nestale ispravke, jer je djelomičan
	for korak, upit := range map[string]string{
		"SEARCH v USING":                                        `SELECT v.entity_id FROM record_versions v WHERE v.entity = 'proba' AND ` + nestao("v"),
		"SCAN record_versions USING INDEX":                      upitNepregledanih(nestao("record_versions")),
		"SCAN record_versions USING INDEX idx_versions_nestale": upitNepregledanih(strings.ReplaceAll(mozda, "?", "'[]'")),
	} {
		if plan := planUpita(t, r, upit); !strings.Contains(plan, korak) || !strings.Contains(plan, "idx_versions_nestale") {
			t.Errorf("plan upita:\n%s", plan)
		}
	}
}

func planUpita(t *testing.T, r *Recorder, upit string) string {
	t.Helper()
	rows, err := r.db.Query(`EXPLAIN QUERY PLAN ` + upit)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	plan := ""
	for rows.Next() {
		var a, b, c int
		var korak string
		if err := rows.Scan(&a, &b, &c, &korak); err != nil {
			t.Fatal(err)
		}
		plan += korak + "\n"
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return plan
}

// Kad se knjiga ne da pročitati ili oznaka upisati, svaka radnja javi grešku
func TestNestaliGreske(t *testing.T) {
	ctx := context.Background()
	r, _, ispravak, _ := nestaoSat(t)
	if _, err := r.db.Exec(`CREATE TABLE pregledani_ispravci (version_id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if err := r.OznaciPregledanim(ctx, ispravak, "Ana Anić"); err == nil || errors.Is(err, ErrNijeNestao) {
		t.Errorf("tablica bez stupaca: %v", err)
	}
	if _, err := r.db.Exec(`DROP TABLE record_versions`); err != nil {
		t.Fatal(err)
	}
	greske := func(opis string) {
		t.Helper()
		_, errZ := NepregledaniZapisi(ctx, r.db, "proba")
		_, errK := r.NepregledanihUKanalu(ctx, r.db, kanalSata)
		_, errB := r.Compactable(ctx, time.Now())
		_, errS := r.Compact(ctx, time.Now())
		_, errP := r.NepregledaniIspravci(ctx)
		for i, err := range []error{errZ, errK, errB, errS, errP, r.OznaciPregledanim(ctx, ispravak, "Ana Anić"), r.DeleteVersion(ctx, ispravak)} {
			if err == nil || errors.Is(err, ErrNijeNestao) {
				t.Errorf("%s, radnja %d: %v", opis, i, err)
			}
		}
	}
	greske("bez knjige")
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	greske("zatvorena baza")
}

// Kad se oznake pregledanih ne daju pročitati, ispravak se ne briše
func TestBrisanjeUzNecitljiveOznakePregledanih(t *testing.T) {
	ctx := context.Background()
	r, _, ispravak, _ := nestaoSat(t)
	if _, err := r.db.Exec(`CREATE TABLE pregledani_ispravci (x TEXT); INSERT INTO pregledani_ispravci (x) VALUES ('{'); ALTER TABLE pregledani_ispravci ADD COLUMN version_id TEXT AS (json(x))`); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteVersion(ctx, ispravak); err == nil || errors.Is(err, ErrNepregledanIspravak) {
		t.Errorf("brisanje: %v", err)
	}
	if !imaVerziju(t, r, ispravak) {
		t.Error("ispravak je obrisan")
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.jeNepregledan(ctx, r.db, ispravak); err == nil {
		t.Error("zatvorena baza ne javlja grešku")
	}
}

// Brisanje koje je stalo ispred drugog brisanja istog zapisa nije nestalo:
// zapis je ionako obrisan. Kad je samo jedno od toga brisanje, jest.
func TestBrisanjeIspredBrisanjaNijeNestalo(t *testing.T) {
	ctx := context.Background()
	for _, x := range []struct{ ispravak, vidljiva, nestalo bool }{
		{true, true, false}, {true, false, true}, {false, true, true}, {false, false, true},
	} {
		r, _, ispravak, vidljiva := nestaoSat(t)
		for id, obrisana := range map[string]bool{ispravak: x.ispravak, vidljiva: x.vidljiva} {
			if _, err := r.db.Exec(`UPDATE record_versions SET archived = ? WHERE version_id = ?`, obrisana, id); err != nil {
				t.Fatal(err)
			}
		}
		if ceka, err := r.jeNepregledan(ctx, r.db, ispravak); err != nil || ceka != x.nestalo {
			t.Errorf("%+v: nestao %v, %v", x, ceka, err)
		}
	}
}
