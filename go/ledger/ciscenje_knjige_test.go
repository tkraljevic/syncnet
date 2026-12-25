package ledger

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
		if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel, primljeno)
			VALUES (?, 'stations', ?, ?, '', 0, '{}', ?, 1, '', ?)`, id, id, autor, sada.UTC(), sada.UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := obrisiNeispravne(rec, ctx, sada, false); err != nil || n != 0 {
		t.Fatalf("prazna knjiga: %d %v", n, err)
	}
	dobra := oznakaU(sada.Add(-time.Hour), "000000000001")
	ubaci(dobra, "cvor-a")
	ubaci(oznakaU(sada.Add(NajviseUnaprijed-time.Second), "000000000002"), "cvor-a")
	ubaci("~", "cvor-a")
	ubaci("ffffffff-ffff-7fff-bfff-ffffffffffff", "cvor-a")
	ubaci(oznakaU(sada.Add(-2*time.Hour), "000000000003"), "cvor|a")
	n, err := obrisiNeispravne(rec, ctx, sada, false)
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
	if _, err := obrisiNeispravne(rec, ctx, sada, false); err == nil {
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
	if n, err := obrisiNeispravne(rec, context.Background(), time.Now(), false); err == nil || n != 0 {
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
	if n, err := obrisiNeispravne(r, ctx, time.Now(), true); n != 1 || err != nil {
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
	uSatPrimljeno(t, r, "laptop-b", "z3", time.Now().AddDate(1, 0, 0), time.Now())
	if n, err := obrisiNeispravne(r, ctx, time.Now().AddDate(0, -3, 0), false); n != 0 || !errors.Is(err, ErrSatKasni) {
		t.Errorf("uz sat koji kasni obrisano %d, %v", n, err)
	}
	if n := brojVerzija(t, r.db); n != 3 {
		t.Errorf("u knjizi %d verzija, očekivano 3", n)
	}
	if n, err := obrisiNeispravne(r, ctx, time.Now(), false); n != 1 || err != nil {
		t.Errorf("uz točan sat obrisano %d, %v", n, err)
	}
}

// uSatPrimljeno upiše verziju iz vremena kad kao da ju je ovo računalo
// upisalo u knjigu u času primljeno
func uSatPrimljeno(t *testing.T, r *Recorder, autor, zapis string, kad, primljeno time.Time) {
	t.Helper()
	id := uSat(t, r.db, autor, kanalSata, zapis, kad)
	if _, err := r.db.Exec(`UPDATE record_versions SET primljeno = ? WHERE version_id = ?`, primljeno.UTC(), id); err != nil {
		t.Fatal(err)
	}
}

// Sat kasni dva dana, a u to je vrijeme pisalo samo jedno računalo: ništa se
// ne briše, ni kad je program uz takav sat već nešto upisao
func TestCiscenjeUzSatKojiKasniJedanAutor(t *testing.T) {
	ctx := context.Background()
	kasni := time.Now().Add(-48 * time.Hour)
	for _, autor := range []string{"laptop-a", "laptop-b"} {
		for _, upisano := range []bool{false, true} {
			r := New(openTestDB(t), "laptop-a")
			for i := range 20 {
				kad := time.Now().Add(-time.Duration(i+1) * time.Minute)
				uSatPrimljeno(t, r, autor, fmt.Sprint("z", i), kad, kad)
			}
			ima := 20
			if upisano {
				uSatPrimljeno(t, r, "laptop-a", "novi", kasni, kasni)
				ima++
			}
			if n, err := obrisiNeispravne(r, ctx, kasni, false); n != 0 || !errors.Is(err, ErrSatKasni) {
				t.Errorf("%s, upisano %v: obrisano %d, %v", autor, upisano, n, err)
			}
			if n := brojVerzija(t, r.db); n != ima {
				t.Errorf("%s, upisano %v: u knjizi %d verzija, očekivano %d", autor, upisano, n, ima)
			}
		}
	}
}

// Verzije iz krive godine primljene uz točan sat brišu se i kad ih je
// napisalo više računala. Vlastite je upisao krivi sat, pa se brišu tek kad
// administrator potvrdi da je sat sada točan.
func TestCiscenjeKriveGodine(t *testing.T) {
	ctx := context.Background()
	sada := time.Now()
	r := New(openTestDB(t), "laptop-a")
	uSatPrimljeno(t, r, "laptop-b", "z1", sada.AddDate(1, 0, 0), sada.Add(-time.Hour))
	uSatPrimljeno(t, r, "laptop-c", "z2", sada.AddDate(2, 0, 0), sada.Add(-time.Hour))
	uSatPrimljeno(t, r, "laptop-b", "z3", sada.Add(-time.Hour), sada.Add(-time.Hour))
	if n, err := obrisiNeispravne(r, ctx, sada, false); n != 2 || err != nil {
		t.Errorf("tuđe: obrisano %d, %v", n, err)
	}
	uSatPrimljeno(t, r, "laptop-a", "z4", sada.AddDate(1, 0, 0), sada.AddDate(1, 0, 0))
	if n, err := obrisiNeispravne(r, ctx, sada, false); n != 0 || !errors.Is(err, ErrSatKasni) {
		t.Errorf("vlastita bez potvrde: obrisano %d, %v", n, err)
	}
	if n, err := obrisiNeispravne(r, ctx, sada, true); n != 1 || err != nil {
		t.Errorf("vlastita uz potvrdu: obrisano %d, %v", n, err)
	}
	if n := brojVerzija(t, r.db); n != 1 {
		t.Errorf("u knjizi %d verzija, očekivano 1", n)
	}
}

// Nakon ispravka sata program do ponovnog pokretanja daje oznake iz
// budućnosti, iako je primljeno točno: vlastita se verzija i tada briše tek
// uz potvrdu. Isto vrijedi za svaku verziju za koju se ne zna kad je
// upisana, i kad je autor samo jedan.
func TestCiscenjeVlastitihIBezVremenaPrimanja(t *testing.T) {
	ctx := context.Background()
	sada := time.Now()
	for ime, upisi := range map[string]func(*Recorder){
		"vlastita, primljeno točno": func(r *Recorder) { uSatPrimljeno(t, r, "laptop-a", "z", sada.Add(72*time.Hour), sada) },
		"tuđa bez primljeno":        func(r *Recorder) { uSat(t, r.db, "laptop-b", kanalSata, "z", sada.Add(72*time.Hour)) },
	} {
		r := New(openTestDB(t), "laptop-a")
		uSatPrimljeno(t, r, "laptop-c", "z1", sada.Add(72*time.Hour+time.Minute), sada) // sama bi se obrisala i bez potvrde
		upisi(r)
		if n, err := obrisiNeispravne(r, ctx, sada, false); n != 0 || !errors.Is(err, ErrSatKasni) {
			t.Errorf("%s: bez potvrde obrisano %d, %v", ime, n, err)
		}
		if n := brojVerzija(t, r.db); n != 2 {
			t.Errorf("%s: u knjizi %d verzija, očekivano 2", ime, n)
		}
		if n, err := obrisiNeispravne(r, ctx, sada, true); n != 2 || err != nil {
			t.Errorf("%s: uz potvrdu obrisano %d, %v", ime, n, err)
		}
	}
}

// Administrator prije potvrde vidi koliko je zapisa iz budućnosti, tko ih je
// napisao i od kojeg su do kojeg vremena
func TestVerzijeIzBuducnosti(t *testing.T) {
	ctx := context.Background()
	sada := time.Now().Truncate(time.Millisecond)
	r := New(openTestDB(t), "laptop-a")
	if b, err := r.VerzijeIzBuducnosti(ctx, sada); err != nil || b.Broj != 0 || b.Autori != nil {
		t.Errorf("prazna knjiga: %+v %v", b, err)
	}
	od, do := sada.Add(24*time.Hour+time.Minute), sada.AddDate(1, 0, 0)
	uSat(t, r.db, "laptop-c", kanalSata, "z1", od)
	uSat(t, r.db, "laptop-b", kanalSata, "z2", sada.AddDate(0, 1, 0))
	uSat(t, r.db, "laptop-c", kanalSata, "z3", do)
	uSat(t, r.db, "laptop-d", kanalSata, "z4", sada.Add(23*time.Hour))
	uSatPod(t, r.db, "~", "laptop-e", kanalSata, "z5", sada)
	uSat(t, r.db, "laptop|f", kanalSata, "z6", sada.Add(-time.Hour)) // neispravna, ali ne iz budućnosti
	b, err := r.VerzijeIzBuducnosti(ctx, sada)
	if err != nil || b.Broj != 3 || !slices.Equal(b.Autori, []string{"laptop-b", "laptop-c"}) || !b.Od.Equal(od) || !b.Do.Equal(do) {
		t.Errorf("%+v %v", b, err)
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.VerzijeIzBuducnosti(ctx, sada); err == nil {
		t.Error("zatvorena baza mora javiti grešku")
	}
}
