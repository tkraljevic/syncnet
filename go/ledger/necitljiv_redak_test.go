package ledger

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"
)

// retciKnjige su svi retci knjige kakvi jesu, s vremenom kao tekstom
func retciKnjige(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT version_id || ' ' || entity || ' ' || entity_id || ' ' || node_id || ' ' || archived || ' ' || payload || ' ' || created_at || ' ' || schema_version || ' ' || channel
		FROM record_versions ORDER BY version_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// uzNemoguca pusti test uz vrijeme iznad i ispod godina od 1. do 9999.;
// godinu 0 baza zna pročitati, a 10000. ne
func uzNemoguca(t *testing.T, test func(t *testing.T, nemoguce time.Time)) {
	for ime, godina := range map[string]int{"godina 10000": 10000, "godina 0": 0} {
		t.Run(ime, func(t *testing.T) { test(t, time.Date(godina, 6, 1, 0, 0, 0, 0, time.UTC)) })
	}
}

// knjigaSNecitljivim ima zapis z-1 s dvije ispravne verzije (stara, dobra) i
// trećom, najnovijom, s nemogućim vremenom nastanka: spomenik
// novije sheme od autora cvor-a, koji je napisao i staru
func knjigaSNecitljivim(t *testing.T, nemoguce time.Time) (db *sql.DB, rec *Recorder, stara, dobra, losa string) {
	t.Helper()
	const kanal = "ocitanja/16/2026"
	prije := time.Now().UTC().Add(-60 * 24 * time.Hour)
	stara, dobra, losa = oznakaU(prije, "000000000001"), oznakaU(prije.Add(time.Hour), "000000000002"), oznakaU(prije.Add(2*time.Hour), "000000000003")
	db = openTestDB(t)
	rec = New(db, "laptop-a")
	upisi := func(id, autor, sadrzaj string, spomenik, shema int, nastala time.Time) {
		if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'necitljivi', 'z-1', ?, '', ?, ?, ?, ?, ?)`, id, autor, spomenik, sadrzaj, nastala, shema, kanal); err != nil {
			t.Fatal(err)
		}
	}
	upisi(stara, "cvor-a", `{"naziv":"stari"}`, 0, 1, prije)
	upisi(dobra, "cvor-b", `{"naziv":"dobar","novo":1}`, 0, 1, prije.Add(time.Hour))
	upisi(losa, "cvor-a", `{"naziv":"los","podmetnuto":1}`, 1, 9, nemoguce)
	return db, rec, stara, dobra, losa
}

// Verzija s nečitljivim vremenom nastanka nije zadnja verzija zapisa ni kad
// joj je oznaka najveća: ne čita se kao zadnja, ne pomiče granicu, ne šalje
// se, ne ulazi u brojke i ne prenosi polja. Redak ostaje kakav jest.
func TestNecitljivaVerzijaNijeZadnja(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx := context.Background()
		const kanal = "ocitanja/16/2026"
		db, rec, stara, dobra, _ := knjigaSNecitljivim(t, nemoguce)
		prije := retciKnjige(t, db)

		if v, err := rec.Latest(ctx, "necitljivi", "z-1"); err != nil || v == nil || v.VersionID != dobra {
			t.Errorf("Latest: %+v, %v", v, err)
		}
		if vv, err := rec.LatestOf(ctx, []string{"necitljivi"}); err != nil || oznake(vv) != oznake([]Version{{VersionID: dobra}}) {
			t.Errorf("LatestOf: %v, %v", vv, err)
		}
		if m, err := rec.ZadnjeZapisa(ctx, "necitljivi", []string{"z-1"}); err != nil || m["z-1"].VersionID != dobra {
			t.Errorf("ZadnjeZapisa: %v, %v", m, err)
		}
		if vv, err := rec.Recent(ctx, []string{"necitljivi"}, "", time.Time{}, time.Time{}, 1); err != nil || len(vv) != 1 || vv[0].VersionID != dobra {
			t.Errorf("Recent: %v, %v", vv, err)
		}
		granica, err := rec.Frontier(ctx)
		if err != nil || len(granica) != 2 || granica[FrontierKey("cvor-a", kanal)] != stara || granica[FrontierKey("cvor-b", kanal)] != dobra {
			t.Errorf("granica: %v, %v", granica, err)
		}
		if vv, err := rec.Delta(ctx, nil, nil, 1); err != nil || len(vv) != 2 {
			t.Errorf("delta: %v, %v", vv, err)
		}
		if st, err := rec.Stats(ctx); err != nil || st.Versions != 3 || st.Tombstones != 0 || st.Oldest == nil {
			t.Errorf("brojke: %+v, %v", st, err)
		}
		if err := rec.UcitajNovosti(ctx); err != nil || len(rec.Novosti()) != 0 {
			t.Errorf("novosti: %v, %v", rec.Novosti(), err)
		}
		if got := retciKnjige(t, db); !slices.Equal(got, prije) {
			t.Errorf("knjiga se promijenila:\n%v\n%v", prije, got)
		}

		// nova verzija nastavlja na zadnju ispravnu
		nova, err := rec.Record(ctx, db, "necitljivi", "z-1", stariZapis{Naziv: "novi"})
		if err != nil {
			t.Fatal(err)
		}
		if v, err := rec.Latest(ctx, "necitljivi", "z-1"); err != nil || v.VersionID != nova || v.Supersedes != dobra {
			t.Errorf("nova verzija: %+v, %v", v, err)
		}
		if m := payloadMapa(t, rec, "necitljivi", "z-1"); m["podmetnuto"] != nil || m["novo"] != float64(1) {
			t.Errorf("prenesena polja: %v", m)
		}
	})
}

// Broj zapisa koji čekaju nadogradnju gleda zadnju čitljivu verziju
func TestCekaNadogradnjuUzNecitljivu(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx := context.Background()
		db, rec, _, _, losa := knjigaSNecitljivim(t, nemoguce)
		prije := time.Now().UTC().Add(-90 * 24 * time.Hour)
		if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
		VALUES (?, 'necitljivi', 'z-2', 'cvor-b', '', 0, '{}', ?, 5, ''), (?, 'necitljivi', 'z-2', 'cvor-b', '', 1, '{}', ?, 1, ''),
			(?, 'samo_necitljiv', 'z-3', 'cvor-b', '', 0, '{}', ?, 1, '')`,
			oznakaU(prije, "000000000011"), prije, oznakaU(prije.Add(time.Hour), "000000000012"), nemoguce, oznakaU(prije.Add(time.Hour), "000000000013"), nemoguce); err != nil {
			t.Fatal(err)
		}
		if err := rec.UcitajNovosti(ctx); err != nil {
			t.Fatal(err)
		}
		if n, err := rec.CekaNadogradnju(ctx); err != nil || n != 1 {
			t.Errorf("čeka %d, %v; očekivan samo z-2 (uz %s)", n, err, losa)
		}
		var n int
		if err := db.QueryRow(zapisaNepoznatog, "samo_necitljiv").Scan(&n); err != nil || n != 0 {
			t.Errorf("zapisa samo s nečitljivom verzijom: %d, %v", n, err)
		}
	})
}

// Sažimanje i prorjeđivanje uz nečitljivu verziju na vrhu ostave zadnju
// ispravnu verziju zapisa i samu nečitljivu
func TestSazimanjeUzNecitljivu(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx := context.Background()
		for ime, brisi := range map[string]func(*Recorder) error{
			"Compact": func(r *Recorder) error { _, err := r.Compact(ctx, time.Now()); return err },
			"ZadrziPo": func(r *Recorder) error {
				_, err := r.Compact(ctx, time.Now(), ZadrziPo{Entity: "necitljivi", Kljuc: "$.grupa"})
				return err
			},
			"ProrijediZamijenjene": func(r *Recorder) error { _, err := r.ProrijediZamijenjene(ctx, "necitljivi"); return err },
			"Prorijedi":            func(r *Recorder) error { _, err := r.Prorijedi(ctx, "necitljivi", time.Now()); return err },
			"PurgeArchived":        func(r *Recorder) error { _, err := r.PurgeArchived(ctx); return err },
		} {
			db, rec, _, dobra, losa := knjigaSNecitljivim(t, nemoguce)
			// iza dobre i loše stoji po jedna novija verzija istog autora u drugom
			// zapisu, pa ih granica sama ne čuva
			for i, autor := range []string{"cvor-a", "cvor-b"} {
				v := Version{VersionID: oznakaU(time.Now().Add(-time.Hour), "00000000002"+string(rune('0'+i))), Entity: "drugi", EntityID: "d-" + autor, NodeID: autor, Channel: "ocitanja/16/2026", CreatedAt: time.Now()}
				ubaciMimoProvjere(t, db, v)
			}
			if err := brisi(rec); err != nil {
				t.Fatal(ime, err)
			}
			ostalo := func(id string) bool {
				var n int
				if err := db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE version_id = ?`, id).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n == 1
			}
			if !ostalo(losa) {
				t.Errorf("%s: nečitljiva verzija je obrisana", ime)
			}
			// Prorijedi briše i zadnje verzije zapisa, to mu je posao
			if ime != "Prorijedi" && !ostalo(dobra) {
				t.Errorf("%s: zadnja ispravna verzija je obrisana", ime)
			}
		}
	})
}

// Pravilo ZadrziPo čuva zadnju ispravnu verziju svake skupine, a ne
// nečitljivu iza nje
func TestZadrziPoUzNecitljivu(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx := context.Background()
		db := openTestDB(t)
		rec := New(db, "laptop-a")
		prije := time.Now().UTC().Add(-60 * 24 * time.Hour)
		id := func(n int) string { return oznakaU(prije.Add(time.Duration(n)*time.Hour), "000000000001") }
		for i, r := range []struct {
			sadrzaj string
			nastala time.Time
		}{{`{"grupa":"a"}`, prije}, {`{"grupa":"a"}`, nemoguce}, {`{"grupa":"b"}`, prije}, {`{"grupa":"b"}`, prije}} {
			if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'skupine', 'z-1', 'cvor-a', '', 0, ?, ?, 1, '')`, id(i), r.sadrzaj, r.nastala); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := rec.Compact(ctx, time.Now(), ZadrziPo{Entity: "skupine", Kljuc: "$.grupa"}); err != nil || n != 1 {
			t.Fatalf("obrisano %d, %v", n, err)
		}
		if v, err := rec.Since(ctx, "", 0); err != nil || oznake(v) != oznake([]Version{{VersionID: id(0)}, {VersionID: id(3)}}) {
			t.Errorf("ostalo: %v, %v", v, err)
		}
	})
}

// Zadnja ispravna verzija živog zapisa ne da se obrisati ni kad je iza nje
// nečitljiva
func TestBrisanjeVerzijeUzNecitljivu(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx := context.Background()
		db, rec, stara, dobra, _ := knjigaSNecitljivim(t, nemoguce)
		prije := retciKnjige(t, db)
		for _, id := range []string{stara, dobra} {
			if err := rec.DeleteVersion(ctx, id); err == nil {
				t.Errorf("verzija %s je obrisana", id)
			}
		}
		if got := retciKnjige(t, db); !slices.Equal(got, prije) {
			t.Errorf("knjiga se promijenila: %v", got)
		}
	})
}

// Razlog zašto se zadnja ispravna verzija ne briše je zapis, a ne autor, i kad
// autor ima novijih. Nečitljivi spomenik zapisa bez žive verzije ostaje, a
// čitanje od početka ne troši na njega ograničenje broja verzija.
func TestNecitljivaIzaZadnjeBezZiveIUzOgranicenje(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		ctx := context.Background()
		db := openTestDB(t)
		rec := New(db, "laptop-a")
		prije := time.Now().UTC().Add(-60 * 24 * time.Hour)
		id := func(n int) string { return oznakaU(prije.Add(time.Duration(n)*time.Hour), "000000000001") }
		upisi := func(n int, zapis string, spomenik int, nastala time.Time) {
			t.Helper()
			if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'necitljivi', ?, 'cvor-a', '', ?, '{}', ?, 1, '')`, id(n), zapis, spomenik, nastala); err != nil {
				t.Fatal(err)
			}
		}
		upisi(0, "samo-spomenik", 1, nemoguce)
		upisi(1, "ziv", 0, prije)
		upisi(2, "ziv", 0, nemoguce)
		upisi(3, "drugi", 0, prije)

		if err := rec.DeleteVersion(ctx, id(1)); !errors.Is(err, ErrVazecaVerzija) {
			t.Errorf("brisanje zadnje ispravne: %v", err)
		}
		if n, err := rec.SpomeniciZaBrisanje(ctx); n != 0 || err != nil {
			t.Errorf("spomenika za brisanje %d, %v", n, err)
		}
		if v, err := rec.Since(ctx, "", 1); err != nil || oznake(v) != oznake([]Version{{VersionID: id(1)}}) {
			t.Errorf("prva od početka: %v, %v", v, err)
		}
	})
}

// Polje koje se od poznatog razlikuje samo veličinom slova nije nepoznato, pa
// se u novu verziju ne prenosi; stvarno nepoznato ostaje
func TestPoljeDrukcijeSamoVelicinomSlova(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "stari")
	UmiroviPolja("polja_v", "ukinuto")
	novijaVerzija(t, rec, "polja_v", "v-1", `{"NAZIV":"x","Ukinuto":1,"Novo":2}`, 1)
	if _, err := rec.Record(context.Background(), db, "polja_v", "v-1", stariZapis{Naziv: "y"}); err != nil {
		t.Fatal(err)
	}
	m := payloadMapa(t, rec, "polja_v", "v-1")
	if m["NAZIV"] != nil || m["Ukinuto"] != nil || m["Novo"] != float64(2) || m["naziv"] != "y" {
		t.Errorf("sadržaj nove verzije: %v", m)
	}
	// poznato polje koje je u novoj verziji prazno, pa ga u njoj nema
	novijaVerzija(t, rec, "polja_v", "v-2", `{"naziv":"x","PRAG":7}`, 1)
	if _, err := rec.Record(context.Background(), db, "polja_v", "v-2", stariZapis{Naziv: "x"}); err != nil {
		t.Fatal(err)
	}
	if m := payloadMapa(t, rec, "polja_v", "v-2"); len(m) != 1 {
		t.Errorf("poznato polje je preneseno: %v", m)
	}
}

// Dva nepoznata polja koja se razlikuju samo veličinom slova prenose se oba
func TestNepoznataPoljaRazlikeUSlovima(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "stari")
	for i := range 20 { // redoslijed mape je slučajan
		novijaVerzija(t, rec, "polja_v2", "v-1", `{"naziv":"x","novo":1,"Novo":2}`, 1)
		if _, err := rec.Record(context.Background(), db, "polja_v2", "v-1", stariZapis{Naziv: "y"}); err != nil {
			t.Fatal(err)
		}
		if m := payloadMapa(t, rec, "polja_v2", "v-1"); m["novo"] != float64(1) || m["Novo"] != float64(2) || m["naziv"] != "y" {
			t.Fatalf("%d. put: %v", i, m)
		}
	}
}

// Vlastita verzija s nemogućim vremenom ne upisuje se, i to se javi: inače
// bi izmjena nestala bez poruke
func TestVlastitaVerzijaNemogucegVremena(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		db := openTestDB(t)
		rec := New(db, "laptop-a")
		v := Version{VersionID: oznakaU(time.Now(), "000000000001"), Entity: "drugi", EntityID: "d-1", NodeID: "laptop-a", Payload: []byte(`{}`), CreatedAt: nemoguce, SchemaVersion: 1}
		if err := rec.upisiVlastitu(context.Background(), db, v); !errors.Is(err, ErrVrijemeIzvan) || len(retciKnjige(t, db)) != 0 {
			t.Errorf("%v, u knjizi %v", err, retciKnjige(t, db))
		}
	})
}

// Redak s nemogućim vremenom čitanje prepozna i bez uvjeta u upitu
func TestCitanjeRetkaNemogucegVremena(t *testing.T) {
	uzNemoguca(t, func(t *testing.T, nemoguce time.Time) {
		db, _, _, _, losa := knjigaSNecitljivim(t, nemoguce)
		rows, err := db.Query(`SELECT `+columns+` FROM record_versions WHERE version_id = ?`, losa)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		if !rows.Next() {
			t.Fatal("retka nema")
		}
		if v, err := procitajVerziju(rows); !errors.Is(err, errNecitljivoVrijeme) || v.VersionID != losa {
			t.Errorf("%+v, %v", v, err)
		}
	})
}

// Popis zapisa koje sažimanje ne dira smije biti dulji od broja parametara
// koje baza prima u jednom upitu
func TestSazimanjeOsimMnogoZapisa(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	rec := New(db, "laptop-a")
	for _, id := range []string{"z-cuva", "z-sazme", "z-cuva", "z-sazme"} {
		if _, err := rec.Record(ctx, db, "zapisi", id, map[string]string{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	cuvaj := make([]string, 33000)
	for i := range cuvaj {
		cuvaj[i] = "x-" + strconv.Itoa(i)
	}
	cuvaj[len(cuvaj)-1] = "z-cuva"
	if n, err := rec.CompactOsim(ctx, time.Now().Add(time.Hour), cuvaj); err != nil || n != 1 {
		t.Fatalf("obrisano %d (%v), očekivana jedna", n, err)
	}
	if v, err := rec.History(ctx, "zapisi", "z-cuva"); err != nil || len(v) != 2 {
		t.Errorf("povijest zapisa s popisa: %d (%v)", len(v), err)
	}
}
