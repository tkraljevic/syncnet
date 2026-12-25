package ledger

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Sažimanje ostavlja zadnju verziju svakog zapisa i spomenike obrisanih;
// starije verzije istog zapisa nestaju, granica razmjene ostaje ista.
func TestSazimanjeOstavljaZadnjuVerzijuISpomenike(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()

	for _, prag := range []int{11, 12, 13} {
		if _, err := rec.Record(ctx, db, "stations", "st-1", probni{"Postaja A", prag}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rec.Record(ctx, db, "stations", "st-2", probni{"Dalj", 500}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Archive(ctx, db, "stations", "st-2", probni{"Dalj", 500}); err != nil {
		t.Fatal(err)
	}
	// sve je "staro": pomakni nastanak u prošlost
	if _, err := db.Exec(`UPDATE record_versions SET created_at = ?`, time.Now().AddDate(0, 0, -200)); err != nil {
		t.Fatal(err)
	}

	before, _ := rec.Frontier(ctx)
	if n, err := rec.Compactable(ctx, time.Now().AddDate(0, 0, -90)); err != nil || n != 3 {
		t.Fatalf("za brisanje bi trebale biti 3 verzije, javljeno %d (%v)", n, err)
	}
	n, err := rec.Compact(ctx, time.Now().AddDate(0, 0, -90))
	if err != nil || n != 3 {
		t.Fatalf("sažimanje: obrisano %d, %v", n, err)
	}

	latest, _ := rec.Latest(ctx, "stations", "st-1")
	if latest == nil || latest.Payload == nil {
		t.Fatal("zadnja verzija st-1 mora ostati")
	}
	var p probni
	if err := json.Unmarshal(latest.Payload, &p); err != nil || p.Prag != 13 {
		t.Errorf("zadnja verzija st-1 = %+v", p)
	}
	tomb, _ := rec.Latest(ctx, "stations", "st-2")
	if tomb == nil || !tomb.Archived {
		t.Error("spomenik obrisanog zapisa mora ostati")
	}
	hist, _ := rec.History(ctx, "stations", "st-1")
	if len(hist) != 1 {
		t.Errorf("povijest st-1 nakon sažimanja: %d verzija, očekivana 1", len(hist))
	}
	after, _ := rec.Frontier(ctx)
	if before["ured"] != after["ured"] {
		t.Errorf("granica se sažimanjem ne smije pomaknuti: %s → %s", before["ured"], after["ured"])
	}
	st, _ := rec.Stats(ctx)
	if st.Versions != 2 || st.Records != 2 || st.Tombstones != 1 {
		t.Errorf("brojke nakon sažimanja: %+v", st)
	}
}

// Prorjeđivanje briše stara izdanja cijela, a zadnju verziju autora ostavlja
// da se granica razmjene ne pomakne.
func TestProrjedjivanjeCuvaGranicu(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	for _, sat := range []string{"1", "2", "3"} {
		if _, err := rec.Record(ctx, db, "prognoza_izdanje", sat, probni{"izdanje", 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rec.Record(ctx, db, "stations", "st-1", probni{"Postaja B", 21}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE record_versions SET created_at = ?`, time.Now().AddDate(0, 0, -30)); err != nil {
		t.Fatal(err)
	}
	before, _ := rec.Frontier(ctx)
	n, err := rec.Prorijedi(ctx, "prognoza_izdanje", time.Now().AddDate(0, 0, -14))
	if err != nil || n != 3 {
		t.Fatalf("prorjeđivanje: obrisano %d, %v", n, err)
	}
	if st, _ := rec.Latest(ctx, "stations", "st-1"); st == nil {
		t.Error("ostali entiteti moraju ostati")
	}
	if after, _ := rec.Frontier(ctx); before["ured"] != after["ured"] {
		t.Errorf("granica se pomaknula: %s → %s", before["ured"], after["ured"])
	}
	// kad je izdanje zadnje što je autor zapisao, ono ostaje
	if _, err := rec.Record(ctx, db, "prognoza_izdanje", "4", probni{"izdanje", 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE record_versions SET created_at = ?`, time.Now().AddDate(0, 0, -30)); err != nil {
		t.Fatal(err)
	}
	if n, _ := rec.Prorijedi(ctx, "prognoza_izdanje", time.Now().AddDate(0, 0, -14)); n != 0 {
		t.Errorf("zadnja verzija autora obrisana (%d)", n)
	}
}

// Zamijenjene verzije kazala nestaju odmah, zadnja svakog zapisa ostaje, a
// granica razmjene se ne pomiče.
func TestProrijediZamijenjene(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := rec.Record(ctx, db, "arhiva_paket", "botovo", probni{"botovo", i}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rec.Record(ctx, db, "arhiva_paket", "paket-a", probni{"paket-a", 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Record(ctx, db, "stations", "st-1", probni{"Postaja B", 21}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Record(ctx, db, "stations", "st-1", probni{"Postaja B", 22}); err != nil {
		t.Fatal(err)
	}
	before, _ := rec.Frontier(ctx)
	n, err := rec.ProrijediZamijenjene(ctx, "arhiva_paket")
	if err != nil || n != 4 {
		t.Fatalf("obrisano %d (%v), očekivano 4", n, err)
	}
	if h, _ := rec.History(ctx, "arhiva_paket", "botovo"); len(h) != 1 {
		t.Errorf("botovo: %d verzija", len(h))
	}
	if h, _ := rec.History(ctx, "stations", "st-1"); len(h) != 2 {
		t.Errorf("drugi entitet dirnut: %d verzija", len(h))
	}
	if after, _ := rec.Frontier(ctx); before["ured"] != after["ured"] {
		t.Error("granica se pomaknula")
	}
}

// Sažimanje s popisom zapisa koje čuva: njihove starije verzije ostaju, a
// ostali zapisi se sažimaju kao i inače
func TestSazimanjeCuvaNavedeneZapise(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	for _, id := range []string{"st-1", "st-2", "st-3"} {
		for _, prag := range []int{11, 12} {
			if _, err := rec.Record(ctx, db, "stations", id, probni{"Postaja A", prag}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := db.Exec(`UPDATE record_versions SET created_at = ?`, time.Now().AddDate(0, 0, -200)); err != nil {
		t.Fatal(err)
	}
	rok, cuvaj := time.Now().AddDate(0, 0, -90), []string{"st-1", "st-3"}
	if n, err := rec.CompactableIn(ctx, db, rok, cuvaj); err != nil || n != 1 {
		t.Fatalf("pregled: za brisanje %d, %v", n, err)
	}
	n, err := rec.CompactOsim(ctx, rok, cuvaj)
	if err != nil || n != 1 {
		t.Fatalf("sažimanje: obrisano %d, %v", n, err)
	}
	for id, ocekivano := range map[string]int{"st-1": 2, "st-2": 1, "st-3": 2} {
		if hist, _ := rec.History(ctx, "stations", id); len(hist) != ocekivano {
			t.Errorf("povijest %s: %d verzija, očekivano %d", id, len(hist), ocekivano)
		}
	}
	db.Close()
	if _, err := rec.CompactOsim(ctx, time.Now(), nil); err == nil {
		t.Error("sažimanje zatvorene baze nije javilo grešku")
	}
}

// Pregled u transakciji broji i ono što je ona već upisala, i za vrstu koja
// nosi svoje vrijeme, a poslije odustajanja opet staro stanje
func TestPregledSazimanjaUTransakciji(t *testing.T) {
	vrijemeProbe(t)
	db := openTestDB(t)
	db.SetMaxOpenConns(1) // čitanje mimo transakcije stalo bi do isteka roka
	ctx, prekini := context.WithTimeout(t.Context(), 20*time.Second)
	defer prekini()
	rec := New(db, "cvor-a")
	uVremenu(t, rec, "laptop-b", "z", `{}`, false, time.Now().Add(-time.Hour))
	uVremenu(t, rec, "laptop-b", "z2", `{}`, false, time.Now().Add(-time.Minute))
	rok := time.Now().Add(time.Hour)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if n, err := rec.CompactableIn(ctx, tx, rok, nil); err != nil || n != 0 {
		t.Fatalf("prije upisa: %d, %v", n, err)
	}
	if _, err := rec.Record(ctx, tx, "proba", "z", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.CompactableIn(ctx, tx, rok, nil); err != nil || n != 1 {
		t.Errorf("u transakciji: %d, %v", n, err)
	}
	if n, err := rec.CompactableIn(ctx, tx, rok, []string{"z"}); err != nil || n != 0 {
		t.Errorf("uz zapis koji se čuva: %d, %v", n, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n, err := rec.Compactable(ctx, rok); err != nil || n != 0 {
		t.Errorf("nakon odustajanja: %d, %v", n, err)
	}
}

// Pravilo ZadrziPo: entitet zadržava i zadnju verziju svake vrijednosti
// ključa u sadržaju (npr. svake ovjere akta), a ne samo zadnju verziju
// zapisa; starije verzije iste vrijednosti i dalje nestaju, a ostali
// entiteti sažimaju se kao prije.
func TestSazimanjeZadrzavaZadnjuVerzijuPoKljucu(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "ured")
	ctx := context.Background()
	var akt []string
	for _, sadrzaj := range []map[string]any{
		{"status": "NACRT"},
		{"status": "OVJEREN", "ovjera_kod": "K1"},
		{"status": "OVJEREN", "ovjera_kod": "K1", "storno": true},
		{"status": "OVJEREN", "ovjera_kod": "K2"},
		{"status": "NACRT"},
	} {
		id, err := rec.Record(ctx, db, "akti", "a-1", sadrzaj)
		if err != nil {
			t.Fatal(err)
		}
		akt = append(akt, id)
	}
	for _, x := range []struct {
		id   string
		prag int
	}{{"st-1", 11}, {"st-1", 12}, {"st-2", 51}} {
		if _, err := rec.Record(ctx, db, "stations", x.id, probni{"Postaja A", x.prag}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE record_versions SET created_at = ?`, time.Now().AddDate(0, 0, -200)); err != nil {
		t.Fatal(err)
	}
	rok := time.Now().AddDate(0, 0, -90)
	pravila := []ZadrziPo{{Entity: "akti", Kljuc: "$.ovjera_kod"}}

	if n, err := rec.Compactable(ctx, rok); err != nil || n != 5 {
		t.Fatalf("bez pravila za brisanje su 4 verzije akta i 1 vodomjera, javljeno %d (%v)", n, err)
	}
	if n, err := rec.Compactable(ctx, rok, pravila...); err != nil || n != 3 {
		t.Fatalf("uz pravilo za brisanje su prvi nacrt, prva verzija ovjere K1 i stari vodomjer, javljeno %d (%v)", n, err)
	}
	if n, err := rec.Compactable(ctx, rok, ZadrziPo{Entity: "akti"}); err != nil || n != 1 {
		t.Fatalf("uz pravilo bez puta za brisanje je samo stari vodomjer, javljeno %d (%v)", n, err)
	}
	if n, err := rec.Compact(ctx, rok, pravila...); err != nil || n != 3 {
		t.Fatalf("sažimanje uz pravilo: obrisano %d, %v", n, err)
	}
	hist, err := rec.History(ctx, "akti", "a-1")
	if err != nil {
		t.Fatal(err)
	}
	var ostale []string
	for _, v := range hist {
		ostale = append(ostale, v.VersionID)
	}
	if len(ostale) != 3 || ostale[0] != akt[4] || ostale[1] != akt[3] || ostale[2] != akt[2] {
		t.Errorf("akt zadržava zadnji nacrt i zadnju verziju ovjera K2 i K1: %v (verzije %v)", ostale, akt)
	}
	if h, _ := rec.History(ctx, "stations", "st-1"); len(h) != 1 {
		t.Errorf("ostali entiteti sažimaju se kao prije: %d verzija", len(h))
	}
}

// Sadržaj koji SQLite ne može pročitati kao JSON (preduboko ugniježđen)
// uspoređuje se cijeli: različiti ostaju, a od istih zadnji
func TestSazimanjePredubokSadrzaj(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "a")
	ctx := context.Background()
	dubok := func(ime string) json.RawMessage {
		return json.RawMessage(`{"ime":"` + ime + `","x":` + strings.Repeat("[", 1200) + strings.Repeat("]", 1200) + `}`)
	}
	var valjan int
	if err := db.QueryRow(`SELECT json_valid(?)`, string(dubok("a"))).Scan(&valjan); err != nil || valjan != 0 {
		t.Fatalf("SQLite sadržaj čita: %d, %v", valjan, err)
	}
	for _, x := range []json.RawMessage{dubok("a"), dubok("b"), dubok("a"), json.RawMessage(`{}`)} {
		if _, err := rec.Record(ctx, db, "potvrde", "p-1", x); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := rec.Compact(ctx, time.Now().Add(time.Hour), ZadrziPo{Entity: "potvrde", Kljuc: "$"}); err != nil || n != 1 {
		t.Errorf("obrisano %d, očekivana 1: %v", n, err)
	}
	povijest, err := rec.History(ctx, "potvrde", "p-1")
	if err != nil || len(povijest) != 3 {
		t.Errorf("ostalo %d verzija, očekivane 3: %v", len(povijest), err)
	}
	// ni verzija kojoj je vrijednost puta jednaka tekstu nečitljive nije ista
	for _, x := range []any{map[string]string{"kod": string(dubok("a"))}, dubok("a"), json.RawMessage(`{}`)} {
		if _, err := rec.Record(ctx, db, "ovjere", "o-1", x); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := rec.Compact(ctx, time.Now().Add(time.Hour), ZadrziPo{Entity: "potvrde", Kljuc: "$"}, ZadrziPo{Entity: "ovjere", Kljuc: "$.kod"}); err != nil || n != 0 {
		t.Errorf("obrisano %d, očekivana 0: %v", n, err)
	}
}

// Potpisan zapis upisuje se i iza verzije novije sheme, živ i kao spomenik, a
// običan ne
func TestPotpisanZapisIzaNovijeSheme(t *testing.T) {
	db := openTestDB(t)
	rec := New(db, "stari")
	ctx := context.Background()
	novijaVerzija(t, rec, "potpisani", "p-1", `{"novo":1}`, 99)
	izaZadnje := func(ctx context.Context, tx Execer, entitet, zapis string, sadrzaj any) (string, error) {
		zadnja, err := rec.Latest(ctx, entitet, zapis)
		if err != nil {
			return "", err
		}
		return rec.ArchiveNakon(ctx, tx, "", entitet, zapis, sadrzaj, zadnja.VersionID)
	}
	for ime, upisi := range map[string]func(context.Context, Execer, string, string, any) (string, error){
		"upis": rec.Record, "spomenik": rec.Archive, "spomenik iza zadnje": izaZadnje,
	} {
		if _, err := upisi(ctx, db, "potpisani", "p-1", stariZapis{Naziv: "x"}); !errors.Is(err, ErrNovijaShema) {
			t.Errorf("običan %s: %v", ime, err)
		}
	}
	for i, x := range []struct {
		upisi    func(context.Context, Execer, string, string, any) (string, error)
		arhivira bool
	}{{rec.RecordPotpisan, false}, {rec.ArchivePotpisan, true}} {
		zapis := []string{"p-1", "p-2"}[i]
		if i > 0 {
			novijaVerzija(t, rec, "potpisani", zapis, `{"novo":1}`, 99)
		}
		prethodna, err := rec.Latest(ctx, "potpisani", zapis)
		if err != nil {
			t.Fatal(err)
		}
		id, err := x.upisi(ctx, db, "potpisani", zapis, stariZapis{Naziv: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if v, err := rec.Latest(ctx, "potpisani", zapis); err != nil || v.VersionID != id || v.Archived != x.arhivira || v.SchemaVersion != 1 ||
			prethodna.SchemaVersion != 99 || v.Supersedes != prethodna.VersionID {
			t.Errorf("zadnja verzija: %+v, %v", v, err)
		}
	}
}

// Pravilo za cijeli sadržaj razlikuje i ono što se u JSON-u čita kao isti
// tekst (objekt i niz znakova s istim sadržajem), a svako pravilo i kanal: od
// više verzija ostaje po jedna svakog oblika u svakom kanalu
func TestSazimanjeRazlikujeOblikIKanal(t *testing.T) {
	const objekt = `{"id":"p-1","potpis":"abc"}`
	niz, err := json.Marshal(objekt)
	if err != nil {
		t.Fatal(err)
	}
	for ime, x := range map[string]struct {
		kljuc, sadrzaj, kanal string
		ostaje                bool
	}{
		"niz znakova":           {"$", string(niz), "", true},
		"drugi kanal":           {"$", objekt, "primjer/7/2026", true},
		"drugi kanal, po putu":  {"$.potpis", objekt, "primjer/7/2026", true},
		"isti sadržaj":          {"$", objekt, "", false},
		"isti sadržaj, po putu": {"$.potpis", objekt, "", false},
	} {
		db := openTestDB(t)
		rec := New(db, "a")
		ctx := context.Background()
		upisi := func(kanal, entitet, sadrzaj string) string {
			t.Helper()
			id, err := rec.RecordIn(ctx, db, kanal, entitet, "p-1", json.RawMessage(sadrzaj))
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		prva := upisi("", "potvrde", objekt)
		upisi(x.kanal, "potvrde", x.sadrzaj)
		upisi("", "potvrde", `{"kraj":1}`)
		upisi(x.kanal, "drugo", `{}`)
		if _, err := rec.Compact(ctx, time.Now().Add(time.Hour), ZadrziPo{Entity: "potvrde", Kljuc: x.kljuc}); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE version_id = ?`, prva).Scan(&n); err != nil || (n == 1) != x.ostaje {
			t.Errorf("%s: ostalo %d, očekivano da ostaje: %v (%v)", ime, n, x.ostaje, err)
		}
	}
}
