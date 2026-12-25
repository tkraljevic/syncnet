package ledger

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// obrisiNeispravne je ObrisiNeispravne kojem test gleda samo broj obrisanih
func obrisiNeispravne(r *Recorder, ctx context.Context, sada time.Time, satJeTocan bool) (int, error) {
	obrisane, err := r.ObrisiNeispravne(ctx, sada, satJeTocan)
	return len(obrisane), err
}

// uVremenu upiše verziju zapisa iz vremena oznake, a nastala je prije 200
// dana, pa je sažimanje smije obrisati
func uVremenu(t *testing.T, r *Recorder, autor, zapis, sadrzaj string, brisanje bool, kad time.Time) string {
	t.Helper()
	id := oznakaU(kad, "000000000001")
	if _, err := r.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, archived, payload, created_at, channel)
		VALUES (?, 'proba', ?, ?, ?, ?, ?, ?)`, id, zapis, autor, brisanje, sadrzaj, time.Now().AddDate(0, 0, -200).UTC(), kanalSata); err != nil {
		t.Fatal(err)
	}
	return id
}

func povijestZapisa(t *testing.T, r *Recorder, zapis string) []string {
	t.Helper()
	h, err := r.History(context.Background(), "proba", zapis)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range h {
		out = append(out, v.VersionID)
	}
	return out
}

// Brisanje vraća obrisane verzije sa sadržajem, da se zapisi po njima obnove
func TestObrisiNeispravneVracaObrisane(t *testing.T) {
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	uVremenu(t, r, "laptop-b", "z", `{"a":"1"}`, false, sada.Add(-time.Hour))
	prva := uVremenu(t, r, "laptop-b", "z", `{"a":"2"}`, false, sada.Add(48*time.Hour))
	druga := uVremenu(t, r, "laptop-b", "z", `{"a":"3"}`, true, sada.Add(72*time.Hour))
	o, err := r.ObrisiNeispravne(t.Context(), sada, true)
	if err != nil || len(o) != 2 {
		t.Fatalf("obrisano %d, %v", len(o), err)
	}
	if o[0].VersionID != prva || o[1].VersionID != druga || o[1].EntityID != "z" || !o[1].Archived || string(o[1].Payload) != `{"a":"3"}` {
		t.Errorf("obrisane %+v", o)
	}
	if o, err := r.ObrisiNeispravne(t.Context(), sada, true); err != nil || len(o) != 0 {
		t.Errorf("drugi put obrisano %d, %v", len(o), err)
	}
}

// Kad je zadnja verzija zapisa iz budućnosti, sažimanje uz nju čuva i zadnju
// ispravnu. Brisanje neispravnih poslije ima na što vratiti zapis.
func TestSazimanjeCuvaZadnjuIspravnu(t *testing.T) {
	sazimanja := map[string]func(*Recorder) (int64, error){
		"sažimanje":     func(r *Recorder) (int64, error) { return r.Compact(t.Context(), time.Now().AddDate(0, 0, -90)) },
		"prorjeđivanje": func(r *Recorder) (int64, error) { return r.ProrijediZamijenjene(t.Context(), "proba") },
	}
	for ime, sazmi := range sazimanja {
		r := New(openTestDB(t), "laptop-a")
		sada := time.Now()
		uVremenu(t, r, "laptop-b", "z", `{"a":"0"}`, false, sada.Add(-3*time.Hour))
		ispravna := uVremenu(t, r, "laptop-b", "z", `{"a":"1"}`, false, sada.Add(-2*time.Hour))
		zamijenjena := uVremenu(t, r, "laptop-b", "z", `{"a":"2"}`, false, sada.Add(48*time.Hour))
		zadnja := uVremenu(t, r, "laptop-b", "z", `{"a":"3"}`, false, sada.Add(72*time.Hour))
		uVremenu(t, r, "laptop-b", "drugi", `{}`, false, sada.Add(-time.Hour)) // granica je na drugom zapisu
		uVremenu(t, r, "laptop-b", "drugi", `{}`, false, sada.Add(73*time.Hour))
		if n, err := sazmi(r); err != nil || n != 2 {
			t.Errorf("%s: obrisano %d, %v; očekivano 2", ime, n, err)
		}
		if h := povijestZapisa(t, r, "z"); !slices.Equal(h, []string{zadnja, ispravna}) {
			t.Errorf("%s: ostale su %v, a ne zadnja i zadnja ispravna (zamijenjena je %s)", ime, h, zamijenjena)
		}
		if n, err := obrisiNeispravne(r, t.Context(), sada, true); err != nil || n != 2 {
			t.Errorf("%s: neispravnih obrisano %d, %v", ime, n, err)
		}
		if z := zadnjaSat(t, r, "z"); z != ispravna {
			t.Errorf("%s: zapis stoji na %s, a ne na zadnjoj ispravnoj", ime, z)
		}
	}
}

// Zapis kojem su sve verzije iz budućnosti sažima se kao i dosad: ostaje samo
// zadnja
func TestSazimanjeZapisaBezIspravne(t *testing.T) {
	r := New(openTestDB(t), "laptop-a")
	uVremenu(t, r, "laptop-b", "z", `{}`, false, time.Now().Add(48*time.Hour))
	zadnja := uVremenu(t, r, "laptop-b", "z", `{}`, false, time.Now().Add(72*time.Hour))
	if n, err := r.Compact(t.Context(), time.Now()); err != nil || n != 1 {
		t.Errorf("obrisano %d, %v; očekivano 1", n, err)
	}
	if h := povijestZapisa(t, r, "z"); !slices.Equal(h, []string{zadnja}) {
		t.Errorf("ostale su %v", h)
	}
}

// Isto vrijedi za verziju koju čuva pravilo: uz zadnju ovjeru iz budućnosti
// ostaje i zadnja ispravna s istom ovjerom
func TestSazimanjePoKljucuCuvaZadnjuIspravnu(t *testing.T) {
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	starija := uVremenu(t, r, "laptop-b", "z", `{"kod":"K1","a":1}`, false, sada.Add(-4*time.Hour))
	ispravna := uVremenu(t, r, "laptop-b", "z", `{"kod":"K1","a":2}`, false, sada.Add(-3*time.Hour))
	nacrt := uVremenu(t, r, "laptop-b", "z", `{"kod":""}`, false, sada.Add(-2*time.Hour))
	buduca := uVremenu(t, r, "laptop-b", "z", `{"kod":"K1","a":3}`, false, sada.Add(48*time.Hour))
	if _, err := r.Compact(t.Context(), sada, ZadrziPo{"proba", "$.kod"}); err != nil {
		t.Fatal(err)
	}
	if h := povijestZapisa(t, r, "z"); !slices.Equal(h, []string{buduca, nacrt, ispravna}) {
		t.Errorf("ostale su %v (starija ovjera je %s)", h, starija)
	}
}

// Verzija na kojoj stoji granica ne briše se ni kad autor iza nje u istom
// kanalu ima neispravnu: razmjena bi je vratila
func TestBrisanjeNeDiraVerzijuNaGranici(t *testing.T) {
	r := New(openTestDB(t), "laptop-a")
	sada := time.Now()
	starija := uVremenu(t, r, "laptop-b", "z", `{}`, false, sada.Add(-3*time.Hour))
	naGranici := uVremenu(t, r, "laptop-b", "z", `{}`, false, sada.Add(-2*time.Hour))
	uVremenu(t, r, "laptop-c", "z", `{}`, false, sada.Add(-time.Hour))
	buduca := uVremenu(t, r, "laptop-b", "drugi", `{}`, false, sada.Add(48*time.Hour))
	uVremenu(t, r, "laptop-c", "drugi", `{}`, false, sada.Add(49*time.Hour))
	prije, err := r.Frontier(t.Context())
	if err != nil || prije[FrontierKey("laptop-b", kanalSata)] != naGranici {
		t.Fatalf("granica %v, %v", prije, err)
	}
	for _, v := range []string{naGranici, buduca} {
		if err := r.DeleteVersion(t.Context(), v); !errors.Is(err, ErrZadnjiUpisCvora) {
			t.Errorf("brisanje %s: %v", v, err)
		}
	}
	if err := r.DeleteVersion(t.Context(), starija); err != nil {
		t.Errorf("starija verzija se briše: %v", err)
	}
	poslije, err := r.Frontier(t.Context())
	if err != nil || poslije[FrontierKey("laptop-b", kanalSata)] != naGranici {
		t.Errorf("granica je pala: %v, %v", poslije, err)
	}
}

// Zadnja verzija zapisa koju razmjena danas prima ne briše se ni kad iza nje
// stoji ona iz budućnosti, jer se zapis poslije ima vratiti na nju. Kad je
// brisanje, razlog je drugi.
func TestBrisanjeNeDiraZadnjuIspravnuIspodBuduce(t *testing.T) {
	for _, brisanje := range []bool{false, true} {
		r := New(openTestDB(t), "laptop-a")
		sada := time.Now()
		starija := uVremenu(t, r, "laptop-b", "z", `{"a":1}`, false, sada.Add(-4*time.Hour))
		ispravna := uVremenu(t, r, "laptop-b", "z", `{"a":2}`, brisanje, sada.Add(-3*time.Hour))
		uVremenu(t, r, "laptop-b", "drugi", `{}`, false, sada.Add(-2*time.Hour))
		uVremenu(t, r, "laptop-b", "z", `{"a":3}`, false, sada.Add(48*time.Hour))
		zeli := ErrVazecaVerzija
		if brisanje {
			zeli = ErrZapisOBrisanju
		}
		if err := r.DeleteVersion(t.Context(), ispravna); !errors.Is(err, zeli) {
			t.Errorf("brisanje zadnje ispravne (spomenik %v): %v", brisanje, err)
		}
		if err := r.DeleteVersion(t.Context(), starija); err != nil {
			t.Errorf("starija verzija se briše: %v", err)
		}
	}
}
