package ledger

import (
	"errors"
	"testing"
	"time"
)

// krajProbe je dan prije svega što probe upišu
var krajProbe = time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)

// Zadani zapis nosi ispravnu oznaku iz davnine: druga računala ga prime, a
// svaka izmjena i svako brisanje, i ono upisano ranije na drugom računalu,
// u poretku je iza njega. Vrijeme nastanka ostaje današnje.
func TestZadanoJeIspredSvakeIzmjene(t *testing.T) {
	ctx := t.Context()
	mreza, novo := New(openTestDB(t), "cvor-a"), New(openTestDB(t), "laptop-b")
	izmjena, err := mreza.Record(ctx, mreza.db, "vrste", "lopata", probni{"Lopata, velika", 1})
	if err != nil {
		t.Fatal(err)
	}
	brisanje, err := mreza.Archive(ctx, mreza.db, "vrste", "kramp", probni{"Kramp", 1})
	if err != nil {
		t.Fatal(err)
	}
	for id, tudja := range map[string]string{"lopata": izmjena, "kramp": brisanje} {
		upisan, err := novo.RecordZadano(ctx, novo.db, "vrste", id, probni{"Zadano", 0}, krajProbe)
		if err != nil || !upisan {
			t.Fatalf("%s: upisan %v, %v", id, upisan, err)
		}
		v, err := novo.Latest(ctx, "vrste", id)
		if err != nil {
			t.Fatal(err)
		}
		if v.VersionID >= tudja || v.Archived || v.Supersedes != "" || v.NodeID != "laptop-b" || v.Channel != "" {
			t.Errorf("zadana verzija uz %s: %+v", tudja, v)
		}
		if err := ProvjeriPrimljenu(*v, "cvor-a", time.Now()); err != nil {
			t.Errorf("drugo računalo ne bi primilo zadanu verziju: %v", err)
		}
		if od := time.Since(v.CreatedAt); od < 0 || od > time.Minute {
			t.Errorf("vrijeme nastanka: %v", v.CreatedAt)
		}
		// novo računalo uđe u mrežu: na oba vrijedi ono što je mreža već imala
		stigle, err := mreza.History(ctx, "vrste", id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := novo.Apply(ctx, stigle); err != nil {
			t.Fatal(err)
		}
		if _, err := mreza.Apply(ctx, []Version{*v}); err != nil {
			t.Fatal(err)
		}
		for ime, r := range map[string]*Recorder{"mreža": mreza, "novo": novo} {
			if zadnja, err := r.Latest(ctx, "vrste", id); err != nil || zadnja.VersionID != tudja {
				t.Errorf("%s, %s: vrijedi %+v, %v", ime, id, zadnja, err)
			}
		}
	}
}

// Zapis koji knjiga već ima ne upisuje se kao zadani, ni kad je obrisan
func TestZadanoNeDiraPostojeciZapis(t *testing.T) {
	ctx := t.Context()
	r := New(openTestDB(t), "cvor-a")
	if _, err := r.Record(ctx, r.db, "vrste", "izmijenjen", probni{"Izmijenjen", 25}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Archive(ctx, r.db, "vrste", "obrisan", probni{"Obrisan", 1}); err != nil {
		t.Fatal(err)
	}
	if upisan, err := r.RecordZadano(ctx, r.db, "vrste", "zadan", probni{"Zadan", 0}, krajProbe); err != nil || !upisan {
		t.Fatalf("prvi upis: %v %v", upisan, err)
	}
	for _, id := range []string{"izmijenjen", "obrisan", "zadan"} {
		if upisan, err := r.RecordZadano(ctx, r.db, "vrste", id, probni{"Zadano", 0}, krajProbe); err != nil || upisan {
			t.Errorf("%s: upisan %v, %v", id, upisan, err)
		}
		if h, err := r.History(ctx, "vrste", id); err != nil || len(h) != 1 {
			t.Errorf("%s ima %d verzija, %v", id, len(h), err)
		}
	}
	if upisan, err := r.RecordZadano(ctx, r.db, "vrste", "", probni{}, krajProbe); err == nil || upisan {
		t.Error("zadani zapis bez oznake je upisan")
	}
	r.db.Close()
	if upisan, err := r.RecordZadano(ctx, r.db, "vrste", "novi", probni{}, krajProbe); err == nil || upisan {
		t.Error("upis bez baze prošao je bez greške")
	}
}

// Bez graničnog dana zadanog zapisa nema, a vrsta s današnjim vremenom u
// sadržaju ne može biti zadana. Ni u jednom slučaju knjiga se ne mijenja.
func TestZadanoSeOdbija(t *testing.T) {
	ctx := t.Context()
	r := New(openTestDB(t), "cvor-a")
	for _, kraj := range []time.Time{{}, time.Unix(0, 0), time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(10001, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if upisan, err := r.RecordZadano(ctx, r.db, "vrste", "a", probni{}, kraj); !errors.Is(err, ErrKrajZadanih) || upisan {
			t.Errorf("granični dan %v: upisan %v, %v", kraj, upisan, err)
		}
	}
	PostaviVrijemeZapisa("zadano_s_vremenom", func(Version) time.Time { return time.Now() })
	t.Cleanup(func() { PostaviVrijemeZapisa("zadano_s_vremenom", nil) })
	if upisan, err := r.RecordZadano(ctx, r.db, "zadano_s_vremenom", "a", probni{}, krajProbe); !errors.Is(err, ErrZapisIspredOznake) || upisan {
		t.Errorf("zapis s današnjim vremenom: upisan %v, %v", upisan, err)
	}
	var n int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM record_versions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("u knjizi je %d verzija, %v", n, err)
	}
}

// Kasniji upis dobije manju oznaku, a nijedna ne stoji iza graničnog dana, ni
// kad sat računala pokazuje krivu godinu
func TestVrijemeZadanog(t *testing.T) {
	dan := func(g int) time.Time { return time.Date(g, 12, 23, 8, 0, 0, 0, time.UTC) }
	if a, b := vrijemeZadanog(dan(2026), krajProbe), vrijemeZadanog(dan(2026).Add(time.Millisecond), krajProbe); !b.Before(a) {
		t.Errorf("kasniji upis nema manje vrijeme: %v, %v", a, b)
	}
	for _, g := range []int{1970, 2001, 2015, 2026, 2070, 2200} {
		id, err := oznakaVerzije(oznakaZa(vrijemeZadanog(dan(g), krajProbe)))
		if err != nil {
			t.Fatalf("sat na %d.: %v", g, err)
		}
		if kad, ok := VrijemeOznake(id); !ok || kad.After(krajProbe) {
			t.Errorf("sat na %d.: oznaka %s, vrijeme %v", g, id, kad)
		}
	}
}
