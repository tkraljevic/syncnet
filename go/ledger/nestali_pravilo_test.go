package ledger

import (
	"context"
	"errors"
	"testing"
	"time"
)

// uzPravilo zadaje pravilo za nestale ispravke zapisa iz nestaoSat do kraja
// testa
func uzPravilo(t *testing.T, pravilo Nestao) {
	t.Helper()
	PostaviNestao("proba", pravilo)
	t.Cleanup(func() { PostaviNestao("proba", nil) })
}

// Uz zadano pravilo popis, oznaka pregledanog i brisanje jedne verzije pitaju
// njega, a ne je li zamijenjena verzija zadnja: ispravak može ostati nestao i
// iza novije verzije, a može i ne biti nestao kad je zamijenjena zadnja.
func TestNestaoPoPravilu(t *testing.T) {
	ctx := context.Background()
	for _, nestalo := range []bool{true, false} {
		r, stara, ispravak, vidljiva := nestaoSat(t)
		var zapisa int
		uzPravilo(t, func(v Version, povijest []Version) bool {
			zapisa = len(povijest)
			if v.VersionID != ispravak || povijest[0].VersionID <= vidljiva || povijest[zapisa-1].VersionID != stara {
				t.Errorf("ispravak %s, povijest %+v", v.VersionID, povijest)
			}
			return nestalo
		})
		pisiSat(t, r, kanalSata, "z", "prijava") // nova verzija iza zamijenjene
		v, err := r.NepregledaniIspravci(ctx)
		if err != nil || len(v) == 1 != nestalo || zapisa != 4 {
			t.Fatalf("nestalo %v: popis %+v uz %d verzija: %v", nestalo, v, zapisa, err)
		}
		if !nestalo {
			if err := r.OznaciPregledanim(ctx, ispravak, "Ana Anić"); !errors.Is(err, ErrNijeNestao) {
				t.Errorf("oznaka: %v", err)
			}
			if err := r.DeleteVersion(ctx, ispravak); err != nil {
				t.Errorf("brisanje: %v", err)
			}
			continue
		}
		if err := r.DeleteVersion(ctx, ispravak); !errors.Is(err, ErrNepregledanIspravak) {
			t.Errorf("brisanje nestalog: %v", err)
		}
		if err := r.OznaciPregledanim(ctx, ispravak, "Ana Anić"); err != nil {
			t.Fatal(err)
		}
		if v, err := r.NepregledaniIspravci(ctx); len(v) != 0 || err != nil {
			t.Errorf("popis nakon pregleda %+v: %v", v, err)
		}
	}
}

// Pravilo jednog entiteta ne mijenja popis drugih
func TestNestaoBezPravila(t *testing.T) {
	r, _, ispravak, _ := nestaoSat(t)
	PostaviNestao("drugo", func(Version, []Version) bool { return false })
	t.Cleanup(func() { PostaviNestao("drugo", nil) })
	if v, err := r.NepregledaniIspravci(context.Background()); err != nil || len(v) != 1 || v[0].VersionID != ispravak {
		t.Errorf("popis %+v: %v", v, err)
	}
	pisiSat(t, r, kanalSata, "z", "ponovno")
	if v, err := r.NepregledaniIspravci(context.Background()); err != nil || len(v) != 0 {
		t.Errorf("popis nakon ponovnog upisa %+v: %v", v, err)
	}
}

// Kad se povijest ne da pročitati, popis i brisanje javljaju grešku. Ispravak
// čije se vrijeme ne da pročitati pravilo ne ocjenjuje, pa ga se ne briše.
func TestNestaoPoPraviluNecitljivo(t *testing.T) {
	ctx := context.Background()
	r, stara, ispravak, _ := nestaoSat(t)
	uzPravilo(t, func(Version, []Version) bool { return false })
	upisi := func(stupac, vrijednost, id string) {
		t.Helper()
		if _, err := r.db.Exec(`UPDATE record_versions SET `+stupac+` = ? WHERE version_id = ?`, vrijednost, id); err != nil {
			t.Fatal(err)
		}
	}
	upisi("schema_version", "nije broj", stara)
	if _, err := r.NepregledaniIspravci(ctx); err == nil {
		t.Error("popis uz nečitljivu povijest")
	}
	if err := r.DeleteVersion(ctx, ispravak); err == nil || errors.Is(err, ErrNepregledanIspravak) {
		t.Errorf("brisanje uz nečitljivu povijest: %v", err)
	}
	upisi("schema_version", "nije broj", ispravak)
	if _, err := r.jeNepregledan(ctx, r.db, ispravak); err == nil {
		t.Error("nečitljiv ispravak")
	}
	upisi("schema_version", "1", ispravak)
	upisi("schema_version", "1", stara)
	upisi("created_at", time.Date(12026, 1, 1, 0, 0, 0, 0, time.UTC).String(), ispravak)
	if ceka, err := r.jeNepregledan(ctx, r.db, ispravak); !ceka || err != nil {
		t.Errorf("ispravak s nečitljivim vremenom: %v, %v", ceka, err)
	}
}

// Upis koji samo prenese sadržaj zamijenjene verzije u aplikaciji nije
// izmjena. Uz njezino pravilo ispravak ostaje na popisu i iza takvog upisa, a
// s popisa ode tek s novom izmjenom. Ukinuto pravilo više ne vrijedi.
func TestNestaoIzaUpisaBezIzmjene(t *testing.T) {
	r, _, ispravak, _ := nestaoSat(t) // zamijenjena verzija nosi {"a":"prije"}
	uzPravilo(t, func(_ Version, povijest []Version) bool { return string(povijest[0].Payload) == `{"a":"prije"}` })
	for _, x := range []struct {
		upis   string
		ukini  bool
		nestao int
	}{{"prije", false, 1}, {"nova izmjena", false, 0}, {"prije", false, 1}, {"prije", true, 0}} {
		if x.ukini {
			PostaviNestao("proba", nil)
		}
		pisiSat(t, r, kanalSata, "z", x.upis)
		v, err := r.NepregledaniIspravci(context.Background())
		if err != nil || len(v) != x.nestao || x.nestao == 1 && v[0].VersionID != ispravak {
			t.Errorf("nakon upisa %q, ukinuto %v: popis %+v: %v", x.upis, x.ukini, v, err)
		}
	}
}
