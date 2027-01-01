package ledger

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

const kanalSata = "ocitanja/16/2026"

// uSat upisuje verziju kakva u knjizi stoji od prije, s oznakom u trenutku kad
func uSat(t *testing.T, db *sql.DB, autor, kanal, zapis string, kad time.Time) string {
	t.Helper()
	id := oznakaU(kad, "000000000001")
	uSatPod(t, db, id, autor, kanal, zapis, time.Now().UTC())
	return id
}

func uSatPod(t *testing.T, db *sql.DB, id, autor, kanal, zapis string, nastala any) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at, channel)
		VALUES (?, 'proba', ?, ?, '{"a":"prije"}', ?, ?)`, id, zapis, autor, nastala, kanal); err != nil {
		t.Fatal(err)
	}
}

func pisiSat(t *testing.T, r *Recorder, kanal, zapis, a string) string {
	t.Helper()
	id, err := r.RecordIn(context.Background(), r.db, kanal, "proba", zapis, map[string]string{"a": a})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func zadnjaSat(t *testing.T, r *Recorder, zapis string) string {
	t.Helper()
	v, err := r.Latest(context.Background(), "proba", zapis)
	if err != nil {
		t.Fatal(err)
	}
	return v.VersionID
}

// Ispravak i brisanje zapisa primljenog s računala kojem sat ide naprijed
// vrijede odmah, a idući zapis u istom kanalu dolazi iza njih. Drugi kanal i
// sat provjere ostaju na današnjem vremenu.
func TestIzmjenaIzaVerzijeIspredSata(t *testing.T) {
	for ime, izmijeni := range map[string]func(*Recorder) (string, error){
		"ispravak": func(r *Recorder) (string, error) {
			return r.RecordIn(context.Background(), r.db, kanalSata, "proba", "z", map[string]string{"a": "ispravak"})
		},
		"brisanje": func(r *Recorder) (string, error) {
			return r.ArchiveIn(context.Background(), r.db, kanalSata, "proba", "z", map[string]string{})
		},
	} {
		t.Run(ime, func(t *testing.T) {
			r := New(openTestDB(t), "laptop-b")
			primljena := uSat(t, r.db, "laptop-x", kanalSata, "z", time.Now().Add(4*time.Minute))
			id, err := izmijeni(r)
			if err != nil || id <= primljena || !IspravnaOznaka(id) {
				t.Fatalf("oznaka %s nije iza %s: %v", id, primljena, err)
			}
			if z := zadnjaSat(t, r, "z"); z != id {
				t.Errorf("zadnja je %s, a ne izmjena %s", z, id)
			}
			if iduci := pisiSat(t, r, kanalSata, "drugi", "x"); iduci <= id {
				t.Errorf("idući zapis %s nije iza izmjene %s", iduci, id)
			}
			if drugdje := pisiSat(t, r, "ocitanja/17/2026", "treci", "x"); drugdje >= primljena {
				t.Errorf("zapis u drugom kanalu otišao je naprijed: %s", drugdje)
			}
			if s := Sada(); s.After(time.Now().Add(time.Minute)) {
				t.Errorf("sat provjere otišao je naprijed: %v", s)
			}
		})
	}
}

// Računalo kojem je sat bio naprijed, pa je ispravljen: što napiše poslije
// dolazi iza svega što je drugo računalo već primilo, i kad se satovi
// razlikuju četiri minute. Ispravak vlastitog starog zapisa vrijedi.
func TestVlastitiSatBioNaprijed(t *testing.T) {
	for _, naprijed := range []int{3, 8, 60} {
		for _, drugi := range []int{-4, 0, 4} {
			t.Run(fmt.Sprintf("%d, drugi %+d", naprijed, drugi), func(t *testing.T) {
				r := New(openTestDB(t), "laptop-a")
				primljeno := ""
				for i := range 5 {
					id := uSat(t, r.db, "laptop-a", kanalSata, fmt.Sprintf("prije-%d", i), time.Now().Add(time.Duration(naprijed)*time.Minute-time.Duration(5-i)*time.Second))
					v := Version{VersionID: id, Entity: "proba", EntityID: "z", NodeID: "laptop-a", CreatedAt: time.Now()}
					if ProvjeriPrimljenu(v, "laptop-b", time.Now().Add(time.Duration(drugi)*time.Minute)) == nil {
						primljeno = id
					}
				}
				ispravak := pisiSat(t, r, kanalSata, "prije-4", "ispravak")
				if z := zadnjaSat(t, r, "prije-4"); z != ispravak {
					t.Errorf("zadnja je %s, a ne ispravak %s", z, ispravak)
				}
				if novi := pisiSat(t, r, kanalSata, "poslije", "x"); novi <= primljeno {
					t.Errorf("novi zapis %s je ispod već primljenog %s", novi, primljeno)
				}
			})
		}
	}
}

// Verzija predaleko ispred sata, tuđa u istom kanalu, ona s nemogućim
// vremenom nastanka i ona s neispravnom oznakom ne pomiču novu.
func TestNovaOznakaGranice(t *testing.T) {
	const min = time.Minute
	for ime, s := range map[string]struct {
		autor, zapis string
		ispred       time.Duration
		iza          bool
	}{
		"prethodna do 24 h":      {"laptop-x", "z", 24*time.Hour - min, true},
		"prethodna preko 24 h":   {"laptop-x", "z", 24*time.Hour + min, false},
		"vlastita do 10 min":     {"laptop-b", "drugi", 9 * min, true},
		"vlastita preko 10 min":  {"laptop-b", "drugi", 11 * min, false},
		"tuđa u istom kanalu":    {"laptop-x", "drugi", 4 * min, false},
		"vlastita iz prošlosti":  {"laptop-b", "drugi", -min, true},
		"prethodna iz prošlosti": {"laptop-x", "z", -min, true},
	} {
		t.Run(ime, func(t *testing.T) {
			r := New(openTestDB(t), "laptop-b")
			prije := uSat(t, r.db, s.autor, kanalSata, s.zapis, time.Now().Add(s.ispred))
			if id := pisiSat(t, r, kanalSata, "z", "novo"); id > prije != s.iza {
				t.Errorf("nova %s, prije %s", id, prije)
			}
		})
	}
	t.Run("prethodna ispod one preko 24 h", func(t *testing.T) {
		r := New(openTestDB(t), "laptop-b")
		daleka := uSat(t, r.db, "laptop-x", kanalSata, "z", time.Now().Add(25*time.Hour))
		bliza := uSat(t, r.db, "laptop-x", kanalSata, "z", time.Now().Add(3*min))
		id := pisiSat(t, r, kanalSata, "z", "novo")
		if id <= bliza || id >= daleka {
			t.Errorf("nova %s nije između %s i %s", id, bliza, daleka)
		}
		var prije string
		if err := r.db.QueryRow(`SELECT supersedes FROM record_versions WHERE version_id = ?`, id).Scan(&prije); err != nil || prije != daleka {
			t.Errorf("zamjenjuje %s, a ne zadnju %s: %v", prije, daleka, err)
		}
	})
	t.Run("druga vrsta s istom oznakom zapisa", func(t *testing.T) {
		r := New(openTestDB(t), "laptop-b")
		prije := uSat(t, r.db, "laptop-x", kanalSata, "z", time.Now().Add(4*min))
		if _, err := r.db.Exec(`UPDATE record_versions SET entity = 'druga'`); err != nil {
			t.Fatal(err)
		}
		if id := pisiSat(t, r, kanalSata, "z", "novo"); id > prije {
			t.Errorf("nova %s stoji iza verzije druge vrste %s", id, prije)
		}
	})
	t.Run("sat računala vraćen unatrag", func(t *testing.T) {
		r := New(openTestDB(t), "laptop-b")
		zadnja := zadnjaMs.Load()
		t.Cleanup(func() { zadnjaMs.Store(zadnja) })
		zadnjaMs.Store(time.Now().Add(8 * min).UnixMilli())
		prije := uSat(t, r.db, "laptop-b", kanalSata, "drugi", time.Now().Add(15*min))
		if id := pisiSat(t, r, kanalSata, "z", "novo"); id < prije {
			t.Errorf("nova %s nije iza %s, a drugima se šalje po satu Sada", id, prije)
		}
	})
	t.Run("neispravne", func(t *testing.T) {
		r := New(openTestDB(t), "laptop-b")
		kad := time.Now().Add(5 * min)
		uSatPod(t, r.db, oznakaU(kad, "000000000002"), "laptop-b", kanalSata, "z", "10000-01-01 00:00:00+00:00")
		uSatPod(t, r.db, oznakaZa(kad)[:14]+"4000-8000-000000000003", "laptop-b", kanalSata, "z", time.Now().UTC())
		if id := pisiSat(t, r, kanalSata, "z", "novo"); id >= oznakaZa(time.Now().Add(min)) {
			t.Errorf("nova je otišla naprijed: %s", id)
		}
	})
}

// Upisi u jednoj transakciji iza primljene verzije ispred sata: svaka oznaka
// je veća od prethodne, i kad se redni broj u milisekundi potroši.
func TestNizIzaVerzijeIspredSata(t *testing.T) {
	r := New(openTestDB(t), "laptop-b")
	zadnja := uSat(t, r.db, "laptop-x", kanalSata, "u-0", time.Now().Add(4*time.Minute))
	kraj := oznakaZa(time.Now().Add(4*time.Minute + 5*time.Second))
	tx, err := r.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range 5000 {
		id, err := r.RecordIn(context.Background(), tx, kanalSata, "proba", fmt.Sprintf("u-%d", i%50), map[string]int{"i": i})
		if err != nil || id <= zadnja {
			t.Fatalf("%d. oznaka %s nije iza %s: %v", i, id, zadnja, err)
		}
		zadnja = id
	}
	if zadnja > kraj {
		t.Errorf("niz je otišao predaleko: %s", zadnja)
	}
}

// Dva računala naizmjence ispravljaju zapis primljen ispred sata: vrijedi
// zadnji ispravak, a oznake ne bježe od vremena verzije iza koje su počele.
func TestNaizmjenicniIspravci(t *testing.T) {
	ctx := context.Background()
	b, c := New(openTestDB(t), "laptop-b"), New(openTestDB(t), "laptop-c")
	kad := time.Now().Add(4 * time.Minute)
	for _, r := range []*Recorder{b, c} {
		uSat(t, r.db, "laptop-x", kanalSata, "z", kad)
	}
	pise, prima := b, c
	for i := range 40 {
		id := pisiSat(t, pise, kanalSata, "z", fmt.Sprint(i))
		v, err := pise.Latest(ctx, "proba", "z")
		if err != nil || v.VersionID != id {
			t.Fatalf("%d. ispravak nije zadnji: %v %v", i, v.VersionID, err)
		}
		if err := ProvjeriPrimljenu(*v, prima.nodeID, time.Now()); err != nil {
			t.Fatalf("%d. ispravak nije primljen: %v", i, err)
		}
		if _, err := prima.Apply(ctx, []Version{*v}); err != nil {
			t.Fatal(err)
		}
		if z := zadnjaSat(t, prima, "z"); z != id {
			t.Fatalf("%d. ispravak kod drugog nije zadnji", i)
		}
		pise, prima = prima, pise
	}
	if z := zadnjaSat(t, b, "z"); z > oznakaZa(kad.Add(40*razmakOdPrethodne)) {
		t.Errorf("oznaka je otišla dalje od zapisa: %s", z)
	}
}

// Prva oznaka iza zadane čuva slučajni dio nove, a iz punog rednog broja
// prelazi u iduću milisekundu.
func TestPrvaIza(t *testing.T) {
	id := uuid.MustParse("0190a000-0000-7123-9abc-0123456789ab")
	for prije, ocekivano := range map[string]string{
		"0190b000-0001-7000-8000-000000000001": "0190b000-0001-7001-9abc-0123456789ab",
		"0190b000-0001-70ff-bfff-ffffffffffff": "0190b000-0001-7100-9abc-0123456789ab",
		"0190b000-ffff-7fff-bfff-ffffffffffff": "0190b001-0000-7000-9abc-0123456789ab",
	} {
		if d := prvaIza(id, uuid.MustParse(prije)).String(); d != ocekivano || !IspravnaOznaka(d) || d <= prije {
			t.Errorf("iza %s: %s, očekivano %s", prije, d, ocekivano)
		}
	}
}

// Kad se knjiga ne da čitati, nova verzija ne dobije oznaku.
func TestNovaOznakaGreska(t *testing.T) {
	r := New(openTestDB(t), "laptop-b")
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if id, err := r.novaOznaka(context.Background(), r.db, kanalSata, "proba", "z", ""); err == nil {
		t.Errorf("oznaka %s bez greške", id)
	}
}

// Obrisan zapis koji je ovdje vraćen ostaje i kad drugo računalo, koje
// vraćanje još nije primilo, isto brisanje ponovi odmah iza njega.
func TestVracenZapisOstajeIzaPonovljenogBrisanja(t *testing.T) {
	ctx := context.Background()
	kad := time.Now().Add(3 * time.Minute)
	for _, brisao := range []string{"laptop-x", "laptop-a"} {
		a, b := New(openTestDB(t), "laptop-a"), New(openTestDB(t), "laptop-b")
		var brisanje string
		for _, r := range []*Recorder{a, b} {
			brisanje = uSat(t, r.db, brisao, kanalSata, "z", kad)
			if _, err := r.db.Exec(`UPDATE record_versions SET archived = 1`); err != nil {
				t.Fatal(err)
			}
		}
		vraceno := pisiSat(t, a, kanalSata, "z", "vraćeno")
		ponovljeno, err := b.ArchiveNakon(ctx, b.db, kanalSata, "proba", "z", map[string]string{}, brisanje)
		if err != nil || ponovljeno <= brisanje || vraceno <= ponovljeno {
			t.Errorf("brisao %s: brisanje %s, ponovljeno %s, vraćeno %s: %v", brisao, brisanje, ponovljeno, vraceno, err)
		}
		// poredak oznaka iste milisekunde ovisi o slučaju, pa se gleda vrijeme
		tb, _ := VrijemeOznake(brisanje)
		if tv, _ := VrijemeOznake(vraceno); tv.Sub(tb) != 2*time.Millisecond {
			t.Errorf("brisao %s: vraćena verzija je %v iza brisanja, a ne 2 ms", brisao, tv.Sub(tb))
		}
	}
}

// Oznaka ispravka ide iza verzije koju mijenja, a vrijeme nastanka ostaje sat
// računala: po njemu se računaju epizode, ovjere i upozorenje o satu
func TestVrijemeNastankaJeSatRacunala(t *testing.T) {
	r := New(openTestDB(t), "laptop-b")
	uSat(t, r.db, "laptop-a", kanalSata, "z", time.Now().Add(4*time.Minute))
	prije := time.Now()
	pisiSat(t, r, kanalSata, "z", "ispravak")
	v, err := r.Latest(context.Background(), "proba", "z")
	if err != nil {
		t.Fatal(err)
	}
	oznaka, _ := VrijemeOznake(v.VersionID)
	if ispred := oznaka.Sub(prije); ispred < 3*time.Minute || ispred > 5*time.Minute {
		t.Errorf("oznaka je %v ispred sata", ispred)
	}
	if razlika := v.CreatedAt.Sub(prije).Abs(); razlika > 10*time.Second {
		t.Errorf("vrijeme nastanka odstupa od sata %v", razlika)
	}
}

// Nova verzija staje iza one do dana ispred sata, a iza dalje ne; oznaka
// koja nije ispravna nema vrijeme
func TestStaneIza(t *testing.T) {
	sad := Sada()
	for _, x := range []struct {
		oznaka string
		stane  bool
	}{
		{oznakaU(sad.Add(-time.Hour), "000000000001"), true},
		{oznakaU(sad.Add(23*time.Hour), "000000000001"), true},
		{oznakaU(sad.Add(25*time.Hour), "000000000001"), false},
		{"~", false},
	} {
		if StaneIza(x.oznaka) != x.stane {
			t.Errorf("%s: %v, očekivano %v", x.oznaka, !x.stane, x.stane)
		}
	}
}
