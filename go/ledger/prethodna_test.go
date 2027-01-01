package ledger

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Uz zadano pravilo nova se verzija nastavlja na onu koju ono izabere: na nju
// pokazuje, iz nje prenosi nepoznata polja i njezinu shemu gleda. Kad pravilo
// ne izabere nijednu, i kod drugih entiteta, prethodna je zadnja.
func TestPrethodnaPoPravilu(t *testing.T) {
	baza, ctx := openTestDB(t), t.Context()
	rec := New(baza, "cvor-a")
	PostaviPrethodnu("prethodna_a", func(povijest []Version) Version { // prva koja nije prijava
		for _, v := range povijest {
			if !strings.Contains(string(v.Payload), "prijava") {
				return v
			}
		}
		return Version{}
	})
	t.Cleanup(func() { PostaviPrethodnu("prethodna_a", nil) })
	for _, s := range []struct {
		entitet, id string
		verzije     []string
		shema       []int
		nastavlja   int // koja od njih je prethodna
		boja        any
		novija      bool
	}{
		{"prethodna_a", "z-1", []string{`{"boja":"nova"}`, `{"boja":"stara","prijava":1}`}, []int{1, 1}, 0, "nova", false},
		{"prethodna_b", "z-1", []string{`{"boja":"nova"}`, `{"boja":"stara","prijava":1}`}, []int{1, 1}, 1, "stara", false},
		{"prethodna_a", "z-2", []string{`{"boja":"stara","prijava":1}`, `{"boja":"druga","prijava":2}`}, []int{1, 1}, 1, "druga", false},
		{"prethodna_a", "z-3", []string{`{"boja":"nova"}`, `{"boja":"stara","prijava":1}`}, []int{99, 1}, 0, nil, true},
		{"prethodna_a", "z-4", []string{`{"boja":"nova"}`, `{"boja":"stara","prijava":1}`}, []int{1, 99}, 0, "nova", false},
	} {
		for i, sadrzaj := range s.verzije {
			novijaVerzija(t, rec, s.entitet, s.id, sadrzaj, s.shema[i])
		}
		povijest, err := rec.History(ctx, s.entitet, s.id)
		if err != nil {
			t.Fatal(err)
		}
		_, err = rec.Record(ctx, baza, s.entitet, s.id, stariZapis{Naziv: "zapis"})
		if errors.Is(err, ErrNovijaShema) != s.novija || err != nil && !s.novija {
			t.Errorf("%s/%s: greška %v, a novija shema %v", s.entitet, s.id, err, s.novija)
		}
		if err != nil {
			continue
		}
		v, err := rec.Latest(ctx, s.entitet, s.id)
		if err != nil {
			t.Fatal(err)
		}
		if treba := povijest[len(povijest)-1-s.nastavlja].VersionID; v.Supersedes != treba {
			t.Errorf("%s/%s: nastavlja se na %s, a treba na %s", s.entitet, s.id, v.Supersedes, treba)
		}
		if m := payloadMapa(t, rec, s.entitet, s.id); m["boja"] != s.boja {
			t.Errorf("%s/%s: preneseno %v, a treba %v", s.entitet, s.id, m["boja"], s.boja)
		}
	}
}

// Izbor vidi i verziju koju je ista transakcija već upisala. Oznaka nove
// dolazi iza svih verzija zapisa i kad se nastavlja na raniju, a ukinuto
// pravilo opet daje zadnju.
func TestPrethodnaUTransakciji(t *testing.T) {
	baza := openTestDB(t)
	ctx, prekini := context.WithTimeout(t.Context(), 20*time.Second)
	defer prekini()
	baza.SetMaxOpenConns(1) // čitanje mimo transakcije stalo bi do isteka roka
	rec := New(baza, "cvor-a")
	PostaviPrethodnu("prethodna_tx", func(povijest []Version) Version { return povijest[len(povijest)-1] })
	t.Cleanup(func() { PostaviPrethodnu("prethodna_tx", nil) })
	tx, err := baza.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var oznake []string
	for range 3 {
		id, err := rec.Record(ctx, tx, "prethodna_tx", "z-1", stariZapis{Naziv: "zapis"})
		if err != nil {
			t.Fatal(err)
		}
		oznake = append(oznake, id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	PostaviPrethodnu("prethodna_tx", nil)
	if _, err := rec.Record(ctx, baza, "prethodna_tx", "z-1", stariZapis{Naziv: "zapis"}); err != nil {
		t.Fatal(err)
	}
	povijest, err := rec.History(ctx, "prethodna_tx", "z-1")
	if err != nil || len(povijest) != 4 || !slices.IsSorted(oznake) {
		t.Fatalf("%d verzija, oznake %v, %v", len(povijest), oznake, err)
	}
	for i, treba := range []string{oznake[2], oznake[0], oznake[0], ""} { // od najnovije
		if povijest[i].Supersedes != treba {
			t.Errorf("%d. od zadnje nastavlja se na %q, a treba na %q", i, povijest[i].Supersedes, treba)
		}
	}
}
