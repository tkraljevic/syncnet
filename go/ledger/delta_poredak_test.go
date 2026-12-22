package ledger

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// Delta ide redom bajtova ključa granice, a ne redom kojim su verzije
// upisane ni redom oznaka. Znak | je iza znamenki i slova, a ispred slova
// izvan ASCII-ja, pa cvor-a1 stoji između dvaju ključeva autora cvor-a.
func TestDeltaIdeRedomKljuceva(t *testing.T) {
	ctx := context.Background()
	rec := New(openTestDB(t), "cvor-a")
	redom := []struct{ autor, kanal string }{
		{"Cvor-z", ""},
		{"cvor-a", ""},
		{"cvor-a1", ""},
		{"cvor-a", "primjer/7/2026"},
		{"cvor-a", "primjer/8/2026"},
		{"čvor", ""},
	}
	var zelim []string
	var paket []Version
	for i, k := range redom {
		// kasniji ključ ima ranije oznake, da poredak oznaka ne pogodi
		for j := range 2 {
			id := fmt.Sprintf("01950000-0000-7000-8000-0000000000%d%d", len(redom)-i, j)
			paket = append(paket, fiksna(id, "probni", id, k.autor, k.kanal, pocetak))
			zelim = append(zelim, id)
		}
	}
	slices.Reverse(paket)
	if n, err := rec.Apply(ctx, paket); err != nil || n != len(paket) {
		t.Fatalf("primanje: %d, %v", n, err)
	}
	// Go mapu svaki put obilazi drukčijim redom
	for range 20 {
		delta, err := rec.Delta(ctx, nil, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var ima []string
		for _, v := range delta {
			ima = append(ima, v.VersionID)
		}
		if !slices.Equal(ima, zelim) {
			t.Fatalf("poredak delte:\n%v\nželim\n%v", ima, zelim)
		}
	}
}
