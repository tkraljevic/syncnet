package ledger

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

func TestUkrug(t *testing.T) {
	kljucevi := []string{"", "cvor-a", "cvor-a1", "cvor-a|primjer/7/2026", "čvor"}
	for _, c := range []struct {
		pocetak string
		prvi    int
	}{
		{"", 1}, // autor bez imena u zajedničkom kanalu
		{"A", 1},
		{"cvor-a", 2},
		{"cvor-a0", 2},
		{"cvor-a1", 3},
		{"cvor-z", 4},
		{"čvor", 0},
		{"šator", 0},
	} {
		zelim := slices.Concat(kljucevi[c.prvi:], kljucevi[:c.prvi])
		if got := ukrug(kljucevi, &c.pocetak); !slices.Equal(got, zelim) {
			t.Errorf("iza %q: %q, želim %q", c.pocetak, got, zelim)
		}
	}
	if got := ukrug(kljucevi, nil); !slices.Equal(got, kljucevi) {
		t.Errorf("bez početka: %q", got)
	}
	if got := ukrug(nil, new("cvor-a")); len(got) != 0 {
		t.Errorf("bez ključeva: %q", got)
	}
}

// DeltaIza mijenja samo red ključeva: verzije istog ključa ostaju redom
// nastanka, a ključ na kojem se stalo dođe zadnji
func TestDeltaIzaKreceIzaKljuca(t *testing.T) {
	ctx := context.Background()
	rec := New(openTestDB(t), "cvor-a")
	var paket []Version
	for i, autor := range []string{"cvor-a", "cvor-b", "cvor-c"} {
		for j := range 2 {
			id := fmt.Sprintf("01950000-0000-7000-8000-0000000000%d%d", i, j)
			paket = append(paket, fiksna(id, "probni", id, autor, "", pocetak))
		}
	}
	if n, err := rec.Apply(ctx, paket); err != nil || n != len(paket) {
		t.Fatalf("primanje: %d, %v", n, err)
	}
	delta, err := rec.DeltaIza(ctx, new("cvor-b"), nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ima, zelim []string
	for _, v := range delta {
		ima = append(ima, v.VersionID)
	}
	for _, v := range slices.Concat(paket[4:], paket[:4]) {
		zelim = append(zelim, v.VersionID)
	}
	if !slices.Equal(ima, zelim) {
		t.Errorf("delta iza cvor-b:\n%v\nželim\n%v", ima, zelim)
	}
}
