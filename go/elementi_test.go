package syncnet

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

// Ograda broja elemenata vrijedi za popise i mape na svakoj dubini, mapa se
// broji po članovima, a poruka na samoj ogradi prolazi
func TestProvjeriElemente(t *testing.T) {
	popis := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]" }
	mapa := func(n int) string {
		var b strings.Builder
		b.WriteString("{")
		for i := range n {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`"k`)
			b.WriteString(strings.Repeat("x", i))
			b.WriteString(`":0`)
		}
		return b.String() + "}"
	}
	for _, s := range []struct {
		ime    string
		json   string
		odbija bool
	}{
		{"popis na ogradi", `{"versions":` + popis(4) + `}`, false},
		{"popis preko ograde", `{"versions":` + popis(5) + `}`, true},
		{"mapa na ogradi", mapa(4), false},
		{"mapa preko ograde", mapa(5), true},
		{"popis na trećoj dubini", `{"versions":[` + popis(5) + `]}`, true},
		{"dublje se ne broji", `{"versions":[{"payload":{"a":` + popis(5) + `}}]}`, false},
		{"dublje se ne broji ni s mapom", `{"versions":[{"payload":` + mapa(5) + `}]}`, false},
		{"isto ime ne prekida provjeru", `{"a":1,"a":1,"versions":` + popis(5) + `}`, true},
		{"neispravan UTF-8 ne prekida provjeru", "{\"a\":\"\xff\",\"versions\":" + popis(5) + "}", true},
		{"pokvaren JSON javlja dekodiranje", `{"versions":[{},{}`, false},
		{"prazno", ``, false},
	} {
		err := ProvjeriElemente([]byte(s.json), 4, 3)
		if s.odbija != errors.Is(err, ErrPreviseElemenata) {
			t.Errorf("%s: %v", s.ime, err)
		}
	}
	if err := ProvjeriElemente([]byte(popis(5)), 4, 3); err == nil || err.Error() != "poruka razmjene ima popis ili mapu s više od 4 elemenata" {
		t.Errorf("tekst greške: %v", err)
	}
}

// Provjera ne zauzima memoriju po elementu ni ne kopira poruku: popis od
// 4 MiB malih elemenata i sadržaj zapisa od 4 MiB pregledaju se uz nekoliko
// KiB, a dekodiranje bi složilo milijun struktura
func TestProvjeriElementeBezMemorijePoElementu(t *testing.T) {
	sirovo := []byte(`{"versions":[` + strings.TrimSuffix(strings.Repeat("{},", 4<<20/3), ",") + `,{"payload":"` + strings.Repeat("a", 4<<20) + `"}]}`)
	var prije, poslije runtime.MemStats
	runtime.ReadMemStats(&prije)
	err := ProvjeriElemente(sirovo, len(sirovo), 3)
	runtime.ReadMemStats(&poslije)
	if err != nil {
		t.Fatal(err)
	}
	if zauzeto := poslije.TotalAlloc - prije.TotalAlloc; zauzeto > 256<<10 {
		t.Errorf("provjera je zauzela %d KiB", zauzeto>>10)
	}
}
