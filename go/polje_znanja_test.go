package syncnet

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// Ime polja znanja: mala slova, znamenke i '-', najviše 32 znaka, a ne
// ključ biblioteke ni zauzet ključ, ni s drukčijim velikim slovima
func TestProvjeriImePolja(t *testing.T) {
	for _, ime := range []string{"karta", "stanje-2", "a"} {
		if err := ProvjeriImePolja(ime, "frontier"); err != nil {
			t.Errorf("%q: %v", ime, err)
		}
	}
	for _, ime := range []string{"", "Karta", "karta_1", "uloge", "cekanadogradnju", "Mogucnosti", "frontier", "FRONTIER", "abcdefghijabcdefghijabcdefghijabc"} {
		if err := ProvjeriImePolja(ime, "frontier"); !errors.Is(err, ErrNeispravnoPolje) {
			t.Errorf("%q: %v", ime, err)
		}
	}
}

// Dodatna polja idu iza svih ostalih, redom; polje bez imena, bez
// vrijednosti, null, neispravno ili već zapisano izostaje. Vrijednost se
// zapiše kao polje strukture: sažeto, a <, > i & kao <...
func TestZnanjeSDodatnimPoljima(t *testing.T) {
	z := Znanje{Mogucnosti: []string{OznakaRazmjena}, Dodatno: []PoljeZnanja{
		{Ime: "stanje", Vrijednost: json.RawMessage(`{ "a": "<b>&" }`)},
		{Ime: "", Vrijednost: json.RawMessage(`1`)},
		{Ime: "prazno"},
		{Ime: "nista", Vrijednost: json.RawMessage(` null `)},
		{Ime: "krivo", Vrijednost: json.RawMessage(`{`)},
		{Ime: "mogucnosti", Vrijednost: json.RawMessage(`["x/1"]`)},
		{Ime: "stanje", Vrijednost: json.RawMessage(`2`)},
		{Ime: "broj", Vrijednost: json.RawMessage(`3`)},
	}}
	b, err := json.Marshal(z)
	if err != nil {
		t.Fatal(err)
	}
	var kao struct {
		Mogucnosti []string        `json:"mogucnosti"`
		Stanje     json.RawMessage `json:"stanje"`
		Broj       int             `json:"broj"`
	}
	kao.Mogucnosti, kao.Stanje, kao.Broj = z.Mogucnosti, z.Dodatno[0].Vrijednost, 3
	treba, err := json.Marshal(kao)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(treba) {
		t.Errorf("znanje: %s, treba %s", b, treba)
	}

	if b, err := json.Marshal(Znanje{Dodatno: []PoljeZnanja{{Ime: "broj", Vrijednost: json.RawMessage(`3`)}}}); err != nil || string(b) != `{"broj":3}` {
		t.Errorf("samo dodatno polje: %s (%v)", b, err)
	}
	if b, err := json.Marshal(Znanje{}); err != nil || string(b) != `{}` {
		t.Errorf("prazno znanje: %s (%v)", b, err)
	}
	for _, v := range []any{nil, []int{1}, make(chan int)} {
		if b, err := ZapisSPoljima(v, z.Dodatno); err == nil {
			t.Errorf("polja su dodana u %T: %s", v, b)
		}
	}
	if b, err := uzPolja([]byte(` { } `), z.Dodatno[7:]); err != nil || string(b) != `{ "broj":3}` {
		t.Errorf("prazan objekt s razmacima: %s (%v)", b, err)
	}
}

// DodatnaPolja: ključevi koje biblioteka ne zna i koji nisu zauzeti,
// poredani po imenu; neispravan JSON ili ne-objekt nema nijednog
func TestDodatnaPolja(t *testing.T) {
	got := DodatnaPolja([]byte(`{"zadnje":1,"frontier":{},"mogucnosti":["razmjena/1"],"karta":{"otisak":""},"uloge":["x"],"Uloge":2}`), "frontier")
	var imena []string
	for _, p := range got {
		imena = append(imena, p.Ime+"="+string(p.Vrijednost))
	}
	if treba := []string{`Uloge=2`, `karta={"otisak":""}`, `zadnje=1`}; !slices.Equal(imena, treba) {
		t.Errorf("dodatna polja: %q, treba %q", imena, treba)
	}
	for _, ulaz := range []string{`{`, `[1]`, `null`, `{}`} {
		if p := DodatnaPolja([]byte(ulaz)); p != nil {
			t.Errorf("%s: %+v", ulaz, p)
		}
	}
}
