package syncnet

import (
	"encoding/json"
	"slices"
	"testing"
)

// Odluke (30. 10. 2026.), 13: uloge računala putuju u znanju granice samo
// za prikaz. Bez uloga znanje ostaje bajt po bajt isto, a s njima ključ
// "uloge" stoji iza ostalih polja i ne poklapa se ni s jednim poljem granice.
func TestUlogeUZnanjuNaZici(t *testing.T) {
	bez := Znanje{Mogucnosti: []string{OznakaRazmjena}}
	if b, err := json.Marshal(bez); err != nil || string(b) != `{"mogucnosti":["razmjena/1"]}` {
		t.Errorf("bez uloga: %s %v", b, err)
	}
	s := Znanje{Mogucnosti: []string{OznakaRazmjena}, Uloge: []string{"izdaje", "preuzima"}}
	if b, err := json.Marshal(s); err != nil || string(b) != `{"mogucnosti":["razmjena/1"],"uloge":["izdaje","preuzima"]}` {
		t.Errorf("s ulogama: %s %v", b, err)
	}
	var stiglo Znanje
	if err := json.Unmarshal([]byte(`{"uloge":["preuzima"]}`), &stiglo); err != nil || !slices.Equal(stiglo.Uloge, []string{"preuzima"}) {
		t.Errorf("primljeno: %+v %v", stiglo, err)
	}
}

// Od uloga druge strane ostaju samo one koje aplikacija zna, redom kojim
// ih zna i bez ponavljanja; bez poznatih nijedna.
func TestUlogeOciscene(t *testing.T) {
	poznate := []string{"izdaje", "preuzima"}
	for _, x := range []struct {
		stiglo, ostaje []string
	}{
		{nil, nil},
		{[]string{}, nil},
		{[]string{"nepoznata", "IZDAJE", ""}, nil},
		{[]string{"preuzima", "izdaje", "preuzima", "brise-sve"}, []string{"izdaje", "preuzima"}},
		{[]string{"preuzima"}, []string{"preuzima"}},
	} {
		if o := (Znanje{Uloge: x.stiglo}).OciscenoUz(NaseMogucnosti(), poznate); !slices.Equal(o.Uloge, x.ostaje) || (x.ostaje == nil && o.Uloge != nil) {
			t.Errorf("%q: ostaje %q, a treba %q", x.stiglo, o.Uloge, x.ostaje)
		}
		if o := (Znanje{Uloge: x.stiglo}).OciscenoUz(NaseMogucnosti(), nil); o.Uloge != nil {
			t.Errorf("%q bez poznatih uloga: ostaje %q", x.stiglo, o.Uloge)
		}
	}
}
