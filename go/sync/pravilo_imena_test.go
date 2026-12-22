package sync

// Pravilo za ime računala u zahtjevu za primanje na daljinu daje
// aplikacija (PostaviPraviloImena). Bez pravila zahtjev ide ravno na
// potpis; s pravilom se ime provjerava nakon oblika, a prije potpisa i
// koda, i greška glasi „ime čvora u zahtjevu: …”.

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// errImeTesta je greška izmišljenog pravila imena u testovima
var errImeTesta = errors.New("ime ima velika slova ili razmak")

// praviloImenaTesta je izmišljeno pravilo imena: bez velikih slova i
// razmaka
func praviloImenaTesta(ime string) error {
	if ime != strings.ToLower(ime) || strings.Contains(ime, " ") {
		return errImeTesta
	}
	return nil
}

func TestPraviloImenaZahtjeva(t *testing.T) {
	f := rubniCvor(t, "Velika Slova")
	zahtjev, kod, err := f.NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(zahtjev, &m); err != nil {
		t.Fatal(err)
	}
	m["cvor"] = "Drugo Ime"
	mijenjan, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	// bez pravila: ime se ne provjerava, ispravno potpisan zahtjev prolazi,
	// a mijenjan pada tek na potpisu
	p := rubnaMreza(t, "cvor-a")
	if z, err := p.ProcitajZahtjev(zahtjev); err != nil || z.Cvor != "Velika Slova" {
		t.Fatalf("bez pravila: %+v %v", z, err)
	}
	if _, err := p.ProcitajZahtjev(mijenjan); err == nil || err.Error() != "potpis zahtjeva ne štima — datoteka je mijenjana" {
		t.Errorf("bez pravila, mijenjan: %v", err)
	}

	// s pravilom: pravilo dobije ime iz zahtjeva, a njegova greška dolazi
	// prije potpisa, omotana i s točnim tekstom
	var dobio []string
	p.PostaviPraviloImena(func(ime string) error {
		dobio = append(dobio, ime)
		return praviloImenaTesta(ime)
	})
	ocekivano := "ime čvora u zahtjevu: " + errImeTesta.Error()
	for ime, raw := range map[string][]byte{"ispravno potpisan": zahtjev, "mijenjan": mijenjan} {
		_, err := p.ProcitajZahtjev(raw)
		if err == nil || err.Error() != ocekivano || !errors.Is(err, errImeTesta) {
			t.Errorf("s pravilom, %s: %v", ime, err)
		}
	}
	slices.Sort(dobio)
	if !slices.Equal(dobio, []string{"Drugo Ime", "Velika Slova"}) {
		t.Errorf("pravilo je dobilo imena %q", dobio)
	}

	// isto pravilo vrijedi i pri primanju, i to prije koda: s krivim kodom
	// greška je opet ona od imena
	for _, k := range []string{kod, "krivi", "AAAA-AAAA"} {
		if _, err := p.PrimiZahtjev(ctxRub, zahtjev, k, false); err == nil || err.Error() != ocekivano || errors.Is(err, ErrKodPrimanja) {
			t.Errorf("primanje s pravilom, kod %q: %v", k, err)
		}
	}

	// oblik se provjerava prije imena: pravilo koje odbija svako ime ne
	// mijenja grešku za zahtjev koji nije dobrog oblika
	s := rubnaMreza(t, "cvor-a")
	s.PostaviPraviloImena(func(string) error { return errImeTesta })
	druga := map[string]any{}
	for k, x := range m {
		druga[k] = x
	}
	druga["v"] = "gocop-zahtjev/9"
	drugaInacica, err := json.Marshal(druga)
	if err != nil {
		t.Fatal(err)
	}
	for ime, raw := range map[string][]byte{
		"prevelik":      make([]byte, najveciZahtjev+1),
		"nije JSON":     []byte("nije json"),
		"prazno":        []byte("{}"),
		"druga inačica": drugaInacica,
	} {
		if _, err := s.ProcitajZahtjev(raw); err == nil || errors.Is(err, errImeTesta) || strings.HasPrefix(err.Error(), "ime čvora") {
			t.Errorf("oblik prije imena, %s: %v", ime, err)
		}
	}

	// ime koje pravilo prihvaća prolazi do kraja
	dobar, _, err := rubniCvor(t, "korisnik-1").NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	if z, err := p.ProcitajZahtjev(dobar); err != nil || z.Cvor != "korisnik-1" {
		t.Errorf("ispravno ime s pravilom: %+v %v", z, err)
	}
}
