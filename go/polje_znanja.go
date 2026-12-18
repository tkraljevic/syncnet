package syncnet

// Polja znanja aplikacije: aplikacija znanju u granici i u pozdravu WEB
// synca doda svoja polja (peers.PrijaviPoljeZnanja), a biblioteka ih ne
// tumači. Polje ide u isti JSON objekt kao polja koja zna biblioteka, iza
// njih, redom kojim su u Dodatno, pa granica bez dodatnih polja ostaje
// bajt po bajt ista. Primljena polja koja biblioteka ne zna daje
// DodatnaPolja, poredana po imenu; što od njih vrijedi, odluči aplikacija.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// PoljeZnanja je jedno polje znanja koje dodaje aplikacija: ime ključa i
// vrijednost kao JSON
type PoljeZnanja struct {
	Ime        string
	Vrijednost json.RawMessage
}

// kljuceviZnanja su ključevi koje piše biblioteka; ime polja aplikacije
// ne smije biti nijedan od njih, ni s drukčijim velikim slovima, jer Go
// ključ JSON-a uspoređuje bez obzira na velika slova
var kljuceviZnanja = []string{"mogucnosti", "vrste", "cekaNadogradnju", "uloge"}

// ErrNeispravnoPolje: ime polja znanja nije dopušteno
var ErrNeispravnoPolje = errors.New("ime polja znanja nije dopušteno")

// ProvjeriImePolja odbije ime polja znanja koje nije od malih slova,
// znamenki i '-', dulje je od imena oznake ili je ključ biblioteke ili
// jedan od zauzetih (zauzeti: ključevi poruke u koju aplikacija ugrađuje
// znanje), bez obzira na velika slova
func ProvjeriImePolja(ime string, zauzeti ...string) error {
	if !samoZnakovi(ime, slovaImena, najduljeIme) {
		return fmt.Errorf("%w: %q", ErrNeispravnoPolje, ime)
	}
	for _, k := range slices.Concat(kljuceviZnanja, zauzeti) {
		if strings.EqualFold(ime, k) {
			return fmt.Errorf("%w: %q je zauzeto", ErrNeispravnoPolje, ime)
		}
	}
	return nil
}

// znanjeBezMetoda je Znanje bez vlastitih JSON metoda
type znanjeBezMetoda Znanje

// MarshalJSON zapiše polja koja zna biblioteka kao i prije, a iza njih
// dodatna polja (ZapisSPoljima)
func (z Znanje) MarshalJSON() ([]byte, error) {
	return ZapisSPoljima(znanjeBezMetoda(z), z.Dodatno)
}

// DodatnaPolja su ključevi JSON objekta objekt koje biblioteka ne zna i
// koji nisu među zauzetima (ključevi poruke u koju je znanje ugrađeno),
// poredani po imenu, s vrijednostima kakve su stigle. Znanje se čita
// običnim json.Unmarshal (bez vlastite metode, pa poruka koja ga ugrađuje
// čita kao i prije), a dodatna polja pozivatelj uzme ovako. Za objekt koji
// nije ispravan JSON objekt nema nijednog.
func DodatnaPolja(objekt []byte, zauzeti ...string) []PoljeZnanja {
	var kljucevi map[string]json.RawMessage
	if err := json.Unmarshal(objekt, &kljucevi); err != nil {
		return nil
	}
	var out []PoljeZnanja
	for _, ime := range slices.Sorted(maps.Keys(kljucevi)) {
		if !slices.Contains(kljuceviZnanja, ime) && !slices.Contains(zauzeti, ime) {
			out = append(out, PoljeZnanja{Ime: ime, Vrijednost: kljucevi[ime]})
		}
	}
	return out
}

// ZapisSPoljima zapiše v kao json.Marshal, a na kraj objekta doda polja,
// redom (uzPolja). v mora dati JSON objekt.
func ZapisSPoljima(v any, polja []PoljeZnanja) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return uzPolja(b, polja)
}

// uzPolja doda polja na kraj JSON objekta objekt, redom. Polje bez imena,
// bez vrijednosti, s vrijednošću null ili neispravnim JSON-om izostaje,
// kao i polje čiji ključ objekt već ima. Vrijednost se zapiše kao što Go
// piše json.RawMessage u strukturi (sažeto, <, > i & kao \u003c...), pa
// polje zapisano ovako i polje strukture daju iste bajtove.
func uzPolja(objekt []byte, polja []PoljeZnanja) ([]byte, error) {
	if len(polja) == 0 {
		return objekt, nil
	}
	var ima map[string]json.RawMessage
	if err := json.Unmarshal(objekt, &ima); err != nil || ima == nil {
		return nil, errors.Join(errors.New("polja znanja idu samo u JSON objekt"), err)
	}
	out := slices.Clip(bytes.TrimSuffix(bytes.TrimSpace(objekt), []byte("}")))
	for _, p := range polja {
		par, ok := parPolja(ima, p)
		if !ok {
			continue
		}
		if len(ima) > 0 {
			out = append(out, ',')
		}
		out = append(out, par...)
		ima[p.Ime] = nil
	}
	return append(out, '}'), nil
}

// parPolja je polje zapisano kao "ime":vrijednost, a false kad izostaje:
// bez imena, s ključem koji objekt već ima, bez vrijednosti, null ili
// neispravan JSON
func parPolja(ima map[string]json.RawMessage, p PoljeZnanja) ([]byte, bool) {
	if _, vec := ima[p.Ime]; vec || p.Ime == "" {
		return nil, false
	}
	b, err := json.Marshal(map[string]json.RawMessage{p.Ime: p.Vrijednost})
	if err != nil || bytes.HasSuffix(b, []byte(":null}")) {
		return nil, false
	}
	return b[1 : len(b)-1], true
}
