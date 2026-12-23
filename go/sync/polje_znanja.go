package sync

// Polja znanja aplikacije (PrijaviPoljeZnanja): aplikacija javlja drugima
// nešto o sebi samo za prikaz, npr. stanje svoje karte, a razmjena polje
// ne tumači. Polje ide u granicu i u pozdrav WEB synca iza polja koja zna
// biblioteka (razmjena.ZapisSPoljima). Ne mijenja razgovor ni ono što se šalje
// ili prima, pa ne treba oznaku; stariji program ga zanemari. Tuđe polje
// razmjena pamti samo kad shema aplikacije ima istoimeni stupac u
// peer_sync, a stranica ga dobije u stanju razmjene pod istim ključem
// (SyncState.Dodatno).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/tkraljevic/syncnet/go"
)

// najvisePoljaZnanja ograđuje prijavljena polja, jer idu u granicu
// svakog razgovora
const najvisePoljaZnanja = 8

// kljuceviGranice su ključevi granice ispred znanja (frontierMsg); polje
// znanja se ne smije tako zvati
var kljuceviGranice = []string{"frontier", "wants", "program", "gradnja", "sat"}

// ErrPoljePrijavljeno: polje znanja s tim imenom već je prijavljeno
var ErrPoljePrijavljeno = errors.New("polje znanja s tim imenom već je prijavljeno")

// PrijavaPoljaZnanja je polje znanja aplikacije. Daj je vrijednost ovog
// računala (nil ili null: polja nema), Ocisti od vrijednosti druge strane
// napravi ono što se smije spremiti i prikazati (nil: polje otpada). Ista
// Ocisti čisti i vrijednost ovog računala prije slanja, pa na žicu ne ide
// ništa što primatelj ne bi spremio; očišćeno mora ostati isto kad se
// ponovno očisti.
//
// Daj i Ocisti zovu se za svaku granicu i svaki pozdrav, možda istodobno
// iz više goroutina, pa moraju biti sigurne za istodobne pozive. Ne smiju
// čekati na mrežu ni dugo držati bravu, jer granica i pozdrav dotle čekaju,
// i ne smiju paničariti: pozdrav WEB synca priprema se izvan razgovora,
// gdje paniku ništa ne hvata.
type PrijavaPoljaZnanja struct {
	Ime    string
	Daj    func() json.RawMessage
	Ocisti func(json.RawMessage) (json.RawMessage, error)
}

// poljeZnanja je prijavljeno polje; stupac javlja ima li peer_sync
// istoimeni stupac
type poljeZnanja struct {
	PrijavaPoljaZnanja
	stupac bool
}

// PrijaviPoljeZnanja doda polje znanja aplikacije, iza već prijavljenih.
// Zove se jednom po polju, pri pokretanju, prije Serve. Ime je od malih
// slova, znamenki i '-' i nije ključ biblioteke ni granice
// (razmjena.ProvjeriImePolja).
func (s *Service) PrijaviPoljeZnanja(p PrijavaPoljaZnanja) error {
	if err := provjeriPrijavuPolja(p); err != nil {
		return err
	}
	var stupac int
	if err := s.db.QueryRowContext(context.Background(), `SELECT count(*) FROM pragma_table_info('peer_sync') WHERE name = ?`, p.Ime).Scan(&stupac); err != nil {
		return fmt.Errorf("polje znanja %s: stupac nije provjeren: %w", p.Ime, err)
	}
	s.poljaMu.Lock()
	defer s.poljaMu.Unlock()
	polja := s.poljaZnanja()
	switch {
	case slices.ContainsFunc(polja, func(q poljeZnanja) bool { return q.Ime == p.Ime }):
		return fmt.Errorf("%w: %s", ErrPoljePrijavljeno, p.Ime)
	case len(polja) >= najvisePoljaZnanja:
		return fmt.Errorf("%w: polja smije biti najviše %d", syncnet.ErrNeispravnoPolje, najvisePoljaZnanja)
	}
	nova := append(slices.Clip(polja), poljeZnanja{PrijavaPoljaZnanja: p, stupac: stupac > 0})
	s.polja.Store(&nova)
	return nil
}

// provjeriPrijavuPolja: ime po pravilu razmjene, bez ključeva granice, i
// obje funkcije
func provjeriPrijavuPolja(p PrijavaPoljaZnanja) error {
	if err := syncnet.ProvjeriImePolja(p.Ime, kljuceviGranice...); err != nil {
		return err
	}
	if p.Daj == nil || p.Ocisti == nil {
		return fmt.Errorf("%w: polje %s nema Daj ili Ocisti", syncnet.ErrNeispravnoPolje, p.Ime)
	}
	return nil
}

// poljaZnanja su prijavljena polja, redom prijave
func (s *Service) poljaZnanja() []poljeZnanja {
	if p := s.polja.Load(); p != nil {
		return *p
	}
	return nil
}

// mojaPolja su polja znanja ovog računala, očišćena kao tuđa
func (s *Service) mojaPolja() []syncnet.PoljeZnanja {
	var out []syncnet.PoljeZnanja
	for _, p := range s.poljaZnanja() {
		if v := ocistiPolje(p, p.Daj()); v != nil {
			out = append(out, syncnet.PoljeZnanja{Ime: p.Ime, Vrijednost: v})
		}
	}
	return out
}

// ocisceniDodatni su od polja koja je javila druga strana samo prijavljena,
// očišćena, redom prijave. Za isto ime vrijedi prvo polje.
func (s *Service) ocisceniDodatni(dodatno []syncnet.PoljeZnanja) []syncnet.PoljeZnanja {
	var out []syncnet.PoljeZnanja
	for _, p := range s.poljaZnanja() {
		i := slices.IndexFunc(dodatno, func(d syncnet.PoljeZnanja) bool { return d.Ime == p.Ime })
		if i < 0 {
			continue
		}
		if v := ocistiPolje(p, dodatno[i].Vrijednost); v != nil {
			out = append(out, syncnet.PoljeZnanja{Ime: p.Ime, Vrijednost: v})
		}
	}
	return out
}

// ocistiPolje je vrijednost polja nakon Ocisti; nil kad polja nema, kad
// ga Ocisti odbaci ili javi grešku (tada i redak u dnevniku)
func ocistiPolje(p poljeZnanja, v json.RawMessage) json.RawMessage {
	if bezVrijednosti(v) {
		return nil
	}
	o, err := p.Ocisti(v)
	if err != nil {
		log.Printf("razmjena: polje znanja %s je odbačeno: %v", p.Ime, err)
		return nil
	}
	if bezVrijednosti(o) {
		return nil
	}
	return o
}

// bezVrijednosti: nema vrijednosti, null ili neispravan JSON
func bezVrijednosti(v json.RawMessage) bool {
	return len(v) == 0 || !json.Valid(v) || strings.TrimSpace(string(v)) == "null"
}

// glavaGranice su ključevi granice ispred znanja
type glavaGranice struct {
	Frontier map[string]string `json:"frontier"`
	Wants    *Wants            `json:"wants,omitempty"`
	Program  string            `json:"program,omitempty"`
	Gradnja  string            `json:"gradnja,omitempty"`
	Sat      satPosiljatelja   `json:"sat,omitempty"`
}

// MarshalJSON zapiše granicu kao i prije: glava, pa ključevi znanja u
// istom objektu. Bez nje bi se JSON metode ugrađenog Znanja promovirale i
// granica bi bila samo znanje.
func (m frontierMsg) MarshalJSON() ([]byte, error) {
	glava, err := json.Marshal(glavaGranice{Frontier: m.Frontier, Wants: m.Wants, Program: m.Program, Gradnja: m.Gradnja, Sat: m.Sat})
	znanje, errZnanja := json.Marshal(m.Znanje)
	if err := errors.Join(err, errZnanja); err != nil {
		return nil, err
	}
	if string(znanje) == "{}" {
		return glava, nil
	}
	return append(append(glava[:len(glava)-1:len(glava)-1], ','), znanje[1:]...), nil
}

// granicaBezMetoda je frontierMsg bez vlastitih JSON metoda
type granicaBezMetoda frontierMsg

// UnmarshalJSON pročita granicu kao i prije, običnim json.Unmarshal na
// mjestu: ispravna polja se popune i kad je neko drugo krivog tipa, a
// greška glasi isto (frontierMsg.<ključ>). Ključevi koje ne zna ni granica
// ni biblioteka idu u dodatna polja znanja (razmjena.DodatnaPolja).
func (m *frontierMsg) UnmarshalJSON(b []byte) error {
	g := (*granicaBezMetoda)(m)
	type frontierMsg granicaBezMetoda // isto ime kao prije, zbog teksta greške
	err := json.Unmarshal(b, (*frontierMsg)(g))
	g.Dodatno = syncnet.DodatnaPolja(b, kljuceviGranice...)
	return err
}

// stupciPolja su dijelovi upisa u peer_sync za prijavljena polja koja
// imaju istoimeni stupac: popis stupaca, mjesta za vrijednosti i izmjena
// pri sukobu, svaki s vodećim zarezom
type stupciPolja struct{ popis, mjesta, izmjena string }

// stupciPolja: stupci peer_sync prijavljenih polja i vrijednosti iz
// očišćenih polja druge strane; polje koje nije stiglo upiše se prazno,
// kao prazno polje znanja
func (s *Service) stupciPolja(ocisceni []syncnet.PoljeZnanja) (stupciPolja, []any) {
	var st stupciPolja
	var vrijednosti []any
	for _, p := range s.poljaZnanja() {
		if !p.stupac {
			continue
		}
		stupac := `"` + p.Ime + `"` // ime je provjereno: mala slova, znamenke i '-'
		st.popis += ", " + stupac
		st.mjesta += ", ?"
		st.izmjena += ", " + stupac + " = excluded." + stupac
		v := ""
		if i := slices.IndexFunc(ocisceni, func(d syncnet.PoljeZnanja) bool { return d.Ime == p.Ime }); i >= 0 {
			v = string(ocisceni[i].Vrijednost)
		}
		vrijednosti = append(vrijednosti, v)
	}
	return st, vrijednosti
}

// stupciZaCitanje su stupci peer_sync prijavljenih polja (s vodećim
// zarezom) i imena tih polja, istim redom
func (s *Service) stupciZaCitanje() (popis string, imena []string) {
	for _, p := range s.poljaZnanja() {
		if p.stupac {
			popis += `, "` + p.Ime + `"`
			imena = append(imena, p.Ime)
		}
	}
	return popis, imena
}

// stanjeBezMetoda je SyncState bez vlastite JSON metode
type stanjeBezMetoda SyncState

// MarshalJSON zapiše stanje razmjene, a iza svih ključeva polja znanja
// aplikacije koja je drugi čvor javio (Dodatno), pod njihovim imenima
func (st SyncState) MarshalJSON() ([]byte, error) {
	return syncnet.ZapisSPoljima(stanjeBezMetoda(st), st.Dodatno)
}
