// Package ispitnepretplate su pretplate kakve testovi paketa sync daju
// čvoru: pravila po vrsti, sektoru, području i godinama, u tablici
// subscriptions ispitne baze (ispitnabaza). Razmjena pravila ne tumači:
// njoj su ona neproziran JSON, a što znače zna aplikacija. Ovo je jedna
// moguća aplikacija, samo za testove.
//
// Paket ne uvozi sync, jer ga uvoze unutarnji testovi tog paketa.
package ispitnepretplate

import (
	"errors"
	"strings"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Subscription je jedno pravilo: vrsta (prazno = sve), sektor ili područje
// (prazno i 0 = sva), godine od-do (0 = bez ograde)
type Subscription struct {
	ID       int    `json:"id"`
	Kind     string `json:"kind"`
	SectorID string `json:"sector_id"`
	AreaID   int    `json:"area_id"`
	YearFrom int    `json:"year_from"`
	YearTo   int    `json:"year_to"`
	// Razina kaže koliko sadržaja uz zapise čvor dohvaća: "kazalo" ništa,
	// "pregled" samo slike, "sve" sve. DrziDana je koliko dana primljeni
	// sadržaj ostaje; 0 = trajno.
	Razina   string `json:"razina,omitempty"`
	DrziDana int    `json:"drzi_dana,omitempty"`
}

// Razine sadržaja, od najmanje prema najvećoj
const (
	RazinaKazalo  = "kazalo"
	RazinaPregled = "pregled"
	RazinaSve     = "sve"
)

var razine = []string{RazinaKazalo, RazinaPregled, RazinaSve}

func razinaRed(r string) int {
	switch r {
	case RazinaKazalo:
		return 0
	case RazinaPregled:
		return 1
	}
	return 2
}

// Wants je ono što čvor traži od drugoga u razmjeni: sve, ili po pravilima
type Wants struct {
	All   bool           `json:"all"`
	Rules []Subscription `json:"rules,omitempty"`
}

// matches javlja pokriva li pravilo kanal; sectorOf daje sektor područja.
// Kanal arhive nema godine (arhiva/područje/0), pa za njega ne vrijede ni
// godine pravila.
func (s Subscription) matches(kind string, areaID, year int, sectorOf func(int) string) bool {
	if s.Kind != "" && s.Kind != kind {
		return false
	}
	if s.AreaID > 0 && s.AreaID != areaID {
		return false
	}
	if s.AreaID == 0 && s.SectorID != "" && sectorOf(areaID) != s.SectorID {
		return false
	}
	return kind == ledger.ChannelArhiva ||
		(s.YearFrom <= 0 || year >= s.YearFrom) && (s.YearTo <= 0 || year <= s.YearTo)
}

// zaKanal su pravila koja pokrivaju kanal
func (w Wants) zaKanal(channel string, sectorOf func(int) string) []Subscription {
	kind, areaID, year := ledger.SplitChannel(channel)
	var out []Subscription
	for _, r := range w.Rules {
		if r.matches(kind, areaID, year, sectorOf) {
			out = append(out, r)
		}
	}
	return out
}

// Match javlja želi li čvor s ovim pretplatama taj kanal
func (w Wants) Match(channel string, sectorOf func(int) string) bool {
	return channel == "" || w.All || len(w.zaKanal(channel, sectorOf)) > 0
}

// RazinaZa je najviša razina među pravilima koja kanal pokrivaju; "sve" za
// zajednički kanal i za čvor koji prati sve
func (w Wants) RazinaZa(channel string, sectorOf func(int) string) string {
	if channel == "" || w.All {
		return RazinaSve
	}
	najvisa := 0
	for _, r := range w.zaKanal(channel, sectorOf) {
		najvisa = max(najvisa, razinaRed(r.Razina))
	}
	return razine[najvisa]
}

// DrziDanaZa je najdulji rok među pravilima koja kanal pokrivaju; 0 znači
// trajno
func (w Wants) DrziDanaZa(channel string, sectorOf func(int) string) int {
	if channel == "" || w.All {
		return 0
	}
	najdulje := 0
	for _, r := range w.zaKanal(channel, sectorOf) {
		if r.DrziDana == 0 {
			return 0
		}
		najdulje = max(najdulje, r.DrziDana)
	}
	return najdulje
}

// ZeliSadrzaj javlja dohvaća li čvor s tim pretplatama taj sadržaj. Paket
// arhive stiže čim ga pravilo pokriva, bez obzira na razinu.
func (w Wants) ZeliSadrzaj(channel, vrsta string, sectorOf func(int) string) bool {
	if kind, _, _ := ledger.SplitChannel(channel); kind == ledger.ChannelArhiva {
		return w.Match(channel, sectorOf)
	}
	switch w.RazinaZa(channel, sectorOf) {
	case RazinaSve:
		return true
	case RazinaPregled:
		return strings.HasPrefix(vrsta, "image/")
	}
	return false
}

// svedi provjeri pravilo prije upisa i svede ga na zapisani oblik
func svedi(r Subscription) (Subscription, error) {
	r.SectorID = strings.ToUpper(strings.TrimSpace(r.SectorID))
	switch r.Kind {
	case "", ledger.ChannelReadings, ledger.ChannelJournals, ledger.ChannelPrijave, ledger.ChannelVodocuvar, ledger.ChannelArhiva:
	default:
		return r, errors.New("pretplata nije dodana: nepoznata vrsta")
	}
	if r.Razina == "" || r.Kind == ledger.ChannelArhiva {
		r.Razina = RazinaSve
	}
	if r.Kind == ledger.ChannelArhiva {
		r.YearFrom, r.YearTo = 0, 0
	}
	return r, nil
}
