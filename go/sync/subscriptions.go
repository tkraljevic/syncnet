package sync

import (
	"context"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Pravila pretplate čita i upisuje aplikacija (goCOP: paket pretplate).
// Ovdje je samo omotnica (prati li čvor sve) i ono što razmjena pita
// (pretplate_pitanja.go).

// ---------- što ovaj čvor prati ----------

// SetWantsAll postavlja čvor da prati sve kanale (uredski čvor). Mijenja što
// čvor prati, pa zaboravi granicu odbijenih (granica_odbijenih.go).
func (s *Service) SetWantsAll(all bool) {
	s.mu.Lock()
	s.wantsAll = all
	s.mu.Unlock()
	s.zaboraviOdbijene()
}

// WantsAll javlja prati li čvor sve
func (s *Service) WantsAll() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wantsAll
}

// CurrentWants su pretplate ovog čvora kakve idu drugome u razmjeni
func (s *Service) CurrentWants(ctx context.Context) (Wants, error) {
	if s.WantsAll() {
		return Wants{All: true}, nil
	}
	pravila, err := s.pretplateCvora().Pravila(ctx)
	if err != nil {
		return Wants{}, err
	}
	return Wants{Rules: pravila}, nil
}

// ---------- brisanje s ovog računala ----------

// ChannelStat je jedan kanal na ovom čvoru s brojem verzija i zapisa
type ChannelStat struct {
	Channel  string `json:"channel"`
	Kind     string `json:"kind"`
	AreaID   int    `json:"area_id"`
	Year     int    `json:"year"`
	Versions int    `json:"versions"`
	Wanted   bool   `json:"wanted"` // pokriva ga pretplata
}

// Channels vraća kanale koje ovaj čvor drži, s brojem verzija i je li ih
// pretplata još pokriva; što nije pokriveno, smije se obrisati
func (s *Service) Channels(ctx context.Context) ([]ChannelStat, error) {
	counts, err := s.rec.CountByChannel(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.dodajKanaleSadrzaja(ctx, counts); err != nil {
		return nil, err
	}
	wants, err := s.CurrentWants(ctx)
	if err != nil {
		return nil, err
	}
	prati := s.pratiKanal(ctx, wants)
	var out []ChannelStat
	for ch, n := range counts {
		if ch == "" {
			continue
		}
		kind, area, year := ledger.SplitChannel(ch)
		out = append(out, ChannelStat{Channel: ch, Kind: kind, AreaID: area, Year: year, Versions: n, Wanted: prati(ch)})
	}
	sortChannels(out)
	return out, nil
}

// dodajKanaleSadrzaja dodaje kanale u kojima su ostali samo dokumenti s
// drugih čvorova, bez ijedne verzije: npr. kad brisanje kanala obriše
// zapise, a dokumente ne uspije. Bez toga se brisanje ne bi dalo ponoviti.
// Dodaju se samo kanali koje prijava brisanja briše (prijavaBrisanja):
// paket arhive (arhiva/područje/0) se ne briše, a s njim na
// popisu stranica pretplata nije mogla složiti tablicu kanala.
func (s *Service) dodajKanaleSadrzaja(ctx context.Context, counts map[string]int) error {
	sp := s.spremisteSadrzaja()
	if sp == nil {
		return nil
	}
	kanali, err := sp.KanaliTudjegSadrzaja(ctx)
	prijava := s.prijavaBrisanja()
	for _, k := range kanali {
		if _, ima := counts[k]; !ima && prijava.brise(k) {
			counts[k] = 0
		}
	}
	return err
}

func sortChannels(list []ChannelStat) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && channelLess(list[j], list[j-1]); j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

func channelLess(a, b ChannelStat) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.AreaID != b.AreaID {
		return a.AreaID < b.AreaID
	}
	return a.Year > b.Year
}

// ZeliSadrzaj javlja hoće li ovaj čvor po svojim pretplatama dohvatiti
// sadržaj kanala te vrste. Tko bilježi što treba dohvatiti, pita prije
// bilježenja: neželjene želje bi inače zauzele mjesta u redu za dohvat.
func (s *Service) ZeliSadrzaj(ctx context.Context, kanal, vrsta string) bool {
	w, err := s.CurrentWants(ctx)
	if err != nil {
		return false
	}
	return s.zeliSadrzajZa(ctx, w)(kanal, vrsta)
}
