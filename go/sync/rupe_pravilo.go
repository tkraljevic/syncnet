package sync

// Pravilo čuvanja kao sučelje aplikacije. Jezgra rupa
// (pocetakRupa, podOgradom, uskladiPravilo, prviKorak, nejamci) o pravilu
// zna samo ono što daju PraviloPrihvata i StanjePravila: kakvo je pravilo
// sada, kako se čita i zapisuje uz rupe, je li šire od zapisanoga, odbija
// li ograda išta i koji kanal ograda pokriva. Pravilo daje aplikacija
// (PostaviPraviloPrihvata); bez njega nema ograde ni prvog koraka i ništa
// se ne zapisuje.
// goCOP-ovo pravilo (mjeseci tuđih očitanja, praćene letve i rub ograde)
// je u goCOP-ovu paketu pravilocuvanja.

import (
	"context"
	"database/sql"
	"time"
)

// PraviloPrihvata je pravilo čuvanja koje aplikacija daje razmjeni: po
// njemu razmjena zna je li pravilo prošireno, pa traži ono što je dotad
// odbijala, i za koje kanale ne jamči dok jednokratni korak nije zapisan
type PraviloPrihvata interface {
	// Sada je pravilo sada; pod bravom upisa čita se prije stanja ograde
	Sada() StanjePravila
	// Procitaj je pravilo pod kojim su rupe zapisane; zapisano je false
	// dok jednokratni korak nije napravljen
	Procitaj(ctx context.Context, q Upitnik) (p StanjePravila, zapisano bool, err error)
	// Upisi zapiše pravilo uz zapis rupa, u istoj transakciji; kad je
	// vrijeme zapisa rupa
	Upisi(ctx context.Context, tx *sql.Tx, p StanjePravila, kad time.Time) error
	// PodOgradom javlja da ograda odbija verzije u kanalu
	PodOgradom(kanal string) bool
}

// StanjePravila je pravilo čuvanja u jednom trenutku. Jezgra ga ne gleda
// iznutra: samo pita ograđuje li, je li šire od staroga i što se zapisuje.
type StanjePravila interface {
	// Ograduje javlja da ograda nešto odbija
	Ograduje() bool
	// ProsirenoOd javlja da ovo pravilo možda prima nešto što je staro
	// odbijalo
	ProsirenoOd(staro StanjePravila) bool
	// ZaZapis je pravilo koje se zapisuje uz rupe, nakon proširenja (sire)
	// ili bez njega
	ZaZapis(staro StanjePravila, sire bool) StanjePravila
}

// praviloRupa je pravilo čuvanja koje jezgra rupa koristi; bez
// PostaviPraviloPrihvata je to bezPravila
func (s *Service) praviloRupa() PraviloPrihvata {
	if s.pravilo == nil {
		return bezPravila{}
	}
	return s.pravilo
}

// PostaviPraviloPrihvata daje razmjeni pravilo čuvanja (u programu
// pravilocuvanja.Novo). Bez njega (i uz nil) nema ograde ni prvog koraka,
// a pravilo se ne zapisuje.
func (s *Service) PostaviPraviloPrihvata(p PraviloPrihvata) {
	s.pravilo = p
}

// bezPravila je pravilo kad ga aplikacija nije dala: ništa ne ograđuje,
// nikad nije zapisano i ne zapisuje se
type bezPravila struct{}

func (bezPravila) Sada() StanjePravila { return bezPravila{} }

func (bezPravila) Procitaj(context.Context, Upitnik) (StanjePravila, bool, error) {
	return bezPravila{}, false, nil
}

func (bezPravila) Upisi(context.Context, *sql.Tx, StanjePravila, time.Time) error { return nil }

func (bezPravila) PodOgradom(string) bool { return false }

func (bezPravila) Ograduje() bool { return false }

func (bezPravila) ProsirenoOd(StanjePravila) bool { return false }

func (bezPravila) ZaZapis(StanjePravila, bool) StanjePravila { return bezPravila{} }
