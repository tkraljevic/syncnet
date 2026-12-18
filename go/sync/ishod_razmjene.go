package sync

import "log"

// IshodRazmjene je ishod razmjene s jednim računalom: koliko je verzija
// primljeno i poslano u koliko razgovora, ili greška. Rečenicu piše
// aplikacija.
type IshodRazmjene struct {
	Primljeno, Poslano, Krugova int
	Greska                      error
}

// KljucSvih je ključ ishoda kad se popis računala nije dao pročitati, pa
// razmjene nije ni bilo
const KljucSvih = "*"

// PovodRazmjene kaže zašto je razmjena krenula sama, bez korisnika
type PovodRazmjene int

const (
	PovodKrug       PovodRazmjene = iota // redovni krug automatske razmjene
	PovodUparivanje                      // odmah nakon uparivanja
	PovodPriprema                        // odmah nakon pripreme WEB synca
)

// ZapisIshoda zapisuje ishod razmjene koja je krenula sama (krug,
// uparivanje, priprema WEB synca)
type ZapisIshoda func(povod PovodRazmjene, cvor string, ishod IshodRazmjene)

// PostaviZapisIshoda postavlja kako se zapisuje ishod razmjene koja je
// krenula sama. Zove se prije RunAutoSync; nil vraća zadani zapis.
func (s *Service) PostaviZapisIshoda(z ZapisIshoda) {
	if z == nil {
		s.zapisIshoda.Store(nil)
		return
	}
	s.zapisIshoda.Store(&z)
}

// zapisiIshode zapisuje ishode razmjene koja je krenula sama
func (s *Service) zapisiIshode(povod PovodRazmjene, ishodi map[string]IshodRazmjene) {
	z := zadaniZapisIshoda
	if p := s.zapisIshoda.Load(); p != nil {
		z = *p
	}
	for cvor, ishod := range ishodi {
		z(povod, cvor, ishod)
	}
}

// zadaniZapisIshoda je zapis bez aplikacije: brojevi i greška, bez rečenice
func zadaniZapisIshoda(povod PovodRazmjene, cvor string, i IshodRazmjene) {
	log.Printf("razmjena s %s (povod %d): primljeno=%d poslano=%d razgovora=%d greska=%v",
		cvor, povod, i.Primljeno, i.Poslano, i.Krugova, i.Greska)
}
