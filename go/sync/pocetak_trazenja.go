package sync

// Odakle kreće poruka rupa. U nju stane najviseTrazenih ključeva. Kad ih
// ovo računalo traži više, a uvijek bi kretalo od prvog, dovoljno je da
// druga strana prvih toliko ne može popuniti (nema te verzije ili kod ovog
// računala čekaju članstvo), pa ključevi iza njih ne bi bili zatraženi
// nikad. Zato sljedeće traženje od istog računala kreće iza zadnjeg
// traženog ključa, pa ukrug.
//
// Nakon pune ili skraćene delte isti se ključevi traže dok popuna sužava
// ijednu od tih rupa, a onda još jednom. Tako velika rupa stigne u jednom
// krugu razgovora. Još jednom zato što druga strana popunu stavi ispred
// redovnih ključeva tek u razgovoru nakon skraćene delte (pocetciDelte). Kad
// bi tada već tražili druge ključeve, ona za njih možda nema popune, pa bi
// redoslijed vratila, i popuna prvih ne bi došla na red nikad.
//
// Pamti se kao i početak delte (pocetak_delte.go): po javnom ključu druge
// strane, samo u memoriji, a tek kad je primljeno upisano. Na žici se ne
// vidi.
//
// Jedno ostaje. Popuna druge strane kruži po ključevima koje je u tom
// razgovoru dobila. Kad u više poruka rupa ima verzija koje čekaju, a svaka
// sama puni deltu, ta se dva kruga mogu mimoići, pa neki ključ ne dođe na
// red dok se one ne upišu.

import (
	"context"
	"maps"
	"slices"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// zaPoruku su traženi rasponi koji stanu u jednu poruku rupa, od prvog
// ključa strogo iza pocetak, pa ukrug. Uz njih ide početak sljedeće poruke:
// zadnji ključ u ovoj, a nil kad je stalo sve.
func zaPoruku(sve map[string]raspon, pocetak *string) (trazeno map[string]raspon, iduci *string) {
	if len(sve) <= najviseTrazenih {
		return sve, nil
	}
	kljucevi := ledger.Ukrug(slices.Sorted(maps.Keys(sve)), pocetak)[:najviseTrazenih]
	trazeno = make(map[string]raspon, najviseTrazenih)
	for _, k := range kljucevi {
		trazeno[k] = sve[k]
	}
	return trazeno, new(kljucevi[najviseTrazenih-1])
}

// zapamcenoTrazenje je odakle kreće sljedeća poruka rupa istom računalu
type zapamcenoTrazenje struct {
	iza        *string // ključ iza kojeg kreće; nil od prvog
	ponovljeno bool    // isti su ključevi već traženi još jednom bez pomaka
}

// pocetakTrazenja je zapamćeno traženje od druge strane, nulto bez njega
func (s *Service) pocetakTrazenja(kljuc string) zapamcenoTrazenje {
	v, _ := s.poceciTrazenja.Load(kljuc)
	z, _ := v.(zapamcenoTrazenje) // spremaju se samo zapamcenoTrazenje
	return z
}

// zapamtiTrazenje zapamti odakle kreće sljedeće traženje. Zove se tek nakon
// upisa: što nije upisano, traži se ponovno. Bez oznake rupe/1 druga strana
// nije ništa ni dobila, pa sve ostaje kako je bilo.
func (r *razgovorSCvorom) zapamtiTrazenje(ctx context.Context) {
	switch {
	case !r.rupe.dogovor:
	case r.iduceTrazenje == nil:
		r.s.poceciTrazenja.Delete(r.odbijene.kljuc)
	default:
		imaJos := r.stiglaSkracena || r.applied >= NajviseVerzijaPoRazmjeni
		r.s.poceciTrazenja.Store(r.odbijene.kljuc, r.trazenje.sljedece(r.iduceTrazenje, imaJos, imaJos && r.suzeno(ctx)))
	}
}

// sljedece je traženje nakon ovoga: kad druga strana ima još (imaJos), isti
// ključevi dok se rupe sužavaju, pa još jednom, a inače ključevi iza iduci.
// Bez uvjeta imaJos rupa koja stalno nastaje i odmah se popuni zadržala bi
// traženje na svojoj skupini.
func (z zapamcenoTrazenje) sljedece(iduci *string, imaJos, suzeno bool) zapamcenoTrazenje {
	switch {
	case imaJos && suzeno:
		return zapamcenoTrazenje{iza: z.iza}
	case imaJos && !z.ponovljeno:
		return zapamcenoTrazenje{iza: z.iza, ponovljeno: true}
	}
	return zapamcenoTrazenje{iza: iduci}
}

// suzeno javlja da je nakon upisa barem jedna tražena rupa manja. Verzija
// koja čeka ostaje tražena, pa ponovno slanje istoga rupu ne suzi. Kad se
// zapis ne da pročitati, kao da nije.
func (r *razgovorSCvorom) suzeno(ctx context.Context) bool {
	sada, err := citajRupe(ctx, r.s.db)
	if err != nil {
		return false
	}
	for k, prije := range r.trazeno {
		if t := sada[k].trazi; t.prazan() || t.Od > prije.Od || t.Do < prije.Do {
			return true
		}
	}
	return false
}
