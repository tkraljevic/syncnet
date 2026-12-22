package sync

// Odakle kreće poruka rupa. U nju stane najviseTrazenih ključeva. Kad ih
// ovo računalo traži više, a uvijek bi kretalo od prvog, dovoljno je da
// druga strana prvih toliko ne može popuniti (nema te verzije ili kod ovog
// računala čekaju članstvo), pa ključevi iza njih ne bi bili zatraženi
// nikad. Zato sljedeće traženje od istog računala kreće iza zadnjeg
// traženog ključa, pa ukrug.
//
// Delta je puna kad je iz nje upisano NajviseVerzijaPoRazmjeni ili više
// verzija, a skraćena kad tako javi druga strana. Nakon takve delte traženje
// opet kreće od istog početka, sve dok razgovor suzi ijednu traženu rupu ili
// donese popunu ključa za koji otkad se kreće od tog početka još nije stigla,
// a onda još jednom. Još jednom zato što druga strana popunu stavi ispred
// redovnih ključeva tek u razgovoru nakon skraćene delte (pocetciDelte).
//
// Suženo je tu zato da velika rupa stigne u jednom krugu razgovora. Popuna
// novog ključa tu je zbog verzija koje čekaju: one rupu ne suze, a mogu same
// puniti deltu. Popuna druge strane kruži po ključevima koje je u tom
// razgovoru dobila. Kad bi traženje otišlo na druge ključeve prije nego što
// ona obiđe sve ove, krug bi joj se prekinuo, svaki put mogao stati na istom
// mjestu, i ključ iza njega ne bi došao na red nikad. Ovako za svaki ključ
// za koji druga strana ima popunu ona stigne prije nego što traženje ode
// dalje.
//
// Pamti se kao i početak delte (pocetak_delte.go): po javnom ključu druge
// strane, samo u memoriji, a tek kad je primljeno upisano. Na žici se ne
// vidi.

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
	iza        *string         // ključ iza kojeg kreće; nil od prvog
	popunjeno  map[string]bool // ključevi čija je popuna stigla otkad se kreće odavde; ne mijenja se na mjestu
	ponovljeno bool            // odavde se već krenulo još jednom bez pomaka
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
	case !r.stiglaSkracena && r.applied < NajviseVerzijaPoRazmjeni:
		r.s.poceciTrazenja.Store(r.odbijene.kljuc, zapamcenoTrazenje{iza: r.iduceTrazenje})
	default:
		r.s.poceciTrazenja.Store(r.odbijene.kljuc, r.trazenje.nakonPune(r.iduceTrazenje, r.stiglaPopuna(), r.suzeno(ctx)))
	}
}

// nakonPune je traženje nakon pune ili skraćene delte: od istog početka dok
// se rupe sužavaju ili stiže popuna novih ključeva (popuna), pa još jednom,
// a onda iza iduci. Uz drukčiju deltu ovo se ne zove, inače bi rupa koja
// stalno nastaje i odmah se popuni zadržala traženje na mjestu.
func (z zapamcenoTrazenje) nakonPune(iduci *string, popuna []string, suzeno bool) zapamcenoTrazenje {
	dosad := make(map[string]bool, len(z.popunjeno)+len(popuna))
	maps.Copy(dosad, z.popunjeno)
	for _, k := range popuna {
		dosad[k] = true
	}
	pomak := suzeno || len(dosad) > len(z.popunjeno)
	if !pomak && z.ponovljeno {
		return zapamcenoTrazenje{iza: iduci}
	}
	return zapamcenoTrazenje{iza: z.iza, popunjeno: dosad, ponovljeno: !pomak}
}

// stiglaPopuna su traženi ključevi čiju je popunu druga strana poslala, i
// kad njezine verzije ovdje čekaju
func (r *razgovorSCvorom) stiglaPopuna() (kljucevi []string) {
	for k := range r.trazeno {
		if !r.valjanaPopuna(k).prazan() {
			kljucevi = append(kljucevi, k)
		}
	}
	return kljucevi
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
