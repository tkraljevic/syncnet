package sync

// Odakle kreće poruka rupa. U nju stane najviseTrazenih ključeva. Kad ih
// ovo računalo traži više, a uvijek bi kretalo od prvog, dovoljno je da
// druga strana prvih toliko ne može popuniti (nema te verzije ili kod ovog
// računala čekaju članstvo), pa ključevi iza njih ne bi bili zatraženi
// nikad. Zato sljedeće traženje od istog računala kreće iza zadnjeg
// traženog ključa, pa ukrug.
//
// Pamti se kao i početak delte (pocetak_delte.go): po javnom ključu druge
// strane, samo u memoriji. Na žici se ne vidi.
//
// Jedno ostaje. Popuna druge strane kruži po ključevima koje je u tom
// razgovoru dobila. Kad u više poruka rupa ima verzija koje čekaju, a svaka
// sama puni deltu, ta se dva kruga mogu mimoići, pa neki ključ ne dođe na
// red dok se one ne upišu.

import (
	"maps"
	"slices"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// zaPoruku su traženi rasponi koji stanu u jednu poruku rupa, od prvog
// ključa strogo iza pocetak, pa ukrug. Uz njih ide početak sljedeće poruke:
// zadnji ključ u ovoj, a prazan kad je stalo sve.
func zaPoruku(sve map[string]raspon, pocetak string) (trazeno map[string]raspon, iduci string) {
	if len(sve) <= najviseTrazenih {
		return sve, ""
	}
	kljucevi := ledger.Ukrug(slices.Sorted(maps.Keys(sve)), pocetak)[:najviseTrazenih]
	trazeno = make(map[string]raspon, najviseTrazenih)
	for _, k := range kljucevi {
		trazeno[k] = sve[k]
	}
	return trazeno, kljucevi[najviseTrazenih-1]
}

// pocetakTrazenja je ključ iza kojeg kreće traženje od druge strane
func (s *Service) pocetakTrazenja(kljuc string) string {
	v, _ := s.poceciTrazenja.Load(kljuc)
	p, _ := v.(string) // spremaju se samo stringovi
	return p
}

// zapamtiTrazenje zapamti početak sljedećeg traženja. Bez oznake rupe/1
// druga strana nije ništa ni dobila, pa početak ostaje.
func (r *razgovorSCvorom) zapamtiTrazenje() {
	switch {
	case !r.rupe.dogovor:
	case r.iduceTrazenje == "":
		r.s.poceciTrazenja.Delete(r.odbijene.kljuc)
	default:
		r.s.poceciTrazenja.Store(r.odbijene.kljuc, r.iduceTrazenje)
	}
}
