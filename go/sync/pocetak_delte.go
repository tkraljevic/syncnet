package sync

// Odakle kreće delta. Ključevi granice idu redom bajtova, a poruka ima
// ogradu veličine (ogradiDeltu). Verzije koje kod druge strane čekaju
// članstvo ne pomiču joj granicu, pa bi uvijek isti početak mogao puniti
// svaku poruku, a ključevi iza njega ne bi došli na red. Zato nakon
// skraćene delte sljedeća kreće iza ključa zadnje poslane verzije, pa ukrug
// (ledger.Recorder.DeltaIza). Strogo iza: ključ koji sam puni poruku ne
// smije zaustaviti ostale.
//
// Popuna rupa (popunaZa) kruži zasebno. Inače ide iza redovnih ključeva, pa
// kad je delta skraćena prije njezina kraja, sljedeća počinje popunom, a ona
// nakon nje opet redovnim ključevima. Ni verzije koje čekaju u redovnom
// dijelu ni one u popuni tako ne mogu zadržati drugi dio. Na kraj i dalje
// idu ključevi pročitani preko neispravnih (prekoNeispravnih): oni ne dođu
// na red dok verzije koje čekaju same pune poruku.
//
// Pamti se po javnom ključu druge strane, samo u memoriji. Ponovno
// pokretanje kreće od prvog ključa i ništa ne gubi: što nije poslano, ostaje
// iznad granice druge strane ili u njezinoj rupi. Na žici se ne vidi.

import "github.com/tkraljevic/syncnet/go/ledger"

// pocetciDelte je odakle kreće sljedeća delta za jedno računalo; nulta
// vrijednost je red od prvog ključa, s popunom na kraju. Ključ kojeg nema je
// nil, a ne prazan niz: prazan je ključ autora bez imena u praznom kanalu.
type pocetciDelte struct {
	redovni    *string // ključ iza kojeg kreće redovni dio; nil od prvog
	popuna     *string // ključ iza kojeg kreće popuna; nil od prvog
	popunaPrva bool    // popuna ide ispred redovnog dijela
}

// iduciPocetak je ključ iza kojeg kreće sljedeća delta bez popune: ključ
// zadnje poslane verzije kad je delta skraćena, a inače nil, od prvog ključa
func iduciPocetak(poslano []ledger.Version, skraceno bool) *string {
	if !skraceno || len(poslano) == 0 {
		return nil
	}
	return new(kljucVerzije(poslano[len(poslano)-1]))
}

func kljucVerzije(v ledger.Version) string { return ledger.FrontierKey(v.NodeID, v.Channel) }

// iduci su počeci sljedeće delte nakon ove. Dio u kojem je rez nastavlja iza
// svojeg zadnjeg poslanog ključa, a dio do kojeg rez nije pustio zadrži svoj
// početak. Prvi dio kreće opet od prvog ključa kad je iza njega poslano i
// nešto iz drugoga.
func (p pocetciDelte) iduci(plan popunaDelte, poslano []ledger.Version, skraceno bool) pocetciDelte {
	if !skraceno {
		return pocetciDelte{}
	}
	var popuna, redovno []ledger.Version
	for _, v := range poslano {
		if plan.jePopuna(v) {
			popuna = append(popuna, v)
		} else {
			redovno = append(redovno, v)
		}
	}
	prvi, drugi := &p.redovni, &p.popuna
	prviDio, drugiDio := redovno, popuna
	if p.popunaPrva {
		prvi, drugi, prviDio, drugiDio = drugi, prvi, drugiDio, prviDio
	}
	if len(drugiDio) > 0 { // prvi dio je otišao cijeli
		*prvi, *drugi = nil, iduciPocetak(drugiDio, true)
	} else {
		*prvi = iduciPocetak(prviDio, true)
	}
	p.popunaPrva = !p.popunaPrva && plan.ima()
	return p
}

// pocetakDelte su zapamćeni počeci za drugu stranu, nulti bez njih
func (s *Service) pocetakDelte(kljuc string) pocetciDelte {
	v, _ := s.poceci.Load(kljuc)
	p, _ := v.(pocetciDelte) // spremaju se samo pocetciDelte
	return p
}

// zapamtiPocetak zapamti početke sljedeće delte za drugu stranu
func (s *Service) zapamtiPocetak(kljuc string, p pocetciDelte) {
	if p == (pocetciDelte{}) {
		s.poceci.Delete(kljuc)
		return
	}
	s.poceci.Store(kljuc, p)
}
