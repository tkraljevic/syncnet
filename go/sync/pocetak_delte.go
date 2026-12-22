package sync

// Odakle kreće delta. Ključevi granice idu redom bajtova, a poruka ima
// ogradu veličine (ogradiDeltu). Verzije koje kod druge strane čekaju
// članstvo ne pomiču joj granicu, pa bi uvijek isti početak mogao puniti
// svaku poruku, a ključevi iza njega ne bi došli na red. Zato nakon
// skraćene delte sljedeća kreće iza ključa zadnje poslane verzije, pa ukrug
// (ledger.Recorder.DeltaIza). Strogo iza: ključ koji sam puni poruku ne
// smije zaustaviti ostale.
//
// Kruže samo redovni ključevi. Popuna rupa (popunaZa) i ključevi pročitani
// preko neispravnih (prekoNeispravnih) i dalje idu na kraj, pa ne dođu na
// red dok verzije koje čekaju same pune poruku.
//
// Pamti se po javnom ključu druge strane, samo u memoriji. Ponovno
// pokretanje kreće od prvog ključa i ništa ne gubi: što nije poslano, ostaje
// iznad granice druge strane. Na žici se ne vidi.

import "github.com/tkraljevic/syncnet/go/ledger"

// iduciPocetak je ključ iza kojeg kreće sljedeća delta: ključ zadnje
// poslane verzije kad je delta skraćena, a inače prazan, od prvog ključa
func iduciPocetak(poslano []ledger.Version, skraceno bool) string {
	if !skraceno || len(poslano) == 0 {
		return ""
	}
	zadnja := poslano[len(poslano)-1]
	return ledger.FrontierKey(zadnja.NodeID, zadnja.Channel)
}

// pocetakDelte je zapamćeni početak za drugu stranu, prazan bez njega
func (s *Service) pocetakDelte(kljuc string) string {
	v, _ := s.poceci.Load(kljuc)
	pocetak, _ := v.(string) // spremaju se samo stringovi
	return pocetak
}

// zapamtiPocetak zapamti početak sljedeće delte za drugu stranu
func (s *Service) zapamtiPocetak(kljuc, pocetak string) {
	if pocetak == "" {
		s.poceci.Delete(kljuc)
		return
	}
	s.poceci.Store(kljuc, pocetak)
}
