package sync

// Svaka strana uz granicu kaže koliko je sati na njezinu satu (polje
// "sat"), pa druga zna koliko se dva sata razlikuju. To služi samo
// upozorenju na ploči razmjene (upozorenjaSata), koje tada vide oba
// računala. Ništa što se prima, šalje ili redom upisuje ne ovisi o tom polju.
// Pamti se samo u memoriji, do sljedećeg razgovora ili satOdstupaDo.

import (
	"strconv"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// najveciSat je zadnja milisekunda godine 9999; veće vrijeme nije moguće
const najveciSat = 253402300799999

// satPosiljatelja je sat računala u Unix milisekundama; 0 znači da vrijeme
// nije javljeno
type satPosiljatelja int64

// satIz je vrijeme t za slanje, ili 0 kad ga polje ne može nositi
func satIz(t time.Time) satPosiljatelja {
	return moguciSat(t.UnixMilli())
}

func moguciSat(ms int64) satPosiljatelja {
	if ms <= 0 || ms > najveciSat {
		return 0
	}
	return satPosiljatelja(ms)
}

// UnmarshalJSON čita polje. Vrijednost koja nije moguće vrijeme je kao da
// polja nema: zbog polja koje služi samo prikazu razgovor ne smije pasti.
func (m *satPosiljatelja) UnmarshalJSON(b []byte) error {
	ms, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		ms = 0
	}
	*m = moguciSat(ms)
	return nil
}

// razlikaSata je koliko je sat ovog računala ispred sata drugoga; manje od
// nule znači iza
type razlikaSata struct {
	ispred  time.Duration
	poznata bool
}

// razlikaOd je razlika sata ovog računala (sada) i sata koji je druga strana
// upravo javila
func razlikaOd(sada time.Time, njihov satPosiljatelja) razlikaSata {
	if njihov == 0 {
		return razlikaSata{}
	}
	return razlikaSata{ispred: sada.Sub(time.UnixMilli(int64(njihov))), poznata: true}
}

// mojSat je vrijeme koje ovo računalo javlja uz granicu i s kojim uspoređuje
// tuđe: sat računala, a ne ledger.Sada, koji ne ide unatrag
func (s *Service) mojSat() time.Time {
	if s.satGranice != nil {
		return s.satGranice()
	}
	return time.Now()
}

// zapamtiSat pamti razliku satova iz razgovora s računalom; kad je granica
// stigla bez vremena, prijašnju zaboravi
func (s *Service) zapamtiSat(racunalo string, o syncOutcome) {
	if o.sat.poznata || granicaStigla(o) {
		s.satiDrugih.zapamtiRazliku(racunalo, o.sat, time.Now())
	}
}

// izmjerenaRazlika je razlika satova i kad je izmjerena
type izmjerenaRazlika struct {
	razlikaSata
	kad time.Time
}

// zapamtiRazliku zamijeni razliku sata s računalom; nepoznata je obriše.
// Stare usput izbaci.
func (z *satiDrugih) zapamtiRazliku(racunalo string, r razlikaSata, sada time.Time) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.razlike == nil {
		z.razlike = map[string]izmjerenaRazlika{}
	}
	for ime, m := range z.razlike {
		if sada.Sub(m.kad) > satOdstupaDo {
			delete(z.razlike, ime)
		}
	}
	delete(z.razlike, racunalo)
	if r.poznata {
		z.razlike[racunalo] = izmjerenaRazlika{r, sada}
	}
}

// razlikuju su računala čiji se sat u zadnjih satOdstupaDo razlikovao od
// ovoga za više od ledger.NajviseUnaprijed: toliko prijem verzija podnosi
func (z *satiDrugih) razlikuju(sada time.Time) map[string]time.Duration {
	z.mu.Lock()
	defer z.mu.Unlock()
	out := map[string]time.Duration{}
	for ime, m := range z.razlike {
		if sada.Sub(m.kad) <= satOdstupaDo && m.ispred.Abs() > ledger.NajviseUnaprijed {
			out[ime] = m.ispred
		}
	}
	return out
}
