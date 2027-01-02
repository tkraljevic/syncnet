package sync

// Upisi ovog računala koje drugo računalo neće zatražiti.
//
// Razmjena traži samo ono što je iza zadnje oznake autora koju druga strana
// ima (granica). Kad ona od ovog računala već ima zapis s vremenom znatno
// ispred sata po kojem ovo računalo sada piše, novi upis dobije raniju
// oznaku i ne zatraži ga, ni kad sat poslije bude točan. Pravilo razmjene se
// zbog toga ne mijenja, nego se na to upozori. Je li sat ovog računala iza ili
// je prije bio naprijed, iz granice se ne vidi.
//
// Pamti se samo u memoriji, po računalu, iz zadnjeg razgovora u kojem je
// granica stigla. Upozorenje nestane kad sat sustigne to vrijeme ili kad
// druga strana takvu granicu više ne pokaže.

import (
	"log"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// izaVlastite je koliko zadnja vlastita oznaka smije biti ispred sata, a da
// nova svejedno dođe iza nje (ledger, novaOznaka)
const izaVlastite = 2 * ledger.NajviseUnaprijed

// zadnjaOd je najkasnije vrijeme oznake autora u granici, po svim kanalima;
// nula kad ga u njoj nema
func zadnjaOd(autor string, granica map[string]string) time.Time {
	var zadnja time.Time
	for kljuc, oznaka := range granica {
		if cvor, _ := ledger.SplitFrontierKey(kljuc); cvor != autor {
			continue
		}
		if t, ok := ledger.VrijemeOznake(oznaka); ok && t.After(zadnja) {
			zadnja = t
		}
	}
	return zadnja
}

// zapamtiNase pamti dokle računalo ima zapise ovog računala, kad je to dalje
// od vremena po kojem se ovdje piše (sada), a inače ga zaboravi. Vraća true
// kad za to računalo prije nije bilo zapamćeno.
func (z *satiDrugih) zapamtiNase(racunalo string, do, sada time.Time) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	if !do.After(sada.Add(izaVlastite)) {
		delete(z.nase, racunalo)
		return false
	}
	if z.nase == nil {
		z.nase = map[string]time.Time{}
	}
	_, ima := z.nase[racunalo]
	z.nase[racunalo] = do
	return !ima
}

// naseIspred su računala koja imaju zapise ovog računala s vremenom ispred
// sada, s tim vremenom
func (z *satiDrugih) naseIspred(sada time.Time) map[string]time.Time {
	z.mu.Lock()
	defer z.mu.Unlock()
	out := map[string]time.Time{}
	for racunalo, do := range z.nase {
		if do.After(sada.Add(izaVlastite)) {
			out[racunalo] = do
		}
	}
	return out
}

// zapamtiNaseKod pamti granicu iz razgovora s računalom (zapamtiNase) i
// prvi put to zapiše u dnevnik, da trag ostane i kad upozorenje nestane
func (s *Service) zapamtiNaseKod(racunalo string, do time.Time) {
	sada := s.satUpisa()
	if s.satiDrugih.zapamtiNase(racunalo, do, sada) {
		log.Printf("razmjena: računalo %s ima zapise ovog računala s vremenom do %s, a ovdje se sada piše s vremenom %s; što se ovdje upiše prije onog vremena, ono neće zatražiti",
			racunalo, do.Local().Format(time.DateTime), sada.Local().Format(time.DateTime))
	}
}

// satUpisa je vrijeme po kojem ovo računalo sada piše: vrijeme knjige, koje
// ne ide unatrag dok program radi
func (s *Service) satUpisa() time.Time {
	if s.satGranice != nil {
		return s.satGranice()
	}
	return ledger.Sada()
}

// upozorenjeNasihIspred je jedno upozorenje za sva takva poznata računala:
// Imena (najviše najviseImena) od njih Broj, i najkasnije vrijeme Do
func (s *Service) upozorenjeNasihIspred(st *Status, sada time.Time) []Upozorenje {
	ispred := s.satiDrugih.naseIspred(sada)
	u := Upozorenje{Vrsta: UpozorenjeUpisiNeStizu}
	for _, p := range st.Peers {
		do, ima := ispred[p.NodeID]
		if !ima {
			continue
		}
		if u.Broj++; u.Broj <= najviseImena {
			u.Imena = append(u.Imena, label(p.Peer))
		}
		if do.After(u.Do) {
			u.Do = do
		}
	}
	if u.Broj == 0 {
		return nil
	}
	return []Upozorenje{u}
}
