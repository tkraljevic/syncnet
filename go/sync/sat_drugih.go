package sync

// Verzija s vremenom ispred sata ovog računala (ledger.ErrIzBuducnosti,
// ledger.ErrVlastitaUnaprijed) nije pokvarena: pošiljatelj je šalje svakim
// razgovorom dok joj vrijeme ne dođe, i tada se upiše. Uz sat koji kasni ili
// žuri takvih stiže mnogo, pa se ne pamte jedna po jedna (preskocene), nego
// se u dnevnik piše jedan redak po autoru i poruci. Autor čije verzije
// stižu iz budućnosti pamti se kratko, samo u memoriji, da ploča javi da
// sat jednog od dva računala odstupa: podaci s tog računala inače kasne bez
// ikakvog znaka.

import (
	"errors"
	"log"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// najviseSatiDrugih ograđuje koliko se autora pamti: ime autora piše druga
// strana
const najviseSatiDrugih = 32

// satOdstupaDo je koliko dugo ploča javlja da sat odstupa nakon zadnje
// verzije koja je stigla iz budućnosti: tri kruga automatske razmjene
const satOdstupaDo = 15 * time.Minute

// kasni javlja da je verzija preskočena samo zbog vremena u oznaci
func kasni(zasto error) bool {
	return errors.Is(zasto, ledger.ErrIzBuducnosti) || errors.Is(zasto, ledger.ErrVlastitaUnaprijed)
}

// kasneVerzije su, po autoru, verzije iz jedne poruke preskočene zbog
// vremena: prva od njih, razlog, koliko ih je i ide li autoru sat naprijed
type kasneVerzije map[string]kasnaVerzija

type kasnaVerzija struct {
	prva  ledger.Version
	zasto error
	broj  int
	sat   bool
}

// dodaj broji verziju njezinu autoru i pamti ide li mu sat naprijed
// (satIdeNaprijed)
func (k *kasneVerzije) dodaj(v ledger.Version, zasto error) {
	if *k == nil {
		*k = kasneVerzije{}
	}
	z := (*k)[v.NodeID]
	if z.broj == 0 {
		z.prva, z.zasto = v, zasto
	}
	z.broj++
	z.sat = z.sat || errors.Is(zasto, ledger.ErrIzBuducnosti) && satIdeNaprijed(v, ledger.Sada())
	(*k)[v.NodeID] = z
}

// tikIzaPrethodne je koliko oznaka smije biti iza prethodne verzije zapisa,
// a da je očito od nje dobila vrijeme
const tikIzaPrethodne = 5 * time.Millisecond

// satIdeNaprijed javlja da autoru verzije iz budućnosti sat odstupa: vrijeme
// nastanka mu je ispred ovog sata, ili je oznaka dalje od dva
// NajviseUnaprijed. Ovo drugo znači da mu je sat bio naprijed, a program
// nakon ispravka nije ponovno pokrenut. Autoru je sat ipak točan kad je
// verzija ispred samo zato što stoji iza prethodne verzije istog zapisa.
func satIdeNaprijed(v ledger.Version, sada time.Time) bool {
	if v.CreatedAt.After(sada.Add(ledger.NajviseUnaprijed)) {
		return true
	}
	oznaka, _ := ledger.VrijemeOznake(v.VersionID)
	prethodna, ima := ledger.VrijemeOznake(v.Supersedes)
	izaPrethodne := ima && oznaka.Sub(prethodna) <= tikIzaPrethodne
	return oznaka.After(sada.Add(2*ledger.NajviseUnaprijed)) && !izaPrethodne
}

// zabiljeziKasne zapiše u dnevnik jedan redak po autoru i zapamti autora
// kojem sat ide naprijed
func (s *Service) zabiljeziKasne(put string, kasne kasneVerzije) {
	sada := time.Now()
	for autor, z := range kasne {
		log.Printf("%s: primljena verzija %.80q autora %.80q %v i ne upisuje se; takvih u poruci %d, a upisat će se kad im vrijeme dođe",
			put, z.prva.VersionID, autor, z.zasto, z.broj)
		if z.sat {
			s.satiDrugih.zapamti(autor, sada)
		}
	}
}

// satiDrugih su autori čije su verzije stigle s vremenom predaleko ispred
// sata ovog računala, uz vrijeme kad je stigla zadnja, i razlike satova iz
// razgovora (sat_razgovora.go), po računalu
type satiDrugih struct {
	mu      sync.Mutex
	kad     map[string]time.Time
	razlike map[string]izmjerenaRazlika
}

// zapamti zabilježi autora; stare zapise usput izbaci, a novog autora ne
// dodaje kad ih je već najviseSatiDrugih
func (z *satiDrugih) zapamti(autor string, sada time.Time) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.kad == nil {
		z.kad = map[string]time.Time{}
	}
	for a, t := range z.kad {
		if sada.Sub(t) > satOdstupaDo {
			delete(z.kad, a)
		}
	}
	if _, ima := z.kad[autor]; ima || len(z.kad) < najviseSatiDrugih {
		z.kad[autor] = sada
	}
}

// nedavno su autori, poredani, čija je verzija iz budućnosti stigla u
// zadnjih satOdstupaDo
func (z *satiDrugih) nedavno(sada time.Time) []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	var out []string
	for a, t := range z.kad {
		if sada.Sub(t) <= satOdstupaDo {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// upozorenjaSata su upozorenja za ploču razmjene, najviše jedno po poznatom
// računalu. Kad se dva sata razlikuju, piše za koliko (sat_razgovora.go).
// Inače, i kad se sada slažu, javlja se računalo čije su verzije nedavno
// stigle s vremenom predaleko ispred sata ovog računala: sat mu je možda
// ispravljen, a program nije ponovno pokrenut. Autor kojeg ovo računalo ne
// poznaje ne ide na ploču, jer ime piše druga strana; on je samo u dnevniku.
func (s *Service) upozorenjaSata(st *Status, now time.Time) []Upozorenje {
	imena := map[string]string{}
	for _, p := range st.Peers {
		imena[p.NodeID] = label(p.Peer)
	}
	javi := map[string]Upozorenje{}
	for _, autor := range s.satiDrugih.nedavno(now) {
		javi[autor] = Upozorenje{Vrsta: UpozorenjeSatOdstupa}
	}
	for racunalo, ispred := range s.satiDrugih.razlikuju(now) {
		javi[racunalo] = Upozorenje{Vrsta: UpozorenjeSatRazlika, Razlika: ispred}
	}
	var out []Upozorenje
	for _, racunalo := range slices.Sorted(maps.Keys(javi)) {
		if ime, ok := imena[racunalo]; ok {
			u := javi[racunalo]
			u.Racunalo = ime
			out = append(out, u)
		}
	}
	return out
}
