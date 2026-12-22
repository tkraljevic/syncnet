package sync

// Krug razgovora s istim čvorom (razgovoriZaRedom) ide dalje odmah dok je
// razgovor pun ili skraćen. Kad primatelj sve poslano preskoči (npr.
// verzije s vremenom ispred njegova sata), granica mu se ne pomakne, pa bi
// sljedeći razgovor poslao isto, i tako do najviseKrugovaZaRedom. Zato se
// pamti otisak stanja obiju strana na početku razgovora: granice, granice
// odbijenih i tražene rupe. Kad je isti kao na početku prethodnog razgovora,
// prethodni nije ništa pomaknuo. Nakon dva takva zaredom krug staje. Otisak
// ne putuje i ništa ne mijenja na žici.
//
// Dva, a ne jedan, jer skraćena delta sljedeći put kreće iza zadnjeg
// poslanog ključa (pocetak_delte.go): kad jedna poruka nosi samo ono što kod
// druge strane čeka, sljedeća može nositi novo. Krug tako u jednoj razmjeni
// dostavi i velik zaostatak iza takvog ključa. Iznimka je kad uz to i popuna
// rupa sama puni poruku verzijama koje čekaju: tada zaredom idu dva
// razgovora bez napretka, pa krug stane prije kraja zaostatka. Sljedeća
// razmjena nastavi od zapamćenog početka, pa se ništa ne gubi, samo stiže
// sporije. Isto je kad je poruka rupa druge strane puna (zaOtisak): popuna
// sama tada ne produži krug.
//
// Početak delte namjerno nije u otisku. On se pomiče i kad druga strana
// ništa ne upiše, pa bi krug inače obišao sve ključeve i svaka razmjena
// slala sve što ondje čeka. Ovako razmjena bez napretka ima najviše tri
// razgovora, a sljedeća nastavi od zapamćenog početka. Što je pomaknuo treći
// od njih, više se ne vidi, pa krug tada stane i ako je baš on nešto donio.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// stanjeRazgovora je ono od čega ovisi što razgovor pošalje i primi
type stanjeRazgovora struct {
	Moja            map[string]string `json:"moja"`
	Njihova         map[string]string `json:"njihova"`
	MojeOdbijene    map[string]string `json:"moje_odbijene"`
	NjihoveOdbijene map[string]string `json:"njihove_odbijene"`
	Trazim          map[string]raspon `json:"trazim"`
	Traze           map[string]raspon `json:"traze"`
}

// zaOtisak je ono što se o traženim rupama druge strane uspoređuje. Kad joj
// je poruka rupa puna, ona u svakom razgovoru traži druge ključeve
// (pocetak_trazenja.go), pa se iz njih ne vidi je li se išta pomaknulo i ne
// uspoređuju se. Popuna tada ne produži krug koji je počeo ovaj čvor;
// ostatak ide krugom druge strane, koja svoje rupe vidi sve, ili sljedećim
// razmjenama. Puna je i poruka s točno najviseTrazenih ključeva: ovaj čvor
// ne zna ima li ih još.
func (r *razgovorSCvorom) zaOtisak() map[string]raspon {
	if r.traziPunu {
		return nil
	}
	return r.njihovaTrazenja
}

// otisakStanja je otisak stanja obiju strana nakon granica; JSON slaže
// ključeve mapa redom, pa isto stanje daje isti otisak
func (r *razgovorSCvorom) otisakStanja() string {
	b, _ := json.Marshal(stanjeRazgovora{ // mape stringova i raspona uvijek se daju zapisati
		Moja: r.moja.Frontier, Njihova: r.theirs.Frontier,
		MojeOdbijene: r.odbijene.moje, NjihoveOdbijene: r.njihoveOdbijene,
		Trazim: r.svaTrazenja, Traze: r.zaOtisak(),
	})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// najviseBezNapretka je koliko razgovora zaredom smije ne pomaknuti ništa
// prije nego što krug stane
const najviseBezNapretka = 2

// napredakKruga je što krug razgovora s jednim čvorom pamti o napretku
type napredakKruga struct {
	otisak      string // stanje s početka zadnjeg razgovora
	bezNapretka int    // koliko razgovora zaredom nije pomaknulo ništa
}

// josVerzija javlja da je razgovor bio pun ili skraćen, a krug još nije
// ostao bez napretka (pomaklo)
func (s *Service) josVerzija(nodeID string, applied, sent int, n *napredakKruga) bool {
	skraceno := s.imaJos(nodeID)
	pomak := s.pomaklo(nodeID, n)
	return pomak && (skraceno || applied >= NajviseVerzijaPoRazmjeni || sent >= NajviseVerzijaPoRazmjeni)
}

// pomaklo usporedi otisak s početka zadnjeg razgovora s čvorom s otiskom
// prethodnog i zapamti novi. Javlja false kad najviseBezNapretka razgovora
// zaredom nije pomaknulo ništa. Bez otiska (razgovor nije stigao do granica)
// javlja da se pomaklo, kao i prije otiska.
func (s *Service) pomaklo(nodeID string, n *napredakKruga) bool {
	v, ok := s.otisci.LoadAndDelete(nodeID)
	novi, _ := v.(string) // spremaju se samo stringovi
	if !ok || novi == "" {
		return true
	}
	if novi == n.otisak {
		n.bezNapretka++
	} else {
		n.otisak, n.bezNapretka = novi, 0
	}
	return n.bezNapretka < najviseBezNapretka
}
