package sync

// Slučajni redoslijedi primanja, obnova, opoziva i razmjena na četiri
// računala, od kojih dva drže ključ mreže. Sjeme je stalno, pa su redoslijedi
// uvijek isti. Kad sve razmijene:
//
//   - opozvano računalo koje poslije nije svjesno primljeno ne ulazi nigdje,
//     osim kad su ga nakon opoziva obnovila oba računala s ključem mreže: tada
//     oba upozoravaju;
//   - računalo svjesno primljeno poslije zadnjeg opoziva ulazi dok mu članstvo
//     traje, osim kad je opoziv tuđe obnove pokrio i to primanje: tada
//     računalo koje ga je primilo upozorava da ga treba primiti ponovno;
//   - dok opozvano računalo ulazi, upozorava svako računalo s ključem mreže na
//     kojem administrator zadnji opoziv nije potvrdio gumbom Obnovi.
//
// U svakoj drugoj povijesti satovi kasne ili idu naprijed do 40 dana, i
// namještaju se. Tada se ne zna tko je što prije izdao, pa vrijedi samo zadnji
// uvjet: opozvano računalo nikad ne ulazi bez upozorenja.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// brojPovijesti je koliko se redoslijeda proba
const brojPovijesti = 400

// kriviSat je za koliko najviše dana sat računala kasni ili ide naprijed
const kriviSat = 40

// slucajnaPovijest je jedan redoslijed za jedno izmišljeno računalo. Primanja,
// obnove i opozivi nose zadane trenutke iz prošlosti, a razmjene teku sada.
type slucajnaPovijest struct {
	t       *testing.T
	r       *rand.Rand
	kljucni []*Service // drže ključ mreže
	sva     []*Service
	priv    ed25519.PrivateKey
	id      string
	kljuc   ed25519.PublicKey
	kad     time.Time
	tijek   []string

	kriviSatovi bool
	pomak       map[*Service]time.Duration // za koliko sat tog računala ide naprijed
	stranica    map[*Service][]string      // oznake opoziva na zadnjoj otvorenoj stranici
	odbijeno    int                        // koliko je puta gumb sa stare stranice odbijen

	opozvano  string               // oznaka zadnjeg opoziva
	svjesno   *Service             // tko ga je zadnji svjesno primio poslije tog opoziva
	primljeno time.Time            // kad prvi put poslije tog opoziva
	obnovili  map[*Service]bool    // tko ga je obnovio poslije tog opoziva
	neznajuci bool                 // obnovljeno je i poslije tog primanja, na računalu koje za njega nije znalo
	potvrdio  map[*Service]bool    // gdje je administrator potvrdio da ostaje
	izdana    []syncnet.Membership // sve što je izdano
}

func (sp *slucajnaPovijest) zapisi(oblik string, args ...any) {
	sp.tijek = append(sp.tijek, sp.kad.Format("2006-01-02 15:04 ")+fmt.Sprintf(oblik, args...))
}

func (sp *slucajnaPovijest) mora(err error) {
	sp.t.Helper()
	if err != nil {
		sp.t.Fatalf("%v\n%s", err, strings.Join(sp.tijek, "\n"))
	}
}

// pokvariSatove: satovi računala s ključem mreže ne idu točno, pa ni opoziv koji
// program napiše za svoju obnovu ne nosi pravi trenutak
func (sp *slucajnaPovijest) pokvariSatove() {
	sp.kriviSatovi, sp.kad = true, sp.kad.Add(-2*kriviSat*24*time.Hour)
	for _, s := range sp.kljucni {
		sp.namjestiSat(s)
		s.satOpoziva = func() time.Time { return sp.sat(s) }
	}
}

// sat je koliko je sati na računalu s
func (sp *slucajnaPovijest) sat(s *Service) time.Time { return sp.kad.Add(sp.pomak[s]) }

// namjestiSat promijeni za koliko sat računala s kasni ili ide naprijed
func (sp *slucajnaPovijest) namjestiSat(s *Service) {
	sp.pomak[s] = time.Duration(sp.r.IntN(2*kriviSat*24*60)-kriviSat*24*60) * time.Minute
	sp.zapisi("%s: sat je pomaknut za %v", s.node.ID, sp.pomak[s])
}

// novo je članstvo koje s izda sada, kao izdajClanstvo
func (sp *slucajnaPovijest) novo(s *Service) syncnet.Membership {
	od, err := s.nakonOpoziva(ctxRub, OpozivClanstva, syncnet.PublicKeyString(sp.kljuc), sp.sat(s), sp.priv.Public().(ed25519.PublicKey))
	sp.mora(err)
	m := potpisanoClanstvo(sp.t, sp.priv, sp.id, sp.kljuc, od, od.Add(MembershipValidity))
	sp.izdana = append(sp.izdana, m)
	return m
}

// vrijediTada je zadnje članstvo koje je na s vrijedilo u tom trenutku
func (sp *slucajnaPovijest) vrijediTada(s *Service) *syncnet.Membership {
	p, err := s.ucitajClanstva(ctxRub)
	sp.mora(err)
	for _, m := range slices.Backward(p.sva) {
		if m.DeviceID == sp.id && sp.sat(s).Before(m.ExpiresAt.Add(PricuvniRok)) && s.opozivClanstva(ctxRub, p.mreza, m) == nil {
			return &m
		}
	}
	return nil
}

func (sp *slucajnaPovijest) svjesnoPrimio(s *Service) {
	if sp.svjesno == nil {
		sp.primljeno, sp.neznajuci = sp.kad, false
	}
	sp.svjesno = s
}

// primi: administrator na s prima računalo u mrežu
func (sp *slucajnaPovijest) primi(s *Service) {
	m := sp.novo(s)
	sp.zapisi("%s prima", s.node.ID)
	sp.mora(s.saveMembership(ctxRub, m))
	s.zapamtiPotvrdu(ctxRub, m.Signature)
	sp.svjesnoPrimio(s)
}

// obnovi: s obnovi članstvo na zahtjev tog računala, ili, kad je gumb, na
// zahtjev administratora. Ne obnavlja ono što ondje ne vrijedi ni ono što je
// izdano isti dan, osim kad gumb potvrđuje računalo koje vrijedi uz opoziv.
// Administrator potvrđuje samo opozive koje je vidio na stranici.
func (sp *slucajnaPovijest) obnovi(s *Service, gumb bool) {
	m := sp.vrijediTada(s)
	if m == nil {
		return
	}
	najmanje := razmakObnove
	var opozivi []Opoziv
	if gumb {
		var ok bool
		if opozivi, ok = sp.klikniObnovi(s, m.DeviceKey); !ok {
			return
		}
		najmanje = s.najmanjeUzGumb(ctxRub, *m, opozivi)
	}
	zna, znaPrimanje := gumb && slices.Contains(sp.stranica[s], sp.opozvano), sp.znaPrimanje(s)
	sp.potvrdio[s] = sp.potvrdio[s] || zna
	if !sp.sat(s).Before(m.IssuedAt.Add(najmanje)) {
		sp.zapisi("%s obnavlja članstvo od %s, gumbom: %v", s.node.ID, m.IssuedAt.Format("2006-01-02 15:04"), gumb)
		novo := sp.novo(s)
		sp.mora(s.upisiObnovljeno(ctxRub, novo, *m))
		m = &novo
		switch {
		case zna:
			sp.svjesnoPrimio(s)
		case !znaPrimanje:
			sp.neznajuci = true
		}
		sp.obnovili[s] = true
	}
	if gumb {
		s.zapamtiPotvrdu(ctxRub, append(OznakeOpoziva(opozivi), m.Signature)...)
	}
}

// klikniObnovi: administrator na s klikne Obnovi, na svježoj stranici ili na
// onoj koju je otvorio prije. Vrati opozive koje time potvrđuje.
func (sp *slucajnaPovijest) klikniObnovi(s *Service, kljuc string) ([]Opoziv, bool) {
	if sp.r.IntN(2) == 0 {
		sp.otvoriStranicu(s)
	}
	opozivi, err := s.prikazaniOpozivi(ctxRub, kljuc, sp.stranica[s])
	if errors.Is(err, ErrNeprikazanOpoziv) {
		sp.zapisi("%s: gumb sa stare stranice odbijen", s.node.ID)
		sp.odbijeno++
		return nil, false
	}
	sp.mora(err)
	return opozivi, true
}

// otvoriStranicu zapamti koje je opozive tog računala stranica na s dosad
// pokazala administratoru
func (sp *slucajnaPovijest) otvoriStranicu(s *Service) {
	svi, err := s.NepotvrdjeniOpozivi(ctxRub)
	sp.mora(err)
	sp.stranica[s] = append(sp.stranica[s], OznakeOpoziva(svi[syncnet.PublicKeyString(sp.kljuc)])...)
}

// znaPrimanje: na s je stiglo članstvo kojim je računalo prvi put svjesno
// primljeno poslije zadnjeg opoziva; i kad takvog primanja nije bilo
func (sp *slucajnaPovijest) znaPrimanje(s *Service) bool {
	p, err := s.ucitajClanstva(ctxRub)
	sp.mora(err)
	return sp.svjesno == nil || slices.ContainsFunc(p.sva, func(m syncnet.Membership) bool {
		return m.DeviceID == sp.id && m.IssuedAt.Equal(sp.primljeno.UTC().Truncate(time.Second))
	})
}

// opozovi: administrator na s opozove računalo koje ondje vrijedi, kao
// zaOpozivClana. Stariji program potpisao bi ga i koju sekundu poslije, kad je
// upis čekao bazu.
func (sp *slucajnaPovijest) opozovi(s *Service) {
	m := sp.vrijediTada(s)
	if m == nil {
		return
	}
	op := opozivKljuca(sp.priv, sp.id, sp.kljuc, sp.sat(s).Add(time.Duration(sp.r.IntN(6))*time.Second))
	op.IssuedAt = trenuciOpozivaClanstva(sp.sat(s), []string{m.DeviceKey}, []syncnet.Membership{*m})[m.DeviceKey].UTC().Truncate(time.Second)
	op = op.Potpisi(sp.priv)
	sp.zapisi("%s opoziva do %s", s.node.ID, op.IssuedAt.Format("2006-01-02 15:04"))
	primiOpoziv(sp.t, s, op)
	if sp.vrijediTada(s) != nil {
		sp.mora(errors.New("računalo vrijedi i ondje gdje je upravo opozvano"))
	}
	sp.opozvano, sp.svjesno = op.Oznaka(), nil
	sp.obnovili, sp.potvrdio = map[*Service]bool{}, map[*Service]bool{}
}

// posalji: od s na u stigne sve što s zna o tom računalu, ili samo početak kad
// se veza prekine. Vrati koliko je u primio.
func (sp *slucajnaPovijest) posalji(s, u *Service, prekini bool) int {
	sp.t.Helper()
	v := sp.verzije(s)
	if prekini && len(v) > 0 {
		v = v[:sp.r.IntN(len(v))]
	}
	n, err := u.rec.Apply(ctxRub, v)
	sp.mora(err)
	if n > 0 {
		sp.zapisi("%s → %s, prekinuto: %v", s.node.ID, u.node.ID, prekini)
		sp.mora(ispitnabaza.PrimijeniMrezu(ctxRub, u.db, u.rec, v))
		u.nakonPrimljenih(ctxRub)
	}
	return n
}

// verzije su zapisi o tom računalu u knjizi s, redom nastanka
func (sp *slucajnaPovijest) verzije(s *Service) (out []ledger.Version) {
	rows, err := s.db.Query(`SELECT version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version
		FROM record_versions WHERE entity IN ('memberships', 'opozivi', 'ovlasti') AND payload LIKE ? ORDER BY version_id`, `%"`+sp.id+`"%`)
	sp.mora(err)
	defer rows.Close()
	for rows.Next() {
		var v ledger.Version
		var sadrzaj string
		sp.mora(rows.Scan(&v.VersionID, &v.Entity, &v.EntityID, &v.NodeID, &v.Supersedes, &v.Archived, &sadrzaj, &v.CreatedAt, &v.SchemaVersion))
		v.Payload = []byte(sadrzaj)
		out = append(out, v)
	}
	sp.mora(rows.Err())
	return out
}

// razmijeneSve: računala s ključem mreže razmjenjuju dok ima novoga, a onda to
// dobije i treće. Ono ništa ne izdaje, pa nema ništa što ona nemaju.
func (sp *slucajnaPovijest) razmijeneSve() {
	sp.t.Helper()
	sp.zapisi("razmijene sve")
	a, p, treci := sp.sva[0], sp.sva[1], sp.sva[2]
	for _, s := range sp.kljucni {
		s.nakonPrimljenih(ctxRub) // ide uz svaku razmjenu, i kad ništa ne stigne
	}
	for krug := 0; sp.posalji(a, p, false)+sp.posalji(p, a, false) > 0; krug++ {
		if krug == 10 {
			sp.mora(errors.New("razmjena se ne smiruje"))
		}
	}
	sp.posalji(a, treci, false)
}

func (sp *slucajnaPovijest) jedan(od []*Service) *Service { return od[sp.r.IntN(len(od))] }

// najkasnije je trenutak do kojeg povijest ide: jučer, a kad satovi idu
// naprijed, toliko prije da nijedan ne pokazuje budućnost
func (sp *slucajnaPovijest) najkasnije() time.Time {
	if sp.kriviSatovi {
		return odDanas(-kriviSat - 1)
	}
	return odDanas(-1)
}

// dalje pomakne vrijeme za sat do pet mjeseci, ali najdalje do najkasnije. Dva
// događaja nikad nisu u istoj sekundi, kao ni u programu (nakonOpoziva).
func (sp *slucajnaPovijest) dalje() {
	najvise := []int{1, 20, 150}[sp.r.IntN(3)]
	za := time.Duration(1+sp.r.IntN(24*najvise)) * time.Hour
	sp.kad = sp.kad.Add(max(time.Minute, min(za, sp.najkasnije().Sub(sp.kad)/2)))
}

// korak je jedan slučajni događaj, ili niz koji bi sam rijetko ispao
func (sp *slucajnaPovijest) korak() {
	if sp.kriviSatovi && sp.r.IntN(4) == 0 {
		sp.namjestiSat(sp.jedan(sp.kljucni))
	}
	if sp.r.IntN(4) == 0 {
		sp.otvoriStranicu(sp.jedan(sp.kljucni))
	}
	x, y := sp.sva[0], sp.sva[1]
	if sp.r.IntN(2) == 0 {
		x, y = y, x
	}
	switch n := sp.r.IntN(25); {
	case n < 3:
		sp.primi(x)
	case n < 9:
		sp.obnovi(x, false)
	case n < 11:
		sp.obnovi(x, true)
	case n < 14:
		sp.opozovi(x)
	case n < 22:
		s, u := sp.jedan(sp.sva), sp.jedan(sp.sva)
		if s != u {
			sp.posalji(s, u, n < 17)
		}
	case n == 22:
		sp.obnoveOba(x, y)
	default:
		sp.opozvanPaPrimljen(x, y, n == 23)
	}
}

// obnoveOba: x opozove, a y to ne zna i obnovi; kad ta obnova stigne na x,
// obnovi je i x, sam ili gumbom
func (sp *slucajnaPovijest) obnoveOba(x, y *Service) {
	sp.opozovi(x)
	sp.dalje()
	sp.obnovi(y, false)
	sp.posalji(y, x, false)
	sp.dalje()
	sp.obnovi(x, sp.r.IntN(2) == 0)
}

// opozvanPaPrimljen: x opozove i ponovno primi, a y to ne zna i obnovi. Poslije
// dozna samo za opoziv, ili za oboje, pa obnavlja i dalje.
func (sp *slucajnaPovijest) opozvanPaPrimljen(x, y *Service, samoOpoziv bool) {
	sp.opozovi(x)
	sp.posalji(x, sp.sva[2], false)
	sp.dalje()
	sp.primi(x)
	sp.dalje()
	sp.obnovi(y, false)
	if samoOpoziv {
		sp.posalji(sp.sva[2], y, false)
		return
	}
	sp.posalji(x, y, false)
	for range 3 {
		sp.dalje()
		sp.obnovi(y, false)
	}
}

// upozorava: s na ploči ima upozorenje te vrste o tom računalu
func (sp *slucajnaPovijest) upozorava(s *Service, vrsta VrstaUpozorenja) bool {
	return slices.ContainsFunc(s.upozorenjaNakonOpoziva(ctxRub), func(u Upozorenje) bool {
		return u.Vrsta == vrsta && slices.Contains(u.Imena, sp.id)
	})
}

// traje: nešto izdano od primanja nadalje i danas traje
func (sp *slucajnaPovijest) traje() bool {
	return slices.ContainsFunc(sp.izdana, func(m syncnet.Membership) bool {
		return !m.IssuedAt.Before(sp.primljeno.Truncate(time.Second)) && time.Now().Before(m.ExpiresAt.Add(PricuvniRok))
	})
}

// provjeri uvjete na kraju i vrati što se dogodilo
func (sp *slucajnaPovijest) provjeri() string {
	sp.t.Helper()
	ulazi := 0
	for _, s := range sp.sva {
		if id, err := s.oznakaDokazanog(ctxRub, sp.kljuc, nil); err == nil && id == sp.id {
			ulazi++
		}
	}
	padni := func(sto string) string {
		sp.t.Errorf("%s: %s, ulazi na %d od %d računala\n%s", sp.id, sto, ulazi, len(sp.sva), strings.Join(sp.tijek, "\n"))
		return "greška"
	}
	for _, s := range sp.kljucni {
		if ulazi > 0 && sp.opozvano != "" && !sp.potvrdio[s] && !sp.upozorava(s, UpozorenjeClanNakonOpoziva) {
			return padni("opozvano ulazi, a " + s.node.ID + " ne upozorava")
		}
	}
	nitkoNeUpozorava := func(vrsta VrstaUpozorenja) bool {
		return !slices.ContainsFunc(sp.kljucni, func(s *Service) bool { return sp.upozorava(s, vrsta) })
	}
	switch {
	case ulazi != 0 && ulazi != len(sp.sva):
		return padni("računala se ne slažu")
	case sp.kriviSatovi && ulazi == 0:
		return "krivi sat, ne ulazi"
	case sp.kriviSatovi:
		return "krivi sat, ulazi"
	case sp.svjesno == nil && ulazi == 0:
		return "opozvano ne ulazi"
	case sp.svjesno == nil && len(sp.obnovili) < len(sp.kljucni):
		return padni("opozvano je ostalo u mreži")
	case sp.svjesno == nil:
		return "obnovila ga oba"
	case !sp.traje():
		return "isteklo"
	case ulazi > 0:
		return "primljeno ulazi"
	case nitkoNeUpozorava(UpozorenjePrimanjeOpozvano):
		return padni("primljeno je ispalo bez upozorenja")
	case !sp.neznajuci:
		return padni("primljeno je ispalo, a svi su koji su ga obnovili znali za primanje")
	case !sp.upozorava(sp.svjesno, UpozorenjePrimanjeOpozvano):
		return padni("primljeno je ispalo, a ne upozorava računalo koje ga je primilo")
	}
	return "primljeno ispalo, uz upozorenje"
}

// pocisti obriše zapise o tom računalu, da iduća povijest počne ispočetka
func (sp *slucajnaPovijest) pocisti() {
	for _, s := range sp.sva {
		s.satOpoziva = nil
		for _, naredba := range []string{
			`DELETE FROM record_versions WHERE entity IN ('memberships', 'opozivi', 'ovlasti') AND payload LIKE '%"' || ? || '"%'`,
			`DELETE FROM memberships WHERE node_id = ?`,
			`DELETE FROM opozivi WHERE node_id = ?`,
			`DELETE FROM obnove_kljucem WHERE obnova LIKE '%"' || ? || '"%'`,
			`DELETE FROM svjesne_potvrde WHERE ? <> ''`,
		} {
			_, err := s.db.Exec(naredba, sp.id)
			sp.mora(err)
		}
	}
}

func TestSlucajniRedoslijediOpoziva(t *testing.T) {
	bezPrvogOpoziva(t)
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	sc := sKljucem(t)
	r := rand.New(rand.NewPCG(2027, 1))
	ishodi := map[string]int{}
	for i := range brojPovijesti {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		sp := &slucajnaPovijest{t: t, r: r, kljucni: []*Service{sc.a, sc.p}, sva: []*Service{sc.a, sc.p, sc.d},
			priv: sc.a.network.Private(), id: fmt.Sprintf("laptop-%d", i), kljuc: pub, kad: odDanas(-float64(30 + r.IntN(900))),
			obnovili: map[*Service]bool{}, potvrdio: map[*Service]bool{}, stranica: map[*Service][]string{}, pomak: map[*Service]time.Duration{}}
		if i%2 == 1 {
			sp.pokvariSatove()
		}
		sp.primi(sp.jedan(sp.kljucni))
		sp.razmijeneSve()
		for range 3 + r.IntN(10) {
			sp.dalje()
			sp.korak()
		}
		sp.razmijeneSve()
		ishodi[sp.provjeri()]++
		ishodi["gumb sa stare stranice odbijen"] += sp.odbijeno
		sp.pocisti()
	}
	t.Log(ishodi)
	for _, ishod := range []string{"opozvano ne ulazi", "obnovila ga oba", "primljeno ulazi", "primljeno ispalo, uz upozorenje",
		"krivi sat, ne ulazi", "krivi sat, ulazi", "gumb sa stare stranice odbijen"} {
		if ishodi[ishod] == 0 {
			t.Errorf("nijedna povijest nema: %s", ishod)
		}
	}
}
