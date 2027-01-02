package sync

// Upozorenja ploče kad se opoziv i članstvo istog računala ne slažu. Na
// računalu s ključem mreže:
//
//   - uz opoziv vrijedi i potvrda izdana ključem mreže, a administrator je
//     ovdje nije potvrdio (vrijediNakonOpoziva);
//   - administrator je ovdje računalo ponovno primio ili mu dao ovlast, a
//     drugo računalo s ključem mreže, dok za to nije znalo, opozvalo je svoju
//     obnovu izdanu poslije toga, pa je opoziv pokrio i primanje
//     (pokrivenoPrimanje). Takav opoziv nosi trenutak obnove i ne da se
//     razlikovati od drugih prije nego što stigne, pa program pristup ne vraća
//     sam, nego kaže da računalo treba primiti ponovno.
//
// Na računalu bez ključa mreže koje je člana opozvalo kao primatelj: član je i
// dalje u mreži, jer mu je članstvo u međuvremenu izdao ključ mreže, a takvo
// primatelj ne opoziva (upozorenjaOpozvanihOvdje).

import (
	"context"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// trajanjeObavijesti je koliko najdulje stoji upozorenje koje ne traži da se
// išta napravi
const trajanjeObavijesti = 30 * 24 * time.Hour

// prviOpozivObnove: program svoje obnove opoziva tek od tog dana, pa je svaki
// raniji opoziv zadao administrator. Bez toga bi se s programovima miješali
// stariji opozivi, koji nose trenutak članstva.
var prviOpozivObnove = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// upozorenjaVrste su upozorenja za vrstu potvrde
type upozorenjaVrste struct {
	vrsta                string
	vrijedi, pokrivenaJe VrstaUpozorenja
}

// redUpozorenja: ovlast se javlja samo kad članstvo nije razlog
var redUpozorenja = []upozorenjaVrste{
	{OpozivClanstva, UpozorenjeClanNakonOpoziva, UpozorenjePrimanjeOpozvano},
	{OpozivOvlasti, UpozorenjeOvlastNakonOpoziva, UpozorenjeDanaOvlastOpozvana},
}

// upozorenjaNakonOpoziva su ta upozorenja, na računalu s ključem mreže. Na
// sebe ovo računalo ne upozorava: samo sebe ne može ni opozvati ni potvrditi,
// to se radi na drugom računalu s ključem mreže, koje ima isto upozorenje.
func (s *Service) upozorenjaNakonOpoziva(ctx context.Context) []Upozorenje {
	mreza := s.kljucMrezeOvdje()
	if mreza == nil {
		return nil
	}
	stanja, err := s.ucitajStanja(ctx, mreza.Public, nil)
	if err != nil {
		return nil // javlja upozorenjeClanstavaNecitljivih
	}
	imena := map[VrstaUpozorenja][]string{}
	for _, k := range slices.DeleteFunc(stanja.kljucevi(), func(k string) bool { return k == s.node.PublicKey() }) {
		vrsta, id := stanja.upozorenjeKljuca(mreza.Public, k)
		imena[vrsta] = append(imena[vrsta], id)
	}
	var out []Upozorenje
	for _, v := range redUpozorenja {
		out = append(out, s.upozorenjeImena(ctx, v.vrijedi, imena[v.vrijedi])...)
		out = append(out, s.upozorenjeImena(ctx, v.pokrivenaJe, imena[v.pokrivenaJe])...)
	}
	return out
}

// upozorenjeKljuca je prvo upozorenje za taj ključ i ime njegova računala.
// Bez upozorenja oboje je prazno.
func (sp stanjaPotvrda) upozorenjeKljuca(mreza ed25519.PublicKey, kljuc string) (VrstaUpozorenja, string) {
	for _, v := range redUpozorenja {
		st := sp.za(v.vrsta, kljuc)
		if id := st.vrijediNakonOpoziva(mreza); id != "" {
			return v.vrijedi, id
		}
		if id := st.pokrivenoPrimanje(); id != "" {
			return v.pokrivenaJe, id
		}
	}
	return "", ""
}

// pokrivenoPrimanje je ime računala koje je administrator ovdje svjesno primio,
// a ne vrijedi mu više ništa samo zato što je drugo računalo u zadnjih
// trajanjeObavijesti opozvalo svoju obnovu; inače prazno. Čim netko to
// računalo ponovno primi ili ga svjesno opozove, više se ne javlja.
func (st *stanjePotvrda) pokrivenoPrimanje() (cvor string) {
	sada := time.Now()
	bez := st.bezOpozivaObnova(sada.Add(-trajanjeObavijesti))
	if !st.primljenoOvdje(bez) {
		return ""
	}
	for _, p := range st.potvrde {
		if !p.traje(sada) || p.opozvana(bez) {
			continue
		}
		if !p.opozvana(st.opozivi) {
			return ""
		}
		cvor = p.cvor
	}
	return cvor
}

// bezOpozivaObnova su opozivi bez onih koje je program od trenutka od nadalje
// napisao za svoju obnovu
func (st *stanjePotvrda) bezOpozivaObnova(od time.Time) []Opoziv {
	return slices.DeleteFunc(slices.Clone(st.opozivi), func(op Opoziv) bool { return st.programom[op.Oznaka()] && op.OpozvanoAt.After(od) })
}

// oznaciOpoziveObnova u svakom stanju zapamti koje opozive nije zadao
// administrator, nego ih je program napisao za svoju obnovu (opozivObnove).
// Ovlast se opoziva i uz obnovu članstva, s njezinim trenutkom.
func (sp stanjaPotvrda) oznaciOpoziveObnova(mreza ed25519.PublicKey) {
	for _, kljuc := range sp.kljucevi() {
		clanstvo, ovlast := sp.za(OpozivClanstva, kljuc), sp.za(OpozivOvlasti, kljuc)
		clanstvo.oznaciOpoziveObnova(mreza, clanstvo.potvrde)
		ovlast.oznaciOpoziveObnova(mreza, slices.Concat(clanstvo.potvrde, ovlast.potvrde))
	}
}

func (st *stanjePotvrda) oznaciOpoziveObnova(mreza ed25519.PublicKey, izdane []izdanaPotvrda) {
	st.programom = map[string]bool{}
	for _, op := range st.opozivi {
		st.programom[op.Oznaka()] = opozivObnove(mreza, op, izdane)
	}
}

// opozivObnove: opoziv je program na računalu s ključem mreže sam napisao za
// svoju obnovu (zapisiOpoziveObnove). Takav nosi trenutak neke od izdanih
// potvrda ključem mreže, a potpisan je poslije nje. Opoziv koji zada
// administrator nosi trenutak u kojem je potpisan ili kasniji. Kad obnova ovdje
// nije poznata, opoziv se vodi kao administratorov: tada se računalo ili
// opozove ili se na njega upozori.
func opozivObnove(mreza ed25519.PublicKey, op Opoziv, izdane []izdanaPotvrda) bool {
	return op.Potpisnik == syncnet.PublicKeyString(mreza) && op.OpozvanoAt.After(op.IssuedAt) && !op.OpozvanoAt.Before(prviOpozivObnove) &&
		slices.ContainsFunc(izdane, func(p izdanaPotvrda) bool { return p.mrezna && p.izdano.Unix() == op.IssuedAt.Unix() })
}

// upozorenjaOpozvanihOvdje je, na računalu bez ključa mreže, upozorenje o
// računalima koja je ono opozvalo u zadnjih trajanjeObavijesti, a još vrijede
// članstvom izdanim ključem mreže
func (s *Service) upozorenjaOpozvanihOvdje(ctx context.Context) []Upozorenje {
	n := s.NetworkInfo()
	if n == nil || n.DrziKljuc {
		return nil
	}
	mreza, _ := syncnet.ParsePublicKey(n.PublicKey) // ključ vlastite mreže, pa se da pročitati
	stanja, err := s.ucitajStanja(ctx, mreza, nil)
	if err != nil {
		return nil // javlja upozorenjeClanstavaNecitljivih
	}
	od, moj := time.Now().Add(-trajanjeObavijesti), s.node.key.Public().(ed25519.PublicKey)
	var imena []string
	for _, k := range stanja.kljucevi() {
		st := stanja.za(OpozivClanstva, k)
		if id := st.vrijediKljucemMreze(); id != "" && st.opozvaoOd(moj, od) {
			imena = append(imena, id)
		}
	}
	return s.upozorenjeImena(ctx, UpozorenjeOpozvaniOstao, imena)
}

// opozvaoOd: ključ kljuc je nakon trenutka od potpisao opoziv
func (st *stanjePotvrda) opozvaoOd(kljuc ed25519.PublicKey, od time.Time) bool {
	return slices.ContainsFunc(st.opozivi, func(op Opoziv) bool { return op.OpozvanoAt.After(od) && op.Potpisao(kljuc) })
}
