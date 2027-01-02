package sync

// Obnova članstva ili ovlasti koju je računalo s ključem mreže izdalo prije
// nego što je do njega stigao opoziv. Obnova nosi kasniji trenutak, pa je
// opoziv sam ne pokriva.
//
// Računalo s ključem mreže zato ovdje, samo za sebe, pamti koje je članstvo
// i koju ovlast obnovilo (obnove_kljucem). Kad stigne opoziv obnovljenoga,
// opozove i svoju obnovu. Taj opoziv nosi trenutak obnove, ne „sada”, pa ne
// dira računalo koje je poslije toga ponovno primljeno, i opoziva i članstvo
// i ovlast. Ne piše ga kad uz obnovu vrijedi i nešto što ovo računalo nije
// obnovilo: to može biti novo primanje ključem mreže, na bilo kojem računalu.
// Obnova izdana dok je takvo primanje vrijedilo nastavak je tog primanja, pa je
// opoziv ne povlači ni kad mu rok prođe. Kad je administrator ovdje gumbom
// Obnovi potvrdio računalo i svaki njegov opoziv, ne povlači se ništa
// (makniPotvrdjene).
//
// Tada, i za obnove od prije nego što ih je program pamtio, samo upozori
// (upozorenja_opoziva.go). Upozorenje nestane kad se računalo opozove, ili
// kad administrator na ovom računalu gumbom Obnovi potvrdi da ga želi u mreži.
// Pamti se koje je opozive time potvrdio (svjesne_potvrde), a ne kad: sat nekog
// računala može kasniti ili ići naprijed, pa bi po trenutku i kasniji opoziv
// izgledao kao potvrđen.
//
// U potpisanim zapisima i porukama nema ničeg novog: novi opoziv je opoziv
// kao i svaki drugi, i razumije ga i stariji program.

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// izdanaPotvrda je članstvo ili ovlast, s onim što odlučuje je li opozvana
type izdanaPotvrda struct {
	vrsta, cvor, kljuc, potpis string
	izdano                     time.Time
	mrezna                     bool                // potpisao ju je ključ mreže
	kraj                       time.Time           // do kad traje, s pričuvom; nula: bez kraja
	pokrivenaOd                time.Time           // opoziv od tog trenutka nadalje je opoziva
	opozivatelji               []ed25519.PublicKey // čiji je opoziv opoziva
}

func potvrdaClanstva(mreza ed25519.PublicKey, m syncnet.Membership) izdanaPotvrda {
	return izdanaPotvrda{vrsta: OpozivClanstva, cvor: m.DeviceID, kljuc: m.DeviceKey, potpis: m.Signature, izdano: m.IssuedAt,
		mrezna: m.Primatelj == nil, kraj: m.ExpiresAt.Add(PricuvniRok),
		pokrivenaOd: pokrivenoOd(m), opozivatelji: opozivateljiClanstva(mreza, m)}
}

func potvrdaOvlasti(mreza ed25519.PublicKey, o syncnet.Ovlast) izdanaPotvrda {
	return izdanaPotvrda{vrsta: OpozivOvlasti, cvor: o.DeviceID, kljuc: o.DeviceKey, potpis: o.Signature, izdano: o.IssuedAt,
		mrezna: true, pokrivenaOd: o.IssuedAt, opozivatelji: []ed25519.PublicKey{mreza}}
}

func (p izdanaPotvrda) opozvana(opozivi []Opoziv) bool {
	return pokrivaju(opozivi, p.pokrivenaOd, p.opozivatelji...)
}

// traje javlja da potvrdi u trenutku kad rok nije prošao
func (p izdanaPotvrda) traje(kad time.Time) bool { return p.kraj.IsZero() || kad.Before(p.kraj) }

// obnovaKljucem je obnova koju je izdalo ovo računalo ključem mreže, i
// potvrda koju je obnovilo
type obnovaKljucem struct{ obnova, osnova izdanaPotvrda }

// stanjePotvrda su potvrde jedne vrste i ključa koje ovo računalo zna (i
// istekle i opozvane), opozivi tog ključa i obnove s ovog računala, redom
// izdavanja
type stanjePotvrda struct {
	potvrde   []izdanaPotvrda
	opozivi   []Opoziv
	obnove    []obnovaKljucem
	programom map[string]bool // oznake opoziva koje nije zadao administrator (oznaciOpoziveObnova)
	svjesno   map[string]bool // što je administrator ovdje potvrdio (svjesnePotvrde)
}

// obnovljenoIPovuceno su potpisi povučenih obnova s ovog računala: opozvano je
// ono što su obnovile, izravno ili preko ranije takve obnove, a kad su izdane
// nije vrijedilo ništa drugo (vrijediloDrugo)
func (st *stanjePotvrda) obnovljenoIPovuceno() map[string]bool {
	out := map[string]bool{}
	for _, o := range st.obnove {
		out[o.obnova.potpis] = (o.osnova.opozvana(st.opozivi) || out[o.osnova.potpis]) && !st.vrijediloDrugo(o.obnova, out)
	}
	return out
}

// vrijediloDrugo: kad je obnova izdana, računalo je imalo i drugu potvrdu,
// izdanu prije nje, koja ni danas nije opozvana ni povučena. Računalo je dakle
// nakon opoziva ponovno primljeno, pa je obnova nastavak tog primanja i ostaje
// i kad mu rok prođe, makar ovo računalo za njega tada nije znalo.
func (st *stanjePotvrda) vrijediloDrugo(obnova izdanaPotvrda, povucene map[string]bool) bool {
	return slices.ContainsFunc(st.potvrde, func(p izdanaPotvrda) bool {
		return !povucene[p.potpis] && p.izdano.Before(obnova.izdano) && p.traje(obnova.izdano) && !p.opozvana(st.opozivi)
	})
}

// zaOpoziv je zadnja obnova s ovog računala koju još treba opozvati. Nil kad
// takve nema, i kad za taj ključ vrijedi i nešto drugo.
func (st *stanjePotvrda) zaOpoziv() *izdanaPotvrda {
	povucene, sada := st.obnovljenoIPovuceno(), time.Now()
	var zadnja *izdanaPotvrda
	for _, p := range st.potvrde {
		if !p.traje(sada) || p.opozvana(st.opozivi) {
			continue
		}
		if !povucene[p.potpis] {
			return nil
		}
		if zadnja == nil || p.izdano.After(zadnja.izdano) {
			zadnja = &p
		}
	}
	return zadnja
}

// zadnjaNeopozvana je trenutak zadnje potvrde koja nije opozvana, ili od kad
// je on kasniji
func (st *stanjePotvrda) zadnjaNeopozvana(od time.Time) time.Time {
	for _, p := range st.potvrde {
		if p.izdano.After(od) && !p.opozvana(st.opozivi) {
			od = p.izdano
		}
	}
	return od
}

// nepotvrdjeni su opozivi koje je zadao administrator, a na ovom računalu ih
// još nije potvrdio, svaki jednom, zadnji potpisan prvi. Smio ih je potpisati
// ključ mreže ili primatelj neke od potvrda. Opoziv koji je program napisao za
// svoju obnovu samo provodi neki od njih.
func (st *stanjePotvrda) nepotvrdjeni(mreza ed25519.PublicKey) (out []Opoziv) {
	vidjeno := map[string]bool{}
	for _, op := range st.opozivi {
		oznaka := op.Oznaka()
		if !vidjeno[oznaka] && !st.programom[oznaka] && !st.svjesno[oznaka] && st.smioOpozvati(mreza, op) {
			out = append(out, op)
		}
		vidjeno[oznaka] = true
	}
	slices.SortStableFunc(out, func(a, b Opoziv) int { return b.OpozvanoAt.Compare(a.OpozvanoAt) })
	return out
}

func (st *stanjePotvrda) smioOpozvati(mreza ed25519.PublicKey, op Opoziv) bool {
	return op.Potpisao(mreza) || slices.ContainsFunc(st.potvrde, func(p izdanaPotvrda) bool { return op.Potpisao(p.opozivatelji...) })
}

// primljenoOvdje: neku od potvrda administrator je svjesno izdao ili potvrdio
// na ovom računalu, a ne pokriva je nijedan od tih opoziva
func (st *stanjePotvrda) primljenoOvdje(opozivi []Opoziv) bool {
	return slices.ContainsFunc(st.potvrde, func(p izdanaPotvrda) bool { return st.svjesno[p.potpis] && !p.opozvana(opozivi) })
}

// vrijediNakonOpoziva je ime računala kojem uz opoziv koji administrator ovdje
// nije potvrdio vrijedi i potvrda ključem mreže; inače prazno
func (st *stanjePotvrda) vrijediNakonOpoziva(mreza ed25519.PublicKey) string {
	if len(st.nepotvrdjeni(mreza)) == 0 {
		return ""
	}
	return st.vrijediKljucemMreze()
}

// vrijediKljucemMreze je ime računala kojem vrijedi potvrda izdana ključem
// mreže; prazno kad takve nema
func (st *stanjePotvrda) vrijediKljucemMreze() string {
	for _, p := range st.potvrde {
		if p.mrezna && p.traje(time.Now()) && !p.opozvana(st.opozivi) {
			return p.cvor
		}
	}
	return ""
}

// vrstaIKljuc je ključ stanja: vrsta potvrde i ključ računala
type vrstaIKljuc struct{ vrsta, kljuc string }

// stanjaPotvrda su stanja po vrsti i ključu
type stanjaPotvrda map[vrstaIKljuc]*stanjePotvrda

// za je stanje te vrste i ključa; kad ga nema, prazno
func (sp stanjaPotvrda) za(vrsta, kljuc string) *stanjePotvrda {
	k := vrstaIKljuc{vrsta, kljuc}
	if sp[k] == nil {
		sp[k] = &stanjePotvrda{}
	}
	return sp[k]
}

// kljucevi su ključevi računala iz stanja, poredani, svaki jednom
func (sp stanjaPotvrda) kljucevi() []string {
	kljucevi := map[string]bool{}
	for k := range sp {
		kljucevi[k.kljuc] = true
	}
	return slices.Sorted(maps.Keys(kljucevi))
}

// ucitajStanja čita sve potvrde koje je potpisala mreža ili njezin
// primatelj, sve opozive i obnove s ovog računala
func (s *Service) ucitajStanja(ctx context.Context, mreza ed25519.PublicKey, obnove []obnovaKljucem) (stanjaPotvrda, error) {
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return nil, err
	}
	ovlasti, err := s.poznateOvlasti(ctx)
	if err != nil {
		return nil, err
	}
	sp := stanjaPotvrda{}
	sp.dodajPotvrde(mreza, p.sva, ovlasti)
	for _, o := range obnove {
		st := sp.za(o.obnova.vrsta, o.obnova.kljuc)
		st.obnove = append(st.obnove, o)
	}
	if err := s.dodajOpozive(ctx, sp); err != nil {
		return nil, err
	}
	sp.oznaciOpoziveObnova(mreza)
	return sp, nil
}

// dodajPotvrde upiše u stanja članstva i ovlasti koje je potpisala mreža ili
// njezin primatelj
func (sp stanjaPotvrda) dodajPotvrde(mreza ed25519.PublicKey, clanstva []syncnet.Membership, ovlasti []syncnet.Ovlast) {
	dodaj := func(x izdanaPotvrda) { st := sp.za(x.vrsta, x.kljuc); st.potvrde = append(st.potvrde, x) }
	for _, m := range clanstva {
		if potpisDoMreze(mreza, m) {
			dodaj(potvrdaClanstva(mreza, m))
		}
	}
	for _, o := range ovlasti {
		if o.Verify(mreza, o.IssuedAt) == nil {
			dodaj(potvrdaOvlasti(mreza, o))
		}
	}
}

// dodajOpozive upiše u stanja opozive članstva i ovlasti svakog ključa iz
// njih, i što je administrator ovdje potvrdio. Kad se potvrde ne daju
// pročitati, kao da ih nema.
func (s *Service) dodajOpozive(ctx context.Context, sp stanjaPotvrda) error {
	svjesno, err := s.svjesnePotvrde(ctx)
	if err != nil {
		log.Printf("razmjena: potvrde administratora se ne daju pročitati: %v", err)
	}
	for _, kljuc := range sp.kljucevi() {
		for _, vrsta := range []string{OpozivClanstva, OpozivOvlasti} {
			st := sp.za(vrsta, kljuc)
			st.svjesno = svjesno
			if st.opozivi, err = s.poznatiOpozivi(ctx, vrsta, kljuc); err != nil {
				return err
			}
		}
	}
	return nil
}

// poznatiOpozivi su opozivi te vrste i ključa. Kad mu se redak tablice ne da
// pročitati, to su opozivi iz knjige, da se ostali ključevi obrade i da se ono
// što je sigurno opozvano opozove. Pristup se ovdje ne odlučuje: nečitljiv
// redak ga i dalje zatvara (opozvano).
func (s *Service) poznatiOpozivi(ctx context.Context, vrsta, kljuc string) ([]Opoziv, error) {
	opozivi, err := s.opoziviKljuca(ctx, vrsta, kljuc)
	if err == nil {
		return opozivi, nil
	}
	s.javiPreskocen(EntityOpozivi, vrsta+":"+kljuc, err)
	od, do := rasponOznaka(vrsta, kljuc)
	opozivi, err = s.opoziviUKnjizi(ctx, od, do)
	return samoKljuca(opozivi, vrsta, kljuc), err
}

// kljucMrezeOvdje je ključ mreže kad ga ovo računalo drži, inače nil
func (s *Service) kljucMrezeOvdje() *syncnet.NetworkKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.network == nil || !s.network.CanSign() {
		return nil
	}
	return s.network
}

// opozoviSvojeObnove je zajedničko mjesto koje odgovara na novi opoziv, bez
// obzira na to kojim je putem stigao: opozove obnove s ovog računala kojima
// je opozvano ono što su obnovile. Zove se kad stignu članstva, ovlasti ili
// opozivi, i uz svaku razmjenu, pa se i ono što jednom ne uspije opozove
// poslije. Kad nema što opozvati, ništa ne piše.
func (s *Service) opozoviSvojeObnove(ctx context.Context) {
	mreza := s.kljucMrezeOvdje()
	if mreza == nil {
		return
	}
	s.opozivObnova.Lock()
	defer s.opozivObnova.Unlock()
	obnove, err := s.obnoveKljucem(ctx, mreza.Public)
	if err != nil || len(obnove) == 0 {
		s.javiOpozivObnove(err)
		return
	}
	stanja, err := s.ucitajStanja(ctx, mreza.Public, obnove)
	if err != nil {
		s.javiOpozivObnove(err)
		return
	}
	stanja.makniPotvrdjene(mreza.Public)
	for _, kljuc := range stanja.kljucevi() {
		s.javiOpozivObnove(s.opozoviObnovuKljuca(ctx, mreza.Private(), stanja, kljuc))
	}
}

// makniPotvrdjene makne iz stanja obnove članstva računala koje je
// administrator ovdje primio ili potvrdio gumbom Obnovi, dok ovdje nema
// opoziva koji nije potvrdio. Takve ne povlači ni to što drugo računalo
// naknadno opozove svoju obnovu na koju su se nastavile. Kad stigne opoziv
// koji nije potvrđen, i ako je napisan prije potvrde, obnove se opet povlače po
// lancu.
func (sp stanjaPotvrda) makniPotvrdjene(mreza ed25519.PublicKey) {
	for k, st := range sp {
		if k.vrsta == OpozivClanstva && st.primljenoOvdje(nil) && len(st.nepotvrdjeni(mreza)) == 0 {
			st.obnove = nil
		}
	}
}

// javiOpozivObnove zapiše grešku u dnevnik; pokušava se opet uz sljedeću
// razmjenu
func (s *Service) javiOpozivObnove(err error) {
	if err != nil {
		log.Printf("razmjena: obnova opozvanog računala nije opozvana, pokušava se opet uz sljedeću razmjenu: %v", err)
	}
}

// opozoviObnovuKljuca opozove obnovu članstva tog ključa, a s njom i sve
// njegove ovlasti za primanje, ili, kad je oduzeta samo ovlast, obnovu
// ovlasti
func (s *Service) opozoviObnovuKljuca(ctx context.Context, mrezni ed25519.PrivateKey, stanja stanjaPotvrda, kljuc string) error {
	clanstvo, ovlast := stanja.za(OpozivClanstva, kljuc), stanja.za(OpozivOvlasti, kljuc)
	izdano := map[string]time.Time{}
	obnova := clanstvo.zaOpoziv()
	if obnova != nil {
		izdano[OpozivClanstva], izdano[OpozivOvlasti] = obnova.izdano, ovlast.zadnjaNeopozvana(obnova.izdano)
	} else if obnova = ovlast.zaOpoziv(); obnova != nil {
		izdano[OpozivOvlasti] = obnova.izdano
	} else {
		return nil
	}
	if err := s.uTransakciji(ctx, func(tx *sql.Tx) error {
		return s.zapisiOpoziveObnove(ctx, tx, mrezni, obnova.cvor, kljuc, izdano)
	}); err != nil {
		return err
	}
	log.Printf("razmjena: računalo %s opozvano je prije nego što mu je ovo računalo obnovilo članstvo ili ovlast za primanje, pa je i ta obnova opozvana", obnova.cvor)
	s.javiPromjenuClanstva()
	return nil
}

// zapisiOpoziveObnove zapiše opozive ključa s trenutkom po vrsti i makne
// redove s površine kad glase na taj ključ. Opoziv je uvijek potpisan poslije
// tog trenutka, i kad sat kasni: po tome ga druga računala razlikuju od
// opoziva koji je zadao administrator (opozivObnove).
func (s *Service) zapisiOpoziveObnove(ctx context.Context, tx *sql.Tx, mrezni ed25519.PrivateKey, cvor, kljuc string, izdano map[string]time.Time) error {
	for _, vrsta := range slices.Sorted(maps.Keys(izdano)) {
		if err := s.zapisiOpoziv(ctx, tx, mrezni, vrsta, cvor, kljuc, izdano[vrsta], kasniji(s.sadOpoziva(), izdano[vrsta].Add(time.Second))); err != nil {
			return err
		}
	}
	if _, ima := izdano[OpozivClanstva]; ima {
		if err := s.makniClanstvoKljuca(ctx, tx, cvor, kljuc); err != nil {
			return err
		}
	}
	return s.makniOvlastKljuca(ctx, tx, cvor, kljuc)
}

// makniClanstvoKljuca makne red članstva računala kad glasi na taj ključ
func (s *Service) makniClanstvoKljuca(ctx context.Context, tx *sql.Tx, cvor, kljuc string) error {
	red, err := s.upisanoClanstvo(ctx, tx, cvor)
	if err != nil || len(red) == 0 || red[0].DeviceKey != kljuc {
		return err
	}
	return s.makniClanstva(ctx, tx, cvor, red)
}

// makniOvlastKljuca je isto za ovlast za primanje
func (s *Service) makniOvlastKljuca(ctx context.Context, tx *sql.Tx, cvor, kljuc string) error {
	red, err := s.upisanaOvlast(ctx, tx, cvor)
	if err != nil || red == nil || red.DeviceKey != kljuc {
		return err
	}
	return s.makniOvlast(ctx, tx, cvor, []syncnet.Ovlast{*red})
}

// upisiObnovuClanstva zapamti, u transakciji obnove, da je ovo računalo
// ključem mreže obnovilo članstvo osnova
func (s *Service) upisiObnovuClanstva(ctx context.Context, tx *sql.Tx, novo, osnova syncnet.Membership) error {
	if novo.Primatelj != nil {
		return nil // obnovu primatelja pokriva svaki opoziv (pokrivenoOd)
	}
	return upisiObnovu(ctx, tx, OpozivClanstva, novo.Signature, novo, osnova)
}

// upisiObnovu upiše u lokalnu tablicu obnovu i ono što je obnovljeno
func upisiObnovu(ctx context.Context, tx *sql.Tx, vrsta, potpis string, obnova, osnova any) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO obnove_kljucem (potpis, vrsta, obnova, osnova) VALUES (?, ?, ?, ?)
		ON CONFLICT (potpis) DO NOTHING`, potpis, vrsta, kljucSadrzaja(obnova), kljucSadrzaja(osnova))
	return err
}

// obnoveKljucem su obnove s ovog računala u toj mreži, redom izdavanja
func (s *Service) obnoveKljucem(ctx context.Context, mreza ed25519.PublicKey) ([]obnovaKljucem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT vrsta, obnova, osnova FROM obnove_kljucem`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []obnovaKljucem
	for rows.Next() {
		var vrsta, obnova, osnova string
		if err := rows.Scan(&vrsta, &obnova, &osnova); err != nil {
			return nil, err
		}
		o := obnovaKljucem{procitajPotvrdu(mreza, vrsta, obnova), procitajPotvrdu(mreza, vrsta, osnova)}
		if o.obnova.kljuc != "" && o.osnova.kljuc != "" {
			out = append(out, o)
		}
	}
	slices.SortStableFunc(out, func(a, b obnovaKljucem) int { return a.obnova.izdano.Compare(b.obnova.izdano) })
	return out, rows.Err()
}

// procitajPotvrdu čita potvrdu iz lokalne tablice; prazna je kad se ne da
// pročitati ili je iz druge mreže
func procitajPotvrdu(mreza ed25519.PublicKey, vrsta, sadrzaj string) izdanaPotvrda {
	if vrsta == OpozivOvlasti {
		var o syncnet.Ovlast
		if json.Unmarshal([]byte(sadrzaj), &o) == nil && o.Network == syncnet.PublicKeyString(mreza) {
			return potvrdaOvlasti(mreza, o)
		}
		return izdanaPotvrda{}
	}
	var m syncnet.Membership
	if json.Unmarshal([]byte(sadrzaj), &m) == nil && m.Network == syncnet.PublicKeyString(mreza) {
		return potvrdaClanstva(mreza, m)
	}
	return izdanaPotvrda{}
}

// ErrNeprikazanOpoziv: računalo ima opoziv koji stranica administratoru nije
// pokazala, pa ga gumb Obnovi ne smije potvrditi
var ErrNeprikazanOpoziv = errors.New("računalo je opozvano otkad je stranica otvorena")

// NepotvrdjeniOpozivi su, po ključu računala, opozivi koje administrator na ovom
// računalu još nije potvrdio (nepotvrdjeni): prvo članstva pa ovlasti, zadnji
// potpisan prvi. Stranica ih pokaže uz računalo, a gumb Obnovi potvrđuje samo
// prikazane. Bez ključa mreže nema nijednog, jer se ondje ne potvrđuju.
func (s *Service) NepotvrdjeniOpozivi(ctx context.Context) (map[string][]Opoziv, error) {
	mreza := s.kljucMrezeOvdje()
	if mreza == nil {
		return nil, nil
	}
	stanja, err := s.ucitajStanja(ctx, mreza.Public, nil)
	if err != nil {
		return nil, err
	}
	out := map[string][]Opoziv{}
	for _, kljuc := range stanja.kljucevi() {
		out[kljuc] = slices.Concat(stanja.za(OpozivClanstva, kljuc).nepotvrdjeni(mreza.Public), stanja.za(OpozivOvlasti, kljuc).nepotvrdjeni(mreza.Public))
	}
	return out, nil
}

// prikazaniOpozivi su nepotvrđeni opozivi računala s tim ključem, kad ih je sve
// pokazala stranica s koje je gumb kliknut (prikazani su njihove oznake); inače
// ErrNeprikazanOpoziv
func (s *Service) prikazaniOpozivi(ctx context.Context, kljuc string, prikazani []string) ([]Opoziv, error) {
	svi, err := s.NepotvrdjeniOpozivi(ctx)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(OznakeOpoziva(svi[kljuc]), func(oznaka string) bool { return !slices.Contains(prikazani, oznaka) }) {
		return nil, ErrNeprikazanOpoziv
	}
	return svi[kljuc], nil
}

// OznakeOpoziva su oznake tih opoziva
func OznakeOpoziva(opozivi []Opoziv) []string {
	out := make([]string, 0, len(opozivi))
	for _, op := range opozivi {
		out = append(out, op.Oznaka())
	}
	return out
}

// zapamtiPotvrdu zapamti što je administrator na ovom računalu, koje drži ključ
// mreže, svjesno potvrdio: potpis članstva ili ovlasti koju je izdao, a uz gumb
// Obnovi i oznake opoziva unatoč kojima računalo ostaje. Samo primanje opozive
// ne potvrđuje: administrator možda za njih ne zna, pa ploča upozori. Kad upis
// ne uspije, upozorenje ostaje.
func (s *Service) zapamtiPotvrdu(ctx context.Context, oznake ...string) {
	if s.kljucMrezeOvdje() == nil {
		return
	}
	for _, oznaka := range oznake {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO svjesne_potvrde (oznaka) VALUES (?) ON CONFLICT (oznaka) DO NOTHING`, oznaka); err != nil {
			log.Printf("razmjena: potvrda administratora nije zapamćena, pa ploča može i dalje upozoravati na opoziv tog računala: %v", err)
			return
		}
	}
}

// svjesnePotvrde je sve što je zapamtiPotvrdu upisalo
func (s *Service) svjesnePotvrde(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT oznaka FROM svjesne_potvrde`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for err == nil && rows.Next() {
		var oznaka string
		err = rows.Scan(&oznaka)
		out[oznaka] = true
	}
	return out, cmp.Or(err, rows.Err())
}

func kasniji(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
