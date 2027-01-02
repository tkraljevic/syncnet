package sync

// Jedan upis primljenog u isto vrijeme. Čvor razmjenjuje s do četiri čvora
// koja sam zove (syncPeers) i s do četiri koja zovu njega (port i tunel), a
// svaka razmjena primljeno upisuje u knjigu, na površinu i u spremište
// sadržaja. Istodobni upisi u istu bazu čekali su jedan drugoga dulje nego
// što SQLite čeka (5 s), pa je upis padao s „database is locked”. Sad
// primljeno upisuje jedna razmjena u isto vrijeme, pod bravom čvora; isto i uvoz
// arhive i COP paketa.
//
// Mreža je izvan brave. Razgovor bravu čeka samo kad ima što upisati, i to
// najviše rokCekanjaUpisa. Kad je ne dobije, primljene verzije ne upisuje:
// pozvani čvor odbije ostatak razgovora (razlogUpisZauzet), a pozivatelj
// javi kraj. Razgovor tako završi greškom, pa krug razmjena s tim čvorom
// stane (syncPeers ne šalje isto odmah ponovno), a primljeno stigne
// sljedećom razmjenom. Ništa ne čeka upis nakon razgovora, pa mjesto
// razmjene ostaje zauzeto samo dok razgovor traje; bilješku o dolaznoj
// razmjeni čvor upisuje nakon što ga oslobodi. Brava se ne drži dok se
// čeka mreža ni druga brava (unutra su samo upisi u bazu), pa ne može
// nastati zastoj.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// rokCekanjaUpisa je koliko razgovor čeka bravu upisa prije nego što
// odustane od upisa. Druga strana na sljedeću poruku čeka 120 s (Receive),
// a tunel kroz Cloudflare prekida vezu bez prometa nakon 100 s; rok ostavlja
// mjesta i za sam upis.
var rokCekanjaUpisa = 30 * time.Second

// errUpisZauzet: razgovor nije dočekao bravu upisa, pa primljeno nije upisano
var errUpisZauzet = errors.New("primljeno nije upisano jer ovaj čvor dulje od pola minute upisuje ono što je primio u drugim razgovorima ili uvozom; stiže sljedećom razmjenom")

// razlogUpisZauzet je odbijenica ostatka razgovora kad pozvani čvor nije
// dočekao bravu upisa
const razlogUpisZauzet = "čvor upravo upisuje ono što je primio od drugih; poslano stiže sljedećom razmjenom"

// bravaUpisa je brava čvora za upis primljenog
func (s *Service) bravaUpisa() chan struct{} {
	s.upisJednom.Do(func() { s.upis = make(chan struct{}, 1) })
	return s.upis
}

// uzmiBravu čeka bravu upisa dok ctx traje
func (s *Service) uzmiBravu(ctx context.Context) error {
	select {
	case s.bravaUpisa() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// uzmiBravuUnutar čeka bravu upisa najviše rok: nil kad ju je dobio,
// errUpisZauzet kad rok istekne
func (s *Service) uzmiBravuUnutar(ctx context.Context, rok time.Duration) error {
	t := time.NewTimer(rok)
	defer t.Stop()
	select {
	case s.bravaUpisa() <- struct{}{}:
		return nil
	case <-t.C:
		return errUpisZauzet
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) pustiBravu() { <-s.bravaUpisa() }

// primijeni upisuje primljene verzije u knjigu i, kad je nešto novo, na
// površinu. Zove se pod bravom. Greška površine vraća se zasebno: verzije
// su tada u knjizi, a površinu obnovi sljedeća primjena.
func (s *Service) primijeni(ctx context.Context, verzije []ledger.Version) (applied int, povrsina, err error) {
	// sastajalište provjerava prijave tek kad su opozivi i članstva na
	// površini, iz koje ih čita trusted
	defer s.nakonClanstva(ctx, verzije)
	applied, err = s.rec.Apply(ctx, verzije)
	if err == nil {
		s.dopuniPotpise(ctx, verzije)
	}
	if err != nil || applied == 0 || s.onApplied == nil {
		return applied, nil, err
	}
	return applied, s.onApplied(ctx, verzije), nil
}

// primijeniPodBravom upisuje verzije iz arhive ili COP paketa. Mreže tu
// nema, pa bravu čeka koliko treba. Neispravne verzije preskoči kao i
// razmjena (ranije je uvoz s njima padao), a vide se samo u
// dnevniku. Kad se članstva ne daju pročitati, od serije ne upiše ništa i
// javi grešku (preskociPriUvozu). Uvezeno može biti ispod granice odbijenih
// drugih računala, pa se uvoz broji (zabiljeziUvoz, granica_nakon_uvoza.go). Serija ponovno
// provjerava potpise, i s članstvima iz ostalih serija (clanstva), koja sama
// ne upisuje. Članstvo koje prvu provjeru nije prošlo nije među njima, a
// možda ga nema ni u knjizi. Za verzije koje zato čekaju slozi (nil: nikad)
// složi promjenu rupa, koja se trajno zapiše prije upisa serije, jer bi ih
// novija verzija istog ključa inače prešla.
func (s *Service) primijeniPodBravom(ctx context.Context, verzije []ledger.Version, slozi func(serija, cekaju []ledger.Version) promjenaRupa, clanstva ...ledger.Version) (int, error) {
	if err := s.uzmiBravu(ctx); err != nil {
		return 0, err
	}
	defer s.pustiBravu()
	ispravne, _, cekaju, err := s.preskociPriUvozu(ctx, verzije, clanstva...)
	if err != nil {
		return 0, err
	}
	if slozi != nil && len(cekaju) > 0 {
		p := slozi(ispravne, cekaju)
		if err := s.promijeniRupe(ctx, &p, promjenaKljuca.prosiri); err != nil {
			return 0, err
		}
	}
	applied, povrsina, err := s.primijeni(ctx, ispravne)
	s.zabiljeziUvoz(applied, true)
	if povrsina != nil {
		return applied, fmt.Errorf("površina nije osvježena: %w", povrsina)
	}
	return applied, err
}

// primijeniAkoStigne upisuje verzije primljene u razgovoru, ako brava
// stigne unutar roka; inače vraća errUpisZauzet. Potpise provjeri još
// jednom, nad onim što se upisuje, pa promjenu rupa složi (slozi) tek
// nakon toga: verzija koja tu čeka, jer članstvo iz poruke nije među
// upisanima, ide u trazi po istim pravilima kao i ona iz prve provjere.
// Kad upis ne mijenja ni knjigu ni zapis rupa (promjenaRupa.nista), bravu
// ne čeka, pa ni kad su sve primljene neispravne. Upis koji popuni rupu u
// nizu broji se kao uvoz (popunjavaRupu, zabiljeziUvoz).
func (s *Service) primijeniAkoStigne(ctx context.Context, verzije []ledger.Version, slozi func(upis, cekaju []ledger.Version) promjenaRupa) (int, error) {
	verzije, _, cekaju := s.preskociNeispravne(ctx, prijem{put: "razmjena"}, verzije)
	p := slozi(verzije, cekaju)
	if p.nista(verzije) {
		return 0, nil
	}
	if err := s.uzmiBravuUnutar(ctx, rokCekanjaUpisa); err != nil {
		return 0, err
	}
	defer s.pustiBravu()
	rupa := s.popunjavaRupu(ctx, verzije)
	applied, povrsina, err := s.primijeniSRupama(ctx, verzije, p)
	s.zabiljeziUvoz(applied, rupa)
	javiPovrsinu(povrsina)
	return applied, err
}

// primijeniSRupama upiše primljeno pod bravom (rupe.go): najprije trajno
// ono što je odbijeno i stiglo s rupom, zatim verzije, a tek nakon
// uspješnog upisa makne ono što je pokriveno. Kad se rupe ne daju zapisati,
// ne upisuje ni verzije, pa sve stigne sljedećim razgovorom. Kad se ne da
// zapisati smanjenje, rupa ostane veća, a to košta jedno ponovno slanje.
func (s *Service) primijeniSRupama(ctx context.Context, verzije []ledger.Version, p promjenaRupa) (applied int, povrsina, err error) {
	if err := s.promijeniRupe(ctx, &p, promjenaKljuca.prosiri); err != nil {
		return 0, nil, err
	}
	applied, povrsina, err = s.primijeni(ctx, verzije)
	p.pravilo = false
	s.suziNakonUpisa(ctx, p, err)
	return applied, povrsina, err
}

// suziNakonUpisa makne iz zapisa rupa ono što je upis pokrio, kad je upis
// prošao; greška ide samo u dnevnik
func (s *Service) suziNakonUpisa(ctx context.Context, p promjenaRupa, upis error) {
	if upis != nil {
		return
	}
	if err := s.promijeniRupe(ctx, &p, promjenaKljuca.suzi); err != nil {
		log.Printf("razmjena: zapis rupa nije smanjen, pokriveno se traži još jednom: %v", err)
	}
}

// prijem je jedno primanje verzija: put kojim su stigle (razmjena ili
// uvoz), ključ računala od kojeg su stigle (za zapis odbijenog; nil kod
// uvoza) i je li ono javilo oznaku potpis-verzije/1 (provjeraPotpisa)
type prijem struct {
	put    string
	od     ed25519.PublicKey
	strogo bool
}

// PostaviPopravakNastanka zadaje vrste zapisa čija se primljena verzija s
// vremenom nastanka izvan godina od 1. do 9999. ne odbija, nego ulazi s
// vremenom iz oznake i bez potpisa (ledger.SNastankomIzOznake). Bez poziva se
// svaka takva odbija. Zove se prije prve razmjene. Aplikacija iste vrste
// popravi i u knjizi (ledger.Recorder.PopraviNastanak), a zadaje ih svako
// izdanje koje vrstu poznaje: inače računala nemaju isto. Kad vrstu doda
// poslije, mora i proširiti pravilo čuvanja (StanjePravila.ProsirenoOd), da se
// traži i ono što je računalo dotad odbilo.
func (s *Service) PostaviPopravakNastanka(entiteti ...string) {
	m := make(map[string]bool, len(entiteti))
	for _, e := range entiteti {
		m[e] = true
	}
	s.popravljivNastanak = m
}

// zaKnjigu je primljena verzija onakva kakva ide u knjigu, i je li joj zato
// popravljeno vrijeme nastanka (PostaviPopravakNastanka)
func (s *Service) zaKnjigu(v ledger.Version) (ledger.Version, bool) {
	if !s.popravljivNastanak[v.Entity] {
		return v, false
	}
	return ledger.SNastankomIzOznake(v)
}

// preskociNeispravne izostavi primljene verzije koje knjiga ovog računala
// ne prima (ledger.ProvjeriPrimljenu): bez oznake, entiteta ili
// identifikatora zapisa, s oznakom koja nije ispravnog oblika, sa znakom |
// u imenu autora ili kanala, s vremenom nastanka izvan godina od 1. do
// 9999. (osim kad se ono popravlja, zaKnjigu), s oznakom predaleko u
// budućnosti, ili s imenom ovog računala i oznakom ispred njegova sata. Zatim
// izostavi one čiji potpis autora ne prolazi (provjeraPotpisa). Potpis se
// gleda nad verzijom kakva je stigla, a popravljena uz to mora proći i kao
// verzija bez potpisa: isto kao kad je već popravljena stigne preko drugog
// računala. Ostale prođu, a
// razgovor zbog njih ne staje. Neispravnu zapiše u dnevnik jednom po
// verziji, s putem kojim je stigla i razlogom; verzije preskočene samo
// zbog vremena zapiše jednim retkom po autoru (zabiljeziKasne), jer ih uz
// krivi sat stiže mnogo i stići će kad im vrijeme dođe, a isto tako i one
// koje čekaju članstvo ili potpisanu inačicu (zabiljeziCekaju).
// Izostavlja ih već ovdje, a ne samo knjiga, jer površina smije dobiti
// samo ispravne: zbog jedne neispravne pala bi za cijeli paket. Sadržaj ne
// ide u dnevnik, a autor je pod navodnicima jer ga piše druga strana. To
// nisu neispravne verzije iz vlastite knjige (zabiljeziNeispravne), pa se
// ne broje na ploči. Vraća i verzije koje su odbijene zauvijek: s krivim
// potpisom ili s vremenom nastanka koje se ne da upisati. One idu u granicu
// odbijenih i u rupe, i broje se u zapisu odbijenog. Vraća i verzije koje
// čekaju: novija verzija istog ključa granicu knjige prijeđe preko njih, pa
// ih pozivatelj, kad to zaCekanje pusti, trajno upiše u trazi (rupe.go), a
// sljedeće razmjene ih traže popunom.
func (s *Service) preskociNeispravne(ctx context.Context, pr prijem, verzije []ledger.Version) (ispravne, krive, cekaju []ledger.Version) {
	potpisi := s.novaProvjeraPotpisa(ctx, verzije, pr.strogo)
	r := s.razvrstaj(pr, potpisi, verzije)
	if potpisi.kvar != nil {
		log.Printf("razmjena: članstva za provjeru potpisa ne daju se pročitati, potpisane verzije čekaju: %v", potpisi.kvar)
	}
	s.zabiljeziRazvrstano(ctx, pr, r)
	return r.ispravne, r.krive, r.zaRupe
}

// errPodaciMreze: potpisi u datoteci ne daju se provjeriti, jer se članstva ne
// daju pročitati iz baze, a iz datoteke još ništa nije uvezeno
var errPodaciMreze = errors.New("podaci mreže trenutačno se ne daju pročitati, pa ništa nije uvezeno. Pokušaj ponovno")

// errDioUvezen: isto, ali usred uvoza, kad je dio zapisa već u knjizi
var errDioUvezen = errors.New("podaci mreže usred uvoza više se nisu dali pročitati, pa je upisan samo dio. Uvezi istu datoteku ponovno da se upiše i ostatak")

// preskociPriUvozu je preskociNeispravne za uvoz datoteke. Kad se članstva ne
// daju pročitati, uvoz stane: datoteka neće sama stići opet kao razmjena, a
// korisnik bi inače vidio da u njoj nema ništa novo. Zato ih čita odmah, a ne
// tek kad naiđe na potpisanu verziju. Računalo izvan mreže članstava nema, i to
// nije greška. clanstva su članstva iz drugih serija istog uvoza, samo za
// provjeru potpisa.
func (s *Service) preskociPriUvozu(ctx context.Context, verzije []ledger.Version, clanstva ...ledger.Version) (ispravne, krive, cekaju []ledger.Version, err error) {
	pr := prijem{put: "uvoz"}
	potpisi := s.novaProvjeraPotpisa(ctx, slices.Concat(verzije, clanstva), pr.strogo)
	if potpisi.poznata(); potpisi.kvar != nil {
		return nil, nil, nil, podaciMrezeNecitljivi(potpisi.kvar)
	}
	r := s.razvrstaj(pr, potpisi, verzije)
	s.zabiljeziRazvrstano(ctx, pr, r)
	return r.ispravne, r.krive, r.zaRupe, nil
}

// podaciMrezeNecitljivi zapiše uzrok u dnevnik, a korisniku vrati poruku bez njega
func podaciMrezeNecitljivi(uzrok error) error {
	log.Printf("uvoz: članstva se ne daju pročitati: %v", uzrok)
	return errPodaciMreze
}

// razvrstaj provjeri verzije jednu po jednu. Kad se članstva ne daju
// pročitati (potpisi.kvar), potpisane verzije tuđih autora su među onima koje
// čekaju.
func (s *Service) razvrstaj(pr prijem, potpisi *provjeraPotpisa, verzije []ledger.Version) razvrstano {
	sada := ledger.Sada()
	r := razvrstano{s: s, put: pr.put, ispravne: make([]ledger.Version, 0, len(verzije))}
	for _, stigla := range verzije {
		v, popravljena := s.zaKnjigu(stigla)
		zasto := ledger.ProvjeriPrimljenu(v, s.node.ID, sada)
		if zasto == nil {
			zasto = potpisi.provjeri(stigla)
		}
		if zasto == nil && popravljena {
			zasto = potpisi.provjeri(v)
		}
		r.dodaj(v, zasto)
	}
	return r
}

// zabiljeziRazvrstano zapiše u dnevnik verzije koje čekaju, a krive pribroji
// zapisu odbijenog
func (s *Service) zabiljeziRazvrstano(ctx context.Context, pr prijem, r razvrstano) {
	s.zabiljeziKasne(pr.put, r.kasne)
	s.zabiljeziCekaju(pr.put, r.cekaju)
	for razlog, broj := range r.brojKrivih {
		s.zabiljeziOdbijenoBroj(ctx, VrstaVerzija, "", razlog, s.imeKljuca(pr.od), broj)
	}
}

// razvrstano su primljene verzije po tome zašto ne ulaze u knjigu
type razvrstano struct {
	s               *Service
	put             string
	ispravne, krive []ledger.Version
	brojKrivih      map[string]int   // po razlogu u zapisu odbijenog (razlogZauvijek)
	zaRupe          []ledger.Version // verzije koje čekaju, za zapis rupa (zaCekanje)
	kasne, cekaju   kasneVerzije     // za dnevnik
}

// dodaj svrsta verziju po razlogu (nil: ispravna); neispravnu zapiše u dnevnik
func (r *razvrstano) dodaj(v ledger.Version, zasto error) {
	switch {
	case zasto == nil:
		r.ispravne = append(r.ispravne, v)
	case kasni(zasto):
		r.kasne.dodaj(v, zasto)
	case ceka(zasto):
		r.cekaju.dodaj(v, zasto)
		r.zaRupe = append(r.zaRupe, v)
	default:
		r.s.zabiljeziPreskocenu(r.put, v, zasto)
		if razlog := razlogZauvijek(zasto); razlog != "" {
			r.krive = append(r.krive, v)
			if r.brojKrivih == nil {
				r.brojKrivih = map[string]int{}
			}
			r.brojKrivih[razlog]++
		}
	}
}

// razlogZauvijek je razlog u zapisu odbijenog za verziju ispravne oznake
// koju ovo računalo neće primiti nikad; prazno za svaki drugi
func razlogZauvijek(zasto error) string {
	switch {
	case errors.Is(zasto, errKrivPotpis):
		return RazlogKrivPotpis
	case errors.Is(zasto, ledger.ErrVrijemeIzvan):
		return RazlogVrijemeIzvan
	case errors.Is(zasto, ledger.ErrZapisIspredOznake):
		return RazlogZapisIspred
	}
	return ""
}

// najvisePreskocenih je koliko različitih primljenih neispravnih verzija
// ovaj proces pamti i zapiše u dnevnik. Bez granice je član mreže svakom
// razmjenom mogao dodati milijune (delta s elementima {"entity":"…"}),
// pa su memorija i dnevnik rasli do ponovnog pokretanja.
const najvisePreskocenih = 10000

// zabiljeziPreskocenu zapiše u dnevnik primljenu neispravnu verziju, jednom
// po verziji, a kad ih je zapisano najvisePreskocenih, jednom javi da
// dalje ne zapisuje
func (s *Service) zabiljeziPreskocenu(put string, v ledger.Version, zasto error) {
	if s.brojPreskocenih.Load() >= najvisePreskocenih {
		return
	}
	kljuc := v.NodeID + "|" + v.VersionID + "|" + v.Entity + "|" + v.EntityID
	if _, bilo := s.preskocene.LoadOrStore(kljuc, struct{}{}); bilo {
		return
	}
	log.Printf("%s: primljena verzija %.80q (entitet %.80q, zapis %.80q, autor %.80q) %v i ne upisuje se", put, v.VersionID, v.Entity, v.EntityID, v.NodeID, zasto)
	if s.brojPreskocenih.Add(1) == najvisePreskocenih {
		log.Printf("%s: zapisano je %d neispravnih primljenih verzija; ostale se do ponovnog pokretanja ne zapisuju", put, najvisePreskocenih)
	}
}

// primiSadrzajAkoStigne upisuje primljeni sadržaj, ako brava stigne unutar
// roka. Inače ga ne upisuje: ostaje među željama, pa ga ovaj čvor traži
// sljedećom razmjenom. Bez sadržaja bravu ne čeka.
func (s *Service) primiSadrzajAkoStigne(ctx context.Context, od string, stavke []stavkaSadrzaja) {
	if len(stavke) == 0 {
		return
	}
	if err := s.uzmiBravuUnutar(ctx, rokCekanjaUpisa); err != nil {
		log.Printf("sinkronizacija: primljeni sadržaj nije upisan (%d stavki), traži se sljedećom razmjenom: %v", len(stavke), err)
		return
	}
	defer s.pustiBravu()
	s.primiSadrzaj(ctx, od, stavke)
}

// zavrsiZauzet završava razgovor u kojem primljene verzije nisu upisane jer
// je upis zauzet: pozivatelj javi kraj, a pozvani odbije ostatak razgovora
// kodom i razlogom. Druga strana tako dobije odgovor, a ne prekinutu vezu,
// i krug razmjena s ovim čvorom stane. Pozvani najprije pročita sljedeću
// poruku pozivatelja (želje ili kraj), koja stiže tek nakon njegova upisa,
// da zatvaranje s nepročitanim podacima ne pošalje RST koji bi odbijenicu
// progutao.
func (s *Service) zavrsiZauzet(c *syncnet.Conn, initiator bool, err error) {
	switch {
	case !errors.Is(err, errUpisZauzet):
	case initiator:
		kraj, _ := syncnet.NewEnvelope(kindDone, doneMsg{})
		kraj.DeviceID = s.node.ID
		_ = c.Send(kraj)
		_, _ = c.PrimiDo(ogradaPoruke(kindDone)) // kraj druge strane samo se pročita prije zatvaranja
	default:
		s.odbiliSmo(RazlogUpisZauzet, c.PeerKey)
		_, _ = c.PrimiDo(ogradaPoruke(kindZelje)) // želje ili kraj pozivatelja
		_ = c.Send(syncnet.Odbijenica(syncnet.KodUpisZauzet, razlogUpisZauzet))
	}
}

// zabiljezi upisuje bilješku o razmjeni (stanje razmjene, naučenu adresu ili
// tvrdnju i bilješku uz zapis čvora, bez nove verzije) pod bravom upisa: i
// ona piše u bazu, a SQLite odbija upis koji je počeo čitanjem dok je drugi
// upisao („database is locked” bez čekanja). Razgovor je tada gotov, pa
// smije čekati. Put veze pamti se samo u memoriji, pa ne čeka bravu.
func (s *Service) zabiljezi(ctx context.Context, peer *Peer, c *syncnet.Conn, o syncOutcome) {
	s.upisiBiljesku(ctx, peer, s.izVeze(peer, c, o))
}

// izVeze uzme od veze sve što bilješka treba: put zadnje veze (samo u
// memoriji), put, brojače i adresu za učenje. Bilješka tako ne drži vezu
// dok čeka bravu.
func (s *Service) izVeze(peer *Peer, c *syncnet.Conn, o syncOutcome) syncOutcome {
	s.zapamtiPut(peer, c)
	o = o.uzVezu(c)
	if peer != nil {
		o.ucenje, _ = s.adresaZaUcenje(peer, c, o.dolazna) // veza koja ne smije učiti daje praznu adresu
	}
	return o
}

// upisiBiljesku upisuje bilješku kad dobije bravu upisa
func (s *Service) upisiBiljesku(ctx context.Context, peer *Peer, o syncOutcome) {
	if err := s.uzmiBravu(ctx); err != nil {
		return
	}
	defer s.pustiBravu()
	s.noteSync(ctx, peer, o)
}

// biljeskeNaCekanju su bilješke dolaznih razmjena koje čekaju bravu upisa,
// najviše jedna po računalu
type biljeskeNaCekanju struct {
	mu   sync.Mutex
	ceka map[string]biljeskaNaCekanju
}

type biljeskaNaCekanju struct {
	peer *Peer
	o    syncOutcome
}

// zabiljeziKasnije upisuje bilješku dolazne razmjene u svojoj gorutini,
// jer mjesto razmjene treba sljedećem. Dok bilješka istog računala još
// čeka bravu (npr. za dugog uvoza), novija je zamijeni, pa ne čeka više
// gorutina ni ishoda nego što ima računala.
func (s *Service) zabiljeziKasnije(ctx context.Context, peer *Peer, c *syncnet.Conn, o syncOutcome) {
	if peer == nil {
		return
	}
	o = s.izVeze(peer, c, o)
	s.biljeske.mu.Lock()
	if s.biljeske.ceka == nil {
		s.biljeske.ceka = map[string]biljeskaNaCekanju{}
	}
	_, ceka := s.biljeske.ceka[peer.NodeID]
	s.biljeske.ceka[peer.NodeID] = biljeskaNaCekanju{peer: peer, o: o}
	s.biljeske.mu.Unlock()
	if !ceka {
		go s.upisiNaCekanju(ctx, peer.NodeID)
	}
}

// upisiNaCekanju čeka bravu i upiše najnoviju bilješku računala koja čeka
func (s *Service) upisiNaCekanju(ctx context.Context, nodeID string) {
	err := s.uzmiBravu(ctx)
	s.biljeske.mu.Lock()
	b := s.biljeske.ceka[nodeID]
	delete(s.biljeske.ceka, nodeID)
	s.biljeske.mu.Unlock()
	if err != nil {
		return
	}
	defer s.pustiBravu()
	s.noteSync(ctx, b.peer, b.o)
}

// javiPovrsinu zapisuje u dnevnik da površina nije osvježena
func javiPovrsinu(err error) {
	if err != nil {
		log.Printf("sinkronizacija: verzije primljene, ali površina nije osvježena: %v", err)
	}
}

// odbijenaRazmjena je odbijenica druge strane, s njezinim razlogom i kodom
// (kodOdbijenice). Program odlučuje po kodu, a korisnik vidi samo razlog.
type odbijenaRazmjena struct {
	razlog string
	kod    syncnet.KodRazloga
}

func (e odbijenaRazmjena) Error() string { return "čvor odbio razmjenu: " + e.razlog }

// neocekivanaPoruka je greška za poruku druge strane koja nije ona koju
// razgovor čeka; odbijenica nosi razlog i kod druge strane. Pamti se i
// prikazuje najviše najduljiRazlog bajtova razloga i 40 znakova vrste.
func neocekivanaPoruka(kind string, e syncnet.Envelope) error {
	if e.Reason != "" {
		return odbijenaRazmjena{razlog: skrati(e.Reason, najduljiRazlog), kod: kodOdbijenice(e)}
	}
	return fmt.Errorf("očekivana poruka %q, stigla %.40q", kind, e.Kind)
}

// kodoviStarijih su kodovi odbijenica čvora 0.0.38, koji šalje samo razlog;
// to su sva tri razloga koja on zna poslati. Tekstovi se zato ne mijenjaju
// dok u mreži ima čvorova 0.0.38, a kad ih više nema, popis se briše.
var kodoviStarijih = map[string]syncnet.KodRazloga{
	syncnet.RazlogZauzet: syncnet.KodZauzet,
	razlogUpisZauzet:     syncnet.KodUpisZauzet,
	razlogBezTailscalea:  syncnet.KodBezTailscalea,
}

// kodOdbijenice je kod iz odbijenice; kad ga nema (čvor 0.0.38), kod
// poznatog razloga, a za nepoznat razlog 0
func kodOdbijenice(e syncnet.Envelope) syncnet.KodRazloga {
	if e.Kod != 0 {
		return e.Kod
	}
	return kodoviStarijih[e.Reason]
}
