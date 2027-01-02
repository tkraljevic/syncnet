// Paket peers je goCOP-ova strana sinkronizacije: identitet ovog čvora,
// popis poznatih čvorova i razmjena verzija iz knjige preko sloja razmjene.
//
// Svaki čvor je punopravna kopija; nijedan nije izvor istine. Dva čvora
// razmijene "dokle znaju" (frontier po autoru) i svaki pošalje drugome
// verzije koje ovaj još nema — i one tuđe koje je sam primio, pa promjena
// stiže i zaobilazno. Primanje je samo dodavanje, pa je i ponovljeno
// primanje bezopasno.
package sync

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tkraljevic/syncnet/go"

	"github.com/tkraljevic/syncnet/go/blobs"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Protocol imenuje goCOP mrežu: čvor druge aplikacije koja se služi istim
// slojem razmjene ne upari se s goCOP-om i ne odgovara na njegove pozive.
// To je zadano ime; [sync] protokol ga mijenja (PostaviProtokol).
const Protocol = "gocop"

// Portovi kao obitelj: razmjena, uparivanje, pronalaženje. Namjerno pomaknuti
// od 4610–4612, da program koji ih zauzima može raditi na istom stroju.
const (
	DefaultExchangePort  = 4710
	DefaultPairPort      = 4711
	DefaultDiscoveryPort = 4712
)

// KeyFileName je datoteka s ključem čvora, UZ bazu a ne u njoj — kopija
// baze ne smije naslijediti identitet stroja s kojeg je kopirana.
const KeyFileName = "node-key"

// EntityPeers je naziv entiteta u knjizi verzija
const EntityPeers = "peers"

// Peer je poznati čvor. Identitet je javni ključ; adrese se mijenjaju.
type Peer struct {
	NodeID       string     `json:"node_id"`
	Name         string     `json:"name"`
	PublicKey    string     `json:"public_key"`
	Addresses    []string   `json:"addresses"`
	IsBootstrap  bool       `json:"is_bootstrap"` // stalno izložen na mreži (domena)
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	LastSync     *time.Time `json:"last_sync,omitempty"`
	LastSyncNote string     `json:"last_sync_note,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Node je ovaj čvor
type Node struct {
	ID      string
	Name    string
	Version string
	Dir     string // mapa uz bazu: ključ čvora, ključ mreže
	key     ed25519.PrivateKey
}

// PublicKey vraća javni ključ čvora u obliku za prikaz i pohranu
func (n *Node) PublicKey() string {
	return syncnet.PublicKeyString(n.key.Public().(ed25519.PublicKey))
}

// identity je ono što ovaj čvor kaže o sebi pri uparivanju. Port razmjene
// putuje ovdje jer druga strana vidi samo odakle je veza došla — a
// uparivanje ide na jednom portu, razmjena na drugom.
func (s *Service) identity() syncnet.Identity {
	return syncnet.Identity{
		Protocol: s.protokol(),
		DeviceID: s.node.ID,
		Name:     s.node.Name,
		Version:  s.node.Version,
		Meta: map[string]string{
			"schema_version": fmt.Sprint(ledger.SchemaVersion),
			"exchange_port":  fmt.Sprint(s.ports.Exchange),
		},
	}
}

// identityPozivatelja je identity za uparivanje koje pokreće ovaj čvor: uz
// to najavi da smije primati članove (syncnet.MetaPrima)
func (s *Service) identityPozivatelja(ctx context.Context) syncnet.Identity {
	id := s.identity()
	if s.smijePrimati(ctx) {
		id.Meta[syncnet.MetaPrima] = "1"
	}
	return id
}

// LoadNode učitava ili stvara ključ čvora uz bazu
func LoadNode(dbPath, nodeID, name, version string) (*Node, error) {
	key, err := syncnet.LoadOrCreateKey(filepath.Join(filepath.Dir(dbPath), KeyFileName))
	if err != nil {
		return nil, fmt.Errorf("ključ čvora: %w", err)
	}
	return &Node{ID: nodeID, Name: name, Version: version, Dir: filepath.Dir(dbPath), key: key}, nil
}

// Ports su portovi na kojima ovaj čvor radi
type Ports struct {
	Exchange  int
	Pair      int
	Discovery int
}

// Service veže identitet, popis čvorova i knjigu verzija u sinkronizaciju
type Service struct {
	// nakonKljuca se zove kad ovo računalo dobije ključ mreže (osnivanje
	// mreže, učitana kopija ključa); potvrda_prava.go
	nakonKljuca atomic.Pointer[func(context.Context)]
	// priPrimanju se zove u transakciji upisa mreže koja je postojala i
	// prije (primanje u mrežu, osnivanje sa zatečenim ključem);
	// pri_primanju.go
	priPrimanju atomic.Pointer[PriPrimanjuUMrezu]
	// praviloImena je pravilo za ime računala koje se prima u mrežu
	// (PostaviPraviloImena, daljina.go); nil bez pravila
	praviloImena atomic.Pointer[func(ime string) error]
	// skracene: razgovori u kojima je delta skraćena zbog veličine, pa
	// ima još; razmjena tada nastavlja odmah (syncPeers), ne za pet minuta
	skracene sync.Map // *razmjena.Conn → bool
	josIma   sync.Map // nodeID → bool, iz zadnjeg SyncWith
	// poceci: iza kojeg ključa kreće sljedeća delta za čvor (pocetak_delte.go)
	poceci sync.Map // javni ključ druge strane → pocetciDelte
	// poceciTrazenja: odakle kreće sljedeća poruka rupa za čvor
	// (pocetak_trazenja.go)
	poceciTrazenja sync.Map // javni ključ druge strane → zapamcenoTrazenje
	// otisci: otisak stanja s početka zadnjeg razgovora po čvoru
	// (napredak.go), iz zadnjeg SyncWith
	otisci sync.Map // nodeID → string
	// korakTece: razgovori u kojima je dodatni korak javio da ima još
	// (korak_razgovora.go); josKoraka isto po čvoru, iz zadnjeg SyncWith
	korakTece sync.Map // *razmjena.Conn → bool
	// uRazmjeni: čvorovi koje ovaj čvor upravo zove ili im čeka red;
	// automatski krug ih ne zove ponovno (SyncDue)
	uRazmjeni zauzeti
	// mjestaKruga su mjesta za razgovore koje automatski krugovi vode
	// zajedno (najviseOdlaznih): krug ne čeka prethodni, pa se preklapaju
	mjestaKruga chan struct{}
	josKoraka   sync.Map // nodeID → bool
	// korak je prijavljeni dodatni korak razgovora (PrijaviKorak); nil bez
	// prijave
	korak atomic.Pointer[PrijavaKoraka]
	// brisanje su koraci brisanja kanala koje je prijavila aplikacija
	// (PrijaviBrisanje); nil bez prijave, pa se nijedan kanal ne briše
	brisanje atomic.Pointer[PrijavaBrisanja]
	// omotPosla označava poslove razmjene za snimku potrošnje
	// (oznake_poslova.go); nil bez omota
	omotPosla atomic.Pointer[OmotPosla]
	// polja su polja znanja aplikacije (PrijaviPoljeZnanja), redom prijave;
	// poljaMu čuva samo prijavu
	polja   atomic.Pointer[[]poljeZnanja]
	poljaMu sync.Mutex
	db      *sql.DB
	rec     *ledger.Recorder
	node    *Node
	ports   Ports

	mu      sync.Mutex
	pending *syncnet.PairResult // uparivanje koje čeka odluku čovjeka
	// pozvao: uparivanje koje čeka odluku ovaj je čvor započeo pozivom
	// (DialPair), a nije čekao poziv (StartListening)
	pozvao  bool
	pairErr error
	waiting context.CancelFunc // aktivni Listen, ako čeka
	// cekanje je redni broj zadnjeg čekanja (StartListening) ili poziva
	// (DialPair). Uparivanje na odluku stavlja samo ono zadnje
	// (staviNaOdluku); prekinuto po njemu zna da je zamijenjeno
	cekanje uint64
	// zove je adresa na koju upravo traje poziv s rednim brojem zoveBroj
	// (DialPair); vrijedi dok je taj broj zadnji (cekanje)
	zove     string
	zoveBroj uint64

	// mreža kojoj čvor pripada; nil dok ga netko ne primi ili dok je ne osnuje
	network  *syncnet.NetworkKey
	joinedAt time.Time

	// onApplied osvježava površinu iz primljenih verzija; zna ga sloj
	// koji zna entitete (repository.ApplyVersions)
	onApplied func(ctx context.Context, versions []ledger.Version) error

	// accept propušta ono što ovaj čvor uopće želi držati. Terenski uređaj
	// ne treba stoljeće očitanja svih letvi u zemlji, pa ono što ovdje
	// otpadne ne ulazi ni u knjigu ni na površinu.
	accept func(ledger.Version) bool

	// spremiste sadržaja: PDF-ovi i slike koje razmjena prenosi po otisku,
	// nakon verzija, prema razini pretplate
	spremiste *blobs.Spremiste

	// tunel prima razmjenu kroz web sučelje (WebSocket), za čvorove koji
	// izvana smiju samo na web
	tunel *syncnet.Tunel
	// tunelKlijent zove druge čvorove kroz njihov tunel; nulta vrijednost
	// spaja se kao i do sada (sustavni certifikati)
	tunelKlijent syncnet.KlijentTunela
	// ograde primanja (Serve). Tunel ima svoju: kroz njega dolazi bilo tko
	// s interneta, pa njegova rukovanja ne smiju zauzeti mjesta porta u
	// lokalnoj mreži. Mjesta za razmjene dijele. Drži ih servis, a ne
	// pojedina slušalica, da nova vrata primanja (npr. QUIC) dijele ista
	// mjesta.
	ogradaPorta, ogradaTunela *syncnet.Ograda
	// veze: zadnji pokušaji spajanja po adresi drugog računala i put zadnje
	// veze s njim, samo u memoriji (pokusaji.go)
	veze pamcenjeVeza

	// uloge koje aplikacija zna (PrijaviUloge) i uključene uloge ovog
	// računala za mrežu, redom poznatih (uloge.go)
	poznate         atomic.Pointer[[]string]
	uloge           atomic.Pointer[[]string]
	naPromjenuUloga func([]string)
	// promjenaClanstva se zove kad stignu ili se ovdje zapišu članstva,
	// ovlasti ili opozivi (sastajalište tada provjeri prijave; signal_cvora.go)
	promjenaClanstva atomic.Pointer[func()]

	// izdanje programa i puna oznaka gradnje, za razmjenu (PostaviProgram)
	program, gradnja string
	// zadnja drukčija inačica programa zapisana u dnevnik, po čvoru
	javljenaInacica sync.Map
	// bilješke dolaznih razmjena koje čekaju bravu upisa (zabiljeziKasnije)
	biljeske biljeskeNaCekanju
	// zapisi čvorova čiji je ključ drukčiji od članstva već zapisani u
	// dnevnik (javiDrugiKljuc)
	javljenKljuc sync.Map
	// dva računala s valjanim članstvom pod istim imenom, već zapisana u
	// dnevnik (javiSukob)
	javljenSukob sync.Map
	// javljeniNecitljivi su zapisi koji se ne daju pročitati, a već su u
	// dnevniku (javiPreskocen)
	javljeniNecitljivi sync.Map
	// neispravne su version_id verzija iz vlastite knjige koje razmjena ne
	// šalje (zaSlanje); broj se vidi na ploči. Primljene neispravne su u
	// preskocene.
	neispravne sync.Map
	// necitljivih je koliko knjiga ima verzija s nečitljivim vremenom
	// nastanka (pripremiNecitljive)
	necitljivih atomic.Int64
	// preskocene su primljene neispravne verzije (ledger.Ispravna) koje su
	// već zapisane u dnevnik (preskociNeispravne); na ploči se ne broje.
	// Pamti ih se najviše najvisePreskocenih (brojPreskocenih).
	preskocene      sync.Map
	brojPreskocenih atomic.Int64
	// strogiEntiteti su entiteti prava i mreže (PostaviStrogePotpise)
	strogiEntiteti map[string]bool
	// popravljivNastanak su vrste zapisa kojima se nemoguće vrijeme nastanka
	// pri primanju popravlja (PostaviPopravakNastanka)
	popravljivNastanak map[string]bool
	// samostalni su provjere zapisa aplikacije koji vrijede sami za sebe, po
	// entitetu (PrijaviSamostalne)
	samostalni map[string]ProvjeraZapisa
	// satiDrugih su autori čije su verzije nedavno stigle s vremenom
	// predaleko ispred sata ovog računala (sat_drugih.go); samo u memoriji
	satiDrugih satiDrugih
	// satGranice je vrijeme koje ovo računalo javlja uz granicu; nil: sat
	// računala (mojSat). Mijenjaju ga samo testovi, prije prvog razgovora.
	satGranice func() time.Time
	// objave su uparivanja čiji podaci o drugom računalu još nisu otišli u
	// knjigu (objava_cvora.go)
	objave objaveNaCekanju

	every    time.Duration // razmak automatske sinkronizacije (0 = isključena)
	autoOn   bool
	wantsAll bool // prati sve kanale (uredski čvor)
	// zapisIshoda zapisuje ishod razmjene koja je krenula sama
	// (PostaviZapisIshoda); nil = zadani zapis
	zapisIshoda atomic.Pointer[ZapisIshoda]
	// bezAdrese su računala za koja je u dnevniku već zapisano da im nema
	// nijedne adrese (vecBezAdrese)
	bezAdrese sync.Map
	// autoCtx je kontekst automatske sinkronizacije (RunAutoSync); nil dok
	// nije uključena. U njemu ide i razmjena odmah nakon uparivanja.
	autoCtx context.Context
	// nakonUparenja su razmjene koje je uparivanje pokrenulo u pozadini
	nakonUparenja sync.WaitGroup

	// tailscaleAdrese čita Tailscale adrese ovog računala; nil znači
	// zadaneTailscaleAdrese. Test njime daje čvoru izmišljene adrese.
	tailscaleAdrese func() []netip.Addr
	// dial otvara TCP vezu do drugog čvora (razmjena i uparivanje); nil je
	// obična veza. Test njime vezu preruši, npr. u vezu preko Tailscalea.
	dial func(ctx context.Context, adresa string) (net.Conn, error)
	// slusaj čeka poziv za uparivanje (StartListening); nil je
	// razmjena.Listen na portu uparivanja. Test njime čekanje drži bez mreže.
	slusaj func(ctx context.Context) (*syncnet.PairResult, error)
	// pronadji proba lokalnu mrežu (Discover); nil je razmjena.Discover. Test
	// njime glumi odgovore i grešku.
	pronadji func(protocol string, timeout time.Duration, port int) ([]syncnet.Found, error)
	// trazi pita lokalnu mrežu gdje su tražena računala (nadjiUMrezi); nil
	// je razmjena.Pronadji. Test njime glumi odgovor.
	trazi func(protocol string, timeout time.Duration, port int, trazeni []string) ([]syncnet.Found, error)
	// lan je zajednički nalaz pronalaženja (nalaz_mreze.go)
	lan nalazMreze
	// odbijenoOcisceno je dan (UTC) kad je zapis odbijenog zadnji put
	// očišćen od starih redaka (odbijeno.go)
	odbijenoOcisceno atomic.Value
	// vrataOdbila su veze odbijene na vratima koje čekaju upis (odbijeno.go)
	vrataOdbila zbrojVrata
	// obnovaTece: obnova uz razmjenu ide u jednoj razmjeni odjednom, a
	// javljenaObnova pamti zahtjeve čija je neuspjela obnova već u dnevniku
	// (obnova.go)
	obnovaTece sync.Mutex
	// opozivObnova: opoziv vlastitih obnova piše se jednom, i kad opoziv
	// stigne u dvije razmjene odjednom (opozoviSvojeObnove)
	opozivObnova   sync.Mutex
	javljenaObnova sync.Map
	// novaObavijest potakne slanje obavijesti kad nastane događaj s ključem
	// mreže (kljuc_dogadjaj.go: KadNovaObavijest)
	novaObavijest func()
	// objavi je glasnik pronalaženja (Announce); nil je razmjena.Announce.
	// Test njime glumi glasnika koji padne.
	objavi func(ctx context.Context) error
	// uticnicaGlasnika je UDP utičnica glasnika; nil je port pronalaženja iz
	// Ports. Test njome daje utičnicu koju je sam otvorio, kao slusalica:
	// port koji test oslobodi da bi ga glasnik zauzeo može u tom razmaku
	// uzeti drugi proces. Glasnik je zatvori
	// kad stane.
	uticnicaGlasnika net.PacketConn
	// slusalica prima razmjene (Serve); nil je TCP port razmjene iz Ports.
	// Test njome daje slušalicu koju je sam otvorio, pa port od izbora do
	// kraja testa ne može uzeti nitko drugi.
	slusalica net.Listener
	// katalog su vrste zapisa koje čvor javlja u granici (mojKatalog); nil
	// je ledger.Katalog. Popis poznatih entiteta u ledgeru zajednički je
	// cijelom procesu i ne vraća se, pa test katalog daje ovuda.
	katalog func() map[string]int
	// brava upisa primljenog (upis.go); nastaje pri prvoj upotrebi
	upis       chan struct{}
	upisJednom sync.Once

	// bezTailscalea: [sync] tailscale = false (vidi PostaviTailscale)
	bezTailscalea atomic.Bool
	// čvorovi za koje je odbijena razmjena na Tailscale adresi već zapisana u dnevnik
	javljenTailscale sync.Map

	// odbijene je ono što je ovaj čvor odbio od drugih, po pošiljatelju
	// (granica_odbijenih.go); stanjePrihvata kaže o čemu ovisi što accept
	// odbija (PostaviStanjePrihvata), a satOdbijenih je njezin sat: nil je
	// time.Now, test njime pomiče vrijeme
	odbijene       pamcenjeOdbijenih
	stanjePrihvata func() (narastaj uint64, rub time.Time)
	satOdbijenih   func() time.Time
	// satOpoziva je sat trenutka koji nosi opoziv (sadOpoziva): nil je
	// time.Now, test njime zaustavi vrijeme pa oznaku opoziva zna unaprijed
	satOpoziva func() time.Time
	// uvozi su narastaj uvoza i što su druga računala nakon uvoza dobila
	// (granica_nakon_uvoza.go)
	uvozi pamcenjeUvoza
	// mogucnosti su oznake koje čvor javlja u granici (mojeMogucnosti); nil
	// su oznake ovog programa (prednost) uz web/1 (mojeMogucnosti). Test
	// njime glumi čvor bez neke oznake.
	mogucnosti func() []string
	// rupeMijenja raste kad nekom ključu u zapisu rupa naraste raspon za
	// koji ovo računalo ne jamči (rupe.go); pravilo je pravilo čuvanja
	// (PostaviPraviloPrihvata, rupe_pravilo.go), nil je bez pravila:
	// nema ograde i ništa se ne zapisuje
	rupeMijenja atomic.Uint64
	pravilo     PraviloPrihvata
	// pretplate tumače pravila pretplate (PostaviPretplate,
	// pretplate_pitanja.go); nil: bez vlastitih pravila, tuđa samo zajednički kanal
	pretplate Pretplate

	// protokolMreze je [sync] protokol (PostaviProtokol); nil je Protocol
	protokolMreze atomic.Pointer[string]
	// zonaDnevnika je zona datuma u dnevniku (PostaviZonuDnevnika); nil je UTC
	zonaDnevnika atomic.Pointer[time.Location]

	// WEB sync (priprema_weba.go): WEB sync na UDP utičnici programa, nil
	// dok ga nema; pripreme u pozadini i pauze po paru; ograda WEB synca,
	// koja dijeli mjesta za razmjene s portom i tunelom. izlazUDP je
	// izlazna adresa prema adresi (nil: pita sustav); test njime glumi put
	// kroz Tailscale.
	web       atomic.Pointer[webSyncServisa]
	pripreme  pripremeWeba
	ogradaWeb *syncnet.Ograda
	izlazUDP  func(netip.AddrPort) (netip.Addr, error)
}

func (s *Service) autoSync() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.autoOn
}

func NewService(db *sql.DB, rec *ledger.Recorder, node *Node, ports Ports) (*Service, error) {
	s := &Service{db: db, rec: rec, node: node, ports: ports, mjestaKruga: make(chan struct{}, najviseOdlaznih), tunel: syncnet.NoviTunel(), ogradaPorta: syncnet.NovaOgrada()}
	s.ogradaTunela = syncnet.NovaOgradaTunela(s.ogradaPorta)
	s.ogradaWeb = syncnet.NovaOgradaTunela(s.ogradaPorta) // WEB sync rukovanja ne broji u ogradi, a mjesta za razmjene dijeli
	s.ogradaPorta.KadOdbije(s.naVratima(PutVrataPort))
	s.ogradaTunela.KadOdbije(s.naVratima(PutVrataTunel))
	s.ogradaWeb.KadOdbije(s.naVratima(PutVrataWeb))
	// Potpis pokriva samo polja koja program zna, pa se tuđa polja iz ranije
	// verzije istog zapisa ne smiju prepisati u novu
	ledger.BezPrijenosaPolja(EntityOpozivi, EntityMemberships, EntityOvlasti, EntityZahtjeviObnove)
	if err := s.loadNetwork(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) Node() *Node  { return s.node }
func (s *Service) Ports() Ports { return s.ports }

// PostaviProgram pamti izdanje programa (npr. 0.0.24-alfa) i punu oznaku
// gradnje; oboje putuje drugim čvorovima u razmjeni, da ploča pokaže tko
// radi na starijem programu
func (s *Service) PostaviProgram(program, gradnja string) {
	s.mu.Lock()
	s.program, s.gradnja = program, gradnja
	s.mu.Unlock()
}

// Program vraća izdanje i punu oznaku gradnje ovog čvora
func (s *Service) Program() (program, gradnja string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.program, s.gradnja
}

// ---------- poznati čvorovi ----------

// ListPeers vraća druge čvorove. Vlastiti zapis (kad ga razmjena vrati)
// nije partner za razmjenu, pa se ne navodi; do njega vodi SelfPeer.
func (s *Service) ListPeers(ctx context.Context) ([]Peer, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT node_id, name, public_key, addresses, is_bootstrap, last_seen, last_sync, last_sync_note, created_at
		FROM peers WHERE node_id <> ? ORDER BY is_bootstrap DESC, name COLLATE NOCASE`, s.node.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SelfPeer je zapis ovog čvora kakav putuje drugima: identitet iz ključa,
// javne adrese i izloženost iz baze kad su upisane. Njime ured objavljuje
// domenu na kojoj ga svi mogu naći.
func (s *Service) SelfPeer(ctx context.Context) (Peer, error) {
	stored, err := s.GetPeer(ctx, s.node.ID)
	return s.sebeIz(stored), err
}

// sebeIz je zapis ovog čvora uz adrese i izloženost iz zatečenog zapisa.
// Naziv je iz postave, a kad ga ondje nema, iz zatečenog zapisa: prazan bi
// iz potvrde primanja ili uz novu adresu obrisao naziv na svim računalima.
func (s *Service) sebeIz(stored *Peer) Peer {
	self := Peer{NodeID: s.node.ID, Name: s.node.Name, PublicKey: s.node.PublicKey(), Addresses: []string{}}
	if stored != nil {
		self.Name = cmp.Or(self.Name, stored.Name)
		self.Addresses, self.IsBootstrap, self.CreatedAt = stored.Addresses, stored.IsBootstrap, stored.CreatedAt
	}
	return self
}

// PublicAddress dodaje ili miče javnu adresu čvora (domenu ili IP s portom
// razmjene) i označava ga stalno izloženim dok ima bar jednu. Vrijedi i za
// ovaj čvor: tako ured objavi svoju domenu, a zapis stigne svima razmjenom.
func (s *Service) PublicAddress(ctx context.Context, nodeID, add, remove string) (*Peer, error) {
	return s.IzmijeniCvor(ctx, nodeID, func(known *Peer) (*Peer, error) {
		var p Peer
		if nodeID == s.node.ID {
			p = s.sebeIz(known)
		} else if known == nil {
			return nil, fmt.Errorf("čvor %s nije poznat — prvo ga upari", nodeID)
		} else {
			p = *known
		}
		add, remove := strings.TrimSpace(add), strings.TrimSpace(remove)
		if add != "" {
			if err := s.dodajAdresu(&p, add); err != nil {
				return nil, err
			}
		}
		if remove != "" {
			var keep []string
			for _, a := range p.Addresses {
				host, _, splitErr := net.SplitHostPort(a)
				if a == remove || (splitErr == nil && host == remove) {
					continue
				}
				keep = append(keep, a)
			}
			p.Addresses = dedupe(keep)
		}
		p.IsBootstrap = len(p.Addresses) > 0 && (p.IsBootstrap || add != "")
		return &p, nil
	})
}

// dodajAdresu dodaje čvoru adresu koju je upisao čovjek. Tailscale adresa
// se ne prima: popis adresa dobivaju svi čvorovi mreže, a Tailscale je
// osobna mreža. Ovaj čvor je zapamti kad se preko nje upari (tailscale.go).
func (s *Service) dodajAdresu(p *Peer, add string) error {
	if jeTailscaleAdresa(add) {
		return fmt.Errorf("Tailscale adresa se ne upisuje među adrese čvora: popis adresa dobivaju svi čvorovi mreže. Da dva tvoja čvora s Tailscaleom razmjenjuju preko njega, upari ih jednom preko Tailscale adrese; adresa tada ostaje samo na ovom računalu")
	}
	if syncnet.JeAdresaTunela(add) {
		// razmjena kroz web tunel (Cloudflare): https://domena
		t, err := syncnet.NormalizirajTunel(add)
		if err != nil {
			return err
		}
		p.Addresses = dedupe(append(p.Addresses, t))
		return nil
	}
	if strings.ContainsAny(add, " /\\") {
		return fmt.Errorf("adresa je naziv ili IP računala, po želji s portom (npr. 10.0.0.5:4710), ili javna adresa čvora koja počinje s https://, za razmjenu kroz web tunel")
	}
	p.Addresses = dedupe(append(p.Addresses, withPort(add, s.exchangePortOf(*p))))
	return nil
}

// exchangePortOf je port razmjene čvora za adresu bez porta: vlastiti port
// za ovaj čvor, port iz već poznate adrese za tuđi, inače zadani
func (s *Service) exchangePortOf(p Peer) string {
	if p.NodeID == s.node.ID {
		return fmt.Sprint(s.ports.Exchange)
	}
	for _, a := range p.Addresses {
		if _, port, err := net.SplitHostPort(a); err == nil && jePort(port) {
			return port
		}
	}
	return fmt.Sprint(DefaultExchangePort)
}

// jePort javlja je li tekst port: broj od 1 do 65535. Adresa tunela i
// adresa koja nije IP prođu kroz net.SplitHostPort bez greške: iz
// „https://cop.example.test” izađe port „//cop.example.test”, a iz „p2p:x” „x”.
func jePort(p string) bool {
	n, err := strconv.ParseUint(p, 10, 16)
	return err == nil && n > 0
}

func (s *Service) GetPeer(ctx context.Context, nodeID string) (*Peer, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT node_id, name, public_key, addresses, is_bootstrap, last_seen, last_sync, last_sync_note, created_at
		FROM peers WHERE node_id = ?`, nodeID)
	p, err := scanPeer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func scanPeer(scanner interface{ Scan(...any) error }) (Peer, error) {
	var p Peer
	var addrs string
	var bootstrap int
	var lastSeen, lastSync vrijemeCvora
	upisan := ledger.VrijemeIzBaze{T: &p.CreatedAt}
	err := scanner.Scan(&p.NodeID, &p.Name, &p.PublicKey, &addrs, &bootstrap, &lastSeen, &lastSync, &p.LastSyncNote, &upisan)
	if err == nil {
		err = citljivo(EntityPeers, p.NodeID, upisan)
	}
	if err != nil && !errors.As(err, new(*necitljivoVrijeme)) {
		return p, err
	}
	_ = json.Unmarshal([]byte(addrs), &p.Addresses)
	// Tailscale adresu u zapis mogao je donijeti stariji program; ovaj je ne
	// pokazuje, ne zove i ne prenosi dalje
	p.Addresses = bezTailscalea(p.Addresses)
	p.IsBootstrap = bootstrap != 0
	p.LastSeen, p.LastSync = lastSeen.kad, lastSync.kad
	return p, nil
}

// vrijemeCvora je neobavezno vrijeme iz zapisa čvora. Služi samo za prikaz,
// pa se vrijeme koje se ne da pročitati uzima kao da ga nema.
type vrijemeCvora struct{ kad *time.Time }

// Scan je sql.Scanner
func (v *vrijemeCvora) Scan(vrijednost any) error {
	v.kad = nil
	if vrijednost == nil {
		return nil
	}
	var kad time.Time
	citanje := ledger.VrijemeIzBaze{T: &kad}
	if err := citanje.Scan(vrijednost); err != nil {
		return err
	}
	switch err := citljivo(EntityPeers, "", citanje); {
	case err == nil:
		v.kad = &kad
	case !errors.As(err, new(*necitljivoVrijeme)):
		return err
	}
	return nil
}

// SavePeer upisuje ili osvježava poznati čvor i ostavlja verziju u knjizi
func (s *Service) SavePeer(ctx context.Context, p Peer) error {
	return s.spremiCvorUz(ctx, p, nil)
}

// spremiCvorUz je SavePeer koji u istoj transakciji upiše i uz, kad ga ima
func (s *Service) spremiCvorUz(ctx context.Context, p Peer, uz func(*sql.Tx) error) error {
	if err := provjeriCvor(p); err != nil {
		return err
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	// Zapis čvora putuje knjigom svima, a Tailscale je osobna mreža: njegove
	// adrese ne ulaze ni u zapis ni u knjigu (vidi tailscale.go)
	p.Addresses = bezTailscalea(p.Addresses)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.upisiCvorTx(ctx, tx, p); err != nil {
		return err
	}
	if err := upisiUz(tx, uz); err != nil {
		return err
	}
	return tx.Commit()
}

// provjeriCvor: zapis čvora mora imati ime i ispravan ključ
func provjeriCvor(p Peer) error {
	if p.NodeID == "" || p.PublicKey == "" {
		return fmt.Errorf("čvor bez identifikatora ili ključa")
	}
	if _, err := syncnet.ParsePublicKey(p.PublicKey); err != nil {
		return fmt.Errorf("neispravan javni ključ čvora: %w", err)
	}
	return nil
}

// upisiCvorTx upiše čvor u tablicu, a u knjigu kad se promijenilo ono što
// drugi čvorovi trebaju znati (cvorZaKnjigu)
func (s *Service) upisiCvorTx(ctx context.Context, tx *sql.Tx, p Peer) error {
	addrs, _ := json.Marshal(dedupe(p.Addresses)) // popis tekstova uvijek se da zapisati
	promijenjen, err := cvorZaKnjigu(ctx, tx, p, string(addrs))
	if err != nil {
		return err
	}
	if err := upisiRedakCvora(ctx, tx, p, string(addrs)); err != nil || !promijenjen {
		return err
	}
	shared := p
	shared.LastSeen, shared.LastSync, shared.LastSyncNote = nil, nil, ""
	_, err = s.rec.Record(ctx, tx, EntityPeers, p.NodeID, shared)
	return err
}

// upisiRedakCvora upiše čvor samo u tablicu, s adresama kako se zapisuju
func upisiRedakCvora(ctx context.Context, tx *sql.Tx, p Peer, adrese string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO peers (node_id, name, public_key, addresses, is_bootstrap, last_seen, last_sync, last_sync_note, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			name = excluded.name, public_key = excluded.public_key, addresses = excluded.addresses,
			is_bootstrap = excluded.is_bootstrap, last_seen = excluded.last_seen,
			last_sync = excluded.last_sync, last_sync_note = excluded.last_sync_note
	`, p.NodeID, p.Name, p.PublicKey, adrese, boolInt(p.IsBootstrap), utcIliNull(p.LastSeen), utcIliNull(p.LastSync), p.LastSyncNote, p.CreatedAt.UTC())
	if err != nil {
		return fmt.Errorf("greška pri spremanju čvora %s: %w", p.NodeID, err)
	}
	return nil
}

// cvorZaKnjigu javlja treba li čvoru p, s adresama kako se zapisuju, nova
// verzija. Verziju zaslužuje samo ono što drugi čvorovi trebaju znati: naziv,
// ključ, adrese, izloženost. Bilješke "zadnji put viđen / sinkroniziran"
// opisuju odnos DVA čvora i ne putuju — inače bi svaka razmjena rađala
// verziju koja se u sljedećoj razmjeni vraća, u beskraj. Isti zapis ide u
// knjigu i kad u njoj nema živ (zivUKnjizi): zna ga samo ovo računalo
// (spremiSamoOvdje), pa ga drugi tek trebaju dobiti.
func cvorZaKnjigu(ctx context.Context, tx *sql.Tx, p Peer, adrese string) (bool, error) {
	type podaci struct {
		ime, kljuc, adrese string
		izlozen            int
	}
	var prije podaci
	err := tx.QueryRowContext(ctx, `SELECT name, public_key, addresses, is_bootstrap FROM peers WHERE node_id = ?`, p.NodeID).
		Scan(&prije.ime, &prije.kljuc, &prije.adrese, &prije.izlozen)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if prije.kljuc != p.PublicKey {
		// isto ime, drugo računalo (ili isto računalo s novim ključem):
		// ključ se ne prepisuje; stari čvor se najprije zaboravi
		return false, fmt.Errorf("%w: %s", ErrIstoImeDrugiKljuc, p.NodeID)
	}
	if prije != (podaci{p.Name, p.PublicKey, adrese, boolInt(p.IsBootstrap)}) {
		return true, nil
	}
	ziv, err := zivUKnjizi(ctx, tx, p.NodeID)
	return !ziv && err == nil, err
}

// zivUKnjizi: zadnja verzija zapisa o čvoru u knjizi nije brisanje. Verzija s
// nečitljivim vremenom nastanka se ne broji (ledger.UvjetVremena).
func zivUKnjizi(ctx context.Context, tx ledger.Execer, nodeID string) (ziv bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM record_versions WHERE archived = 0 AND version_id =
		(SELECT MAX(version_id) FROM record_versions WHERE entity = ? AND entity_id = ? AND `+ledger.UvjetVremena("created_at")+`))`,
		EntityPeers, nodeID).Scan(&ziv)
	return ziv, err
}

// IzmijeniCvor pročita zapis čvora (nil kad ga nema), preda ga izmjeni i
// spremi ono što izmjena vrati (nil: ništa), sve pod bravom upisa. Pod
// istom bravom razmjena upisuje primljene zapise čvorova i bilješke o
// razmjeni (zabiljezi). Bez nje bi izmjena zapisa pročitanog prije
// primljenog spremila stari zapis kao novu verziju, a ta bi primljeno
// pregazila i na ostalim čvorovima.
func (s *Service) IzmijeniCvor(ctx context.Context, nodeID string, izmjena func(*Peer) (*Peer, error)) (*Peer, error) {
	return s.izmijeniPodBravom(ctx, nodeID, izmjena, s.SavePeer)
}

// izmijeniPodBravom je IzmijeniCvor koji izmijenjeni zapis sprema kroz spremi
func (s *Service) izmijeniPodBravom(ctx context.Context, nodeID string, izmjena func(*Peer) (*Peer, error), spremi func(context.Context, Peer) error) (*Peer, error) {
	if err := s.uzmiBravu(ctx); err != nil {
		return nil, err
	}
	defer s.pustiBravu()
	zatecen, err := s.GetPeer(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	p, err := izmjena(zatecen)
	if err != nil || p == nil {
		return p, err
	}
	if err := spremi(ctx, *p); err != nil {
		return nil, err
	}
	return p, nil
}

// ErrIstoImeDrugiKljuc: poznati čvor tog imena ima drugi ključ
var ErrIstoImeDrugiKljuc = errors.New("ime već ima drugo računalo u mreži (drugi ključ)")

// provjeriImeDrugog odbija uparivanje s čvorom koji nosi ime ovog čvora ili
// ime poznatog čvora, odnosno člana mreže, s drugim ključem. Ključ člana je
// iz članstva koje za to ime vrijedi (kljucClana): krivotvoreno, isteklo ili
// opozvano članstvo ime ne zauzima.
func (s *Service) provjeriImeDrugog(ctx context.Context, id string, kljuc ed25519.PublicKey) error {
	if id == s.node.ID {
		return fmt.Errorf("drugo računalo nosi isto ime kao ovo (%s); svaki čvor treba svoje ime: drugo računalo instaliraj ponovno s drugim imenom", id)
	}
	k := syncnet.PublicKeyString(kljuc)
	poruka := fmt.Errorf("ime %s već ima drugo računalo u mreži; izaberi drugo ime, a ako je to isto računalo s novim ključem, najprije ga zaboravi i opozovi mu članstvo", id)
	// greška čitanja nije "nema sukoba": tada se ime ne prihvaća
	p, err := s.GetPeer(ctx, id)
	if err != nil {
		return fmt.Errorf("ime %s se ne može provjeriti: %w", id, err)
	}
	if p != nil && p.PublicKey != k {
		return poruka
	}
	clanski, err := s.kljucClana(ctx, id)
	if err != nil && !errors.Is(err, errNijeClan) {
		return fmt.Errorf("ime %s se ne može provjeriti: %w", id, err)
	}
	if err == nil && !clanski.Equal(kljuc) {
		return poruka
	}
	return nil
}

// ForgetPeer uklanja čvor s popisa; u knjizi ostaje arhiviran. Ovaj čvor
// ne zaboravlja sam sebe: svoje adrese miče kroz PublicAddress.
func (s *Service) ForgetPeer(ctx context.Context, nodeID string) error {
	if nodeID == s.node.ID {
		return errors.New("Ovo računalo ne može zaboraviti samo sebe. Svoju adresu za razmjenu makni u Administraciji › Ovo računalo i mreža, pod Domenski čvorovi.")
	}
	// granica odbijenih zaboravi se cijela, i kad brisanje ne uspije:
	// zaboraviti previše košta samo jedno ponovno slanje. Pokušaji
	// spajanja, put zadnje veze i tvrdnje o adresama (pokusaji.go) zaborave
	// se također i kad brisanje ne uspije: do sljedećeg spajanja ih samo nema.
	defer s.zaboraviOdbijene()
	defer s.zaboraviPokusaje(nodeID)
	defer s.objave.zaboravi(nodeID)
	p, err := s.GetPeer(ctx, nodeID)
	if err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("čvor %s nije poznat", nodeID)
	}
	err = s.uTransakciji(ctx, func(tx *sql.Tx) error {
		if err := obrisiZapisCvora(ctx, tx, nodeID); err != nil {
			return err
		}
		// Spomenik putuje svima, kao i verzija iz SavePeer: bilješke o
		// razmjeni opisuju odnos dvaju čvorova i ne putuju. U bilješci o
		// grešci zna stajati i adresa koju svi ne smiju vidjeti (npr.
		// Tailscale).
		p.LastSeen, p.LastSync, p.LastSyncNote = nil, nil, ""
		_, err := s.rec.Archive(ctx, tx, EntityPeers, nodeID, p)
		return err
	})
	if errors.Is(err, ledger.ErrNovijaShema) {
		return zaboravNovijegError{nodeID: nodeID, err: err}
	}
	return err
}

// zaboravNovijegError: zapis o čvoru napisao je noviji program, pa ga ovaj
// ne smije ni arhivirati
type zaboravNovijegError struct {
	nodeID string
	err    error
}

func (e zaboravNovijegError) Error() string {
	return fmt.Sprintf("Računalo %s nije zaboravljeno: podatke o njemu zapisao je noviji program. Najprije nadogradi program na ovom računalu, pa ga zaboravi.", e.nodeID)
}

func (e zaboravNovijegError) Unwrap() error { return e.err }

// obrisiZapisCvora briše zapis čvora koji ovaj čvor zaboravlja, adrese koje
// je o njemu naučio (naucene_adrese.go) i put razmjene s brojačima
// (put_razmjene.go). Ako se pod istim imenom upari drugo računalo, ovo ne
// zove adrese starog i ne nasljeđuje njegov put.
func obrisiZapisCvora(ctx context.Context, tx *sql.Tx, nodeID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM peers WHERE node_id = ?`, nodeID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE peer_sync SET adrese = '', put = '', put_privatna = 0, rtt_ms = 0, put_od = NULL,
		put_razlog = '', put_pokusaji = 0, put_uspjesi = 0, put_neuspjesi = 0, put_primljeno = 0, put_poslano = 0, zadnji_zvao = '',
		priprema_pokusaji = 0, priprema_uspjesi = 0, priprema_neuspjesi = 0, uloge = '' WHERE node_id = ?`, nodeID)
	return err
}

// peerByKey je poznati čvor koji je u razmjeni dokazao ključ pub, po istoj
// odluci po kojoj su ga vrata razmjene pustila (oznakaDokazanog): po
// članstvu, ili po potvrdi iz certifikata (vj) dok članstvo ovdje još
// nije. Ključ u zapisu čvora to ne kaže, jer zapis piše i šalje bilo koji
// član (dva zapisa mogu nositi isti ključ). nil kad računalo nije član ili
// ovaj čvor nema njegov zapis.
func (s *Service) peerByKey(ctx context.Context, pub ed25519.PublicKey, vj []byte) (*Peer, error) {
	// uz grešku je oznaka prazna
	id, err := s.oznakaDokazanog(ctx, pub, vj)
	if id == "" {
		return nil, err
	}
	return s.GetPeer(ctx, id)
}

// ---------- pronalaženje na lokalnoj mreži ----------

// beacon je ono što glasnik javlja o ovom čvoru; port uparivanja samo dok
// čvor čeka uparivanje
func (s *Service) beacon() syncnet.Beacon {
	b := syncnet.Beacon{DeviceID: s.node.ID, Name: s.node.Name, ExchangePort: s.ports.Exchange}
	s.mu.Lock()
	if s.waiting != nil {
		b.PairPort = s.ports.Pair
	}
	s.mu.Unlock()
	return b
}

// Discovered je čvor viđen na lokalnoj mreži, uz naznaku je li već poznat
type Discovered struct {
	syncnet.Found
	Known bool `json:"known"`
}

// Discover proba lokalnu mrežu i vraća goCOP čvorove koji su se javili.
// Adresa poznatog čvora (laptop se preselio) ne ide u njegov zapis: to je
// samo tvrdnja, koju razmjena nazove kad dođe na red (zapamtiTvrdnju).
func (s *Service) Discover(ctx context.Context, timeout time.Duration) ([]Discovered, error) {
	found, err := s.pronadjiUMrezi(timeout)
	if err != nil {
		return nil, err
	}
	var out []Discovered
	for _, f := range found {
		if f.DeviceID == s.node.ID {
			continue
		}
		known, _ := s.GetPeer(ctx, f.DeviceID)
		if known != nil {
			s.zapamtiTvrdnju(ctx, f)
		}
		out = append(out, Discovered{Found: f, Known: known != nil})
	}
	return out, nil
}

// pronadjiUMrezi proba lokalnu mrežu (s.pronadji, inače razmjena.Discover)
func (s *Service) pronadjiUMrezi(timeout time.Duration) ([]syncnet.Found, error) {
	if s.pronadji != nil {
		return s.pronadji(s.protokol(), timeout, s.ports.Discovery)
	}
	return syncnet.Discover(s.protokol(), timeout, s.ports.Discovery)
}

// ---------- uparivanje ----------

// PairStatus je stanje uparivanja za ekran
type PairStatus struct {
	Waiting  bool          `json:"waiting"` // ovaj čvor čeka da ga netko nazove
	Pending  bool          `json:"pending"` // netko se javio, čeka odluku
	SAS      string        `json:"sas,omitempty"`
	Peer     syncnet.Hello `json:"peer,omitempty"`
	PeerHost string        `json:"peer_host,omitempty"`
	Error    string        `json:"error,omitempty"`
}

func (s *Service) PairStatus() PairStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := PairStatus{Waiting: s.waiting != nil, Pending: s.pending != nil}
	if s.pending != nil {
		st.SAS, st.Peer, st.PeerHost = s.pending.SAS, s.pending.Peer, s.pending.PeerHost()
	}
	if s.pairErr != nil {
		st.Error = s.pairErr.Error()
	}
	return st
}

// StartListening čeka da drugi čvor nazove ovaj; kad se javi, uparivanje
// čeka odluku čovjeka (PairStatus.Pending + SAS)
func (s *Service) StartListening() error {
	s.mu.Lock()
	if s.waiting != nil || s.pending != nil {
		s.mu.Unlock()
		return ErrUparivanjeUTijeku
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	s.waiting = cancel
	s.pairErr = nil
	s.cekanje++
	moje := s.cekanje
	s.mu.Unlock()

	go func() {
		res, err := s.slusajUparivanje(ctx)
		s.zavrsiCekanje(moje, res, err)
	}()
	return nil
}

// zavrsiCekanje bilježi kako je završilo čekanje s rednim brojem moje.
// Prekinuto čekanje koje je u međuvremenu zamijenilo novo ne dira ništa:
// inače bi obrisalo zapis novog čekanja, pa ga StopListening ne bi mogao
// prekinuti, a čvor ne bi javljao da čeka. Poziv koji je takvo čekanje
// dočekalo se odbija.
func (s *Service) zavrsiCekanje(moje uint64, res *syncnet.PairResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if moje == s.cekanje {
		s.waiting = nil
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			s.pairErr = err
		}
	}
	if err == nil {
		s.staviNaOdluku(moje, res, false)
	}
}

// staviNaOdluku stavlja uparivanje na odluku čovjeka i kaže je li uspjelo.
// Odbija ga kad čekanje ili poziv s rednim brojem moje više nije zadnji i
// kad neko uparivanje već čeka odluku: ono se nikad ne zamjenjuje. Zove se
// pod s.mu.
func (s *Service) staviNaOdluku(moje uint64, res *syncnet.PairResult, pozvao bool) bool {
	if moje != s.cekanje || s.pending != nil {
		odbijPoziv(res)
		return false
	}
	s.pending, s.pozvao = res, pozvao
	return true
}

// odbijPoziv javlja računalu koje je nazvalo da je uparivanje odbijeno i
// zatvara vezu; bez toga bi ono čekalo dvije minute da veza istekne. Finish
// čeka i njegov odgovor, pa ide u svojoj gorutini.
func odbijPoziv(res *syncnet.PairResult) {
	if res != nil {
		go func() { _, _, _ = res.Finish(false, nil) }()
	}
}

// slusajUparivanje čeka poziv drugog čvora na portu uparivanja, ili ga
// čeka test (s.slusaj)
func (s *Service) slusajUparivanje(ctx context.Context) (*syncnet.PairResult, error) {
	if s.slusaj != nil {
		return s.slusaj(ctx)
	}
	return syncnet.Listen(ctx, s.node.key, s.identity(), s.ports.Pair)
}

// StopListening prekida čekanje; poziv koji je ono upravo dočekalo odbija se
func (s *Service) StopListening() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// bez čekanja nema što prekinuti; vlastiti poziv koji traje ide dalje
	if s.waiting != nil {
		s.prekiniCekanje()
	}
}

// prekiniCekanje prekida čekanje, ako traje, i uzima novi redni broj: ni
// čekanje ni poziv započet prije toga više ne stavlja uparivanje na odluku.
// Zove se pod s.mu.
func (s *Service) prekiniCekanje() uint64 {
	if s.waiting != nil {
		s.waiting()
		s.waiting = nil
	}
	s.cekanje++
	return s.cekanje
}

// prekiniUparivanje prekida čekanje i odbija poziv koji čeka odluku. Zove
// se kad čvor dobije ključ mreže ili ovlast za primanje: uparivanje
// započeto prije toga nakon toga ne prima drugo računalo u mrežu.
func (s *Service) prekiniUparivanje() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prekiniCekanje()
	odbijPoziv(s.pending)
	s.pending, s.pozvao = nil, false
}

// DialPair naziva čvor koji čeka; rezultat čeka odluku čovjeka. Čekanje na
// ovom čvoru time prestaje, i kad poziv ne uspije. Poziv koji se prekine
// dok traje (novim čekanjem, novim pozivom ili osnivanjem mreže) odbija se
// i vraća ErrUparivanjePrekinuto. Drugi poziv na istu adresu dok prvi traje
// ne prekida ga, nego vraća ErrPozivTraje. Adrese se uspoređuju doslovno,
// nakon što se dopiše port: ime i IP adresa istog računala su dvije adrese.
func (s *Service) DialPair(ctx context.Context, addr string) error {
	if !strings.Contains(addr, ":") {
		addr = fmt.Sprintf("%s:%d", addr, s.ports.Pair)
	}
	moje, err := s.zapocniPoziv(addr)
	if err != nil {
		return err
	}
	defer s.zavrsiPoziv(moje)
	res, err := s.nazoviUparivanje(ctx, addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.staviNaOdluku(moje, res, true) {
		return ErrUparivanjePrekinuto
	}
	s.pairErr = nil
	return nil
}

// zapocniPoziv prekida čekanje i daje redni broj poziva na adresu addr.
// Odbija ga kad neko uparivanje čeka odluku i kad poziv na istu adresu već
// traje: drugi klik na isti gumb inače bi prekinuo poziv koji uspijeva.
func (s *Service) zapocniPoziv(addr string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		return 0, ErrUparivanjeUTijeku
	}
	if s.zove == addr && s.zoveBroj == s.cekanje {
		return 0, ErrPozivTraje
	}
	s.zoveBroj = s.prekiniCekanje()
	s.zove = addr
	return s.zoveBroj, nil
}

// zavrsiPoziv bilježi da poziv s rednim brojem moje više ne traje
func (s *Service) zavrsiPoziv(moje uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.zoveBroj == moje {
		s.zove = ""
	}
}

// Greške uparivanja; rečenicu za ekran piše aplikacija
var (
	// ErrUparivanjeUTijeku: ovaj čvor već čeka poziv ili odluku o uparivanju
	ErrUparivanjeUTijeku = errors.New("uparivanje je već u tijeku")
	// ErrPozivTraje: poziv na istu adresu već traje (DialPair)
	ErrPozivTraje = errors.New("poziv na tu adresu već traje")
	// ErrUparivanjePrekinuto: poziv je prekinut dok je trajao (DialPair)
	ErrUparivanjePrekinuto = errors.New("uparivanje je u međuvremenu prekinuto")
	// ErrNemaUparivanja: nema uparivanja koje čeka odluku (ConfirmPair)
	ErrNemaUparivanja = errors.New("nema uparivanja koje čeka odluku")
	// ErrDrugiKod: potvrđeni kod nije kod uparivanja koje čeka odluku.
	// Ono i dalje čeka, a čovjek treba usporediti kod koji je sad na ekranu
	ErrDrugiKod = errors.New("potvrđeni kod nije kod uparivanja koje čeka odluku")
)

// IshodUparivanja kaže kako je uparivanje završilo; rečenicu za ekran
// piše aplikacija
type IshodUparivanja int

// Ishodi uparivanja
const (
	IshodNepoznat   IshodUparivanja = iota // ishoda nema (uz grešku ConfirmPair)
	IshodUsaoUMrezu                        // ovo računalo je ušlo u mrežu druge strane (Mreza)
	IshodVecClan                           // druga strana je već član naše mreže
	IshodPrimio                            // ovo računalo je primilo drugo (Racunalo) u mrežu (Mreza)
	IshodNijeClan                          // uparen, ali drugo računalo (Racunalo) nije član mreže
	IshodOdbijeno                          // uparivanje odbijeno ili nepotvrđeno s druge strane
	IshodGreska                            // uparivanje nije uspjelo (Greska)
	// IshodPrimljenPrekid: ovo računalo je primilo drugo (Racunalo) u mrežu
	// (Mreza) i zapisalo ga, a veza je zatim pukla, pa se ne zna je li
	// članstvo stiglo. Drugo računalo treba upariti ponovno ili mu opozvati
	// članstvo (Greska). Primljen i Member su istina, Paired nije.
	IshodPrimljenPrekid
)

// PairOutcome je ishod uparivanja za ekran
type PairOutcome struct {
	Paired bool `json:"paired"` // oba čovjeka potvrdila kod
	Member bool `json:"member"` // drugi čvor je (sada) član naše mreže
	// Primljen: ovo računalo je upravo izdalo potvrdu članstva drugome; nije
	// istina kad je ovo računalo samo ušlo u mrežu ni kad je drugo već bilo
	// član. Istina je i kad je veza pukla nakon zapisa (IshodPrimljenPrekid)
	Primljen bool `json:"primljen"`
	// Ishod, Mreza (naziv mreže), Racunalo (drugo računalo) i Greska su
	// podaci iz kojih aplikacija piše rečenicu. Uz IshodNijeClan Greska kaže
	// zašto ovo računalo drugo nije primilo i što se može napraviti
	Ishod    IshodUparivanja `json:"-"`
	Mreza    string          `json:"-"`
	Racunalo string          `json:"-"`
	Greska   error           `json:"-"`
	// OtisakMreze je otisak ključa mreže ovog računala nakon uparivanja
	// (OtisakKljucaMreze), za usporedbu s drugim računalom; prazan kad
	// drugo računalo nakon uparivanja nije član iste mreže (Member)
	OtisakMreze string `json:"otisak_mreze,omitempty"`
	// NovijiProgram: podatke o drugom računalu zapisao je noviji program, pa
	// ih ovo nije mijenjalo; adresu za spajanje pamti samo kod sebe
	NovijiProgram bool `json:"-"`
}

// ConfirmPair je odluka čovjeka o kodu na ekranu. Oba čvora moraju
// potvrditi. Uz potvrdu putuje paket dobrodošlice: tko smo, moja potvrda
// članstva i — kad ovaj čvor drži ključ mreže — potvrda za drugoga.
// Uparen čvor bez potvrde je poznat, ali ne i član: razmjena mu se odbija.
// primi kaže smije li čovjek koji potvrđuje primiti drugi čvor u mrežu
// (globalni administrator, ili izravan klijent svježeg čvora); bez toga se
// potvrda članstva ne izdaje ni kad ovaj čvor drži ključ mreže. Uspješno
// uparivanje poništava odgodu razmjene s tim čvorom (nakon_uparivanja.go).
//
// kod je kod koji je čovjek usporedio (PairStatus.SAS). Aplikacija ga mora
// uzeti s ekrana na kojem je čovjek potvrdio, a ne pročitati PairStatus
// ponovno. Potvrda vrijedi samo za uparivanje s tim kodom, inače ConfirmPair
// vraća ErrDrugiKod. Za odbijanje kod nije potreban.
func (s *Service) ConfirmPair(ctx context.Context, kod string, approved, primi bool) (PairOutcome, error) {
	res, pozvao, err := s.uzmiUparivanje(kod, approved)
	if err != nil {
		return PairOutcome{}, err
	}
	if !approved {
		return odbijUparivanje(res)
	}
	// Dvojnik imena se odbija prije nego što išta stigne drugoj strani: dva
	// čvora istog imena miješala bi zapise u knjizi, a drugi bi tiho
	// prepisao ključ prvoga na svim čvorovima.
	if err := s.provjeriImeDrugog(ctx, res.Peer.DeviceID, res.PeerKey); err != nil {
		_, _, _ = res.Finish(false, nil) // uparivanje je već odbijeno; stigne li to drugoj strani, ishod ne mijenja
		return PairOutcome{Ishod: IshodGreska, Greska: err}, nil
	}
	p, err := s.izmijeniPakete(ctx, res, s.smijePrimiti(ctx, primi))
	if out, gotovo, err := ishodBezUpisa(res, p, err); gotovo {
		return out, err
	}
	return s.zavrsiUparivanje(ctx, res, p, pozvao)
}

// odbijUparivanje javlja drugoj strani da čovjek kod nije potvrdio
func odbijUparivanje(res *syncnet.PairResult) (PairOutcome, error) {
	if _, _, err := res.Finish(false, nil); err != nil {
		return PairOutcome{}, err
	}
	return PairOutcome{Ishod: IshodOdbijeno}, nil
}

// ishodBezUpisa je ishod uparivanja nakon kojeg nema više što upisati
// (gotovo): odbijeno je, nije uspjelo ili se veza prekinula. err je greška
// razmjene paketa p.
func ishodBezUpisa(res *syncnet.PairResult, p izmijenjeniPaketi, err error) (out PairOutcome, gotovo bool, greska error) {
	switch {
	case p.greska != nil:
		return PairOutcome{Ishod: IshodGreska, Greska: p.greska}, true, nil
	case err != nil && p.primljen():
		return PairOutcome{
			Member: true, Primljen: true, Ishod: IshodPrimljenPrekid, Racunalo: res.Peer.DeviceID, Mreza: p.dan.NetworkName,
			NovijiProgram: p.samoOvdje,
			Greska:        fmt.Errorf("računalo %s upisano je u mrežu, ali veza se prekinula prije kraja; upari ga ponovno, ili mu opozovi članstvo (%w)", res.Peer.DeviceID, err),
		}, true, nil
	case err != nil:
		return PairOutcome{}, true, err
	case !p.ok:
		return PairOutcome{Ishod: IshodOdbijeno}, true, nil
	}
	return PairOutcome{}, false, nil
}

// zavrsiUparivanje upiše drugi čvor i ono što je stiglo u njegovu paketu,
// nakon što su potvrdile obje strane
func (s *Service) zavrsiUparivanje(ctx context.Context, res *syncnet.PairResult, p izmijenjeniPaketi, pozvao bool) (PairOutcome, error) {
	if !p.primljen() { // inače ga je upisao primiNakonPotvrde
		var err error
		if p.samoOvdje, err = s.spremiUparenog(ctx, res); err != nil {
			return PairOutcome{}, err
		}
	}
	out := s.primiDobrodoslicu(ctx, res, p.stigao, p.dan)
	out.NovijiProgram = p.samoOvdje
	if out.Ishod == IshodNijeClan {
		out.Greska = p.razlog
	}
	s.nakonUparivanja(ctx, res.Peer.DeviceID, out.Member, pozvao)
	return out, nil
}

// izmijenjeniPaketi su dan i primljen paket dobrodošlice; ok kad su
// potvrdile obje strane. greska je zašto je ovaj čvor uparivanje odbio, a
// razlog zašto drugome, inače uparenom, nije izdao članstvo. samoOvdje:
// podaci o drugome zapisani su samo ovdje (upisiCvorPrijema).
type izmijenjeniPaketi struct {
	ok             bool
	dan            *welcomePack
	stigao         json.RawMessage
	greska, razlog error
	samoOvdje      bool
}

// primljen: ovaj čvor je drugi upravo primio, a članstvo mu je zapisano
func (p izmijenjeniPaketi) primljen() bool { return p.dan != nil && p.dan.ForYou != nil }

// izmijeniPakete šalje potvrdu s paketom dobrodošlice i prima tuđu. Strana
// koja prima (nePrima je nil) i na koju je red (CekaDrugu) najprije primi
// tuđu, pa drugi čvor primi u mrežu (primiNakonPotvrde).
func (s *Service) izmijeniPakete(ctx context.Context, res *syncnet.PairResult, nePrima error) (p izmijenjeniPaketi, err error) {
	if !res.CekaDrugu(nePrima == nil) {
		p.razlog = cmp.Or(nePrima, zastoNeCeka(res))
		p.dan = s.paketMreze(ctx)
		p.ok, p.stigao, err = res.Finish(true, p.dan)
		return p, err
	}
	opozivi, err := s.opoziviPrijema(ctx, res.PeerKey)
	if err != nil {
		_, _, _ = res.Finish(false, nil) // javlja se greška zbog koje se odustaje, ne greška odbijanja
		return p, err
	}
	p.ok, p.stigao, err = res.FinishNakonDruge(func(stigao json.RawMessage) (any, error) {
		dan, prijem, err := s.primiNakonPotvrde(ctx, res, stigao, opozivi)
		p.dan, p.razlog, p.samoOvdje, p.greska = dan, prijem.razlog, prijem.samoOvdje, err
		return p.dan, p.greska
	})
	return p, err
}

// zastoNeCeka kaže zašto čvor koji smije primati u ovom uparivanju ne
// prima: tko prima, odredi se kad uparivanje počne (CekaDrugu)
func zastoNeCeka(res *syncnet.PairResult) error {
	if res.Pozvao() {
		return errors.New("ovo računalo je pravo primanja dobilo tek nakon početka uparivanja; upari ponovno")
	}
	return fmt.Errorf("uparivanje je pokrenulo računalo %s, koje i samo smije primati članove, pa mu ovo računalo nije izdalo članstvo; pokreni uparivanje s ovog računala, ili ondje obnovi članstvo", res.Peer.DeviceID)
}

// primiNakonPotvrde prima drugi čvor u mrežu nakon što je i druga strana
// potvrdila: zapiše čvor i članstvo, pa vrati paket koji mu se šalje. Kad je
// drugi čvor u drugoj mreži ili već pokaže valjano članstvo ove mreže,
// članstvo se ne izda i paket je bez njega. Bez njega je i kad ga ovaj čvor
// ne smije izdati; zašto, kaže prijem. opozivi su opozivi njegova ključa
// poznati kad je čovjek potvrdio kod (opoziviPrijema).
//
// Zapisano prethodi slanju, pa čvor koji je članstvo dobio uvijek postoji
// i na popisu, gdje se da opozvati. Prekid nakon toga ništa ne opoziva:
// ponovno uparivanje preda isto članstvo.
func (s *Service) primiNakonPotvrde(ctx context.Context, res *syncnet.PairResult, stigao json.RawMessage, opozivi []string) (paket *welcomePack, p ishodPrijema, err error) {
	njezin, err := procitajDobrodoslicu(stigao)
	if err != nil {
		return nil, p, err
	}
	paket = s.paketMreze(ctx)
	if njezin.NetworkKey != "" && njezin.NetworkKey != paket.NetworkKey || s.pokazaoClanstvo(ctx, njezin, res.Peer.DeviceID, res.PeerKey) {
		return paket, p, nil
	}
	if p, err = s.primiUparenog(ctx, res, njezin.NetworkKey == "", opozivi); err != nil {
		return nil, p, err
	}
	paket.ForYou = p.clanstvo
	return paket, p, nil
}

// primiUparenog izda članstvo drugom čvoru i zapiše ga zajedno s čvorom:
// ili oboje, ili ništa. Ime i opozivi provjere se pod istom bravom, jer su
// se dok se čekala potvrda mogli promijeniti. Bez članstva vraća razlog
// zbog kojeg ga ovaj čvor ne smije izdati; tada ništa nije zapisano. Zapis
// čvora koji je napisao noviji program prijem ne zaustavlja.
func (s *Service) primiUparenog(ctx context.Context, res *syncnet.PairResult, bezMreze bool, opozivi []string) (ishodPrijema, error) {
	id, kljuc := res.Peer.DeviceID, res.PeerKey
	var m syncnet.Membership
	var novo bool
	var razlog error
	primi := func(postojeci *Peer) (*Peer, error) {
		if err := cmp.Or(s.provjeriImeNovog(ctx, id, kljuc), s.provjeriImeDrugog(ctx, id, kljuc), s.provjeriNoviOpoziv(ctx, id, kljuc, opozivi)); err != nil {
			return nil, err
		}
		if m, novo, razlog = s.clanstvoZaPrijem(ctx, id, kljuc); razlog != nil {
			return nil, nil
		}
		return upareniCvor(res)(postojeci)
	}
	samoOvdje, err := s.upisiCvorPrijema(ctx, id, bezMreze, primi, func(tx *sql.Tx) error {
		if !novo {
			return nil
		}
		return s.upisiClanstvo(ctx, tx, m)
	})
	if err != nil || razlog != nil {
		return ishodPrijema{razlog: razlog}, err
	}
	s.zapamtiUparivanje(ctx, id, res.PeerHost(), res.Peer.Meta["exchange_port"])
	s.objave.zapamti(id, upareniCvor(res))
	s.zapamtiPotvrdu(ctx, m.Signature)
	return ishodPrijema{clanstvo: &m, samoOvdje: samoOvdje}, nil
}

// opoziviPrijema su oznake (Opoziv.Oznaka) opoziva članstva ključa kljuc koji
// vrijede za ovaj čvor: potpisao ih je ključ mreže ili ovaj čvor
func (s *Service) opoziviPrijema(ctx context.Context, kljuc ed25519.PublicKey) ([]string, error) {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	opozivi, err := s.opoziviKljuca(ctx, OpozivClanstva, syncnet.PublicKeyString(kljuc))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, op := range opozivi {
		if op.Potpisao(network.Public, s.node.key.Public().(ed25519.PublicKey)) {
			out = append(out, op.Oznaka())
		}
	}
	return out, nil
}

// provjeriNoviOpoziv odbija prijem kad je članstvo opozvano nakon što je
// čovjek potvrdio kod: tada o opozivu nije mogao znati. Raniji opoziv ne
// smeta računalu s ključem mreže, koje opozvanog smije ponovno primiti.
func (s *Service) provjeriNoviOpoziv(ctx context.Context, id string, kljuc ed25519.PublicKey, prije []string) error {
	sada, err := s.opoziviPrijema(ctx, kljuc)
	if err != nil {
		return err
	}
	for _, op := range sada {
		if !slices.Contains(prije, op) {
			if !s.DrziKljucMreze() {
				return fmt.Errorf("članstvo računala %s opozvano je dok se čekala potvrda; ponovno ga može primiti samo računalo s ključem mreže", id)
			}
			return fmt.Errorf("članstvo računala %s opozvano je dok se čekala potvrda; ako ga ipak treba primiti, upari ga ponovno", id)
		}
	}
	return nil
}

// provjeriImeNovog zove pravilo za ime (PostaviPraviloImena) kad se
// računalo tek prima. Računalo kojem je pod tim imenom i ključem članstvo
// već izdano zadržava ime i kad ono ne prolazi pravilo: i kad je članstvo
// isteklo, i kad je ovlast oduzeta onome tko ga je izdao. Nakon opoziva
// samog članstva prima se kao novo.
func (s *Service) provjeriImeNovog(ctx context.Context, id string, kljuc ed25519.PublicKey) error {
	greska := s.praviloZaIme(id)
	if greska == nil {
		return nil
	}
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return err
	}
	k := syncnet.PublicKeyString(kljuc)
	izdana := slices.DeleteFunc(p.potpisanaImena(id), func(m syncnet.Membership) bool { return m.DeviceKey != k })
	if slices.ContainsFunc(izdana, func(m syncnet.Membership) bool { return !s.clanstvoOpozvano(ctx, p.mreza, m) }) {
		return nil
	}
	return fmt.Errorf("ime drugog računala: %w", greska)
}

// clanstvoZaPrijem je članstvo koje se predaje čvoru koji ga nije pokazao:
// već zapisano za isti ključ kad mu rok nije blizu (ranije uparivanje je
// prekinuto nakon zapisa), inače novo izdano
func (s *Service) clanstvoZaPrijem(ctx context.Context, id string, kljuc ed25519.PublicKey) (m syncnet.Membership, novo bool, err error) {
	if z, err := s.izabranoClanstvo(ctx, id); err == nil && z.DeviceKey == syncnet.PublicKeyString(kljuc) &&
		rokZa(z.ExpiresAt, time.Now(), true).Stanje == RokVrijedi {
		return *z, false, nil
	}
	m, err = s.izdajClanstvo(ctx, id, kljuc)
	return m, true, err
}

// uzmiUparivanje preuzima uparivanje koje čeka odluku i kaže je li ga ovaj
// čvor započeo pozivom. Uz drugi kod potvrda ga ne dira.
func (s *Service) uzmiUparivanje(kod string, approved bool) (*syncnet.PairResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return nil, false, ErrNemaUparivanja
	}
	if approved && kod != s.pending.SAS {
		return nil, false, ErrDrugiKod
	}
	res, pozvao := s.pending, s.pozvao
	s.pending, s.pozvao = nil, false
	return res, pozvao, nil
}

// spremiUparenog upisuje upareni čvor s adresom s koje se javio uz adrese
// koje je ovaj već znao; samoOvdje kao upisiCvorPrijema
func (s *Service) spremiUparenog(ctx context.Context, res *syncnet.PairResult) (samoOvdje bool, err error) {
	if samoOvdje, err = s.upisiCvorPrijema(ctx, res.Peer.DeviceID, false, upareniCvor(res), nil); err != nil {
		return false, err
	}
	s.zapamtiUparivanje(ctx, res.Peer.DeviceID, res.PeerHost(), res.Peer.Meta["exchange_port"])
	s.objave.zapamti(res.Peer.DeviceID, upareniCvor(res))
	return samoOvdje, nil
}

// upareniCvor je izmjena zapisa čvora (IzmijeniCvor) nakon uparivanja res
func upareniCvor(res *syncnet.PairResult) func(*Peer) (*Peer, error) {
	now := time.Now().UTC()
	peer := Peer{
		NodeID:    res.Peer.DeviceID,
		Name:      res.Peer.Name,
		PublicKey: syncnet.PublicKeyString(res.PeerKey),
		LastSeen:  &now,
	}
	if host := res.PeerHost(); host != "" {
		peer.Addresses = []string{withPort(host, res.Peer.Meta["exchange_port"])}
	}
	return func(existing *Peer) (*Peer, error) {
		p := peer // izmjena se radi i na zapisu koji stigne poslije (objava_cvora.go)
		if existing != nil {
			p.Name = cmp.Or(p.Name, existing.Name) // računalo bez naziva u postavi javi prazan
			p.Addresses = dedupe(append(slices.Clone(p.Addresses), existing.Addresses...))
			p.IsBootstrap = existing.IsBootstrap
			p.CreatedAt = existing.CreatedAt
		}
		return &p, nil
	}
}

// primiDobrodoslicu obrađuje paket druge strane i kaže ishod uparivanja
func (s *Service) primiDobrodoslicu(ctx context.Context, res *syncnet.PairResult, theirs json.RawMessage, given *welcomePack) PairOutcome {
	out, err := s.acceptWelcome(ctx, theirs, res.Peer.DeviceID, res.PeerKey, given)
	if err != nil {
		out = PairOutcome{Ishod: IshodGreska, Greska: err}
	}
	out.Paired = true
	// otisak ima smisla usporediti samo kad su oba računala u istoj mreži;
	// uz grešku ili bez članstva ostaje samo poruka
	if out.Member {
		out.OtisakMreze = s.NetworkInfo().Otisak()
	}
	return out
}

// ---------- razmjena verzija ----------

// Poruke razmjene: obje strane kažu dokle znaju, obje pošalju što druga
// nema, obje potvrde koliko su primile.
const (
	kindFrontier = "frontier"
	kindDelta    = "delta"
	kindDone     = "done"
)

type frontierMsg struct {
	Frontier map[string]string `json:"frontier"`
	Wants    *Wants            `json:"wants,omitempty"` // koje kanale pošiljatelj traži; bez toga sve
	// Program je izdanje pošiljatelja (npr. 0.0.24-alfa), Gradnja puna oznaka
	// s commitom. Stariji čvor ne šalje ni jedno: prazno znači program stariji
	// od onoga koji je to uveo.
	Program string `json:"program,omitempty"`
	Gradnja string `json:"gradnja,omitempty"`
	// Sat je sat pošiljatelja u trenutku slanja (sat_razgovora.go), samo za
	// upozorenje na ploči; stariji čvor ga ne šalje i zanemari
	Sat satPosiljatelja `json:"sat,omitempty"`
	// Znanje je što pošiljatelj zna: oznake mogućnosti, vrste zapisa sa
	// shemama i koliko zapisa kod njega čeka nadogradnju
	// (razmjena/mogucnosti.go). Ugrađeno je iza Sat, pa ključevi idu
	// iza "sat"; prazno izostaje, a čvor 0.0.38 ga ne šalje i zanemari.
	syncnet.Znanje
	// tailscale su Tailscale adrese koje je drugi čvor javio u delti
	// razgovora preko Tailscalea; ne putuje, samo nosi primljeno do bilješke
	// o razmjeni (noteSync)
	tailscale []string
	// otisak je otisak stanja obiju strana na početku razgovora
	// (otisakStanja); ne putuje, samo kaže krugu je li se išta pomaknulo
	otisak string
	// razlikaSata je izmjerena kad je granica stigla; ne putuje
	razlikaSata razlikaSata
	// naseDo je dokle druga strana ima zapise ovog računala (zadnjaOd), iz
	// njezine granice; ne putuje
	naseDo time.Time
}

type deltaMsg struct {
	Versions []ledger.Version `json:"versions"`
	// Skraceno: pošiljatelj je deltu skratio zbog veličine poruke, pa ima
	// još; pozivatelj tada nastavlja odmah. Stariji čvor polje ne šalje ni čita.
	Skraceno bool `json:"skraceno,omitempty"`
	// Tailscale su Tailscale adrese pošiljatelja s portom razmjene. Šalju se
	// samo u razgovoru preko Tailscalea (tailscale.go); nikad ne idu u knjigu.
	Tailscale []string `json:"tailscale,omitempty"`
	// Rupe i Popuna idu samo uz oznaku rupe/1 (rupe.go). Rupe su, po ključu
	// u delti, dio poslanoga za koji pošiljatelj ne jamči da ga ima cijelog,
	// a Popuna dio tražene rupe koji je ključ pokrio od njezina početka.
	Rupe   map[string]raspon `json:"rupe,omitempty"`
	Popuna map[string]raspon `json:"popuna,omitempty"`
}

type doneMsg struct {
	Applied int `json:"applied"`
}

// Serve prima razmjene od poznatih čvorova dok ctx traje: na portu
// razmjene i, kad je web sučelje uključilo tunel, kroz njega
func (s *Service) Serve(ctx context.Context) error {
	go func() {
		if err := syncnet.ServeExchangeOn(ctx, s.node.key, s.protokol(), s.vjerodajnice, s.tunel, s.trusted, s.primi(ctx, syncnet.PutKrozTunel), s.ogradaTunela); err != nil && ctx.Err() == nil {
			log.Printf("razmjena kroz tunel: %v", err)
		}
	}()
	primi := s.primi(ctx, syncnet.PutAdresa)
	if s.slusalica != nil {
		return syncnet.ServeExchangeOn(ctx, s.node.key, s.protokol(), s.vjerodajnice, s.slusalica, s.trusted, primi, s.ogradaPorta)
	}
	return syncnet.ServeExchange(ctx, s.node.key, s.protokol(), s.vjerodajnice, s.ports.Exchange, s.trusted, primi, s.ogradaPorta)
}

// primi obrađuje razmjenu koja je stigla na jedna vrata (port razmjene ili
// tunel): veza dobije put tih vrata, pa ide razgovor. Veza na Tailscale
// adresu ovog računala išla je preko Tailscalea i kad je druga strana na
// običnoj adresi (putVeze).
func (s *Service) primi(ctx context.Context, put syncnet.Put) func(*syncnet.Conn) {
	return func(c *syncnet.Conn) {
		c.Put = s.putVeze(put, c.LocalAddr())
		s.primiRazmjenu(ctx, c)
	}
}

// primiRazmjenu odradi razmjenu koju je započeo drugi čvor, na portu
// razmjene, kroz tunel ili WEB syncom, i zabilježi ishod. Veza koju je
// pozivatelj zatvorio prije svoje granice ne bilježi se: zvao je više
// adresa usporedno, a razgovor ide na drugoj (redoslijed.go).
func (s *Service) primiRazmjenu(ctx context.Context, c *syncnet.Conn) {
	s.posao(ctx, PosaoPrimanje, func(ctx context.Context) { s.odradiDolaznu(ctx, c) })
}

// odradiDolaznu je posao primiRazmjenu, pod oznakom primanja
func (s *Service) odradiDolaznu(ctx context.Context, c *syncnet.Conn) {
	defer c.Close()
	peer := s.pozivatelj(ctx, c)
	if s.odbijTailscale(c, peer) {
		return
	}
	started := time.Now()
	applied, sent, theirs, err := s.exchange(ctx, c, false)
	s.skracene.Delete(c)
	s.korakTece.Delete(c)
	if praznaVeza(theirs, err) {
		return
	}
	o := ishodRazmjene(applied, sent, theirs, s.prednost(), s.poznateUloge(), time.Since(started), err)
	o.dolazna = true
	s.zabiljeziKasnije(ctx, peer, c, o)
}

// praznaVeza: pozivatelj je zatvorio vezu prije nego što je poslao svoju
// granicu, jer je druga adresa bila brža (redoslijed.go)
func praznaVeza(theirs frontierMsg, err error) bool {
	return errors.Is(err, io.EOF) && theirs.Frontier == nil && theirs.Program == ""
}

// TunelHandler je razmjena kroz tunel za web sučelje (razmjena.PutTunela):
// čvor koji izvana smije samo na web razmjenjuje kroz WebSocket.
func (s *Service) TunelHandler() http.Handler { return s.tunel.Handler() }

// NajviseVerzijaPoRazmjeni ograđuje jedan razgovor; ostatak ide sljedećim
const NajviseVerzijaPoRazmjeni = 5000

// najviseKrugovaZaRedom je koliko razgovora s istim čvorom ide jedan za
// drugim dok god je razgovor bio pun: novi čvor bez toga 136 000 verzija
// prima dva i pol sata, po 5000 svakih pet minuta.
const najviseKrugovaZaRedom = 200

// SyncWith obavi razmjenu s poznatim čvorom, putem koji se prvi spoji
// (redoslijed.go: LAN sync, živa WEB sync sesija, pa zajedno Tailscale,
// upisane adrese i tunel, uz pripremu WEB synca u pozadini). Spajanje ima
// rok od 45 s, a razgovor rok onoga tko zove.
func (s *Service) SyncWith(ctx context.Context, nodeID string) (applied, sent int, err error) {
	peer, expect, err := s.partnerZaRazmjenu(ctx, nodeID)
	if err != nil {
		return 0, 0, err
	}
	s.uRazmjeni.dodaj(nodeID)
	defer s.uRazmjeni.pusti(nodeID)
	spajanje, otkazi := context.WithTimeout(ctx, rokSpajanja)
	defer otkazi()
	k := s.noviKrug(spajanje, peer, expect)
	for {
		conn, kk, err := k.spoji(spajanje)
		if err != nil {
			return 0, 0, k.bezVeze(ctx, err)
		}
		applied, sent, dalje, err := k.razmijeni(ctx, conn, kk)
		if !dalje {
			return applied, sent, err
		}
	}
}

// razmijeni odradi razgovor na vezi koja je pobijedila i zabilježi ishod.
// Kad druga strana odbije razmjenu jer joj je Tailscale isključen, odbijenica
// se pamti uz tu adresu, a krug ide dalje bez nje (dalje).
func (k *krug) razmijeni(ctx context.Context, conn *syncnet.Conn, kk kandidat) (applied, sent int, dalje bool, err error) {
	s, nodeID := k.s, k.peer.NodeID
	started := time.Now()
	applied, sent, theirs, err := s.exchange(ctx, conn, true)
	_, skraceno := s.skracene.LoadAndDelete(conn)
	s.josIma.Store(nodeID, skraceno && err == nil)
	_, korak := s.korakTece.LoadAndDelete(conn)
	s.josKoraka.Store(nodeID, korak && err == nil)
	s.otisci.Store(nodeID, theirs.otisak)
	conn.Close()
	if s.odbioTailscale(ctx, nodeID, err) {
		s.zapamtiPokusaj(nodeID, kk.adresa, err)
		k.bez(kk)
		return 0, 0, true, err
	}
	o := ishodRazmjene(applied, sent, theirs, s.prednost(), s.poznateUloge(), time.Since(started), err)
	o.razlog = k.razlog()
	s.zabiljezi(ctx, k.peer, conn, o)
	return applied, sent, false, err
}

// bezVeze je ishod kruga u kojem se nijedan put nije spojio: dok se WEB
// sync priprema, to nije neuspjeh (bilježi se samo razlog puta); bez
// ijedne adrese nema ni bilješke, osim razloga pauze WEB synca; inače
// računalo nije odgovorilo, a razlog na pločici je razlog pauze WEB synca,
// kad je par u pauzi
func (k *krug) bezVeze(ctx context.Context, err error) error {
	nodeID := k.peer.NodeID
	switch {
	case k.uPripremi:
		k.s.zapisiRazlogPuta(ctx, nodeID, syncnet.RazlogPutaPriprema)
		return opisPripreme(nodeID)
	case !k.imaAdresa:
		if k.razlogWeba != "" {
			k.s.zapisiRazlogPuta(ctx, nodeID, k.razlogWeba)
		}
		return fmt.Errorf("za čvor %s nije poznata %w", nodeID, errBezKandidata)
	}
	k.s.zabiljezi(ctx, k.peer, nil, syncOutcome{err: err, razlog: cmp.Or(k.razlogWeba, syncnet.RazlogPutaBezOdgovora)})
	return fmt.Errorf("čvor %s nije dostupan ni na jednoj adresi: %v", nodeID, err)
}

// partnerZaRazmjenu je poznati čvor s kojim je razmjena dopuštena (član
// mreže) i ključ koji mora dokazati. Ključ dolazi iz članstva, ne iz zapisa
// čvora: zapis piše i šalje bilo koji član, pa bi inače mogao podmetnuti
// ključ drugog člana, a razmjena bi išla s njim (na svim adresama, i kroz
// tunel).
func (s *Service) partnerZaRazmjenu(ctx context.Context, nodeID string) (*Peer, ed25519.PublicKey, error) {
	peer, err := s.GetPeer(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	if peer == nil {
		return nil, nil, fmt.Errorf("čvor %s nije poznat — prvo ga upari", nodeID)
	}
	expect, err := s.kljucClana(ctx, nodeID)
	if errors.Is(err, errNijeClan) {
		return nil, nil, fmt.Errorf("čvor %s nije član naše mreže — razmjena nije dopuštena dok ga nositelj mrežnog ključa ili ovlašteni primatelj ne primi", nodeID)
	}
	if err != nil {
		return nil, nil, err
	}
	s.javiDrugiKljuc(peer, expect)
	return peer, expect, nil
}

// javiDrugiKljuc zapisuje u dnevnik, jednom po računalu i ključu, kad
// zapis računala nosi drugi ključ od onoga u njegovu članstvu. Takav zapis
// je zastario ili ga je netko podmetnuo; razmjena ionako traži ključ iz
// članstva, a zapis se ovdje ne ispravlja (nova verzija bi putovala svima).
func (s *Service) javiDrugiKljuc(p *Peer, clanski ed25519.PublicKey) {
	k := syncnet.PublicKeyString(clanski)
	if p.PublicKey == k {
		return
	}
	if _, vec := s.javljenKljuc.LoadOrStore(p.NodeID+"\x00"+p.PublicKey, true); !vec {
		log.Printf("razmjena: računalo %s u popisu računala ima drugi ključ (%.8s…) od onoga u potvrdi članstva (%.8s…); razmjena traži ključ iz potvrde", label(*p), p.PublicKey, k)
	}
}

// kandidat je jedna adresa za spajanje i put kojim veza na nju ide
type kandidat struct {
	adresa string
	put    syncnet.Put
}

// adreseZaSpajanje su adrese čvora redom kojim ih razmjena zove: adresa
// na kojoj se upravo javio u lokalnoj mreži, ranije adrese iz pronalaženja
// koje još nisu nazvane, izravne adrese iz zapisa, adrese koje je ovo
// računalo naučilo, adrese s kojih su stigle dolazne razmjene, Tailscale
// adrese koje je čvor sam javio, a tunel zadnji. Tunel je najsporiji, a u
// istoj mreži port razmjene je brži. Naučene i dolazne idu iza adresa iz
// zapisa, gdje ih je do 0.0.39 dodavala bilješka o razmjeni. Dolazna stiže
// sa svakom razmjenom koju započne druga strana, pa bi ispred zapisa svaki
// krug prvo zvala adresu usmjerivača koji prevodi adrese. Izravna adresa bez
// porta dobije port koji se za čvor zna, pa se ista adresa ne zove dvaput.
func (s *Service) adreseZaSpajanje(ctx context.Context, peer *Peer) []kandidat {
	sIzvorom := s.adreseSIzvorom(ctx, peer)
	out := make([]kandidat, 0, len(sIzvorom))
	for _, k := range sIzvorom {
		out = append(out, k.kandidat)
	}
	return out
}

// izravneITuneli dijeli adrese iz zapisa čvora na izravne, s portom, i
// tunele; Tailscale adrese i prazne se ne zovu
func izravneITuneli(adrese []string, port string) (izravne, tuneli []string) {
	for _, a := range bezTailscalea(adrese) {
		switch a = strings.TrimSpace(a); {
		case a == "":
			// prazna adresa iz zapisa se ne zove
		case syncnet.JeAdresaTunela(a):
			tuneli = append(tuneli, a)
		default:
			izravne = append(izravne, withPort(a, port))
		}
	}
	return izravne, tuneli
}

// uz su adrese za spajanje koje idu istim putem
func uz(put syncnet.Put, adrese []string) []kandidat {
	out := make([]kandidat, 0, len(adrese))
	for _, a := range adrese {
		out = append(out, kandidat{adresa: a, put: put})
	}
	return out
}

// bezDvojnika ostavlja svaku adresu jednom, s putem i izvorom s kojim je
// prvi put došla: adresa na kojoj se čvor javio u lokalnoj mreži ostaje lan i
// kad je ista adresa i u zapisu čvora
func bezDvojnika(in []kandidatIzvora) []kandidatIzvora {
	vidjeno := map[string]bool{}
	var out []kandidatIzvora
	for _, k := range in {
		k.adresa = strings.TrimSpace(k.adresa)
		if k.adresa == "" || vidjeno[k.adresa] {
			continue
		}
		vidjeno[k.adresa] = true
		out = append(out, k)
	}
	return out
}

// uLokalnojMrezi je adresa na kojoj se čvor javlja u lokalnoj mreži, kad
// je pronalaženje uključeno i čvor se javi, osim Tailscale adrese
// (tvrdnjaIz)
func (s *Service) uLokalnojMrezi(ctx context.Context, nodeID string) []kandidat {
	if s.ports.Discovery <= 0 {
		return nil
	}
	f, ok := s.nadjiUMrezi(ctx, nodeID)
	k, nijeTailscale := tvrdnjaIz(f)
	if !ok || !nijeTailscale {
		return nil
	}
	return []kandidat{k}
}

// nazovi otvara razmjenu na jednoj adresi, u roku rok, i pamti kako je
// spajanje prošlo (pokusaji.go); tvrdnja o toj adresi time je potrošena,
// osim kad je cijela razmjena prekinuta ili je druga adresa bila brža. Veza
// dobije put kandidata, osim kad je otišla s Tailscale adrese ovog
// računala (putVeze).
func (s *Service) nazovi(ctx context.Context, peer *Peer, k kandidat, expect ed25519.PublicKey, rok time.Duration) (*syncnet.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, rok)
	defer cancel()
	conn, err := s.spoji(dialCtx, peer, k, expect)
	// kad je cijela razmjena prekinuta ili joj je isteklo vrijeme, ili je
	// druga adresa bila brža, ishod ništa ne govori o adresi, pa ostaje
	// zapamćen prethodni, a tvrdnja ostaje
	if ctx.Err() == nil {
		s.zapamtiPokusaj(peer.NodeID, k.adresa, err)
		s.potrosiTvrdnju(peer.NodeID, k.adresa)
	}
	if err != nil {
		return nil, err
	}
	conn.Put = s.putVeze(k.put, conn.LocalAddr())
	return conn, nil
}

// spoji otvara vezu razmjene: kroz tunel (https://domena) ili na portu
// razmjene
func (s *Service) spoji(ctx context.Context, peer *Peer, k kandidat, expect ed25519.PublicKey) (*syncnet.Conn, error) {
	if k.put == syncnet.PutKrozTunel {
		return s.tunelKlijent.DialTunel(ctx, s.node.key, s.protokol(), s.vjerodajnice, k.adresa, expect)
	}
	// adresa bez porta je stari zapis ili ručni unos: vrijedi port koji se
	// za taj čvor zna iz drugih adresa, inače zadani. adreseZaSpajanje ga
	// dodaje već prije, a ovdje vrijedi za svaku adresu koja dođe drukčije.
	adresa := withPort(k.adresa, s.exchangePortOf(*peer))
	raw, err := s.otvori(ctx, adresa)
	if err != nil {
		return nil, err
	}
	return syncnet.DialExchangeOn(ctx, raw, s.node.key, s.protokol(), s.vjerodajnice, adresa, expect)
}

// nazoviUparivanje otvara uparivanje s čvorom koji ga čeka na adresi
func (s *Service) nazoviUparivanje(ctx context.Context, adresa string) (*syncnet.PairResult, error) {
	raw, err := s.otvori(ctx, adresa)
	if err != nil {
		return nil, err
	}
	return syncnet.DialOn(raw, s.node.key, s.identityPozivatelja(ctx))
}

// otvori otvara TCP vezu do drugog čvora, ili je otvori test (s.dial)
func (s *Service) otvori(ctx context.Context, adresa string) (net.Conn, error) {
	if s.dial != nil {
		return s.dial(ctx, adresa)
	}
	return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", adresa)
}

// najviseBajtovaDelte ograđuje jednu poruku delte (verzije kao JSON).
// Primatelj od 0.0.25 odbija poruku veću od razmjena.NajvecaPoruka, a od
// 0.0.47 deltu veću od dvostruke ove ograde (ogradaPoruke); stariji čvor
// nema ograde, pa ovo čuva i njegovu memoriju.
var najviseBajtovaDelte = 32 << 20

// ogradiDeltu reže deltu kad bi poruka prešla najvise bajtova; ostatak ide
// sljedećim razgovorom. Delta je složena po autoru i kanalu, svaki redom
// nastanka, pa je odrezani dio uvijek početak niza nekog ključa: granica
// primatelja (najveći version_id po ključu) time ne preskače ništa. Prva
// verzija ide uvijek, inače jedna golema ne bi prošla nikad.
//
// Neispravna verzija (zaSlanje, pokvaren redak u knjizi) ne ide, nego se
// vraća zasebno: do 0.0.38 je cijela poruka padala, pa je jedna takva
// verzija rušila svaku razmjenu s čvorom koji je nema. Ostale verzije istog
// ključa idu redom, pa granica primatelja prijeđe preko nje.
func ogradiDeltu(delta []ledger.Version, najvise int) (poslati, neispravne []ledger.Version, skraceno bool) {
	ukupno := 0
	for _, v := range delta {
		b, err := zaSlanje(v)
		if err != nil {
			neispravne = append(neispravne, v)
			continue
		}
		ukupno += len(b) + 1 // zarez među elementima
		if ukupno > najvise && len(poslati) > 0 {
			return poslati, neispravne, true
		}
		poslati = append(poslati, v)
	}
	return poslati, neispravne, false
}

// najviseKrugovaPrekoNeispravnih ograđuje čitanje preko neispravnih verzija
// jednog ključa: najviše toliko punih delti zaredom (uz 5000 po delti to je
// 100.000 verzija)
const najviseKrugovaPrekoNeispravnih = 20

// deltaZa je ono što drugi čvor prema svojoj granici još nema, samo u
// kanalima koje prati, s ključevima pročitanima preko neispravnih verzija
// (prekoNeispravnih); kreće iza ključa pocetak, a uz nil od prvog
// (ledger.Recorder.DeltaIza)
func (s *Service) deltaZa(ctx context.Context, pocetak *string, theirs frontierMsg) ([]ledger.Version, error) {
	return deltaIzKnjige(ctx, s.rec, pocetak, theirs.Frontier, s.wantsFunc(ctx, theirs.Wants), NajviseVerzijaPoRazmjeni)
}

// deltaIzKnjige je delta prema granici druge strane, s najviše najvise
// verzija po ključu, a ključ bez ijedne ispravne pročitan je dalje
func deltaIzKnjige(ctx context.Context, rec *ledger.Recorder, pocetak *string, granica map[string]string, zeli func(string) bool, najvise int) ([]ledger.Version, error) {
	delta, err := rec.DeltaIza(ctx, pocetak, granica, zeli, najvise)
	if err != nil {
		return nil, err
	}
	return prekoNeispravnih(ctx, delta, najvise, rec.SinceByNode)
}

// citacKljuca čita verzije jednog autora u jednom kanalu iza zadane, kao
// ledger.Recorder.SinceByNode
type citacKljuca func(ctx context.Context, nodeID, channel, afterVersionID string, limit int) ([]ledger.Version, error)

// prekoNeispravnih čita dalje ključ kojemu je delta puna, a nijedna verzija
// u njoj se ne da poslati. Ogradu po ključu (najvise) inače bi popunile same
// neispravne verzije: primatelj ne bi dobio ništa, granica mu se u tom
// ključu ne bi pomaknula, a ispravne verzije iza njih ne bi stigle nikad.
// Ključ se čita do prve ispravne verzije ili do kraja, a dodano ide na kraj
// delte, pa je unutar ključa i dalje redom nastanka.
func prekoNeispravnih(ctx context.Context, delta []ledger.Version, najvise int, citaj citacKljuca) ([]ledger.Version, error) {
	for _, zadnja := range zapeliKljucevi(delta, najvise) {
		for krug := 0; krug < najviseKrugovaPrekoNeispravnih; krug++ {
			dalje, err := citaj(ctx, zadnja.NodeID, zadnja.Channel, zadnja.VersionID, najvise)
			if err != nil {
				return nil, err
			}
			delta = append(delta, dalje...)
			if len(dalje) < najvise || imaIspravnu(dalje) {
				break
			}
			zadnja = dalje[len(dalje)-1]
		}
	}
	return delta, nil
}

// zapeliKljucevi vraća zadnju verziju svakog ključa koji u delti ima punu
// ogradu verzija, a nijednu ispravnu. Delta drži verzije istog ključa
// zajedno (ledger.Recorder.Delta), pa se ključ prepoznaje po susjedima.
func zapeliKljucevi(delta []ledger.Version, najvise int) []ledger.Version {
	var out []ledger.Version
	for i := 0; i < len(delta); {
		j := krajKljuca(delta, i)
		if j-i >= najvise && !imaIspravnu(delta[i:j]) {
			out = append(out, delta[j-1])
		}
		i = j
	}
	return out
}

// krajKljuca je prvi indeks iza niza verzija istog ključa kao delta[i]
func krajKljuca(delta []ledger.Version, i int) int {
	j := i + 1
	for j < len(delta) && delta[j].NodeID == delta[i].NodeID && delta[j].Channel == delta[i].Channel {
		j++
	}
	return j
}

// Zašto verzija iz knjige ne ide drugim čvorovima (zaSlanje); uz to
// razlozi iz ledger.Neispravnost
var (
	errNijeJSON  = errors.New("nije ispravan JSON")
	errPrevelika = errors.New("je veća od najveće verzije koju razmjena prenosi")
)

// zaSlanje je verzija zapisana kao JSON, ili greška kad je neispravna: kad
// je knjiga primatelja ne prima (ledger.ProvjeriPrimljenu: bez oznake,
// oznaka krivog oblika ili s vremenom predaleko ispred sata ovog računala),
// kad se ne da zapisati kao JSON ili kad je veća od najvecaVerzija
// (primatelj je ne bi primio ni samu). Bez provjere oznake takvu bi verziju
// čvor slao svakom razmjenom: primatelj je preskoči, pa mu se granica ne
// pomakne. Verzija s vremenom ispred sata ide kad joj vrijeme dođe.
func zaSlanje(v ledger.Version) ([]byte, error) {
	if err := ledger.ProvjeriPrimljenu(v, "", ledger.Sada()); err != nil {
		return nil, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, errNijeJSON
	}
	if len(b) > najvecaVerzija {
		return nil, errPrevelika
	}
	return b, nil
}

// imaIspravnu javlja da se barem jedna verzija smije poslati (zaSlanje)
func imaIspravnu(verzije []ledger.Version) bool {
	for _, v := range verzije {
		if _, err := zaSlanje(v); err == nil {
			return true
		}
	}
	return false
}

// bezKasnih su neispravne verzije bez onih koje se ne šalju samo zato što
// im vrijeme još nije došlo (kasni): sat ovog računala bio je naprijed kad
// ih je napisalo. One idu kad im vrijeme dođe, pa ne idu na ploču ni u
// jamstvo delte, jer nisu ni poslane ni preskočene zauvijek.
func bezKasnih(neispravne []ledger.Version) []ledger.Version {
	out := make([]ledger.Version, 0, len(neispravne))
	for _, v := range neispravne {
		if _, zasto := zaSlanje(v); !kasni(zasto) {
			out = append(out, v)
		}
	}
	return out
}

// zabiljeziNeispravne zapiše u dnevnik, jednom po verziji, verzije iz
// knjige koje razmjena ne šalje (zaSlanje), s razlogom; sadržaj ne ide u
// dnevnik. Verzije koje kasne (bezKasnih) ne bilježi.
func (s *Service) zabiljeziNeispravne(neispravne []ledger.Version) {
	for _, v := range bezKasnih(neispravne) {
		if _, bilo := s.neispravne.LoadOrStore(v.VersionID, struct{}{}); !bilo {
			_, zasto := zaSlanje(v)
			log.Printf("razmjena: verzija %.80q (%.80q) u knjizi %v i ne šalje se drugim čvorovima", v.VersionID, v.Entity, zasto)
		}
	}
}

// pomakniGranicu vraća granicu uvećanu za poslane verzije
func pomakniGranicu(granica map[string]string, poslano []ledger.Version) map[string]string {
	if len(poslano) == 0 {
		return granica
	}
	out := make(map[string]string, len(granica))
	for k, v := range granica {
		out[k] = v
	}
	for _, v := range poslano {
		k := ledger.FrontierKey(v.NodeID, v.Channel)
		if v.VersionID > out[k] {
			out[k] = v.VersionID
		}
	}
	return out
}

// exchange je jedan razgovor s drugim čvorom (razgovor.go): granice, delte,
// upis primljenog, želje, sadržaj i kraj. Onaj tko je nazvao (initiator) u
// svakom koraku prvi šalje. Dok upis ne prođe (i kad ne uspije), greška
// vraća 0 upisanih i 0 poslanih, iako je delta možda već otišla. theirs je
// granica druge strane kakvu razgovor dotad ima; nakon delti je pomaknuta
// za poslano i neispravno i nosi Tailscale adrese iz njezine delte.
// Bilješka o razmjeni zato i kod greške pamti izdanje druge strane. Predug
// tekst greške se skraćuje (ograniciGresku).
func (s *Service) exchange(ctx context.Context, c *syncnet.Conn, initiator bool) (applied, sent int, theirs frontierMsg, err error) {
	defer func() { err = ograniciGresku(err) }()
	r, err := s.zapocniRazgovor(ctx, c, initiator)
	if err != nil {
		return 0, 0, frontierMsg{}, err
	}
	if err = r.granice(ctx); err != nil {
		return 0, 0, r.theirs, err
	}
	stiglo, err := r.delte(ctx)
	if err != nil {
		return 0, 0, r.theirs, err
	}
	if err = r.upisiPrimljeno(ctx, stiglo); err != nil {
		return 0, 0, r.theirs, err
	}
	err = r.sadrzajIKraj(ctx)
	return r.applied, r.sent, r.theirs, err
}

// OnApplied postavlja što se radi s primljenim verzijama nakon upisa u
// knjigu — osvježavanje površine zna sloj koji zna entitete. Ista funkcija
// vraća zapise nakon brisanja kanala (vidi ErrBezOslonca).
func (s *Service) OnApplied(fn func(ctx context.Context, versions []ledger.Version) error) {
	s.onApplied = fn
}

// Accept postavlja što ovaj čvor prima razmjenom. Bez toga prima sve.
func (s *Service) Accept(fn func(ledger.Version) bool) {
	s.accept = fn
}

// noteSync zapisuje ishod razmjene s čvorom. Sve ostaje na ovom računalu:
// stanje razmjene, što je druga strana javila, naučena adresa (nauci) i
// bilješka uz zapis čvora (zapisiBiljesku). Zato razmjena ne stvara novu
// verziju zapisa čvora. Iznimka je ono što se o njemu zna iz uparivanja ili
// potvrde, a knjiga još nema (objaviNakonRazmjene); to ide zadnje.
func (s *Service) noteSync(ctx context.Context, peer *Peer, o syncOutcome) {
	if peer == nil {
		return
	}
	s.recordSyncState(ctx, peer.NodeID, o)
	s.zapamtiTailscale(ctx, peer.NodeID, o)
	s.zapamtiZnanje(ctx, peer.NodeID, o)
	s.zapamtiSat(peer.NodeID, o)
	s.zabiljeziIshod(ctx, peer, o)
	s.obnovaUzRazmjenu(ctx, o)
	s.javiDrugiProgram(peer, o)
	s.nauci(ctx, peer, o)
	s.zapisiBiljesku(ctx, peer.NodeID, o)
	s.objaviNakonRazmjene(ctx, peer, o)
}

// javiDrugiProgram zapisuje u dnevnik kad drugi čvor radi na drugom
// izdanju programa, jednom dok mu se izdanje ne promijeni i najviše jednom
// u razmakJavljanjaIzdanja. Pamti se samo zadnje javljeno izdanje po čvoru.
func (s *Service) javiDrugiProgram(peer *Peer, o syncOutcome) {
	mojProgram, mojaGradnja := s.Program()
	if o.program == "" || mojProgram == "" || o.program == mojProgram {
		return
	}
	sada := time.Now()
	prije, vec := s.javljenaInacica.Load(peer.NodeID)
	if j, _ := prije.(javljenoIzdanje); vec && !j.zastarjelo(o.program, sada) { // u mapi je samo javljenoIzdanje
		return
	}
	s.javljenaInacica.Store(peer.NodeID, javljenoIzdanje{program: o.program, kad: sada})
	log.Printf("razmjena: čvor %s radi na %s, ovaj na %s", label(*peer), cmp.Or(o.gradnja, o.program), cmp.Or(mojaGradnja, mojProgram))
}

// razmakJavljanjaIzdanja je najkraći razmak dva retka dnevnika o izdanju
// istog čvora
const razmakJavljanjaIzdanja = time.Hour

// javljenoIzdanje je izdanje drugog čvora zadnji put zapisano u dnevnik
type javljenoIzdanje struct {
	program string
	kad     time.Time
}

// zastarjelo: izdanje se promijenilo, a od zadnjeg retka je prošlo dovoljno
func (j javljenoIzdanje) zastarjelo(program string, sada time.Time) bool {
	return program != j.program && sada.Sub(j.kad) >= razmakJavljanjaIzdanja
}

// zapisiBiljesku zapisuje uz zapis čvora kad je zadnji put viđen i
// sinkroniziran. Bilješka ne putuje (SavePeer je ne stavlja u verziju), pa se
// piše izravno u red koji je u bazi. Tako se ne prepiše ono što je razmjena
// upravo donijela o tom čvoru, a zapis koji je razmjena obrisala ostaje
// obrisan.
func (s *Service) zapisiBiljesku(ctx context.Context, nodeID string, o syncOutcome) {
	now := time.Now().UTC()
	var sinkroniziran any // NULL: ostaje zadnja uspješna razmjena
	biljeska := fmt.Sprintf("primljeno %d, poslano %d", o.applied, o.sent)
	if o.err == nil {
		sinkroniziran = now
	} else {
		biljeska = "greška: " + o.err.Error()
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE peers SET last_seen = ?, last_sync = COALESCE(?, last_sync), last_sync_note = ? WHERE node_id = ?`,
		now, sinkroniziran, biljeska, nodeID); err != nil {
		log.Printf("sinkronizacija: bilješka o čvoru %s nije spremljena: %v", nodeID, err)
	}
}

// SyncAll obavi razmjenu sa svakim poznatim čvorom; vraća ishod po čvoru
func (s *Service) SyncAll(ctx context.Context) map[string]IshodRazmjene {
	peersList, err := s.ListPeers(ctx)
	if err != nil {
		return map[string]IshodRazmjene{KljucSvih: {Greska: err}}
	}
	return s.syncPeers(ctx, peersList)
}

// RunAutoSync povremeno sinkronizira sa svim poznatim čvorovima
func (s *Service) RunAutoSync(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	s.mu.Lock()
	s.every, s.autoOn, s.autoCtx = every, true, ctx
	s.mu.Unlock()
	// Prva razmjena ide pola minute nakon pokretanja, ne nakon punog
	// razmaka: ažuriranje ili ponovno pokretanje inače ostavi čvorove
	// neusklađene po pet minuta (tri pokretanja zaredom — 15 minuta).
	prva := time.NewTimer(30 * time.Second)
	defer prva.Stop()
	t := time.NewTicker(every)
	defer t.Stop()
	// Krug ne čeka prethodni: prva razmjena sporom vezom traje satima, a
	// ostali čvorovi dotad moraju dobivati promjene
	var krugovi sync.WaitGroup
	defer krugovi.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-prva.C:
		case <-t.C:
		}
		krugovi.Go(func() {
			s.posao(ctx, PosaoSlanje, func(ctx context.Context) {
				s.zapisiIshode(PovodKrug, s.SyncDue(ctx))
			})
		})
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// utcIliNull piše vrijeme koje smije izostati u UTC-u, kao i ostala vremena
// čvorova: verzija iz JSON-a može nositi zonu bez imena, a takvu modernc
// zapiše u obliku koji više ne zna pročitati
func utcIliNull(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// withPort spaja host i port; host koji već nosi port ostaje kakav jest,
// a prazan ili neispravan port ne dodaje ništa
func withPort(host, port string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if strings.TrimSpace(port) == "" || port == "0" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// PrivateKey daje privatni ključ čvora onome tko njime potpisuje ono što čvor
// izdaje. Ključ je isti kojim se čvor predstavlja na mreži: paket i razmjena
// govore o istom čvoru, pa nema razloga za drugi ključ.
func (n *Node) PrivateKey() ed25519.PrivateKey { return n.key }
