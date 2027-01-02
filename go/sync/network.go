package sync

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Mreža je skupina čvorova koji si vjeruju, i ima vlastiti ključ. Članstvo
// je potpis mrežnog ključa nad ključem čvora; provjerava se na vratima
// svake razmjene. Dvije organizacije s istim programom imaju dva mrežna
// ključa i time ništa zajedničko: potvrda jedne ne vrijedi kod druge.
//
// Uparivanje (šest znamenki) i dalje dokazuje KOJI je čvor na drugoj
// strani; potvrda dokazuje da je JEDAN OD NAŠIH. Čvor uparen bez važeće
// potvrde je poznat, ali ne i pouzdan — razmjena mu se odbija dok ga
// nositelj mrežnog ključa ne primi.

// NetworkKeyFileName je privatni ključ mreže — postoji samo na čvorovima
// čiji vlasnici smiju primati članove. Nikad u bazi, nikad se ne sinkronizira.
const NetworkKeyFileName = "network-key"

// MembershipValidity je rok potvrde; obnavlja se ponovnim primanjem
const MembershipValidity = 365 * 24 * time.Hour

// EntityMemberships je naziv entiteta u knjizi verzija
const EntityMemberships = "memberships"

// Network je mreža kojoj čvor pripada, ako pripada
type Network struct {
	Name      string          `json:"name"`
	PublicKey string          `json:"public_key"`
	JoinedAt  time.Time       `json:"joined_at"`
	CanAdmit  bool            `json:"can_admit"`        // ovaj čvor smije primati članove
	DrziKljuc bool            `json:"drzi_kljuc"`       // ovaj čvor drži privatni ključ mreže
	Ovlast    *syncnet.Ovlast `json:"ovlast,omitempty"` // ovlast ovog čvora za primanje, kad je ima
}

// welcomePack je ono što se preda pri uparivanju: tko smo (mreža), moja
// potvrda (da me drugi može provjeriti) i, kad je mogu izdati, potvrda za
// drugoga — pa je član onog trena kad oba čovjeka potvrde kod.
type welcomePack struct {
	NetworkName string              `json:"network_name,omitempty"`
	NetworkKey  string              `json:"network_key,omitempty"`
	Mine        *syncnet.Membership `json:"mine,omitempty"`
	ForYou      *syncnet.Membership `json:"for_you,omitempty"`
}

// loadNetwork čita mrežu iz baze i, ako postoji, privatni ključ uz bazu
func (s *Service) loadNetwork() error {
	var name, pub string
	var joined time.Time
	err := s.db.QueryRow(`SELECT name, public_key, joined_at FROM network WHERE id = 1`).Scan(&name, &pub, &joined)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	pubKey, err := syncnet.ParsePublicKey(pub)
	if err != nil {
		return fmt.Errorf("javni ključ mreže u bazi je neispravan: %w", err)
	}

	key := syncnet.PublicNetwork(name, pubKey)
	if priv, err := syncnet.LoadKey(s.networkKeyPath()); err == nil {
		if !priv.Public().(ed25519.PublicKey).Equal(pubKey) {
			return fmt.Errorf("datoteka %s ne pripada mreži %q iz baze", s.networkKeyPath(), name)
		}
		key = syncnet.LoadNetworkKey(name, priv)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ključ mreže: %w", err)
	}

	s.mu.Lock()
	s.network = &key
	s.joinedAt = joined
	s.mu.Unlock()
	return nil
}

func (s *Service) networkKeyPath() string {
	return filepath.Join(s.node.Dir, NetworkKeyFileName)
}

// NetworkInfo vraća mrežu čvora, ili nil kad čvor još nije ni u jednoj
func (s *Service) NetworkInfo() *Network {
	s.mu.Lock()
	if s.network == nil {
		s.mu.Unlock()
		return nil
	}
	n := &Network{
		Name:      s.network.Name,
		PublicKey: syncnet.PublicKeyString(s.network.Public),
		JoinedAt:  s.joinedAt,
		CanAdmit:  s.network.CanSign(),
		DrziKljuc: s.network.CanSign(),
	}
	s.mu.Unlock()
	if !n.DrziKljuc {
		if o := s.mojaOvlast(context.Background()); o != nil {
			n.CanAdmit, n.Ovlast = true, o
		}
	}
	return n
}

// Razlozi zbog kojih osnivanje mreže stane na datoteci ključa; aplikacija po
// njima bira uputu za korisnika
var (
	ErrKljucMrezeNeUpisan  = errors.New("ključ mreže se ne može zapisati")
	ErrKljucMrezeNecitljiv = errors.New("zatečena datoteka ključa mreže se ne čita")
)

// CreateNetwork osniva mrežu: ovaj čvor dobiva privatni ključ mreže i
// postaje njezin prvi član. Radi se jednom, na jednom čvoru.
func (s *Service) CreateNetwork(ctx context.Context, name string) error {
	if s.NetworkInfo() != nil {
		return fmt.Errorf("ovaj čvor već pripada mreži %q", s.NetworkInfo().Name)
	}
	if name == "" {
		return fmt.Errorf("naziv mreže je obavezan")
	}

	// Datoteka ključa bez zapisa o mreži ostaje kad baza nastane iznova
	// (ili se mreža osnivala dok baza još nije bila ta). Takav ključ nije
	// nikoga primio u ovu bazu, pa ga osnivanje preuzme umjesto da odbije
	// ili ga pregazi: ključ se nikad ne briše sam.
	var key syncnet.NetworkKey
	zatecen := false
	if priv, err := syncnet.LoadKey(s.networkKeyPath()); err == nil {
		key, zatecen = syncnet.LoadNetworkKey(name, priv), true
	} else if errors.Is(err, os.ErrNotExist) {
		if key, err = syncnet.NewNetwork(name); err != nil {
			return err
		}
		if err := syncnet.SaveKey(s.networkKeyPath(), key.Private()); err != nil {
			return fmt.Errorf("%w: %w", ErrKljucMrezeNeUpisan, err)
		}
	} else {
		return fmt.Errorf("%w: %w", ErrKljucMrezeNecitljiv, err)
	}

	// Zatečeni ključ znači da je mreža postojala i prije ove baze, pa
	// njezina računala već imaju djelatnike i organizaciju: punjenje ovog
	// računala ne šalje se, kao kod primanja u mrežu
	now := time.Now().UTC()
	if err := s.upisiMrezu(ctx, name, syncnet.PublicKeyString(key.Public), now, zatecen); err != nil {
		return err
	}
	s.mu.Lock()
	s.network = &key
	s.joinedAt = now
	s.mu.Unlock()
	s.prekiniUparivanje()

	// osnivač je prvi član — vlastitim potpisom
	self, err := key.Admit(s.node.ID, s.node.key.Public().(ed25519.PublicKey), s.node.ID, ValjanostOsnivaca)
	if err != nil {
		return err
	}
	return s.nakonUpisaKljuca(ctx, s.saveMembership(ctx, self))
}

// joinNetwork prihvaća mrežu iz paketa dobrodošlice — samo kad čvor još
// nije ni u jednoj mreži i kad paket nosi potvrdu za baš ovaj čvor
func (s *Service) joinNetwork(ctx context.Context, pack welcomePack) error {
	if pack.NetworkKey == "" || pack.ForYou == nil {
		return fmt.Errorf("druga strana nije nositelj mrežnog ključa ni ovlašteni primatelj — čvor je uparen, ali nije primljen u mrežu; primiti ga mora netko tko drži ključ mreže ili ovlast za primanje")
	}
	pubKey, err := syncnet.ParsePublicKey(pack.NetworkKey)
	if err != nil {
		return fmt.Errorf("neispravan ključ mreže u paketu: %w", err)
	}
	myKey := s.node.key.Public().(ed25519.PublicKey)
	if err := pack.ForYou.Verify(pubKey, myKey, time.Now()); err != nil {
		return fmt.Errorf("potvrda članstva za ovaj čvor ne vrijedi: %w", err)
	}

	now := time.Now().UTC()
	if err := s.upisiMrezu(ctx, pack.NetworkName, pack.NetworkKey, now, true); err != nil {
		return err
	}
	key := syncnet.PublicNetwork(pack.NetworkName, pubKey)
	s.mu.Lock()
	s.network = &key
	s.joinedAt = now
	s.mu.Unlock()

	return s.saveMembership(ctx, *pack.ForYou)
}

// upisiMrezu upisuje mrežu kojoj ovo računalo od sada pripada. Kad je mreža
// postojala i prije (primanje u mrežu, osnivanje sa zatečenim ključem), u
// istoj transakciji zove ono što je aplikacija zadala s
// PostaviPriPrimanjuUMrezu, a njegov nastavak tek kad je upis prošao.
func (s *Service) upisiMrezu(ctx context.Context, naziv, kljuc string, kad time.Time, postojeca bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // nakon Commita ne radi ništa; prije njega poništava upis
	if _, err := tx.ExecContext(ctx, `INSERT INTO network (id, name, public_key, joined_at, protokol) VALUES (1, ?, ?, ?, ?)`,
		naziv, kljuc, kad, s.protokol()); err != nil {
		return err
	}
	var nastavak func()
	if postojeca {
		if nastavak, err = s.priPrimanjuUMrezu(ctx, tx, naziv); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err == nil && nastavak != nil {
		nastavak()
	}
	return err
}

// myMembership vraća potvrdu ovog čvora, ako je ima: onu koja vrijedi, a
// kad takve nema, zadnju potpisanu, i isteklu (vlastito)
func (s *Service) myMembership(ctx context.Context) *syncnet.Membership {
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return nil
	}
	return p.vlastito(ctx)
}

// stupciClanstva su stupci tablice memberships redom koji čita scanMembership
const stupciClanstva = `node_id, public_key, network, issued_by, issued_at, expires_at, signature, primatelj`

// scanMembership čita redak članstva; primatelj je ovlast potpisnika (JSON)
// kad članstvo nije potpisao ključ mreže
func scanMembership(sc skener) (syncnet.Membership, error) {
	var m syncnet.Membership
	var primatelj string
	izdano, istice := ledger.VrijemeIzBaze{T: &m.IssuedAt}, ledger.VrijemeIzBaze{T: &m.ExpiresAt}
	if err := sc.Scan(&m.DeviceID, &m.DeviceKey, &m.Network, &m.IssuedBy, &izdano, &istice, &m.Signature, &primatelj); err != nil {
		return m, err
	}
	if err := citljivo(EntityMemberships, m.DeviceID, izdano, istice); err != nil {
		return m, err
	}
	if primatelj != "" {
		var o syncnet.Ovlast
		if err := json.Unmarshal([]byte(primatelj), &o); err != nil {
			return m, fmt.Errorf("ovlast primatelja u članstvu %s: %w", m.DeviceID, err)
		}
		m.Primatelj = &o
	}
	return m, nil
}

// primateljJSON je ovlast potpisnika za stupac primatelj; prazno kad je
// članstvo potpisao ključ mreže
func primateljJSON(m syncnet.Membership) string {
	if m.Primatelj == nil {
		return ""
	}
	b, _ := json.Marshal(m.Primatelj.UTC())
	return string(b)
}

// saveMembership upisuje potvrdu i ostavlja verziju — članstva se
// sinkroniziraju, pa i čvor koji nije bio prisutan pri primanju sazna za
// novog člana
func (s *Service) saveMembership(ctx context.Context, m syncnet.Membership) error {
	return s.uTransakciji(ctx, func(tx *sql.Tx) error { return s.upisiClanstvo(ctx, tx, m) })
}

// upisiClanstvo je saveMembership u transakciji koju vodi pozivatelj
func (s *Service) upisiClanstvo(ctx context.Context, tx *sql.Tx, m syncnet.Membership) error {
	if !vremenaClanstva(m) {
		return fmt.Errorf("članstvo čvora %s: %w", m.DeviceID, ledger.ErrVrijemeIzvan)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (node_id, public_key, network, issued_by, issued_at, expires_at, signature, created_at, primatelj)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			public_key = excluded.public_key, network = excluded.network, issued_by = excluded.issued_by,
			issued_at = excluded.issued_at, expires_at = excluded.expires_at, signature = excluded.signature,
			primatelj = excluded.primatelj
	`, m.DeviceID, m.DeviceKey, m.Network, m.IssuedBy, m.IssuedAt.UTC(), m.ExpiresAt.UTC(), m.Signature, time.Now().UTC(), primateljJSON(m)); err != nil {
		return err
	}
	_, err := s.rec.RecordPotpisan(ctx, tx, EntityMemberships, m.DeviceID, m)
	return err
}

// uTransakciji izvede fn u jednoj transakciji: sve ili ništa
func (s *Service) uTransakciji(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeMembership opoziva člana: potvrda se arhivira, uz zapis opoziva, i
// to putuje na sve čvorove; od tada mu nitko ne odgovara na razmjenu, ni
// kad potvrdu pokaže sam. Opoziva se svako valjano članstvo tog imena
// (zaOpoziv), ne red u tablici. Kad opoziva ključem mreže, uvijek opoziva i
// sve dotad izdane ovlasti za primanje ključeva tog imena, i one koje ovaj
// čvor ne zna, a time i članstva koja su ti ključevi potpisali; vraća te
// čvorove. Ključem mreže opoziva se i član čije je članstvo ovdje isteklo.
// Opoziv ključem mreže vrijedi za svako članstvo ključeva tog imena izdano
// do sada (trenuciOpozivaClanstva), i za ono koje ovaj čvor ne zna, a
// opoziv primatelja samo za članstvo koje je on izdao.
func (s *Service) RevokeMembership(ctx context.Context, nodeID string) ([]string, error) {
	defer s.javiPromjenuClanstva()
	if nodeID == s.node.ID {
		return nil, fmt.Errorf("čvor ne može opozvati sam sebe")
	}
	o, err := s.zaOpozivClana(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	pogodjeni, err := s.pogodjeniOpozivom(ctx, nodeID, o)
	if err == nil {
		err = s.uTransakciji(ctx, func(tx *sql.Tx) error {
			if err := s.opozoviClanstvaTx(ctx, tx, nodeID, o); err != nil || !o.mrezni {
				return err
			}
			return s.opozoviOvlastiTx(ctx, tx, nodeID, o.kljucevi, o.ovlasti, o.priv, o.sada)
		})
	}
	if err != nil {
		return nil, err
	}
	return pogodjeni, nil
}

// pogodjeniOpozivom su drugi čvorovi čija su članstva potpisali ključevi
// čvora nodeID; gube ih samo kad opoziva ključ mreže
func (s *Service) pogodjeniOpozivom(ctx context.Context, nodeID string, o opozivClana) ([]string, error) {
	if !o.mrezni {
		return nil, nil
	}
	pogodjeni, err := s.primljeniKljucevima(ctx, o.kljucevi)
	return slices.DeleteFunc(pogodjeni, func(id string) bool { return id == nodeID }), err
}

// opozivClana je ono što opoziv člana zapisuje: valjana članstva tog imena,
// njegove ovlasti za primanje, ključeve čije se ovlasti opozivaju, ključ
// kojim se potpisuje (mrezni kad je to ključ mreže), trenutak potpisa i po
// ključu trenutak opoziva članstva (trenuciOpozivaClanstva)
type opozivClana struct {
	clanstva []syncnet.Membership
	ovlasti  []syncnet.Ovlast
	kljucevi []string
	priv     ed25519.PrivateKey
	mrezni   bool
	sada     time.Time
	izdano   map[string]time.Time
}

// trenuciOpozivaClanstva su po ključu trenuci koje nosi opoziv članstva:
// za svaki ključ iz kljucevi sada, a za ključ valjanog članstva (clanstva)
// kasniji od tog i njegova izdavanja. Ključem mreže kljucevi su svi
// poznati ključevi tog imena, pa opoziv vrijedi i za članstvo koje je do
// sada izdalo drugo računalo, a ovo ga još ne zna. Kasniji trenutak uzima
// se samo iz članstava koja sada vrijede, jer samo za njih vrijedi granica
// izdavanja unaprijed (razmjena.Membership.Verify). Primatelj zadaje samo
// članstva koja je izdao, bez ključeva i bez sada.
func trenuciOpozivaClanstva(sada time.Time, kljucevi []string, clanstva []syncnet.Membership) map[string]time.Time {
	out := map[string]time.Time{}
	for _, k := range kljucevi {
		out[k] = sada
	}
	for _, m := range clanstva {
		if t, ima := out[m.DeviceKey]; !ima || m.IssuedAt.After(t) {
			out[m.DeviceKey] = m.IssuedAt
		}
	}
	return out
}

// zaOpozivClana skuplja što opoziv člana nodeID zapisuje. Ključevi za
// opoziv su iz svakog potpisanog članstva tog imena (i isteklog) i iz
// svake njegove ovlasti. Bez valjanog članstva, bez ovlasti i bez
// neopozvanog potpisanog članstva koje ovaj čvor smije opozvati, čvor nije
// član.
func (s *Service) zaOpozivClana(ctx context.Context, nodeID string) (opozivClana, error) {
	p, err := s.ucitajClanstva(ctx)
	if errors.Is(err, errNijeClan) {
		return opozivClana{}, errNemaMreze
	}
	if err != nil {
		return opozivClana{}, err
	}
	o := opozivClana{clanstva: p.zaOpoziv(ctx, nodeID)}
	if o.ovlasti, err = s.ovlastiCvora(ctx, nodeID); err != nil {
		return o, err
	}
	if o.priv, o.mrezni, err = s.potpisnikOpoziva(o.clanstva, len(o.ovlasti) > 0); err != nil {
		return o, err
	}
	potpisana := p.potpisanaImena(nodeID)
	if !o.imaSto(p.neopozvana(ctx, potpisana)) {
		return o, fmt.Errorf("čvor %s nije član", nodeID)
	}
	o.kljucevi = kljuceviZaOpoziv(append(slices.Clone(o.clanstva), potpisana...), o.ovlasti)
	o.sada = s.sadOpoziva()
	var kljucevi []string
	if o.mrezni {
		kljucevi = o.kljucevi
	}
	o.izdano = trenuciOpozivaClanstva(o.sada, kljucevi, o.clanstva)
	return o, nil
}

// imaSto: opoziv ima što opozvati, valjano članstvo ili, ključem mreže,
// ovlast za primanje ili potpisano članstvo koje još nije opozvano
// (neopozvanih, npr. isteklo)
func (o opozivClana) imaSto(neopozvanih int) bool {
	return len(o.clanstva) > 0 || (o.mrezni && len(o.ovlasti)+neopozvanih > 0)
}

// potpisnikOpoziva je ključ kojim ovaj čvor smije opozvati sva zadana
// članstva (potpisnikOpozivaClanstva), i je li to ključ mreže. Jedno koje ne
// smije odbija cijeli opoziv: primatelj ne opoziva ime čije je drugo valjano
// članstvo izdao ključ mreže ili drugi primatelj.
func (s *Service) potpisnikOpoziva(clanstva []syncnet.Membership, imaOvlast bool) (ed25519.PrivateKey, bool, error) {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network != nil && network.CanSign() {
		return network.Private(), true, nil
	}
	var priv ed25519.PrivateKey
	for _, m := range clanstva {
		k, err := s.potpisnikOpozivaClanstva(m, imaOvlast)
		if err != nil {
			return nil, false, err
		}
		priv = k
	}
	return priv, false, nil
}

// potpisnikOpozivaClanstva je ključ ovog čvora kad je on primatelj koji je
// to članstvo izdao. Člana s ovlašću za primanje (imaOvlast, iz tablice ili
// knjige) opoziva samo ključ mreže, jer mu se opoziva i ovlast.
func (s *Service) potpisnikOpozivaClanstva(m syncnet.Membership, imaOvlast bool) (ed25519.PrivateKey, error) {
	switch {
	case imaOvlast:
		return nil, fmt.Errorf("čvor %s ima ovlast za primanje: opozvati ga može samo čvor koji drži ključ mreže", m.DeviceID)
	case m.Primatelj != nil && m.Primatelj.DeviceKey == s.node.PublicKey():
		return s.node.key, nil
	}
	return nil, fmt.Errorf("članstvo čvora %s opoziva nositelj ključa mreže ili primatelj koji ga je izdao", m.DeviceID)
}

// opozoviClanstvaTx miče članstvo računala nodeID (makniClanstva) i za
// svaki ključ iz o.izdano zapisuje jedan opoziv članstva s tim trenutkom,
// potpisan ključem o.priv (vrijedi i za potvrdu koju čvor pokaže sam)
func (s *Service) opozoviClanstvaTx(ctx context.Context, tx *sql.Tx, nodeID string, o opozivClana) error {
	if err := s.makniClanstva(ctx, tx, nodeID, o.clanstva); err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(o.izdano)) {
		if err := s.zapisiOpoziv(ctx, tx, o.priv, OpozivClanstva, nodeID, k, o.izdano[k], o.sada); err != nil {
			return err
		}
	}
	return nil
}

// upisanoClanstvo je redak članstva računala, ili ništa kad ga nema. Redak
// koji se ne da pročitati vrati s onim što je iz njega pročitano, da se može
// obrisati.
func (s *Service) upisanoClanstvo(ctx context.Context, tx *sql.Tx, nodeID string) ([]syncnet.Membership, error) {
	red, necitljiv, err := tablicaClanstava.redovi(ctx, s, tx, `WHERE node_id = ?`, nodeID)
	return append(red, necitljiv...), err
}

// makniClanstva briše red članstva računala nodeID s površine i arhivira ga
// u knjizi: sa svakim valjanim članstvom iz clanstva, a kad valjanih nema, s
// onim što je u redu stajalo. Bez reda i bez valjanog članstva nema što
// maknuti.
func (s *Service) makniClanstva(ctx context.Context, tx *sql.Tx, nodeID string, clanstva []syncnet.Membership) error {
	if len(clanstva) == 0 {
		red, err := s.upisanoClanstvo(ctx, tx, nodeID)
		if err != nil || len(red) == 0 {
			return err
		}
		clanstva = red
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM memberships WHERE node_id = ?`, nodeID); err != nil {
		return err
	}
	for _, m := range clanstva {
		if _, err := s.rec.ArchivePotpisan(ctx, tx, EntityMemberships, nodeID, m); err != nil {
			return err
		}
	}
	return nil
}

// Member je član za prikaz
type Member struct {
	syncnet.Membership
	Valid bool `json:"valid"`
	// Problem je rečenica zašto članstvo ne vrijedi; piše je aplikacija
	// iz Nevazenje
	Problem   string `json:"problem,omitempty"`
	Nevazenje `json:"-"`
	IsSelf    bool `json:"is_self"`
	// OvlastZaPrimanje je zadnja ovlast ovog imena da prima druge, kad je ima
	OvlastZaPrimanje *Primatelj `json:"ovlast_za_primanje,omitempty"`
	// OvlastDrugomKljucu: ovlast za primanje glasi na drugi ključ nego
	// članstvo (npr. računalo je ponovno instalirano)
	OvlastDrugomKljucu bool `json:"ovlast_drugom_kljucu,omitempty"`
	// Rok je stanje roka članstva (obnova.go)
	Rok Rok `json:"rok"`
	// BezClanstva: računalo ima ovlast za primanje, a ovo računalo ne zna
	// nijedno njegovo valjano članstvo (clanoviSamoSOvlascu)
	BezClanstva bool `json:"bez_clanstva,omitempty"`
}

// ListMembers vraća za svako poznato računalo članstvo koje za njega
// vrijedi (clanstvaZaPrikaz, tablica i knjiga), a kad takvog nema, red
// tablice s razlogom zbog kojeg ne vrijedi. Računalo čiji se zapis članstva
// ne da pročitati je na popisu, a ne vrijedi kao član. Uz svako ide zadnja
// ovlast za primanje tog imena, i kad glasi na drugi ključ.
func (s *Service) ListMembers(ctx context.Context) ([]Member, error) {
	clanstva, err := s.clanstvaZaPrikaz(ctx)
	if err != nil {
		return nil, err
	}
	necitljiva, err := s.clanstvaKojihNemaNaPopisu(ctx, clanstva)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	network := s.network
	s.mu.Unlock()

	svi, _ := s.ListOvlasti(ctx) // bez ovlasti popis članova i dalje vrijedi
	ovlasti := map[string]*Primatelj{}
	for i := range svi {
		ovlasti[svi[i].DeviceID] = &svi[i]
	}

	out := make([]Member, 0, len(clanstva))
	for _, m := range clanstva {
		out = append(out, s.clanZaPrikaz(m, ovlasti, s.nevazenjeClanstva(ctx, network, m)))
	}
	for _, m := range necitljiva {
		out = append(out, s.clanZaPrikaz(m, ovlasti, Nevazenje{ZastoNevazi: NevaziClanstvoNecitljivo}))
	}
	return append(out, s.clanoviSamoSOvlascu(append(clanstva, necitljiva...), svi)...), nil
}

// clanZaPrikaz je član za prikaz s članstvom m i ovlašću tog imena
func (s *Service) clanZaPrikaz(m syncnet.Membership, ovlasti map[string]*Primatelj, zasto Nevazenje) Member {
	member := Member{Membership: m, IsSelf: m.DeviceID == s.node.ID, Nevazenje: zasto, Valid: zasto.ZastoNevazi == ""}
	if o := ovlasti[m.DeviceID]; o != nil {
		member.OvlastZaPrimanje, member.OvlastDrugomKljucu = o, m.DeviceKey != "" && o.DeviceKey != m.DeviceKey
	}
	member.Rok = rokZa(m.ExpiresAt, time.Now(), true)
	return member
}

// clanstvaZaPrikaz su po imenu računala članstvo koje za njega vrijedi
// (svaIzabrana, iz tablice i knjige), a za ime bez takvog red tablice,
// poredana po izdavanju. Red tablice briše svaka arhivirana verzija, pa
// sam ne kaže tko je član.
func (s *Service) clanstvaZaPrikaz(ctx context.Context) ([]syncnet.Membership, error) {
	redovi, err := s.svaClanstva(ctx)
	if err != nil {
		return nil, err
	}
	p, err := s.ucitajClanstva(ctx)
	if errors.Is(err, errNijeClan) {
		return redovi, nil
	}
	if err != nil {
		return nil, err
	}
	izabrana := p.svaIzabrana(ctx)
	out := make([]syncnet.Membership, 0, len(izabrana)+len(redovi))
	for _, m := range izabrana {
		out = append(out, *m)
	}
	for _, m := range redovi {
		if izabrana[m.DeviceID] == nil {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b syncnet.Membership) int {
		return cmp.Or(a.IssuedAt.Compare(b.IssuedAt), cmp.Compare(a.DeviceID, b.DeviceID))
	})
	return out, nil
}

// clanoviSamoSOvlascu su za prikaz druga računala koja imaju ovlast za
// primanje (ListOvlasti, tablica i knjiga), a nisu u popisu članstava za
// prikaz: ovo računalo ne zna nijedno njihovo valjano članstvo ni red
// tablice. Ne vrijede kao članovi, ali se vide, pa im računalo s ključem
// mreže može oduzeti ovlast ili opozvati članstvo.
func (s *Service) clanoviSamoSOvlascu(clanstva []syncnet.Membership, ovlasti []Primatelj) []Member {
	uPopisu := map[string]bool{s.node.ID: true}
	for _, m := range clanstva {
		uPopisu[m.DeviceID] = true
	}
	var out []Member
	for i := range ovlasti {
		o := &ovlasti[i]
		if uPopisu[o.DeviceID] {
			continue
		}
		out = append(out, Member{
			Membership:       syncnet.Membership{Network: o.Network, DeviceID: o.DeviceID, DeviceKey: o.DeviceKey},
			Nevazenje:        Nevazenje{ZastoNevazi: NevaziBezClanstva},
			OvlastZaPrimanje: o, BezClanstva: true,
		})
	}
	return out
}

// svaClanstva su sva članstva iz tablice, najstarija prva; čitaju se do kraja
// prije ocjene, jer ocjena čita opozive iz iste baze. Redak koji se ne da
// pročitati preskoči se (tablicaPotvrda).
func (s *Service) svaClanstva(ctx context.Context) ([]syncnet.Membership, error) {
	clanstva, _, err := tablicaClanstava.redovi(ctx, s, s.db, `ORDER BY issued_at`)
	return clanstva, err
}

// nevazenjeClanstva je zašto članstvo ne vrijedi za našu mrežu; prazno
// kad vrijedi
func (s *Service) nevazenjeClanstva(ctx context.Context, network *syncnet.NetworkKey, m syncnet.Membership) Nevazenje {
	if network == nil {
		return Nevazenje{ZastoNevazi: NevaziBezMreze}
	}
	pub, err := syncnet.ParsePublicKey(m.DeviceKey)
	if err != nil {
		return Nevazenje{ZastoNevazi: NevaziNeispravanKljuc}
	}
	if err := s.provjeriClanstvo(ctx, network.Public, m, pub); err != nil {
		return s.nevaljano(network, m, err)
	}
	return Nevazenje{}
}

// nevaljano je zašto članstvo m ne prođe provjeru (greška err). Računalo
// s ključem mreže svoje isteklo članstvo obnavlja samo, gumbom, pa ga ne
// treba ponovno primati.
func (s *Service) nevaljano(network *syncnet.NetworkKey, m syncnet.Membership, err error) Nevazenje {
	switch {
	case !errors.Is(err, syncnet.ErrExpired):
		return Nevazenje{ZastoNevazi: NevaziProvjera, Uzrok: err}
	case m.DeviceID == s.node.ID && network.CanSign():
		return Nevazenje{ZastoNevazi: NevaziIstekloKljucMreze, Do: m.ExpiresAt}
	}
	return Nevazenje{ZastoNevazi: NevaziIsteklo, Do: m.ExpiresAt}
}

// paketMreze je paket dobrodošlice bez potvrde za drugoga: mreža i vlastito
// članstvo. Isti je kao onaj čvora bez ključa mreže, pa ga i stariji
// programi razumiju; nil kad ovaj čvor nije ni u jednoj mreži.
func (s *Service) paketMreze(ctx context.Context) *welcomePack {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil {
		return nil
	}
	return &welcomePack{
		NetworkName: network.Name,
		NetworkKey:  syncnet.PublicKeyString(network.Public),
		Mine:        s.myMembership(ctx),
	}
}

// procitajDobrodoslicu čita paket druge strane; bez paketa je prazan
func procitajDobrodoslicu(raw json.RawMessage) (p welcomePack, err error) {
	if len(raw) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("paket dobrodošlice se ne može pročitati: %w", err)
	}
	return p, nil
}

// pokazaoClanstvo javlja nosi li paket druge strane, računala id s ključem
// kljuc, njezino valjano članstvo ove mreže pod tim imenom
func (s *Service) pokazaoClanstvo(ctx context.Context, p welcomePack, id string, kljuc ed25519.PublicKey) bool {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	return network != nil && p.Mine != nil && p.Mine.DeviceID == id && s.provjeriClanstvo(ctx, network.Public, *p.Mine, kljuc) == nil
}

// spremiNovijeVlastito zapiše članstvo koje je drugi čvor pri uparivanju
// izdao ovom čvoru, a već je u toj mreži: kad vrijedi za ovo ime i ključ, a
// novije je od onoga što ovaj čvor ima. Bez zapisa bi stiglo tek razmjenom,
// koju čvor bez valjanog članstva ne može započeti.
func (s *Service) spremiNovijeVlastito(ctx context.Context, mreza ed25519.PublicKey, m syncnet.Membership) {
	if m.DeviceID != s.node.ID || s.provjeriClanstvo(ctx, mreza, m, s.node.key.Public().(ed25519.PublicKey)) != nil {
		return
	}
	if ima, err := s.izabranoClanstvo(ctx, s.node.ID); err == nil && ima.DeviceKey == m.DeviceKey && !ima.IssuedAt.Before(m.IssuedAt) {
		return
	}
	if err := s.saveMembership(ctx, m); err != nil {
		log.Printf("uparivanje: novo članstvo ovog računala nije spremljeno: %v", err) // stiže i razmjenom
		return
	}
	s.javiPromjenuClanstva()
}

// acceptWelcome obrađuje paket druge strane nakon uspješnog uparivanja.
// Vraća je li drugi čvor sada član naše mreže, je li ga upravo primilo ovo
// računalo (Primljen), i ishod za ekran. Paired postavlja pozivatelj. Članstvo
// iz given.ForYou već je zapisano, prije slanja (primiNakonPotvrde).
func (s *Service) acceptWelcome(ctx context.Context, raw json.RawMessage, peerID string, peerKey ed25519.PublicKey, given *welcomePack) (PairOutcome, error) {
	theirs, err := procitajDobrodoslicu(raw)
	if err != nil {
		return PairOutcome{}, err
	}

	s.mu.Lock()
	network := s.network
	s.mu.Unlock()

	// nismo ni u jednoj mreži: jedini način unutra je da nas druga strana primi
	if network == nil {
		if err := s.joinNetwork(ctx, theirs); err != nil {
			return PairOutcome{}, err
		}
		if theirs.Mine != nil {
			_ = s.saveMembership(ctx, *theirs.Mine) // potvrda druge strane samo ubrzava prvu razmjenu; stiže i razmjenom
		}
		// Ključ mreže ovo računalo dozna tek s potvrdom, pa otisak ne može
		// pokazati prije nje: čovjek ga usporedi s drugim računalom sada
		return PairOutcome{Member: true, Ishod: IshodUsaoUMrezu, Mreza: theirs.NetworkName}, nil
	}

	// u mreži smo: druga strana je ili iste mreže, ili ju mi primamo, ili ništa
	ourKey := syncnet.PublicKeyString(network.Public)
	if theirs.NetworkKey != "" && theirs.NetworkKey != ourKey {
		return PairOutcome{}, fmt.Errorf("čvor %s pripada drugoj mreži (%q) — ne može biti član naše", peerID, theirs.NetworkName)
	}
	if theirs.ForYou != nil {
		s.spremiNovijeVlastito(ctx, network.Public, *theirs.ForYou)
	}
	if s.pokazaoClanstvo(ctx, theirs, peerID, peerKey) {
		_ = s.saveMembership(ctx, *theirs.Mine) // već je član; potvrda stiže i razmjenom
		return PairOutcome{Member: true, Ishod: IshodVecClan}, nil
	}
	if given != nil && given.ForYou != nil {
		return PairOutcome{Member: true, Primljen: true, Ishod: IshodPrimio, Racunalo: peerID, Mreza: network.Name}, nil
	}
	return PairOutcome{Ishod: IshodNijeClan, Racunalo: peerID}, nil
}
