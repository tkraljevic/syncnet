package sync

// Ovlašteni primatelj i opozivi.
//
// Nositelj ključa mreže može članu dati ovlast da prima druge (npr. uredski
// poslužitelj prima uredska računala, a ključ mreže ostaje na USB-u).
// Članstvo koje primatelj potpiše nosi njegovu ovlast, pa ga svaki član
// provjeri sam: ključ mreže → ovlast → članstvo.
//
// Čvor svoju potvrdu (i ovlast, ako je ima) pokazuje u certifikatu
// razmjene, pa ga drugi član prima i prije nego što mu potvrda stigne
// knjigom — nije ga potrebno upariti sa svakim čvorom.
//
// Opoziv je zapis u knjizi (opozivi): potvrda istog ključa izdana tada ili
// ranije više ne vrijedi, iako potpis i rok štimaju. Opozvana ovlast
// poništava i sva članstva koja je primatelj potpisao.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// EntityOvlasti i EntityOpozivi su nazivi entiteta u knjizi verzija
const (
	EntityOvlasti = "ovlasti"
	EntityOpozivi = "opozivi"
)

// OvlastValidity je rok ovlasti za primanje; članstvo koje primatelj izda
// ne traje dulje od njegove ovlasti
const OvlastValidity = 2 * MembershipValidity

// Vrste opoziva
const (
	OpozivClanstva = "clanstvo"
	OpozivOvlasti  = "ovlast"
)

// ErrOpozvano: potvrda je opozvana
var ErrOpozvano = errors.New("potvrda je opozvana")

var errNemaMreze = errors.New("ovaj čvor nije ni u jednoj mreži")

// vjerodajniceCvora su ono što čvor pokazuje u certifikatu razmjene
type vjerodajniceCvora struct {
	Clanstvo *syncnet.Membership `json:"clanstvo,omitempty"`
	Ovlast   *syncnet.Ovlast     `json:"ovlast,omitempty"`
}

// vjerodajnice su potvrda ovog čvora i njegova ovlast za primanje (JSON),
// za certifikat razmjene; nil dok čvor nije član
func (s *Service) vjerodajnice() []byte {
	ctx := context.Background()
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return nil
	}
	m := p.zaPokazivanje(ctx)
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(vjerodajniceCvora{Clanstvo: m, Ovlast: s.mojaOvlast(ctx)}) // zapis ne pada
	return b
}

// Opoziv je zapis da potvrda (članstvo ili ovlast) više ne vrijedi. Zapis
// putuje knjigom kao i svaki drugi, pa vrijedi samo potpisan: opoziv ovlasti
// ključem mreže, opoziv članstva ključem mreže ili primatelja koji je to
// članstvo izdao. Nepotpisan ili tuđe potpisan opoziv ne opoziva ništa.
type Opoziv = syncnet.Opoziv

const stupciOpoziva = `id, vrsta, node_id, public_key, issued_at, opozvano_at, opozvao, potpisnik, potpis`

func scanOpoziv(sc skener) (Opoziv, error) {
	var op Opoziv
	izdano, opozvano := ledger.VrijemeIzBaze{T: &op.IssuedAt}, ledger.VrijemeIzBaze{T: &op.OpozvanoAt}
	if err := sc.Scan(&op.ID, &op.Vrsta, &op.NodeID, &op.PublicKey, &izdano, &opozvano, &op.Opozvao, &op.Potpisnik, &op.Potpis); err != nil {
		return op, err
	}
	return op, citljivo(EntityOpozivi, op.ID, izdano, opozvano)
}

// ListOpozivi vraća sve opozive, najnovije prve
func (s *Service) ListOpozivi(ctx context.Context) ([]Opoziv, error) {
	return s.redoviOpoziva(ctx, `SELECT `+stupciOpoziva+` FROM opozivi ORDER BY opozvano_at DESC, id`)
}

// redoviOpoziva su redovi tablice opoziva iz upita. Redak s vremenom koje se
// ne da pročitati preskoči samo kad ispravan opoziv iste oznake stoji u
// knjizi, odakle se ionako čita. Inače je to greška: ne zna se što je
// opozvano, pa potvrda ne smije vrijediti.
func (s *Service) redoviOpoziva(ctx context.Context, upit string, args ...any) ([]Opoziv, error) {
	rows, err := s.db.QueryContext(ctx, upit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Opoziv
	var necitljivi []*necitljivoVrijeme
	for rows.Next() {
		op, err := scanOpoziv(rows)
		var n *necitljivoVrijeme
		switch {
		case errors.As(err, &n):
			necitljivi = append(necitljivi, n)
		case err != nil:
			return nil, err
		default:
			out = append(out, op)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, n := range necitljivi {
		uKnjizi, err := s.opozivUKnjizi(ctx, n.id, "1")
		if err != nil {
			return nil, err
		}
		if !uKnjizi {
			return nil, n
		}
		s.javiPreskocen(n.tablica, n.id, n)
	}
	return out, nil
}

// opozivUKnjizi: knjiga ima ispravan opoziv te oznake u verziji koja
// zadovoljava uvjet nad retkom ("1": u bilo kojoj). Pod istom oznakom zapisa
// može stajati i nešto drugo.
func (s *Service) opozivUKnjizi(ctx context.Context, id, uvjet string) (bool, error) {
	verzije, err := sadrzajiVerzija[Opoziv](ctx, s.db, `SELECT payload FROM record_versions WHERE entity = ? AND entity_id = ? AND `+uvjet, EntityOpozivi, id)
	return slices.ContainsFunc(verzije, func(op Opoziv) bool { return op.ID == id && op.Ispravan() }), err
}

// zapisiOpoziv potpiše opoziv zadanim ključem, upiše ga i ostavi verziju:
// vrijedi za sve izdano do trenutka izdano, a potpisan je u trenutku kad.
// Oznaka uključuje sažetak potpisa (syncnet.Opoziv.Oznaka). Redak iste
// oznake se zamijeni, pa je opoziv u tablici točno onaj koji je upravo
// potpisan.
func (s *Service) zapisiOpoziv(ctx context.Context, tx *sql.Tx, priv ed25519.PrivateKey, vrsta, nodeID, kljuc string, izdano, kad time.Time) error {
	op := Opoziv{
		Vrsta: vrsta, NodeID: nodeID, PublicKey: kljuc, IssuedAt: izdano.UTC().Truncate(time.Second),
		OpozvanoAt: kad.UTC().Truncate(time.Second), Opozvao: s.node.ID,
	}.Potpisi(priv)
	return s.upisiOpoziv(ctx, tx, op)
}

// upisiOpoziv upiše potpisan opoziv u tablicu i ostavi verziju. Vremena
// idu u UTC-u (potpis pokriva sekunde, ne zonu): iz druge zone baza ih ne bi
// znala pročitati, a nečitljiv opoziv poništava svaku potvrdu tog ključa.
func (s *Service) upisiOpoziv(ctx context.Context, tx *sql.Tx, op Opoziv) error {
	if !vremenaOpoziva(op) {
		return fmt.Errorf("opoziv %s: %w", op.ID, ledger.ErrVrijemeIzvan)
	}
	op.IssuedAt, op.OpozvanoAt = op.IssuedAt.UTC(), op.OpozvanoAt.UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO opozivi (`+stupciOpoziva+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			vrsta = excluded.vrsta, node_id = excluded.node_id, public_key = excluded.public_key,
			issued_at = excluded.issued_at, opozvano_at = excluded.opozvano_at, opozvao = excluded.opozvao,
			potpisnik = excluded.potpisnik, potpis = excluded.potpis
	`, op.ID, op.Vrsta, op.NodeID, op.PublicKey, op.IssuedAt, op.OpozvanoAt, op.Opozvao, op.Potpisnik, op.Potpis); err != nil {
		return err
	}
	_, err := s.rec.RecordPotpisan(ctx, tx, EntityOpozivi, op.ID, op)
	return err
}

// opozvano javlja je li potvrda te vrste i ključa, izdana u trenutku
// izdano, opozvana opozivom koji je potpisao jedan od ovlaštenih ključeva.
// Opozivi se čitaju iz tablice i iz svih verzija u knjizi (opoziviKljuca).
// Kad se opozivi ne mogu pročitati, potvrda ne vrijedi.
func (s *Service) opozvano(ctx context.Context, vrsta, kljuc string, izdano time.Time, ovlasteni ...ed25519.PublicKey) bool {
	opozivi, err := s.opoziviKljuca(ctx, vrsta, kljuc)
	if err != nil {
		return true
	}
	return pokrivaju(opozivi, izdano, ovlasteni...)
}

// pokrivaju: među opozivima jedne vrste i ključa je opoziv potvrde izdane u
// trenutku izdano, koji je potpisao jedan od ovlaštenih ključeva
func pokrivaju(opozivi []Opoziv, izdano time.Time, ovlasteni ...ed25519.PublicKey) bool {
	return slices.ContainsFunc(opozivi, func(op Opoziv) bool {
		return op.IssuedAt.Unix() >= izdano.Unix() && op.Potpisao(ovlasteni...)
	})
}

// opoziviKljuca su opozivi potvrda te vrste i ključa: redovi tablice i
// opozivi iz svih verzija u knjizi, i arhiviranih (sažimanje čuva svaku,
// akti_sazimanje.go). Čitaju se samo pod oznakom koja počinje vrstom i
// ključem (rasponOznaka), jer je oznaka opoziva izvedena iz njih
// (razmjena.Opoziv.Oznaka).
func (s *Service) opoziviKljuca(ctx context.Context, vrsta, kljuc string) ([]Opoziv, error) {
	od, do := rasponOznaka(vrsta, kljuc)
	opozivi, err := s.opoziviURasponu(ctx, od, do)
	return samoKljuca(opozivi, vrsta, kljuc), err
}

// samoKljuca su od zadanih opozivi te vrste i ključa
func samoKljuca(opozivi []Opoziv, vrsta, kljuc string) []Opoziv {
	return slices.DeleteFunc(opozivi, func(op Opoziv) bool { return op.Vrsta != vrsta || op.PublicKey != kljuc })
}

// opoziviURasponu su redovi tablice i opozivi iz svih verzija u knjizi s
// oznakom u rasponu [od, do)
func (s *Service) opoziviURasponu(ctx context.Context, od, do string) ([]Opoziv, error) {
	uTablici, err := s.opoziviUTablici(ctx, od, do)
	if err != nil {
		return nil, err
	}
	uKnjizi, err := s.opoziviUKnjizi(ctx, od, do)
	return append(uTablici, uKnjizi...), err
}

// opoziviUKnjizi su opozivi iz svih verzija u knjizi s oznakom u rasponu
// [od, do)
func (s *Service) opoziviUKnjizi(ctx context.Context, od, do string) ([]Opoziv, error) {
	return sadrzajiVerzija[Opoziv](ctx, s.db, `SELECT payload FROM record_versions WHERE entity = ? AND entity_id >= ? AND entity_id < ?`,
		EntityOpozivi, od, do)
}

// rasponOznaka su granice oznaka opoziva te vrste i ključa: od
// "vrsta:ključ:" do prvog niza iza svih koji tako počinju
func rasponOznaka(vrsta, kljuc string) (od, do string) {
	return vrsta + ":" + kljuc + ":", vrsta + ":" + kljuc + ";"
}

// opoziviUTablici su redovi tablice opoziva s oznakom u rasponu [od, do)
func (s *Service) opoziviUTablici(ctx context.Context, od, do string) ([]Opoziv, error) {
	return s.redoviOpoziva(ctx, `SELECT `+stupciOpoziva+` FROM opozivi WHERE id >= ? AND id < ?`, od, do)
}

// provjeriClanstvo: potpis i rok (i lanac kroz ovlast primatelja), te da
// ni članstvo ni ovlast njegova primatelja nisu opozvani. Isteklo članstvo
// vrijedi još za pričuvnog roka (obnova.go).
func (s *Service) provjeriClanstvo(ctx context.Context, networkPub ed25519.PublicKey, m syncnet.Membership, pub ed25519.PublicKey) error {
	if err := m.Verify(networkPub, pub, time.Now()); err != nil && !uPricuvi(m, err, time.Now()) {
		return err
	}
	return s.opozivClanstva(ctx, networkPub, m)
}

// opozivClanstva je greška ErrOpozvano kad je članstvo m opozvano, ili
// ovlast njegova primatelja; inače nil. Rok i potpis se ovdje ne gledaju.
func (s *Service) opozivClanstva(ctx context.Context, networkPub ed25519.PublicKey, m syncnet.Membership) error {
	if s.clanstvoOpozvano(ctx, networkPub, m) {
		return fmt.Errorf("%w: članstvo čvora %s", ErrOpozvano, m.DeviceID)
	}
	if o := m.Primatelj; o != nil && s.opozvano(ctx, OpozivOvlasti, o.DeviceKey, o.IssuedAt, networkPub) {
		return fmt.Errorf("%w: ovlast primatelja %s, koji je primio %s", ErrOpozvano, o.DeviceID, m.DeviceID)
	}
	return nil
}

// clanstvoOpozvano: opozvano je samo članstvo m. Ovlast njegova primatelja
// se ne gleda.
func (s *Service) clanstvoOpozvano(ctx context.Context, networkPub ed25519.PublicKey, m syncnet.Membership) bool {
	return s.opozvano(ctx, OpozivClanstva, m.DeviceKey, pokrivenoOd(m), opozivateljiClanstva(networkPub, m)...)
}

// pokrivenoOd je trenutak od kojeg opoziv pokriva članstvo m. Članstvo
// ključem mreže pokriva opoziv izdan do njegova trenutka, pa ga ključ mreže
// smije ponovno izdati. Članstvo koje je potpisao primatelj pokriva svaki
// opoziv tog ključa koji je potpisao ključ mreže ili taj primatelj, bez
// obzira na trenutke: inače bi primatelj koji
// opoziv još nije primio opozvanom članu izdao članstvo s kasnijim
// trenutkom (obnova, gumb Obnovi, uparivanje), i ono bi vrijedilo svugdje.
func pokrivenoOd(m syncnet.Membership) time.Time {
	if m.Primatelj != nil {
		return time.Time{}
	}
	return m.IssuedAt
}

// opozivateljiClanstva su ključevi čiji opoziv članstva vrijedi: ključ
// mreže i primatelj koji je to članstvo izdao (Verify je već provjerio
// njegov ključ)
func opozivateljiClanstva(networkPub ed25519.PublicKey, m syncnet.Membership) []ed25519.PublicKey {
	if m.Primatelj == nil {
		return []ed25519.PublicKey{networkPub}
	}
	primatelj, _ := syncnet.ParsePublicKey(m.Primatelj.DeviceKey)
	return []ed25519.PublicKey{networkPub, primatelj}
}

// provjeriOvlast: potpis ključa mreže, rok i opoziv
func (s *Service) provjeriOvlast(ctx context.Context, networkPub ed25519.PublicKey, o syncnet.Ovlast) error {
	if err := o.Verify(networkPub, time.Now()); err != nil {
		return err
	}
	if s.opozvano(ctx, OpozivOvlasti, o.DeviceKey, o.IssuedAt, networkPub) {
		return fmt.Errorf("%w: ovlast čvora %s", ErrOpozvano, o.DeviceID)
	}
	return nil
}

const stupciOvlasti = `node_id, public_key, network, issued_by, issued_at, expires_at, signature`

func scanOvlast(sc skener) (syncnet.Ovlast, error) {
	var o syncnet.Ovlast
	izdano, istice := ledger.VrijemeIzBaze{T: &o.IssuedAt}, ledger.VrijemeIzBaze{T: &o.ExpiresAt}
	if err := sc.Scan(&o.DeviceID, &o.DeviceKey, &o.Network, &o.IssuedBy, &izdano, &istice, &o.Signature); err != nil {
		return o, err
	}
	return o, citljivo(EntityOvlasti, o.DeviceID, izdano, istice)
}

func (s *Service) getOvlast(ctx context.Context, nodeID string) (*syncnet.Ovlast, error) {
	return s.upisanaOvlast(ctx, s.db, nodeID)
}

// upisanaOvlast je red ovlasti računala nodeID u bazi ili transakciji q, ili
// nil. Redak koji se ne da pročitati vrati s onim što je iz njega pročitano,
// da se može obrisati.
func (s *Service) upisanaOvlast(ctx context.Context, q Upitnik, nodeID string) (*syncnet.Ovlast, error) {
	red, necitljiv, err := tablicaOvlasti.redovi(ctx, s, q, `WHERE node_id = ?`, nodeID)
	if red = append(red, necitljiv...); len(red) == 0 {
		return nil, err
	}
	return &red[0], nil
}

// saveOvlast upisuje ovlast i ostavlja verziju (ovlasti putuju kao članstva)
func (s *Service) saveOvlast(ctx context.Context, o syncnet.Ovlast) error {
	return s.uTransakciji(ctx, func(tx *sql.Tx) error { return s.upisiOvlast(ctx, tx, o) })
}

// upisiOvlast je saveOvlast u transakciji koju vodi pozivatelj
func (s *Service) upisiOvlast(ctx context.Context, tx *sql.Tx, o syncnet.Ovlast) error {
	if !vremenaOvlasti(o) {
		return fmt.Errorf("ovlast čvora %s: %w", o.DeviceID, ledger.ErrVrijemeIzvan)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ovlasti (node_id, public_key, network, issued_by, issued_at, expires_at, signature, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			public_key = excluded.public_key, network = excluded.network, issued_by = excluded.issued_by,
			issued_at = excluded.issued_at, expires_at = excluded.expires_at, signature = excluded.signature
	`, o.DeviceID, o.DeviceKey, o.Network, o.IssuedBy, o.IssuedAt.UTC(), o.ExpiresAt.UTC(), o.Signature, time.Now().UTC()); err != nil {
		return err
	}
	_, err := s.rec.RecordPotpisan(ctx, tx, EntityOvlasti, o.DeviceID, o)
	return err
}

// mojaOvlast je važeća ovlast ovog čvora za primanje, ili nil: od
// poznatih ovlasti za njegov ključ (ovlastiCvora, tablica i knjiga) zadnja
// izdana koja vrijedi sada
func (s *Service) mojaOvlast(ctx context.Context) *syncnet.Ovlast {
	ovlasti, err := s.ovlastiCvora(ctx, s.node.ID)
	if err != nil {
		return nil
	}
	sada := time.Now()
	return zadnjaOvlast(slices.DeleteFunc(ovlasti, func(o syncnet.Ovlast) bool { return !uRoku(o, sada) }), s.node.PublicKey())
}

// izdajClanstvo prima uređaj u mrežu: ključem mreže kad ga ovaj čvor drži,
// inače ključem ovog čvora uz njegovu ovlast. Članstvo ključem mreže nosi
// trenutak iza zadnjeg opoziva članstva tog ključa koji je potpisao ključ
// mreže ili ovaj čvor (nakonOpoziva), pa ponovni prijem nakon opoziva
// vrijedi i u istoj sekundi i kad sat ovog računala kasni.
func (s *Service) izdajClanstvo(ctx context.Context, id string, kljuc ed25519.PublicKey) (syncnet.Membership, error) {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil {
		return syncnet.Membership{}, errNemaMreze
	}
	sada := time.Now()
	od, err := s.nakonOpoziva(ctx, OpozivClanstva, syncnet.PublicKeyString(kljuc), sada, network.Public, s.node.key.Public().(ed25519.PublicKey))
	if err != nil {
		return syncnet.Membership{}, err
	}
	if network.CanSign() {
		return network.AdmitOd(id, kljuc, s.node.ID, od, MembershipValidity)
	}
	return s.izdajKaoPrimatelj(ctx, network.Public, id, kljuc, sada)
}

// izdajKaoPrimatelj prima uređaj ključem ovog čvora uz njegovu ovlast i
// vlastito članstvo izvan pričuve. Ključ koji je ikad opozvan ključem mreže
// ili ključem ovog čvora ne prima (pokrivenoOd): takvo članstvo ne bi
// vrijedilo, pa ga ponovno prima samo računalo s ključem mreže.
func (s *Service) izdajKaoPrimatelj(ctx context.Context, mreza ed25519.PublicKey, id string, kljuc ed25519.PublicKey, sada time.Time) (syncnet.Membership, error) {
	if s.opozvano(ctx, OpozivClanstva, syncnet.PublicKeyString(kljuc), time.Time{}, mreza, s.node.key.Public().(ed25519.PublicKey)) {
		return syncnet.Membership{}, fmt.Errorf("članstvo računala %s je opozvano; ponovno ga može primiti samo računalo s ključem mreže", id)
	}
	o, err := s.ovlastZaPrijem(ctx, sada)
	if err != nil {
		return syncnet.Membership{}, err
	}
	return syncnet.AdmitAsOd(s.node.key, *o, id, kljuc, sada, MembershipValidity)
}

// smijePrimati javlja može li ovaj čvor sad primiti novog člana: drži ključ
// mreže, ili ima ovlast i vlastito članstvo izvan pričuve
func (s *Service) smijePrimati(ctx context.Context) bool { return s.smijePrimiti(ctx, true) == nil }

// smijePrimiti je greška kad uz potvrdu čovjeka novi član ne smije biti
// primljen: ne smije ga primiti ovaj čvor (smijePrimati), ili ne smije
// čovjek (osoba)
func (s *Service) smijePrimiti(ctx context.Context, osoba bool) error {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil {
		return errNemaMreze
	}
	if !network.CanSign() {
		if _, err := s.ovlastZaPrijem(ctx, time.Now()); err != nil {
			return err
		}
	}
	if !osoba {
		return errors.New("ovo računalo smije primati članove, ali ne uz potvrdu ove osobe; neka uparivanje ponovi osoba koja smije primati u mrežu")
	}
	return nil
}

// ovlastZaPrijem je vlastita ovlast s kojom ovaj čvor smije primati
func (s *Service) ovlastZaPrijem(ctx context.Context, sada time.Time) (*syncnet.Ovlast, error) {
	o := s.mojaOvlast(ctx)
	if o == nil {
		return nil, fmt.Errorf("ovaj čvor ne smije primati članove: nema ključ mreže ni ovlast za primanje")
	}
	// Uz ovlast treba i vlastito članstvo koje nije
	// isteklo; u pričuvi računalo ne prima i ne obnavlja druge
	if m, err := s.izabranoClanstvo(ctx, s.node.ID); err != nil || m.DeviceKey != s.node.PublicKey() || rokZa(m.ExpiresAt, sada, true).Stanje == RokPricuva {
		return nil, fmt.Errorf("ovaj čvor ne smije primati članove: njegovo članstvo u mreži je isteklo; obnovi ga (Ovo računalo i mreža, pod Mreža: Obnovi članstvo)")
	}
	return o, nil
}

// IzdajOvlast daje članu ovlast da prima druge, za ključ iz članstva koje
// za njega vrijedi (izabranoClanstvo), ne iz reda tablice. Samo nositelj
// ključa mreže. Ovo je gumb administratora, pa se pamti da je ovlast dana
// svjesno (zapamtiPotvrdu).
func (s *Service) IzdajOvlast(ctx context.Context, nodeID string) (syncnet.Ovlast, error) {
	o, err := s.ovlastZaClana(ctx, nodeID)
	if err != nil {
		return o, err
	}
	if err := s.saveOvlast(ctx, o); err != nil {
		return o, err
	}
	s.zapamtiPotvrdu(ctx, o.Signature)
	return o, nil
}

// ovlastZaClana je nova ovlast za primanje člana nodeID, još neupisana
func (s *Service) ovlastZaClana(ctx context.Context, nodeID string) (syncnet.Ovlast, error) {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil {
		return syncnet.Ovlast{}, errNemaMreze
	}
	if nodeID == s.node.ID {
		return syncnet.Ovlast{}, fmt.Errorf("ovaj čvor drži ključ mreže; ovlast mu ne treba")
	}
	m, err := s.izabranoClanstvo(ctx, nodeID)
	if errors.Is(err, errNijeClan) {
		return syncnet.Ovlast{}, fmt.Errorf("čvor %s nema valjano članstvo u mreži", nodeID)
	}
	if err != nil {
		return syncnet.Ovlast{}, err
	}
	kljuc, _ := syncnet.ParsePublicKey(m.DeviceKey) // izabrano vrijedi, pa se ključ da pročitati
	return s.novaOvlast(ctx, *network, nodeID, kljuc)
}

// OpozoviOvlast oduzima članu ovlast za primanje. Sva članstva koja je
// potpisao time prestaju vrijediti; vraća te čvorove (treba ih primiti
// ponovno, ključem mreže ili drugim primateljem). Samo nositelj ključa mreže.
func (s *Service) OpozoviOvlast(ctx context.Context, nodeID string) ([]string, error) {
	defer s.javiPromjenuClanstva()
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil || !network.CanSign() {
		return nil, fmt.Errorf("ovlast za primanje opoziva samo čvor koji drži ključ mreže")
	}
	ovlasti, err := s.ovlastiCvora(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if len(ovlasti) == 0 {
		return nil, fmt.Errorf("čvor %s nema ovlast za primanje", nodeID)
	}
	kljucevi, sada := kljuceviZaOpoziv(nil, ovlasti), s.sadOpoziva()
	pogodjeni, err := s.primljeniKljucevima(ctx, kljucevi)
	if err != nil {
		return nil, err
	}
	if err := s.uTransakciji(ctx, func(tx *sql.Tx) error {
		return s.opozoviOvlastiTx(ctx, tx, nodeID, kljucevi, ovlasti, network.Private(), sada)
	}); err != nil {
		return nil, err
	}
	return pogodjeni, nil
}

// ovlastiCvora su ovlasti za primanje računala nodeID koje vrijede
// (ovlastVrijedi): iz svih verzija u knjizi, i arhiviranih, pa red tablice
// (vazeceOvlasti).
func (s *Service) ovlastiCvora(ctx context.Context, nodeID string) ([]syncnet.Ovlast, error) {
	return s.vazeceOvlasti(ctx, func(o syncnet.Ovlast) bool { return o.DeviceID == nodeID })
}

// vazeceOvlasti su ovlasti za primanje za koje vrijedi koje i koje vrijede
// (ovlastVrijedi): iz svih verzija u knjizi, i arhiviranih, redom nastanka,
// pa redovi tablice, svaki sadržaj jednom. Red tablice piše svaka primljena
// verzija, a briše ga svaka arhivirana, pa sam ne kaže koja ovlast vrijedi.
func (s *Service) vazeceOvlasti(ctx context.Context, koje func(syncnet.Ovlast) bool) ([]syncnet.Ovlast, error) {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil {
		return nil, errNemaMreze
	}
	sve, err := s.poznateOvlasti(ctx)
	if err != nil {
		return nil, err
	}
	return s.valjaneOvlasti(ctx, network.Public, sve, koje), nil
}

// poznateOvlasti su ovlasti iz svih verzija u knjizi, redom nastanka, pa
// redovi tablice, bez ikakve provjere
func (s *Service) poznateOvlasti(ctx context.Context) ([]syncnet.Ovlast, error) {
	sve, err := sadrzajiVerzija[syncnet.Ovlast](ctx, s.db, `SELECT payload FROM record_versions WHERE entity = ? ORDER BY version_id`, EntityOvlasti)
	if err != nil {
		return nil, err
	}
	redovi, err := s.sveOvlasti(ctx)
	return append(sve, redovi...), err
}

// valjaneOvlasti su od zadanih ovlasti one za koje vrijedi koje i koje
// vrijede (ovlastVrijedi), redom, svaki sadržaj jednom
func (s *Service) valjaneOvlasti(ctx context.Context, mreza ed25519.PublicKey, ovlasti []syncnet.Ovlast, koje func(syncnet.Ovlast) bool) []syncnet.Ovlast {
	var out []syncnet.Ovlast
	vidjeno := map[string]bool{}
	for _, o := range ovlasti {
		k := kljucSadrzaja(o)
		if !vidjeno[k] && koje(o) && s.ovlastVrijedi(ctx, mreza, o) {
			out = append(out, o)
		}
		vidjeno[k] = true
	}
	return out
}

// ovlastVrijedi: ovlast koju je potpisao ključ mreže i koja nije opozvana;
// rok se ne gleda, jer opoziv pokriva i isteklu
func (s *Service) ovlastVrijedi(ctx context.Context, mreza ed25519.PublicKey, o syncnet.Ovlast) bool {
	return o.Verify(mreza, o.IssuedAt) == nil && !s.opozvano(ctx, OpozivOvlasti, o.DeviceKey, o.IssuedAt, mreza)
}

// kljuceviZaOpoziv su ključevi čije se ovlasti za primanje opozivaju:
// ključ svakog članstva i svake ovlasti, svaki jednom
func kljuceviZaOpoziv(clanstva []syncnet.Membership, ovlasti []syncnet.Ovlast) []string {
	var out []string
	for _, m := range clanstva {
		out = append(out, m.DeviceKey)
	}
	for _, o := range ovlasti {
		out = append(out, o.DeviceKey)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// opozoviOvlastiTx ključem mreže (mrezni) opoziva ovlasti za primanje
// zadanih ključeva. Opoziv nosi trenutak sada, a kad je neka poznata
// ovlast izdana kasnije (sat računala koje ju je izdalo ide naprijed),
// trenutak te ovlasti (trenutakOpoziva). Tako vrijedi za svaku ovlast tih
// ključeva izdanu do sada, i za onu koju ovaj čvor ne zna. Ovlast računala
// nodeID miče s površine i arhivira.
func (s *Service) opozoviOvlastiTx(ctx context.Context, tx *sql.Tx, nodeID string, kljucevi []string, ovlasti []syncnet.Ovlast, mrezni ed25519.PrivateKey, sada time.Time) error {
	if err := s.makniOvlast(ctx, tx, nodeID, ovlasti); err != nil {
		return err
	}
	izdano := trenutakOpoziva(sada, ovlasti)
	for _, k := range kljucevi {
		if err := s.zapisiOpoziv(ctx, tx, mrezni, OpozivOvlasti, nodeID, k, izdano, sada); err != nil {
			return err
		}
	}
	return nil
}

// sadOpoziva je „sada” koje nosi opoziv. Opoziv koji zada administrator čita
// ga jednom, pa su trenutak do kojeg vrijedi i trenutak potpisa isti i kad
// upis čeka bazu.
func (s *Service) sadOpoziva() time.Time {
	if s.satOpoziva != nil {
		return s.satOpoziva()
	}
	return time.Now()
}

// trenutakOpoziva je trenutak koji nosi opoziv ovlasti: sada, ili kasniji
// trenutak izdavanja neke od zadanih ovlasti
func trenutakOpoziva(sada time.Time, ovlasti []syncnet.Ovlast) time.Time {
	for _, o := range ovlasti {
		if o.IssuedAt.After(sada) {
			sada = o.IssuedAt
		}
	}
	return sada
}

// makniOvlast briše red ovlasti računala nodeID s površine i arhivira ga u
// knjizi: s valjanom ovlašću kad je ovaj čvor zna, inače s onim što je u
// redu stajalo. Bez reda i bez poznate ovlasti nema što maknuti.
func (s *Service) makniOvlast(ctx context.Context, tx *sql.Tx, nodeID string, ovlasti []syncnet.Ovlast) error {
	zadnja, err := s.ovlastZaSpomenik(ctx, tx, nodeID, ovlasti)
	if err != nil || zadnja == nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ovlasti WHERE node_id = ?`, nodeID); err != nil {
		return err
	}
	_, err = s.rec.ArchivePotpisan(ctx, tx, EntityOvlasti, nodeID, *zadnja)
	return err
}

// ovlastZaSpomenik je sadržaj spomenika ovlasti računala nodeID: zadnja
// valjana ovlast, ili red tablice kad valjane nema; nil kad nema ni reda
func (s *Service) ovlastZaSpomenik(ctx context.Context, tx *sql.Tx, nodeID string, ovlasti []syncnet.Ovlast) (*syncnet.Ovlast, error) {
	if len(ovlasti) > 0 {
		return &ovlasti[len(ovlasti)-1], nil
	}
	return s.upisanaOvlast(ctx, tx, nodeID)
}

// Primatelj je član s ovlašću za primanje, za prikaz
type Primatelj struct {
	syncnet.Ovlast
	Valid bool `json:"valid"`
	// Problem je rečenica zašto ovlast ne vrijedi; piše je aplikacija iz
	// Nevazenje
	Problem   string `json:"problem,omitempty"`
	Nevazenje `json:"-"`
}

// ListOvlasti vraća za svako računalo zadnju poznatu ovlast za primanje
// koju je potpisao ključ mreže i koja nije opozvana (zadnjeOvlasti), s
// ocjenom vrijedi li sada (rok). Bez mreže nema ovlasti.
func (s *Service) ListOvlasti(ctx context.Context) ([]Primatelj, error) {
	s.mu.Lock()
	bezMreze := s.network == nil
	s.mu.Unlock()
	if bezMreze {
		return nil, nil
	}
	ovlasti, err := s.zadnjeOvlasti(ctx)
	if err != nil {
		return nil, err
	}
	sada := time.Now()
	out := make([]Primatelj, 0, len(ovlasti))
	for _, o := range ovlasti {
		out = append(out, Primatelj{Ovlast: o, Valid: uRoku(o, sada), Nevazenje: nevazenjeRoka(o, sada)})
	}
	return out, nil
}

// sveOvlasti su redovi tablice ovlasti; čitaju se do kraja prije ocjene,
// jer ocjena čita opozive iz iste baze. Redak koji se ne da pročitati
// preskoči se (tablicaPotvrda).
func (s *Service) sveOvlasti(ctx context.Context) ([]syncnet.Ovlast, error) {
	ovlasti, _, err := tablicaOvlasti.redovi(ctx, s, s.db, `ORDER BY node_id`)
	return ovlasti, err
}

// trusted je provjera na vratima razmjene: ključ mora imati važeću,
// neopozvanu potvrdu NAŠE mreže, i to onu koja za njegovo ime vrijedi
// (oznakaDokazanog). "Postoji u popisu" nije dovoljno — popis putuje. Kad
// potvrde tog ključa još nemamo (primio ga je ovlašteni primatelj, a knjiga
// od njega još nije stigla), vrijedi potvrda koju čvor pokaže u
// certifikatu, ako lanac do ključa mreže štima i ime nije tuđe.
func (s *Service) trusted(pub ed25519.PublicKey, vj []byte) bool {
	id, err := s.oznakaDokazanog(context.Background(), pub, vj)
	return err == nil && id != ""
}
