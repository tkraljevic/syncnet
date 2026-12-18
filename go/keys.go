// Paket razmjena je mrežna polovica izravne razmjene među čvorovima:
// identitet uređaja, ključ mreže, uparivanje, pronalaženje i prijenos.
// that belong to one owner or one organisation: a device key, a pairing
// handshake that creates trust between two devices with a human watching,
// mutually authenticated TLS between paired devices afterwards, and a
// local-network beacon so nobody has to type IP addresses.
//
// The trust model is deliberately small: every device holds one Ed25519
// key, a peer IS a public key the owner confirmed by comparing a short
// code on both screens, and every later connection proves possession of
// that key inside TLS. No certificate authorities, no accounts, no third
// party — a design with nowhere else to put trust.
//
// The package carries bytes, not meaning. What travels inside an exchange
// is the application's business: it goes in and out as JSON payloads the
// package never inspects. Two applications built on this package do not
// talk to each other, because every protocol names itself and the name is
// baked into the pairing code and the discovery probe.
//
// The shape of this package was earned in the field: the comments record
// what went wrong before, because each rule here replaced an incident.
package syncnet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
)

// LoadOrCreateKey returns the device's Ed25519 private key, minting one on
// first use. The file is created 0600, like any other credential.
//
// Keep the key beside the database, never in it: a database is exported,
// copied and restored, and a private key that travels with a snapshot lets
// a restored backup impersonate the machine it came from. It happened: a
// copy of the live database run with the inherited key WAS the live device
// to every paired machine, and its automatic sync pushed test entries into
// every live database on the network before anyone looked.)
//
// A key file that exists but cannot be read (wrong owner or permissions) is
// an error, never a reason to mint a new key: writing over it would give
// the device a new identity, and every paired machine would stop knowing it.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if key, err := LoadKey(path); !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err == nil {
		err = SaveKey(path, priv)
	}
	if err != nil {
		return nil, err
	}
	return priv, nil
}

// SaveKey writes a private key in the same PEM form LoadOrCreateKey reads,
// refusing to overwrite an existing file — a key file is never replaced by
// accident.
func SaveKey(path string, priv ed25519.PrivateKey) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists — refusing to overwrite a key file", path)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return zapisiKljuc(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// zapisiKljuc zapisuje novu datoteku ključa s pravima 0600 i prije povratka
// je spusti na disk, zajedno s mapom u kojoj je. Ključ se počne koristiti
// čim se vrati, pa bi bez toga nestanak struje u prvim sekundama mogao
// ostaviti praznu datoteku ključa koji drugi čvorovi već poznaju. Postojeću
// datoteku ne prepisuje, ni kad je se ne da pročitati.
func zapisiKljuc(path string, sadrzaj []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(sadrzaj)
	if err == nil {
		err = f.Sync()
	}
	if errZ := f.Close(); err == nil {
		err = errZ
	}
	if err == nil {
		spustiMapu(filepath.Dir(path))
	}
	return err
}

// spustiMapu spušta mapu na disk, da novo ime datoteke u njoj preživi
// nestanak struje. Windows mapu ne da spustiti, pa se greška ne javlja.
func spustiMapu(mapa string) {
	if d, err := os.Open(mapa); err == nil {
		_ = d.Sync()  // Windows mapu ne da spustiti, a datoteka je već na disku
		_ = d.Close() // mapa je otvorena samo za čitanje
	}
}

// LoadKey reads a private key written by SaveKey or LoadOrCreateKey, and
// reports os.ErrNotExist when there is none — it never mints one.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s is not a PEM private key", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	ek, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, not an Ed25519 key", path, key)
	}
	return ek, nil
}

// PublicKeyString is the wire and storage form of an identity: base64 of
// the raw Ed25519 public key.
func PublicKeyString(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// ParsePublicKey undoes PublicKeyString, refusing anything that is not
// exactly an Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key has %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// selfSignedCert wraps the device key in the minimal X.509 shape TLS
// demands. The certificate carries no trust of its own — trust is the
// PUBLIC KEY, pinned at pairing and checked on every connection — so its
// lifetime and subject are ceremony.
func selfSignedCert(priv ed25519.PrivateKey, protocol string, vjerodajnice ...[]byte) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cnRazmjene(protocol)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
	}
	if len(vjerodajnice) > 0 && len(vjerodajnice[0]) > 0 {
		// Potvrda članstva (i ovlast primatelja) putuje u certifikatu kao
		// URI u SAN-u: druga strana je provjeri ključem mreže i bez
		// prethodnog uparivanja. Stariji programi čitaju samo javni ključ.
		tmpl.URIs = []*url.URL{{Scheme: "urn", Opaque: prefiksVjerodajnica + base64.RawURLEncoding.EncodeToString(vjerodajnice[0])}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// peerPublicKey digs the Ed25519 public key out of the peer's certificate
// chain — the only thing about the certificate anyone here reads.
func peerPublicKey(rawCerts [][]byte) (ed25519.PublicKey, error) {
	if len(rawCerts) == 0 {
		return nil, fmt.Errorf("the peer presented no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the peer's certificate carries a %T, not an Ed25519 key", cert.PublicKey)
	}
	return pub, nil
}

// nastavakCN je ono što ime certifikata čvora dodaje imenu protokola
const nastavakCN = "-sync"

// cnRazmjene je ime (CN) u certifikatu čvora. Iz imena protokola, pa
// računala s drugim imenom (npr. zasebna instanca „gocop-sim” za TESTNU
// SIMULACIJU) jedno drugo odbiju već na vratima razmjene. Svi čvorovi od
// 0.0.37 do 0.0.39 šalju „gocop-sync”.
func cnRazmjene(protocol string) string { return protocol + nastavakCN }

// dokazaniKljuc vadi ključ i vjerodajnice druge strane iz certifikata koje je
// TLS već pročitao, i odbija certifikat bez ključa Ed25519 ili s drugim imenom
// (CN). Vrsta ključa provjerava se prije imena: tuđi poslužitelj (npr. web
// poslužitelj s certifikatom EC) javlja se kao i do sada, „not an Ed25519
// key”. Poruka o drugom imenu ide na pločicu razmjene, pa navodi imena
// protokola, bez nastavka „-sync”; ime certifikata bez tog nastavka (npr.
// tuđeg poslužitelja) navodi kakvo jest, a predugo skrati imeZaPoruku.
func dokazaniKljuc(certs []*x509.Certificate, protocol string) (ed25519.PublicKey, []byte, error) {
	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("the peer presented no certificate")
	}
	pub, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("the peer's certificate carries a %T, not an Ed25519 key", certs[0].PublicKey)
	}
	if cn := certs[0].Subject.CommonName; cn != cnRazmjene(protocol) {
		return nil, nil, drugiProtokol(fmt.Sprintf("Razmjena odbijena: drugo računalo radi pod imenom protokola „%s”, a ovo pod „%s”. Prava mreža i testna simulacija ne razmjenjuju podatke.",
			imeZaPoruku(strings.TrimSuffix(cn, nastavakCN)), protocol))
	}
	return pub, peerVjerodajnice([][]byte{certs[0].Raw}), nil
}

// drugiProtokol je greška ključa čvora pod drugim imenom protokola; vrata je
// broje zasebno (VrataDrugiProtokol)
type drugiProtokol string

func (e drugiProtokol) Error() string { return string(e) }

// najduzeImeUPoruci je koliko znakova imena iz tuđeg certifikata ide u poruku
const najduzeImeUPoruci = 64

// imeZaPoruku: ime u certifikatu druge strane zadaje tko god se javi na
// adresi, a ide u poruku o grešci, u zapis i na pločicu razmjene. Zato se
// skrati i kontrolni znakovi (npr. novi red) zamijene upitnikom.
func imeZaPoruku(ime string) string {
	znakovi := []rune(strings.Map(func(z rune) rune {
		if unicode.IsPrint(z) {
			return z
		}
		return '?'
	}, ime))
	if len(znakovi) > najduzeImeUPoruci {
		return string(znakovi[:najduzeImeUPoruci]) + "…"
	}
	return string(znakovi)
}

// prefiksVjerodajnica označava URI s vjerodajnicama čvora u certifikatu
const prefiksVjerodajnica = "gocop:vjerodajnice:"

// najveceVjerodajnice ograničava što se čita iz tuđeg certifikata
const najveceVjerodajnice = 16 << 10

// peerVjerodajnice vadi vjerodajnice (JSON) iz certifikata druge strane;
// prazno kad ih nema
func peerVjerodajnice(rawCerts [][]byte) []byte {
	if len(rawCerts) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil
	}
	for _, u := range cert.URIs {
		if u.Scheme != "urn" || !strings.HasPrefix(u.Opaque, prefiksVjerodajnica) {
			continue
		}
		kod := strings.TrimPrefix(u.Opaque, prefiksVjerodajnica)
		if len(kod) > najveceVjerodajnice*4/3+4 {
			return nil
		}
		b, err := base64.RawURLEncoding.DecodeString(kod)
		if err != nil {
			return nil
		}
		return b
	}
	return nil
}

// SASCode derives the six digits both people compare during pairing —
// the same on both screens if and only if both ends of the TLS connection
// hold the keys they claim. The keys are order-independent, so neither
// side has to know which of the two it is; the two random numbers from
// dogovoriKod (the dialler's, then the listener's) make the code
// impossible to steer by searching for a key. The protocol name salts the
// code, so a device of one application never shows a matching code to a
// device of another.
func SASCode(protocol string, a, b ed25519.PublicKey, brojPozivatelja, brojSlusalice []byte) string {
	x, y := a, b
	if string(x) > string(y) {
		x, y = y, x
	}
	h := sha256.New()
	h.Write([]byte(protocol + "-pair-v2|"))
	h.Write(x)
	h.Write(y)
	h.Write(brojPozivatelja)
	h.Write(brojSlusalice)
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 1_000_000
	return fmt.Sprintf("%06d", n)
}

// tlsConfig is the shared shape: our self-signed cert, no CA validation —
// verification IS the pairing code (during pairing) or the pinned key
// (afterwards, in the exchange that builds on this).
func tlsConfig(priv ed25519.PrivateKey, protocol string) (*tls.Config, error) {
	cert, err := selfSignedCert(priv, protocol)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // the pin/SAS is the verification, not a CA
		ClientAuth:         tls.RequireAnyClientCert,
		MinVersion:         tls.VersionTLS13,
	}, nil
}

// tlsConfigS je tlsConfig s vjerodajnicama: certifikat se slaže pri svakom
// rukovanju s trenutnim vjerodajnicama čvora (članstvo se mijenja dok čvor
// radi), uz pamćenje zadnjeg da se ne potpisuje bez potrebe
func tlsConfigS(priv ed25519.PrivateKey, protocol string, vj func() []byte) (*tls.Config, error) {
	cfg, err := tlsConfig(priv, protocol)
	if err != nil || vj == nil {
		return cfg, err
	}
	var mu sync.Mutex
	var zadnje []byte
	var zadnji *tls.Certificate
	trenutni := func() (*tls.Certificate, error) {
		v := vj()
		mu.Lock()
		defer mu.Unlock()
		if zadnji != nil && bytes.Equal(v, zadnje) {
			return zadnji, nil
		}
		c, err := selfSignedCert(priv, protocol, v)
		if err != nil {
			return nil, err
		}
		zadnje, zadnji = v, &c
		return zadnji, nil
	}
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return trenutni() }
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return trenutni() }
	return cfg, nil
}

func rawPeerCerts(conn *tls.Conn) [][]byte {
	var raw [][]byte
	for _, c := range conn.ConnectionState().PeerCertificates {
		raw = append(raw, c.Raw)
	}
	return raw
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unnamed device"
	}
	return h
}
