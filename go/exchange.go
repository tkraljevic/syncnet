package syncnet

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// The exchange runs over the same TLS shape as pairing, with the one
// difference that makes it safe to run unattended: the peer's public key
// is REQUIRED to match one the owner confirmed. Pairing earns trust once,
// with a human watching; every exchange spends it, with nobody watching.

// Envelope is one message of an exchange conversation. The package fixes
// only the frame; what the kinds mean and what the payload holds is the
// application's protocol. Reason accompanies a refusal, sent before
// closing so the other machine reads a sentence instead of EOF.
//
// Uz odbijenicu ide i Kod, broj razloga iz kodovi.go. Poruke bez njega
// ostaju bajt po bajt iste kao u 0.0.38, a čvor 0.0.38 polje zanemari.
type Envelope struct {
	Kind     string          `json:"kind"`
	Reason   string          `json:"reason,omitempty"`
	Kod      KodRazloga      `json:"kod,omitempty"`
	DeviceID string          `json:"deviceId,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
}

// NewEnvelope marshals v as the payload of an envelope of the given kind.
func NewEnvelope(kind string, v any) (Envelope, error) {
	if v == nil {
		return Envelope{Kind: kind}, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Kind: kind, Payload: b}, nil
}

// Decode unmarshals the payload into v.
func (e Envelope) Decode(v any) error {
	if len(e.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(e.Payload, v)
}

// NajvecaPoruka je najveća poruka razmjene koja se prima. Mora pokriti
// starije pošiljatelje, čija delta nema ogradu u bajtovima i raste s
// knjigom (oko 49 MB prvom razmjenom 2026.), i sadržaj (48 MiB kao base64,
// oko 64 MB). Kad svi čvorovi budu na 0.0.25 ili novijem, smije na 128 MiB.
const NajvecaPoruka = 256 << 20

// ErrDrugiKljuc je greška kad druga strana dokaže drugi ključ od uparenog
var ErrDrugiKljuc = errors.New("druga strana dokazala je drugi ključ od uparenog")

// drugiKljuc nosi tekst za korisnika; errors.Is je prepoznaje kao
// ErrDrugiKljuc. Tekstovi na portu i kroz tunel ostaju kakvi su bili, jer ih
// ljudi čitaju i navode (kljuc_cvora.go u peers).
type drugiKljuc struct{ poruka string }

func (e drugiKljuc) Error() string { return e.poruka }

func (e drugiKljuc) Is(cilj error) bool { return cilj == ErrDrugiKljuc }

// ErrPorukaPrevelika je poruka razmjene veća od dopuštene; veza se prekida
var ErrPorukaPrevelika = errors.New("poruka razmjene veća od dopuštene")

// prevelikaPoruka kaže i koliko je dopušteno; errors.Is je prepoznaje kao
// ErrPorukaPrevelika
type prevelikaPoruka struct{ ograda int64 }

func (e prevelikaPoruka) Error() string {
	if e.ograda >= 1<<20 {
		return fmt.Sprintf("poruka razmjene veća od %d MiB", e.ograda>>20)
	}
	return fmt.Sprintf("poruka razmjene veća od %d KiB", e.ograda>>10)
}

func (e prevelikaPoruka) Is(cilj error) bool { return cilj == ErrPorukaPrevelika }

// ograniceniCitac broji bajtove jedne poruke i prekida kad prijeđe ogradu.
// Ograda se postavi prije svakog čitanja poruke. Dekoder čita unaprijed, pa
// bajtove koje već drži (pocetakPoruke) poruka troši od svoje ograde
// (postaviUz): tok QUIC-a jednim čitanjem preda sve što je stiglo, i
// sljedeće poruke. Poruku koja je tako stigla cijela citac ne vidi, pa
// PrimiDo nakon dekodiranja provjeri i njezinu duljinu.
type ograniceniCitac struct {
	r      io.Reader
	ostalo int64
	ograda int64
}

func (o *ograniceniCitac) postavi(n int64) { o.postaviUz(n, 0) }

// postaviUz postavi ogradu n za poruku čijih je vec bajtova već pročitano
func (o *ograniceniCitac) postaviUz(n, vec int64) { o.ostalo, o.ograda = n-vec, n }

// pocetakPoruke je koliko bajtova dekoder drži nakon zadnje dekodirane
// poruke: početak sljedeće, a možda i više
func pocetakPoruke(dec *json.Decoder) int64 {
	// Buffered je bytes.Reader, koji se u io.Discard preda jednim pozivom,
	// bez kopiranja
	n, _ := io.Copy(io.Discard, dec.Buffered()) // čitanje iz memorije ne vraća grešku
	return n
}

func (o *ograniceniCitac) Read(p []byte) (int, error) {
	if o.ostalo <= 0 {
		return 0, prevelikaPoruka{o.ograda}
	}
	if int64(len(p)) > o.ostalo {
		p = p[:o.ostalo]
	}
	n, err := o.r.Read(p)
	o.ostalo -= int64(n)
	return n, err
}

// prijenos je ono što razmjena traži od veze: čitanje, pisanje, rokove i
// adrese. Razmjena danas uvijek ide preko *tls.Conn, na portu i kroz tunel, a
// kasnije i preko toka QUIC-a, koji nije *tls.Conn. Kroz tunel je ispod
// TLS-a WebSocket (wsVeza), od kojeg TLS uzima rokove i adrese, pa provjera
// niže drži i njega.
type prijenos interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
}

var (
	_ prijenos = (*tls.Conn)(nil)
	_ prijenos = (*wsVeza)(nil)
)

// Conn is an authenticated exchange connection: the TLS session plus the
// proven identity on the other end.
type Conn struct {
	PeerKey ed25519.PublicKey
	// Vjerodajnice su potvrda članstva (i ovlast) iz certifikata druge
	// strane, JSON; prazno kod starijih programa
	Vjerodajnice []byte
	// Put kojim je veza došla ili otišla. Postavlja ga peers, na strani koja
	// zove i na strani koja prima. Put i RTT nikad ne idu na žicu.
	Put Put
	// RTT je trajanje TLS rukovanja razmjene na strani koja zove: otprilike
	// jedan obilazak do druge strane i natrag, isto na portu i kroz tunel. U
	// njemu je i ono što obje strane rade tijekom rukovanja (vjerodajnice za
	// certifikat, u peers čitanje iz baze) i čekanje na slobodno mjesto za
	// rukovanje kod druge strane, pa pod opterećenjem ispadne veći od
	// samog obilaska. Na strani koja prima je nula.
	RTT     time.Duration
	raw     prijenos
	brojilo *brojiloVeze
	enc     *json.Encoder
	dec     *json.Decoder
	citac   *ograniceniCitac
	najvise int64 // ograda jedne primljene poruke; NajvecaPoruka
}

// newConnKljuc je veza razmjene nad prijenosom s već dokazanim ključem
func newConnKljuc(p prijenos, key ed25519.PublicKey, vj []byte) *Conn {
	// json.Decoder ionako čita u svoj međuspremnik, pa bufio nije potreban
	b := &brojiloVeze{p: p, kraj: time.Now().Add(najduljiRazgovor)}
	citac := &ograniceniCitac{r: b}
	return &Conn{PeerKey: key, Vjerodajnice: vj, raw: p, brojilo: b, enc: json.NewEncoder(b), dec: json.NewDecoder(citac), citac: citac, najvise: NajvecaPoruka}
}

// brojiloVeze broji bajtove razmjene u oba smjera, iznad TLS-a: poruke s
// verzijama i sadržajem, bez rukovanja i bez okvira TLS-a, WebSocketa ili
// QUIC-a. Zato se ne slaže s brojkama vatrozida ni Cloudflarea. Brojači su
// atomski, jer bilješku o dolaznoj razmjeni piše druga gorutina.
//
// Dok traje Send ili PrimiDo, svaki komad dobije novi rok (rok_poruke.go).
type brojiloVeze struct {
	p                  prijenos
	primljeno, poslano atomic.Int64
	kraj               time.Time // kraj razgovora
	saljeSe, primaSe   bool      // traje Send, odnosno PrimiDo
}

func (b *brojiloVeze) Read(p []byte) (int, error) {
	if b.primaSe {
		_ = b.p.SetReadDeadline(b.rokPoruke(mirCitanja)) // zatvorena veza javi grešku već pri čitanju
	}
	n, err := b.p.Read(p)
	b.primljeno.Add(int64(n))
	return n, err
}

func (b *brojiloVeze) Write(p []byte) (int, error) {
	poslano := 0
	for {
		komad := p[poslano:min(poslano+komadPisanja, len(p))]
		if b.saljeSe {
			_ = b.p.SetWriteDeadline(b.rokPoruke(mirPisanja)) // kao kod čitanja
		}
		n, err := b.p.Write(komad)
		b.poslano.Add(int64(n))
		poslano += n
		if err != nil || poslano == len(p) {
			return poslano, err
		}
	}
}

// Bajtovi su bajtovi razmjene primljeni i poslani ovom vezom (brojiloVeze);
// veza koju nije složio ovaj paket nema brojila
func (c *Conn) Bajtovi() (primljeno, poslano int64) {
	if c.brojilo == nil {
		return 0, 0
	}
	return c.brojilo.primljeno.Load(), c.brojilo.poslano.Load()
}

// Send and Receive move envelopes with a deadline that restarts while bytes
// move: a peer that stalls mid-exchange fails loudly instead of holding the
// port, and a slow link still gets a large message through (rok_poruke.go).
func (c *Conn) Send(e Envelope) error {
	c.brojilo.saljeSe = true
	defer func() { c.brojilo.saljeSe = false }()
	return c.enc.Encode(e)
}

func (c *Conn) Receive() (Envelope, error) { return c.PrimiDo(c.najvise) }

// PrimiDo prima sljedeću poruku, najviše najvise bajtova (ograniceniCitac).
// Razgovor zna koju poruku čeka, pa svakoj vrsti zada svoju ogradu; ograda
// veća od NajvecaPoruka ne vrijedi.
func (c *Conn) PrimiDo(najvise int64) (Envelope, error) {
	c.brojilo.primaSe = true
	defer func() { c.brojilo.primaSe = false }()
	najvise = min(najvise, NajvecaPoruka)
	pocetak := c.dec.InputOffset()
	c.citac.postaviUz(najvise, pocetakPoruke(c.dec))
	var e Envelope
	if err := c.dec.Decode(&e); err != nil {
		return e, err
	}
	if c.dec.InputOffset()-pocetak > najvise {
		// poruka je stigla cijela uz prethodnu, pa je citac nije brojao
		return Envelope{}, prevelikaPoruka{najvise}
	}
	return e, nil
}

func (c *Conn) Close() error { return c.raw.Close() }

// RemoteAddr is where the peer connected from.
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

// LocalAddr je adresa ovog računala na koju je veza stigla (ili s koje je
// otišla); kroz tunel je to put tunela, ne IP adresa
func (c *Conn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

// KeyChecker answers whether a proven public key belongs to a member —
// the application implements it over its memberships, and may accept a
// membership the peer presents in its certificate (vjerodajnice).
type KeyChecker func(pub ed25519.PublicKey, vjerodajnice []byte) bool

// ServeExchange accepts connections and hands each authenticated one to
// handle, until ctx ends. Unpaired keys are dropped at the door: the TLS
// handshake proves possession, the pin decides trust, and nothing else is
// read from a stranger. It returns an error at once when the port is
// taken — a caller's retry loop depends on that, and one that hung would
// leave a silent outage.
//
// Ograda (po želji) dijele sve slušalice jednog čvora; bez nje slušalica
// dobije svoju sa zadanim granicama.
func ServeExchange(ctx context.Context, priv ed25519.PrivateKey, protocol string, vj func() []byte, port int, trusted KeyChecker, handle func(*Conn), o ...*Ograda) error {
	cfg, err := tlsConfigS(priv, protocol, vj)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	return serveTLS(ctx, ln, cfg, protocol, trusted, handle, ogradaIz(o))
}

// Ograde primanja. Rukovanje (TLS prije nego što se zna tko je s druge
// strane) jedino je što stranac smije potrošiti, pa ih teče najviše 32
// odjednom, najviše četiri s jedne adrese i osam s jedne mreže
// (vrata_adrese.go), i svako traje najviše 15 s (TLS 1.3 je u lokalnoj mreži gotov ispod sekunde, kroz
// Cloudflare u nekoliko obilazaka). Razmjena s poznatim
// čvorom drži u memoriji oko tri veličine poruke, a na istom računalu rade i
// prognoze, pa ih teče najviše četiri; peta dobije odbijenicu koju i stariji
// čvor ispiše ("čvor odbio razmjenu: …") i pokuša opet sljedećim krugom.
const (
	najviseRukovanja = 32
	rokRukovanja     = 15 * time.Second
	najviseRazmjena  = 4
)

// RazlogZauzet je odbijenica razmjene kad čvor već razmjenjuje s drugima
const RazlogZauzet = "čvor je zauzet, pokušajte kasnije"

// VrstaOdbijeno je vrsta poruke kojom čvor odbija razmjenu. Stariji čvor
// ne zna za nju, ali ispiše Reason uz nju.
const VrstaOdbijeno = "odbijeno"

// Ograda kaže koliko rukovanja i razmjena teče odjednom. Port i tunel dijele
// razmjene, a rukovanja imaju svoja (NovaOgradaTunela).
type Ograda struct {
	rukovanja chan struct{}
	pricuva   chan struct{} // rukovanja za poznate adrese kad su ostala zauzeta
	razmjene  chan struct{}
	rok       time.Duration
	prvi      time.Duration // rok do kraja prve poruke rukovanja (ClientHello)
	odbijeno  func(RazlogVrata, ed25519.PublicKey)
	naUlazu   atomic.Int64 // odbijanja na ulazu koja još nisu javljena

	mu       sync.Mutex
	poAdresi map[netip.Addr]int
	poMrezi  map[netip.Addr]int
	poznate  *PoznateAdrese
}

// RazlogVrata je zašto vrata razmjene nisu pustila vezu; broji ga onaj tko
// je dao ogradu (Ograda.KadOdbije)
type RazlogVrata string

const (
	// VrataRukovanje: rukovanje (TLS, ili tok QUIC-a) nije uspjelo u roku
	VrataRukovanje RazlogVrata = "rukovanje"
	// VrataNijeCvor: druga strana nije pokazala certifikat goCOP čvora
	VrataNijeCvor RazlogVrata = "nije-cvor"
	// VrataDrugiProtokol: čvor radi pod drugim imenom protokola (prava mreža
	// i testna simulacija)
	VrataDrugiProtokol RazlogVrata = "drugi-protokol"
	// VrataNijeClan: čvor nije član mreže ili je opozvan
	VrataNijeClan RazlogVrata = "nije-clan"
	// VrataZauzeto: sva mjesta za razmjene su zauzeta (KodZauzet)
	VrataZauzeto RazlogVrata = "zauzeto"
)

// KadOdbije postavlja što vrata s ovom ogradom rade kad ne puste vezu:
// dobiju razlog i ključ druge strane, kad se zna. Postavlja se prije nego
// što vrata krenu, a f se zove iz gorutina vrata. Dobije svako odbijanje,
// pa neka bude kratka: tko odbijanja zapisuje u bazu, neka ih broji u
// memoriji i upisuje zbroj.
func (o *Ograda) KadOdbije(f func(RazlogVrata, ed25519.PublicKey)) { o.odbijeno = f }

func (o *Ograda) odbij(r RazlogVrata, kljuc ed25519.PublicKey) {
	if o.odbijeno != nil {
		o.odbijeno(r, kljuc)
	}
}

// NovaOgrada daje ogradu sa zadanim granicama čvora
func NovaOgrada() *Ograda { return novaOgrada(najviseRukovanja, najviseRazmjena, rokRukovanja) }

// NovaOgradaTunela je zasebna ograda tunela: kroz njega dolazi bilo tko s
// interneta, pa njegova nedovršena rukovanja ne smiju zauzeti mjesta porta
// razmjene u lokalnoj mreži, a rukovanje kroz Cloudflare traje djelić
// sekunde, pa onaj tko šuti gubi mjesto nakon 5 s (bez prve poruke
// rukovanja nakon 3 s). Mjesta ima koliko web
// ograda tunela pušta veza prije dokaza ključa (32), pa vezu koju je web
// pustio tunel ne odbija. Razmjene dijeli s ogradom porta: koliko razmjena
// čvor nosi odjednom ne ovisi o tome kojim su vratima došle.
func NovaOgradaTunela(port *Ograda) *Ograda {
	o := novaOgrada(najviseRukovanja, najviseRazmjena, 5*time.Second)
	o.prvi = rokClientHelloTunela
	if port != nil {
		o.razmjene = port.razmjene
	}
	return o
}

func novaOgrada(rukovanja, razmjena int, rok time.Duration) *Ograda {
	return &Ograda{rukovanja: make(chan struct{}, rukovanja), pricuva: make(chan struct{}, pricuvaPoznatih),
		razmjene: make(chan struct{}, razmjena), rok: rok, prvi: min(rokClientHello, rok),
		poAdresi: map[netip.Addr]int{}, poMrezi: map[netip.Addr]int{}, poznate: NovePoznateAdrese()}
}

func ogradaIz(o []*Ograda) *Ograda {
	if len(o) > 0 && o[0] != nil {
		return o[0]
	}
	return NovaOgrada()
}

// vrata primaju veze razmjene: provjere nakon rukovanja i mjesta u ogradi
type vrata struct {
	protokol string
	cfg      *tls.Config
	trusted  KeyChecker
	handle   func(*Conn)
	o        *Ograda
}

// serveTLS prima veze sa slušalice dok ctx traje i s njima rukuje TLS-om
// (cfg); zajedničko portu razmjene i tunelu
func serveTLS(ctx context.Context, ln net.Listener, cfg *tls.Config, protocol string, trusted KeyChecker, handle func(*Conn), o *Ograda) error {
	v := &vrata{protokol: protocol, cfg: sRokomNakonPozdrava(cfg), trusted: trusted, handle: handle, o: o}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		// veza bez mjesta za rukovanje odmah se zatvara: kad bi čekala, red
		// iza veza koje šute zadržao bi i čvor koji tek dolazi
		pusti, ok := o.mjestoRukovanja(izvorVeze(raw.RemoteAddr(), raw.LocalAddr()))
		if !ok {
			o.odbijNaUlazu()
			_ = raw.Close() // druga strana pokuša opet sljedećim krugom
			continue
		}
		go v.primiTLS(ctx, raw, pusti)
	}
}

// primiTLS dovrši TLS rukovanje s vezom koju je slušalica primila, u roku
// ograde (do kraja prve poruke rukovanja kraći), i preda vezu na provjeru
func (v *vrata) primiTLS(ctx context.Context, nc net.Conn, pustiRukovanje func()) {
	// greška u jednoj vezi ne smije srušiti čvor: veza se zatvori,
	// a ostale i web sučelje rade dalje
	defer func() {
		if r := recover(); r != nil {
			log.Printf("razmjena: veza %s prekinuta zbog greške: %v", nc.RemoteAddr(), r)
			nc.Close()
		}
	}()
	defer pustiRukovanje()
	pocetak := time.Now()
	_ = nc.SetDeadline(pocetak.Add(v.o.prvi)) // ne da se postaviti samo na zatvorenoj vezi, a na njoj rukovanje ionako padne
	tc := tls.Server(&doPozdrava{Conn: nc, rok: pocetak.Add(v.o.rok)}, v.cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		v.o.odbij(VrataRukovanje, nil)
		pustiRukovanje() // prije zatvaranja: web ograda tunela pušta svoje mjesto tek kad se veza zatvori
		tc.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{}) // kao gore; rokove dalje postavlja svaka poruka (Send, Receive)
	v.primiVezu(tc, tc.ConnectionState().PeerCertificates, pustiRukovanje)
}

// primiVezu provjeri vezu nakon rukovanja i preda je razmjeni: ključ i ime u
// certifikatu, članstvo, pa mjesto za razmjenu. Ne ovisi o prijenosu, pa isto
// radi i za tok QUIC-a. Svaka provjera koja ne prođe ima svoj izlaz, da
// se odbijanja poslije mogu brojati po razlogu.
func (v *vrata) primiVezu(p prijenos, certs []*x509.Certificate, pustiRukovanje func()) {
	key, vj, err := dokazaniKljuc(certs, v.protokol)
	if err != nil {
		v.o.odbij(razlogKljuca(err), nil)
		pustiRukovanje()
		_ = p.Close() // veza s nečim što nije čvor s istim imenom protokola samo se prekida; greška zatvaranja nema što reći
		return
	}
	conn := newConnKljuc(p, key, vjPrijenosa(p, vj))
	conn.Put = putPrijenosa(p)
	if !v.trusted(conn.PeerKey, conn.Vjerodajnice) {
		v.o.odbij(VrataNijeClan, conn.PeerKey)
		pustiRukovanje()
		odbijNeclana(conn)
		return
	}
	pustiRukovanje()
	v.o.poznate.Zapamti(izvorVeze(p.RemoteAddr(), p.LocalAddr()).adresa, conn.PeerKey)
	if !clanNaMjestu(p, conn.PeerKey) {
		// veza još drži mjesto stranca u web ogradi, pa odbijenica ne čeka dugo
		v.o.odbij(VrataZauzeto, conn.PeerKey)
		odbijURoku(conn, KodZauzet, RazlogZauzet, rokOdbijanjaBezMjesta)
		return
	}
	select {
	case v.o.razmjene <- struct{}{}:
	default:
		v.o.odbij(VrataZauzeto, conn.PeerKey)
		odbijZauzet(conn)
		return
	}
	defer func() { <-v.o.razmjene }()
	v.handle(conn)
}

// znaVj je prijenos koji sam zna vjerodajnice druge strane (tok WEB sync
// sesije): slušalica WEB synca šalje certifikat bez njih, pa ih sesija
// nosi iz potpisanog poziva ili odziva
type znaVj interface{ vjerodajnice() []byte }

// vjPrijenosa su vjerodajnice druge strane: od prijenosa koji ih zna, inače
// iz certifikata
func vjPrijenosa(p prijenos, izCertifikata []byte) []byte {
	if z, ok := p.(znaVj); ok {
		return z.vjerodajnice()
	}
	return izCertifikata
}

// znaPut je prijenos koji sam zna svoj put (tok WEB sync sesije): QUIC
// sluša na 0.0.0.0, pa peers put dolazne veze ne vidi iz lokalne adrese
type znaPut interface{ put() Put }

// putPrijenosa je put prijenosa koji ga zna; inače prazan, a postavlja ga
// peers
func putPrijenosa(p prijenos) Put {
	if z, ok := p.(znaPut); ok {
		return z.put()
	}
	return ""
}

// odbijaKodom je prijenos koji nečlana odbija kodom (QUIC: kod greške
// veze), a ne samo zatvaranjem; port i tunel to ne znaju
type odbijaKodom interface{ odbijKodom(KodRazloga) }

// odbijNeclana zatvori vezu nečlana: na portu i kroz tunel bez poruke, a
// preko QUIC-a kodom 0x0104, uz koji se zatvara i cijela sesija
func odbijNeclana(c *Conn) {
	if o, ok := c.raw.(odbijaKodom); ok {
		o.odbijKodom(KodNijeClan)
		return
	}
	c.Close()
}

// razlogKljuca je razlog vrata za ključ koji se ne da dokazati
func razlogKljuca(err error) RazlogVrata {
	if errors.As(err, new(drugiProtokol)) {
		return VrataDrugiProtokol
	}
	return VrataNijeCvor
}

// odbijZauzet javlja poznatom čvoru da je ovaj zauzet
func odbijZauzet(c *Conn) { Odbij(c, KodZauzet, RazlogZauzet) }

// Odbij odbija razmjenu s poznatim čvorom i zatvara vezu; druga strana
// prepozna kod i ispiše razlog. Pozivatelj uvijek prvi šalje svoju granicu;
// ona se pročita prije odbijenice, da zatvaranje s nepročitanim podacima ne
// pošalje RST koji bi odbijenicu progutao.
func Odbij(c *Conn, kod KodRazloga, razlog string) { odbijURoku(c, kod, razlog, 10*time.Second) }

// rokOdbijanjaBezMjesta je koliko vrata čekaju granicu druge strane kad joj
// web ograda ne da mjesto člana
const rokOdbijanjaBezMjesta = 2 * time.Second

// odbijURoku je Odbij koji granicu druge strane čeka najviše rok
func odbijURoku(c *Conn, kod KodRazloga, razlog string, rok time.Duration) {
	defer c.Close()
	_ = c.raw.SetReadDeadline(time.Now().Add(rok)) // probni podaci su ispravni; kvar bi pokazala provjera niže
	c.citac.postavi(1 << 20)
	var prva Envelope
	_ = c.dec.Decode(&prva)
	_ = c.Send(Odbijenica(kod, razlog))
}

// DialExchange connects to a peer and refuses to proceed unless the key
// it proves is the one expected.
func DialExchange(ctx context.Context, priv ed25519.PrivateKey, protocol string, vj func() []byte, addr string, expect ed25519.PublicKey) (*Conn, error) {
	// rok vrijedi za spajanje i rukovanje zajedno, kao uz tls.Dialer
	ctx, otkazi := context.WithTimeout(ctx, 15*time.Second)
	defer otkazi()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return DialExchangeOn(ctx, raw, priv, protocol, vj, addr, expect)
}

// DialExchangeOn je DialExchange preko već otvorene veze do drugog čvora
// (npr. veza koju je otvorio test); addr je samo za poruku o grešci. Veza se
// zatvara kad razmjena ne može početi.
func DialExchangeOn(ctx context.Context, raw net.Conn, priv ed25519.PrivateKey, protocol string, vj func() []byte, addr string, expect ed25519.PublicKey) (*Conn, error) {
	cfg, err := tlsConfigS(priv, protocol, vj)
	if err != nil {
		raw.Close()
		return nil, err
	}
	// Drugu stranu ovaj čvor provjeri usred rukovanja, prije nego što pošalje
	// svoj certifikat: u njemu je potvrda članstva, a na adresi iz
	// pronalaženja može se javiti bilo tko u lokalnoj mreži
	var key ed25519.PublicKey
	var vjDruge []byte
	cfg.VerifyConnection = func(cs tls.ConnectionState) (err error) {
		key, vjDruge, err = provjeriDrugu(cs.PeerCertificates, protocol, addr, expect)
		return err
	}
	tc := tls.Client(raw, cfg)
	// TLS 1.3 rukovanje na strani koja zove traje jedan obilazak i malo
	// računanja, pa je to RTT veze, i kroz tunel (što još ulazi: Conn.RTT)
	pocetak := time.Now()
	if err := tc.HandshakeContext(ctx); err != nil {
		tc.Close()
		return nil, err
	}
	rtt := time.Since(pocetak)
	conn := newConnKljuc(tc, key, vjDruge)
	conn.RTT = rtt
	return conn, nil
}

// provjeriDrugu provjerava drugu stranu na strani koja zove: certifikat čvora
// s istim imenom protokola (dokazaniKljuc) i ključ koji ovaj čvor očekuje.
// Zove je TLS usred rukovanja (VerifyConnection), pa greška stiže pozivatelju
// DialExchangeOn ista kakva je i bila nakon rukovanja.
func provjeriDrugu(certs []*x509.Certificate, protocol, addr string, expect ed25519.PublicKey) (ed25519.PublicKey, []byte, error) {
	key, vj, err := dokazaniKljuc(certs, protocol)
	if err != nil {
		return nil, nil, err
	}
	if !key.Equal(expect) {
		// Both fingerprints, and the two ways this happens. The second
		// one — another process holding that machine's sync port — was
		// invisible for a day because this message only offered the
		// first.
		return nil, nil, drugiKljuc{poruka: fmt.Sprintf("the device at %s proved a DIFFERENT key than the one paired — refusing to exchange. It presented %s…, the pairing recorded %s…. Either that machine was rebuilt (pair again), or another process holds its sync port", addr, PublicKeyString(key)[:8], PublicKeyString(expect)[:8])}
	}
	return key, vj, nil
}
