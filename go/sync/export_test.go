package sync

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/nettest"
)

// Testovi ne smiju ovisiti o tome ima li računalo na kojem rade Tailscale:
// čvor u testu nema ga dok mu test ne zada adrese (ZadajTailscale)
func init() {
	zadaneTailscaleAdrese = func() []netip.Addr { return nil }
}

// ZadajTailscale daje čvoru u testu izmišljene Tailscale adrese; bez
// adresa čvor nema Tailscale
func (s *Service) ZadajTailscale(adrese ...netip.Addr) {
	s.tailscaleAdrese = func() []netip.Addr { return adrese }
}

// SuziDeltu privremeno smanjuje ogradu veličine delte, za test skraćenih
// razgovora; vraća funkciju koja je vraća
func SuziDeltu(n int) func() {
	prije := najviseBajtovaDelte
	najviseBajtovaDelte = n
	return func() { najviseBajtovaDelte = prije }
}

// ZadajMogucnosti daje čvoru u testu oznake koje javlja u granici, umjesto
// onih koje javlja program; tako test glumi drugi program
func (s *Service) ZadajMogucnosti(oznake ...string) {
	s.mogucnosti = func() []string { return slices.Clone(oznake) }
}

// Pomoćnici za testove izvan ovog paketa: čvorovi, mreža i razgovor, i opće
// stvari o dodatnom koraku.

// Čvorovi i mreža (petlja_test.go, rubovi_test.go, cop_rubovi_test.go)
var (
	ClanoviMreze      = clanoviMreze
	Clanovi           = clanovi
	IzdavacIPrimatelj = izdavacIPrimatelj
	RubniCvor         = rubniCvor
	RubnaMreza        = rubnaMreza
	PrimiIzravno      = primiIzravno
	SpremisteNaDisku  = spremisteNaDisku
	Izjednaci         = izjednaci
	BrojVerzija       = brojVerzija
	VezaIzMreze       = vezaIzMreze
	KvarUpisa         = kvarUpisa
)

// NajviseSadrzajaPoRazmjeni je ograda broja stavki sadržaja po razgovoru
const NajviseSadrzajaPoRazmjeni = najviseSadrzajaPoRazmjeni

// ZadajNajviseBajtovaPoRazmjeni smanji ogradu bajtova sadržaja po
// razgovoru za trajanje testa
func ZadajNajviseBajtovaPoRazmjeni(t *testing.T, n int) {
	t.Helper()
	staro := najviseBajtovaPoRazmjeni
	najviseBajtovaPoRazmjeni = n
	t.Cleanup(func() { najviseBajtovaPoRazmjeni = staro })
}

// ZadajRokCekanjaUpisa skrati čekanje brave upisa za trajanje testa
func ZadajRokCekanjaUpisa(t *testing.T, rok time.Duration) {
	t.Helper()
	staro := rokCekanjaUpisa
	rokCekanjaUpisa = rok
	t.Cleanup(func() { rokCekanjaUpisa = staro })
}

// ZadajMrezeSucelja podmetne mreže sučelja ovog računala za trajanje testa
func ZadajMrezeSucelja(t *testing.T, mreze func() [][]*net.IPNet) {
	t.Helper()
	staro := mrezeSucelja
	mrezeSucelja = mreze
	t.Cleanup(func() { mrezeSucelja = staro })
}

// UzmiBravu i PustiBravu: brava upisa baze, kao kad upisuje drugi razgovor
func (s *Service) UzmiBravu(ctx context.Context) error { return s.uzmiBravu(ctx) }
func (s *Service) PustiBravu()                         { s.pustiBravu() }

// RazgovoriZaRedom je krug razgovora s istim čvorom (SyncWith bez bilješke)
func (s *Service) RazgovoriZaRedom(ctx context.Context, id string) (applied, sent, krugova int, err error) {
	return s.razgovoriZaRedom(ctx, id, make(chan struct{}, 1))
}

// SyncStates je ono što čvor zna o drugim čvorovima (peer_sync)
func (s *Service) SyncStates(ctx context.Context) (map[string]SyncState, error) {
	return s.syncStates(ctx)
}

// RazgovorPutem: pozivatelj s IP adrese od zove pozvanoga na adresi kamo, na
// mreži u memoriji, a obje strane vezi daju put. Vraća greške obiju strana
// i je li pozivatelj zapamtio da dodatni korak još teče; greška razgovora
// ruši test.
func RazgovorPutem(t *testing.T, put syncnet.Put, pozivatelj, pozvani *Service, od, kamo string) (tece bool) {
	t.Helper()
	ctx, otkazi := context.WithTimeout(ctxRub, 60*time.Second)
	defer otkazi()
	m := nettest.NovaMreza()
	ln, err := m.Slusaj(kamo)
	if err != nil {
		t.Fatal(err)
	}
	vrata := func(pub ed25519.PublicKey, _ []byte) bool { return pub.Equal(pozivatelj.javni()) }
	ishod := make(chan ishodRazgovora, 1)
	primi := func(c *syncnet.Conn) {
		defer c.Close()
		c.Put = put
		var o ishodRazgovora
		o.applied, o.sent, o.theirs, o.err = pozvani.exchange(ctx, c, false)
		pozvani.korakTece.Delete(c)
		ishod <- o
	}
	go func() {
		_ = syncnet.ServeExchangeOn(ctx, pozvani.node.key, Protocol, pozvani.vjerodajnice, ln, vrata, primi) // staje s ctx
	}()
	raw, err := m.DialContextOd(od)(ctx, "tcp", kamo)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := syncnet.DialExchangeOn(ctx, raw, pozivatelj.node.key, Protocol, pozivatelj.vjerodajnice, kamo, pozvani.javni())
	if err != nil {
		t.Fatal(err)
	}
	conn.Put = put
	var p, z ishodRazgovora
	p.applied, p.sent, p.theirs, p.err = pozivatelj.exchange(ctx, conn, true)
	_, tece = pozivatelj.korakTece.LoadAndDelete(conn)
	conn.Close()
	select {
	case z = <-ishod:
	case <-ctx.Done():
		t.Fatal("pozvani nije završio razgovor")
	}
	if p.err != nil || z.err != nil {
		t.Fatalf("razgovor %s → %s: %v / %v", pozivatelj.node.ID, pozvani.node.ID, p.err, z.err)
	}
	return tece
}

// RazgovorKrozTunel: pozivatelj zove pozvanoga kroz tunel na mreži u
// memoriji s jednosmjernim kašnjenjem (uz međuspremnik od 64 KiB po smjeru
// to je i ograda brzine, oko 320 KiB/s uz 100 ms, 2,6 Mbit/s); vraća
// greške razgovora obiju strana
func RazgovorKrozTunel(t *testing.T, kasnjenje time.Duration, pozivatelj, pozvani *Service) (p, z error) {
	t.Helper()
	mreza := func(t *testing.T, ctx context.Context, pozivatelj, pozvani *Service, primi func(*syncnet.Conn)) (*syncnet.Conn, <-chan struct{}, error) {
		m := nettest.NovaMreza()
		m.Kasnjenje = kasnjenje
		const adresa = "198.51.100.2:443"
		ln, err := m.Slusaj(adresa)
		if err != nil {
			t.Fatal(err)
		}
		slusalica := make(chan struct{})
		krozTunel := func(c *syncnet.Conn) {
			c.Put = syncnet.PutKrozTunel
			primi(c)
		}
		go func() {
			defer close(slusalica)
			_ = syncnet.ServeExchangeOn(ctx, pozvani.node.key, Protocol, pozvani.vjerodajnice, ln, vrataZa(pozivatelj), krozTunel) // staje s ctx
		}()
		raw, err := m.DialContextOd("203.0.113.1")(ctx, "tcp", adresa)
		if err != nil {
			return nil, slusalica, err
		}
		c, err := syncnet.DialExchangeOn(ctx, raw, pozivatelj.node.key, Protocol, pozivatelj.vjerodajnice, adresa, pozvani.javni())
		if c != nil {
			c.Put = syncnet.PutKrozTunel
		}
		return c, slusalica, err
	}
	ip, iz := razgovarajNaMrezi(t, mreza, pozivatelj, pozvani)
	return ip.err, iz.err
}

// RazgovorKoraka je razgovor čvora s drugom stranom bez mreže, za test
// dodatnog koraka (razgovorZa u veza_koraka_test.go)
type RazgovorKoraka struct{ r *razgovorSCvorom }

// RazgovorZa je razgovor čvora s drugom stranom koja javlja oznake
// njihove, na vezi zadanog puta, bez mreže
func RazgovorZa(s *Service, put syncnet.Put, njihove ...string) *RazgovorKoraka {
	return &RazgovorKoraka{razgovorZa(s, put, njihove...)}
}

// ZapocniKorak počne dodatni korak u razgovoru; false kad u njemu ne radi
func (r *RazgovorKoraka) ZapocniKorak(ctx context.Context) bool {
	r.r.korak = r.r.zapocniKorak(ctx)
	return r.r.korak != nil
}

func (r *RazgovorKoraka) MojeZelje(ctx context.Context) []string { return r.r.mojeZelje(ctx) }
func (r *RazgovorKoraka) ZavrsiKorak()                           { r.r.zavrsiKorak() }
func (r *RazgovorKoraka) PredajKoraku(stavke []StavkaSadrzaja)   { r.r.predajKoraku(stavke) }

func (r *RazgovorKoraka) SadrzajZaDrugu(ctx context.Context, otisci []string) []StavkaSadrzaja {
	return r.r.sadrzajZaDrugu(ctx, otisci)
}

// SadrzajIKraj vodi ostatak razgovora vezom c, kao pozivatelj
func (r *RazgovorKoraka) SadrzajIKraj(ctx context.Context, c *syncnet.Conn) error {
	r.r.c, r.r.initiator = c, true
	return r.r.sadrzajIKraj(ctx)
}

// RazdvojiPrimljeno odvoji stavke vrste koraka od ostalog sadržaja
var RazdvojiPrimljeno = razdvojiPrimljeno

// StavkeUOstatku su stavke koje razmjena od Daj koraka stvarno pošalje
var StavkeUOstatku = stavkeUOstatku

// Okvir tijeka razgovora (razgovor_tijek_test.go): druga strana je skripta
// poteza, a zapis razgovora se uspoređuje redak po redak
type (
	Potez          = potez
	FrontierMsg    = frontierMsg
	DeltaMsg       = deltaMsg
	DoneMsg        = doneMsg
	ZeljeMsg       = zeljeMsg
	SadrzajMsg     = sadrzajMsg
	StavkaSadrzaja = stavkaSadrzaja
)

const (
	KindFrontier = kindFrontier
	KindDelta    = kindDelta
	KindDone     = kindDone
	KindZelje    = kindZelje
	KindSadrzaj  = kindSadrzaj
	TijekV1      = tijekV1
	KrajVeze     = krajVeze
	ProgramCvora = programCvora
	NaseOznake   = naseOznake
	Obicno       = obicno
	OtisakTudji  = otisakTudji
	PdfTudji     = pdfTudji
)

var (
	Cita           = cita
	Salje          = salje
	OdCvora        = odCvora
	KrajCvora      = krajCvora
	NakonDelte     = nakonDelte
	CistiPar       = cistiPar
	SSadrzajem     = sSadrzajem
	StanjeSadrzaja = stanjeSadrzaja
	DeltaV1        = deltaV1
	ZeljePrazne    = zeljePrazne
	SadrzajPrazan  = sadrzajPrazan
	ZeljeCvora     = zeljeCvora
	GranicaDrugog  = granicaDrugog
	DolaznaD1      = dolaznaD1
)

// SlucajTijeka je jedan razgovor iz niza razgovora istog para (slucaj)
type SlucajTijeka struct {
	Ime      string
	Pripremi func()
	Potezi   []Potez
	Nakon    func() []string
	Ishod    []string
}

// ProvjeriSlucajeve vodi razgovore jedan za drugim s istim parom
// (provjeriSlucajeve)
func ProvjeriSlucajeve(t *testing.T, a, b *Service, pozivatelj bool, slucajevi []SlucajTijeka) {
	t.Helper()
	var out []slucaj
	for _, sl := range slucajevi {
		out = append(out, slucaj{ime: sl.Ime, pripremi: sl.Pripremi, potezi: sl.Potezi, nakon: sl.Nakon, ishod: sl.Ishod})
	}
	provjeriSlucajeve(t, a, b, pozivatelj, out)
}

// ProcitajCop čita paket kanala iz bajtova; vraća samo grešku
func ProcitajCop(b []byte) error {
	_, _, _, err := procitajCop(b)
	return err
}

// Dodatni korak iznutra, za testove aplikacije: što je prijavljeno,
// što čvor javlja u granici i u pozdravu WEB synca, i veza koraka za vezu
// razgovora

// Prijavljeno je prijava dodatnog koraka čvora; nil bez prijave
func (s *Service) Prijavljeno() *PrijavaKoraka { return s.korak.Load() }

// ImaPoljeZnanja: čvor ima prijavljeno polje znanja tog imena
// (PrijaviPoljeZnanja)
func (s *Service) ImaPoljeZnanja(ime string) bool {
	return slices.ContainsFunc(s.poljaZnanja(), func(p poljeZnanja) bool { return p.Ime == ime })
}

func (s *Service) MojeMogucnosti() []string                      { return s.mojeMogucnosti() }
func (s *Service) Prednost() []string                            { return s.prednost() }
func (s *Service) Znam() []string                                { return s.znam() }
func (s *Service) VrstaKoraka() string                           { return s.vrstaKoraka() }
func (s *Service) ProvjeriPrijavu(p PrijavaKoraka) error         { return s.provjeriPrijavu(p) }
func (s *Service) MojeZnanje(ctx context.Context) syncnet.Znanje { return s.mojeZnanje(ctx) }
func (s *Service) ZnanjeZaPozdrav() *syncnet.Znanje              { return s.znanjeZaPozdrav() }

// ZakljucajServis i OtkljucajServis drže bravu servisa (s.mu), kao kad je
// drži drugi posao
func (s *Service) ZakljucajServis() { s.mu.Lock() }
func (s *Service) OtkljucajServis() { s.mu.Unlock() }

// ProbnaPrijava je ispravna prijava probnog koraka (probnaPrijava)
var ProbnaPrijava = probnaPrijava

// VezaRazgovora je veza koraka za vezu razgovora c; zvao: ovo računalo je
// nazvalo
func VezaRazgovora(c *syncnet.Conn, zvao bool) VezaKoraka { return vezaRazgovora{c: c, zvao: zvao} }

var (
	PutULokalnojMrezi  = putULokalnojMrezi
	AdresaOvogRacunala = adresaOvogRacunala
)

// SnimajKorak: prijavljeni korak čvora odsad pamti, u svakom razgovoru u
// kojem radi, što je zadnje tražio (Trazi) i koliko je stavki zadnje dao
// (Daj); inače radi isto. Test tako vidi ono što druga strana dobije od
// koraka, bez unutrašnjosti koraka.
func (s *Service) SnimajKorak() {
	p := *s.korak.Load()
	p.Korak = snimacKoraka{p.Korak}
	s.korak.Store(&p)
}

type snimacKoraka struct{ DodatniKorak }

func (k snimacKoraka) Zapocni(ctx context.Context, v VezaKoraka) TijekKoraka {
	t := k.DodatniKorak.Zapocni(ctx, v)
	if t == nil {
		return nil
	}
	return &SnimljeniTijek{TijekKoraka: t}
}

// SnimljeniTijek je tijek koraka koji pamti što je zadnje tražio i koliko
// je stavki zadnje dao
type SnimljeniTijek struct {
	TijekKoraka
	Trazeno []string
	Dano    int
}

func (t *SnimljeniTijek) Trazi(o Ostatak) []string {
	t.Trazeno = t.TijekKoraka.Trazi(o)
	return t.Trazeno
}

func (t *SnimljeniTijek) Daj(otisci []string, o Ostatak) []StavkaKoraka {
	stavke := t.TijekKoraka.Daj(otisci, o)
	t.Dano = len(stavke)
	return stavke
}

// Tijek je snimljeni tijek koraka koji je razgovor počeo (SnimajKorak); nil
// kad korak u razgovoru ne radi ili se ne snima
func (r *RazgovorKoraka) Tijek() *SnimljeniTijek {
	t, _ := r.r.korak.(*SnimljeniTijek)
	return t
}

// PratiPoslove je pratiPoslove (petlja_test.go) za vanjske testove paketa:
// primljene razmjene završe prije nego što test zatvori bazu
func PratiPoslove(s *Service) func() { return pratiPoslove(s) }
