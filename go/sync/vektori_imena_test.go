package sync

// Zajednički primjeri za pravilo čije je ime kad ga nose dva ključa
// (ime_i_kljuc.go): iz istih članstava i opoziva Go i Rust moraju dobiti
// isti ključ, iste ključeve čiji potpis pod tim imenom vrijedi i isti ishod
// na vratima. Zapiši ih uz SYNCNET_VEKTORI_PISI=1.
//
// Ključevi su slova, a vremena dani od sadašnjeg trenutka: svaka izvedba
// potvrde potpiše sama. Bajtove potvrda provjerava vektori-zice.json.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
	"github.com/tkraljevic/syncnet/go/ledger"
)

const datotekaVektoraImena = "../../vektori/vektori-imena.json"

// Tko je potpisao potvrdu u primjeru
const (
	izdalaMreza     = "mreza"
	izdaoPrimatelj  = "primatelj"
	izdaoDrugiPrim  = "drugi-primatelj"
	ovlastVrijediOd = -900 // dana
	ovlastVrijediDo = 900
)

type clanstvoPrimjera struct {
	Kljuc string `json:"kljuc"`
	Izdao string `json:"izdao"`
	Od    int    `json:"od"`
	Do    *int   `json:"do"` // null: bez roka
}

type opozivPrimjera struct {
	Vrsta string `json:"vrsta"`
	Kljuc string `json:"kljuc"` // ključ računala ili ime primatelja kojem se opoziva ovlast
	Izdao string `json:"izdao"`
	Do    int    `json:"do"`  // opoziva izdano do tog dana
	Kad   int    `json:"kad"` // dan potpisa
}

type pokazanoPrimjera struct {
	Clanstvo clanstvoPrimjera `json:"clanstvo"`
	Prima    bool             `json:"prima"`
}

type primjerImena struct {
	Opis     string             `json:"opis"`
	Clanstva []clanstvoPrimjera `json:"clanstva"`
	Opozivi  []opozivPrimjera   `json:"opozivi"`
	// Ime je ključ kojem ime pripada; null kad nitko nema valjano članstvo
	Ime *string `json:"ime"`
	// Potpis su ključevi iz članstava čiji potpis na verziji pod tim imenom
	// vrijedi
	Potpis   []string           `json:"potpis"`
	Pokazano []pokazanoPrimjera `json:"pokazano"`
}

type vektoriImena struct {
	Ulaz struct {
		OvlastOd int `json:"ovlastOd"` // dani; ista za oba primatelja
		OvlastDo int `json:"ovlastDo"`
	} `json:"ulaz"`
	Primjeri []primjerImena `json:"primjeri"`
}

// postavaPrimjera su ključevi i ovlasti jednog primjera
type postavaPrimjera struct {
	sada       time.Time
	mreza      ed25519.PrivateKey
	kljucevi   map[string]ed25519.PrivateKey
	primatelji map[string]syncnet.Ovlast
}

func novaPostavaPrimjera(t *testing.T, mreza ed25519.PrivateKey) *postavaPrimjera {
	t.Helper()
	p := &postavaPrimjera{sada: time.Now(), mreza: mreza, kljucevi: map[string]ed25519.PrivateKey{}, primatelji: map[string]syncnet.Ovlast{}}
	for _, ime := range []string{izdaoPrimatelj, izdaoDrugiPrim} {
		p.primatelji[ime] = potpisanaOvlast(t, mreza, ime, p.javni(t, ime), p.dan(ovlastVrijediOd), p.dan(ovlastVrijediDo))
	}
	return p
}

func (p *postavaPrimjera) dan(n int) time.Time { return p.sada.Add(time.Duration(n) * dan) }

func (p *postavaPrimjera) kljuc(t *testing.T, slovo string) ed25519.PrivateKey {
	t.Helper()
	if slovo == izdalaMreza {
		return p.mreza
	}
	if p.kljucevi[slovo] == nil {
		_, p.kljucevi[slovo] = noviKljuc(t)
	}
	return p.kljucevi[slovo]
}

func (p *postavaPrimjera) javni(t *testing.T, slovo string) ed25519.PublicKey {
	return p.kljuc(t, slovo).Public().(ed25519.PublicKey)
}

func (p *postavaPrimjera) clanstvo(t *testing.T, ime string, c clanstvoPrimjera) syncnet.Membership {
	t.Helper()
	if c.Izdao != izdalaMreza {
		m, err := syncnet.AdmitAsOd(p.kljuc(t, c.Izdao), p.primatelji[c.Izdao], ime, p.javni(t, c.Kljuc), p.dan(c.Od), time.Duration(*c.Do-c.Od)*dan)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	var istice time.Time
	if c.Do != nil {
		istice = p.dan(*c.Do)
	}
	return potpisanoClanstvo(t, p.mreza, ime, p.javni(t, c.Kljuc), p.dan(c.Od), istice)
}

func (p *postavaPrimjera) opoziv(t *testing.T, ime string, o opozivPrimjera) Opoziv {
	t.Helper()
	return Opoziv{Vrsta: o.Vrsta, NodeID: ime, PublicKey: syncnet.PublicKeyString(p.javni(t, o.Kljuc)), Opozvao: o.Izdao,
		IssuedAt: p.dan(o.Do).UTC().Truncate(time.Second), OpozvanoAt: p.dan(o.Kad).UTC().Truncate(time.Second)}.Potpisi(p.kljuc(t, o.Izdao))
}

// verzije su članstva pa opozivi primjera kao verzije, redom oznaka
func (p *postavaPrimjera) verzije(t *testing.T, ime string, pr primjerImena) []ledger.Version {
	t.Helper()
	var out []ledger.Version
	dodaj := func(entitet, oznaka string, arhivirano bool, sadrzaj any) {
		b, err := json.Marshal(sadrzaj)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ledger.Version{VersionID: uuid.Must(uuid.NewV7()).String(), Entity: entitet, EntityID: oznaka, NodeID: "racunalo-x",
			Payload: b, CreatedAt: time.Now().UTC(), SchemaVersion: 1, Archived: arhivirano})
	}
	for _, c := range pr.Clanstva {
		dodaj(EntityMemberships, ime, false, p.clanstvo(t, ime, c))
	}
	for _, o := range pr.Opozivi {
		op := p.opoziv(t, ime, o)
		dodaj(EntityOpozivi, op.ID, false, op)
	}
	return out
}

// slova su ključevi iz članstava primjera, svaki jednom
func (pr primjerImena) slova() []string {
	m := map[string]bool{}
	for _, c := range pr.Clanstva {
		m[c.Kljuc] = true
	}
	return slices.Sorted(maps.Keys(m))
}

// izracunaj upiše u primjer što računalo s o njemu kaže
func (p *postavaPrimjera) izracunaj(t *testing.T, s *Service, ime string, pr primjerImena) primjerImena {
	t.Helper()
	pr.Ime, pr.Potpis, pr.Pokazano = nil, []string{}, slices.Clone(pr.Pokazano)
	izabran, err := s.izabranoClanstvo(ctxRub, ime)
	if err != nil && err != errNijeClan {
		t.Fatal(err)
	}
	provjera := s.novaProvjeraPotpisa(ctxRub, nil, true)
	for _, k := range pr.slova() {
		javni := syncnet.PublicKeyString(p.javni(t, k))
		if izabran != nil && izabran.DeviceKey == javni {
			pr.Ime = &k
		}
		if provjera.vezan(ime, javni) {
			pr.Potpis = append(pr.Potpis, k)
		}
	}
	for i, x := range pr.Pokazano {
		pr.Pokazano[i].Prima = s.trusted(p.javni(t, x.Clanstvo.Kljuc), pokazuje(t, p.clanstvo(t, ime, x.Clanstvo)))
	}
	return pr
}

// mc i pc su članstvo ključem mreže i članstvo primatelja
func mc(kljuc string, od, do int) clanstvoPrimjera {
	return clanstvoPrimjera{kljuc, izdalaMreza, od, &do}
}
func pc(kljuc string, od, do int) clanstvoPrimjera {
	return clanstvoPrimjera{kljuc, izdaoPrimatelj, od, &do}
}

func slovo(s string) *string { return &s }

// zadaniPrimjeri imaju ishod upisan rukom, iz pravila
func zadaniPrimjeri() []primjerImena {
	type cl = []clanstvoPrimjera
	type op = []opozivPrimjera
	opoziv := func(kljuc, izdao string, do int) opozivPrimjera {
		return opozivPrimjera{OpozivClanstva, kljuc, izdao, do, do}
	}
	a, b, ab := []string{"A"}, []string{"B"}, []string{"A", "B"}
	bezRoka := clanstvoPrimjera{"A", izdalaMreza, -100, nil}
	return []primjerImena{
		{"jedno računalo", cl{mc("A", -100, 200)}, nil, slovo("A"), a, []pokazanoPrimjera{{mc("A", -50, 200), true}, {mc("B", -50, 200), false}, {mc("B", -150, 200), true}, {pc("B", -150, 200), false}}},
		{"nitko", cl{}, nil, nil, []string{}, []pokazanoPrimjera{{mc("A", -50, 200), true}, {pc("A", -50, 200), true}, {pc("A", -300, -50), false}}},
		{"ključ mreže i raniji primateljev", cl{pc("B", -200, 165), mc("A", -100, 265)}, nil, slovo("A"), a, []pokazanoPrimjera{{pc("B", -200, 165), false}}},
		{"obnovio ga primatelj, drugi je raniji", cl{mc("A", -600, -200), pc("A", -20, 345), pc("B", -300, 65)}, nil, slovo("A"), a, nil},
		{"potvrda vrijedi samo drugom", cl{mc("A", -600, -200), pc("A", -20, 345), mc("B", -100, 200)}, nil, slovo("B"), ab, nil},
		{"oba potvrđena, oba vrijede", cl{mc("B", -50, 200), mc("A", -100, 200)}, nil, slovo("A"), ab, nil},
		{"oba potvrđena u istom trenutku", cl{mc("B", -100, 200), mc("A", -100, 200)}, nil, slovo("B"), ab, nil},
		{"prvom je potvrda obnovljena", cl{mc("A", -600, -200), mc("B", -250, 100), mc("A", -210, 150)}, nil, slovo("A"), ab, nil},
		{"oba potvrđena prije, sad primateljeva", cl{mc("B", -500, -200), mc("A", -600, -300), pc("B", -90, 275), pc("A", -20, 345)}, nil, slovo("A"), ab, nil},
		{"oba samo primateljeva", cl{pc("B", -50, 315), pc("A", -100, 265)}, nil, slovo("A"), ab, []pokazanoPrimjera{{mc("B", -10, 300), true}}},
		{"potvrđeni bez valjanog članstva", cl{mc("B", -600, -200), pc("A", -20, 345)}, nil, slovo("A"), ab, nil},
		{"potvrđeni u pričuvi", cl{mc("A", -400, -5), pc("B", -395, 30)}, nil, slovo("A"), a, nil},
		{"opozvan pa ponovno primljen", cl{mc("A", -300, 90), mc("B", -100, 200), mc("A", -50, 300)}, op{opoziv("A", izdalaMreza, -150)}, slovo("B"), ab, nil},
		{"potvrda istekla, drugi nema članstva", cl{mc("A", -600, -300), mc("B", -200, 100)}, nil, slovo("B"), ab, nil},
		{"raniji datum i kratak rok", cl{pc("B", -200, -199), mc("A", -100, 200)}, nil, slovo("A"), a, nil},
		{"raniji datum i primateljev opoziv", cl{pc("B", -200, 165), mc("A", -100, 200)}, op{opoziv("B", izdaoPrimatelj, -150)}, slovo("A"), a, nil},
		{"potvrđenog je obnovio primatelj", cl{pc("B", -30, -10), mc("A", -500, -100), pc("A", -110, 300)}, nil, slovo("A"), a, nil},
		{"u pričuvi potvrđenog", cl{pc("B", -90, -40), mc("A", -500, -100)}, nil, nil, a, nil},
		{"imao ga nakon isteka potvrđenog", cl{pc("B", -300, -280), mc("A", -800, -400), mc("A", -100, 200)}, nil, slovo("A"), a, nil},
		{"opozvan pa zamijenjen novim", cl{pc("B", -300, 65), mc("A", -100, 200)}, op{opoziv("B", izdalaMreza, -101)}, slovo("A"), ab, nil},
		{"opozvan tek poslije", cl{pc("B", -300, 65), mc("A", -100, 200)}, op{opoziv("B", izdalaMreza, -50)}, slovo("A"), a, nil},
		{"došao nakon opoziva potvrđenog", cl{pc("B", -100, -80), mc("A", -300, 90)}, op{opoziv("A", izdalaMreza, -150)}, nil, ab, nil},
		{"prije opoziva potvrđenog", cl{pc("B", -200, -180), mc("A", -300, 90)}, op{opoziv("A", izdalaMreza, -150), opoziv("A", izdalaMreza, -120)}, nil, a, nil},
		{"opozvana ovlast primatelja", cl{pc("B", -200, 165), mc("A", -100, 200)}, op{{OpozivOvlasti, izdaoPrimatelj, izdalaMreza, -10, -10}}, slovo("A"), a, nil},
		{"bez roka", cl{bezRoka, pc("B", -200, 165)}, nil, slovo("A"), a, []pokazanoPrimjera{{mc("B", -50, 200), false}}},
		{"opoziv nekoga tko ne smije", cl{mc("A", -100, 200), pc("B", -90, 275)}, op{opoziv("A", izdaoPrimatelj, 0), opoziv("B", izdaoDrugiPrim, 0)}, slovo("A"), a, nil},
		{"samo B", cl{mc("B", -100, 200)}, op{opoziv("A", izdalaMreza, 0)}, slovo("B"), b, nil},
	}
}

// slucajniPrimjer su članstva i opozivi triju računala pod istim imenom.
// Početak je višekratnik deset dana, pa je istih trenutaka dosta, a rok
// nikad ne pada na sadašnji trenutak ni na kraj pričuve.
func slucajniPrimjer(r *rand.Rand) primjerImena {
	var pr primjerImena
	izdaje := func() string {
		return []string{izdalaMreza, izdalaMreza, izdaoPrimatelj, izdaoPrimatelj, izdaoDrugiPrim}[r.IntN(5)]
	}
	kljuc := func() string { return []string{"A", "B", "C"}[r.IntN(3)] }
	clanstvo := func() clanstvoPrimjera {
		od := -10 * (1 + r.IntN(60))
		if r.IntN(15) == 0 {
			od = 20
		}
		do := od + []int{3, 53, 203, 365, 503}[r.IntN(5)]
		return clanstvoPrimjera{kljuc(), izdaje(), od, &do}
	}
	for range 2 + r.IntN(4) {
		pr.Clanstva = append(pr.Clanstva, clanstvo())
	}
	for range r.IntN(4) {
		do := -10*r.IntN(60) - 5*r.IntN(2)
		o := opozivPrimjera{OpozivClanstva, kljuc(), izdaje(), do, do + r.IntN(2)*min(40, -do)}
		if r.IntN(6) == 0 {
			o.Vrsta, o.Kljuc = OpozivOvlasti, izdaoPrimatelj
		}
		pr.Opozivi = append(pr.Opozivi, o)
	}
	for range 2 {
		pr.Pokazano = append(pr.Pokazano, pokazanoPrimjera{Clanstvo: clanstvo()})
	}
	return pr
}

func zapisPrimjera(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// zapisVektora je datoteka s jednim primjerom u retku
func zapisVektora(t *testing.T, v vektoriImena) []byte {
	t.Helper()
	redak := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\n\"ulaz\": %s,\n\"primjeri\": [", redak(v.Ulaz))
	for i, pr := range v.Primjeri {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "\n%s", redak(pr))
	}
	b.WriteString("\n]\n}\n")
	return b.Bytes()
}

func TestVektoriImena(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	var v vektoriImena
	v.Ulaz.OvlastOd, v.Ulaz.OvlastDo = ovlastVrijediOd, ovlastVrijediDo
	r := rand.New(rand.NewPCG(1760000000, 1))
	primjeri := zadaniPrimjeri()
	zadanih := len(primjeri)
	for i := range 150 {
		pr := slucajniPrimjer(r)
		pr.Opis = fmt.Sprintf("slučajni %d", i+1)
		primjeri = append(primjeri, pr)
	}
	for i, pr := range primjeri {
		pr.Opozivi, pr.Pokazano = append([]opozivPrimjera{}, pr.Opozivi...), append([]pokazanoPrimjera{}, pr.Pokazano...)
		p, ime := novaPostavaPrimjera(t, a.network.Private()), fmt.Sprintf("racunalo-%d", i)
		if _, err := a.rec.Apply(ctxRub, p.verzije(t, ime, pr)); err != nil {
			t.Fatal(err)
		}
		dobiveno := p.izracunaj(t, a, ime, pr)
		if i < zadanih && !bytes.Equal(zapisPrimjera(t, dobiveno), zapisPrimjera(t, pr)) {
			t.Errorf("%s:\n%s\na treba\n%s", pr.Opis, zapisPrimjera(t, dobiveno), zapisPrimjera(t, pr))
		}
		v.Primjeri = append(v.Primjeri, dobiveno)
	}
	izracunato := zapisVektora(t, v)
	if os.Getenv("SYNCNET_VEKTORI_PISI") == "1" {
		if t.Failed() {
			t.Fatal("zadani primjeri ne prolaze, pa se vektori ne pišu")
		}
		if err := os.WriteFile(datotekaVektoraImena, izracunato, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	zapisano, err := os.ReadFile(datotekaVektoraImena)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(zapisano, izracunato) {
		t.Errorf("%s se ne slaže s izračunatim", datotekaVektoraImena)
	}
}

// Ime, potpisi i vrata ne ovise o redu kojim su članstva i opozivi stigli, ni
// o tome što stoji u tablicama. Ime uvijek ima jedan od ključeva kojima
// potpis vrijedi, a dok ključ mreže valjano potvrđuje ijedan, ima ga takav.
func TestImeNeOvisiORedoslijeduPrimanja(t *testing.T) {
	a, b := rubnaMreza(t, "cvor-a"), rubniCvor(t, "ured-b")
	primiIzravno(t, a, b)
	sjeme := uint64(time.Now().UnixNano())
	r := rand.New(rand.NewPCG(sjeme, 2))
	for i := range 200 {
		pr := slucajniPrimjer(r)
		p, ime := novaPostavaPrimjera(t, a.network.Private()), fmt.Sprintf("racunalo-%d", i)
		verzije := p.verzije(t, ime, pr)
		if _, err := a.rec.Apply(ctxRub, verzije); err != nil {
			t.Fatal(err)
		}
		r.Shuffle(len(verzije), func(i, j int) { verzije[i], verzije[j] = verzije[j], verzije[i] })
		for _, v := range verzije {
			if _, err := b.rec.Apply(ctxRub, []ledger.Version{v}); err != nil {
				t.Fatal(err)
			}
			if err := ispitnabaza.PrimijeniMrezu(ctxRub, b.db, b.rec, []ledger.Version{v}); err != nil {
				t.Fatal(err)
			}
		}
		naA, naB := p.izracunaj(t, a, ime, pr), p.izracunaj(t, b, ime, pr)
		if !bytes.Equal(zapisPrimjera(t, naA), zapisPrimjera(t, naB)) {
			t.Fatalf("sjeme %d, primjer %d: računala se ne slažu:\n%s\n%s", sjeme, i, zapisPrimjera(t, naA), zapisPrimjera(t, naB))
		}
		if naA.Ime != nil && !slices.Contains(naA.Potpis, *naA.Ime) {
			t.Fatalf("sjeme %d, primjer %d: ime ima %s, a potpis mu ne vrijedi:\n%s", sjeme, i, *naA.Ime, zapisPrimjera(t, naA))
		}
		potvrdeni := p.potvrdeniSada(t, a, ime, pr)
		if len(potvrdeni) > 0 && (naA.Ime == nil || !potvrdeni[*naA.Ime]) {
			t.Fatalf("sjeme %d, primjer %d: ključ mreže potvrđuje %v, a ime ima drugi:\n%s", sjeme, i, potvrdeni, zapisPrimjera(t, naA))
		}
	}
}

// potvrdeniSada su ključevi primjera s valjanim članstvom ključem mreže
func (p *postavaPrimjera) potvrdeniSada(t *testing.T, s *Service, ime string, pr primjerImena) map[string]bool {
	out := map[string]bool{}
	for _, c := range pr.Clanstva {
		if c.Izdao == izdalaMreza && s.provjeriClanstvo(ctxRub, s.network.Public, p.clanstvo(t, ime, c), p.javni(t, c.Kljuc)) == nil {
			out[c.Kljuc] = true
		}
	}
	return out
}
