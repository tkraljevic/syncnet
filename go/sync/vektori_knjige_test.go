package sync

// Ispitni vektori knjige: što knjiga verzija odgovori na zadane retke.
// Druga izvedba mora iz istih redaka dobiti istu granicu, istu deltu, isti
// rez, isti ishod provjere primljene verzije i isti ostatak nakon sažimanja,
// a u bazu zapisati isti tekst, jer dvije izvedbe otvaraju istu datoteku.
//
// Test uspoređuje izračunato sa zapisom u vektori/vektori-knjige.json. Zapis
// se piše iznova samo uz SYNCNET_VEKTORI_PISI=1, i to je izmjena protokola:
// tko je radi, mora znati zašto.
//
// Granica i oblik za slanje gledaju pravi sat računala. Zato su sve oznake
// ili iz 2025., ili iz 2100. (predaleko ispred svakog sata do tada). Rub od
// pet minuta pokriva provjeraPrimljene, koja sat dobiva kao ulaz.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
	_ "modernc.org/sqlite"
)

const datotekaVektoraKnjige = "../../vektori/vektori-knjige.json"

// redakKnjige je jedna verzija kako stoji u knjizi. Sadržaj je tekst, jer u
// knjizi smije stajati i sadržaj koji nije ispravan JSON.
type redakKnjige struct {
	VersionID     string `json:"version_id"`
	Entity        string `json:"entity"`
	EntityID      string `json:"entity_id"`
	NodeID        string `json:"node_id"`
	Supersedes    string `json:"supersedes"`
	Archived      bool   `json:"archived"`
	Payload       string `json:"payload"`
	CreatedAt     string `json:"created_at"` // RFC 3339
	SchemaVersion int    `json:"schema_version"`
	Channel       string `json:"channel"`
	Potpis        string `json:"potpis"`
	KljucAutora   string `json:"kljuc_autora"`
}

func (r redakKnjige) verzija(t *testing.T) ledger.Version {
	t.Helper()
	kad, err := time.Parse(time.RFC3339Nano, r.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return ledger.Version{VersionID: r.VersionID, Entity: r.Entity, EntityID: r.EntityID, NodeID: r.NodeID,
		Supersedes: r.Supersedes, Archived: r.Archived, Payload: json.RawMessage(r.Payload), CreatedAt: kad,
		SchemaVersion: r.SchemaVersion, Channel: r.Channel, Potpis: r.Potpis, KljucAutora: r.KljucAutora}
}

type vektorKljuca struct {
	Autor string `json:"autor"`
	Kanal string `json:"kanal"`
	Kljuc string `json:"kljuc"`
}

type vektorProvjere struct {
	Opis     string `json:"opis"`
	Oznaka   string `json:"version_id"`
	Entity   string `json:"entity"`
	EntityID string `json:"entity_id"`
	NodeID   string `json:"node_id"`
	Channel  string `json:"channel"`
	Ishod    string `json:"ishod"`
	// Nastala je vrijeme nastanka verzije, samo u redovima u kojima odlučuje
	Nastala string `json:"created_at,omitempty"`
	// Sadrzaj je sadržaj verzije, samo u redovima s vremenom u zapisu
	Sadrzaj string `json:"payload,omitempty"`
}

type vektorDelte struct {
	Opis    string            `json:"opis"`
	Pocetak *string           `json:"pocetak"` // iza kojeg ključa delta kreće; null od prvog
	Granica map[string]string `json:"granica"` // tuđa
	Kanali  []string          `json:"kanali"`  // što druga strana želi; null znači sve
	Najvise int               `json:"najviseKljucu"`
	// Procitano su oznake kako ih knjiga da, s neispravnim verzijama i s
	// onim što se pročita preko njih
	Procitano []string `json:"procitano"`
	// OgradaBajtova je najveći zbroj duljina zapisa verzija, uz bajt po
	// verziji za zarez
	OgradaBajtova int      `json:"ogradaBajtova"`
	Poslano       []string `json:"poslano"`
	Neispravne    []string `json:"neispravne"`
	Skraceno      bool     `json:"skraceno"`
	// IduciPocetak je pocetak sljedeće delte: ključ zadnje poslane verzije
	// kad je delta skraćena, inače null. Prazan niz je ključ autora bez
	// imena u zajedničkom kanalu.
	IduciPocetak *string `json:"iduciPocetak"`
}

// vektorPocetaka je odakle kreće delta s popunom rupa (pocetciDelte)
type vektorPocetaka struct {
	Redovni    *string `json:"redovni"`    // iza kojeg ključa kreće redovni dio; null od prvog
	Popuna     *string `json:"popuna"`     // iza kojeg ključa kreće popuna; null od prvog
	PopunaPrva bool    `json:"popunaPrva"` // popuna ide ispred redovnog dijela
}

func (p vektorPocetaka) pocetci() pocetciDelte {
	return pocetciDelte{redovni: p.Redovni, popuna: p.Popuna, popunaPrva: p.PopunaPrva}
}

// vektorPopune je delta drugoj strani koja uz granicu traži i rupe
type vektorPopune struct {
	Opis          string            `json:"opis"`
	Pocetak       vektorPocetaka    `json:"pocetak"`
	Granica       map[string]string `json:"granica"` // tuđa
	Trazi         map[string]raspon `json:"trazi"`   // tuđe rupe, (od, do]
	Procitano     []string          `json:"procitano"`
	OgradaBajtova int               `json:"ogradaBajtova"`
	Poslano       []string          `json:"poslano"`
	Neispravne    []string          `json:"neispravne"`
	Skraceno      bool              `json:"skraceno"`
	IduciPocetak  vektorPocetaka    `json:"iduciPocetak"`
}

type vektorSlanja struct {
	Opis   string `json:"opis"`
	Oznaka string `json:"version_id"`
	Zica   string `json:"zica"` // prazno kad se verzija ne šalje
}

// redakBaze je redak kako ga vidi SQLite: created_at kao tekst. Stupca
// primljeno nema, jer u njega ide pravi sat primatelja.
type redakBaze struct {
	redakKnjige
	Archived int    `json:"archived"`
	Vrsta    string `json:"vrsta_created_at"` // typeof(created_at)
}

// vektorZadrzi je ledger.ZadrziPo: svakom zapisu te vrste ostaju zadnja živa
// i zadnja arhivirana verzija svake vrijednosti JSON puta
type vektorZadrzi struct {
	Entity string `json:"entity"`
	Put    string `json:"put"`
}

type vektorSazimanja struct {
	Opis   string         `json:"opis"`
	Rok    string         `json:"starijeOd"`
	Cuvaj  []string       `json:"cuvajZapise"`
	Zadrzi []vektorZadrzi `json:"zadrziPo"`
	// Pregledano su oznake nestalih ispravaka označenih prije sažimanja
	Pregledano []string `json:"pregledano,omitempty"`
	Obrisano   []string `json:"obrisano"`
}

// vektorVlastite je što u bazi piše uz vlastitu verziju nastalu kad je sat
// računala pokazivao Sat
type vektorVlastite struct {
	Sat       string `json:"sat"` // RFC 3339
	CreatedAt string `json:"created_at"`
	Primljeno string `json:"primljeno"`
}

// vektorCitanja je kako se čita tekst zatečen u created_at
type vektorCitanja struct {
	Opis    string `json:"opis"`
	Tekst   string `json:"tekst"`
	Vrijeme string `json:"vrijeme"` // RFC 3339, UTC; prazno uz grešku
	Greska  bool   `json:"greska"`
}

type vektorStupca struct {
	Ime     string  `json:"ime"`
	Vrsta   string  `json:"vrsta"`
	Obvezan bool    `json:"notNull"`
	Zadano  *string `json:"default"` // SQL izraz; null kad ga nema
	Kljuc   bool    `json:"primaryKey"`
}

type vektorIndeksa struct {
	Ime     string   `json:"ime"`
	Stupci  []string `json:"stupci"`
	Uvjet   string   `json:"uvjet"` // iza WHERE; prazno kad indeks nije djelomičan
	Jedinst bool     `json:"unique"`
}

type vektoriKnjige struct {
	Ulaz struct {
		OvajCvor string `json:"ovajCvor"`
		Sada     string `json:"sada"` // sat za provjeraPrimljene
		// Vrsta je jedina vrsta zapisa u provjeraPrimljene koja u sadržaju
		// nosi svoje vrijeme, u polju Polje (RFC 3339)
		Vrsta string `json:"vrstaSVremenom"`
		Polje string `json:"poljeVremena"`
	} `json:"ulaz"`
	Shema struct {
		Tablica string          `json:"tablica"`
		Stupci  []vektorStupca  `json:"stupci"`
		Indeksi []vektorIndeksa `json:"indeksi"` // po imenu
	} `json:"shema"`
	KljucGranice      []vektorKljuca    `json:"kljucGranice"`
	ProvjeraPrimljene []vektorProvjere  `json:"provjeraPrimljene"`
	Knjiga            []redakKnjige     `json:"knjiga"`
	Granica           map[string]string `json:"granica"`
	Delte             []vektorDelte     `json:"delte"`
	DelteSPopunom     []vektorPopune    `json:"delteSPopunom"`
	OblikZaSlanje     []vektorSlanja    `json:"oblikZaSlanje"`
	Primanje          struct {
		Pocetak []redakKnjige `json:"pocetak"`
		Paket   []redakKnjige `json:"paket"`
		Upisano int           `json:"upisano"`
		Baza    []redakBaze   `json:"baza"` // nakon upisa, redom oznaka
	} `json:"primanje"`
	Vrijeme struct {
		Vlastita []vektorVlastite `json:"vlastita"`
		Citanje  []vektorCitanja  `json:"citanje"`
	} `json:"vrijeme"`
	Sazimanje struct {
		Knjiga   []redakKnjige     `json:"knjiga"`
		Primjeri []vektorSazimanja `json:"primjeri"`
	} `json:"sazimanje"`
}

// vrijemeVektora je početak: 9. 10. 2025. 08:53:20 UTC, kao u vektorima žice
var vrijemeVektora = time.Unix(1760000000, 0).UTC()

// oznakaU je oznaka verzije s vremenom pomak iza početka; broj razlikuje
// oznake istog vremena
func oznakaU(pomak time.Duration, broj int) string {
	return oznakaNa(vrijemeVektora.Add(pomak), broj)
}

func oznakaNa(kad time.Time, broj int) string {
	ms := fmt.Sprintf("%012x", kad.UnixMilli())
	return fmt.Sprintf("%s-%s-7000-8000-%012x", ms[:8], ms[8:], broj)
}

// redak je verzija zapisa stavke/zapis; vrijeme nastanka je vrijeme oznake
func redak(sekundi, broj int, autor, kanal, zapis, sadrzaj string) redakKnjige {
	pomak := time.Duration(sekundi) * time.Second
	return redakKnjige{VersionID: oznakaU(pomak, broj), Entity: "stavke", EntityID: zapis, NodeID: autor,
		Payload: sadrzaj, CreatedAt: vrijemeVektora.Add(pomak).Format(time.RFC3339Nano), SchemaVersion: 1, Channel: kanal}
}

const (
	kanal7 = "primjer/7/2026"
	kanal8 = "primjer/8/2026"
)

// knjigaVektora su retci iz kojih se računaju granica, delte i oblik za
// slanje. Retci s neispravnom oznakom, autorom ili bez vrste zapisa stoje
// kao da su ušli prije nego što je primanje to provjeravalo. Sadržaj koji
// nije JSON primanje ni danas ne gleda, nego se preskoči pri slanju.
func knjigaVektora() []redakKnjige {
	buducnost := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	razmaci := redak(4, 5, "racunalo-a", kanal7, "s-3", "{ \"b\" : 1.0,\n  \"a\" : \"<x> & \u2028\" }")
	razmaci.CreatedAt = "2025-10-09T10:53:24.5+02:00"
	brisanje := redak(2, 3, "racunalo-a", "", "s-1", `{"naziv":"druga"}`)
	brisanje.Archived, brisanje.Supersedes = true, oznakaU(time.Second, 2)
	druga := redak(1, 2, "racunalo-a", "", "s-1", `{"naziv":"druga"}`)
	druga.Supersedes = oznakaU(0, 1)
	bezSheme := redak(8, 9, "racunalo-a1", "", "s-5", `{}`)
	bezSheme.SchemaVersion = 0
	potpisana := redak(9, 10, "racunalo-b", kanal7, "s-6", `{"n":1}`)
	potpisana.Potpis, potpisana.KljucAutora = "UA==", "Sw=="
	velikaSlova := redak(10, 0xabc, "racunalo-b", kanal7, "s-7", `{"n":2}`)
	velikaSlova.VersionID = strings.ToUpper(velikaSlova.VersionID)
	izBuducnosti := redak(11, 12, "racunalo-b", kanal7, "s-8", `{"n":3}`)
	izBuducnosti.VersionID = oznakaNa(buducnost, 12)
	samoBuducnost := redak(12, 13, "racunalo-d", "", "s-9", `{"n":4}`)
	samoBuducnost.VersionID = oznakaNa(buducnost, 13)
	// bez vrste zapisa i s pokvarenim sadržajem se ne šalje, ali granicu
	// pomiče: ona gleda samo oznaku, autora i kanal
	bezEntiteta := redak(17, 18, "racunalo-e", "", "s-14", `{"n":5}`)
	bezEntiteta.Entity = ""
	// najveća oznaka ključa je krivog oblika, pa granicu daje ona ispod nje
	inacica4 := redak(24, 25, "racunalo-g", "", "s-20", `{"n":16}`)
	inacica4.VersionID = inacicaCetiri(inacica4.VersionID)
	// jedina verzija ključa je krivog oblika, pa ključa u granici nema
	samoVelika := redak(25, 0xabd, "racunalo-h", "", "s-21", `{"n":17}`)
	samoVelika.VersionID = strings.ToUpper(samoVelika.VersionID)
	return []redakKnjige{
		redak(0, 1, "racunalo-a", "", "s-1", `{"naziv":"prva"}`),
		druga,
		brisanje,
		redak(3, 4, "racunalo-a", kanal7, "s-2", `{"n":10}`),
		razmaci,
		redak(5, 6, "racunalo-a", kanal7, "s-4", `{"n":`), // nije JSON
		redak(6, 7, "racunalo-a", kanal7, "s-2", `{"n":11}`),
		redak(7, 8, "racunalo-a", kanal8, "s-2", `{"n":12}`),
		bezSheme,
		potpisana,
		velikaSlova,
		izBuducnosti,
		samoBuducnost,
		redak(13, 14, "racunalo|c", "", "s-10", `{"n":6}`),
		// ključ kojemu su prve dvije verzije neispravne
		redak(14, 15, "racunalo-c", kanal8, "s-11", `nije json`),
		redak(15, 16, "racunalo-c", kanal8, "s-12", ``),
		redak(16, 17, "racunalo-c", kanal8, "s-13", `{"n":7}`),
		redak(20, 21, "racunalo-c", kanal8, "s-17", `{"n":13}`),
		redak(21, 22, "racunalo-f", "", "s-18", `{"n":14}`),
		redak(22, 23, "racunalo-f", "", "s-18", `[1`),
		redak(23, 24, "racunalo-g", "", "s-19", `{"n":15}`),
		inacica4,
		samoVelika,
		redak(26, 27, "racunalo-i", "primjer|9", "s-22", `{"n":18}`),
		bezEntiteta,
		redak(18, 19, "Racunalo-z", "", "s-15", `{"n":8}`),
		redak(19, 20, "računalo-č", kanal8, "s-16", `{"n":9}`),
		// autor bez imena u zajedničkom kanalu: ključ je prazan niz
		redak(27, 28, "", "", "s-23", `{"n":19}`),
	}
}

// knjigaZaSazimanje: zapis s-1 ima tri verzije dvaju autora, s-2 žive i
// arhivirane verzije s poljem kod, a s-3 je obrisan. Zapis s-1 postoji i u
// drugoj vrsti, a s-6 ima isti kod kao s-2: pravila ih ne smiju spojiti.
// Zapisi s-11 i s-12 imaju ispravak koji je u poretku ispred verzije koju
// zamjenjuje. Zapisu s-13 zadnja je verzija iz budućnosti.
func knjigaZaSazimanje() []redakKnjige {
	arhiviran := func(r redakKnjige) redakKnjige { r.Archived = true; return r }
	drugeVrste := func(r redakKnjige) redakKnjige { r.Entity = "drugo"; return r }
	kasnije := redak(9, 10, "racunalo-c", "", "s-4", `{"n":1}`)
	kasnije.VersionID = oznakaNa(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), 10)
	krivaOznaka := redak(22, 25, "racunalo-d", "", "s-10", `{"n":2}`)
	krivaOznaka.VersionID = inacicaCetiri(krivaOznaka.VersionID)
	zamjenjuje := func(r redakKnjige, zamijenjena string) redakKnjige { r.Supersedes = zamijenjena; return r }
	naprijed11 := redak(26, 29, "racunalo-b", "", "s-11", `{"n":1}`)
	naprijed12 := redak(27, 30, "racunalo-b", "", "s-12", `{"n":1}`)
	kasnije13 := redak(18, 34, "racunalo-c", "", "s-13", `{"n":3}`)
	kasnije13.VersionID = oznakaNa(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), 34)
	return []redakKnjige{
		redak(0, 1, "racunalo-a", "", "s-1", `{"n":1}`),
		redak(1, 2, "racunalo-b", "", "s-1", `{"n":2}`), // zadnja verzija autora u kanalu
		redak(2, 3, "racunalo-a", "", "s-1", `{"n":3}`),
		redak(3, 4, "racunalo-a", "", "s-2", `{"kod":"x","n":1}`),
		redak(4, 5, "racunalo-a", "", "s-2", `{"kod":"x","n":2}`),
		arhiviran(redak(5, 6, "racunalo-a", "", "s-2", `{"kod":"x","n":2}`)),
		redak(6, 7, "racunalo-a", "", "s-2", `{"kod":"y","n":3}`),
		redak(7, 8, "racunalo-a", "", "s-3", `{"n":1}`),
		arhiviran(redak(8, 9, "racunalo-a", "", "s-3", `{"n":1}`)),
		// zadnja verzija autora je iz budućnosti, pa ostaje i zadnja od
		// koje se slaže granica
		redak(8, 11, "racunalo-c", "", "s-4", `{"n":0}`),
		redak(9, 12, "racunalo-c", "", "s-4", `{"n":0}`),
		kasnije,
		redak(10, 13, "racunalo-a", "", "s-5", `{"n":1}`),
		drugeVrste(redak(11, 14, "racunalo-a", "", "s-1", `{"n":1}`)),
		drugeVrste(redak(12, 15, "racunalo-a", "", "s-1", `{"n":2}`)),
		redak(13, 16, "racunalo-a", "", "s-6", `{"kod":"x"}`),
		redak(14, 17, "racunalo-a", "", "s-6", `{"kod":"z"}`),
		redak(15, 18, "racunalo-a", "", "s-6", `{"kod":`), // nije JSON: skupina po cijelom sadržaju
		redak(16, 19, "racunalo-a", "", "s-6", `{"n":1}`),
		redak(17, 20, "racunalo-a", "", "s-7", `{"n":1}`),
		// racunalo-b ima zadnju verziju u svakom od dva kanala, a zapis s-8
		// je poslije izmijenio drugi autor
		redak(18, 21, "racunalo-b", kanal7, "s-8", `{"n":1}`),
		redak(19, 22, "racunalo-a", kanal7, "s-8", `{"n":2}`),
		redak(20, 23, "racunalo-b", kanal8, "s-9", `{"n":1}`),
		// zadnja verzija autora ima oznaku krivog oblika, a zapis je poslije
		// izmijenio drugi autor: ostaju i ona i zadnja ispravna
		redak(21, 24, "racunalo-d", "", "s-10", `{"n":1}`),
		krivaOznaka,
		redak(23, 26, "racunalo-a", "", "s-10", `{"n":3}`),
		zamjenjuje(redak(24, 27, "racunalo-a", "", "s-11", `{"n":2}`), naprijed11.VersionID),
		zamjenjuje(redak(25, 28, "racunalo-a", "", "s-12", `{"n":2}`), naprijed12.VersionID),
		naprijed11,
		naprijed12,
		// s-12 je poslije ponovno upisan
		zamjenjuje(redak(28, 31, "racunalo-a", "", "s-12", `{"n":3}`), naprijed12.VersionID),
		// zadnja verzija zapisa je iz budućnosti, pa ostaje i zadnja ispravna
		redak(16, 32, "racunalo-a", "", "s-13", `{"n":1}`),
		redak(17, 33, "racunalo-a", "", "s-13", `{"n":2}`),
		kasnije13,
		// isti sadržaj kao niz znakova i u drugom kanalu: tri različite skupine
		// uz put „$”, a uz „$.kod” drugi kanal je zasebna skupina
		redak(40, 41, "racunalo-e", "", "s-14", `{"kod":"q"}`),
		redak(41, 42, "racunalo-e", "", "s-14", `"{\"kod\":\"q\"}"`),
		redak(42, 43, "racunalo-e", kanal7, "s-14", `{"kod":"q"}`),
		redak(43, 44, "racunalo-e", kanal7, "s-14", `{"kod":"q"}`),
		redak(44, 45, "racunalo-e", "", "s-14", `{"n":1}`),
	}
}

// inacicaCetiri je ista oznaka s inačicom 4: krivog oblika, a i dalje u
// poretku na svom mjestu po vremenu
func inacicaCetiri(oznaka string) string { return oznaka[:14] + "4" + oznaka[15:] }

func bazaVektora(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "knjiga.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(ledger.Schema); err != nil {
		t.Fatal(err)
	}
	return db
}

// knjigaOd puni praznu knjigu recima mimo provjere primanja
func knjigaOd(t *testing.T, cvor string, retci []redakKnjige) *ledger.Recorder {
	t.Helper()
	db := bazaVektora(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, r := range retci {
		v := r.verzija(t)
		if _, err := tx.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived,
			payload, created_at, schema_version, channel, potpis, kljuc_autora) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.VersionID, v.Entity, v.EntityID, v.NodeID, v.Supersedes, v.Archived, string(v.Payload), v.CreatedAt.UTC(),
			v.SchemaVersion, v.Channel, v.Potpis, v.KljucAutora); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return ledger.New(db, cvor)
}

func oznakeOd(verzije []ledger.Version) []string {
	out := []string{}
	for _, v := range verzije {
		out = append(out, v.VersionID)
	}
	return out
}

func ishodProvjere(t *testing.T, err error) string {
	t.Helper()
	switch {
	case err == nil:
		return "prima"
	case errors.Is(err, ledger.ErrBezOznake):
		return "bez-oznake"
	case errors.Is(err, ledger.ErrOblikOznake):
		return "oblik-oznake"
	case errors.Is(err, ledger.ErrOblikAutora):
		return "oblik-autora"
	case errors.Is(err, ledger.ErrVrijemeIzvan):
		return "vrijeme-izvan"
	case errors.Is(err, ledger.ErrVlastitaUnaprijed):
		return "vlastita-unaprijed"
	case errors.Is(err, ledger.ErrIzBuducnosti):
		return "iz-buducnosti"
	case errors.Is(err, ledger.ErrZapisIspredOznake):
		return "zapis-ispred"
	}
	t.Fatalf("ishod provjere koji vektori ne poznaju: %v", err)
	return ""
}

// vrstaSVremenom je u vektorima vrsta zapisa koja u polju kad nosi svoje
// vrijeme
const vrstaSVremenom = "odluke"

// provjereVektora je tablica rubova provjere primljene verzije. Uz svaki red
// stoji ishod koji se očekuje, da kriva provjera ne uđe u zapis neopaženo.
func provjereVektora(t *testing.T, ovajCvor string, sada time.Time) []vektorProvjere {
	t.Helper()
	rub := ledger.NajviseUnaprijed
	dobra := oznakaU(0, 1)
	drugi, ovaj := "racunalo-b", ovajCvor
	redovi := []vektorProvjere{
		{"obična", dobra, "stavke", "s-1", drugi, kanal7, "prima", "", ""},
		{"zajednički kanal", dobra, "stavke", "s-1", drugi, "", "prima", "", ""},
		{"bez autora", dobra, "stavke", "s-1", "", kanal7, "prima", "", ""},
		{"bez oznake", "", "stavke", "s-1", drugi, kanal7, "bez-oznake", "", ""},
		{"bez vrste zapisa", dobra, "", "s-1", drugi, kanal7, "bez-oznake", "", ""},
		{"bez oznake zapisa", dobra, "stavke", "", drugi, kanal7, "bez-oznake", "", ""},
		{"bez vrste zapisa i s krivom oznakom", "x", "", "s-1", drugi, kanal7, "bez-oznake", "", ""},
		{"velika slova", strings.ToUpper(oznakaU(0, 0xabc)), "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"bez crtica", strings.ReplaceAll(dobra, "-", ""), "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"u vitičastim zagradama", "{" + dobra + "}", "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"s oznakom urn:uuid", "urn:uuid:" + dobra, "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"razmak na kraju", dobra + " ", "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"znak koji nije heksadekadski", dobra[:35] + "g", "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"inačica 4", dobra[:14] + "4" + dobra[15:], "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"varijanta 7", dobra[:19] + "7" + dobra[20:], "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"varijanta b", dobra[:19] + "b" + dobra[20:], "stavke", "s-1", drugi, kanal7, "prima", "", ""},
		{"varijanta c", dobra[:19] + "c" + dobra[20:], "stavke", "s-1", drugi, kanal7, "oblik-oznake", "", ""},
		{"znak | u autoru", dobra, "stavke", "s-1", "racunalo|b", kanal7, "oblik-autora", "", ""},
		{"znak | u kanalu", dobra, "stavke", "s-1", drugi, "primjer|7", "oblik-autora", "", ""},
		{"kriva oznaka i znak | u autoru", "x", "stavke", "s-1", "racunalo|b", kanal7, "oblik-oznake", "", ""},
		{"znak | u oznaci zapisa", dobra, "stavke", "s|1", drugi, kanal7, "prima", "", ""},
		{"točno pet minuta unaprijed", oznakaNa(sada.Add(rub), 1), "stavke", "s-1", drugi, kanal7, "prima", "", ""},
		{"pet minuta i milisekunda unaprijed", oznakaNa(sada.Add(rub+time.Millisecond), 1), "stavke", "s-1", drugi, kanal7, "iz-buducnosti", "", ""},
		{"vlastita, sada", oznakaNa(sada, 1), "stavke", "s-1", ovaj, kanal7, "prima", "", ""},
		{"vlastita, milisekundu unaprijed", oznakaNa(sada.Add(time.Millisecond), 1), "stavke", "s-1", ovaj, kanal7, "vlastita-unaprijed", "", ""},
		{"vlastita, sat unaprijed", oznakaNa(sada.Add(time.Hour), 1), "stavke", "s-1", ovaj, kanal7, "vlastita-unaprijed", "", ""},
		{"ime kao vlastito, drugo veliko slovo", oznakaNa(sada.Add(time.Minute), 1), "stavke", "s-1", "Racunalo-a", kanal7, "prima", "", ""},
	}
	for _, r := range []struct{ opis, nastala, autor, ishod string }{
		{"nastala u godini 9999 u svojoj zoni, 10000 u UTC-u", "9999-12-31T23:30:00-05:00", drugi, "vrijeme-izvan"},
		{"nastala zadnje sekunde godine 9999 u UTC-u", "9999-12-31T23:59:59Z", drugi, "prima"},
		{"nastala u godini 1 u svojoj zoni, 0 u UTC-u", "0001-01-01T00:10:00+05:00", drugi, "vrijeme-izvan"},
		{"nastala u godini 0", "0000-06-01T00:00:00Z", drugi, "vrijeme-izvan"},
		{"nastala prve sekunde godine 1 u UTC-u", "0001-01-01T00:00:00Z", drugi, "prima"},
		{"nastala prve sekunde godine 10000 u UTC-u", "9999-12-31T19:00:00-05:00", drugi, "vrijeme-izvan"},
		{"nastala zadnje sekunde godine 0 u UTC-u", "0000-12-31T23:59:59Z", drugi, "vrijeme-izvan"},
		{"znak | u autoru i nastala izvan godina", "0000-06-01T00:00:00Z", "racunalo|b", "oblik-autora"},
	} {
		redovi = append(redovi, vektorProvjere{Opis: r.opis, Oznaka: dobra, Entity: "stavke", EntityID: "s-1", NodeID: r.autor, Channel: kanal7, Ishod: r.ishod, Nastala: r.nastala})
	}
	redovi = append(redovi, vektorProvjere{"vlastita, unaprijed i nastala izvan godina", oznakaNa(sada.Add(time.Hour), 1), "stavke", "s-1", ovaj, kanal7, "vlastita-unaprijed", "0000-06-01T00:00:00Z", ""},
		vektorProvjere{"iz budućnosti i nastala izvan godina", oznakaNa(sada.Add(time.Hour), 1), "stavke", "s-1", drugi, kanal7, "iz-buducnosti", "0000-06-01T00:00:00Z", ""})
	// vrijeme u zapisu gleda se zadnje: svaki drugi razlog ide ispred njega
	ledger.PostaviVrijemeZapisa(vrstaSVremenom, func(v ledger.Version) time.Time {
		var z struct{ Kad time.Time }
		_ = json.Unmarshal(v.Payload, &z)
		return z.Kad
	})
	defer ledger.PostaviVrijemeZapisa(vrstaSVremenom, nil)
	daleko := `{"kad":"2125-01-01T00:00:00Z"}`
	redovi = append(redovi,
		vektorProvjere{"vlastita, sat unatrag", oznakaNa(sada.Add(-time.Hour), 1), "stavke", "s-1", ovaj, kanal7, "prima", "", ""},
		vektorProvjere{"najkasnije vrijeme koje stane u oznaku", "ffffffff-ffff-7000-8000-000000000001", "stavke", "s-1", drugi, kanal7, "iz-buducnosti", "", ""},
		vektorProvjere{"zapis točno pet minuta ispred oznake", dobra, vrstaSVremenom, "s-1", drugi, kanal7, "prima", "", `{"kad":"` + sada.Add(rub).Format(time.RFC3339Nano) + `"}`},
		vektorProvjere{"zapis daleko ispred oznake", dobra, vrstaSVremenom, "s-1", drugi, kanal7, "zapis-ispred", "", daleko},
		vektorProvjere{"zapis daleko ispred oznake, vrsta bez zadanog vremena", dobra, "stavke", "s-1", drugi, kanal7, "prima", "", daleko},
		vektorProvjere{"vlastita, zapis daleko ispred oznake", dobra, vrstaSVremenom, "s-1", ovaj, kanal7, "zapis-ispred", "", daleko},
		vektorProvjere{"bez oznake zapisa i zapis daleko ispred oznake", dobra, vrstaSVremenom, "", drugi, kanal7, "bez-oznake", "", daleko},
		vektorProvjere{"kriva oznaka i zapis daleko ispred oznake", strings.ToUpper(oznakaU(0, 0xabc)), vrstaSVremenom, "s-1", drugi, kanal7, "oblik-oznake", "", daleko},
		vektorProvjere{"znak | u kanalu i zapis daleko ispred oznake", dobra, vrstaSVremenom, "s-1", drugi, "primjer|7", "oblik-autora", "", daleko},
		vektorProvjere{"vlastita, unaprijed i zapis daleko ispred oznake", oznakaNa(sada.Add(time.Hour), 1), vrstaSVremenom, "s-1", ovaj, kanal7, "vlastita-unaprijed", "", daleko},
		vektorProvjere{"iz budućnosti i zapis daleko ispred oznake", oznakaNa(sada.Add(time.Hour), 1), vrstaSVremenom, "s-1", drugi, kanal7, "iz-buducnosti", "", daleko},
		vektorProvjere{"nastala izvan godina i zapis daleko ispred oznake", dobra, vrstaSVremenom, "s-1", drugi, kanal7, "vrijeme-izvan", "0000-06-01T00:00:00Z", daleko})
	for i, r := range redovi {
		v := ledger.Version{VersionID: r.Oznaka, Entity: r.Entity, EntityID: r.EntityID, NodeID: r.NodeID, Channel: r.Channel, Payload: json.RawMessage(r.Sadrzaj)}
		if r.Nastala != "" {
			var err error
			if v.CreatedAt, err = time.Parse(time.RFC3339, r.Nastala); err != nil {
				t.Fatal(err)
			}
		}
		ishod := ishodProvjere(t, ledger.ProvjeriPrimljenu(v, ovajCvor, sada))
		if ishod != r.Ishod {
			t.Fatalf("provjera „%s”: ishod %s, želim %s", r.Opis, ishod, r.Ishod)
		}
		redovi[i].Ishod = ishod
	}
	return redovi
}

func delteVektora(t *testing.T, rec *ledger.Recorder) []vektorDelte {
	t.Helper()
	ctx := context.Background()
	mb := najviseBajtovaDelte
	delte := []vektorDelte{
		{Opis: "druga strana nema ništa i želi sve", Najvise: 5000, OgradaBajtova: mb},
		{Opis: "druga strana ima dio", Najvise: 5000, OgradaBajtova: mb, Granica: map[string]string{
			"racunalo-a":           oznakaU(0, 1),             // ima samo prvu
			"racunalo-a|" + kanal7: oznakaU(6*time.Second, 7), // ima sve
			"racunalo-a1":          oznakaU(time.Hour, 1),     // ima i više nego ovo računalo
			"racunalo-nepoznato":   oznakaU(0, 1),
			"racunalo-b|" + kanal8: oznakaU(time.Hour, 1),
		}},
		{Opis: "druga strana želi samo zajednički kanal", Najvise: 5000, OgradaBajtova: mb, Kanali: []string{""}},
		{Opis: "druga strana želi jedan kanal, bez zajedničkog", Najvise: 5000, OgradaBajtova: mb, Kanali: []string{kanal7}},
		{Opis: "druga strana ne želi ništa", Najvise: 5000, OgradaBajtova: mb, Kanali: []string{}},
		{Opis: "najviše dvije verzije po ključu; ključ bez ijedne ispravne čita se dalje", Najvise: 2, OgradaBajtova: mb},
		{Opis: "najviše jedna verzija po ključu", Najvise: 1, OgradaBajtova: mb},
		{Opis: "ograda manja od prve verzije: prva ide uvijek", Najvise: 5000, OgradaBajtova: 1},
	}
	// ograda točno na zbroju poslanih do zadane, i bajt ispod njega
	sve, err := rec.Delta(ctx, nil, nil, 5000)
	if err != nil {
		t.Fatal(err)
	}
	poslati, _, _ := ogradiDeltu(sve, mb)
	zbrojDo := func(oznaka string) int {
		zbroj := 0
		for _, v := range poslati {
			b, err := zaSlanje(v)
			if err != nil {
				t.Fatal(err)
			}
			zbroj += len(b) + 1
			if v.VersionID == oznaka {
				return zbroj
			}
		}
		t.Fatalf("verzije %s nema među poslanima", oznaka)
		return 0
	}
	triVerzije := zbrojDo(poslati[2].VersionID)
	// ispred ove je u istom ključu verzija koja nije JSON
	izaNeispravne := zbrojDo(oznakaU(6*time.Second, 7))
	delte = append(delte,
		vektorDelte{Opis: "ograda u koju stanu točno tri verzije", Najvise: 5000, OgradaBajtova: triVerzije},
		vektorDelte{Opis: "ograda bajt manja od triju verzija", Najvise: 5000, OgradaBajtova: triVerzije - 1},
		vektorDelte{Opis: "preskočena verzija se ne broji u ogradu", Najvise: 5000, OgradaBajtova: izaNeispravne},
		vektorDelte{Opis: "ograda bajt manja, a zadnja iza preskočene ne stane", Najvise: 5000, OgradaBajtova: izaNeispravne - 1})
	bezPocetka, err := deltaIzKnjige(ctx, rec, nil, nil, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	const c8 = "racunalo-c|" + kanal8
	for _, p := range []struct{ opis, pocetak string }{
		{"početak usred popisa", "racunalo-b|" + kanal7},
		{"početak kojeg nema među ključevima", "racunalo-a0"},
		{"početak iza svih ključeva daje red od prvog", "z"},
		{"prazan početak je ključ autora bez imena: taj ključ ide na kraj", ""},
		{"početak između praznog ključa i sljedećeg", "A"},
		{"iza racunalo-a ide racunalo-a1", "racunalo-a"},
		{"iza racunalo-a1 ide racunalo-a|primjer/7/2026", "racunalo-a1"},
		{"iza zadnjeg ključa u ASCII-ju ide ključ s č", "racunalo-i"},
		{"početak je zadnji ključ, s č", "računalo-č|" + kanal8},
	} {
		delte = append(delte, vektorDelte{Opis: p.opis, Pocetak: &p.pocetak, Najvise: 5000, OgradaBajtova: mb})
	}
	delte = append(delte,
		vektorDelte{Opis: "početak uz želje i granicu druge strane", Pocetak: new("racunalo-a|" + kanal7), Najvise: 5000, OgradaBajtova: mb,
			Kanali: []string{"", kanal7}, Granica: map[string]string{"racunalo-a": oznakaU(0, 1)}},
		vektorDelte{Opis: "rez usred ključa: sljedeća delta kreće iza tog ključa", Pocetak: new("racunalo-a1"), Najvise: 5000, OgradaBajtova: 300},
		vektorDelte{Opis: "prvi ključ iza početka ima samo neispravne verzije", Pocetak: new(c8), Najvise: 5000, OgradaBajtova: 1},
		vektorDelte{Opis: "ključ pročitan preko neispravnih ide na kraj, a krug kreće iza početka", Pocetak: new("racunalo-b|" + kanal7), Najvise: 2, OgradaBajtova: mb},
		vektorDelte{Opis: "rez iza prve verzije ključa pročitanog preko neispravnih: sljedeća delta kreće iza tog ključa, a ne iza zadnjeg redovnog",
			Najvise: 2, OgradaBajtova: ogradaDo(t, bezPocetka, oznakaU(16*time.Second, 17))})
	for i := range delte {
		izracunajDeltu(t, rec, &delte[i])
	}
	return append(delte, krugDelti(t, rec)...)
}

// ogradaDo je ograda u koju pročitano stane točno do zadane verzije
func ogradaDo(t *testing.T, procitano []ledger.Version, oznaka string) (zbroj int) {
	t.Helper()
	poslano, _, _ := ogradiDeltu(procitano, najviseBajtovaDelte)
	for _, v := range poslano {
		b, err := zaSlanje(v)
		if err != nil {
			t.Fatal(err)
		}
		zbroj += len(b) + 1
		if v.VersionID == oznaka {
			return zbroj
		}
	}
	t.Fatalf("verzije %s nema među poslanima", oznaka)
	return 0
}

// krugDelti su poruke jedna za drugom kad druga strana ništa ne upiše, a u
// poruku stane jedna verzija: svaka kreće gdje je prethodna stala. Krug je
// gotov kad se početak ponovi, a do tada svaki ključ s ispravnom verzijom
// mora doći na red.
func krugDelti(t *testing.T, rec *ledger.Recorder) []vektorDelte {
	t.Helper()
	var krug []vektorDelte
	bilo := map[string]bool{}
	for pocetak := (*string)(nil); pocetak == nil || !bilo[*pocetak]; {
		if pocetak != nil {
			bilo[*pocetak] = true
		}
		d := vektorDelte{Opis: fmt.Sprintf("krug kad druga strana ništa ne upiše, %d. poruka", len(krug)+1), Pocetak: pocetak, Najvise: 5000, OgradaBajtova: 1}
		izracunajDeltu(t, rec, &d)
		krug = append(krug, d)
		if pocetak = d.IduciPocetak; pocetak == nil {
			t.Fatalf("%s: delta nije skraćena", d.Opis)
		}
	}
	sve, err := rec.Delta(context.Background(), nil, nil, 5000)
	if err != nil {
		t.Fatal(err)
	}
	ispravne, _, _ := ogradiDeltu(sve, najviseBajtovaDelte)
	for _, v := range ispravne {
		if k := ledger.FrontierKey(v.NodeID, v.Channel); !bilo[k] {
			t.Fatalf("ključ %q u krugu nije došao na red", k)
		}
	}
	return krug
}

// izracunajDeltu popuni ishod delte za zadani ulaz
func izracunajDeltu(t *testing.T, rec *ledger.Recorder, d *vektorDelte) {
	t.Helper()
	if d.Granica == nil {
		d.Granica = map[string]string{}
	}
	var zeli func(string) bool
	if d.Kanali != nil {
		zeli = func(k string) bool { return slices.Contains(d.Kanali, k) }
	}
	procitano, err := deltaIzKnjige(context.Background(), rec, d.Pocetak, d.Granica, zeli, d.Najvise)
	if err != nil {
		t.Fatal(err)
	}
	poslano, neispravne, skraceno := ogradiDeltu(procitano, d.OgradaBajtova)
	d.Procitano, d.Poslano, d.Neispravne, d.Skraceno = oznakeOd(procitano), oznakeOd(poslano), oznakeOd(neispravne), skraceno
	d.IduciPocetak = pocetciDelte{redovni: d.Pocetak}.iduci(popunaDelte{}, poslano, skraceno).redovni
}

// delteSPopunom su delte drugoj strani koja ima rupe. Redovno joj nedostaju
// tri ključa, a u rupama su dva ključa s po dvije verzije.
func delteSPopunom(t *testing.T, rec *ledger.Recorder, ovajCvor string, granica map[string]string) []vektorPopune {
	t.Helper()
	const a7, a8, c8 = "racunalo-a|" + kanal7, "racunalo-a|" + kanal8, "racunalo-c|" + kanal8
	tudja := maps.Clone(granica)
	for _, k := range []string{"racunalo-a1", a8, "racunalo-f"} {
		delete(tudja, k)
	}
	rupe := map[string]raspon{
		"racunalo-a": {Od: oznakaU(0, 1), Do: oznakaU(2*time.Second, 3)},
		a7:           {Do: oznakaU(4*time.Second, 5)},
	}
	// i autor bez imena u zajedničkom kanalu, čiji je ključ prazan niz
	bezImena := maps.Clone(rupe)
	bezImena[""] = raspon{Do: oznakaU(27*time.Second, 28)}
	// u ovoj su rupi samo verzije koje se ne šalju
	neispravna := map[string]raspon{c8: {Do: oznakaU(15*time.Second, 16)}}
	redovni1, redovni2, redovni3 := oznakaU(8*time.Second, 9), oznakaU(7*time.Second, 8), oznakaU(21*time.Second, 22)
	popuna1, popuna3 := oznakaU(time.Second, 2), oznakaU(3*time.Second, 4)
	var out []vektorPopune
	for _, c := range []struct {
		opis    string
		pocetak vektorPocetaka
		rupe    map[string]raspon
		zadnja  string // zadnja koja stane; prazno: stane sve
	}{
		{"stane sve: popuna ide iza redovnog dijela", vektorPocetaka{}, rupe, ""},
		{"stane sve, a popuna je prva", vektorPocetaka{Redovni: new(a8), Popuna: new("racunalo-a"), PopunaPrva: true}, rupe, ""},
		{"rez u redovnom dijelu: popuna ide prva", vektorPocetaka{}, rupe, redovni1},
		{"rez u redovnom dijelu, a popuna zadrži svoj početak", vektorPocetaka{Popuna: new("racunalo-a")}, rupe, redovni2},
		{"rez u redovnom dijelu, a popune nema", vektorPocetaka{}, nil, redovni2},
		{"rez točno na kraju redovnog dijela: kreće iza zadnjeg ključa, a ne od prvog", vektorPocetaka{}, rupe, redovni3},
		{"rez u popuni iza redovnog dijela: redovni dio kreće od prvog ključa", vektorPocetaka{Redovni: new("racunalo-a1")}, rupe, popuna1},
		{"rez u popuni koja je prva: redovni dio zadrži početak", vektorPocetaka{Redovni: new("racunalo-a1"), PopunaPrva: true}, rupe, popuna1},
		{"rez u popuni koja je prva i kreće iza svojeg ključa", vektorPocetaka{Popuna: new("racunalo-a"), PopunaPrva: true}, rupe, popuna3},
		{"rez točno na kraju popune koja je prva", vektorPocetaka{Popuna: new(a7), PopunaPrva: true}, rupe, oznakaU(4*time.Second, 5)},
		{"rez u redovnom dijelu iza popune: popuna kreće od prvog ključa", vektorPocetaka{Redovni: new("racunalo-a1"), Popuna: new(a7), PopunaPrva: true}, rupe, redovni2},
		{"rez u popuni iza autora bez imena: početak popune je prazan niz", vektorPocetaka{PopunaPrva: true}, bezImena, oznakaU(27*time.Second, 28)},
		{"popuna kreće iza praznog niza: autor bez imena ide na njezin kraj", vektorPocetaka{Popuna: new(""), PopunaPrva: true}, bezImena, popuna3},
		{"popuna je trebala biti prva, a više je nema", vektorPocetaka{Popuna: new("racunalo-a"), PopunaPrva: true}, nil, redovni1},
		{"popuna ima samo neispravne verzije: ipak ide prva", vektorPocetaka{}, neispravna, redovni1},
		{"popuna koja je prva ima samo neispravne verzije: opet kreće od prvog ključa", vektorPocetaka{Popuna: new("racunalo-a"), PopunaPrva: true}, neispravna, redovni1},
	} {
		d := vektorPopune{Opis: c.opis, Pocetak: c.pocetak, Granica: tudja, Trazi: c.rupe}
		procitano, _ := deltaPopune(t, rec, ovajCvor, granica, d)
		d.OgradaBajtova = najviseBajtovaDelte
		if c.zadnja != "" {
			d.OgradaBajtova = ogradaDo(t, procitano, c.zadnja)
		}
		izracunajPopunu(t, rec, ovajCvor, granica, &d)
		if c.zadnja != "" && d.Poslano[len(d.Poslano)-1] != c.zadnja {
			t.Fatalf("%s: zadnja poslana je %s", c.opis, d.Poslano[len(d.Poslano)-1])
		}
		out = append(out, d)
	}
	return append(out, krugPopune(t, rec, ovajCvor, granica, vektorPopune{Granica: tudja, Trazi: rupe, OgradaBajtova: 1})...)
}

// krugPopune su poruke jedna za drugom kad druga strana ništa ne upiše, a u
// poruku stane jedna verzija. Krug je gotov kad se počeci ponove, a do tada
// svaki ključ, i redovni i u rupi, mora doći na red.
func krugPopune(t *testing.T, rec *ledger.Recorder, ovajCvor string, granica map[string]string, prva vektorPopune) []vektorPopune {
	t.Helper()
	var krug []vektorPopune
	bilo, poslano := map[string]bool{}, map[string]bool{}
	for d := prva; !bilo[opisPocetaka(d.Pocetak.pocetci())]; d.Pocetak = d.IduciPocetak {
		bilo[opisPocetaka(d.Pocetak.pocetci())] = true
		d.Opis = fmt.Sprintf("krug kad druga strana ništa ne upiše, %d. poruka", len(krug)+1)
		izracunajPopunu(t, rec, ovajCvor, granica, &d)
		krug = append(krug, d)
		poslano[d.Poslano[0]] = true
	}
	for _, v := range []string{oznakaU(8*time.Second, 9), oznakaU(7*time.Second, 8), oznakaU(21*time.Second, 22), oznakaU(time.Second, 2), oznakaU(3*time.Second, 4)} {
		if !poslano[v] {
			t.Fatalf("verzija %s u krugu nije došla na red", v)
		}
	}
	return krug
}

// deltaPopune složi deltu kao u razgovoru, na računalu koje jamči za sve
// što ima
func deltaPopune(t *testing.T, rec *ledger.Recorder, ovajCvor string, granica map[string]string, d vektorPopune) ([]ledger.Version, popunaDelte) {
	t.Helper()
	r := &razgovorSCvorom{s: &Service{rec: rec}, pocetak: d.Pocetak.pocetci(), njihovaTrazenja: d.Trazi}
	r.moja.Frontier, r.rupe = granica, pocetakRupa{ja: ovajCvor, poznato: true}
	procitano, err := r.deltaSPopunom(context.Background(), frontierMsg{Frontier: d.Granica})
	if err != nil {
		t.Fatal(err)
	}
	return procitano, r.popunjavam
}

// izracunajPopunu popuni ishod delte s popunom za zadani ulaz
func izracunajPopunu(t *testing.T, rec *ledger.Recorder, ovajCvor string, granica map[string]string, d *vektorPopune) {
	t.Helper()
	if d.Trazi == nil {
		d.Trazi = map[string]raspon{}
	}
	procitano, plan := deltaPopune(t, rec, ovajCvor, granica, *d)
	poslano, neispravne, skraceno := ogradiDeltu(procitano, d.OgradaBajtova)
	d.Procitano, d.Poslano, d.Neispravne, d.Skraceno = oznakeOd(procitano), oznakeOd(poslano), oznakeOd(neispravne), skraceno
	p := d.Pocetak.pocetci().iduci(plan, poslano, skraceno)
	d.IduciPocetak = vektorPocetaka{Redovni: p.redovni, Popuna: p.popuna, PopunaPrva: p.popunaPrva}
}

func slanjeVektora(t *testing.T, rec *ledger.Recorder) []vektorSlanja {
	t.Helper()
	redovi := []vektorSlanja{
		{Opis: "obična, zajednički kanal", Oznaka: oznakaU(0, 1)},
		{Opis: "brisanje s prethodnicom", Oznaka: oznakaU(2*time.Second, 3)},
		{Opis: "sadržaj s razmacima i posebnim znakovima, vrijeme iz druge zone", Oznaka: oznakaU(4*time.Second, 5)},
		{Opis: "sadržaj koji nije JSON", Oznaka: oznakaU(5*time.Second, 6)},
		{Opis: "prazan sadržaj", Oznaka: oznakaU(15*time.Second, 16)},
		{Opis: "bez sheme", Oznaka: oznakaU(8*time.Second, 9)},
		{Opis: "s potpisom", Oznaka: oznakaU(9*time.Second, 10)},
	}
	for i, r := range redovi {
		vv, err := rec.Verzije(context.Background(), []string{r.Oznaka})
		if err != nil || len(vv) != 1 {
			t.Fatalf("%s: %d verzija, %v", r.Opis, len(vv), err)
		}
		if b, err := zaSlanje(vv[0]); err == nil {
			redovi[i].Zica = string(b)
		}
	}
	return redovi
}

func primanjeVektora(t *testing.T, k *vektoriKnjige) {
	t.Helper()
	ctx := context.Background()
	p := &k.Primanje
	p.Pocetak = []redakKnjige{redak(0, 1, "racunalo-a", "", "s-1", `{"naziv":"prva"}`)}
	ista := p.Pocetak[0]
	ista.Payload = `{"naziv":"drukčija pod istom oznakom"}`
	zona := redak(1, 2, "racunalo-b", kanal7, "s-2", `{ "n" : 1.0 }`)
	zona.CreatedAt = "2025-10-09T10:53:21.120+02:00"
	brisanje := redak(2, 3, "racunalo-b", kanal7, "s-2", `{ "n" : 1.0 }`)
	brisanje.Archived, brisanje.Supersedes = true, zona.VersionID
	brisanje.Potpis, brisanje.KljucAutora = "UA==", "Sw=="
	brisanje.CreatedAt = "2025-10-09T08:53:22.123456789Z"
	bezSheme := redak(3, 4, "racunalo-b", "", "s-3", `{}`)
	bezSheme.SchemaVersion = 0
	kriva := redak(4, 5, "racunalo-b", "", "s-4", `{}`)
	kriva.VersionID = "x"
	autor := redak(5, 6, "racunalo|b", "", "s-5", `{}`)
	// bez vremena nastanka: na žici je to godina 1
	bezVremena := redak(6, 7, "racunalo-b", "", "s-6", `{}`)
	bezVremena.CreatedAt = "0001-01-01T00:00:00Z"
	nule := redak(7, 8, "racunalo-b", "", "s-7", `{}`)
	nule.CreatedAt = "2025-10-09T08:53:27.100000Z"
	p.Paket = []redakKnjige{brisanje, zona, zona, ista, kriva, autor, bezSheme, bezVremena, nule}

	db := bazaVektora(t)
	rec := ledger.New(db, k.Ulaz.OvajCvor)
	primi := func(retci []redakKnjige) int {
		var verzije []ledger.Version
		for _, r := range retci {
			verzije = append(verzije, r.verzija(t))
		}
		n, err := rec.Apply(ctx, verzije)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	primi(p.Pocetak)
	p.Upisano = primi(p.Paket)
	if n := primi(p.Paket); n != 0 {
		t.Fatalf("isti paket drugi put upisao %d verzija", n)
	}
	// || '' daje tekst kako je zapisan; upravljački program bi ga inače
	// sam pretvorio u vrijeme
	rows, err := db.Query(`SELECT version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at || '',
		schema_version, channel, potpis, kljuc_autora, typeof(created_at) FROM record_versions ORDER BY version_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r redakBaze
		if err := rows.Scan(&r.VersionID, &r.Entity, &r.EntityID, &r.NodeID, &r.Supersedes, &r.Archived, &r.Payload,
			&r.CreatedAt, &r.SchemaVersion, &r.Channel, &r.Potpis, &r.KljucAutora, &r.Vrsta); err != nil {
			t.Fatal(err)
		}
		p.Baza = append(p.Baza, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// vlastitaVektora zapiše vlastite verzije dok sat računala pokazuje zadana
// vremena; sat je probni (synctest), pa knjiga čita time.Now kao i inače
func vlastitaVektora(t *testing.T, k *vektoriKnjige) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		db := bazaVektora(t)
		rec := ledger.New(db, k.Ulaz.OvajCvor)
		// vrijeme primanja ima samo potpisana vlastita verzija
		rec.PostaviPotpisnika(func(ledger.Version) (string, string, error) { return "UA==", "Sw==", nil })
		for _, iza := range []time.Duration{0, 1100 * time.Millisecond, 2*time.Second + 123456789, 3*time.Second + 50*time.Microsecond} {
			sat := vrijemeVektora.Add(iza)
			time.Sleep(time.Until(sat))
			id, err := rec.Record(context.Background(), db, "stavke", "s-1", map[string]int{"n": 1})
			if err != nil {
				t.Fatal(err)
			}
			v := vektorVlastite{Sat: sat.Format(time.RFC3339Nano)}
			if err := db.QueryRow(`SELECT created_at || '', primljeno || '' FROM record_versions WHERE version_id = ?`, id).Scan(&v.CreatedAt, &v.Primljeno); err != nil {
				t.Fatal(err)
			}
			if v.CreatedAt != v.Primljeno || v.CreatedAt != sat.String() {
				t.Fatalf("vlastita verzija u %s: created_at %q, primljeno %q", v.Sat, v.CreatedAt, v.Primljeno)
			}
			k.Vrijeme.Vlastita = append(k.Vrijeme.Vlastita, v)
		}
	})
}

// citanjeVektora pročita kroz knjigu verziju kojoj u created_at stoji
// zadani tekst
func citanjeVektora(t *testing.T, k *vektoriKnjige) {
	t.Helper()
	k.Vrijeme.Citanje = []vektorCitanja{
		{Opis: "kako piše Go", Tekst: "2025-10-09 08:53:21.12 +0000 UTC"},
		{Opis: "kako piše Go, bez dijela sekunde", Tekst: "2025-10-09 08:53:21 +0000 UTC"},
		{Opis: "kako piše Go, bez vremena nastanka", Tekst: "0001-01-01 00:00:00 +0000 UTC"},
		{Opis: "RFC 3339", Tekst: "2025-10-09T08:53:21.12Z"},
		{Opis: "RFC 3339 iz druge zone", Tekst: "2025-10-09T10:53:21+02:00"},
		{Opis: "SQLite CURRENT_TIMESTAMP", Tekst: "2025-10-09 08:53:21"},
		{Opis: "SQLite s dijelom sekunde", Tekst: "2025-10-09 08:53:21.120"},
		{Opis: "nije vrijeme", Tekst: "jučer"},
		{Opis: "prazan tekst", Tekst: ""},
	}
	for i := range k.Vrijeme.Citanje {
		c := &k.Vrijeme.Citanje[i]
		r := redak(0, 1, "racunalo-a", "", "s-1", `{}`)
		db := bazaVektora(t)
		if _, err := db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, r.VersionID, r.Entity, r.EntityID, r.NodeID, r.Payload, c.Tekst); err != nil {
			t.Fatal(err)
		}
		vv, err := ledger.New(db, k.Ulaz.OvajCvor).Verzije(context.Background(), []string{r.VersionID})
		if c.Greska = err != nil; c.Greska {
			continue
		}
		if len(vv) != 1 {
			t.Fatalf("čitanje „%s”: %d verzija", c.Opis, len(vv))
		}
		c.Vrijeme = vv[0].CreatedAt.UTC().Format(time.RFC3339Nano)
	}
}

func sazimanjeVektora(t *testing.T, k *vektoriKnjige) {
	t.Helper()
	ctx := context.Background()
	rok := func(sekundi float64) string {
		return vrijemeVektora.Add(time.Duration(sekundi * float64(time.Second))).Format(time.RFC3339Nano)
	}
	s := &k.Sazimanje
	s.Knjiga = knjigaZaSazimanje()
	s.Primjeri = []vektorSazimanja{
		{Opis: "rok prije svih verzija", Rok: rok(0)},
		{Opis: "rok iza svih verzija", Rok: rok(3600)},
		{Opis: "verzija nastala točno u trenutku roka ostaje", Rok: rok(3)},
		{Opis: "rok pola sekunde iza verzije", Rok: rok(3.5)},
		{Opis: "zapis koji se čuva cijeli", Rok: rok(3600), Cuvaj: []string{"s-1"}},
		{Opis: "zadnja živa i zadnja arhivirana verzija svake vrijednosti polja kod", Rok: rok(3600),
			Zadrzi: []vektorZadrzi{{"stavke", "$.kod"}}},
		{Opis: "zadnja živa i zadnja arhivirana verzija svakog zapisanog sadržaja, u svakom kanalu", Rok: rok(3600),
			Zadrzi: []vektorZadrzi{{"stavke", "$"}}},
		{Opis: "pravilo za drugu vrstu zapisa ne čuva ništa", Rok: rok(3600),
			Zadrzi: []vektorZadrzi{{"drugo", "$.kod"}}},
		{Opis: "pravilo bez puta čuva sve verzije te vrste", Rok: rok(3600),
			Zadrzi: []vektorZadrzi{{"stavke", ""}}},
		{Opis: "pravilo bez puta za drugu vrstu zapisa ne čuva ništa", Rok: rok(3600),
			Zadrzi: []vektorZadrzi{{"drugo", ""}}},
		{Opis: "nestao ispravak nakon pregleda", Rok: rok(3600), Pregledano: []string{oznakaU(24*time.Second, 27)}},
	}
	for i := range s.Primjeri {
		p := &s.Primjeri[i]
		kad, err := time.Parse(time.RFC3339Nano, p.Rok)
		if err != nil {
			t.Fatal(err)
		}
		rec := knjigaOd(t, k.Ulaz.OvajCvor, s.Knjiga)
		prije, err := rec.Frontier(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var zadrzi []ledger.ZadrziPo
		for _, z := range p.Zadrzi {
			zadrzi = append(zadrzi, ledger.ZadrziPo{Entity: z.Entity, Kljuc: z.Put})
		}
		for _, id := range p.Pregledano {
			if err := rec.OznaciPregledanim(ctx, id, "Ana Anić"); err != nil {
				t.Fatal(err)
			}
		}
		n, err := rec.CompactOsim(ctx, kad, p.Cuvaj, zadrzi...)
		if err != nil {
			t.Fatal(err)
		}
		poslije, err := rec.Frontier(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(prije) != fmt.Sprint(poslije) {
			t.Fatalf("sažimanje „%s” pomaknulo je granicu: %v pa %v", p.Opis, prije, poslije)
		}
		ostale, err := rec.Since(ctx, "", 1000)
		if err != nil {
			t.Fatal(err)
		}
		ostaje := oznakeOd(ostale)
		p.Obrisano = []string{}
		for _, r := range s.Knjiga {
			if !slices.Contains(ostaje, r.VersionID) {
				p.Obrisano = append(p.Obrisano, r.VersionID)
			}
		}
		if int(n) != len(p.Obrisano) {
			t.Fatalf("sažimanje „%s”: javlja %d obrisanih, a nema ih %d", p.Opis, n, len(p.Obrisano))
		}
	}
}

// shemaVektora čita oblik tablice iz baze, a ne iz teksta ledger.Schema:
// druga izvedba smije shemu napisati drukčije, ali tablica mora biti ista
func shemaVektora(t *testing.T, k *vektoriKnjige) {
	t.Helper()
	db := bazaVektora(t)
	s := &k.Shema
	s.Tablica = "record_versions"
	redovi := func(upit string, svaki func(rows *sql.Rows) error, args ...any) {
		rows, err := db.Query(upit, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := svaki(rows); err != nil {
				t.Fatal(err)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	redovi(`SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid`, func(rows *sql.Rows) error {
		var st vektorStupca
		err := rows.Scan(&st.Ime, &st.Vrsta, &st.Obvezan, &st.Zadano, &st.Kljuc)
		s.Stupci = append(s.Stupci, st)
		return err
	}, s.Tablica)
	redovi(`SELECT l.name, l."unique", m.sql FROM pragma_index_list(?) l JOIN sqlite_master m ON m.name = l.name
		WHERE l.origin = 'c' ORDER BY l.name`, func(rows *sql.Rows) error {
		var ix vektorIndeksa
		var tekst string
		err := rows.Scan(&ix.Ime, &ix.Jedinst, &tekst)
		_, ix.Uvjet, _ = strings.Cut(tekst, " WHERE ")
		s.Indeksi = append(s.Indeksi, ix)
		return err
	}, s.Tablica)
	for i := range s.Indeksi {
		redovi(`SELECT name FROM pragma_index_info(?) ORDER BY seqno`, func(rows *sql.Rows) error {
			var ime string
			err := rows.Scan(&ime)
			s.Indeksi[i].Stupci = append(s.Indeksi[i].Stupci, ime)
			return err
		}, s.Indeksi[i].Ime)
	}
}

func izradiVektoreKnjige(t *testing.T) []byte {
	t.Helper()
	ctx := context.Background()
	var k vektoriKnjige
	k.Ulaz.OvajCvor = "racunalo-a"
	k.Ulaz.Sada = vrijemeVektora.Format(time.RFC3339Nano)
	k.Ulaz.Vrsta, k.Ulaz.Polje = vrstaSVremenom, "kad"
	shemaVektora(t, &k)
	for _, x := range []vektorKljuca{
		{"racunalo-a", "", ""}, {"racunalo-a", kanal7, ""}, {"", "", ""}, {"", kanal7, ""},
	} {
		x.Kljuc = ledger.FrontierKey(x.Autor, x.Kanal)
		if a, kanal := ledger.SplitFrontierKey(x.Kljuc); a != x.Autor || kanal != x.Kanal {
			t.Fatalf("ključ %q rastavlja se na %q i %q", x.Kljuc, a, kanal)
		}
		k.KljucGranice = append(k.KljucGranice, x)
	}
	k.ProvjeraPrimljene = provjereVektora(t, k.Ulaz.OvajCvor, vrijemeVektora)
	k.Knjiga = knjigaVektora()
	rec := knjigaOd(t, k.Ulaz.OvajCvor, k.Knjiga)
	var err error
	if k.Granica, err = rec.Frontier(ctx); err != nil {
		t.Fatal(err)
	}
	k.Delte = delteVektora(t, rec)
	k.DelteSPopunom = delteSPopunom(t, rec, k.Ulaz.OvajCvor, k.Granica)
	k.OblikZaSlanje = slanjeVektora(t, rec)
	primanjeVektora(t, &k)
	vlastitaVektora(t, &k)
	citanjeVektora(t, &k)
	sazimanjeVektora(t, &k)

	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(k); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestVektoriKnjige(t *testing.T) {
	prvi := izradiVektoreKnjige(t)
	if drugi := izradiVektoreKnjige(t); !bytes.Equal(prvi, drugi) {
		t.Fatal("vektori knjige se ne izrađuju ponovljivo")
	}
	if os.Getenv("SYNCNET_VEKTORI_PISI") == "1" {
		if err := os.WriteFile(datotekaVektoraKnjige, prvi, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	zapisano, err := os.ReadFile(datotekaVektoraKnjige)
	if err != nil {
		t.Fatalf("zapisa vektora nema (%v); prvi put ga zapiši uz SYNCNET_VEKTORI_PISI=1", err)
	}
	if !bytes.Equal(prvi, zapisano) {
		t.Fatalf("vektori knjige više nisu isti kao u %s: promijenilo se što knjiga prima, šalje, čuva ili zapisuje", datotekaVektoraKnjige)
	}
}
