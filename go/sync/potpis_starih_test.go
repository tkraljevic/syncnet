package sync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// zapisKorisnika upiše zapis users i vrati njegovu verziju iz knjige
func zapisKorisnika(t *testing.T, s *Service, id string) ledger.Version {
	t.Helper()
	if _, err := s.rec.Record(ctxRub, s.db, "users", id, map[string]string{"id": id, "ime": "Ime Prezime"}); err != nil {
		t.Fatal(err)
	}
	v, err := s.rec.Latest(ctxRub, "users", id)
	if err != nil {
		t.Fatal(err)
	}
	return *v
}

// pratiDnevnik do kraja testa hvata dnevnik programa
func pratiDnevnik(t *testing.T) *bytes.Buffer {
	t.Helper()
	var dnevnik bytes.Buffer
	stari := log.Writer()
	log.SetOutput(&dnevnik)
	t.Cleanup(func() { log.SetOutput(stari) })
	return &dnevnik
}

// novoRacunalo je računalo koje prava i mrežu prima strogo i već zna da
// autor potpisuje: ima njegovu potpisanu verziju iz drugog kanala, pa
// granica autora za zajednički kanal ostaje prazna
func novoRacunalo(t *testing.T, c, autor *Service, potpisana ledger.Version) {
	t.Helper()
	c.SetWantsAll(true)
	c.PostaviStrogePotpise("users")
	if n, err := c.primijeniPodBravom(ctxRub, []ledger.Version{potpisana}, nil); err != nil || n != 1 {
		t.Fatalf("potpisana verzija autora: %d, %v", n, err)
	}
	if !c.novaProvjeraPotpisa(ctxRub, nil, true).autorPotpisuje(autor.node.ID) {
		t.Fatal("novo računalo ne zna da autor potpisuje")
	}
}

// Zapis prava upisan bez potpisa (pa i bez vremena primanja) novo
// računalo razmjenom ne prima, jer autor već potpisuje. Kad ga autor naknadno
// potpiše (PotpisiVlastiteStare), isti zapis stigne potpisan i uđe u knjigu, a
// potpis te stare verzije zapiše se u dnevnik. Računalo koje je zapis već
// imalo bez potpisa dobije potpis dopunom, a zapis se ne mijenja.
func TestStariZapisPravaStizePotpisan(t *testing.T) {
	cv := clanoviMreze(t, false, "cvor-a", "laptop-a", "novi-laptop", "laptop-b")
	a, staro, kontrola, novi := cv[0], cv[1], cv[2], cv[3]
	a.SetWantsAll(true)
	a.PostaviStrogePotpise("users")
	staro.SetWantsAll(true)

	stari := zapisKorisnika(t, a, "u-staro")
	razgovaraj(t, staro, a) // računalo koje je zapis primilo dok nije bio potpisan
	if v := procitaniRedak(t, staro, stari.VersionID); v == nil || v.Potpis != "" {
		t.Fatalf("stari zapis kod računala koje ne traži potpis: %+v", v)
	}

	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	upisiOcitanja(t, a, "ocitanja/16/2026", "o1")
	ocitanje, err := a.rec.Latest(ctxRub, "probni", "o1")
	if err != nil {
		t.Fatal(err)
	}
	novi1 := zapisKorisnika(t, a, "u-novo")
	vrijediPotpis(t, a, Protocol, novi1)

	// kontrola: bez naknadnog potpisa stari zapis ne uđe
	novoRacunalo(t, kontrola, a, *ocitanje)
	razgovaraj(t, kontrola, a)
	if procitaniRedak(t, kontrola, novi1.VersionID) == nil {
		t.Fatal("noviji potpisani zapis nije stigao")
	}
	if procitaniRedak(t, kontrola, stari.VersionID) != nil {
		t.Fatal("nepotpisan stari zapis ušao je kod novog računala; kontrola ne vrijedi")
	}

	dnevnik := pratiDnevnik(t)
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 1 {
		t.Fatalf("naknadni potpis: %d, %v", n, err)
	}
	if !strings.Contains(dnevnik.String(), `"users"/"u-staro", verzija "`+stari.VersionID+`"`) {
		t.Errorf("potpis stare verzije nije u dnevniku: %q", dnevnik.String())
	}
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 0 {
		t.Errorf("drugi poziv: %d, %v", n, err)
	}
	potpisan, err := a.rec.Verzije(ctxRub, []string{stari.VersionID})
	if err != nil || len(potpisan) != 1 {
		t.Fatal(err)
	}
	vrijediPotpis(t, a, Protocol, potpisan[0])

	novoRacunalo(t, novi, a, *ocitanje)
	razgovaraj(t, novi, a)
	if v, err := novi.rec.Verzije(ctxRub, []string{stari.VersionID}); err != nil || len(v) != 1 {
		t.Fatalf("potpisan stari zapis nije ušao kod novog računala: %v, %v", v, err)
	} else {
		vrijediPotpis(t, a, Protocol, v[0])
	}

	// računalo s nepotpisanom kopijom: ista verzija stigne potpisana
	if n, err := staro.primijeniPodBravom(ctxRub, potpisan, nil); err != nil || n != 0 {
		t.Fatalf("ponovno primanje: %d, %v", n, err)
	}
	v, err := staro.rec.Verzije(ctxRub, []string{stari.VersionID})
	if err != nil || len(v) != 1 {
		t.Fatal(err)
	}
	vrijediPotpis(t, a, Protocol, v[0])
	if string(v[0].Payload) != string(stari.Payload) {
		t.Errorf("dopuna je promijenila zapis: %s, a bilo je %s", v[0].Payload, stari.Payload)
	}
}

// Verzija upisana bez potpisa ostaje bez njega kad pod imenom ovog računala
// postoji članstvo s drugim ključem i valjanim potpisom ključa mreže: ne
// zna se koji ju je ključ napisao. Koliko ih je ostalo, piše u dnevniku.
// Članstvo bez valjanog potpisa ne sprječava naknadni potpis.
func TestStariZapisUzDrugiKljucOstaje(t *testing.T) {
	osnivac := rubnaMreza(t, "osnivac-mreze")
	a := rubniCvor(t, "cvor-a")
	primiIzravno(t, osnivac, a)
	a.PostaviStrogePotpise("users")
	drugiKljuc, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// potpisi naknadno potpiše jedan zapis upisan bez potpisnika i vrati
	// njegovu verziju iz knjige
	potpisi := func(id string, ocekivano int) *ledger.Version {
		t.Helper()
		a.rec.PostaviPotpisnika(nil)
		v := zapisKorisnika(t, a, id)
		a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
		if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != ocekivano {
			t.Fatalf("%s: potpisano %d, %v", id, n, err)
		}
		return procitaniRedak(t, a, v.VersionID)
	}

	// bez valjanog potpisa: pravo članstvo drugog računala s imenom a
	lazno, err := osnivac.izdajClanstvo(ctxRub, "laptop-a", drugiKljuc)
	if err != nil {
		t.Fatal(err)
	}
	lazno.DeviceID = a.node.ID
	if _, err := a.rec.Record(ctxRub, a.db, EntityMemberships, "lazno", lazno); err != nil {
		t.Fatal(err)
	}
	if v := potpisi("u-uz-lazno", 1); v == nil || v.Potpis == "" {
		t.Errorf("članstvo bez valjanog potpisa spriječilo je naknadni potpis: %+v", v)
	}

	// valjano: ime a s drugim ključem, npr. prije ponovne instalacije
	pravo, err := osnivac.izdajClanstvo(ctxRub, a.node.ID, drugiKljuc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.rec.Record(ctxRub, a.db, EntityMemberships, "staro-clanstvo", pravo); err != nil {
		t.Fatal(err)
	}
	dnevnik := pratiDnevnik(t)
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 0 || strings.Contains(dnevnik.String(), "nemaju potpis") {
		t.Errorf("bez nepotpisanih: %d, %v, dnevnik %q", n, err, dnevnik.String())
	}
	if v := potpisi("u-uz-pravo", 0); v == nil || v.Potpis != "" {
		t.Errorf("verzija potpisana uz drugi ključ pod istim imenom: %+v", v)
	}
	if n := strings.Count(dnevnik.String(), "koji nemaju potpis: 1. Program ih ne potpisuje sam"); n != 1 {
		t.Errorf("broj nepotpisanih u dnevniku %d puta: %q", n, dnevnik.String())
	}

	// i provjera drugog ključa čeka bravu upisa
	if err := a.uzmiBravu(ctxRub); err != nil {
		t.Fatal(err)
	}
	defer a.pustiBravu()
	ctx, cancel := context.WithTimeout(ctxRub, 20*time.Millisecond)
	defer cancel()
	if _, err := a.PotpisiVlastiteStare(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("bez brave: %v", err)
	}
}

// Vlastita verzija upisana bez potpisnika (npr. naredbom pokrenutom bez
// datoteke ključa) dobije potpis kad je ključ opet tu, i zapiše se u dnevnik
func TestZapisBezKljucaDobijePotpis(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	a.PostaviStrogePotpise("users")
	a.rec.PostaviPotpisnika(nil)
	v := zapisKorisnika(t, a, "u-bez-kljuca")
	if v.Potpis != "" {
		t.Fatalf("bez potpisnika potpisano: %+v", v)
	}
	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	dnevnik := pratiDnevnik(t)
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 1 {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	potpisana, err := a.rec.Latest(ctxRub, "users", "u-bez-kljuca")
	if err != nil {
		t.Fatal(err)
	}
	vrijediPotpis(t, a, Protocol, *potpisana)
	if !strings.Contains(dnevnik.String(), `"users"/"u-bez-kljuca", verzija "`+v.VersionID+`"`) {
		t.Errorf("naknadni potpis nije u dnevniku: %q", dnevnik.String())
	}
}

// Vlastita verzija koja se vratila uvozom arhive ima vrijeme primanja, iako
// ga arhiva ne nosi, pa ne dobije naknadni potpis
func TestUvezenaVlastitaOstajeBezPotpisa(t *testing.T) {
	const kanal = "ocitanja/16/2026"
	prije := rubniCvor(t, "cvor-a")
	upisiOcitanja(t, prije, kanal, "o1")
	arhiva := filepath.Join(t.TempDir(), "arhiva.db")
	if n, err := prije.ExportFile(ctxRub, arhiva, []string{kanal}); err != nil || n != 1 {
		t.Fatalf("izvoz: %d, %v", n, err)
	}
	in, err := sql.Open("sqlite", ispitnabaza.SamoZaCitanje(arhiva))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	bezPrimanja := func(db *sql.DB) (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE entity = 'probni' AND primljeno IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := bezPrimanja(in); n != 1 {
		t.Fatalf("u arhivi je %d verzija bez vremena primanja, test ne vrijedi", n)
	}

	a := rubniCvor(t, "cvor-a") // isto ime, prazna baza
	a.PostaviStrogePotpise("probni")
	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	if rep, err := a.ImportFile(ctxRub, arhiva); err != nil || rep.Applied != 1 {
		t.Fatalf("uvoz: %+v, %v", rep, err)
	}
	if n := bezPrimanja(a.db); n != 0 {
		t.Errorf("uvezeno bez vremena primanja: %d", n)
	}
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 0 {
		t.Errorf("uvezena verzija naknadno potpisana: %d, %v", n, err)
	}
}

// Zapis koji su izdanja 0.0.70–0.0.92 upisala bez ključa ima vrijeme
// primanja, pa ne dobije naknadni potpis. Dnevnik to javi i kad drugog
// ključa nema, sve dok se zapis ponovno ne spremi.
func TestVlastitaSVremenomPrimanjaJaviSe(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	a.PostaviStrogePotpise("users")
	a.rec.PostaviPotpisnika(nil)
	v := zapisKorisnika(t, a, "u-bez-kljuca")
	if _, err := a.db.Exec(`UPDATE record_versions SET primljeno = created_at WHERE version_id = ?`, v.VersionID); err != nil {
		t.Fatal(err)
	}
	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	const redak = "koji nemaju potpis: 1. Druga računala ih možda ne prime."
	dnevnik := pratiDnevnik(t)
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 0 {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	if n := strings.Count(dnevnik.String(), redak); n != 1 {
		t.Errorf("zapis bez potpisa u dnevniku %d puta: %q", n, dnevnik.String())
	}
	zapisKorisnika(t, a, "u-bez-kljuca")
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 0 {
		t.Fatalf("nakon ponovnog spremanja: %d, %v", n, err)
	}
	if n := strings.Count(dnevnik.String(), redak); n != 1 {
		t.Errorf("ponovno spremljen zapis i dalje se javlja: %q", dnevnik.String())
	}
}

// Računalo koje nije ni u jednoj mreži ne može provjeriti potpis članstva,
// pa kao drugi ključ broji i članstvo bez valjanog potpisa
func TestDrugiKljucBezMreze(t *testing.T) {
	c := rubniCvor(t, "ured-b")
	if drugi, err := c.drugiKljucPodImenom(ctxRub); err != nil || drugi {
		t.Fatalf("bez članstava: %v, %v", drugi, err)
	}
	drugiKljuc, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := syncnet.Membership{DeviceID: c.node.ID, DeviceKey: syncnet.PublicKeyString(drugiKljuc)}
	if _, err := c.rec.Record(ctxRub, c.db, EntityMemberships, c.node.ID, m); err != nil {
		t.Fatal(err)
	}
	if drugi, err := c.drugiKljucPodImenom(ctxRub); err != nil || !drugi {
		t.Errorf("članstvo s drugim ključem bez mreže: %v, %v", drugi, err)
	}
}

// Bez strogih entiteta naknadni potpis ne radi ništa, ni kad knjiga ima
// potpisnika i nepotpisane vlastite verzije
func TestPotpisiVlastiteStareBezStrogih(t *testing.T) {
	a := rubniCvor(t, "cvor-a")
	v := zapisKorisnika(t, a, "u-staro")
	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 0 {
		t.Fatalf("bez strogih entiteta: %d, %v", n, err)
	}
	if r := procitaniRedak(t, a, v.VersionID); r == nil || r.Potpis != "" {
		t.Errorf("potpisano bez strogih entiteta: %+v", r)
	}
}

// Kad se članstva ne daju pročitati, ne zna se ima li pod ovim imenom drugi
// ključ: verzija upisana bez potpisa ostaje bez njega, a greška se javi
func TestPotpisiVlastiteStareBezClanstava(t *testing.T) {
	a := rubniCvor(t, "cvor-a")
	a.PostaviStrogePotpise("users")
	stari := zapisKorisnika(t, a, "u-staro")
	if _, err := a.db.Exec(`DROP TABLE memberships`); err != nil {
		t.Fatal(err)
	}
	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	n, err := a.PotpisiVlastiteStare(ctxRub)
	if n != 0 || err == nil || !strings.Contains(err.Error(), "članstva ovog računala ne daju se pročitati") {
		t.Fatalf("potpisano %d, %v", n, err)
	}
	if v := procitaniRedak(t, a, stari.VersionID); v == nil || v.Potpis != "" {
		t.Errorf("stara verzija potpisana bez članstava: %+v", v)
	}
}

// Dok brava upisa nije slobodna, a ctx istekne, naknadni potpis ne upiše
// ništa i vrati grešku ctx. Kad je slobodna, ista verzija dobije potpis.
func TestPotpisiVlastiteStareBezBrave(t *testing.T) {
	a := rubniCvor(t, "cvor-a")
	a.PostaviStrogePotpise("users")
	v := zapisKorisnika(t, a, "u-novo")
	a.rec.PostaviPotpisnika(a.node.PotpisnikVerzija(Protocol))
	if err := a.uzmiBravu(ctxRub); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctxRub, 20*time.Millisecond)
	defer cancel()
	if n, err := a.PotpisiVlastiteStare(ctx); n != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bez brave: %d, %v", n, err)
	}
	if r := procitaniRedak(t, a, v.VersionID); r == nil || r.Potpis != "" {
		t.Errorf("potpisano bez brave: %+v", r)
	}
	a.pustiBravu()
	if n, err := a.PotpisiVlastiteStare(ctxRub); err != nil || n != 1 {
		t.Errorf("sa slobodnom bravom: %d, %v", n, err)
	}
}

// uDnevnik zove funkciju za svaki redak dnevnika
type uDnevnik func()

func (f uDnevnik) Write(p []byte) (int, error) { f(); return len(p), nil }

// Brava upisa drži se dok se potpisuje i dok se potpisane verzije ne
// zapišu u dnevnik, a poslije je slobodna
func TestNaknadniPotpisDrziBravu(t *testing.T) {
	a := rubniCvor(t, "cvor-a")
	a.PostaviStrogePotpise("users")
	zapisKorisnika(t, a, "u1")
	zapisKorisnika(t, a, "u2")
	slobodna := func() bool {
		select {
		case a.bravaUpisa() <- struct{}{}:
			a.pustiBravu()
			return true
		default:
			return false
		}
	}
	potpisa, redaka := 0, 0
	potpisnik := a.node.PotpisnikVerzija(Protocol)
	a.rec.PostaviPotpisnika(func(v ledger.Version) (string, string, error) {
		potpisa++
		if slobodna() {
			t.Error("brava je slobodna dok se potpisuje")
		}
		return potpisnik(v)
	})
	stari := log.Writer()
	log.SetOutput(uDnevnik(func() {
		redaka++
		if slobodna() {
			t.Error("brava je slobodna prije kraja potpisivanja")
		}
	}))
	n, err := a.PotpisiVlastiteStare(ctxRub)
	log.SetOutput(stari)
	if err != nil || n != 2 || potpisa != 2 || redaka != 2 {
		t.Errorf("potpisano %d, %v; potpisnik %d puta, dnevnik %d redaka", n, err, potpisa, redaka)
	}
	if !slobodna() {
		t.Error("brava je ostala zauzeta")
	}
}

// Greška čitanja članstava vrati se iz drugiKljucPodImenom: u mreži, i bez
// mreže kad se ne da pročitati knjiga ili tablica članstava
func TestDrugiKljucGreskaCitanja(t *testing.T) {
	ugasen, cancel := context.WithCancel(ctxRub)
	cancel()
	for _, tc := range []struct {
		ime  string
		cvor func(t *testing.T) (*Service, context.Context)
	}{
		{"u mreži, bez tablice članstava", func(t *testing.T) (*Service, context.Context) {
			c := rubnaMreza(t, "osnivac-mreze")
			if _, err := c.db.Exec(`DROP TABLE memberships`); err != nil {
				t.Fatal(err)
			}
			return c, ctxRub
		}},
		{"bez mreže, bez tablice članstava", func(t *testing.T) (*Service, context.Context) {
			c := rubniCvor(t, "ured-b")
			if _, err := c.db.Exec(`DROP TABLE memberships`); err != nil {
				t.Fatal(err)
			}
			return c, ctxRub
		}},
		{"bez mreže, knjiga se ne da pročitati", func(t *testing.T) (*Service, context.Context) {
			return rubniCvor(t, "ured-b"), ugasen
		}},
	} {
		t.Run(tc.ime, func(t *testing.T) {
			c, ctx := tc.cvor(t)
			if drugi, err := c.drugiKljucPodImenom(ctx); err == nil || drugi {
				t.Fatalf("greška čitanja nije javljena: %v, %v", drugi, err)
			}
		})
	}
}
