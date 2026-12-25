package sync

// Verzija kojoj je vrijeme u sadržaju daleko ispred vremena u oznaci
// (ledger.PostaviVrijemeZapisa) ne ulazi nikad, a razgovor ide dalje. Imena su
// izmišljena.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// vrijemeZapisaU zada vrsti zapisa vrijeme iz polja kad, do kraja testa
func vrijemeZapisaU(t *testing.T, entitet string) {
	t.Helper()
	ledger.PostaviVrijemeZapisa(entitet, func(v ledger.Version) time.Time {
		var p struct {
			Kad time.Time `json:"kad"`
		}
		if json.Unmarshal(v.Payload, &p) != nil {
			return time.Time{}
		}
		return p.Kad
	})
	t.Cleanup(func() { ledger.PostaviVrijemeZapisa(entitet, nil) })
}

func zapisKad(kad time.Time) json.RawMessage {
	return json.RawMessage(`{"kad":"` + kad.UTC().Format(time.RFC3339Nano) + `"}`)
}

// procesVrsnjaka je varijabla okoline procesa u kojem radi vršnjak bez
// pravila: put baze, ime i ključ pozivatelja
const procesVrsnjaka = "SYNCNET_TEST_VRSNJAK_BEZ_PRAVILA"

// vrsnjakBezPravila u zasebnom procesu otvori vrata razmjene računala s, koje
// vrijeme u zapisu ne gleda, i pušta samo pozivatelja. Vrati adresu.
func vrsnjakBezPravila(t *testing.T, s, pozivatelj *Service) string {
	t.Helper()
	ctx, otkazi := context.WithTimeout(ctxRub, 5*time.Minute) // t.Context se otkaže prije nego što vršnjak uredno stane
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVrsnjakBezPravilaUProcesu$", "-test.count=1")
	cmd.Env = append(os.Environ(), procesVrsnjaka+"="+strings.Join([]string{filepath.Join(s.node.Dir, "gocop.db"), s.node.ID,
		base64.StdEncoding.EncodeToString(pozivatelj.javni())}, "|"))
	cmd.Stderr = os.Stderr
	ulaz, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	izlaz, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	redci := bufio.NewReader(izlaz)
	t.Cleanup(func() {
		defer otkazi()
		ulaz.Close() //nolint:errcheck // time vršnjak stane
		ostatak, _ := io.ReadAll(redci)
		if err := cmd.Wait(); err != nil {
			t.Errorf("vršnjak: %v\n%s", err, ostatak)
		}
	})
	redak, err := redci.ReadString('\n')
	if err != nil {
		t.Fatalf("vršnjak se nije javio: %v", err)
	}
	return strings.TrimSpace(redak)
}

// TestVrsnjakBezPravilaUProcesu je vršnjak iz vrsnjakBezPravila; pokrenut sam
// za sebe ne radi ništa
func TestVrsnjakBezPravilaUProcesu(t *testing.T) {
	postavke := strings.Split(os.Getenv(procesVrsnjaka), "|")
	if len(postavke) != 3 {
		t.Skip("radi samo kao vršnjak drugog testa")
	}
	baza, err := ispitnabaza.OpenDB(postavke[0])
	if err != nil {
		t.Fatal(err)
	}
	defer baza.Close()
	n, err := LoadNode(postavke[0], postavke[1], postavke[1], "test")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewService(baza, ledger.New(baza, n.ID), n, Ports{})
	if err != nil {
		t.Fatal(err)
	}
	s.SetWantsAll(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stani := context.WithCancel(t.Context())
	gotovo := make(chan struct{})
	go func() {
		defer close(gotovo)
		_ = syncnet.ServeExchangeOn(ctx, n.key, Protocol, s.vjerodajnice, ln, func(pub ed25519.PublicKey, _ []byte) bool {
			return base64.StdEncoding.EncodeToString(pub) == postavke[2]
		}, func(c *syncnet.Conn) {
			defer c.Close()
			if _, _, _, err := s.exchange(ctx, c, false); err != nil {
				t.Errorf("razgovor na strani bez pravila: %v", err)
			}
		})
	}()
	fmt.Println(ln.Addr())
	io.Copy(io.Discard, os.Stdin) //nolint:errcheck // čeka da pozivatelj završi
	stani()
	<-gotovo
}

// nazoviVrsnjaka je jedan razgovor koji s započne s vršnjakom na adresi
func nazoviVrsnjaka(t *testing.T, s, vrsnjak *Service, adresa string) (applied, sent int) {
	t.Helper()
	ctx, otkazi := context.WithTimeout(t.Context(), 60*time.Second)
	defer otkazi()
	raw, err := net.Dial("tcp", adresa)
	if err != nil {
		t.Fatal(err)
	}
	c, err := syncnet.DialExchangeOn(ctx, raw, s.node.key, Protocol, s.vjerodajnice, adresa, vrsnjak.javni())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	applied, sent, _, err = s.exchange(ctx, c, true)
	if err != nil {
		t.Fatalf("razgovor s vršnjakom bez pravila: %v", err)
	}
	return applied, sent
}

// probniZapisi su oznake probnih zapisa u knjizi, redom nastanka
func probniZapisi(t *testing.T, s *Service) (out []string) {
	t.Helper()
	for _, v := range verzijeEntiteta(t, s, entitetProbe) {
		out = append(out, v.EntityID)
	}
	return out
}

// Vršnjak koji pravilo nema ima u knjizi zapis s vremenom daleko ispred
// oznake i šalje ga. Računalo s pravilom taj zapis ne uzme, a sve ostalo iz
// iste poruke i iz sljedećih razgovora prođe u oba smjera. Vršnjak ga više
// ne šalje, a računalo s pravilom ne predaje ga dalje ni kad ga ima od prije.
func TestRazmjenaSVrsnjakomBezPravila(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-stari", "laptop-novi")
	stari, novi := cl[0], cl[1]
	for _, s := range []*Service{osn, stari, novi} {
		s.SetWantsAll(true)
	}
	upisi := func(s *Service, zapis string, kad time.Time) ledger.Version {
		t.Helper()
		v := potpisanaProbe(t, s.node.key, s.node.ID, entitetProbe, zapis, string(zapisKad(kad)))
		if n, err := s.rec.Apply(t.Context(), []ledger.Version{v}); err != nil || n != 1 {
			t.Fatalf("%s na %s: upisano %d, %v", zapis, s.node.ID, n, err)
		}
		return v
	}
	razgovaraj(t, novi, osn) // novi zna članstvo vršnjaka
	sada := time.Now()
	upisi(stari, "prvi", sada)
	losa := upisi(stari, "ispred", sada.Add(48*time.Hour))
	upisi(stari, "drugi", sada)
	upisi(novi, "moj", sada)

	vrijemeZapisaU(t, entitetProbe)
	adresa := vrsnjakBezPravila(t, stari, novi)
	nazoviVrsnjaka(t, novi, stari, adresa)
	if z := probniZapisi(t, novi); !slices.Equal(z, []string{"prvi", "drugi", "moj"}) {
		t.Errorf("računalo s pravilom ima %v", z)
	}
	if z := probniZapisi(t, stari); !slices.Equal(z, []string{"prvi", "ispred", "drugi", "moj"}) {
		t.Errorf("vršnjak ima %v", z)
	}
	odbijenih := func() int { return zbogRazloga(t, novi, VrstaVerzija, RazlogZapisIspred) }
	if n := odbijenih(); n != 1 {
		t.Errorf("na popisu odbijenog %d, očekivano 1", n)
	}
	// drugi razgovor ne nosi ništa novo, a treći nosi ono što je vršnjak
	// napisao poslije
	if primljeno, poslano := nazoviVrsnjaka(t, novi, stari, adresa); primljeno != 0 || poslano != 0 {
		t.Errorf("drugi razgovor: primljeno %d, poslano %d", primljeno, poslano)
	}
	v := potpisanaProbe(t, stari.node.key, stari.node.ID, entitetProbe, "treći", string(zapisKad(sada)))
	if n, err := stari.rec.Apply(t.Context(), []ledger.Version{v}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if primljeno, _ := nazoviVrsnjaka(t, novi, stari, adresa); primljeno != 1 {
		t.Errorf("treći razgovor: primljeno %d, očekivano 1", primljeno)
	}
	if n := odbijenih(); n != 1 {
		t.Errorf("vršnjak je odbijenu slao opet: na popisu %d", n)
	}

	// i ono što je u knjizi od prije ne ide dalje, a ostalo ide
	upisiStalno(t, novi, losa)
	razgovaraj(t, novi, osn)
	if z := probniZapisi(t, osn); !slices.Equal(z, []string{"prvi", "drugi", "moj", "treći"}) {
		t.Errorf("treće računalo ima %v", z)
	}
	if _, err := zaSlanje(losa); !errors.Is(err, ledger.ErrZapisIspredOznake) {
		t.Errorf("slanje: %v", err)
	}
	if n := zbogRazloga(t, osn, VrstaVerzija, RazlogZapisIspred); n != 0 {
		t.Errorf("trećem računalu je poslana %d puta", n)
	}
}

// Arhiva i paket iz programa bez pravila: zapis ispred oznake ne ulazi, a
// ostalo ulazi
func TestUvozZapisaIspredOznake(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c")
	b, c := cl[0], cl[1]
	sada := time.Now()
	prva := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "prva", string(zapisKad(sada)))
	losa := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "losa", string(zapisKad(sada.Add(time.Hour))))
	treca := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "treca", string(zapisKad(sada)))
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{prva, losa, treca}); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	arhiva := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := osn.ExportFile(ctxRub, arhiva, []string{""}); err != nil {
		t.Fatal(err)
	}
	_, paket := izvezi(t, osn, CopObuhvat{}, []string{""}, false)

	vrijemeZapisaU(t, entitetProbe)
	if _, err := b.ImportFile(ctxRub, arhiva); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UveziCop(ctxRub, paket); err != nil {
		t.Fatal(err)
	}
	for ime, s := range map[string]*Service{"arhiva": b, "paket": c} {
		if z := probniZapisi(t, s); !slices.Equal(z, []string{"prva", "treca"}) {
			t.Errorf("%s: upisano %v", ime, z)
		}
		if n := zbogRazloga(t, s, VrstaVerzija, RazlogZapisIspred); n != 1 {
			t.Errorf("%s: na popisu odbijenog %d", ime, n)
		}
		if k := rupeCvora(t, s)["ured-a"]; k.odbijeno != r(prva.VersionID, losa.VersionID) {
			t.Errorf("%s: rupa %v", ime, k)
		}
	}
}

// Zapis koji vrijedi sam za sebe, a vrijeme mu tek dolazi, ovo računalo ne
// upiše kao svoj, i zbog njega ne stane ostalo iz iste poruke. Kad je vrijeme
// prošlo, a verzija koja ga nosi ne valja, upiše ga u svoju.
func TestSamostalanZapisIspredSata(t *testing.T) {
	s := rubniCvor(t, "laptop-b")
	const entitet = "odluke_probno"
	vrijemeZapisaU(t, entitet)
	if err := s.PrijaviSamostalne(entitet, func(_ context.Context, v ledger.Version) (json.RawMessage, bool) {
		return v.Payload, true
	}); err != nil {
		t.Fatal(err)
	}
	sada := time.Now()
	stara := oznakaNa(sada.Add(-time.Hour), 1)
	zapis := func(id string, kad time.Time) ledger.Version {
		return ledger.Version{VersionID: stara, Entity: entitet, EntityID: id, NodeID: "laptop-x", Payload: zapisKad(kad)}
	}
	if err := s.potvrdeZaTest(zapis("ispred", sada.Add(time.Hour)), zapis("danas", sada)); err != nil {
		t.Fatal(err)
	}
	if v := verzijeEntiteta(t, s, entitet); len(v) != 1 || v[0].EntityID != "danas" || v[0].NodeID != "laptop-b" {
		t.Errorf("upisano: %+v", v)
	}
	// ni aplikacija ga ne može upisati kao svoj
	if err := s.uTransakciji(ctxRub, func(tx *sql.Tx) error {
		_, err := s.rec.RecordPotpisan(ctxRub, tx, entitet, "ispred", zapisKad(sada.Add(time.Hour)))
		return err
	}); !errors.Is(err, ledger.ErrZapisIspredOznake) {
		t.Errorf("vlastiti upis: %v", err)
	}
}
