package sync

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// tragoviUvoza je broj redaka tablica u kojima uvoz ostavlja trag
func tragoviUvoza(t *testing.T, s *Service) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tablica := range []string{"record_versions", "rupe_knjige", "opozivi", "razmjena_odbijeno"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + tablica).Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[tablica] = n
	}
	return out
}

// Arhiva jednog područja, u kojoj članstava nema: kad se ona ne daju pročitati
// ni iz baze, uvoz stane s greškom i ne upiše ništa, ni zapise koji potpis ne
// trebaju. Ponovljeni uvoz upiše sve.
func TestUvozArhiveBezClanstava(t *testing.T) {
	a := rubnaMreza(t, "ured-a")
	b := primateljOd(t, a)
	kanal := "ocitanja/16/2026"
	bezPotpisa := potpisanaProbe(t, nil, "staro-racunalo", entitetProbe, "bez-potpisa", `{"cm":1}`)
	bezPotpisa.Channel = kanal
	verzije := []ledger.Version{bezPotpisa, potpisanaU(t, a.node.key, a.node.ID, kanal, "potpisana")}
	if n, err := a.rec.Apply(ctxRub, verzije); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := a.ExportFile(ctxRub, put, []string{kanal}); err != nil {
		t.Fatal(err)
	}

	prije := tragoviUvoza(t, b)
	vrati := clanstvaNecitljiva(t, b)
	if rep, err := b.ImportFile(ctxRub, put); !errors.Is(err, errPodaciMreze) || rep.Applied != 0 {
		t.Errorf("uvoz bez članstava: %d, %v", rep.Applied, err)
	}
	if poslije := tragoviUvoza(t, b); !maps.Equal(prije, poslije) {
		t.Errorf("uvoz koji je stao ostavio je trag: prije %v, poslije %v", prije, poslije)
	}

	vrati()
	if _, err := b.ImportFile(ctxRub, put); err != nil {
		t.Fatal(err)
	}
	for _, v := range verzije {
		if procitaniRedak(t, b, v.VersionID) == nil {
			t.Errorf("%s nije u knjizi nakon ponovljenog uvoza", v.EntityID)
		}
	}
}

// Knjiga se ne da pročitati baš kad uvoz gleda koje neispravne verzije već ima.
// Uvoz stane s greškom i ne upiše ništa: inače bi ispravna, novija verzija
// istog autora prešla preko neispravne, a ova ne bi bila zapisana kao odbijena.
// Ponovljeni uvoz upiše ispravnu i zapiše odbijenu. Računalo je izvan mreže, jer
// u mreži uvoz knjigu čita već zbog članstava i stane prije.
func TestUvozArhiveKadSeKnjigaNeCita(t *testing.T) {
	const kanal, autor = "ocitanja/16/2026", "staro-racunalo"
	a := rubnaMreza(t, "ured-a")
	b := rubniCvor(t, "laptop-novi")
	kriva := potpisanaU(t, a.node.key, autor, kanal, "kriva")
	kriva.Payload = []byte(`{"cm":2}`)
	ispravna := potpisanaU(t, nil, autor, kanal, "ispravna")
	if n, err := a.rec.Apply(ctxRub, []ledger.Version{kriva, ispravna}); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := a.ExportFile(ctxRub, put, []string{kanal}); err != nil {
		t.Fatal(err)
	}
	preimenuj := func(staro, novo string) {
		t.Helper()
		if _, err := b.db.Exec(`ALTER TABLE ` + staro + ` RENAME TO ` + novo); err != nil {
			t.Fatal(err)
		}
	}
	vrati := sync.OnceFunc(func() { preimenuj("sklonjena", "record_versions") })
	// stanje ograde čita se odmah poslije te provjere: uvoz koji bi grešku
	// prešutio odavde bi opet imao knjigu i upisao ispravnu verziju
	b.PostaviStanjePrihvata(func() (uint64, time.Time) { vrati(); return 1, stalnoVrijeme })

	preimenuj("record_versions", "sklonjena")
	if rep, err := b.ImportFile(ctxRub, put); err == nil || rep.Applied != 0 {
		t.Errorf("uvoz bez knjige: %d novih, %v", rep.Applied, err)
	}
	vrati()
	if tragovi := tragoviUvoza(t, b); tragovi["record_versions"] != 0 || tragovi["rupe_knjige"] != 0 {
		t.Errorf("uvoz koji je stao ostavio je trag: %v", tragovi)
	}

	if rep, err := b.ImportFile(ctxRub, put); err != nil || rep.Applied != 1 {
		t.Errorf("ponovljeni uvoz: %d novih, %v", rep.Applied, err)
	}
	if procitaniRedak(t, b, ispravna.VersionID) == nil || procitaniRedak(t, b, kriva.VersionID) != nil {
		t.Error("u knjizi mora biti samo ispravna verzija")
	}
	if k := rupeCvora(t, b)[ledger.FrontierKey(autor, kanal)]; !k.odbijeno.drziVerziju(kriva.VersionID) {
		t.Errorf("neispravna verzija nije zapisana kao odbijena: %v", k)
	}
}

// clanstvaNecitljiva sakrije tablicu članstava, pa čitanje padne; vrati je opet
// pokaže
func clanstvaNecitljiva(t *testing.T, s *Service) (vrati func()) {
	t.Helper()
	if _, err := s.db.Exec(`ALTER TABLE memberships RENAME TO sklonjena`); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if _, err := s.db.Exec(`ALTER TABLE sklonjena RENAME TO memberships`); err != nil {
			t.Fatal(err)
		}
	}
}

// primljenihPaketa je broj izdanja koja čvor vodi kao primljena; dok nijedan
// paket nije ugrađen, tablice nema
func primljenihPaketa(t *testing.T, s *Service) int {
	t.Helper()
	if err := s.shemaCopa(ctxRub); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM cop_primljena`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Članstva se prestanu dati čitati prije uvoza, između prve provjere i prve
// serije ili tek u drugoj seriji. Uvoz svaki put javi grešku, serije upisane
// prije nje ostaju, ništa ne ode na čekanje, a paket se ne vodi kao primljen.
// Ponovljeni uvoz iste datoteke upiše ostatak, svaki zapis jednom.
func TestUvozKadClanstvaPrestanuSeCitati(t *testing.T) {
	const kanal, svih = "ocitanja/16/2026", 2003
	a := rubnaMreza(t, "ured-a")
	verzije := make([]ledger.Version, svih)
	for i := range verzije {
		verzije[i] = potpisanaU(t, a.node.key, a.node.ID, kanal, fmt.Sprintf("z-%d", i))
	}
	if n, err := a.rec.Apply(ctxRub, verzije); n != svih || err != nil {
		t.Fatal(n, err)
	}
	trenuci := []struct {
		ime      string
		upisano  int
		greska   error
		pripremi func(b *Service, sakrij func())
	}{
		{"prije uvoza", 0, errPodaciMreze, func(_ *Service, sakrij func()) { sakrij() }},
		{"u prvoj seriji", 0, errPodaciMreze, func(b *Service, sakrij func()) {
			// stanje ograde čita se poslije prve provjere, a prije prve serije
			b.PostaviStanjePrihvata(func() (uint64, time.Time) { sakrij(); return 1, stalnoVrijeme })
		}},
		{"u drugoj seriji", 2000, errDioUvezen, func(b *Service, sakrij func()) {
			b.OnApplied(func(context.Context, []ledger.Version) error { sakrij(); return nil })
		}},
	}
	for _, put := range putoviUvoza {
		for _, kad := range trenuci {
			t.Run(put.ime+" "+kad.ime, func(t *testing.T) {
				b := primateljOd(t, a)
				prije := tragoviUvoza(t, b)
				vrati := func() { t.Error("članstva nisu ni sakrivena") }
				jednom := sync.OnceFunc(func() { vrati = clanstvaNecitljiva(t, b) })
				kad.pripremi(b, jednom)

				n, err := put.uvezi(b, a, kanal, t.TempDir())
				if n != kad.upisano || !errors.Is(err, kad.greska) {
					t.Errorf("uvoz: %d novih, %v", n, err)
				}
				prije["record_versions"] += kad.upisano
				if poslije := tragoviUvoza(t, b); !maps.Equal(prije, poslije) {
					t.Errorf("tragovi uvoza: očekivano %v, ostalo %v", prije, poslije)
				}
				if n := primljenihPaketa(t, b); n != 0 {
					t.Errorf("nedovršen paket vodi se kao primljen (%d)", n)
				}

				vrati()
				if n, err := put.uvezi(b, a, kanal, t.TempDir()); n != svih-kad.upisano || err != nil {
					t.Errorf("ponovljeni uvoz: %d novih, %v", n, err)
				}
				prije["record_versions"] += svih - kad.upisano
				if poslije := tragoviUvoza(t, b); !maps.Equal(prije, poslije) {
					t.Errorf("nakon ponovljenog uvoza: očekivano %v, ostalo %v", prije, poslije)
				}
				if n, err := put.uvezi(b, a, kanal, t.TempDir()); n != 0 || err != nil {
					t.Errorf("treći uvoz: %d novih, %v", n, err)
				}
			})
		}
	}
}

// Zapisi paketa: članstva koja se ne daju pročitati nakon provjere izdavača
// zaustave i njih, a ne samo izdavača
func TestZapisiPaketaBezClanstava(t *testing.T) {
	a := rubnaMreza(t, "ured-a")
	b := primateljOd(t, a)
	defer clanstvaNecitljiva(t, b)()
	paket := []ledger.Version{potpisanaU(t, a.node.key, a.node.ID, "ocitanja/16/2026", "z")}
	if wanted, n, err := b.primiCop(ctxRub, CopManifest{}, paket); wanted != nil || n != 0 || !errors.Is(err, errPodaciMreze) {
		t.Errorf("zapisi paketa: %v %d %v", wanted, n, err)
	}
}

// Prazan popis članstava nije greška čitanja: potpisani zapis računala koje
// ovdje nema članstvo čeka, a uvoz prođe. Paket izdavača bez članstva i dalje
// se odbija jer nije član. Isto vrijedi i za računalo izvan mreže.
func TestUvozBezIjednogClanstva(t *testing.T) {
	const kanal = "ocitanja/16/2026"
	a := rubnaMreza(t, "ured-a")
	if n, err := a.rec.Apply(ctxRub, []ledger.Version{potpisanaU(t, a.node.key, a.node.ID, kanal, "z")}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	uMrezi := primateljOd(t, a)
	for _, upit := range []string{`DELETE FROM memberships`, `DELETE FROM record_versions WHERE entity = 'memberships'`} {
		if _, err := uMrezi.db.Exec(upit); err != nil {
			t.Fatal(err)
		}
	}
	izvan := rubniCvor(t, "laptop-novi")
	izvan.SetWantsAll(true)
	arhiva, paket := putoviUvoza[0], putoviUvoza[1]
	for _, x := range []struct {
		b      *Service
		odbija string
	}{{uMrezi, "nije član naše mreže"}, {izvan, "još nije u mreži"}} {
		if n, err := arhiva.uvezi(x.b, a, kanal, t.TempDir()); n != 0 || err != nil {
			t.Errorf("%s, arhiva: %d novih, %v", x.b.node.ID, n, err)
		}
		if n, err := paket.uvezi(x.b, a, kanal, t.TempDir()); n != 0 || err == nil || errors.Is(err, errPodaciMreze) || !strings.Contains(err.Error(), x.odbija) {
			t.Errorf("%s, paket: %d novih, %v", x.b.node.ID, n, err)
		}
	}
}

// Razmjena ostaje kakva je bila: kad se članstva ne daju pročitati usred
// razgovora, on ne padne. Nepotpisana verzija uđe, potpisana čeka i traži se,
// a kad stigne opet i članstva se čitaju, uđe.
func TestRazmjenaKadSeClanstvaNeCitaju(t *testing.T) {
	const kanal = "ocitanja/16/2026"
	a := rubnaMreza(t, "ured-a")
	b := primateljOd(t, a)
	potpisana := potpisanaU(t, a.node.key, a.node.ID, kanal, "potpisana")
	novija := potpisanaU(t, nil, a.node.ID, kanal, "nepotpisana")
	stiglo := []ledger.Version{potpisana, novija}
	k := ledger.FrontierKey(a.node.ID, kanal)

	vrati := clanstvaNecitljiva(t, b)
	if err := razgovorZaCekanje(t, b).upisiPrimljeno(ctxRub, stiglo); err != nil {
		t.Errorf("razgovor bez članstava: %v", err)
	}
	if procitaniRedak(t, b, novija.VersionID) == nil || procitaniRedak(t, b, potpisana.VersionID) != nil {
		t.Error("nepotpisana mora ući, a potpisana čekati")
	}
	if !trazi(t, b, k, potpisana.VersionID) {
		t.Error("verzija koja čeka se ne traži")
	}
	vrati()
	if err := razgovorZaCekanje(t, b).upisiPrimljeno(ctxRub, stiglo); err != nil {
		t.Fatal(err)
	}
	if procitaniRedak(t, b, potpisana.VersionID) == nil {
		t.Error("potpisana nije ušla ni kad se članstva čitaju")
	}
}
