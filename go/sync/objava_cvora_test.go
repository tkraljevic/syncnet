package sync

// Podaci o drugom računalu iz uparivanja i potvrde primanja idu u knjigu tek
// kad se zna što o njemu već imaju ostali (objava_cvora.go).

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

const staraAdresa, novaAdresa = "https://staro.primjer.test", "https://novo.primjer.test"

// adreseKod su adrese računala id u zapisu na računalu s; nil kad zapisa nema
func adreseKod(t *testing.T, s *Service, id string) []string {
	t.Helper()
	p, err := s.GetPeer(ctxRub, id)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		return nil
	}
	return p.Addresses
}

// promijeniAdresu: računalo koje je na staroj adresi prijeđe na novu
func promijeniAdresu(t *testing.T, a *Service) {
	t.Helper()
	if _, err := a.PublicAddress(ctxRub, a.node.ID, novaAdresa, staraAdresa); err != nil {
		t.Fatal(err)
	}
}

// objavi upiše računalu a javne adrese
func objavi(t *testing.T, a *Service, adrese ...string) {
	t.Helper()
	for _, adresa := range adrese {
		if _, err := a.PublicAddress(ctxRub, a.node.ID, adresa, ""); err != nil {
			t.Fatal(err)
		}
	}
}

// uparenS je dovršeno uparivanje s računalom b, bez adrese
func uparenS(b *Service) *syncnet.PairResult {
	return &syncnet.PairResult{Peer: syncnet.Hello{DeviceID: b.node.ID, Name: b.node.Name}, PeerKey: b.javni()}
}

// Potvrda primanja izdana je, pa računalo koje prima promijeni adresu, a novo
// je učita tek poslije. Nova adresa ostaje na svim računalima, kojim god
// redom razmjenjivali i nakon ponovnog pokretanja. Novo računalo do prve
// razmjene zna adrese iz potvrde.
func TestKasnoUcitanaPotvrdaNeVracaStaruAdresu(t *testing.T) {
	for _, pokrenuto := range []bool{false, true} {
		for _, prekoTreceg := range []bool{false, true} {
			t.Run(fmt.Sprintf("ponovno pokrenuto %v, preko trećeg %v", pokrenuto, prekoTreceg), func(t *testing.T) {
				a := rubnaMreza(t, "ured-primjer")
				c, x := rubniCvor(t, "laptop-c"), rubniCvor(t, "laptop-x")
				mc := primiIzravno(t, a, c)
				mrezaNaPetlji(t, []*Service{a, c}, clanstvoKod(t, a, a.node.ID), mc)
				objavi(t, a, staraAdresa, adresaNaPetlji(a)) // na drugoj ga test nalazi
				moraRazmijeniti(t, c, a)

				zahtjev, kod, err := x.NapraviZahtjev()
				if err != nil {
					t.Fatal(err)
				}
				potvrda, err := a.PrimiZahtjev(ctxRub, zahtjev, kod, false)
				if err != nil {
					t.Fatal(err)
				}
				promijeniAdresu(t, a)
				moraRazmijeniti(t, c, a)

				uvoz, err := x.UveziPotvrdu(ctxRub, potvrda)
				if err != nil || !slices.Contains(uvoz.Cvorovi, a.node.ID) || len(uvoz.NovijiProgram) != 0 {
					t.Fatalf("uvoz: %+v, %v", uvoz, err)
				}
				if got := adreseKod(t, x, a.node.ID); !slices.Contains(got, staraAdresa) || !slices.Contains(got, adresaNaPetlji(a)) {
					t.Fatalf("adrese za prvo spajanje: %v", got)
				}
				if n := verzijaCvora(t, x, a.node.ID); n != 0 {
					t.Errorf("zapis iz potvrde otišao je u knjigu, verzija %d", n)
				}
				if pokrenuto {
					x = ponovnoPokrenut(t, x)
				}
				sPovrsinom(x)
				prvi, drugi := a, c
				if prekoTreceg {
					prvi, drugi = c, a
				}
				for range 2 {
					moraRazmijeniti(t, x, prvi)
					moraRazmijeniti(t, x, drugi)
					moraRazmijeniti(t, c, a)
				}
				for _, s := range []*Service{a, c, x} {
					if got := adreseKod(t, s, a.node.ID); slices.Contains(got, staraAdresa) || !slices.Contains(got, novaAdresa) {
						t.Errorf("%s: adrese %v", s.node.ID, got)
					}
				}
			})
		}
	}
}

// Računalo koje prima u knjizi nema svoj zapis. Objavi ga ono koje je
// primljeno, nakon prve razmjene i samo jednom, pa ga imaju i ostali.
func TestZapisIzPotvrdeKojiNitkoNemaObjaviSe(t *testing.T) {
	a := rubnaMreza(t, "ured-primjer")
	x := rubniCvor(t, "laptop-x")
	mrezaNaPetlji(t, []*Service{a}, clanstvoKod(t, a, a.node.ID))
	sPovrsinom(x)
	primiNaDaljinu(t, a, x)
	if err := x.spremiSamoOvdje(ctxRub, Peer{NodeID: a.node.ID, Name: "Ured Primjer", PublicKey: a.node.PublicKey(), Addresses: []string{adresaNaPetlji(a)}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := x.saveMembership(ctxRub, clanstvoKod(t, a, a.node.ID)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		moraRazmijeniti(t, x, a)
	}
	if na, nx := verzijaCvora(t, a, a.node.ID), verzijaCvora(t, x, a.node.ID); na != 1 || nx != 1 {
		t.Errorf("verzija zapisa: %d i %d", na, nx)
	}
	if got := adreseKod(t, a, a.node.ID); !slices.Equal(got, []string{adresaNaPetlji(a)}) {
		t.Errorf("adrese na drugom računalu: %v", got)
	}
}

// Računalo koje dugo nije razmijenilo upari se s drugim članom, pa razmijene:
// vrijedi nova adresa iz razmjene, a adresa s koje se drugi javio doda se
// njoj. Stara se ne vrati ni na jednom računalu.
func TestUparivanjeUzKasnjenjeNeVracaStaruAdresu(t *testing.T) {
	for _, zapisPoznat := range []bool{false, true} {
		t.Run(fmt.Sprintf("zapis poznat %v", zapisPoznat), func(t *testing.T) {
			a := rubnaMreza(t, "ured-primjer")
			x := rubniCvor(t, "laptop-x")
			mrezaNaPetlji(t, []*Service{a, x}, clanstvoKod(t, a, a.node.ID), primiIzravno(t, a, x))
			if !zapisPoznat {
				if _, err := x.db.Exec(`DELETE FROM record_versions WHERE entity = 'peers'; DELETE FROM peers`); err != nil {
					t.Fatal(err)
				}
			}
			objavi(t, a, staraAdresa)
			if zapisPoznat {
				moraRazmijeniti(t, x, a)
			}
			promijeniAdresu(t, a)

			naX, naA := dogovoreno(t, x, a)
			ishod := potvrdi(x, naX.SAS, true, false)
			if _, _, err := naA.Finish(true, nil); err != nil {
				t.Fatal(err)
			}
			if i := ishodOd(t, ishod); i.err != nil || i.out.NovijiProgram {
				t.Fatalf("uparivanje: %+v", i)
			}
			if adreseKod(t, x, a.node.ID) == nil {
				t.Fatal("upareno računalo nije na popisu")
			}
			for range 3 {
				moraRazmijeniti(t, x, a)
			}
			for _, s := range []*Service{a, x} {
				if got := adreseKod(t, s, a.node.ID); !slices.Equal(got, []string{adresaNaPetlji(a), novaAdresa}) {
					t.Errorf("%s: adrese %v", s.node.ID, got)
				}
			}
			if p, err := x.GetPeer(ctxRub, a.node.ID); err != nil || p.LastSync == nil || !p.IsBootstrap {
				t.Errorf("zapis nakon razmjene: %+v, %v", p, err)
			}
		})
	}
}

// Član koji je već bio u mreži, a pozivatelj njegova zapisa nema, ne ide
// odmah u knjigu. Računalo koje nije bilo ni u jednoj mreži ide, jer o njemu
// noviji zapis nema nitko.
func TestNovoRacunaloOdmahJeUKnjizi(t *testing.T) {
	a := rubnaMreza(t, "ured-primjer")
	b := rubniCvor(t, "laptop-b")
	p := Peer{NodeID: b.node.ID, PublicKey: b.node.PublicKey(), Addresses: []string{"192.0.2.7:4710"}}
	upisi := func(bezMreze bool) int {
		t.Helper()
		if _, err := a.upisiCvorPrijema(ctxRub, p.NodeID, bezMreze, func(*Peer) (*Peer, error) { return &p, nil }, nil); err != nil {
			t.Fatal(err)
		}
		return verzijaCvora(t, a, p.NodeID)
	}
	if n := upisi(false); n != 0 {
		t.Errorf("računalo koje je bilo u mreži: verzija %d", n)
	}
	if n := upisi(true); n != 1 {
		t.Errorf("novo računalo: verzija %d", n)
	}
	p.Addresses = []string{"192.0.2.8:4710"}
	if n := upisi(true); n != 1 || !slices.Equal(adreseKod(t, a, p.NodeID), []string{"192.0.2.7:4710"}) {
		t.Errorf("zapis koji knjiga ima je prepisan: verzija %d, adrese %v", n, adreseKod(t, a, p.NodeID))
	}
}

// Dok razmjena ne donese sve, i dok ne uspije, ništa se ne objavljuje
func TestObjavaCekaCijeluRazmjenu(t *testing.T) {
	a := rubnaMreza(t, "ured-primjer")
	b := rubniCvor(t, "laptop-b")
	p := Peer{NodeID: b.node.ID, PublicKey: b.node.PublicKey()}
	if err := a.spremiSamoOvdje(ctxRub, p, nil); err != nil {
		t.Fatal(err)
	}
	visak := oznakaZaVrijeme(t, time.Now())
	for i, k := range []struct {
		o    syncOutcome
		zeli int
	}{
		{syncOutcome{err: errors.New("veza")}, 0},
		{syncOutcome{applied: 3, frontier: map[string]string{"ured-c": visak}}, 0},
		{syncOutcome{applied: 3, frontier: map[string]string{"ured-c|ocitanja/16/2027": visak}}, 1}, // što se ne prati ne zaustavlja
		{syncOutcome{}, 1},
	} {
		a.objaviNakonRazmjene(ctxRub, &p, k.o)
		if n := verzijaCvora(t, a, p.NodeID); n != k.zeli {
			t.Errorf("korak %d: verzija %d, želim %d", i, n, k.zeli)
		}
	}
}

// Računalo maknuto s popisa nakon uparivanja ostaje maknuto, a maknuto prije
// njega vrati se. Zaboravljeno ovdje se ne objavi.
func TestObjavaIBrisanjeSPopisa(t *testing.T) {
	for ime, k := range map[string]struct {
		upareno time.Time
		ima     bool
	}{
		"maknuto poslije": {time.Now().Add(-time.Hour), false},
		"maknuto prije":   {time.Now().Add(time.Hour), true},
	} {
		a, b := rubnaMreza(t, "ured-primjer"), rubniCvor(t, "laptop-b")
		p := Peer{NodeID: b.node.ID, PublicKey: b.node.PublicKey()}
		if _, err := a.spremiUparenog(ctxRub, uparenS(b)); err != nil {
			t.Fatal(err)
		}
		c, ima := a.objave.za(p.NodeID)
		if !ima {
			t.Fatal("uparivanje ne čeka razmjenu")
		}
		primiVerziju(t, a, EntityPeers, p.NodeID, "ured-c", true, p)
		c.upareno = k.upareno
		a.objave.ceka[p.NodeID] = c
		a.objaviNakonRazmjene(ctxRub, &p, syncOutcome{})
		if z, err := a.GetPeer(ctxRub, p.NodeID); err != nil || (z != nil) != k.ima {
			t.Errorf("%s: %+v, %v", ime, z, err)
		}
		if _, ceka := a.objave.za(p.NodeID); ceka {
			t.Errorf("%s: uparivanje i dalje čeka", ime)
		}
	}
	a, b := rubnaMreza(t, "ured-primjer"), rubniCvor(t, "laptop-b")
	if _, err := a.spremiUparenog(ctxRub, uparenS(b)); err != nil {
		t.Fatal(err)
	}
	if err := a.ForgetPeer(ctxRub, b.node.ID); err != nil {
		t.Fatal(err)
	}
	a.objaviNakonRazmjene(ctxRub, &Peer{NodeID: b.node.ID}, syncOutcome{})
	if got, err := a.GetPeer(ctxRub, b.node.ID); err != nil || got != nil {
		t.Errorf("zaboravljeno računalo se vratilo: %+v, %v", got, err)
	}
}

// Greška pri objavi ne ruši bilješku o razmjeni: zapis ostaje ovdje, a
// sljedeća razmjena pokuša ponovno
func TestObjavaUzGresku(t *testing.T) {
	a, b := rubnaMreza(t, "ured-primjer"), rubniCvor(t, "laptop-b")
	p := Peer{NodeID: b.node.ID, PublicKey: b.node.PublicKey()}
	if _, err := a.spremiUparenog(ctxRub, uparenS(b)); err != nil {
		t.Fatal(err)
	}
	dnevnik := brojiDnevnik(t, "ostali su samo na ovom računalu")
	kvarUpisa(t, a, "INSERT", "record_versions", "")
	a.objaviNakonRazmjene(ctxRub, &p, syncOutcome{})
	if n, _ := dnevnik.broj(); n != 1 || verzijaCvora(t, a, p.NodeID) != 0 {
		t.Errorf("u dnevniku %d, verzija %d", n, verzijaCvora(t, a, p.NodeID))
	}
	if _, err := a.db.Exec(fmt.Sprintf(`DROP TRIGGER kvar_%d`, brojKvarova)); err != nil {
		t.Fatal(err)
	}
	a.objaviNakonRazmjene(ctxRub, &p, syncOutcome{})
	if n := verzijaCvora(t, a, p.NodeID); n != 1 {
		t.Errorf("nakon kvara: verzija %d", n)
	}
	if _, ceka := a.objave.za(p.NodeID); ceka {
		t.Error("objavljeno uparivanje i dalje čeka")
	}

	// isto ime s drugim ključem ne prepisuje zapis
	drugi := p
	drugi.PublicKey = javniKljuc(t)
	if err := a.spremiSamoOvdje(ctxRub, drugi, nil); !errors.Is(err, ErrIstoImeDrugiKljuc) {
		t.Errorf("drugi ključ: %v", err)
	}
	if err := a.spremiSamoOvdje(ctxRub, Peer{NodeID: p.NodeID}, nil); err == nil || !strings.Contains(err.Error(), "ključa") {
		t.Errorf("bez ključa: %v", err)
	}
	// knjiga i popis koji se ne daju pročitati
	pokvariTablicu(t, a, "record_versions")
	if _, err := a.zaObjavu(ctxRub, p.NodeID); err == nil {
		t.Error("greška čitanja knjige nije javljena")
	}
	a.objave.zapamti(p.NodeID, upareniCvor(uparenS(b)))
	if _, err := a.zaObjavu(ctxRub, p.NodeID); err == nil {
		t.Error("nakon uparivanja greška čitanja knjige nije javljena")
	}
	if err := a.spremiSamoOvdje(ctxRub, p, nil); err == nil {
		t.Error("zapis je upisan uz knjigu koja se ne čita")
	}
	if _, err := a.upisiCvorPrijema(ctxRub, p.NodeID, true, upareniCvor(uparenS(b)), nil); err == nil {
		t.Error("uparivanje je upisano uz knjigu koja se ne čita")
	}
	pokvariTablicu(t, a, "peers")
	if _, err := a.zaObjavu(ctxRub, p.NodeID); err == nil {
		t.Error("greška čitanja popisa nije javljena")
	}
}

// Između uparivanja i prve cijele razmjene drugo računalo promijeni naziv i
// adresu, a to stigne prije objave. Ostaje što je ono upisalo; iz uparivanja
// dođe samo naziv ili adresa koje u njegovu zapisu nema.
func TestUparivanjeNePrepisujeNovijiZapis(t *testing.T) {
	const izUparivanja = "192.0.2.7:4710"
	for ime, sl := range map[string]struct {
		naziv, trebaNaziv string
		adrese, treba     []string
		verzija           int
	}{
		"ima oboje":  {"Novi naziv", "Novi naziv", []string{novaAdresa}, []string{novaAdresa}, 1},
		"bez naziva": {"", "Stari naziv", []string{novaAdresa}, []string{novaAdresa}, 2},
		"bez adrese": {"Novi naziv", "Novi naziv", nil, []string{izUparivanja}, 2},
		"bez ičega":  {"", "Stari naziv", nil, []string{izUparivanja}, 2},
	} {
		t.Run(ime, func(t *testing.T) {
			a, b := rubnaMreza(t, "ured-primjer"), rubniCvor(t, "laptop-b")
			if _, err := a.spremiUparenog(ctxRub, uparenS(b)); err != nil {
				t.Fatal(err)
			}
			a.objave.zapamti(b.node.ID, func(p *Peer) (*Peer, error) {
				return &Peer{NodeID: b.node.ID, Name: "Stari naziv", PublicKey: b.node.PublicKey(), Addresses: append([]string{izUparivanja}, p.Addresses...)}, nil
			})
			primiVerziju(t, a, EntityPeers, b.node.ID, b.node.ID, false, Peer{NodeID: b.node.ID, Name: sl.naziv, PublicKey: b.node.PublicKey(), Addresses: sl.adrese, CreatedAt: time.Now()})
			a.objaviNakonRazmjene(ctxRub, &Peer{NodeID: b.node.ID}, syncOutcome{})
			p, err := a.GetPeer(ctxRub, b.node.ID)
			if err != nil || p.Name != sl.trebaNaziv || !slices.Equal(p.Addresses, sl.treba) {
				t.Errorf("nakon objave: %+v, %v", p, err)
			}
			if n := verzijaCvora(t, a, b.node.ID); n != sl.verzija {
				t.Errorf("verzija %d, a treba %d", n, sl.verzija)
			}
			if _, ceka := a.objave.za(b.node.ID); ceka {
				t.Error("uparivanje i dalje čeka")
			}
		})
	}
}

// Kad upis ne uspije, uparivanje se ne zaboravi, pa sljedeća razmjena dopuni
// zapis koji knjiga već ima. Ime koje je u međuvremenu dobilo drugi ključ i
// zapis novijeg programa ne smiju se prepisati ni poslije, pa se ne pokušava.
func TestUparivanjeSePamtiDokSeNeObjavi(t *testing.T) {
	a, b := rubnaMreza(t, "ured-primjer"), rubniCvor(t, "laptop-b")
	primiVerziju(t, a, EntityPeers, b.node.ID, b.node.ID, false, Peer{NodeID: b.node.ID, PublicKey: b.node.PublicKey(), Addresses: []string{novaAdresa}, CreatedAt: time.Now()})
	res := uparenS(b)
	res.Peer.Name = "Laptop B"
	if _, err := a.spremiUparenog(ctxRub, res); err != nil {
		t.Fatal(err)
	}
	p := &Peer{NodeID: b.node.ID}
	kvarUpisa(t, a, "INSERT", "record_versions", "")
	a.objaviNakonRazmjene(ctxRub, p, syncOutcome{})
	if z, err := a.GetPeer(ctxRub, b.node.ID); err != nil || z.Name != "" {
		t.Fatalf("uz kvar: %+v, %v", z, err)
	}
	if _, err := a.db.Exec(fmt.Sprintf(`DROP TRIGGER kvar_%d`, brojKvarova)); err != nil {
		t.Fatal(err)
	}
	a.objaviNakonRazmjene(ctxRub, p, syncOutcome{})
	if z, err := a.GetPeer(ctxRub, b.node.ID); err != nil || z.Name != "Laptop B" || !slices.Equal(z.Addresses, []string{novaAdresa}) {
		t.Errorf("nakon kvara: %+v, %v", z, err)
	}
	if objavaSePonavlja(b.node.ID, fmt.Errorf("%w: %s", ErrIstoImeDrugiKljuc, b.node.ID)) || objavaSePonavlja(b.node.ID, ledger.ErrNovijaShema) {
		t.Error("objava koja ne može uspjeti pokušava se opet")
	}
}

// Drugo računalo ima zajednički zapis koji se ovdje ne može upisati, jer autor
// nema članstvo s tim ključem. Zapis o računalu svejedno se objavi kad razmjena
// više ne donosi ništa novo.
func TestObjavaNeCekaZapisKojiSeNeMozeUpisati(t *testing.T) {
	d := novaDvaPodImenom(t)
	h := rubniCvor(t, "posluzitelj-c")
	mrezaNaPetlji(t, []*Service{d.a, h}, clanstvoKod(t, d.a, d.a.node.ID), primiIzravno(t, d.a, h))
	if _, err := d.a.rec.Apply(ctxRub, []ledger.Version{potpisanaProbe(t, d.x.node.key, d.z.node.ID, entitetProbe, "z2", `{"broj":2}`)}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Service{h, d.a} {
		if _, err := s.db.Exec(`DELETE FROM record_versions WHERE entity = 'peers'`); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		moraRazmijeniti(t, h, d.a)
	}
	if n := verzijaZapisa(t, h, entitetProbe, "z2"); n != 0 {
		t.Fatalf("zapis koji treba čekati je upisan: %d", n)
	}
	if n := verzijaCvora(t, h, d.a.node.ID); n != 1 {
		t.Errorf("zapis o drugom računalu: verzija %d", n)
	}
}
