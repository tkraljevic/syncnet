package sync

import (
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// bezPrvogOpoziva: u testu i raniji opoziv može biti programov, jer se
// povijest mjeri od danas
func bezPrvogOpoziva(t *testing.T) {
	stari := prviOpozivObnove
	prviOpozivObnove = time.Time{}
	t.Cleanup(func() { prviOpozivObnove = stari })
}

// opozivObnove: na računalo s stignu obnova c-a koju je ured-b izdao tog
// dana i opoziv koji je program ondje napisao za nju, kad je to bilo (u danima
// od danas)
func (pc povijestClana) opozivObnove(s *Service, vrsta string, izdana, kad float64) {
	pc.t.Helper()
	m := pc.clanstvo(izdana)
	primiVerzijuClanstva(pc.t, s, pc.p.node.ID, pc.c.node.ID, m, false)
	primiOpoziv(pc.t, s, pc.potpisanPoslije(vrsta, m.IssuedAt, odDanas(kad)))
}

// potpisanPoslije je opoziv c-a ključem mreže za sve izdano do tog trenutka,
// potpisan u trenutku kad
func (pc povijestClana) potpisanPoslije(vrsta string, izdano, kad time.Time) Opoziv {
	return Opoziv{Vrsta: vrsta, NodeID: pc.c.node.ID, PublicKey: pc.c.node.PublicKey(), IssuedAt: izdano.UTC().Truncate(time.Second),
		OpozvanoAt: kad.UTC().Truncate(time.Second), Opozvao: pc.p.node.ID}.Potpisi(pc.a.network.Private())
}

// Opoziv koji zada administrator nosi jedan trenutak i kad upis dugo čeka bazu
func TestOpozivAdministratoraNosiJedanTrenutak(t *testing.T) {
	for ime, opozovi := range map[string]func(a *Service, id string) ([]string, error){
		"član":   func(a *Service, id string) ([]string, error) { return a.RevokeMembership(ctxRub, id) },
		"ovlast": func(a *Service, id string) ([]string, error) { return a.OpozoviOvlast(ctxRub, id) },
	} {
		t.Run(ime, func(t *testing.T) {
			sc := sKljucem(t)
			if _, err := sc.a.IzdajOvlast(ctxRub, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			sat := time.Now().Add(time.Minute)
			sc.a.satOpoziva = func() time.Time { sat = sat.Add(3 * time.Second); return sat }
			if _, err := opozovi(sc.a, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			for _, vrsta := range []string{OpozivClanstva, OpozivOvlasti} {
				opozivi, err := sc.a.opoziviKljuca(ctxRub, vrsta, sc.c.node.PublicKey())
				if want := ime == "član" || vrsta == OpozivOvlasti; err != nil || (len(opozivi) > 0) != want {
					t.Errorf("opoziva vrste %s: %d, %v", vrsta, len(opozivi), err)
				}
				for _, op := range opozivi {
					if !op.OpozvanoAt.Equal(op.IssuedAt) {
						t.Errorf("%s: vrijedi do %v, a potpisan je %v", vrsta, op.IssuedAt, op.OpozvanoAt)
					}
				}
			}
		})
	}
}

// Računalo je ovdje primljeno i poslije obnovljeno, pa stigne opoziv potpisan
// poslije trenutka koji nosi. Kad je to trenutak poznate obnove, napisao ga je
// program na drugom računalu. Inače ga je zadao administrator: naša obnova se
// povlači, a ako je program više ne pamti, ploča upozori.
func TestOpozivUDvojbiJeAdministratorov(t *testing.T) {
	for ime, sl := range map[string]struct {
		opozovi func(pc povijestClana)
		pamti   bool
		ulazi   bool
		javlja  bool
	}{
		"obnova je poznata": {func(pc povijestClana) { pc.opozivObnove(pc.p, OpozivClanstva, -40, 0) }, true, true, false},
		"obnova nije poznata": {func(pc povijestClana) {
			primiOpoziv(pc.t, pc.p, pc.potpisanPoslije(OpozivClanstva, odDanas(-40), odDanas(0)))
		}, true, false, false},
		"nije poznata, a naša bez traga": {func(pc povijestClana) {
			primiOpoziv(pc.t, pc.p, pc.potpisanPoslije(OpozivClanstva, odDanas(-40), odDanas(0)))
		}, false, true, true},
	} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			m0 := pc.clanstvo(-200)
			pc.stigne(m0)
			pc.p.zapamtiPotvrdu(ctxRub, m0.Signature)
			pc.obnovi(-20, m0)
			if !sl.pamti {
				if _, err := pc.p.db.Exec(`DELETE FROM obnove_kljucem`); err != nil {
					t.Fatal(err)
				}
			}
			sl.opozovi(pc)
			pc.ostaje(sl.ulazi)
			var imena []string
			if sl.javlja {
				imena = []string{pc.c.node.ID}
			}
			saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva, imena...)
		})
	}
}

// Opozivi napisani prije izdanja 0.0.47 nose trenutak članstva koje opozivaju,
// kao i programov opoziv obnove. Zadao ih je administrator, pa ploča upozori na
// obnovu izdanu poslije njih, koju program nije zapamtio.
func TestStariOpozivNijeOpozivObnove(t *testing.T) {
	podne := func(god int, mj time.Month, d int) time.Time { return time.Date(god, mj, d, 12, 0, 0, 0, time.UTC) }
	for ime, sl := range map[string]struct {
		potpisan time.Time
		javlja   bool
	}{"prije 2027.": {podne(2026, 10, 20), true}, "u 2027.": {podne(2027, 1, 2), false}} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			clanstvo := func(izdano time.Time) syncnet.Membership {
				return potpisanoClanstvo(t, pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), izdano, podne(2126, 1, 1))
			}
			m0 := clanstvo(podne(2026, 9, 1))
			pc.stigne(m0)
			pc.stigne(clanstvo(podne(2026, 11, 1)))
			primiOpoziv(t, pc.p, pc.potpisanPoslije(OpozivClanstva, m0.IssuedAt, sl.potpisan))
			pc.ostaje(true)
			var imena []string
			if sl.javlja {
				imena = []string{pc.c.node.ID}
			}
			saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva, imena...)
		})
	}
}

// Program svoj opoziv obnove potpiše poslije nje i kad sat računala kasni, pa
// ga drugo računalo ne uzme kao administratorov
func TestOpozivObnovePotpisanJePoslijeNje(t *testing.T) {
	bezPrvogOpoziva(t)
	pc := bezPovijesti(t)
	m0 := pc.clanstvo(-200)
	pc.stigne(m0)
	m := pc.obnovi(-20, m0)
	pc.opozovi(-100)
	pc.p.satOpoziva = func() time.Time { return odDanas(-40) }
	pc.ostaje(false)
	opozivi, err := pc.p.opoziviKljuca(ctxRub, OpozivClanstva, pc.c.node.PublicKey())
	if err != nil || !slices.ContainsFunc(opozivi, func(op Opoziv) bool {
		return op.IssuedAt.Equal(m.IssuedAt) && opozivObnove(pc.a.network.Public, op, []izdanaPotvrda{potvrdaClanstva(pc.a.network.Public, m)})
	}) {
		t.Errorf("opoziv obnove nije prepoznat: %+v, %v", opozivi, err)
	}
}

// Opoziv stigne na p preko posrednika, a da je a opozvano računalo u
// međuvremenu ponovno primio p ne zna i opozove svoju obnovu, izdanu poslije
// toga. Pristup se ne vraća sam, a na računalu koje ga je primilo piše da ga
// treba ponovno primiti, dok se to ne učini.
func TestPrimanjePokrivenoOpozivomObnoveSeJavlja(t *testing.T) {
	sc := sKljucem(t)
	a, p, c, d := sc.a, sc.p, sc.c, sc.d
	sc.opozovi(t, a)
	moraRazmijeniti(t, a, d)
	pet := time.Now().Add(-5 * time.Second)
	m2 := potpisanoClanstvo(t, a.network.Private(), c.node.ID, c.javni(), pet, pet.Add(MembershipValidity))
	if err := a.saveMembership(ctxRub, m2); err != nil {
		t.Fatal(err)
	}
	a.zapamtiPotvrdu(ctxRub, m2.Signature)
	if _, err := p.ObnoviClana(ctxRub, c.node.ID); err != nil {
		t.Fatal(err)
	}
	p.satOpoziva = func() time.Time { return time.Now().Add(5 * time.Second) }
	moraRazmijeniti(t, d, p)
	if n := brojOpoziva(t, p, c); n != 4 {
		t.Fatalf("p zna opoziva: %d", n)
	}
	for range 2 {
		moraRazmijeniti(t, a, p)
		moraRazmijeniti(t, p, d)
	}
	for _, s := range []*Service{a, p, d} {
		if pusta(t, s, c) {
			t.Errorf("%s pušta računalo koje treba ponovno primiti", s.node.ID)
		}
	}
	saljeUpozorenje(t, a, UpozorenjePrimanjeOpozvano, c.node.ID)
	for _, s := range []*Service{p, d} {
		saljeUpozorenje(t, s, UpozorenjePrimanjeOpozvano)
	}
	primiPonovno(t, a, c)
	moraRazmijeniti(t, a, p)
	moraRazmijeniti(t, a, d)
	for _, s := range []*Service{a, p, d} {
		if !pusta(t, s, c) {
			t.Errorf("%s ne pušta ponovno primljeno računalo", s.node.ID)
		}
		saljeUpozorenje(t, s, UpozorenjePrimanjeOpozvano)
	}
}

// Upozorenje stoji samo dok je opoziv obnove jedini razlog i najviše 30 dana
func TestPrimanjePokrivenoOpozivomKadSeNeJavlja(t *testing.T) {
	bezPrvogOpoziva(t)
	for ime, sl := range map[string]struct {
		opozovi func(pc povijestClana)
		primio  bool
		javlja  bool
	}{
		"opoziv obnove":         {func(pc povijestClana) { pc.opozivObnove(pc.a, OpozivClanstva, -40, -3) }, true, true},
		"prije više od 30 dana": {func(pc povijestClana) { pc.opozivObnove(pc.a, OpozivClanstva, -40, -31) }, true, false},
		"ovdje nije primljeno":  {func(pc povijestClana) { pc.opozivObnove(pc.a, OpozivClanstva, -40, -3) }, false, false},
		"ni opoziv se ne zna": {func(pc povijestClana) {
			if _, err := pc.a.db.Exec(`DELETE FROM opozivi; DELETE FROM record_versions WHERE entity = 'opozivi'`); err != nil {
				pc.t.Fatal(err)
			}
			pc.opozivObnove(pc.a, OpozivClanstva, -40, -3)
		}, false, false},
		"opozvana samo obnova": {func(pc povijestClana) { // opozvano -45, a p ga je obnovio -40
			primiOpoziv(pc.t, pc.a, opozivKljuca(pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(-45)))
			primiVerzijuClanstva(pc.t, pc.a, pc.p.node.ID, pc.c.node.ID, pc.clanstvo(-40), false)
			pc.opozivObnove(pc.a, OpozivClanstva, -40, -3)
		}, true, false},
		"i svjesno opozvano": {func(pc povijestClana) {
			pc.opozivObnove(pc.a, OpozivClanstva, -40, -3)
			primiOpoziv(pc.t, pc.a, opozivKljuca(pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(-2)))
		}, true, false},
	} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			if _, err := pc.a.db.Exec(`DELETE FROM svjesne_potvrde`); err != nil {
				t.Fatal(err)
			}
			primiOpoziv(t, pc.a, opozivKljuca(pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(-60)))
			m := pc.clanstvo(-50)
			if err := pc.a.saveMembership(ctxRub, m); err != nil {
				t.Fatal(err)
			}
			if sl.primio {
				pc.a.zapamtiPotvrdu(ctxRub, m.Signature)
			}
			saljeUpozorenje(t, pc.a, UpozorenjePrimanjeOpozvano)
			sl.opozovi(pc)
			if sl.javlja {
				saljeUpozorenje(t, pc.a, UpozorenjePrimanjeOpozvano, pc.c.node.ID)
			} else {
				saljeUpozorenje(t, pc.a, UpozorenjePrimanjeOpozvano)
			}
		})
	}
}

// Isto za ovlast za primanje danu na ovom računalu, dok se ne da ponovno
func TestDanaOvlastPokrivenaOpozivomSeJavlja(t *testing.T) {
	bezPrvogOpoziva(t)
	sc := sKljucem(t)
	pc := povijestClana{t: t, a: sc.a, p: sc.p, c: sc.c}
	o := potpisanaOvlast(t, pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(-50), odDanas(600))
	if err := pc.a.saveOvlast(ctxRub, o); err != nil {
		t.Fatal(err)
	}
	pc.a.zapamtiPotvrdu(ctxRub, o.Signature)
	pc.opozivObnove(pc.a, OpozivOvlasti, -40, -3)
	saljeUpozorenje(t, pc.a, UpozorenjeDanaOvlastOpozvana, pc.c.node.ID)
	saljeUpozorenje(t, pc.a, UpozorenjePrimanjeOpozvano)
	if _, err := pc.a.IzdajOvlast(ctxRub, pc.c.node.ID); err != nil {
		t.Fatal(err)
	}
	saljeUpozorenje(t, pc.a, UpozorenjeDanaOvlastOpozvana)
}

// Dva računala s ključem mreže obnove istog člana prije nego što ga njegov
// primatelj opozove, pa on ostaje u mreži. To piše i kod primatelja, dok ga
// računalo s ključem mreže ne opozove.
func TestOpozvaniKojiJeOstaoJavljaSeIKodPrimatelja(t *testing.T) {
	brziScrypt(t)
	a := rubnaMreza(t, "cvor-a")
	p, r, c := rubniCvor(t, "ured-b"), rubniCvor(t, "ured-treci"), rubniCvor(t, "laptop-a")
	primateljUMrezi(t, a, p)
	primateljUMrezi(t, a, r)
	o := potpisanaOvlast(t, a.network.Private(), r.node.ID, r.javni(), odDanas(-300), odDanas(430))
	mc := clanstvoPrimateljaOd(t, r, o, c.node.ID, c.javni(), odDanas(-290))
	uMrezuS(t, r, c, mc)
	mrezaNaPetlji(t, []*Service{a, p, r, c}, clanstvoKod(t, a, a.node.ID), clanstvoKod(t, a, p.node.ID), clanstvoKod(t, a, r.node.ID), mc)
	kopirajKljuc(t, a, p)
	obnove := map[*Service]syncnet.Membership{}
	for i, s := range []*Service{a, p} {
		obnove[s] = potpisanoClanstvo(t, a.network.Private(), c.node.ID, c.javni(), odDanas(float64(i-3)), odDanas(300))
		if err := s.upisiObnovljeno(ctxRub, obnove[s], mc); err != nil {
			t.Fatal(err)
		}
	}
	moraRazmijeniti(t, a, p)
	if _, err := r.RevokeMembership(ctxRub, c.node.ID); err != nil {
		t.Fatal(err)
	}
	saljeUpozorenje(t, r, UpozorenjeOpozvaniOstao)
	for range 2 {
		moraRazmijeniti(t, r, a)
		moraRazmijeniti(t, r, p)
	}
	if !pusta(t, r, c) {
		t.Fatal("obje obnove vrijede, pa program ne zna je li član ponovno primljen")
	}
	saljeUpozorenje(t, r, UpozorenjeOpozvaniOstao, c.node.ID)
	for _, s := range []*Service{a, p} {
		saljeUpozorenje(t, s, UpozorenjeClanNakonOpoziva, c.node.ID)
		saljeUpozorenje(t, s, UpozorenjeOpozvaniOstao) // ondje se može i opozvati
	}
	if _, err := a.RevokeMembership(ctxRub, c.node.ID); err != nil {
		t.Fatal(err)
	}
	moraRazmijeniti(t, r, a)
	saljeUpozorenje(t, r, UpozorenjeOpozvaniOstao)
	if pusta(t, r, c) {
		t.Error("opozvano računalo i dalje ulazi")
	}
}

// Upozorenje o opozvanom koji je ostao nestane za 30 dana, a bez čitanja
// članstava i izvan mreže ga nema
func TestOpozvaniKojiJeOstaoNestajeZaMjesec(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	r, c := rubniCvor(t, "ured-treci"), rubniCvor(t, "laptop-a")
	primateljUMrezi(t, a, r)
	uMrezuS(t, a, r, clanstvoKod(t, a, r.node.ID))
	if err := r.saveMembership(ctxRub, potpisanoClanstvo(t, a.network.Private(), c.node.ID, c.javni(), odDanas(-50), odDanas(300))); err != nil {
		t.Fatal(err)
	}
	opoziv := func(kad float64) {
		op := opozivKljuca(r.node.key, c.node.ID, c.javni(), odDanas(kad))
		primiOpoziv(t, r, op)
	}
	opoziv(-31)
	saljeUpozorenje(t, r, UpozorenjeOpozvaniOstao)
	opoziv(-29)
	saljeUpozorenje(t, r, UpozorenjeOpozvaniOstao, c.node.ID)
	pokvariTablicu(t, r, "ovlasti")
	if u := r.upozorenjaOpozvanihOvdje(ctxRub); u != nil {
		t.Errorf("bez čitanja: %+v", u)
	}
	if u := rubniCvor(t, "samotnjak").upozorenjaOpozvanihOvdje(ctxRub); u != nil {
		t.Errorf("izvan mreže: %+v", u)
	}
}
