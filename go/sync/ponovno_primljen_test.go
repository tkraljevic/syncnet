package sync

// Računalo koje je nakon opoziva svjesno ponovno primljeno ostaje u mreži, i
// kad ga je drugo računalo s ključem mreže obnovilo ne znajući za opoziv ni za
// to primanje; a obnova opozvanoga bez takvog primanja i dalje se opoziva.

import (
	"errors"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// povijestClana je računalo p s ključem mreže i član c bez ijednog zapisa o
// članstvu; test mu povijest upisuje s datumima, u danima od danas
type povijestClana struct {
	t    *testing.T
	a, p *Service
	c    *Service
}

func bezPovijesti(t *testing.T) povijestClana {
	t.Helper()
	sc := sKljucem(t)
	for _, s := range []*Service{sc.a, sc.p} {
		if _, err := s.db.Exec(`DELETE FROM record_versions WHERE entity = 'memberships' AND entity_id = ?; DELETE FROM memberships WHERE node_id = ?`,
			sc.c.node.ID, sc.c.node.ID); err != nil {
			t.Fatal(err)
		}
	}
	return povijestClana{t: t, a: sc.a, p: sc.p, c: sc.c}
}

func odDanas(dana float64) time.Time {
	return time.Now().Add(time.Duration(dana * float64(dan)))
}

// clanstvo je c-ovo članstvo ključem mreže, izdano tog dana na godinu dana
func (pc povijestClana) clanstvo(izdano float64) syncnet.Membership {
	pc.t.Helper()
	return potpisanoClanstvo(pc.t, pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(izdano), odDanas(izdano+365))
}

// obnovi upiše da je p tog dana obnovio članstvo osnova
func (pc povijestClana) obnovi(izdano float64, osnova syncnet.Membership) syncnet.Membership {
	pc.t.Helper()
	m := pc.clanstvo(izdano)
	if err := pc.p.upisiObnovljeno(ctxRub, m, osnova); err != nil {
		pc.t.Fatal(err)
	}
	return m
}

// opozovi: na p stigne opoziv ključem mreže napisan tog dana
func (pc povijestClana) opozovi(kad float64) {
	pc.t.Helper()
	primiOpoziv(pc.t, pc.p, opozivKljuca(pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(kad)))
}

// stigne: na p stigne članstvo koje je izdao a
func (pc povijestClana) stigne(m syncnet.Membership) {
	pc.t.Helper()
	primiVerzijuClanstva(pc.t, pc.p, pc.a.node.ID, pc.c.node.ID, m, false)
}

// ostaje provjeri, nakon uobičajene razmjene, ulazi li c i je li p napisao
// svoj opoziv
func (pc povijestClana) ostaje(treba bool) {
	pc.t.Helper()
	prije := brojOpoziva(pc.t, pc.p, pc.c)
	pc.p.opozoviSvojeObnove(ctxRub)
	if got := pusta(pc.t, pc.p, pc.c); got != treba {
		pc.t.Errorf("računalo ulazi: %v, a treba %v", got, treba)
	}
	if n := brojOpoziva(pc.t, pc.p, pc.c) - prije; (n == 0) != treba {
		pc.t.Errorf("p je napisao opoziva: %d", n)
	}
}

// Opoziv, svjesno ponovno primanje na a, pa p-ova obnova dok to još ne zna.
// Računalo ostaje i kad ponovno izdano članstvo istekne, i kroz sljedeće
// obnove na p.
func TestPonovnoPrimljenOstajeKadPrimanjeIstekne(t *testing.T) {
	t.Run("i iduća obnova", func(t *testing.T) {
		pc := bezPovijesti(t)
		m0 := pc.clanstvo(-600)
		pc.stigne(m0)
		prva := pc.obnovi(-399.8, m0)
		pc.opozovi(-400)
		pc.stigne(pc.clanstvo(-399.9))
		pc.obnovi(-60, prva)
		pc.ostaje(true)
	})
	t.Run("bez iduće obnove", func(t *testing.T) {
		pc := bezPovijesti(t)
		m0 := pc.clanstvo(-700)
		pc.stigne(m0)
		pc.obnovi(-350, m0)
		pc.opozovi(-420)
		pc.stigne(pc.clanstvo(-400)) // s pričuvom do prije 5 dana
		pc.ostaje(true)
	})
}

// Obnova opozvanoga opoziva se kad ponovnog primanja nije bilo, kad je i ono
// poslije opozvano, kad je isteklo prije obnove ili kad je stiglo tek poslije
// nje i isteklo
func TestObnovaOpozvanogBezPrimanjaSeOpoziva(t *testing.T) {
	for ime, sl := range map[string]func(pc povijestClana, m0 syncnet.Membership){
		"bez primanja": func(pc povijestClana, m0 syncnet.Membership) {
			pc.obnovi(-60, pc.obnovi(-300, m0))
			pc.opozovi(-310)
		},
		"i primanje opozvano": func(pc povijestClana, m0 syncnet.Membership) {
			pc.opozovi(-310)
			pc.stigne(pc.clanstvo(-305))
			pc.obnovi(-60, pc.obnovi(-300, m0))
			pc.opozovi(-290)
		},
		"primanje isteklo prije obnove": func(pc povijestClana, m0 syncnet.Membership) {
			pc.opozovi(-550)
			pc.stigne(pc.clanstvo(-500))
			pc.obnovi(-60, m0)
		},
	} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			m0 := pc.clanstvo(-600)
			pc.stigne(m0)
			sl(pc, m0)
			pc.ostaje(false)
		})
	}
}

// Gumb Obnovi na p, kad p zna za opoziv, a od članstava vrijedi samo njegova
// obnova opozvanoga: novo članstvo nije nastavak te obnove i ostaje, i kad je
// ona izdana isti dan. Opoziv koji poslije stigne, a pokriva ono što je
// administrator obnovio, opoziva i njega.
func TestGumbObnoviNijeNastavakPovuceneObnove(t *testing.T) {
	pc := bezPovijesti(t)
	m0 := pc.clanstvo(-200)
	pc.stigne(m0)
	pc.obnovi(-0.5, m0)
	pc.opozovi(-1)
	m, err := gumbObnovi(t, pc.p, pc.c.node.ID)
	if err != nil || !m.IssuedAt.After(odDanas(-0.1)) {
		t.Fatalf("gumb nije izdao novo članstvo: %+v, %v", m, err)
	}
	pc.ostaje(true)
	// gumb za to članstvo, koje nije povučeno, opet traži dulji rok
	if _, err := pc.p.ObnoviClana(ctxRub, pc.c.node.ID); !errors.Is(err, errNeProduzuje) {
		t.Errorf("drugi klik: %v", err)
	}
	pc.opozovi(-0.1)
	pc.ostaje(false)
}

// Računalo bez ključa mreže ne potvrđuje opozive, pa gumb obnavlja samo kad se
// rok produlji. Kad se opozivi ne daju pročitati, gumb ne izda ništa.
func TestGumbObnoviBezCitanjaPotvrda(t *testing.T) {
	for ime, sl := range map[string]struct {
		pokvari func(pc povijestClana)
		opoziva int
		greska  bool
	}{
		"sve se čita": {func(povijestClana) {}, 1, false},
		"bez ključa mreže": {func(pc povijestClana) {
			pc.p.network = &syncnet.NetworkKey{Name: pc.p.network.Name, Public: pc.p.network.Public}
		}, 0, false},
		"ovlasti se ne čitaju": {func(pc povijestClana) { pokvariTablicu(t, pc.p, "ovlasti") }, 0, true},
		"opozivi se ne čitaju ni iz knjige": {func(pc povijestClana) {
			pokvariTablicu(t, pc.p, "opozivi")
			for _, naredba := range []string{
				`ALTER TABLE record_versions RENAME TO knjiga`,
				`CREATE VIEW record_versions AS SELECT version_id, entity, entity_id, node_id, supersedes, archived, created_at, schema_version,
					CASE entity WHEN 'opozivi' THEN json('kvar') ELSE payload END AS payload FROM knjiga`,
			} {
				if _, err := pc.p.db.Exec(naredba); err != nil {
					t.Fatal(err)
				}
			}
		}, 0, true},
	} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			m0 := pc.clanstvo(-200)
			pc.stigne(m0)
			m := pc.obnovi(-0.5, m0)
			pc.opozovi(-1)
			sl.pokvari(pc)
			svi, err := pc.p.NepotvrdjeniOpozivi(ctxRub)
			opozivi := svi[m.DeviceKey]
			if len(opozivi) != sl.opoziva || (err != nil) != sl.greska {
				t.Errorf("opoziva %d, a treba %d (%v)", len(opozivi), sl.opoziva, err)
			}
			if got, want := pc.p.najmanjeUzGumb(ctxRub, m, opozivi), map[bool]time.Duration{true: 0, false: razmakObnove}[sl.opoziva > 0]; got != want {
				t.Errorf("razmak %v, a treba %v", got, want)
			}
			prije := verzijaZapisa(t, pc.p, EntityMemberships, pc.c.node.ID)
			if _, err := pc.p.ObnoviClana(ctxRub, pc.c.node.ID); sl.greska && (err == nil || verzijaZapisa(t, pc.p, EntityMemberships, pc.c.node.ID) != prije) {
				t.Errorf("gumb je obnovio članstvo bez pročitanih opoziva: %v", err)
			}
		})
	}
}

// Računalo s ključem mreže koje je opozvano pa ponovno primljeno ne upozorava
// na samo sebe, jer ondje nema gumba kojim bi to riješilo. Druga računala s
// ključem mreže upozoravaju dok se ne potvrdi, i ono koje ga je primilo.
func TestRacunaloSKljucemNeUpozoravaNaSebe(t *testing.T) {
	sc := sKljucem(t)
	a, p, r := sc.a, sc.p, sc.d
	kopirajKljuc(t, a, r)
	a.satOpoziva = func() time.Time { return time.Now().Add(-10 * time.Second) }
	prije := time.Now().Add(-time.Hour)
	staro := potpisanoClanstvo(t, a.network.Private(), p.node.ID, p.javni(), prije, prije.Add(300*dan))
	if _, err := a.db.Exec(`DELETE FROM record_versions WHERE entity_id = ?; DELETE FROM ovlasti; DELETE FROM memberships WHERE node_id = ?`, p.node.ID, p.node.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, staro); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RevokeMembership(ctxRub, p.node.ID); err != nil {
		t.Fatal(err)
	}
	novo := primiIzravno(t, a, p)
	a.zapamtiPotvrdu(ctxRub, novo.Signature)
	if err := p.saveMembership(ctxRub, novo); err != nil {
		t.Fatal(err)
	}
	moraRazmijeniti(t, a, p)
	moraRazmijeniti(t, a, r)
	saljeUpozorenje(t, a, UpozorenjeClanNakonOpoziva, p.node.ID)
	saljeUpozorenje(t, p, UpozorenjeClanNakonOpoziva) // to je ono samo
	saljeUpozorenje(t, r, UpozorenjeClanNakonOpoziva, p.node.ID)
	if _, err := gumbObnovi(t, r, p.node.ID); neuspjelaObnova(err) {
		t.Fatal(err)
	}
	saljeUpozorenje(t, r, UpozorenjeClanNakonOpoziva)
}

// Drugo računalo s ključem mreže obnovilo je opozvano računalo prije nego što
// je za opoziv saznalo, a administrator ga je na p gumbom Obnovi potvrdio. Kad
// drugo računalo poslije opozove svoju obnovu, potvrđeno ostaje, i kad je p tu
// obnovu prije gumba i sam nastavio. Novi opoziv administratora ga opoziva.
// Bez čitljivih potvrda administratora obnova se povlači kao i dosad.
func TestPotvrdjenoGumbomOstaje(t *testing.T) {
	for ime, sl := range map[string]struct {
		nastavio, bezPotvrda, ostaje bool
		izdana                       float64
	}{
		"gumb odmah":             {ostaje: true, izdana: -50},
		"gumb istog dana":        {ostaje: true, izdana: -0.5},
		"p je već nastavio":      {ostaje: true, izdana: -50, nastavio: true},
		"potvrde se ne čitaju":   {bezPotvrda: true, izdana: -50},
		"nastavio, ne čitaju se": {bezPotvrda: true, izdana: -50, nastavio: true},
	} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			pc.stigne(pc.clanstvo(-200))
			pc.opozovi(-100)
			tudja := pc.clanstvo(sl.izdana)
			pc.stigne(tudja)
			if sl.nastavio {
				pc.obnovi(-20, tudja)
			}
			saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva, pc.c.node.ID)
			if _, err := gumbObnovi(t, pc.p, pc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva)
			pc.opozivObnove(pc.p, OpozivClanstva, sl.izdana, 0)
			if sl.bezPotvrda {
				pokvariTablicu(t, pc.p, "svjesne_potvrde")
			}
			pc.ostaje(sl.ostaje)
			if sl.ostaje {
				saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva)
				primiOpoziv(t, pc.p, opozivKljuca(pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), time.Now().Add(time.Second)))
				if pusta(t, pc.p, pc.c) {
					t.Error("novi opoziv ne vrijedi")
				}
			}
		})
	}
}

// Gumb Obnovi potvrđuje samo ono što se na p zna. Kad poslije stigne drugi
// opoziv, napisan prije klika, a ponovno primanje prije njega, računalo ispada
// iako mu je p u međuvremenu obnavljao članstvo.
func TestGumbNePotvrdjujeNepoznatOpoziv(t *testing.T) {
	pc := bezPovijesti(t)
	m0 := pc.clanstvo(-300)
	pc.stigne(m0)
	prva := pc.obnovi(-200, m0)
	druga := pc.obnovi(-50, prva)
	pc.opozovi(-210)
	if _, err := gumbObnovi(t, pc.p, pc.c.node.ID); err != nil {
		t.Fatal(err)
	}
	pc.ostaje(true)
	pc.opozovi(-150) // pokriva prvu obnovu, a drugu ne
	if druga.IssuedAt.Before(odDanas(-150)) {
		t.Fatal("druga obnova mora biti izdana poslije tog opoziva")
	}
	pc.ostaje(false)
}

// Potvrda administratora vrijedi za opozive koje je vidio, a ne do nekog
// trenutka. Kad je sat računala koje je opozvalo išao naprijed ili kasni,
// kasniji opoziv svejedno djeluje.
func TestKasnijiOpozivDjelujeUzKriviSat(t *testing.T) {
	potvrdi := func(pc povijestClana) syncnet.Membership {
		pc.t.Helper()
		if _, err := gumbObnovi(pc.t, pc.p, pc.c.node.ID); neuspjelaObnova(err) {
			pc.t.Fatal(err)
		}
		pc.ostaje(true)
		saljeUpozorenje(pc.t, pc.p, UpozorenjeClanNakonOpoziva)
		return clanstvoKod(pc.t, pc.p, pc.c.node.ID)
	}
	t.Run("potvrđen je opoziv sa satom 40 dana naprijed", func(t *testing.T) {
		pc := bezPovijesti(t)
		r := rubniCvor(t, "ured-treci")
		primateljUMrezi(t, pc.a, r)
		o := potpisanaOvlast(t, pc.a.network.Private(), r.node.ID, r.javni(), odDanas(-300), odDanas(430))
		mr := clanstvoPrimateljaOd(t, r, o, pc.c.node.ID, pc.c.javni(), odDanas(-200))
		pc.stigne(mr)
		pc.obnovi(-50, mr)
		pc.stigne(pc.clanstvo(-49))
		op := opozivKljuca(r.node.key, pc.c.node.ID, pc.c.javni(), odDanas(40))
		op.IssuedAt = mr.IssuedAt
		primiOpoziv(t, pc.p, op.Potpisi(r.node.key))
		pc.obnovi(0.001, potvrdi(pc))
		pc.opozovi(0.0005)
		pc.ostaje(false)
	})
	t.Run("kasniji opoziv ima sat 40 dana unatrag", func(t *testing.T) {
		pc := bezPovijesti(t)
		pc.stigne(pc.clanstvo(-200))
		pc.opozovi(-100)
		primljeno := pc.clanstvo(-1)
		pc.stigne(primljeno)
		pc.p.zapamtiPotvrdu(ctxRub, primljeno.Signature)
		potvrdi(pc)
		pc.opozovi(-40)
		pc.ostaje(true) // ponovno primanje program ne povlači sam
		saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva, pc.c.node.ID)
	})
}

// Gumb Obnovi potvrđuje samo opozive koje je stranica pokazala. Kad je poslije
// otvaranja stranice stigao još koji, ništa se ne izda i ništa ne potvrdi dok
// se stranica ponovno ne otvori.
func TestGumbSaStareStranice(t *testing.T) {
	for ime, prije := range map[string]bool{"stranica bez opoziva": false, "stranica s ranijim opozivom": true} {
		t.Run(ime, func(t *testing.T) {
			pc := bezPovijesti(t)
			pc.stigne(pc.clanstvo(-200))
			if prije {
				pc.opozovi(-100)
				pc.stigne(pc.clanstvo(-50))
			}
			stranica, err := pc.p.NepotvrdjeniOpozivi(ctxRub)
			if err != nil || (len(stranica[pc.c.node.PublicKey()]) > 0) != prije {
				t.Fatalf("na stranici: %+v, %v", stranica, err)
			}
			pc.opozovi(-2)
			pc.stigne(pc.clanstvo(-1.9)) // obnova s računala koje za opoziv nije znalo
			n := verzijaZapisa(t, pc.p, EntityMemberships, pc.c.node.ID)
			_, err = pc.p.ObnoviClana(ctxRub, pc.c.node.ID, OznakeOpoziva(stranica[pc.c.node.PublicKey()])...)
			if !errors.Is(err, ErrNeprikazanOpoziv) || verzijaZapisa(t, pc.p, EntityMemberships, pc.c.node.ID) != n {
				t.Errorf("gumb sa stare stranice: %v", err)
			}
			saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva, pc.c.node.ID)
			if _, err := gumbObnovi(t, pc.p, pc.c.node.ID); err != nil {
				t.Errorf("gumb s nove stranice: %v", err)
			}
			saljeUpozorenje(t, pc.p, UpozorenjeClanNakonOpoziva)
		})
	}
}

// Opoziv koji stigne dok gumb Obnovi izdaje članstvo nije potvrđen, pa se i ta
// obnova povlači
func TestOpozivDokSeIzdajeNijePotvrdjen(t *testing.T) {
	pc := bezPovijesti(t)
	pc.stigne(pc.clanstvo(-200))
	pc.opozovi(-100)
	pc.stigne(pc.clanstvo(-50))
	pc.opozovi(-10)
	for _, naredba := range []string{
		`CREATE TABLE stize AS SELECT * FROM opozivi WHERE issued_at = (SELECT max(issued_at) FROM opozivi)`,
		`DELETE FROM record_versions WHERE entity_id IN (SELECT id FROM stize)`,
		`DELETE FROM opozivi WHERE id IN (SELECT id FROM stize)`,
		`CREATE TRIGGER stigne AFTER INSERT ON obnove_kljucem BEGIN INSERT INTO opozivi SELECT * FROM stize; END`,
	} {
		if _, err := pc.p.db.Exec(naredba); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gumbObnovi(t, pc.p, pc.c.node.ID); err != nil {
		t.Fatal(err)
	}
	if opozivi, err := pc.p.NepotvrdjeniOpozivi(ctxRub); err != nil || len(opozivi[pc.c.node.PublicKey()]) != 1 {
		t.Errorf("nepotvrđeni opozivi: %+v, %v", opozivi, err)
	}
	pc.ostaje(false)
}
