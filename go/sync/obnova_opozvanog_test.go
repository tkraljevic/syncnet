package sync

// Računalo s ključem mreže obnovi člana prije nego što do njega stigne opoziv:
// kad opoziv stigne, opozove i svoju obnovu. Svjesno ponovno primanje ostaje,
// a obnova za koju ne zna da je njegova samo se javlja.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// sKljucem je scenaOpoziva u kojoj i p ima kopiju ključa mreže
func sKljucem(t *testing.T) scenaOpoziva {
	t.Helper()
	brziScrypt(t)
	sc := novaScenaOpoziva(t)
	kopirajKljuc(t, sc.a, sc.p)
	return sc
}

// kopirajKljuc učita u b kopiju ključa mreže s a
func kopirajKljuc(t *testing.T, a, b *Service) {
	t.Helper()
	raw, _, err := a.KopijaKljucaMreze(ctxRub, lozinkaKopije)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.UcitajKopijuKljuca(ctxRub, raw, lozinkaKopije); err != nil {
		t.Fatal(err)
	}
}

// brojOpoziva je koliko opoziva ključa računala c zna s
func brojOpoziva(t *testing.T, s, c *Service) int {
	t.Helper()
	n := 0
	for _, vrsta := range []string{OpozivClanstva, OpozivOvlasti} {
		var m int
		od, do := rasponOznaka(vrsta, c.node.PublicKey())
		if err := s.db.QueryRow(`SELECT COUNT(DISTINCT entity_id) FROM record_versions WHERE entity = ? AND entity_id >= ? AND entity_id < ?`, EntityOpozivi, od, do).Scan(&m); err != nil {
			t.Fatal(err)
		}
		n += m
	}
	return n
}

// gumbObnovi: administrator na s otvori stranicu i uz računalo klikne Obnovi
func gumbObnovi(t *testing.T, s *Service, nodeID string) (syncnet.Membership, error) {
	t.Helper()
	opozivi, err := s.NepotvrdjeniOpozivi(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	kljuc := ""
	if c := clanS(t, s, nodeID); c != nil {
		kljuc = c.DeviceKey
	}
	return s.ObnoviClana(ctxRub, nodeID, OznakeOpoziva(opozivi[kljuc])...)
}

// primiPonovno: a nakon opoziva svjesno primi c-a, nekoliko sekundi poslije
// obnove na p
func primiPonovno(t *testing.T, a, c *Service) {
	t.Helper()
	poslije := time.Now().Add(5 * time.Second)
	m := potpisanoClanstvo(t, a.network.Private(), c.node.ID, c.javni(), poslije, poslije.Add(MembershipValidity))
	if err := a.saveMembership(ctxRub, m); err != nil {
		t.Fatal(err)
	}
	a.zapamtiPotvrdu(ctxRub, m.Signature)
}

// Obnova gumbom i na zahtjev: kad opoziv stigne, opozvani član ne prolazi
// ničija vrata, ni kad opoziv ide preko starijeg programa, ni kad stigne
// izravno, u oba smjera
func TestOpozivStigneNakonObnove(t *testing.T) {
	for ime, obnovi := range map[string]func(t *testing.T, sc scenaOpoziva){
		"gumb": func(t *testing.T, sc scenaOpoziva) {
			if _, err := sc.p.ObnoviClana(ctxRub, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
		},
		"zahtjev": func(t *testing.T, sc scenaOpoziva) {
			if err := sc.c.zatraziObnovuClana(ctxRub, sc.c.NetworkInfo()); err != nil {
				t.Fatal(err)
			}
			moraRazmijeniti(t, sc.c, sc.p)
			cekajDa(t, "obnova", func() bool { return rokClanstva(sc.p, sc.c.node.ID).After(sc.mc.ExpiresAt) })
		},
	} {
		for put, stigne := range map[string]func(t *testing.T, sc scenaOpoziva){
			"posrednik": func(t *testing.T, sc scenaOpoziva) { sc.opozivStigne(t) },
			"a zove p":  func(t *testing.T, sc scenaOpoziva) { moraRazmijeniti(t, sc.a, sc.p) },
			"p zove a":  func(t *testing.T, sc scenaOpoziva) { moraRazmijeniti(t, sc.p, sc.a) },
		} {
			t.Run(ime+", "+put, func(t *testing.T) {
				sc := sKljucem(t)
				sc.opozovi(t, sc.a)
				obnovi(t, sc)
				moraRazmijeniti(t, sc.p, sc.d) // obnova je već kod d
				stigne(t, sc)
				moraRazmijeniti(t, sc.p, sc.a)
				moraRazmijeniti(t, sc.p, sc.d)
				sc.opozvanVani(t)
				n := brojOpoziva(t, sc.p, sc.c)
				for range 2 { // ništa novo se ne piše
					moraRazmijeniti(t, sc.a, sc.p)
				}
				if m := brojOpoziva(t, sc.p, sc.c); m != n || n != 4 {
					t.Errorf("opoziva je %d, poslije %d, a treba 4", n, m)
				}
				for _, s := range []*Service{sc.a, sc.p} {
					saljeUpozorenje(t, s, UpozorenjeClanNakonOpoziva)
				}
				if c := clanS(t, sc.p, sc.c.node.ID); c != nil && c.Valid {
					t.Errorf("na popisu: %+v", c)
				}
			})
		}
	}
}

// Opoziv vrijedi i za ovlast za primanje i za njezinu obnovu, i kad je
// oduzeta samo ovlast: tada član ostaje
func TestOpozivObnovljeneOvlasti(t *testing.T) {
	for ime, opozovi := range map[string]func(a *Service, id string) ([]string, error){
		"član":   func(a *Service, id string) ([]string, error) { return a.RevokeMembership(ctxRub, id) },
		"ovlast": func(a *Service, id string) ([]string, error) { return a.OpozoviOvlast(ctxRub, id) },
	} {
		t.Run(ime, func(t *testing.T) {
			sc := sKljucem(t)
			stara := potpisanaOvlast(t, sc.a.network.Private(), sc.c.node.ID, sc.c.javni(), time.Now().Add(-700*dan), time.Now().Add(30*dan))
			for _, s := range []*Service{sc.a, sc.p, sc.c, sc.d} {
				if err := s.saveOvlast(ctxRub, stara); err != nil {
					t.Fatal(err)
				}
			}
			sc.a.satOpoziva = func() time.Time { return time.Now().Add(-10 * time.Second) }
			if _, err := opozovi(sc.a, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			if err := sc.c.zatraziObnovuClana(ctxRub, sc.c.NetworkInfo()); err != nil {
				t.Fatal(err)
			}
			moraRazmijeniti(t, sc.c, sc.p)
			kljuc := sc.c.node.PublicKey()
			cekajDa(t, "obnova ovlasti", func() bool {
				o := sc.p.ovlastZaObnovu(ctxRub, sc.c.node.ID, kljuc)
				return o != nil && o.IssuedAt.After(stara.IssuedAt)
			})
			sc.opozivStigne(t)
			for _, s := range []*Service{sc.a, sc.p, sc.d} {
				if o := s.ovlastZaObnovu(ctxRub, sc.c.node.ID, kljuc); o != nil {
					t.Errorf("%s: ovlast i dalje vrijedi: %+v", s.node.ID, o)
				}
				if got := pusta(t, s, sc.c); got != (ime == "ovlast") {
					t.Errorf("%s pušta člana: %v", s.node.ID, got)
				}
				saljeUpozorenje(t, s, UpozorenjeOvlastNakonOpoziva)
			}
		})
	}
}

// Primatelj opozove svog člana, a računalo s ključem mreže, koje to još ne
// zna, obnovilo ga je: opoziv primatelja ne pokriva članstvo ključem mreže, pa
// obnovu opoziva onaj tko ju je izdao
func TestOpozivPrimateljaNakonObnove(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	p, c := rubniCvor(t, "ured-b"), rubniCvor(t, "laptop-a")
	primateljUMrezi(t, a, p)
	mc := clanstvoPrimateljaOd(t, p, potpisanaOvlast(t, a.network.Private(), p.node.ID, p.javni(), time.Now().Add(-300*dan), time.Now().Add(430*dan)),
		c.node.ID, c.javni(), time.Now().Add(-200*dan))
	uMrezuS(t, p, c, mc)
	mrezaNaPetlji(t, []*Service{a, p, c}, clanstvoKod(t, a, a.node.ID), clanstvoKod(t, a, p.node.ID), mc)
	if _, err := a.ObnoviClana(ctxRub, c.node.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RevokeMembership(ctxRub, c.node.ID); err != nil {
		t.Fatal(err)
	}
	if !pusta(t, a, c) {
		t.Fatal("prije opoziva član ulazi")
	}
	moraRazmijeniti(t, p, a)
	moraRazmijeniti(t, a, p)
	if pusta(t, a, c) || pusta(t, p, c) {
		t.Error("član kojeg je opozvao njegov primatelj i dalje ulazi")
	}
}

// Računalo koje je a nakon opoziva svjesno ponovno primio ostaje član, i kad p
// opoziv i primanje dobije zajedno i kad primanje stigne poslije
func TestSvjesnoPrimanjeNakonOpozivaOstaje(t *testing.T) {
	for ime, redom := range map[string]bool{"zajedno": false, "jedno po jedno": true} {
		t.Run(ime, func(t *testing.T) {
			sc := sKljucem(t)
			sc.opozovi(t, sc.a)
			if _, err := sc.p.ObnoviClana(ctxRub, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			if redom {
				moraRazmijeniti(t, sc.a, sc.p)
			}
			prije := brojOpoziva(t, sc.p, sc.c)
			primiPonovno(t, sc.a, sc.c)
			for _, par := range [][2]*Service{{sc.a, sc.p}, {sc.p, sc.a}, {sc.a, sc.d}, {sc.p, sc.d}} {
				moraRazmijeniti(t, par[0], par[1])
			}
			for _, s := range []*Service{sc.a, sc.p, sc.d} {
				if !pusta(t, s, sc.c) {
					t.Errorf("%s ne pušta ponovno primljenog člana", s.node.ID)
				}
			}
			if n := brojOpoziva(t, sc.p, sc.c); redom && (n != 4 || prije != 4) || !redom && n != 2 {
				t.Errorf("opoziva je %d, prije primanja %d", n, prije)
			}
			for _, s := range []*Service{sc.a, sc.p} { // i ondje gdje je primljen, dok se ne potvrdi
				saljeUpozorenje(t, s, UpozorenjeClanNakonOpoziva, sc.c.node.ID)
				if _, err := gumbObnovi(t, s, sc.c.node.ID); neuspjelaObnova(err) {
					t.Fatal(err)
				}
				saljeUpozorenje(t, s, UpozorenjeClanNakonOpoziva)
			}
		})
	}
}

// Obnova koju program nije zapamtio (od prije nadogradnje) se ne opoziva
// sama, nego se javlja na računalima s ključem mreže, dok se računalo ne
// opozove ili se ne potvrdi da ostaje. Novi opoziv se opet javi.
func TestObnovaOdPrijeNadogradnjeSeJavlja(t *testing.T) {
	sc := sKljucem(t)
	sc.opozovi(t, sc.a)
	if _, err := sc.p.ObnoviClana(ctxRub, sc.c.node.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.p.db.Exec(`DELETE FROM obnove_kljucem`); err != nil {
		t.Fatal(err)
	}
	sc.opozivStigne(t)
	if n := brojOpoziva(t, sc.p, sc.c); n != 2 || !pusta(t, sc.d, sc.c) {
		t.Errorf("opoziva je %d, a obnova koja nije zapamćena ostaje", n)
	}
	saljeUpozorenje(t, sc.a, UpozorenjeClanNakonOpoziva, sc.c.node.ID)
	saljeUpozorenje(t, ponovnoPokrenut(t, sc.p), UpozorenjeClanNakonOpoziva, sc.c.node.ID)
	saljeUpozorenje(t, sc.d, UpozorenjeClanNakonOpoziva) // bez ključa mreže
	// potvrda gumbom, i kad je članstvo izdano isti dan; dalje vrijedi kao i inače
	if _, err := gumbObnovi(t, sc.p, sc.c.node.ID); neuspjelaObnova(err) {
		t.Fatal(err)
	}
	if _, err := sc.p.ObnoviClana(ctxRub, sc.c.node.ID); !errors.Is(err, errNeProduzuje) {
		t.Fatalf("očekivana je obnova koja ne produljuje rok: %v", err)
	}
	saljeUpozorenje(t, sc.p, UpozorenjeClanNakonOpoziva)
	if _, err := sc.a.RevokeMembership(ctxRub, sc.c.node.ID); err != nil {
		t.Fatal(err)
	}
	saljeUpozorenje(t, sc.a, UpozorenjeClanNakonOpoziva)
}

// Ovlast dana nakon oduzimanja javlja se na računalima s ključem mreže, i ondje
// gdje je dana, dok se ne potvrdi
func TestOvlastNakonOduzimanjaSeJavlja(t *testing.T) {
	sc := sKljucem(t)
	for range 2 {
		if _, err := sc.a.IzdajOvlast(ctxRub, sc.c.node.ID); err != nil {
			t.Fatal(err)
		}
		if n := brojOpoziva(t, sc.a, sc.c); n == 0 {
			if _, err := sc.a.OpozoviOvlast(ctxRub, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	moraRazmijeniti(t, sc.a, sc.p)
	for _, s := range []*Service{sc.a, sc.p} {
		saljeUpozorenje(t, s, UpozorenjeOvlastNakonOpoziva, sc.c.node.ID)
		if _, err := gumbObnovi(t, s, sc.c.node.ID); err != nil {
			t.Fatal(err)
		}
		saljeUpozorenje(t, s, UpozorenjeOvlastNakonOpoziva)
	}
}

// Računalo s ključem mreže koje je opozvano, a samo sebe je obnovilo prije
// nego što je opoziv stigao, opozove i tu obnovu
func TestOpozvanoRacunaloSKljucemObnoviloSebe(t *testing.T) {
	sc := sKljucem(t)
	sc.a.satOpoziva = func() time.Time { return time.Now().Add(-10 * time.Second) }
	// članstvo i ovlast koje ima p izdani su prije opoziva
	prije := time.Now().Add(-time.Hour)
	m := potpisanoClanstvo(t, sc.a.network.Private(), sc.p.node.ID, sc.p.javni(), prije, prije.Add(20*dan))
	for _, s := range []*Service{sc.a, sc.p} {
		if _, err := s.db.Exec(`DELETE FROM record_versions WHERE entity_id = ?; DELETE FROM ovlasti`, sc.p.node.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.saveMembership(ctxRub, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sc.p.ZatraziObnovu(ctxRub); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.a.RevokeMembership(ctxRub, sc.p.node.ID); err != nil {
		t.Fatal(err)
	}
	if !pusta(t, sc.p, sc.p) {
		t.Fatal("obnova prije opoziva vrijedi")
	}
	razmijeniOpozive(t, sc.a, sc.p)
	sc.p.opozoviSvojeObnove(ctxRub)
	if pusta(t, sc.p, sc.p) {
		t.Error("obnova opozvanog računala i dalje vrijedi")
	}
	// bez valjanog članstva izdavanje sebi nije obnova
	zapamceno := func() (n int) {
		if err := sc.p.db.QueryRow(`SELECT COUNT(*) FROM obnove_kljucem`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	n := zapamceno()
	if _, err := sc.p.ZatraziObnovu(ctxRub); err != nil || zapamceno() != n {
		t.Errorf("izdavanje sebi nakon opoziva zapamćeno je kao obnova: %v", err)
	}
}

// Kad upis ili čitanje ne uspije, opoziv obnove stigne uz sljedeću razmjenu, i
// nakon ponovnog pokretanja; do tada ništa nije upisano napola
func TestOpozivObnovePokusavaSeOpet(t *testing.T) {
	for ime, kvar := range map[string][3]string{
		"opoziv":   {"INSERT", "opozivi", ""},
		"članstvo": {"DELETE", "memberships", ""},
		"ovlast":   {"DELETE", "ovlasti", ""},
	} {
		t.Run(ime, func(t *testing.T) {
			sc := sKljucem(t)
			if _, err := sc.p.IzdajOvlast(ctxRub, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := sc.p.ObnoviClana(ctxRub, sc.c.node.ID); err != nil {
				t.Fatal(err)
			}
			sc.opozovi(t, sc.a)
			if _, err := sc.p.rec.Apply(ctxRub, verzijeEntiteta(t, sc.a, EntityOpozivi)); err != nil {
				t.Fatal(err)
			}
			kvarUpisa(t, sc.p, kvar[0], kvar[1], kvar[2])
			sc.p.opozoviSvojeObnove(ctxRub)
			if n := brojOpoziva(t, sc.p, sc.c); n != 2 {
				t.Errorf("uz kvar je opoziva %d, a treba 2", n)
			}
			if _, err := sc.p.db.Exec(fmt.Sprintf(`DROP TRIGGER kvar_%d`, brojKvarova)); err != nil {
				t.Fatal(err)
			}
			p := ponovnoPokrenut(t, sc.p)
			p.network = sc.p.network
			p.obnovaUzRazmjenu(ctxRub, syncOutcome{})
			if n := brojOpoziva(t, p, sc.c); n != 4 || pusta(t, p, sc.c) {
				t.Errorf("nakon ponovnog pokretanja opoziva je %d", n)
			}
			if o, err := p.getOvlast(ctxRub, sc.c.node.ID); o != nil || err != nil {
				t.Errorf("ovlast je ostala: %+v, %v", o, err)
			}
		})
	}
}

// Kad se nešto ne da pročitati, ništa se ne opoziva: nepoznato nije opozvano
func TestOpozivObnoveBezCitanja(t *testing.T) {
	for _, tablica := range []string{"obnove_kljucem", "memberships", "ovlasti", "opozivi", "svjesne_potvrde"} {
		sc := sKljucem(t)
		sc.opozovi(t, sc.a)
		if _, err := sc.p.ObnoviClana(ctxRub, sc.c.node.ID); err != nil {
			t.Fatal(err)
		}
		razmijeniOpozive(t, sc.a, sc.p)
		pokvariTablicu(t, sc.p, tablica)
		sc.p.opozoviSvojeObnove(ctxRub)
		if n, want := brojOpoziva(t, sc.p, sc.c), map[bool]int{true: 4, false: 2}[tablica == "svjesne_potvrde"]; n != want {
			t.Errorf("bez tablice %s opoziva je %d, a treba %d", tablica, n, want)
		}
		sc.p.zapamtiPotvrdu(ctxRub, "potpis") // samo dnevnik
		if u := sc.p.upozorenjaNakonOpoziva(ctxRub); len(u) > 1 {
			t.Errorf("bez tablice %s: %+v", tablica, u)
		}
	}
	// redak koji se ne da pročitati nije obnova, a kriva vrijednost je greška
	a := rubnaMreza(t, "cvor-a")
	if _, err := a.db.Exec(`INSERT INTO obnove_kljucem VALUES ('1', 'clanstvo', '{', '{}'), ('2', 'ovlast', '{', '{}')`); err != nil {
		t.Fatal(err)
	}
	if o, err := a.obnoveKljucem(ctxRub, a.network.Public); len(o) != 0 || err != nil {
		t.Errorf("obnove: %+v, %v", o, err)
	}
	if _, err := a.db.Exec(`INSERT INTO svjesne_potvrde VALUES (NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.svjesnePotvrde(ctxRub); err == nil {
		t.Error("nečitljiva potvrda administratora nije greška")
	}
	samotnjak := rubniCvor(t, "samotnjak")
	samotnjak.opozoviSvojeObnove(ctxRub)
	if u := samotnjak.upozorenjaNakonOpoziva(ctxRub); u != nil {
		t.Errorf("bez mreže: %+v", u)
	}
}

// Red tablice koji glasi na drugi ključ istog imena opoziv obnove ne dira
func TestOpozivObnoveNeDiraDrugiKljuc(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "laptop-a")
	primateljUMrezi(t, a, b)
	if err := a.uTransakciji(ctxRub, func(tx *sql.Tx) error {
		return a.zapisiOpoziveObnove(ctxRub, tx, a.network.Private(), b.node.ID, "drugi",
			map[string]time.Time{OpozivClanstva: time.Now(), OpozivOvlasti: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	if m, err := a.getMembership(ctxRub, b.node.ID); m == nil || err != nil {
		t.Errorf("članstvo: %+v, %v", m, err)
	}
	if o, err := a.getOvlast(ctxRub, b.node.ID); o == nil || err != nil {
		t.Errorf("ovlast: %+v, %v", o, err)
	}
}

// Ovlast izdana sekundu poslije obnove članstva opoziva se s njom, a ona koja
// je već opozvana trenutak ne pomiče
func TestOpozivObnovePokrivaKasnijuOvlast(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "laptop-a")
	sada := time.Now().Truncate(time.Second)
	kasnija := potpisanaOvlast(t, a.network.Private(), b.node.ID, b.javni(), sada.Add(time.Second), sada.Add(dan))
	opozvana := potpisanaOvlast(t, a.network.Private(), b.node.ID, b.javni(), sada.Add(time.Minute), sada.Add(dan))
	st := &stanjePotvrda{potvrde: []izdanaPotvrda{potvrdaOvlasti(a.network.Public, kasnija)}}
	if got := st.zadnjaNeopozvana(sada); !got.Equal(kasnija.IssuedAt) {
		t.Errorf("trenutak %v, a treba %v", got, kasnija.IssuedAt)
	}
	st.potvrde = []izdanaPotvrda{potvrdaOvlasti(a.network.Public, opozvana)}
	st.opozivi = []Opoziv{Opoziv{Vrsta: OpozivOvlasti, NodeID: b.node.ID, PublicKey: b.node.PublicKey(), IssuedAt: opozvana.IssuedAt,
		OpozvanoAt: sada, Opozvao: a.node.ID}.Potpisi(a.network.Private())}
	if got := st.zadnjaNeopozvana(sada); !got.Equal(sada) {
		t.Errorf("trenutak %v, a treba %v", got, sada)
	}
}

// Nečitljiv redak opoziva jednog računala ne zaustavlja opoziv obnove drugih.
// I njegova se obnova opozove kad opoziv stoji u knjizi; kad ga ni ondje nema,
// ostaje mu zatvoren pristup.
func TestNecitljivOpozivNeZaustavljaOstale(t *testing.T) {
	for ime, sl := range map[string]struct {
		brisi string
		treba int
	}{
		"u knjizi":       {"", 4},
		"samo u tablici": {`DELETE FROM record_versions WHERE entity = 'opozivi' AND instr(entity_id, ?) > 0`, 0},
	} {
		t.Run(ime, func(t *testing.T) {
			sc := sKljucem(t)
			e := rubniCvor(t, "laptop-h")
			me := potpisanoClanstvo(t, sc.a.network.Private(), e.node.ID, e.javni(), odDanas(-200), odDanas(165))
			for _, s := range []*Service{sc.a, sc.p} {
				if err := s.saveMembership(ctxRub, me); err != nil {
					t.Fatal(err)
				}
			}
			sc.a.satOpoziva = func() time.Time { return time.Now().Add(-10 * time.Second) }
			for _, s := range []*Service{sc.c, e} {
				if _, err := sc.p.ObnoviClana(ctxRub, s.node.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := sc.a.RevokeMembership(ctxRub, s.node.ID); err != nil {
					t.Fatal(err)
				}
				for _, v := range verzijeEntiteta(t, sc.a, EntityOpozivi) {
					var op Opoziv
					if err := json.Unmarshal(v.Payload, &op); err != nil {
						t.Fatal(err)
					}
					primiOpoziv(t, sc.p, op)
				}
			}
			if _, err := sc.p.db.Exec(`UPDATE opozivi SET opozvano_at = 'jučer' WHERE public_key = ?`, e.node.PublicKey()); err != nil {
				t.Fatal(err)
			}
			if sl.brisi != "" {
				if _, err := sc.p.db.Exec(sl.brisi, e.node.PublicKey()); err != nil {
					t.Fatal(err)
				}
			}
			sc.p.opozoviSvojeObnove(ctxRub)
			if n := brojOpoziva(t, sc.p, sc.c); n != 4 {
				t.Errorf("opoziva računala s čitljivim opozivom je %d, a treba 4", n)
			}
			if n := brojOpoziva(t, sc.p, e); n != sl.treba {
				t.Errorf("opoziva računala s nečitljivim opozivom je %d, a treba %d", n, sl.treba)
			}
			if pusta(t, sc.p, sc.c) || pusta(t, sc.p, e) {
				t.Error("opozvano računalo ulazi")
			}
		})
	}
}

// Obnova koja se ne da zapamtiti nije ni izdana: inače je opoziv ne bi povukao
func TestObnovaKojaSeNeZapamtiNijeIzdana(t *testing.T) {
	pc := bezPovijesti(t)
	m0 := pc.clanstvo(-200)
	pc.stigne(m0)
	for _, tablica := range []string{"obnove_kljucem", "memberships"} {
		kvarUpisa(t, pc.p, "INSERT", tablica, "")
		if err := pc.p.upisiObnovljeno(ctxRub, pc.clanstvo(-1), m0); err == nil {
			t.Errorf("kvar tablice %s nije greška", tablica)
		}
		if n := verzijaZapisa(t, pc.p, EntityMemberships, pc.c.node.ID); n != 1 {
			t.Errorf("uz kvar tablice %s upisano je članstava %d", tablica, n)
		}
	}
}

// Ovlast se ne obnavlja računalu koje više nije član
func TestOvlastBezClanstvaSeNeObnavlja(t *testing.T) {
	pc := bezPovijesti(t)
	o := potpisanaOvlast(t, pc.a.network.Private(), pc.c.node.ID, pc.c.javni(), odDanas(-700), odDanas(30))
	if err := pc.p.obnoviOvlast(ctxRub, o); !neuspjelaObnova(err) {
		t.Errorf("obnova ovlasti računala koje nije član: %v", err)
	}
	if got, err := pc.p.getOvlast(ctxRub, pc.c.node.ID); got != nil || err != nil {
		t.Errorf("ovlast: %+v, %v", got, err)
	}
}

// Redak tablice obnova koji nije tekst je greška, pa se ništa ne opoziva
func TestObnoveKljucemNecitljivRedak(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	if _, err := a.db.Exec(`DROP TABLE obnove_kljucem; CREATE TABLE obnove_kljucem (potpis TEXT, vrsta TEXT, obnova TEXT, osnova TEXT);
		INSERT INTO obnove_kljucem VALUES ('1', 'clanstvo', NULL, '{}')`); err != nil {
		t.Fatal(err)
	}
	if o, err := a.obnoveKljucem(ctxRub, a.network.Public); o != nil || err == nil {
		t.Errorf("obnove: %+v, %v", o, err)
	}
}

// Kad se opozivi ne daju pročitati ni iz tablice ni iz knjige, to je greška, a
// ne računalo bez opoziva
func TestStanjaBezIjednogOpozivaJeGreska(t *testing.T) {
	sc := sKljucem(t)
	stanja := stanjaPotvrda{}
	stanja.za(OpozivClanstva, sc.c.node.PublicKey())
	ctx, otkazi := context.WithCancel(ctxRub)
	otkazi()
	if err := sc.a.dodajOpozive(ctx, stanja); err == nil {
		t.Error("greška baze je prešućena")
	}
}
