package sync

// Članstvo ili ovlast koji se ne daju pročitati ne vrijede, a ostali rade kao
// i prije; nečitljiv opoziv se javi. Greška baze ostaje greška.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// necitljivaVerzija je verzija potvrde koju je napisao i potpisao član s,
// sa sadržajem koji je JSON, a ne da se pročitati kao potvrda
func necitljivaVerzija(t *testing.T, s *Service, entitet, oznaka string) ledger.Version {
	t.Helper()
	v := potpisanaProbe(t, s.node.key, s.node.ID, entitet, oznaka, `{"issuedAt":"jučer"}`)
	if n, err := s.rec.Apply(ctxRub, []ledger.Version{v}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	return v
}

// upozorenje je upozorenje vrste s ploče računala s, ili nil
func upozorenjeVrste(t *testing.T, s *Service, vrsta VrstaUpozorenja) *Upozorenje {
	t.Helper()
	st, err := s.Status(ctxRub, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range st.Upozorenja {
		if u.Vrsta == vrsta {
			return &u
		}
	}
	return nil
}

// saljeUpozorenje provjeri da ploča nosi upozorenje vrste baš za ta računala
// (bez imena: da ga nema)
func saljeUpozorenje(t *testing.T, s *Service, vrsta VrstaUpozorenja, imena ...string) {
	t.Helper()
	u := upozorenjeVrste(t, s, vrsta)
	if len(imena) == 0 && u != nil || len(imena) > 0 && (u == nil || !slices.Equal(u.Imena, imena) || u.Broj != len(imena)) {
		t.Errorf("%s, upozorenje %s: %+v, a treba %v", s.node.ID, vrsta, u, imena)
	}
}

// clanS je računalo s popisa članova
func clanS(t *testing.T, s *Service, id string) *Member {
	t.Helper()
	clanovi, err := s.ListMembers(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range clanovi {
		if m.DeviceID == id {
			return &m
		}
	}
	return nil
}

// Jedan redak članstva ili ovlasti koji se ne da pročitati ne zaustavlja
// ostale: drugi i dalje ulaze, primaju se i opozivaju. Kad računalu ostane samo
// takav zapis, ne ulazi, a na popisu piše zašto.
func TestNecitljivRedakNeZaustavljaOstale(t *testing.T) {
	for ime, upit := range map[string]string{
		"ovlast u članstvu": `UPDATE memberships SET primatelj = '{' WHERE node_id = 'laptop-x'`,
		"tekst":             `UPDATE memberships SET issued_at = 'jučer' WHERE node_id = 'laptop-x'`,
		"broj":              `UPDATE memberships SET expires_at = 7 WHERE node_id = 'laptop-x'`,
		"ovlast":            `UPDATE ovlasti SET issued_at = 'jučer' WHERE node_id = 'laptop-x'`,
		"broj u ovlasti":    `UPDATE ovlasti SET issued_at = 7 WHERE node_id = 'laptop-x'`,
	} {
		t.Run(ime, func(t *testing.T) {
			ovlast := strings.Contains(upit, "UPDATE ovlasti")
			osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
			b, x := cl[0], cl[1]
			if _, err := osn.IzdajOvlast(ctxRub, "laptop-x"); err != nil {
				t.Fatal(err)
			}
			if _, err := osn.db.Exec(upit); err != nil {
				t.Fatal(err)
			}
			saljeUpozorenje(t, osn, UpozorenjeRedakNecitljiv, "laptop-x")
			if !pusta(t, osn, x) {
				t.Error("članstvo iz knjige vrijedi i kad se redak ne da pročitati")
			}
			if _, err := osn.db.Exec(`DELETE FROM record_versions WHERE entity_id = 'laptop-x'`); err != nil {
				t.Fatal(err)
			}
			osn = ponovnoPokrenut(t, osn)
			if !pusta(t, osn, b) || !ovlast == pusta(t, osn, x) {
				t.Error("ulaze krivi članovi")
			}
			if c := clanS(t, osn, "laptop-x"); !ovlast && (c == nil || c.Valid || c.ZastoNevazi != NevaziClanstvoNecitljivo || c.OvlastDrugomKljucu) {
				t.Errorf("na popisu: %+v", c)
			}
			if _, err := osn.izdajClanstvo(ctxRub, "novo-c", rubniCvor(t, "novo-c").javni()); err != nil {
				t.Errorf("primanje: %v", err)
			}
			if _, err := osn.RevokeMembership(ctxRub, "laptop-b"); err != nil || pusta(t, osn, b) {
				t.Errorf("opoziv drugog računala: %v", err)
			}
			if ovlast { // redak se miče i kad se ne da pročitati
				if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil || pusta(t, osn, x) {
					t.Errorf("opoziv računala s nečitljivom ovlašću: %v", err)
				}
			} else {
				primiIzravno(t, osn, x)
				if !pusta(t, osn, x) {
					t.Error("ponovno primljeno računalo ne ulazi")
				}
			}
			saljeUpozorenje(t, osn, UpozorenjeRedakNecitljiv)
		})
	}
}

// Nečitljivo članstvo ili ovlast koji stignu razmjenom ne smetaju članovima
// ni jednog računala, ni nakon ponovnog pokretanja. Ploča ih pokaže dok
// računalo nema valjanu potvrdu.
func TestNecitljivaVerzijaPotvrde(t *testing.T) {
	for _, entitet := range []string{EntityMemberships, EntityOvlasti} {
		for _, prvi := range []bool{true, false} {
			osn, cl := mrezaPotvrda(t, "laptop-b", "ured-c")
			b, c := cl[0], cl[1]
			necitljivaVerzija(t, b, entitet, "laptop-b")
			necitljivaVerzija(t, b, entitet, "laptop-y")
			if prvi {
				razgovaraj(t, b, c)
				razgovaraj(t, c, osn)
			} else {
				razgovaraj(t, osn, b)
				razgovaraj(t, osn, c)
			}
			ceka := []string{"laptop-b", "laptop-y"} // b nema ovlast
			if entitet == EntityMemberships {
				ceka = ceka[1:] // b ima i valjano članstvo
			}
			for _, s := range []*Service{osn, ponovnoPokrenut(t, osn), c} {
				if !pusta(t, s, b) || !pusta(t, s, c) {
					t.Errorf("%s: članovi ne ulaze", s.node.ID)
				}
				saljeUpozorenje(t, s, UpozorenjePotvrdaNecitljiva, ceka...)
			}
			if m := clanS(t, osn, "laptop-y"); entitet == EntityMemberships && (m == nil || m.Valid || m.ZastoNevazi != NevaziClanstvoNecitljivo) {
				t.Errorf("na popisu: %+v", m)
			}
			for _, id := range ceka {
				if entitet == EntityMemberships {
					primiIzravno(t, osn, rubniCvor(t, id))
				} else if id == "laptop-b" {
					if _, err := osn.IzdajOvlast(ctxRub, id); err != nil {
						t.Fatal(err)
					}
				}
			}
			if entitet == EntityMemberships {
				ceka = nil
			} else {
				ceka = ceka[1:]
			}
			saljeUpozorenje(t, osn, UpozorenjePotvrdaNecitljiva, ceka...)
		}
	}
}

// Opoziv iz knjige koji se ne da pročitati ne isključuje nikoga, jer ga
// može napisati svaki član, ali ploča kaže na koga se odnosi. Nestane kad se
// računalo opozove ili mu se članstvo obnovi.
func TestNecitljivOpozivIzKnjige(t *testing.T) {
	for _, kraj := range []string{"opoziv", "obnova"} {
		osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
		b, x := cl[0], cl[1]
		if _, err := osn.IzdajOvlast(ctxRub, "laptop-x"); err != nil {
			t.Fatal(err)
		}
		saljeUpozorenje(t, osn, UpozorenjeOpozivNeVrijedi)
		// potvrde su izdane na punu sekundu, a opoziv je poslije njih
		for _, vrsta := range []string{OpozivClanstva, OpozivOvlasti} {
			necitljivaVerzija(t, b, EntityOpozivi, vrsta+":"+x.node.PublicKey()+":1:ab")
			necitljivaVerzija(t, b, EntityOpozivi, vrsta+":nepoznat-kljuc:1:ab")
		}
		razgovaraj(t, b, osn)
		osn = ponovnoPokrenut(t, osn)
		if !pusta(t, osn, x) || osn.ovlastZaObnovu(ctxRub, "laptop-x", x.node.PublicKey()) == nil {
			t.Error("nečitljiv opoziv isključio je člana")
		}
		saljeUpozorenje(t, osn, UpozorenjeOpozivNeVrijedi, "laptop-x")
		if kraj == "opoziv" {
			if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
				t.Fatal(err)
			}
		} else {
			poslije := time.Now().Add(2 * time.Second)
			if err := osn.saveMembership(ctxRub, potpisanoClanstvo(t, osn.network.Private(), "laptop-x", x.javni(), poslije, poslije.Add(MembershipValidity))); err != nil {
				t.Fatal(err)
			}
			if _, err := osn.OpozoviOvlast(ctxRub, "laptop-x"); err != nil {
				t.Fatal(err)
			}
		}
		saljeUpozorenje(t, osn, UpozorenjeOpozivNeVrijedi)
	}
}

// Redak opoziva koji se ne da pročitati zatvara pristup tom ključu, ploča to
// kaže, a ostali članovi i dalje ulaze. Redak s nemogućim vremenom ne zatvara
// kad ispravan opoziv ima knjiga.
func TestNecitljivRedakOpozivaZatvara(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
		t.Fatal(err)
	}
	m := primiIzravno(t, osn, x) // ponovno primljen: stari opoziv ga ne dira
	if !pusta(t, osn, x) {
		t.Fatal("ponovno primljeno računalo ne ulazi")
	}
	for upit, zatvara := range map[string]bool{
		`UPDATE opozivi SET opozvano_at = '10000-01-01 00:30:00 +0000 UTC'`: false,
		`UPDATE opozivi SET opozvano_at = 'jučer'`:                          true,
	} {
		if _, err := osn.db.Exec(upit); err != nil {
			t.Fatal(err)
		}
		if pusta(t, osn, x) == zatvara || !pusta(t, osn, b) {
			t.Errorf("%s: ulaz %s", upit, m.DeviceID)
		}
		if zatvara {
			saljeUpozorenje(t, osn, UpozorenjeOpozivZatvara, "laptop-x")
		} else {
			saljeUpozorenje(t, osn, UpozorenjeOpozivZatvara)
		}
	}
}

// Greška baze nije nečitljiv zapis: popis je greška, a ne prazan
func TestGreskaBazeNijeNecitljivZapis(t *testing.T) {
	osn, _ := mrezaPotvrda(t, "laptop-b")
	prekinut, prekini := context.WithCancel(ctxRub)
	prekini()
	for ime, citaj := range map[string]func(context.Context) error{
		"članstva": func(ctx context.Context) error { _, err := osn.svaClanstva(ctx); return err },
		"ovlasti":  func(ctx context.Context) error { _, err := osn.sveOvlasti(ctx); return err },
		"popis":    func(ctx context.Context) error { _, err := osn.ListMembers(ctx); return err },
		"verzije": func(ctx context.Context) error {
			_, _, err := necitljiveVerzije[Opoziv](ctx, osn, EntityOpozivi)
			return err
		},
	} {
		if citaj(prekinut) == nil {
			t.Errorf("%s: prekinuto čitanje nije greška", ime)
		}
		if err := citaj(ctxRub); err != nil {
			t.Errorf("%s: %v", ime, err)
		}
	}
	// baza koja stane usred čitanja: nijedan redak se ne uzima
	if _, err := osn.db.Exec(`DROP TABLE memberships; CREATE VIEW memberships AS
		SELECT 'laptop-b' node_id, '' public_key, '' network, '' issued_by, 'jučer' issued_at, '' expires_at, '' signature, '' primatelj
		UNION ALL SELECT 'laptop-c', json('{'), '', '', '', '', '', ''`); err != nil {
		t.Fatal(err)
	}
	if m, err := osn.svaClanstva(ctxRub); err == nil || m != nil {
		t.Errorf("prekid usred čitanja: %v, %v", m, err)
	}
	if citljivi, necitljivi, err := tablicaClanstava.redovi(ctxRub, osn, osn.db, ""); err == nil || citljivi != nil || necitljivi != nil {
		t.Errorf("prekid iza prvog retka: %v, %v, %v", citljivi, necitljivi, err)
	}
	if _, _, err := osn.necitljivaClanstva(ctxRub); err == nil {
		t.Error("nečitljiva članstva bez greške")
	}
	if _, err := osn.ListMembers(ctxRub); err == nil {
		t.Error("popis članova bez greške")
	}
	if u := osn.upozorenjaNecitljivih(ctxRub); u != nil {
		t.Errorf("upozorenja bez članstava: %+v", u)
	}
}

// Popis članova je greška i kad se ne daju pročitati samo ovlasti ili
// knjiga; upozorenje nosi najviše pet imena i ukupan broj
func TestUpozorenjeNecitljivihRubovi(t *testing.T) {
	osn, _ := mrezaPotvrda(t, "laptop-b")
	if u := osn.upozorenjeImena(ctxRub, UpozorenjeOpozivZatvara, []string{"g", "f", "e", "d", "c", "b", "a", "a"}); !reflect.DeepEqual(u,
		[]Upozorenje{{Vrsta: UpozorenjeOpozivZatvara, Imena: []string{"a", "b", "c", "d", "e"}, Broj: 7}}) {
		t.Errorf("upozorenje: %+v", u)
	}
	// verzija kojoj se ni redak ne da pročitati
	if _, err := osn.db.Exec(`UPDATE record_versions SET archived = 'da' WHERE entity = ?`, EntityMemberships); err != nil {
		t.Fatal(err)
	}
	if _, err := osn.ListMembers(ctxRub); err == nil {
		t.Error("popis članova bez knjige nije greška")
	}
	pokvariTablicu(t, osn, "ovlasti")
	if u := osn.upozorenjaNecitljivih(ctxRub); u != nil {
		t.Errorf("upozorenja bez ovlasti: %+v", u)
	}
}

// Računalo izvan mreže gleda i ime i ključ iz retka koji se inače ne da
// pročitati: tuđi ključ pod njegovim imenom i dalje se vidi.
func TestDrugiKljucIzNecitljivogRetka(t *testing.T) {
	osn, _ := mrezaPotvrda(t, "laptop-b")
	if _, err := osn.db.Exec(`DELETE FROM record_versions; UPDATE memberships SET issued_at = 'jučer', public_key = 'drugi' WHERE node_id = 'laptop-b'`); err != nil {
		t.Fatal(err)
	}
	clanstva, err := osn.clanstvaBezMreze(ctxRub)
	if err != nil || !imaDrugiKljuc(clanstva, "laptop-b", "prvi") {
		t.Errorf("članstva: %+v, %v", clanstva, err)
	}
}

// necitljivaOd upiše u knjigu računala s nečitljivu verziju potvrde nastalu u
// trenutku kad, od nekog drugog računala
func necitljivaOd(t *testing.T, s *Service, entitet, oznaka string, kad time.Time) {
	t.Helper()
	v := ledger.Version{VersionID: oznakaZaVrijeme(t, kad), Entity: entitet, EntityID: oznaka, NodeID: "ured-c",
		Payload: json.RawMessage(`{"issuedAt":"jučer"}`), CreatedAt: kad.UTC(), SchemaVersion: 1}
	if n, err := s.rec.Apply(ctxRub, []ledger.Version{v}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
}

// Nečitljivo članstvo ili ovlast računala koje ne postoji nitko ne može ni
// primiti ni opozvati, pa upozorenje i redak na popisu nestanu sami
func TestNecitljivaPotvrdaNestajeZaMjesec(t *testing.T) {
	for _, entitet := range []string{EntityMemberships, EntityOvlasti} {
		osn, _ := mrezaPotvrda(t, "laptop-b")
		necitljivaOd(t, osn, entitet, "izmisljeno-racunalo", odDanas(-31))
		saljeUpozorenje(t, osn, UpozorenjePotvrdaNecitljiva)
		if c := clanS(t, osn, "izmisljeno-racunalo"); c != nil {
			t.Errorf("na popisu: %+v", c)
		}
		necitljivaOd(t, osn, entitet, "izmisljeno-racunalo", odDanas(-29))
		saljeUpozorenje(t, osn, UpozorenjePotvrdaNecitljiva, "izmisljeno-racunalo")
	}
}

// Gumb Obnovi na računalu s ključem mreže makne upozorenje o nečitljivom
// opozivu i o nečitljivom retku, i za ovlast, i kad je članstvo mlađe od dana.
// Bez takvog razloga gumb istog dana ne izdaje ništa.
func TestGumbObnoviMiceUpozorenjeIstogDana(t *testing.T) {
	prijeDvaSata := time.Now().Add(-2 * time.Hour)
	for ime, sl := range map[string]struct {
		vrsta   VrstaUpozorenja
		pokvari func(t *testing.T, s, x *Service)
	}{
		"opoziv članstva": {UpozorenjeOpozivNeVrijedi, func(t *testing.T, s, x *Service) {
			necitljivaOd(t, s, EntityOpozivi, OpozivClanstva+":"+x.node.PublicKey()+":1:ab", time.Now().Add(-time.Hour))
		}},
		"opoziv ovlasti": {UpozorenjeOpozivNeVrijedi, func(t *testing.T, s, x *Service) {
			necitljivaOd(t, s, EntityOpozivi, OpozivOvlasti+":"+x.node.PublicKey()+":1:ab", time.Now().Add(-time.Hour))
		}},
		"redak članstva": {UpozorenjeRedakNecitljiv, func(t *testing.T, s, x *Service) {
			if _, err := s.db.Exec(`UPDATE memberships SET issued_at = 'jučer' WHERE node_id = ?`, x.node.ID); err != nil {
				t.Fatal(err)
			}
		}},
		"redak ovlasti": {UpozorenjeRedakNecitljiv, func(t *testing.T, s, x *Service) {
			if _, err := s.db.Exec(`UPDATE ovlasti SET issued_at = 'jučer' WHERE node_id = ?`, x.node.ID); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for _, sebe := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, sebi %v", ime, sebe), func(t *testing.T) {
				osn := rubnaMreza(t, "ured-a")
				x := rubniCvor(t, "laptop-x")
				if sebe {
					x = osn
				}
				if _, err := osn.db.Exec(`DELETE FROM memberships WHERE node_id = ?; DELETE FROM record_versions WHERE entity_id = ?`, x.node.ID, x.node.ID); err != nil {
					t.Fatal(err)
				}
				if err := osn.saveMembership(ctxRub, potpisanoClanstvo(t, osn.network.Private(), x.node.ID, x.javni(), prijeDvaSata, prijeDvaSata.Add(MembershipValidity))); err != nil {
					t.Fatal(err)
				}
				if err := osn.saveOvlast(ctxRub, potpisanaOvlast(t, osn.network.Private(), x.node.ID, x.javni(), prijeDvaSata, prijeDvaSata.Add(OvlastValidity))); err != nil {
					t.Fatal(err)
				}
				klik := func() error {
					if sebe {
						_, err := osn.ZatraziObnovu(ctxRub)
						return err
					}
					_, err := osn.ObnoviClana(ctxRub, x.node.ID)
					return err
				}
				if !sebe {
					if err := klik(); !errors.Is(err, errNeProduzuje) {
						t.Fatalf("bez razloga: %v", err)
					}
				}
				sl.pokvari(t, osn, x)
				saljeUpozorenje(t, osn, sl.vrsta, x.node.ID)
				if err := klik(); neuspjelaObnova(err) {
					t.Fatal(err)
				}
				saljeUpozorenje(t, osn, sl.vrsta)
				if n := verzijaZapisa(t, osn, EntityOvlasti, x.node.ID); strings.HasSuffix(ime, "ovlasti") != (n == 2) {
					t.Errorf("verzija ovlasti: %d", n)
				}
			})
		}
	}
}

// Primatelj gumbom obnovi samo članstvo: ovlast izdaje ključ mreže, a tko nije
// član ne dobije je ni od njega
func TestUpitnaOvlastBezKljucaIliClanstva(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	p, c := rubniCvor(t, "ured-b"), rubniCvor(t, "laptop-a")
	primateljUMrezi(t, a, p)
	uMrezuS(t, a, p, clanstvoKod(t, a, p.node.ID))
	o := potpisanaOvlast(t, a.network.Private(), c.node.ID, c.javni(), odDanas(-3), odDanas(300))
	for _, s := range []*Service{a, p} {
		if err := s.saveOvlast(ctxRub, o); err != nil {
			t.Fatal(err)
		}
		necitljivaOd(t, s, EntityOpozivi, OpozivOvlasti+":"+c.node.PublicKey()+":1:ab", odDanas(-2))
	}
	if err := p.obnoviUpitnuOvlast(ctxRub, c.node.ID, c.node.PublicKey()); err != nil {
		t.Errorf("bez ključa mreže: %v", err)
	}
	if err := a.obnoviUpitnuOvlast(ctxRub, c.node.ID, c.node.PublicKey()); err == nil {
		t.Error("računalo koje nije član dobilo je ovlast")
	}
	for _, s := range []*Service{a, p} {
		if n := verzijaZapisa(t, s, EntityOvlasti, c.node.ID); n != 1 {
			t.Errorf("%s: verzija ovlasti %d", s.node.ID, n)
		}
	}
}
