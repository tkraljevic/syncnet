package sync

import (
	"database/sql"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// pokvariRed prepiše red članstva čvora id onim što nije članstvo, kao kad
// primjena upiše zadnju primljenu verziju
func pokvariRed(t *testing.T, s *Service, id string) {
	t.Helper()
	r, err := s.db.Exec(`UPDATE memberships SET public_key = 'nije ključ', signature = 'nije potpis', primatelj = '' WHERE node_id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("redova članstva za %s: %d, %v", id, n, err)
	}
}

func maknutiRed(t *testing.T, s *Service, id string) {
	t.Helper()
	if _, err := s.db.Exec(`DELETE FROM memberships WHERE node_id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

// Vlastito članstvo i članstvo drugoga čitaju se iz knjige: red tablice
// koji nosi nešto drugo, ili ga nema, ne mijenja ni certifikat, ni paket
// dobrodošlice, ni rok, ni potvrdu za novog člana, ni izdavača paketa.
func TestClanstvoIzKnjigeBezRedaTablice(t *testing.T) {
	for ime, kvar := range map[string]func(*testing.T, *Service, string){"red nije članstvo": pokvariRed, "reda nema": maknutiRed} {
		t.Run(ime, func(t *testing.T) {
			a := rubnaMreza(t, "cvor-a")
			b := rubniCvor(t, "laptop-b")
			m := primiIzravno(t, a, b)
			if err := a.SavePeer(ctxRub, Peer{NodeID: b.node.ID, Name: b.node.ID, PublicKey: b.node.PublicKey(), Addresses: []string{"192.0.2.7:4710"}}); err != nil {
				t.Fatal(err)
			}
			kvar(t, b, b.node.ID)
			kvar(t, a, b.node.ID)

			if moje := b.myMembership(ctxRub); moje == nil || moje.Signature != m.Signature {
				t.Errorf("vlastito članstvo: %+v", moje)
			}
			var vj vjerodajniceCvora
			if err := json.Unmarshal(b.vjerodajnice(), &vj); err != nil || vj.Clanstvo == nil || vj.Clanstvo.Signature != m.Signature {
				t.Errorf("certifikat: %+v %v", vj.Clanstvo, err)
			}
			if p := b.paketMreze(ctxRub); p == nil || p.Mine == nil || p.Mine.Signature != m.Signature {
				t.Errorf("paket dobrodošlice: %+v", p)
			}
			if r, _ := b.VlastitiRokovi(ctxRub); r == nil || r.Stanje != RokVrijedi {
				t.Errorf("rok: %+v", r)
			}
			if clan, err := a.izdavacClan(ctxRub, b.node.ID, b.javni()); err != nil || !clan {
				t.Errorf("izdavač paketa: %v %v", clan, err)
			}
			cvorovi, err := a.cvoroviZaPotvrdu(ctxRub)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(cvorovi, func(c CvorPotvrde) bool {
				return c.Peer.NodeID == b.node.ID && c.Clanstvo.Signature == m.Signature
			}) {
				t.Errorf("u potvrdi za novog člana nema %s: %+v", b.node.ID, cvorovi)
			}

			// drugi ključ pod istim imenom nije ni izdavač ni računalo za potvrdu
			drugi := izmisljeniKljuc(t)
			if _, ok := cvorZaPotvrdu(&m, Peer{NodeID: b.node.ID, PublicKey: syncnet.PublicKeyString(drugi), Addresses: []string{"192.0.2.7:4710"}}); ok {
				t.Error("u potvrdi je računalo s ključem koji nije u članstvu")
			}
			primljen, err := a.izdajClanstvo(ctxRub, "laptop-c", drugi)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.saveMembership(ctxRub, primljen); err != nil {
				t.Fatal(err)
			}
			if clan, err := a.izdavacClan(ctxRub, b.node.ID, drugi); err == nil || clan {
				t.Errorf("izdavač pod tuđim imenom: %v %v", clan, err)
			}
		})
	}
}

// Koje je članstvo vlastito: zadnje koje vrijedi za sadašnji ključ, a kad
// takvog nema, zadnje potpisano, i isteklo. Opozvano, nepotpisano i ono za
// drugi ključ istog imena nisu.
func TestVlastitoClanstvo(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	sada := time.Now()
	izdaj := func(t *testing.T, b *Service, prije, trajanje time.Duration) syncnet.Membership {
		t.Helper()
		m, err := a.network.AdmitOd(b.node.ID, b.javni(), a.node.ID, sada.Add(-prije), trajanje)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.saveMembership(ctxRub, m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	novi := func(t *testing.T) *Service {
		t.Helper()
		b := rubniCvor(t, "laptop-b")
		mreza := *a.network
		b.network = &mreza // u mreži, a članstvo upiše svaki slučaj sam
		return b
	}
	je := func(t *testing.T, b *Service, m syncnet.Membership) {
		t.Helper()
		if moje := b.myMembership(ctxRub); moje == nil || moje.Signature != m.Signature {
			t.Errorf("vlastito članstvo %+v, a treba izdano %s", moje, m.IssuedAt)
		}
	}
	const dan = 24 * time.Hour

	t.Run("isteklo i bez pričuve", func(t *testing.T) {
		b := novi(t)
		m := izdaj(t, b, 900*dan, dan)
		je(t, b, m)
		if r, _ := b.VlastitiRokovi(ctxRub); r == nil || r.Stanje != RokIsteklo {
			t.Errorf("rok isteklog: %+v", r)
		}
	})
	t.Run("ono koje vrijedi ispred kasnije isteklog", func(t *testing.T) {
		b := novi(t)
		m := izdaj(t, b, 100*dan, 300*dan)
		izdaj(t, b, 90*dan, dan)
		je(t, b, m)
	})
	t.Run("zadnje od onih koja vrijede", func(t *testing.T) {
		b := novi(t)
		m := izdaj(t, b, 10*dan, 300*dan)
		izdaj(t, b, 20*dan, 300*dan)
		je(t, b, m)
	})
	t.Run("drugi ključ i kriv potpis", func(t *testing.T) {
		b := novi(t)
		m := izdaj(t, b, 10*dan, 300*dan)
		drugi, err := a.network.AdmitOd(b.node.ID, izmisljeniKljuc(t), a.node.ID, sada.Add(-5*dan), 300*dan)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.saveMembership(ctxRub, drugi); err != nil {
			t.Fatal(err)
		}
		kriv := m
		kriv.IssuedAt = sada
		if err := b.saveMembership(ctxRub, kriv); err != nil {
			t.Fatal(err)
		}
		je(t, b, m)
	})
	t.Run("opozvano", func(t *testing.T) {
		b := novi(t)
		izdaj(t, b, 10*dan, 300*dan)
		if err := b.uTransakciji(ctxRub, func(tx *sql.Tx) error {
			return b.zapisiOpoziv(ctxRub, tx, a.network.Private(), OpozivClanstva, b.node.ID, b.node.PublicKey(), sada, time.Now())
		}); err != nil {
			t.Fatal(err)
		}
		if moje := b.myMembership(ctxRub); moje != nil {
			t.Errorf("opozvano članstvo: %+v", moje)
		}
		if r, _ := b.VlastitiRokovi(ctxRub); r != nil {
			t.Errorf("rok opozvanog: %+v", r)
		}
	})
	t.Run("bez mreže", func(t *testing.T) {
		if m := rubniCvor(t, "laptop-c").myMembership(ctxRub); m != nil {
			t.Errorf("članstvo bez mreže: %+v", m)
		}
	})
}

// Popis računala koja treba ponovno primiti nakon opoziva ovlasti čita se
// iz knjige. Na njemu nije računalo koje ima i članstvo ključem mreže za
// isti ključ, ni računalo kojem se ovlast oduzima.
func TestPogodjeniOpozivomOvlasti(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "ured-b")
	primiIzravno(t, a, b)
	o, err := a.IzdajOvlast(ctxRub, b.node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.saveOvlast(ctxRub, o); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"korisnik-1", "korisnik-2", "korisnik-3"} {
		k := izmisljeniKljuc(t)
		if id == "korisnik-2" { // već ima članstvo ključem mreže
			m, err := a.network.AdmitOd(id, k, a.node.ID, time.Now().Add(-time.Hour), MembershipValidity)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.saveMembership(ctxRub, m); err != nil {
				t.Fatal(err)
			}
		}
		m, err := b.izdajClanstvo(ctxRub, id, k)
		if err != nil {
			t.Fatal(err)
		}
		if m.Primatelj == nil {
			t.Fatal("članstvo nije potpisao primatelj")
		}
		if err := a.saveMembership(ctxRub, m); err != nil {
			t.Fatal(err)
		}
	}
	pokvariRed(t, a, "korisnik-1")
	maknutiRed(t, a, "korisnik-3")
	pogodjeni, err := a.OpozoviOvlast(ctxRub, b.node.ID)
	if err != nil || !slices.Equal(pogodjeni, []string{"korisnik-1", "korisnik-3"}) {
		t.Errorf("pogođeni: %v %v", pogodjeni, err)
	}
}

// Računalo kojem se opoziva članstvo nije među pogođenima, ni kad je
// članstvo potpisalo samo sebi.
func TestOpozvaniNijeMedjuPogodjenima(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	pub, priv := noviKljuc(t)
	o, err := a.network.Ovlasti("ured-b", pub, a.node.ID, OvlastValidity)
	if err != nil {
		t.Fatal(err)
	}
	m, err := syncnet.AdmitAs(priv, o, "ured-b", pub, MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, m); err != nil {
		t.Fatal(err)
	}
	if pogodjeni, err := a.RevokeMembership(ctxRub, "ured-b"); err != nil || len(pogodjeni) != 0 {
		t.Errorf("pogođeni: %v %v", pogodjeni, err)
	}
}
