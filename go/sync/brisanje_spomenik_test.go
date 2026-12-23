package sync

// Vlastiti spomenik pri brisanju kanala: ovo računalo potpisuje samo
// sadržaj koji je nastao ovdje. Kad se to ne zna, spomenik se ne piše, a
// verzija pod imenom ovog računala ostaje u knjizi.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

const kanalSpomenika = "prijave/16/2026"

// stiglaVerzija upiše verziju kakvu primi razmjena, s vremenom primanja;
// bez ključa je nepotpisana
func stiglaVerzija(t *testing.T, s *Service, autor string, kljuc ed25519.PrivateKey, entitet, id, sadrzaj string, obrisana bool) ledger.Version {
	t.Helper()
	oznaka, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	v := ledger.Version{VersionID: oznaka.String(), Entity: entitet, EntityID: id, NodeID: autor, Archived: obrisana,
		Payload: json.RawMessage(sadrzaj), CreatedAt: time.Now().UTC(), SchemaVersion: 1, Channel: kanalSpomenika}
	if kljuc != nil {
		if v.Potpis, v.KljucAutora, err = PotpisnikVerzija(kljuc, Protocol)(v); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.rec.Apply(ctxRub, []ledger.Version{v}); err != nil || n != 1 {
		t.Fatalf("primanje %s/%s: %d, %v", entitet, id, n, err)
	}
	return v
}

// cvorSaSpomenicima je potpisano računalo s prijavom brisanja u kojoj se
// listovi slažu iz povijesti, a brisanje dežurstva nosi razlog
func cvorSaSpomenicima(t *testing.T) *Service {
	t.Helper()
	s := rubniCvor(t, "laptop-a")
	s.PostaviStrogePotpise("users")
	s.rec.PostaviPotpisnika(s.node.PotpisnikVerzija(Protocol))
	if err := s.PrijaviBrisanje(PrijavaBrisanja{
		Za:              func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
		UvijekObnovi:    []string{"listovi"},
		SadrzajBrisanja: []string{"dezurstva"},
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// Uz svaki slučaj tuđi spomenik nosi sadržaj {"tko":"ured"}. ocekivano je
// sadržaj vlastitog spomenika, a prazno znači da ga nema: tada zadnja u
// knjizi ostaje verzija pod imenom ovog računala i ništa nije dodano.
func TestVlastitiSpomenikSamoZaNastaloOvdje(t *testing.T) {
	const nas, ured = `{"tko":"ovdje"}`, `{"tko":"ured"}`
	upisi := func(entitet, sadrzaj string) func(*testing.T, *Service) {
		return func(t *testing.T, s *Service) {
			if _, err := s.rec.RecordIn(ctxRub, s.db, kanalSpomenika, entitet, "z1", json.RawMessage(sadrzaj)); err != nil {
				t.Fatal(err)
			}
		}
	}
	bezKljuca := func(t *testing.T, s *Service) {
		s.rec.PostaviPotpisnika(nil)
		upisi("prijave", nas)(t, s)
		s.rec.PostaviPotpisnika(s.node.PotpisnikVerzija(Protocol))
	}
	stigla := func(kljuc func(*testing.T, *Service) ed25519.PrivateKey) func(*testing.T, *Service) {
		return func(t *testing.T, s *Service) {
			stiglaVerzija(t, s, "laptop-a", kljuc(t, s), "prijave", "z1", `{"tko":"stiglo"}`, false)
		}
	}
	bez := func(*testing.T, *Service) ed25519.PrivateKey { return nil }
	tudjim := func(t *testing.T, _ *Service) ed25519.PrivateKey {
		_, k := noviKljuc(t)
		return k
	}
	nasim := func(_ *testing.T, s *Service) ed25519.PrivateKey { return s.node.key }
	for _, c := range []struct {
		ime, entitet, ocekivano string
		pripremi                []func(*testing.T, *Service)
	}{
		{"potpisana ovdje", "prijave", nas, []func(*testing.T, *Service){upisi("prijave", nas)}},
		{"upisana ovdje bez ključa", "prijave", nas, []func(*testing.T, *Service){bezKljuca}},
		{"vraćena razmjenom s našim potpisom", "prijave", `{"tko":"stiglo"}`, []func(*testing.T, *Service){stigla(nasim)}},
		{"stigla bez potpisa", "prijave", "", []func(*testing.T, *Service){stigla(bez)}},
		{"stigla s drugim ključem", "prijave", "", []func(*testing.T, *Service){stigla(tudjim)}},
		{"naš ključ, a potpis ne vrijedi", "prijave", "", []func(*testing.T, *Service){stigla(nasim), func(t *testing.T, s *Service) {
			if _, err := s.db.Exec(`UPDATE record_versions SET payload = '{"tko":"drugi"}'`); err != nil {
				t.Fatal(err)
			}
		}}},
		{"stigla iza naše", "prijave", nas, []func(*testing.T, *Service){upisi("prijave", nas), stigla(bez)}},
		{"bez ključa, uz drugi ključ pod imenom", "prijave", "", []func(*testing.T, *Service){bezKljuca, func(t *testing.T, s *Service) {
			pub, _ := noviKljuc(t)
			m := syncnet.Membership{DeviceID: s.node.ID, DeviceKey: syncnet.PublicKeyString(pub)}
			if _, err := s.rec.Record(ctxRub, s.db, EntityMemberships, s.node.ID, m); err != nil {
				t.Fatal(err)
			}
		}}},
		{"zapis prava", "users", "", []func(*testing.T, *Service){upisi("users", nas)}},
		{"iz povijesti, drugi sadržaj", "listovi", "", []func(*testing.T, *Service){upisi("listovi", nas)}},
		{"iz povijesti, isti sadržaj", "listovi", ured, []func(*testing.T, *Service){upisi("listovi", ured)}},
		{"brisanje s razlogom", "dezurstva", "", []func(*testing.T, *Service){upisi("dezurstva", nas)}},
		{"brisanje bez novog razloga", "dezurstva", ured, []func(*testing.T, *Service){upisi("dezurstva", ured)}},
	} {
		t.Run(c.ime, func(t *testing.T) {
			s := cvorSaSpomenicima(t)
			for _, p := range c.pripremi {
				p(t, s)
			}
			prije, err := s.rec.Latest(ctxRub, c.entitet, "z1")
			if err != nil {
				t.Fatal(err)
			}
			_, uredov := noviKljuc(t)
			tudji := stiglaVerzija(t, s, "cvor-ured", uredov, c.entitet, "z1", ured, true)
			b := obrisiKanal(t, s, kanalSpomenika) // i pregled kaže isto
			zadnja, err := s.rec.Latest(ctxRub, c.entitet, "z1")
			if err != nil {
				t.Fatal(err)
			}
			if b.Verzija != 1 {
				t.Errorf("obrisano verzija: %d", b.Verzija)
			}
			if c.ocekivano == "" {
				if zadnja.VersionID != prije.VersionID || zadnja.Potpis != prije.Potpis {
					t.Errorf("zadnja verzija %+v, a bila je %+v", zadnja, prije)
				}
				return
			}
			if !zadnja.Archived || zadnja.NodeID != "laptop-a" || string(zadnja.Payload) != c.ocekivano || zadnja.VersionID <= tudji.VersionID {
				t.Fatalf("vlastiti spomenik: %+v", zadnja)
			}
			vrijediPotpis(t, s, Protocol, *zadnja)
		})
	}
}

// Dokument zapisa bez vlastitog spomenika ostaje, jer zapis ostaje živ;
// brisanje u drugom kanalu i dalje vrijedi, pa dokument ne treba.
func TestDokumentZapisaBezSpomenika(t *testing.T) {
	s := cvorSaSpomenicima(t)
	stiglaVerzija(t, s, "laptop-a", nil, "prijave", "z1", `{"otisak":"slika-1"}`, false)
	stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{"otisak":"slika-1"}`, true)
	for _, c := range []struct {
		kanal     string
		spomenici map[zapisKnjige]bool
		treba     bool
	}{
		{kanalSpomenika, nil, true},
		{kanalSpomenika, map[zapisKnjige]bool{{"prijave", "z1"}: true}, false},
		{"prijave/17/2026", nil, false},
	} {
		if treba, err := s.trebaZapisuKojiOstaje(c.kanal, c.spomenici)(ctxRub, "slika-1", "prijave", "z1"); err != nil || treba != c.treba {
			t.Errorf("%s, %v: treba %v, %v", c.kanal, c.spomenici, treba, err)
		}
	}
}

// Kad se vlastite verzije ili članstva ne daju pročitati, ne briše se ništa
func TestBrisanjeKanalaBezCitljivihVlastitih(t *testing.T) {
	s := cvorSaSpomenicima(t)
	stiglaVerzija(t, s, "laptop-a", nil, "prijave", "z1", `{}`, false)
	stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
	if _, err := s.db.Exec(`UPDATE record_versions SET created_at = 'nije vrijeme' WHERE node_id = 'laptop-a'`); err != nil {
		t.Fatal(err)
	}
	if b, err := s.PurgeChannel(ctxRub, kanalSpomenika); err == nil || b != (Brisanje{Kanal: kanalSpomenika}) {
		t.Errorf("nečitljiva vlastita verzija: %+v, %v", b, err)
	}
	if c, _ := s.rec.CountByChannel(ctxRub); c[kanalSpomenika] != 2 {
		t.Errorf("knjiga kanala: %v", c)
	}

	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	prekinut, prekini := context.WithCancel(ctxRub)
	prekini()
	if _, err := s.rec.VlastiteZapisa(prekinut, tx, "prijave", "z1"); err == nil {
		t.Error("prekinuto čitanje vlastitih verzija nije javljeno")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	drugi := cvorSaSpomenicima(t)
	stiglaVerzija(t, drugi, "cvor-ured", nil, "prijave", "z1", `{}`, false)
	pokvariTablicu(t, drugi, "memberships")
	if b, err := drugi.PurgeChannel(ctxRub, kanalSpomenika); err == nil || b != (Brisanje{Kanal: kanalSpomenika}) {
		t.Errorf("nečitljiva članstva: %+v, %v", b, err)
	}
}
