package sync

// Vlastiti spomenik pri brisanju kanala: ovo računalo potpisuje samo
// sadržaj koji je nastao ovdje. Kad se to ne zna, spomenik se ne piše, a
// verzija pod imenom ovog računala ostaje u knjizi.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/blobs"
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

// probniList je izmišljen zapis čije brisanje vrijedi samo za ono što je
// brisanje vidjelo
type probniList struct {
	Napisano time.Time `json:"napisano"`
	Biljeske []string  `json:"biljeske,omitempty"`
}

// spomenikLista: brisanje starije od lista za list ne zna, a bilješke koje
// brisanje nije vidjelo ne ulaze u spomenik
func spomenikLista(_ context.Context, _ *sql.Tx, tudje, nasa ledger.Version) (json.RawMessage, error) {
	var t, n probniList
	if err := errors.Join(json.Unmarshal(tudje.Payload, &t), json.Unmarshal(nasa.Payload, &n)); err != nil {
		return nil, err
	}
	if n.Napisano.After(t.Napisano) {
		return nil, nil
	}
	n.Biljeske = slices.DeleteFunc(n.Biljeske, func(b string) bool { return !slices.Contains(t.Biljeske, b) })
	return json.Marshal(n)
}

// cvorSaSpomenicima je potpisano računalo s prijavom brisanja: listovi se
// slažu iz povijesti, brisanje prijave i dežurstva vrijedi uvijek, a za
// ostale entitete aplikacija ne kaže ništa
func cvorSaSpomenicima(t *testing.T) *Service {
	t.Helper()
	return potpisaniCvor(t, "laptop-a")
}

func potpisaniCvor(t *testing.T, id string) *Service {
	t.Helper()
	s := rubniCvor(t, id)
	s.PostaviStrogePotpise("users")
	s.rec.PostaviPotpisnika(s.node.PotpisnikVerzija(Protocol))
	if err := s.PrijaviBrisanje(PrijavaBrisanja{
		Za:           func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
		UvijekObnovi: []string{"listovi"},
		Spomenici:    map[string]SpomenikZapisa{"prijave": NasSadrzaj, "dezurstva": NasSadrzaj, "users": NasSadrzaj, "listovi": spomenikLista},
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// upisiOvdje i obrisiOvdje su lokalni upis i brisanje zapisa u kanalu
func upisiOvdje(t *testing.T, s *Service, entitet, id, sadrzaj string) string {
	t.Helper()
	oznaka, err := s.rec.RecordIn(ctxRub, s.db, kanalSpomenika, entitet, id, json.RawMessage(sadrzaj))
	if err != nil {
		t.Fatal(err)
	}
	return oznaka
}

func obrisiOvdje(t *testing.T, s *Service, entitet, id, sadrzaj string) string {
	t.Helper()
	oznaka, err := s.rec.ArchiveIn(ctxRub, s.db, kanalSpomenika, entitet, id, json.RawMessage(sadrzaj))
	if err != nil {
		t.Fatal(err)
	}
	return oznaka
}

// prenesi upiše u knjigu računala b sve što ono od a još nema, kao razmjena
func prenesi(t *testing.T, a, b *Service) {
	t.Helper()
	granica, err := b.rec.Frontier(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := a.rec.Delta(ctxRub, granica, func(string) bool { return true }, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.rec.Apply(ctxRub, delta); err != nil {
		t.Fatal(err)
	}
}

// zadnjaU je zadnja verzija zapisa u knjizi računala
func zadnjaU(t *testing.T, s *Service, entitet, id string) ledger.Version {
	t.Helper()
	v, err := s.rec.Latest(ctxRub, entitet, id)
	if err != nil {
		t.Fatal(err)
	}
	return *v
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
		{"dvije naše verzije", "prijave", nas, []func(*testing.T, *Service){upisi("prijave", `{"tko":"prije"}`), upisi("prijave", nas)}},
		{"neprijavljen entitet, drugi sadržaj", "ostalo", "", []func(*testing.T, *Service){upisi("ostalo", nas)}},
		{"neprijavljen entitet, isti sadržaj", "ostalo", ured, []func(*testing.T, *Service){upisi("ostalo", ured)}},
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
			time.Sleep(5 * time.Millisecond) // da spomenik i vremenom stoji ispred uredova brisanja
			tudji := stiglaVerzija(t, s, "cvor-ured", uredov, c.entitet, "z1", ured, true)
			b := obrisiKanal(t, s, kanalSpomenika) // i pregled kaže isto
			zadnja, err := s.rec.Latest(ctxRub, c.entitet, "z1")
			if err != nil {
				t.Fatal(err)
			}
			if vraca := c.ocekivano == ""; b.Verzija != 1 || (b.VracaSeZapisa == 1) != vraca {
				t.Errorf("brisanje: %+v", b)
			}
			if c.ocekivano == "" {
				if zadnja.VersionID != prije.VersionID || zadnja.Potpis != prije.Potpis {
					t.Errorf("zadnja verzija %+v, a bila je %+v", zadnja, prije)
				}
				return
			}
			if !zadnja.Archived || zadnja.NodeID != "laptop-a" || string(zadnja.Payload) != c.ocekivano ||
				vrijemeVerzije(t, zadnja.VersionID)-vrijemeVerzije(t, prije.VersionID) != 1 || zadnja.VersionID >= tudji.VersionID {
				t.Fatalf("vlastiti spomenik: %+v", zadnja)
			}
			vrijediPotpis(t, s, Protocol, *zadnja)
		})
	}
}

// Zapis koji je obrisao noviji program, ili ga je noviji program zadnji
// mijenjao, ovaj ne smije prepisati: spomenik se ne piše, zapis se vraća, a
// kanal se ipak obriše. Pregled kaže isto.
func TestBrisanjeKanalaNovijaShema(t *testing.T) {
	novija := ledger.ShemaEntiteta("prijave") + 1
	buduca := func(t *testing.T, s *Service) ledger.Version { // oznaka ispred sata, kakvu razmjena ne prima
		t.Helper()
		v := stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
		id := "ffffffff-ffff-7" + v.VersionID[15:]
		if _, err := s.db.Exec(`UPDATE record_versions SET version_id = ? WHERE version_id = ?`, id, v.VersionID); err != nil {
			t.Fatal(err)
		}
		v.VersionID = id
		return v
	}
	for _, c := range []struct {
		opis    string
		verzija func(*testing.T, *Service) string // verzija novije sheme
		tudjih  int
	}{
		{"obrisao noviji program", func(t *testing.T, s *Service) string {
			return stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true).VersionID
		}, 1},
		{"iznad brisanja je novija shema s oznakom ispred sata", func(t *testing.T, s *Service) string {
			stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
			return buduca(t, s).VersionID
		}, 2},
		{"obrisao noviji program, a iznad je oznaka ispred sata", func(t *testing.T, s *Service) string {
			v := stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
			buduca(t, s)
			return v.VersionID
		}, 2},
	} {
		t.Run(c.opis, func(t *testing.T) {
			s := cvorSaSpomenicima(t)
			nasa := upisiOvdje(t, s, "prijave", "z1", `{"tko":"ovdje"}`)
			upisiOvdje(t, s, "prijave", "z2", `{}`)
			stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z2", `{}`, true)
			if _, err := s.db.Exec(`UPDATE record_versions SET schema_version = ? WHERE version_id = ?`, novija, c.verzija(t, s)); err != nil {
				t.Fatal(err)
			}
			if b := obrisiKanal(t, s, kanalSpomenika); b.Verzija != c.tudjih+1 || b.VracaSeZapisa != 1 {
				t.Errorf("brisanje: %+v", b)
			}
			if v := zadnjaU(t, s, "prijave", "z1"); v.VersionID != nasa {
				t.Errorf("zadnja verzija zapisa: %+v", v)
			}
			if v := zadnjaU(t, s, "prijave", "z2"); !v.Archived || v.NodeID != "laptop-a" {
				t.Errorf("drugi zapis kanala: %+v", v)
			}
		})
	}

	s := cvorSaSpomenicima(t)
	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(s.rec.SmijePisati(ctxRub, tx, "prijave", "nema"), tx.Rollback()); err != nil {
		t.Errorf("zapis kojeg nema: %v", err)
	}
	if err := s.rec.SmijePisati(ctxRub, tx, "prijave", "nema"); err == nil || errors.Is(err, ledger.ErrNovijaShema) {
		t.Errorf("čitanje u završenoj transakciji: %v", err)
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
	if c, err := s.rec.CountByChannel(ctxRub); err != nil || c[kanalSpomenika] != 2 {
		t.Errorf("knjiga kanala: %v, %v", c, err)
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

// Nečitljiv redak knjige zaustavi brisanje: ne briše se ništa, ni kad se ne
// da pročitati tuđe brisanje ni kad se ne da pročitati verzija koja ostaje
func TestBrisanjeKanalaNecitljivaKnjiga(t *testing.T) {
	for _, c := range []struct{ opis, kvar string }{
		{"tuđe brisanje", `UPDATE record_versions SET created_at = 'nije vrijeme' WHERE node_id = 'cvor-ured'`},
		{"verzija koja ostaje", `UPDATE record_versions SET archived = 'nije broj' WHERE node_id = 'laptop-a'`},
	} {
		s := cvorSaSpomenicima(t)
		upisiOvdje(t, s, "prijave", "z1", `{}`)
		stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
		if _, err := s.db.Exec(c.kvar); err != nil {
			t.Fatal(err)
		}
		if b, err := s.PurgeChannel(ctxRub, kanalSpomenika); err == nil || b != (Brisanje{Kanal: kanalSpomenika}) {
			t.Errorf("%s: %+v, %v", c.opis, b, err)
		}
		var ostalo int
		if err := s.db.QueryRow(`SELECT count(*) FROM record_versions WHERE channel = ?`, kanalSpomenika).Scan(&ostalo); err != nil || ostalo != 2 {
			t.Errorf("%s: u knjizi kanala %d verzija, %v", c.opis, ostalo, err)
		}
	}

	s := cvorSaSpomenicima(t)
	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	prekinut, prekini := context.WithCancel(ctxRub)
	prekini()
	if v, err := s.vlastitoUKnjizi(prekinut, tx, kanalSpomenika, false, true); err == nil {
		t.Errorf("prekinuto čitanje knjige: %+v", v)
	}
}

// Pravilo aplikacije čita knjigu u istoj transakciji. Tuđe verzije kanala
// tada su još u knjizi, a pri brisanju u njoj već stoje vlastiti spomenici
// zapisa obrađenih prije. Pregled i brisanje pravilo zovu jednako.
func TestPraviloSpomenikaCitaKnjigu(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	s.rec.PostaviPotpisnika(s.node.PotpisnikVerzija(Protocol))
	var tudjih, spomenika []int
	pravilo := func(ctx context.Context, tx *sql.Tx, _, nasa ledger.Version) (json.RawMessage, error) {
		var t, v int
		err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE node_id <> ?1), count(*) FILTER (WHERE node_id = ?1 AND archived = 1)
			FROM record_versions WHERE channel = ?2`, nasa.NodeID, kanalSpomenika).Scan(&t, &v)
		tudjih, spomenika = append(tudjih, t), append(spomenika, v)
		return nasa.Payload, err
	}
	if err := s.PrijaviBrisanje(PrijavaBrisanja{
		Za:        func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
		Spomenici: map[string]SpomenikZapisa{"prijave": pravilo},
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"z1", "z2"} {
		upisiOvdje(t, s, "prijave", id, `{}`)
		stiglaVerzija(t, s, "cvor-ured", nil, "prijave", id, `{}`, true)
	}
	obrisiKanal(t, s, kanalSpomenika) // pregled, pa brisanje
	if !slices.Equal(tudjih, []int{2, 2, 2, 2}) || !slices.Equal(spomenika, []int{0, 0, 0, 1}) {
		t.Errorf("pravilo je vidjelo tuđih verzija %v, a vlastitih spomenika %v", tudjih, spomenika)
	}
}

// Greška pravila zaustavi i pregled i brisanje
func TestPraviloSpomenikaGreska(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	kvar := errors.New("kvar pravila")
	if err := s.PrijaviBrisanje(PrijavaBrisanja{
		Za: func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
		Spomenici: map[string]SpomenikZapisa{"prijave": func(context.Context, *sql.Tx, ledger.Version, ledger.Version) (json.RawMessage, error) {
			return nil, kvar
		}},
	}); err != nil {
		t.Fatal(err)
	}
	upisiOvdje(t, s, "prijave", "z1", `{}`)
	stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
	if _, err := s.PregledBrisanja(ctxRub, kanalSpomenika); !errors.Is(err, kvar) {
		t.Errorf("pregled: %v", err)
	}
	if _, err := s.PurgeChannel(ctxRub, kanalSpomenika); !errors.Is(err, kvar) {
		t.Errorf("brisanje: %v", err)
	}
}

// Što brisanje obuhvaća kaže aplikacija: isto vrijeme zapisano u drugoj
// vremenskoj zoni nije drugi sadržaj, bilješka za koju ured nije znao ne
// ulazi u spomenik, a list napisan poslije uredova brisanja se vraća.
func TestSpomenikPoPraviluAplikacije(t *testing.T) {
	for _, c := range []struct{ ime, nas, ured, ocekivano string }{
		{"druga vremenska zona", `{"napisano":"2026-05-04T08:00:00+02:00"}`, `{"napisano":"2026-05-04T06:00:00Z"}`, `{"napisano":"2026-05-04T08:00:00+02:00"}`},
		{"nepoznata bilješka", `{"napisano":"2026-05-04T06:00:00Z","biljeske":["a","b"]}`, `{"napisano":"2026-05-04T06:00:00Z","biljeske":["b"],"obrisao":"ured"}`, `{"napisano":"2026-05-04T06:00:00Z","biljeske":["b"]}`},
		{"napisan poslije", `{"napisano":"2026-05-04T09:00:00Z"}`, `{"napisano":"2026-05-04T06:00:00Z"}`, ""},
	} {
		t.Run(c.ime, func(t *testing.T) {
			s := cvorSaSpomenicima(t)
			upisiOvdje(t, s, "listovi", "l1", c.nas)
			stiglaVerzija(t, s, "cvor-ured", nil, "listovi", "l1", c.ured, true)
			b := obrisiKanal(t, s, kanalSpomenika)
			v := zadnjaU(t, s, "listovi", "l1")
			if c.ocekivano == "" {
				if v.Archived || b.VracaSeZapisa != 1 {
					t.Errorf("list se nije vratio: %+v, %+v", v, b)
				}
				return
			}
			if !v.Archived || string(v.Payload) != c.ocekivano || b.VracaSeZapisa != 0 {
				t.Errorf("spomenik lista: %+v, %+v", v, b)
			}
		})
	}

	// kad aplikacija sadržaj ne može dati, ne briše se ništa
	s := cvorSaSpomenicima(t)
	upisiOvdje(t, s, "listovi", "l1", `{"napisano":"jučer"}`)
	stiglaVerzija(t, s, "cvor-ured", nil, "listovi", "l1", `{}`, true)
	if b, err := s.PurgeChannel(ctxRub, kanalSpomenika); err == nil || !strings.Contains(err.Error(), `"listovi"/"l1"`) || b != (Brisanje{Kanal: kanalSpomenika}) {
		t.Errorf("greška aplikacije: %+v, %v", b, err)
	}
	if v := zadnjaU(t, s, "listovi", "l1"); v.NodeID != "cvor-ured" {
		t.Errorf("uredovo brisanje je otišlo: %+v", v)
	}
}

// Zapis koji je ured obrisao ostaje obrisan na sva tri računala, i na onom
// koje kanal dobije samo od laptopa. U uredu zadnje ostaje njegovo brisanje,
// s imenom osobe. Kad laptop kanal opet zaprati, brisanje se ponovno primi, a
// novo brisanje kanala ne doda još jedan spomenik.
func TestBrisanjeKanalaNaTriRacunala(t *testing.T) {
	laptop, ured, trece := potpisaniCvor(t, "laptop-a"), potpisaniCvor(t, "cvor-ured"), potpisaniCvor(t, "cvor-treci")
	upisiOvdje(t, laptop, "dezurstva", "d1", `{"tko":"ana"}`)
	prenesi(t, laptop, ured)
	time.Sleep(5 * time.Millisecond)
	uredovo := obrisiOvdje(t, ured, "dezurstva", "d1", `{"tko":"ana","obrisao":"iva","razlog":"zamjena"}`)
	prenesi(t, ured, laptop)

	b := obrisiKanal(t, laptop, kanalSpomenika)
	if b != (Brisanje{Kanal: kanalSpomenika, Verzija: 1, OstajeVerzija: 2}) {
		t.Errorf("brisanje kanala: %+v", b)
	}
	prenesi(t, laptop, trece)
	prenesi(t, laptop, ured)
	for _, s := range []*Service{laptop, trece} {
		if v := zadnjaU(t, s, "dezurstva", "d1"); !v.Archived || v.NodeID != "laptop-a" || string(v.Payload) != `{"tko":"ana"}` {
			t.Errorf("%s: %+v", s.node.ID, v)
		}
	}
	if v := zadnjaU(t, ured, "dezurstva", "d1"); v.VersionID != uredovo {
		t.Errorf("u uredu zadnje nije njegovo brisanje: %+v", v)
	}
	for krug := range 2 {
		prenesi(t, ured, laptop)
		if v := zadnjaU(t, laptop, "dezurstva", "d1"); v.VersionID != uredovo {
			t.Fatalf("krug %d: uredovo brisanje nije se vratilo: %+v", krug, v)
		}
		if b := obrisiKanal(t, laptop, kanalSpomenika); b != (Brisanje{Kanal: kanalSpomenika, Verzija: 1, OstajeVerzija: 2}) {
			t.Errorf("krug %d: %+v", krug, b)
		}
		if v := zadnjaU(t, laptop, "dezurstva", "d1"); !v.Archived {
			t.Errorf("krug %d: zapis se vratio: %+v", krug, v)
		}
	}
	// ono što je ured poslije napisao pod istom oznakom ostaje
	upisiOvdje(t, ured, "dezurstva", "d1", `{"tko":"iva"}`)
	prenesi(t, laptop, ured)
	if v := zadnjaU(t, ured, "dezurstva", "d1"); v.Archived {
		t.Errorf("spomenik s laptopa obrisao je noviji zapis: %+v", v)
	}
}

// Zapis koji ima i tuđu verziju u drugom kanalu: spomenik stoji iza nje. Kad
// je ta verzija brisanje, zapis je obrisan i bez spomenika.
func TestSpomenikIzaVerzijeDrugogKanala(t *testing.T) {
	for _, obrisana := range []bool{false, true} {
		s := cvorSaSpomenicima(t)
		upisiOvdje(t, s, "prijave", "z1", `{"tko":"ovdje"}`)
		rec := ledger.New(s.db, "cvor-ured")
		time.Sleep(5 * time.Millisecond)
		upis := rec.RecordIn
		if obrisana {
			upis = rec.ArchiveIn
		}
		druga, err := upis(ctxRub, s.db, "prijave/17/2026", "prijave", "z1", json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
		b := obrisiKanal(t, s, kanalSpomenika)
		v := zadnjaU(t, s, "prijave", "z1")
		if !v.Archived || b.VracaSeZapisa != 0 {
			t.Errorf("obrisana %v: %+v, %+v", obrisana, v, b)
		}
		if obrisana && v.VersionID != druga || !obrisana && vrijemeVerzije(t, v.VersionID)-vrijemeVerzije(t, druga) != 1 {
			t.Errorf("obrisana %v: zadnja je %s, verzija drugog kanala %s", obrisana, v.VersionID, druga)
		}
	}
}

// Verzija pod našim imenom s oznakom iz budućnosti, kakvu razmjena više ne
// prima, ne određuje mjesto ni sadržaj spomenika
func TestSpomenikNeIdeIzaOznakeIzBuducnosti(t *testing.T) {
	const buduca = "0f000000-0000-7000-8000-000000000001"
	podmetni := func(s *Service) {
		if _, err := s.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'prijave', 'z1', 'laptop-a', '', 0, '{"tko":"podmetnuto"}', ?, 1, ?)`, buduca, time.Now().UTC(), kanalSpomenika); err != nil {
			t.Fatal(err)
		}
	}
	s := cvorSaSpomenicima(t)
	nasa := upisiOvdje(t, s, "prijave", "z1", `{"tko":"ovdje"}`)
	podmetni(s)
	stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{}`, true)
	if b := obrisiKanal(t, s, kanalSpomenika); b.VracaSeZapisa != 0 {
		t.Errorf("brisanje: %+v", b)
	}
	verzije, err := s.rec.History(ctxRub, "prijave", "z1")
	if err != nil {
		t.Fatal(err)
	}
	spomenika := 0
	for _, v := range verzije {
		if !v.Archived {
			continue
		}
		spomenika++
		if string(v.Payload) != `{"tko":"ovdje"}` || vrijemeVerzije(t, v.VersionID)-vrijemeVerzije(t, nasa) != 1 {
			t.Errorf("spomenik: %+v", v)
		}
	}
	if spomenika != 1 {
		t.Errorf("spomenika %d: %+v", spomenika, verzije)
	}

	// ostane li samo takva verzija, spomenik se ne piše
	samo := cvorSaSpomenicima(t)
	podmetni(samo)
	stiglaVerzija(t, samo, "cvor-ured", nil, "prijave", "z1", `{}`, true)
	if b := obrisiKanal(t, samo, kanalSpomenika); b != (Brisanje{Kanal: kanalSpomenika, Verzija: 1, OstajeVerzija: 1, VracaSeZapisa: 1}) {
		t.Errorf("samo podmetnuta: %+v", b)
	}
}

// Dokument s ureda uz zapis koji je ured obrisao odlazi s kanalom, a pregled
// to kaže unaprijed. Dokument zapisa koji se vraća ostaje.
func TestDokumentObrisanogZapisa(t *testing.T) {
	s := cvorSaSpomenicima(t)
	sp, err := blobs.Otvori("")
	if err != nil {
		t.Fatal(err)
	}
	s.SetSpremiste(sp)
	otisci := map[string]string{}
	for _, entitet := range []string{"prijave", "ostalo"} {
		o, err := sp.Upisi(ctxRub, "image/jpeg", []byte("fotografija "+entitet), "cvor:ured", blobs.Veza{Entitet: entitet, EntitetID: "z1", Uloga: "slika:1", Kanal: kanalSpomenika})
		if err != nil {
			t.Fatal(err)
		}
		otisci[entitet] = o
		upisiOvdje(t, s, entitet, "z1", fmt.Sprintf(`{"otisak":%q}`, o))
		stiglaVerzija(t, s, "cvor-ured", nil, entitet, "z1", fmt.Sprintf(`{"otisak":%q,"obrisao":"iva"}`, o), true)
	}
	if b := obrisiKanal(t, s, kanalSpomenika); b.Dokumenata != 1 || b.OstajeDokumenata != 1 || b.VracaSeZapisa != 1 {
		t.Errorf("brisanje: %+v", b)
	}
	if sp.Ima(ctxRub, otisci["prijave"]) || !sp.Ima(ctxRub, otisci["ostalo"]) {
		t.Errorf("dokumenti: obrisani %v, vraćeni %v", sp.Ima(ctxRub, otisci["prijave"]), sp.Ima(ctxRub, otisci["ostalo"]))
	}
}

// Spomenik zapisa bez potpisa ide u dnevnik, tek kad je upisan. Potpisan
// zapis se ne spominje.
func TestSpomenikStarogZapisaUDnevniku(t *testing.T) {
	s := cvorSaSpomenicima(t)
	dnevnik := dnevnikTesta(t)
	s.rec.PostaviPotpisnika(nil)
	upisiOvdje(t, s, "prijave", "z-stari", `{}`)
	s.rec.PostaviPotpisnika(s.node.PotpisnikVerzija(Protocol))
	upisiOvdje(t, s, "prijave", "z-novi", `{}`)
	for _, id := range []string{"z-stari", "z-novi"} {
		stiglaVerzija(t, s, "cvor-ured", nil, "prijave", id, `{}`, true)
	}
	if _, err := s.PregledBrisanja(ctxRub, kanalSpomenika); err != nil || strings.Contains(dnevnik.String(), "z-stari") {
		t.Errorf("pregled: %v, dnevnik %q", err, dnevnik)
	}
	if _, err := s.PurgeChannel(ctxRub, kanalSpomenika); err != nil {
		t.Fatal(err)
	}
	if d := dnevnik.String(); strings.Count(d, `"prijave"/"z-stari"`) != 1 || strings.Contains(d, "z-novi") {
		t.Errorf("dnevnik: %q", d)
	}
}

// Zapis čiji je oslonac otišao s kanalom nije greška brisanja
func TestBrisanjeKanalaZapisBezOslonca(t *testing.T) {
	s := cvorSaSpomenicima(t)
	upisiOvdje(t, s, "prijave", "z1", `{}`)
	stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "z1", `{"tko":"ured"}`, false)
	s.OnApplied(func(context.Context, []ledger.Version) error { return fmt.Errorf("prijave/z1: %w", ErrBezOslonca) })
	if b, err := s.PurgeChannel(ctxRub, kanalSpomenika); err != nil || b.Verzija != 1 {
		t.Errorf("brisanje: %+v, %v", b, err)
	}
}

// Verzija koje nema i prekinuto čitanje su greška, a ne prazna verzija
func TestVerzijaUTransakciji(t *testing.T) {
	s := cvorSaSpomenicima(t)
	id := upisiOvdje(t, s, "prijave", "z1", `{"tko":"ovdje"}`)
	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if v, err := s.rec.VerzijaU(ctxRub, tx, id); err != nil || v.VersionID != id || string(v.Payload) != `{"tko":"ovdje"}` {
		t.Errorf("verzija: %+v, %v", v, err)
	}
	if _, err := s.rec.VerzijaU(ctxRub, tx, "nema"); err == nil {
		t.Error("nepostojeća verzija")
	}
	prekinut, prekini := context.WithCancel(ctxRub)
	prekini()
	if _, err := s.rec.VerzijaU(prekinut, tx, id); err == nil {
		t.Error("prekinuto čitanje")
	}
}

// Zapis nastao na laptopu ured je obrisao, pa laptop obriše kanal i upiše
// svoje brisanje ispred uredova. Zapis je obrisan i po jednom i po drugom, pa
// se to ni na jednom računalu ne vodi kao ispravak koji se ne vidi.
func TestVlastitoBrisanjeNijeNestaoIspravak(t *testing.T) {
	laptop, ured := potpisaniCvor(t, "laptop-a"), potpisaniCvor(t, "cvor-ured")
	upisiOvdje(t, laptop, "dezurstva", "d1", `{"tko":"ana"}`)
	prenesi(t, laptop, ured)
	time.Sleep(5 * time.Millisecond)
	uredovo := obrisiOvdje(t, ured, "dezurstva", "d1", `{"tko":"iva"}`)
	prenesi(t, ured, laptop)
	obrisiKanal(t, laptop, kanalSpomenika)
	svoje := zadnjaU(t, laptop, "dezurstva", "d1")
	if !svoje.Archived || svoje.VersionID >= uredovo || svoje.Supersedes != uredovo {
		t.Fatalf("laptop nije upisao svoje brisanje ispred uredova %s: %+v", uredovo, svoje)
	}
	upisiOvdje(t, laptop, "dezurstva", "d2", `{"tko":"ana"}`) // da svoje nije zadnje u kanalu
	prenesi(t, laptop, ured)
	prenesi(t, ured, laptop)
	for _, s := range []*Service{laptop, ured} {
		if v := zadnjaU(t, s, "dezurstva", "d1"); v.VersionID != uredovo {
			t.Fatalf("%s: zadnje nije uredovo brisanje: %+v", s.node.ID, v)
		}
		if n, err := s.rec.NepregledaniIspravci(ctxRub); err != nil || len(n) != 0 {
			t.Errorf("%s: nestalih ispravaka %d, %v", s.node.ID, len(n), err)
		}
		if n, err := s.rec.NepregledanihUKanalu(ctxRub, s.db, kanalSpomenika); err != nil || n != 0 {
			t.Errorf("%s: u kanalu ih je %d, %v", s.node.ID, n, err)
		}
		if err := s.rec.DeleteVersion(ctxRub, svoje.VersionID); err != nil {
			t.Errorf("%s: brisanje iz knjige: %v", s.node.ID, err)
		}
	}
}

// vlastitaUz upiše vlastitu potpisanu verziju prijave p1 kojoj je oznaka
// pomaknuta naprijed, kao da ju je program napisao uz takav sat
func vlastitaUz(t *testing.T, s *Service, pomak time.Duration, sadrzaj string) string {
	t.Helper()
	oznaka := uuid.Must(uuid.NewV7())
	ms := time.Now().Add(pomak).UnixMilli()
	for i := range 6 {
		oznaka[i] = byte(ms >> (40 - 8*i))
	}
	v := ledger.Version{VersionID: oznaka.String(), Entity: "prijave", EntityID: "p1", NodeID: s.node.ID,
		Payload: json.RawMessage(sadrzaj), CreatedAt: time.Now().Add(pomak).UTC(), SchemaVersion: 1, Channel: kanalSpomenika}
	var err error
	if v.Potpis, v.KljucAutora, err = s.node.PotpisnikVerzija(Protocol)(v); err != nil {
		t.Fatal(err)
	}
	if n, err := s.rec.Apply(ctxRub, []ledger.Version{v}); err != nil || n != 1 {
		t.Fatalf("upis: %d, %v", n, err)
	}
	return v.VersionID
}

// Zapis koji je ured obrisao ovdje je vraćen, i dok je sat išao naprijed.
// Kad se sat popravi i kanal obriše, zapis ostaje živ, a s njim i njegova
// slika; pregled prije brisanja kaže isto. Vlastito brisanje se ne upisuje.
func TestBrisanjeKanalaOstavljaSlikuVracenogZapisa(t *testing.T) {
	for _, pomak := range []time.Duration{0, 2 * time.Minute, 2 * time.Hour} {
		s := potpisaniCvor(t, "laptop-a")
		sp, err := blobs.Otvori("")
		if err != nil {
			t.Fatal(err)
		}
		s.SetSpremiste(sp)
		slika, err := sp.Upisi(ctxRub, "image/jpeg", []byte("fotografija iz ureda"), "cvor:cvor-ured", blobs.Veza{Entitet: "prijave", EntitetID: "p1", Uloga: "slika:1", Kanal: kanalSpomenika})
		if err != nil {
			t.Fatal(err)
		}
		upisiOvdje(t, s, "prijave", "p1", fmt.Sprintf(`{"tekst":"prvi","slika":%q}`, slika))
		stiglaVerzija(t, s, "cvor-ured", nil, "prijave", "p1", `{"tko":"ured"}`, true)
		time.Sleep(3 * time.Millisecond)
		vraceno := vlastitaUz(t, s, pomak, fmt.Sprintf(`{"tekst":"vraćen","slika":%q}`, slika))
		b := obrisiKanal(t, s, kanalSpomenika)
		if b.VracaSeZapisa != 0 || b.OstajeVerzija != 2 || b.Dokumenata != 0 || b.OstajeDokumenata != 1 {
			t.Errorf("sat %v naprijed: %+v", pomak, b)
		}
		if v := zadnjaU(t, s, "prijave", "p1"); v.VersionID != vraceno || !sp.Ima(ctxRub, slika) {
			t.Errorf("sat %v naprijed: zadnja %+v, slika na računalu %v", pomak, v, sp.Ima(ctxRub, slika))
		}
	}
}
