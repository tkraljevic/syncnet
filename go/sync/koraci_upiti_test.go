package sync

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
)

// Brisanje kanala bazi šalje upravo upite koje daje KorakBrisanja.Upiti,
// tim redom: za pregled samo Pregled, a pri brisanju Brisanje pa Ostaje.
// Upiti se hvataju na vezi s bazom.
func TestIzvediSaljeUpiteKoraka(t *testing.T) {
	ctx := context.Background()
	put := filepath.Join(t.TempDir(), "gocop.db")
	baza, err := ispitnabaza.BazaIzPredloska(put)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := baza.Exec(`CREATE TABLE biljeske_terena (id TEXT PRIMARY KEY, kanal TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := baza.Close(); err != nil {
		t.Fatal(err)
	}
	snimljeno := &snimacUpita{}
	sqlite, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	upravljac := sqlite.Driver()
	if err := sqlite.Close(); err != nil {
		t.Fatal(err)
	}
	snimljena := sql.OpenDB(konektorSnimaca{upravljac: upravljac, adresa: ispitnabaza.Adresa(put), snimac: snimljeno})
	t.Cleanup(func() {
		if err := snimljena.Close(); err != nil {
			t.Error(err)
		}
	})

	k := KorakBrisanja{Tablica: "biljeske_terena", UKanalu: "kanal = @kanal", Ostaje: UvjetVlastito("biljeske_terena", "biljeske_terena.id")}
	u := k.Upiti()
	args := KoraciKanala{}.ArgumentiZa("teren/16/2026", "cvor-a")
	for _, c := range []struct {
		obrisi bool
		treba  []string
	}{{false, []string{u.Pregled}}, {true, []string{u.Brisanje, u.Ostaje}}} {
		tx, err := snimljena.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		snimljeno.pocni()
		_, _, err = k.izvedi(ctx, tx, args, c.obrisi)
		upiti := snimljeno.zavrsi()
		_ = tx.Rollback() // samo snimanje upita, ništa se ne sprema
		if err != nil {
			t.Fatalf("obrisi=%v: %v", c.obrisi, err)
		}
		if !slices.Equal(upiti, c.treba) {
			t.Errorf("obrisi=%v: poslani upiti\n%q\na treba\n%q", c.obrisi, upiti, c.treba)
		}
	}
}

// snimacUpita pamti tekst svakog upita koji veza pošalje SQLiteu dok je
// snimanje uključeno
type snimacUpita struct {
	mu     sync.Mutex
	ukljuc bool
	upiti  []string
}

func (s *snimacUpita) pocni() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ukljuc, s.upiti = true, nil
}

func (s *snimacUpita) zavrsi() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ukljuc = false
	return s.upiti
}

func (s *snimacUpita) zapisi(upit string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ukljuc {
		s.upiti = append(s.upiti, upit)
	}
}

// konektorSnimaca otvara veze SQLitea kroz vezaSnimaca
type konektorSnimaca struct {
	upravljac driver.Driver
	adresa    string
	snimac    *snimacUpita
}

func (k konektorSnimaca) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := k.upravljac.Open(k.adresa)
	if err != nil {
		return nil, err
	}
	return vezaSnimaca{c, k.snimac}, nil
}

func (k konektorSnimaca) Driver() driver.Driver { return k.upravljac }

// vezaSnimaca prosljeđuje sve vezi SQLitea, a tekst upita prije toga zapiše
type vezaSnimaca struct {
	driver.Conn
	snimac *snimacUpita
}

func (v vezaSnimaca) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return v.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (v vezaSnimaca) ExecContext(ctx context.Context, upit string, args []driver.NamedValue) (driver.Result, error) {
	v.snimac.zapisi(upit)
	return v.Conn.(driver.ExecerContext).ExecContext(ctx, upit, args)
}

func (v vezaSnimaca) QueryContext(ctx context.Context, upit string, args []driver.NamedValue) (driver.Rows, error) {
	v.snimac.zapisi(upit)
	return v.Conn.(driver.QueryerContext).QueryContext(ctx, upit, args)
}
