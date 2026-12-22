package sync

// Pravilo čuvanja daje aplikacija kao sučelje. Probno pravilo ovdje ograđuje
// kanal mjerenja/… po broju dana i zapisuje se u vlastitu probnu tablicu, ne u
// rupe_pravilo. Bez pravila nema ograde ni prvog koraka i ništa se ne
// zapisuje.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// probnoPravilo ograđuje kanale mjerenja/… dok je dana veće od 0
type probnoPravilo struct{ dana atomic.Int64 }

// probnoStanje je probno pravilo u jednom trenutku
type probnoStanje struct{ dana int64 }

func (p *probnoPravilo) Sada() StanjePravila { return probnoStanje{dana: p.dana.Load()} }

func (*probnoPravilo) Procitaj(ctx context.Context, q Upitnik) (StanjePravila, bool, error) {
	var st probnoStanje
	err := q.QueryRowContext(ctx, `SELECT dana FROM probno_pravilo WHERE id = 1`).Scan(&st.dana)
	if errors.Is(err, sql.ErrNoRows) {
		return probnoStanje{}, false, nil
	}
	return st, err == nil, err
}

func (*probnoPravilo) Upisi(ctx context.Context, tx *sql.Tx, p StanjePravila, _ time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO probno_pravilo (id, dana) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET dana = excluded.dana`, p.(probnoStanje).dana)
	return err
}

func (*probnoPravilo) PodOgradom(kanal string) bool { return strings.HasPrefix(kanal, "mjerenja/") }

func (p probnoStanje) Ograduje() bool { return p.dana > 0 }

func (p probnoStanje) ProsirenoOd(staro StanjePravila) bool {
	s := staro.(probnoStanje).dana
	return s > 0 && (p.dana == 0 || p.dana > s)
}

func (p probnoStanje) ZaZapis(StanjePravila, bool) StanjePravila { return p }

// redakaUTablici broji retke tablice
func redakaUTablici(t *testing.T, s *Service, tablica string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM ` + tablica).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Jezgra rupa radi s pravilom aplikacije: prije prvog koraka ne jamči za
// njegove kanale, prvi korak ih zapiše, pravilo ide u vlastitu tablicu, a
// prošireno pravilo odbijeno vrati u traženo
func TestPraviloAplikacije(t *testing.T) {
	s := rubniCvor(t, "laptop-drugi")
	if _, err := s.db.Exec(`CREATE TABLE probno_pravilo (id INTEGER PRIMARY KEY, dana INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	upisiStalno(t, s, stalnaVerzija("a", "uredsko-a", "mjerenja/1", "m-1", `{}`), verzijaUreda("b"))
	p := &probnoPravilo{}
	p.dana.Store(30)
	s.PostaviPraviloPrihvata(p)

	pr := s.pocetakRupa(ctxRub)
	if !pr.poznato || !pr.virtualno || !pr.zapisati || !pr.podOgradom("mjerenja/1") || pr.podOgradom("ocitanja/16/2024") {
		t.Errorf("prije prvog koraka: %+v", pr)
	}
	s.PripremiRupe(ctxRub)
	if n := redakaUTablici(t, s, "rupe_pravilo"); n != 0 {
		t.Errorf("rupe_pravilo zapisano uz pravilo aplikacije: %d", n)
	}
	if st, zapisano, err := p.Procitaj(ctxRub, s.db); !zapisano || err != nil || st != (probnoStanje{dana: 30}) {
		t.Errorf("pravilo aplikacije: %v %v %v", st, zapisano, err)
	}
	rupe, err := citajRupe(ctxRub, s.db)
	if err != nil || len(rupe) != 1 || rupe["uredsko-a|mjerenja/1"].odbijeno.prazan() {
		t.Fatalf("prvi korak: %+v %v", rupe, err)
	}

	if pr := s.pocetakRupa(ctxRub); pr.virtualno || pr.zapisati {
		t.Errorf("nakon prvog koraka: %+v", pr)
	}
	p.dana.Store(60)
	if pr := s.pocetakRupa(ctxRub); !pr.zapisati || !pr.kljucevi["uredsko-a|mjerenja/1"].odbijeno.prazan() ||
		pr.kljucevi["uredsko-a|mjerenja/1"].trazi.prazan() {
		t.Errorf("prošireno: %+v", pr)
	}
}

// Bez pravila razmjena ne ograđuje ništa i ne zapisuje ni pravilo ni prvi
// korak, i kad je ograda prihvata postavljena
func TestBezPravilaNistaNeZapisuje(t *testing.T) {
	s := rubniCvor(t, "laptop-drugi")
	upisiStalno(t, s, verzijaUreda("a"), verzijaUreda("b"))
	postaviPravilo(s, 12)
	s.PostaviPraviloPrihvata(nil)

	pr := s.pocetakRupa(ctxRub)
	if !pr.poznato || pr.virtualno || pr.zapisati || pr.podOgradom("ocitanja/16/2024") || pr.podOgradom("") {
		t.Errorf("početak razgovora: %+v", pr)
	}
	s.PripremiRupe(ctxRub)
	if n := redakaUTablici(t, s, "rupe_pravilo"); n != 0 {
		t.Errorf("pravilo zapisano: %d", n)
	}
	if n := redakaUTablici(t, s, "rupe_knjige"); n != 0 {
		t.Errorf("prvi korak napravljen: %d", n)
	}
	if st := s.praviloRupa().Sada(); st.Ograduje() || st.ProsirenoOd(st) || st.ZaZapis(st, true) != st {
		t.Errorf("stanje bez pravila: %+v", st)
	}
}
