// Package sadrzaj je spremište nepromjenjivih sadržaja po otisku: datoteka
// koje zapisi navode. Bajtovi su obične datoteke u mapi sadrzaj uz popis
// (MapaUz), a popis s vrstom, kanalom i vezama je u vlastitoj SQLite
// datoteci, bez knjige verzija, jer sadržaj nema verzija: isti bajtovi imaju
// isti SHA-256 otisak na svakom čvoru, a drukčiji bajtovi su drugi sadržaj.
//
// Knjiga verzija glavne baze nosi samo otisak, vrstu i veličinu; bajtovi
// putuju svojim putem, po dijelovima, koliko koji čvor prema pretplati treba.
// Zato glavna baza raste s brojem zapisa, a ne s njihovim megabajtima.
package blobs

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tkraljevic/syncnet/go/internal/adresabaze"
	_ "modernc.org/sqlite"
)

// VelicinaDijela je veličina dijela za prijenos; dio se provjerava svojim
// otiskom pa se prekinut prijenos nastavlja od zadnjeg cijelog dijela
const VelicinaDijela = 1 << 20

// ErrNema javlja da čvor traženi sadržaj ne drži
var ErrNema = errors.New("sadržaj nije na ovom računalu")

// ErrOtisak javlja da se primljeni bajtovi ne slažu s očekivanim otiskom
var ErrOtisak = errors.New("otisak sadržaja se ne slaže")

// Spremiste je otvorena datoteka spremišta
type Spremiste struct {
	db  *sql.DB
	put string
	dat *datoteke
	// upis drži zajedno datoteku i njezin redak: upis i brisanje istog
	// sadržaja ne smiju se ispreplesti, inače redak ostane bez datoteke
	upis sync.Mutex
	// stari: baza još ima stupac podaci iz vremena kad su bajtovi bili u
	// njoj; vrijedi dok PreseliIzBaze ne završi
	stari atomic.Bool
	// vrste su mapa i nastavak datoteka po vrsti sadržaja: zadane i
	// prijavljene (PostaviMapuVrste)
	vrsteMu sync.RWMutex
	vrste   map[string]mapaVrste
}

// Otisak računa SHA-256 sadržaja, hex malim slovima: to je ime sadržaja
func Otisak(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// probnih broji memorijska spremišta, da svako bude svoje: dva testa koja
// otvore spremište u memoriji ne smiju dijeliti istu bazu
var probnih atomic.Int64

// Otvori otvara spremište na putu i stvara tablice ako ih nema; prazan put
// daje spremište u memoriji, za probe
func Otvori(put string) (*Spremiste, error) {
	dsn := fmt.Sprintf("file:sadrzaj-proba-%d?mode=memory&cache=shared", probnih.Add(1))
	if put != "" {
		if dir := filepath.Dir(put); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
		}
		// Popis sadržaja mora na disk prije zapisa u glavnoj bazi koji ga
		// navodi, inače nakon nestanka struje može ostati zapis koji navodi
		// sadržaj kojeg nema.
		dsn = adresabaze.ZaPisanje(put, "_pragma=journal_mode(WAL)")
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if put == "" {
		db.SetMaxOpenConns(1) // memorijska baza živi po vezi
	}
	s := &Spremiste{db: db, put: put, dat: &datoteke{}, vrste: zadaneMape()}
	if put != "" {
		s.dat.mapa = MapaUz(put)
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS sadrzaj (
			otisak TEXT PRIMARY KEY,
			vrsta TEXT NOT NULL,
			bajtova INTEGER NOT NULL,
			primljeno DATETIME NOT NULL,
			izvor TEXT NOT NULL DEFAULT 'ovdje',
			kanal TEXT NOT NULL DEFAULT '',
			datoteka TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS sadrzaj_veze (
			otisak TEXT NOT NULL,
			entitet TEXT NOT NULL,
			entitet_id TEXT NOT NULL,
			uloga TEXT NOT NULL,
			PRIMARY KEY (otisak, entitet, entitet_id, uloga)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sadrzaj_veze_zapis ON sadrzaj_veze(entitet, entitet_id)`,
		`CREATE TABLE IF NOT EXISTS sadrzaj_zeljen (
			otisak TEXT PRIMARY KEY,
			vrsta TEXT NOT NULL,
			bajtova INTEGER NOT NULL,
			trazeno DATETIME,
			razlog TEXT NOT NULL,
			kanal TEXT NOT NULL DEFAULT ''
		)`,
	} {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, fmt.Errorf("spremište sadržaja: %w", err)
		}
	}
	if err := dopuniSpremiste(db); err != nil {
		_ = db.Close() // greška dopune je važnija od greške zatvaranja
		return nil, err
	}
	stari, err := imaStupac(db, "sadrzaj", "podaci")
	if err != nil {
		_ = db.Close() // greška čitanja sheme je važnija od greške zatvaranja
		return nil, err
	}
	s.stari.Store(stari)
	return s, nil
}

// dopuniSpremiste dodaje stupce uvedene nakon što je spremište već
// stvoreno, a zatim kazalo po kanalu. Kanal stoji iza podataka (stupac je
// dodan poslije), pa traženje po kanalu bez kazala čita svaki dokument
// cijeli; stranica Pretplate to radi za svaki kanal koji se ne prati.
func dopuniSpremiste(db *sql.DB) error {
	for _, c := range []struct{ tablica, stupac, opis string }{
		{"sadrzaj", "kanal", "TEXT NOT NULL DEFAULT ''"},
		{"sadrzaj_zeljen", "kanal", "TEXT NOT NULL DEFAULT ''"},
		{"sadrzaj", "datoteka", "TEXT NOT NULL DEFAULT ''"},
	} {
		ima, err := imaStupac(db, c.tablica, c.stupac)
		if err != nil {
			return err
		}
		if ima {
			continue
		}
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", c.tablica, c.stupac, c.opis)); err != nil {
			return fmt.Errorf("spremište sadržaja, stupac %s.%s: %w", c.tablica, c.stupac, err)
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_sadrzaj_kanal ON sadrzaj(kanal)`); err != nil {
		return fmt.Errorf("spremište sadržaja, kazalo kanala: %w", err)
	}
	// pospremanje za svaku datoteku u mapi pita navodi li je popis
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_sadrzaj_datoteka ON sadrzaj(datoteka)`); err != nil {
		return fmt.Errorf("spremište sadržaja, kazalo datoteka: %w", err)
	}
	return nil
}

// imaStupac javlja postoji li stupac u tablici
func imaStupac(db *sql.DB, tablica, stupac string) (bool, error) {
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", tablica))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var ime, tip string
		var notnull int
		var zadano any
		var pk int
		if err := rows.Scan(&cid, &ime, &tip, &notnull, &zadano, &pk); err != nil {
			return false, err
		}
		if ime == stupac {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Zatvori zatvara datoteku
func (s *Spremiste) Zatvori() error { return s.db.Close() }

// Put je putanja baze s popisom sadržaja; prazno za memorijsko spremište.
// Bajtovi su u mapi MapaUz(Put()).
func (s *Spremiste) Put() string { return s.put }

// Veza kaže koji zapis sadržaj drži živim; Kanal je kanal tog zapisa, po
// kojem pretplata odlučuje dohvaća li se i koliko dugo ostaje
type Veza struct {
	Entitet   string
	EntitetID string
	Uloga     string // čemu sadržaj služi zapisu; ime uloge daje aplikacija
	Kanal     string
}

// Upisi sprema sadržaj i vraća njegov otisak. Isti sadržaj drugi put je
// uspjeh bez upisa. Veza se upiše u istoj transakciji, da sadržaj ne bude
// siroče ni na tren.
func (s *Spremiste) Upisi(ctx context.Context, vrsta string, b []byte, izvor string, veze ...Veza) (string, error) {
	if len(b) == 0 {
		return "", errors.New("prazan sadržaj se ne sprema")
	}
	otisak := Otisak(b)
	return otisak, s.upisi(ctx, otisak, vrsta, b, izvor, veze)
}

// UpisiProvjereno sprema sadržaj primljen s drugog čvora ili iz paketa:
// bajtovi moraju dati očekivani otisak, inače se ništa ne upisuje
func (s *Spremiste) UpisiProvjereno(ctx context.Context, ocekivani, vrsta string, b []byte, izvor string, veze ...Veza) error {
	if Otisak(b) != ocekivani {
		return ErrOtisak
	}
	return s.upisi(ctx, ocekivani, vrsta, b, izvor, veze)
}

func (s *Spremiste) upisi(ctx context.Context, otisak, vrsta string, b []byte, izvor string, veze []Veza) error {
	if izvor == "" {
		izvor = "ovdje"
	}
	kanal := kanalVeza(veze)
	s.upis.Lock()
	defer s.upis.Unlock()
	sad := time.Now().UTC()
	rel, err := s.mjesto(ctx, otisak, vrsta, sad)
	if err != nil {
		return err
	}
	// datoteka prije retka: prekid između ostavi višak datoteke, ne redak
	// bez datoteke
	if err := s.dat.zapisi(rel, b); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if kanal == "" {
		_ = tx.QueryRowContext(ctx, `SELECT kanal FROM sadrzaj_zeljen WHERE otisak = ?`, otisak).Scan(&kanal)
	}
	if _, err := tx.ExecContext(ctx, s.upisRetka(), otisak, vrsta, len(b), sad, izvor, kanal, rel); err != nil {
		return fmt.Errorf("upis sadržaja: %w", err)
	}
	for _, v := range veze {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sadrzaj_veze (otisak, entitet, entitet_id, uloga) VALUES (?, ?, ?, ?)
			ON CONFLICT DO NOTHING`, otisak, v.Entitet, v.EntitetID, v.Uloga); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sadrzaj_zeljen WHERE otisak = ?`, otisak); err != nil {
		return err
	}
	return tx.Commit()
}

// kanalVeza je kanal prve veze koja ga ima; prazno kad nijedna nema
func kanalVeza(veze []Veza) string {
	for _, v := range veze {
		if v.Kanal != "" {
			return v.Kanal
		}
	}
	return ""
}

// upisRetka je upis retka u popis sadržaja. Redak koji već postoji
// zadržava sve osim mjesta datoteke, koje dobije ako ga još nema. Dok
// seljenje traje, stari stupac podaci ne smije biti prazan (NOT NULL), pa
// dobije prazne bajtove: pravi su u datoteci.
func (s *Spremiste) upisRetka() string {
	const vec = ` ON CONFLICT(otisak) DO UPDATE SET datoteka = excluded.datoteka WHERE sadrzaj.datoteka = ''`
	if s.stari.Load() {
		return `INSERT INTO sadrzaj (otisak, vrsta, bajtova, primljeno, izvor, kanal, datoteka, podaci) VALUES (?, ?, ?, ?, ?, ?, ?, x'')` + vec
	}
	return `INSERT INTO sadrzaj (otisak, vrsta, bajtova, primljeno, izvor, kanal, datoteka) VALUES (?, ?, ?, ?, ?, ?, ?)` + vec
}

// Citaj vraća bajtove i vrstu sadržaja; ErrNema kad ga čvor ne drži
func (s *Spremiste) Citaj(ctx context.Context, otisak string) ([]byte, string, error) {
	b, vrsta, _, err := s.CitajSKanalom(ctx, otisak)
	return b, vrsta, err
}

// CitajSKanalom vraća bajtove, vrstu i kanal sadržaja; ErrNema kad ga nema
func (s *Spremiste) CitajSKanalom(ctx context.Context, otisak string) ([]byte, string, string, error) {
	var vrsta, kanal, rel string
	err := s.db.QueryRowContext(ctx, `SELECT vrsta, kanal, datoteka FROM sadrzaj WHERE otisak = ?`, otisak).Scan(&vrsta, &kanal, &rel)
	if err == sql.ErrNoRows {
		return nil, "", "", ErrNema
	}
	if err != nil {
		return nil, "", "", err
	}
	b, err := s.dat.citaj(rel)
	if errors.Is(err, ErrNema) {
		if b = s.izStupca(ctx, otisak); b != nil {
			err = nil // još nije preseljen
		}
	}
	if err != nil {
		return nil, "", "", err
	}
	return b, vrsta, kanal, nil
}

// Ima javlja drži li čvor sadržaj: redak u popisu i datoteku. Bez datoteke
// (netko je obrisao mapu) sadržaj se opet traži od drugih čvorova.
func (s *Spremiste) Ima(ctx context.Context, otisak string) bool {
	var rel string
	if s.db.QueryRowContext(ctx, `SELECT datoteka FROM sadrzaj WHERE otisak = ?`, otisak).Scan(&rel) != nil {
		return false // nema retka ili se baza ne da pitati
	}
	return s.dat.ima(rel) || s.uStupcu(ctx, otisak)
}

// Vezi bilježi da zapis drži sadržaj; sadržaj ne mora još biti ovdje
func (s *Spremiste) Vezi(ctx context.Context, otisak string, v Veza) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sadrzaj_veze (otisak, entitet, entitet_id, uloga) VALUES (?, ?, ?, ?)
		ON CONFLICT DO NOTHING`, otisak, v.Entitet, v.EntitetID, v.Uloga)
	return err
}

// ImaVezu javlja je li zapis u toj ulozi već vezan uz sadržaj
func (s *Spremiste) ImaVezu(ctx context.Context, otisak string, v Veza) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT count(*) FROM sadrzaj_veze WHERE otisak = ? AND entitet = ? AND entitet_id = ? AND uloga = ?`,
		otisak, v.Entitet, v.EntitetID, v.Uloga).Scan(&n)
	return n > 0
}

// PostaviKanal upisuje kanal sadržaju koji ga još nema i javlja je li ga
// upisao. Sadržaj spremljen prije nego što mu je zapis davao kanal tako
// dobiva kanal po kojem pretplata odlučuje kome ide i koliko ostaje; kanal
// koji sadržaj već ima ne mijenja se.
func (s *Spremiste) PostaviKanal(ctx context.Context, otisak, kanal string) (bool, error) {
	if kanal == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE sadrzaj SET kanal = ? WHERE otisak = ? AND kanal = ''`, kanal, otisak)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// OtisakPoUlozi vraća otisak sadržaja vezanog uz zapis u zadanoj ulozi;
// prazno kad takve veze nema. Aplikacija može ulozi dati oznaku po kojoj
// se sadržaj nađe i bez znanja o otisku.
func (s *Spremiste) OtisakPoUlozi(ctx context.Context, entitet, uloga string) string {
	var otisak string
	_ = s.db.QueryRowContext(ctx, `SELECT otisak FROM sadrzaj_veze WHERE entitet = ? AND uloga = ? LIMIT 1`, entitet, uloga).Scan(&otisak)
	return otisak
}

// OtisakZapisaPoUlozi je OtisakPoUlozi za jedan zapis: otisak sadržaja koji
// taj zapis drži u zadanoj ulozi; prazno kad ga ne drži
func (s *Spremiste) OtisakZapisaPoUlozi(ctx context.Context, entitet, entitetID, uloga string) string {
	var otisak string
	row := s.db.QueryRowContext(ctx, `SELECT otisak FROM sadrzaj_veze WHERE entitet = ? AND entitet_id = ? AND uloga = ? LIMIT 1`,
		entitet, entitetID, uloga)
	_ = row.Scan(&otisak) // nema veze ili greška čitanja: prazan otisak, kao da veze nema
	return otisak
}

// OdveziUlogu miče vezu jednog zapisa u zadanoj ulozi; veze drugih zapisa
// u istoj ulozi ostaju. Sadržaj koji time ostane bez ijedne veze smije se
// ukloniti.
func (s *Spremiste) OdveziUlogu(ctx context.Context, entitet, entitetID, uloga string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sadrzaj_veze WHERE entitet = ? AND entitet_id = ? AND uloga = ?`, entitet, entitetID, uloga)
	return err
}

// OdveziIUkloni miče vezu jednog zapisa sa sadržajem. Kad sadržaj time ostane bez
// ijedne veze, s računala nestaju i bajtovi i želja, pa ga više nitko ne traži.
// Ostaje sadržaj koji drži neki drugi zapis i sadržaj druge vrste, koji može
// živjeti i bez veza. Javlja je li ta veza postojala.
func (s *Spremiste) OdveziIUkloni(ctx context.Context, otisak, vrsta string, v Veza) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM sadrzaj_veze WHERE otisak = ? AND entitet = ? AND entitet_id = ? AND uloga = ?`, otisak, v.Entitet, v.EntitetID, v.Uloga)
	if err != nil {
		return false, err
	}
	bezVeze := ` WHERE otisak = ? AND vrsta = ? AND NOT EXISTS (SELECT 1 FROM sadrzaj_veze v WHERE v.otisak = ?)`
	mjesta, err := stupacUpita(ctx, tx, `DELETE FROM sadrzaj`+bezVeze+` RETURNING datoteka`, otisak, vrsta, otisak)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sadrzaj_zeljen`+bezVeze, otisak, vrsta, otisak); err != nil {
		return false, err
	}
	bilo, _ := res.RowsAffected() // SQLite ga uvijek zna
	return bilo > 0, s.potvrdiPaUkloni(ctx, tx, mjesta)
}

// BrisanjeKanala kaže koliko sadržaja jednog kanala brisanje odnese s
// ovog računala i koliko ostavi
type BrisanjeKanala struct {
	Obrisano int   // sadržaja s drugih čvorova
	Bajtova  int64 // koliko su teški
	Ostaje   int   // sadržaja nastalih ovdje
}

// TrebaZapisu javlja treba li sadržaj (otisak) zapisu koji nakon brisanja
// kanala ostaje na računalu. Takav sadržaj brisanje kanala ne miče, ni kad
// je stigao s drugog čvora: inače bi zapis ostao, a njegov sadržaj ne bi,
// i više ga nitko ne bi tražio.
type TrebaZapisu func(ctx context.Context, otisak, entitet, id string) (bool, error)

// PregledKanala kaže što bi ObrisiKanal obrisao, a ne briše ništa
func (s *Spremiste) PregledKanala(ctx context.Context, kanal string, treba TrebaZapisu) (BrisanjeKanala, error) {
	_, b, err := s.zaBrisanjeKanala(ctx, kanal, treba)
	return b, err
}

// ObrisiKanal miče s računala sadržaj jednog kanala koji je stigao s drugih
// čvorova, s njegovim vezama, i popis za dohvat tog kanala. Radi se kad se
// kanal briše s čvora, pa taj sadržaj više nema tko tražiti. Sadržaj nastao
// ovdje ostaje, kao i kod Otpusti: ovaj čvor možda je jedini koji ga ima.
// Ostaje i sadržaj koji treba zapisu koji ostaje (treba; nil kad ne ostaje
// nijedan zapis).
func (s *Spremiste) ObrisiKanal(ctx context.Context, kanal string, treba TrebaZapisu) (BrisanjeKanala, error) {
	otisci, b, err := s.zaBrisanjeKanala(ctx, kanal, treba)
	if err != nil || kanal == "" {
		return BrisanjeKanala{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrisanjeKanala{}, err
	}
	defer tx.Rollback()
	var mjesta []string
	for _, o := range otisci {
		m, err := obrisiSadrzaj(ctx, tx, o)
		if err != nil {
			return BrisanjeKanala{}, err
		}
		mjesta = append(mjesta, m...)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sadrzaj_zeljen WHERE kanal = ?`, kanal); err != nil {
		return BrisanjeKanala{}, err
	}
	return b, s.potvrdiPaUkloni(ctx, tx, mjesta)
}

// zaBrisanjeKanala vraća otiske sadržaja kanala koji su stigli s drugih
// čvorova, a ne trebaju zapisu koji ostaje, i pregled brisanja. Isti popis
// koriste pregled i brisanje, pa potvrda prije brisanja kaže točno ono što
// se obriše.
func (s *Spremiste) zaBrisanjeKanala(ctx context.Context, kanal string, treba TrebaZapisu) ([]string, BrisanjeKanala, error) {
	tudji, b, err := s.sadrzajKanala(ctx, kanal)
	if err != nil {
		return nil, BrisanjeKanala{}, err
	}
	var otisci []string
	for _, t := range tudji {
		uzZapis, err := s.trebaZapisu(ctx, t.otisak, treba)
		if err != nil {
			return nil, BrisanjeKanala{}, err
		}
		if uzZapis {
			b.Ostaje++
			continue
		}
		otisci = append(otisci, t.otisak)
		b.Bajtova += t.bajtova
	}
	b.Obrisano = len(otisci)
	return otisci, b, nil
}

// sadrzajKanala je sadržaj kanala koji je stigao s drugih čvorova; sadržaj
// nastao ovdje samo se prebroji (b.Ostaje)
func (s *Spremiste) sadrzajKanala(ctx context.Context, kanal string) (tudji []sadrzajUKanalu, b BrisanjeKanala, err error) {
	if kanal == "" {
		return nil, b, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT otisak, bajtova, izvor = 'ovdje' FROM sadrzaj WHERE kanal = ?`, kanal)
	if err != nil {
		return nil, b, err
	}
	defer rows.Close()
	for rows.Next() {
		var t sadrzajUKanalu
		var ovdje bool
		if err := rows.Scan(&t.otisak, &t.bajtova, &ovdje); err != nil {
			return nil, BrisanjeKanala{}, err
		}
		if ovdje {
			b.Ostaje++
			continue
		}
		tudji = append(tudji, t)
	}
	return tudji, b, rows.Err()
}

// KanaliTudjegSadrzaja su kanali u kojima spremište drži sadržaj koji je
// stigao s drugih čvorova
func (s *Spremiste) KanaliTudjegSadrzaja(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT kanal FROM sadrzaj WHERE izvor <> 'ovdje' AND kanal <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// sadrzajUKanalu je jedan sadržaj kanala: otisak i težina
type sadrzajUKanalu struct {
	otisak  string
	bajtova int64
}

// trebaZapisu javlja treba li sadržaj barem jednom zapisu uz koji je vezan,
// a koji nakon brisanja kanala ostaje na računalu
func (s *Spremiste) trebaZapisu(ctx context.Context, otisak string, treba TrebaZapisu) (bool, error) {
	if treba == nil {
		return false, nil
	}
	veze, err := s.zapisiSadrzaja(ctx, otisak)
	if err != nil {
		return false, err
	}
	for _, z := range veze {
		if da, err := treba(ctx, otisak, z[0], z[1]); err != nil || da {
			return da, err
		}
	}
	return false, nil
}

// zapisiSadrzaja su zapisi (entitet, oznaka) uz koje je sadržaj vezan
func (s *Spremiste) zapisiSadrzaja(ctx context.Context, otisak string) ([][2]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT entitet, entitet_id FROM sadrzaj_veze WHERE otisak = ? AND entitet <> ''`, otisak)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var z [2]string
		if err := rows.Scan(&z[0], &z[1]); err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// obrisiSadrzaj miče jedan sadržaj i sve njegove veze; vraća mjesto
// datoteke obrisanog sadržaja
func obrisiSadrzaj(ctx context.Context, tx *sql.Tx, otisak string) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sadrzaj_veze WHERE otisak = ?`, otisak); err != nil {
		return nil, err
	}
	return stupacUpita(ctx, tx, `DELETE FROM sadrzaj WHERE otisak = ? AND izvor <> 'ovdje' RETURNING datoteka`, otisak)
}

// Odvezi miče sve veze jednog zapisa (kad zapis nestane); sadržaj ostaje
// dok ga pospremanje ne prepozna kao siroče
func (s *Spremiste) Odvezi(ctx context.Context, entitet, entitetID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sadrzaj_veze WHERE entitet = ? AND entitet_id = ?`, entitet, entitetID)
	return err
}

// Zelja je sadržaj za koji čvor zna da postoji, a još ga nema
type Zelja struct {
	Otisak  string
	Vrsta   string
	Bajtova int
	Razlog  string
	Kanal   string
	Trazeno *time.Time
}

// Zeli bilježi sadržaj koji treba dohvatiti; ako ga čvor već drži, ništa
func (s *Spremiste) Zeli(ctx context.Context, otisak, vrsta string, bajtova int, razlog, kanal string) error {
	if s.Ima(ctx, otisak) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sadrzaj_zeljen (otisak, vrsta, bajtova, razlog, kanal) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(otisak) DO UPDATE SET razlog = excluded.razlog, kanal = excluded.kanal`, otisak, vrsta, bajtova, razlog, kanal)
	return err
}

// Zeljen javlja je li sadržaj već na popisu za dohvat
func (s *Spremiste) Zeljen(ctx context.Context, otisak string) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT count(*) FROM sadrzaj_zeljen WHERE otisak = ?`, otisak).Scan(&n)
	return n > 0
}

// Zeljeni vraća što čvor još treba dohvatiti, najstarije traženo prvo
func (s *Spremiste) Zeljeni(ctx context.Context, najvise int) ([]Zelja, error) {
	return s.ZeljeniKoje(ctx, najvise, func(Zelja) bool { return true })
}

// ZeljeniKoje vraća do najvise želja koje uzmi prihvati, istim redom kao
// Zeljeni. Ostale se preskaču, pa želje koje čvor po pretplati ne dohvaća ne
// zauzimaju mjesta onima koje dohvaća.
func (s *Spremiste) ZeljeniKoje(ctx context.Context, najvise int, uzmi func(Zelja) bool) ([]Zelja, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT otisak, vrsta, bajtova, razlog, kanal, trazeno FROM sadrzaj_zeljen
		ORDER BY trazeno IS NOT NULL, trazeno`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Zelja
	for len(out) < najvise && rows.Next() {
		z, err := citajZelju(rows)
		if err != nil {
			return nil, err
		}
		if uzmi(z) {
			out = append(out, z)
		}
	}
	return out, rows.Err()
}

// citajZelju čita jedan redak popisa za dohvat
func citajZelju(rows *sql.Rows) (Zelja, error) {
	var z Zelja
	var t sql.NullTime
	err := rows.Scan(&z.Otisak, &z.Vrsta, &z.Bajtova, &z.Razlog, &z.Kanal, &t)
	if t.Valid {
		z.Trazeno = &t.Time
	}
	return z, err
}

// Trazeno bilježi pokušaj dohvata, da se redoslijed pokušaja vrti
func (s *Spremiste) Trazeno(ctx context.Context, otisak string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sadrzaj_zeljen SET trazeno = ? WHERE otisak = ?`, time.Now().UTC(), otisak)
	return err
}

// Primljen je sadržaj koji je stigao s drugog čvora; po kanalu i vremenu
// primitka pretplata odlučuje koliko dugo ostaje na ovom računalu
type Primljen struct {
	Otisak    string
	Kanal     string
	Bajtova   int
	Primljeno time.Time
}

// PrimljeniPrije vraća sadržaje primljene s drugih čvorova prije zadanog
// vremena; ono što je nastalo ovdje ne vraća, jer se ne otpušta
func (s *Spremiste) PrimljeniPrije(ctx context.Context, prije time.Time) ([]Primljen, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT otisak, kanal, bajtova, primljeno FROM sadrzaj WHERE izvor <> 'ovdje' AND primljeno < ?`, prije.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Primljen
	for rows.Next() {
		var p Primljen
		if err := rows.Scan(&p.Otisak, &p.Kanal, &p.Bajtova, &p.Primljeno); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Otpusti miče bajtove primljenog sadržaja s ovog računala, a veze ostaju:
// zapis i dalje zna svoj otisak i sadržaj se može opet dohvatiti. Što je
// nastalo ovdje ne otpušta se, jer bi ovaj čvor mogao biti jedini koji ga ima.
func (s *Spremiste) Otpusti(ctx context.Context, otisak string) error {
	return s.obrisiRedak(ctx, `DELETE FROM sadrzaj WHERE otisak = ? AND izvor <> 'ovdje' RETURNING datoteka`, otisak,
		"sadržaj je nastao ovdje ili ga nema")
}

// PospremiVrstu briše sadržaj zadane vrste koji nije u zadrzi, i želju za
// njim. Sadržaju se prije toga odvežu veze zadanog entiteta; ostaje onaj
// koji drži neki drugi zapis. Briše i ono što je nastalo ovdje: pozivatelj
// odlučuje što od te vrste još treba. Vraća koliko je sadržaja obrisano.
func (s *Spremiste) PospremiVrstu(ctx context.Context, vrsta, entitet string, zadrzi map[string]bool) (int, error) {
	ostaju, _ := json.Marshal(slices.Collect(maps.Keys(zadrzi))) // popis otisaka uvijek se da zapisati
	const izvan = ` NOT IN (SELECT value FROM json_each(?))`
	koraci := []struct {
		upit string
		args []any
	}{
		{`DELETE FROM sadrzaj_veze WHERE entitet = ? AND otisak` + izvan + `
			AND otisak IN (SELECT otisak FROM sadrzaj WHERE vrsta = ? UNION SELECT otisak FROM sadrzaj_zeljen WHERE vrsta = ?)`,
			[]any{entitet, string(ostaju), vrsta, vrsta}},
		{`DELETE FROM sadrzaj WHERE vrsta = ? AND otisak` + izvan + `
			AND NOT EXISTS (SELECT 1 FROM sadrzaj_veze v WHERE v.otisak = sadrzaj.otisak) RETURNING datoteka`, []any{vrsta, string(ostaju)}},
		{`DELETE FROM sadrzaj_zeljen WHERE vrsta = ? AND otisak` + izvan + `
			AND NOT EXISTS (SELECT 1 FROM sadrzaj_veze v WHERE v.otisak = sadrzaj_zeljen.otisak)`, []any{vrsta, string(ostaju)}},
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var obrisani []string
	for i, k := range koraci {
		if i != 1 {
			if _, err := tx.ExecContext(ctx, k.upit, k.args...); err != nil {
				return 0, err
			}
			continue
		}
		if obrisani, err = stupacUpita(ctx, tx, k.upit, k.args...); err != nil {
			return 0, err
		}
	}
	return len(obrisani), s.potvrdiPaUkloni(ctx, tx, obrisani)
}

// potvrdiPaUkloni potvrđuje brisanje u bazi, pa miče datoteke sadržaja
// kojih više nema; datoteke ostaju ako potvrda ne uspije
func (s *Spremiste) potvrdiPaUkloni(ctx context.Context, tx *sql.Tx, mjesta []string) error {
	if err := tx.Commit(); err != nil {
		return err
	}
	s.ukloniDatoteke(ctx, mjesta)
	return nil
}

// upitnik je baza ili transakcija nad kojom ide upit
type upitnik interface {
	QueryContext(ctx context.Context, upit string, args ...any) (*sql.Rows, error)
}

// stupacUpita vraća prvi stupac svih redaka upita (popis, ili brisanje s
// RETURNING)
func stupacUpita(ctx context.Context, q upitnik, upit string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, upit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Dio je jedan dio sadržaja za prijenos
type Dio struct {
	Redni   int    `json:"redni"`
	Otisak  string `json:"otisak"`
	Bajtova int    `json:"bajtova"`
}

// Dijelovi računa popis dijelova sadržaja: isti sadržaj daje iste dijelove
// svugdje, pa primatelj zna što već ima
func Dijelovi(b []byte) []Dio {
	var out []Dio
	for i := 0; i < len(b); i += VelicinaDijela {
		kraj := i + VelicinaDijela
		if kraj > len(b) {
			kraj = len(b)
		}
		out = append(out, Dio{Redni: len(out), Otisak: Otisak(b[i:kraj]), Bajtova: kraj - i})
	}
	return out
}

// Sirocad vraća otiske bez ijedne veze: nijedan zapis ih ne traži
func (s *Spremiste) Sirocad(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT otisak FROM sadrzaj s WHERE NOT EXISTS (SELECT 1 FROM sadrzaj_veze v WHERE v.otisak = s.otisak)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Ukloni briše bajtove sadržaja s ovog čvora, ali samo ako ga nijedan zapis
// ne drži: sadržaj koji zapis traži ostaje dok je zapisa
func (s *Spremiste) Ukloni(ctx context.Context, otisak string) error {
	return s.obrisiRedak(ctx, `DELETE FROM sadrzaj WHERE otisak = ? AND NOT EXISTS (SELECT 1 FROM sadrzaj_veze v WHERE v.otisak = sadrzaj.otisak) RETURNING datoteka`, otisak,
		"sadržaj drži neki zapis ili ga nema")
}

// obrisiRedak briše redak sadržaja upitom s RETURNING datoteka i miče
// njegovu datoteku; kad upit ništa ne obriše, vraća grešku s porukom nista
func (s *Spremiste) obrisiRedak(ctx context.Context, upit, otisak, nista string) error {
	mjesta, err := stupacUpita(ctx, s.db, upit, otisak)
	if err != nil {
		return err
	}
	if len(mjesta) == 0 {
		return errors.New(nista)
	}
	s.ukloniDatoteke(ctx, mjesta)
	return nil
}

// Stanje je pregled spremišta za administraciju
type Stanje struct {
	Sadrzaja int
	Bajtova  int64
	Zeljenih int
	// ZeljenihBajtova je koliko traženi sadržaji teže, koliko ih se zna
	ZeljenihBajtova int64
	Sirocadi        int
}

// Stanje broji sadržaje, bajtove, željene i siročad
func (s *Spremiste) Stanje(ctx context.Context) (Stanje, error) {
	var st Stanje
	var bajtova sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT count(*), sum(bajtova) FROM sadrzaj`).Scan(&st.Sadrzaja, &bajtova); err != nil {
		return st, err
	}
	st.Bajtova = bajtova.Int64
	var zeljenih sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT count(*), sum(bajtova) FROM sadrzaj_zeljen`).Scan(&st.Zeljenih, &zeljenih); err != nil {
		return st, err
	}
	st.ZeljenihBajtova = zeljenih.Int64
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM sadrzaj s WHERE NOT EXISTS (SELECT 1 FROM sadrzaj_veze v WHERE v.otisak = s.otisak)`).Scan(&st.Sirocadi)
	return st, err
}
