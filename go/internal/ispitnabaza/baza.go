// Package ispitnabaza otvara baze za testove paketa sync.
//
// Paket sync čita i piše tablice koje mu daje aplikacija: računala,
// članstva, stanje razmjene i ostale. Shema je ovdje samo da se testovi
// razgovora mogu pokrenuti u ovom modulu, bez aplikacije. Nije dio
// biblioteke i nije obećanje kako tablice moraju izgledati.
package ispitnabaza

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/tkraljevic/syncnet/go/internal/adresabaze"
	"github.com/tkraljevic/syncnet/go/ledger"
	_ "modernc.org/sqlite"
)

// Shema su tablice uz knjigu verzija koje sync očekuje u bazi, i dvije
// koje trebaju samo probnim pretplatama (subscriptions i areas)
const Shema = `
CREATE TABLE IF NOT EXISTS peers (
	node_id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	public_key TEXT NOT NULL,
	addresses TEXT NOT NULL DEFAULT '[]',
	is_bootstrap INTEGER NOT NULL DEFAULT 0,
	last_seen DATETIME,
	last_sync DATETIME,
	last_sync_note TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS memberships (
	node_id TEXT PRIMARY KEY,
	public_key TEXT NOT NULL,
	network TEXT NOT NULL,
	issued_by TEXT NOT NULL,
	issued_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	signature TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	primatelj TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ovlasti (
	node_id TEXT PRIMARY KEY,
	public_key TEXT NOT NULL,
	network TEXT NOT NULL,
	issued_by TEXT NOT NULL,
	issued_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	signature TEXT NOT NULL,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS opozivi (
	id TEXT PRIMARY KEY,
	vrsta TEXT NOT NULL,
	node_id TEXT NOT NULL,
	public_key TEXT NOT NULL,
	issued_at DATETIME NOT NULL,
	opozvano_at DATETIME NOT NULL,
	opozvao TEXT NOT NULL DEFAULT '',
	potpisnik TEXT NOT NULL DEFAULT '',
	potpis TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS peer_sync (
	node_id TEXT PRIMARY KEY,
	their_frontier TEXT NOT NULL DEFAULT '{}',
	last_attempt DATETIME,
	last_ok DATETIME,
	last_error TEXT NOT NULL DEFAULT '',
	applied INTEGER NOT NULL DEFAULT 0,
	sent INTEGER NOT NULL DEFAULT 0,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	fails INTEGER NOT NULL DEFAULT 0,
	program TEXT NOT NULL DEFAULT '',
	gradnja TEXT NOT NULL DEFAULT '',
	program_poznat INTEGER NOT NULL DEFAULT 0,
	tailscale TEXT NOT NULL DEFAULT '',
	mogucnosti TEXT NOT NULL DEFAULT '',
	vrste TEXT NOT NULL DEFAULT '',
	ceka_nadogradnju INTEGER NOT NULL DEFAULT 0,
	mogucnosti_poznate INTEGER NOT NULL DEFAULT 0,
	uloge TEXT NOT NULL DEFAULT '',
	karta TEXT NOT NULL DEFAULT '',
	adrese TEXT NOT NULL DEFAULT '',
	put TEXT NOT NULL DEFAULT '',
	put_privatna INTEGER NOT NULL DEFAULT 0,
	rtt_ms INTEGER NOT NULL DEFAULT 0,
	put_od DATETIME,
	put_razlog TEXT NOT NULL DEFAULT '',
	put_pokusaji INTEGER NOT NULL DEFAULT 0,
	put_uspjesi INTEGER NOT NULL DEFAULT 0,
	put_neuspjesi INTEGER NOT NULL DEFAULT 0,
	put_primljeno INTEGER NOT NULL DEFAULT 0,
	put_poslano INTEGER NOT NULL DEFAULT 0,
	zadnji_zvao TEXT NOT NULL DEFAULT '',
	priprema_pokusaji INTEGER NOT NULL DEFAULT 0,
	priprema_uspjesi INTEGER NOT NULL DEFAULT 0,
	priprema_neuspjesi INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rupe_knjige (
	node_id TEXT NOT NULL,
	channel TEXT NOT NULL,
	odbijeno_od TEXT NOT NULL DEFAULT '',
	odbijeno_do TEXT NOT NULL DEFAULT '',
	trazi_od TEXT NOT NULL DEFAULT '',
	trazi_do TEXT NOT NULL DEFAULT '',
	trazi_nastalo DATETIME,
	PRIMARY KEY (node_id, channel)
);

CREATE TABLE IF NOT EXISTS rupe_pravilo (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	mjeseci INTEGER NOT NULL,
	pracene TEXT NOT NULL DEFAULT '[]',
	rub TEXT NOT NULL DEFAULT '',
	zapisano DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS network (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	name TEXT NOT NULL,
	public_key TEXT NOT NULL,
	joined_at DATETIME NOT NULL,
	protokol TEXT NOT NULL DEFAULT 'gocop',
	kopija_kljuca DATETIME
);

CREATE TABLE IF NOT EXISTS subscriptions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL DEFAULT '',
	sector_id TEXT NOT NULL DEFAULT '',
	area_id INTEGER NOT NULL DEFAULT 0,
	year_from INTEGER NOT NULL DEFAULT 0,
	year_to INTEGER NOT NULL DEFAULT 0,
	razina TEXT NOT NULL DEFAULT 'sve',
	drzi_dana INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS razmjena_odbijeno (
	dan TEXT NOT NULL,
	vrsta TEXT NOT NULL,
	put TEXT NOT NULL DEFAULT '',
	razlog TEXT NOT NULL,
	racunalo TEXT NOT NULL DEFAULT '',
	broj INTEGER NOT NULL,
	zadnje DATETIME NOT NULL,
	PRIMARY KEY (dan, vrsta, put, razlog, racunalo)
);

CREATE TABLE IF NOT EXISTS obnove_kljucem (
	potpis TEXT PRIMARY KEY,
	vrsta TEXT NOT NULL,
	obnova TEXT NOT NULL,
	osnova TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS svjesne_potvrde (
	oznaka TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS obnova_obradjena (
	node_id TEXT PRIMARY KEY,
	potpis TEXT NOT NULL,
	kad DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS uloge_cvora (
	kljuc TEXT PRIMARY KEY,
	vrijednost TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS areas (id INTEGER PRIMARY KEY, sector_id TEXT NOT NULL);
`

// OpenDB otvara bazu za pisanje, bez tablica. Postavke su kao u
// adresabaze.ZaPisanje, samo bez trajnog upisa: test ne mora preživjeti
// nestanak struje, a čekanje diska produlji testove nekoliko puta.
func OpenDB(put string) (*sql.DB, error) {
	return sql.Open("sqlite", adresabaze.Adresa(put, "_pragma=journal_mode(WAL)", "_pragma=foreign_keys(ON)",
		"_pragma=busy_timeout(5000)", "_pragma=synchronous(OFF)", adresabaze.UpisOdPocetka))
}

// predlozak su bajtovi prazne baze sa svim tablicama. Slaže se jednom po
// procesu, jer stvaranje tablica za svaki čvor čini velik dio trajanja
// testova.
var predlozak = sync.OnceValues(func() ([]byte, error) {
	mapa, err := os.MkdirTemp("", "ispitnabaza")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(mapa)
	put := filepath.Join(mapa, "predlozak.db")
	b, err := OpenDB(put)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(InitSchema(b), b.Close()); err != nil {
		return nil, err
	}
	return os.ReadFile(put)
})

// BazaIzPredloska stvori novu bazu s knjigom i svim tablicama u datoteci
// put i otvori je. Datoteku koja već postoji odbija, a isto tako :memory: i
// adresu file:, jer predložak može biti samo datoteka.
func BazaIzPredloska(put string) (*sql.DB, error) {
	if put == ":memory:" || strings.HasPrefix(put, "file:") {
		return nil, fmt.Errorf("baza iz predloška mora biti datoteka, a ne %q", put)
	}
	prazna, err := predlozak()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(put, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(prazna)
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	return OpenDB(put)
}

// Adresa je adresa baze s dodatnim postavkama
func Adresa(put string, p ...string) string { return adresabaze.Adresa(put, p...) }

// SamoZaCitanje je adresa baze koja se otvara samo za čitanje
func SamoZaCitanje(put string) string { return adresabaze.SamoZaCitanje(put) }

// InitSchema stvara knjigu i sve tablice koje još ne postoje
func InitSchema(b *sql.DB) error {
	_, err := b.Exec(ledger.Schema + ";" + Shema)
	return err
}
