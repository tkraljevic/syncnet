package sync

// Probno pravilo čuvanja za testove rupa. goCOP-ovo pravilo je u
// paketu pravilocuvanja, koji uvozi peers, pa ga testovi ovdje ne mogu
// uvesti. Probno ponavlja njegovo ponašanje (mjeseci, praćene letve, rub
// ograde s tolerancijom, kanali očitanja pod ogradom), da testovi jezgre
// rupa ostanu isti, ali se zapisuje u vlastitu tablicu probno_cuvanje.
// Samo goCOP-ovo pravilo testira paket pravilocuvanja.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// probnoCuvanje je pravilo u jednom trenutku: koliko mjeseci tuđih očitanja
// računalo prima (0: sva), letve koje prati u cijelosti i rub ograde
type probnoCuvanje struct {
	mjeseci int
	pracene []string
	rub     time.Time
}

// probnoPraviloCuvanja daje pravilo (nil: bez ograde) i rub ograde
type probnoPraviloCuvanja struct {
	pravilo func() (mjeseci int, pracene []string)
	rub     func() time.Time
}

// probnaTablicaSQL je tablica u koju se probno pravilo zapisuje
const probnaTablicaSQL = `CREATE TABLE IF NOT EXISTS probno_cuvanje (id INTEGER PRIMARY KEY,
	mjeseci INTEGER NOT NULL, pracene TEXT NOT NULL, rub TEXT NOT NULL, zapisano DATETIME NOT NULL)`

// kaoProbnog je stanje pravila kao probnoCuvanje; drugo je bez ograde
func kaoProbnog(p StanjePravila) probnoCuvanje {
	c, _ := p.(probnoCuvanje)
	return c
}

func (o probnoPraviloCuvanja) Sada() StanjePravila {
	p := probnoCuvanje{rub: o.rub()}
	if o.pravilo != nil {
		p.mjeseci, p.pracene = o.pravilo()
	}
	return p
}

func (probnoPraviloCuvanja) Procitaj(ctx context.Context, q Upitnik) (StanjePravila, bool, error) {
	return citajProbno(ctx, q)
}

func (probnoPraviloCuvanja) Upisi(ctx context.Context, tx *sql.Tx, p StanjePravila, kad time.Time) error {
	c := kaoProbnog(p)
	pracene, _ := json.Marshal(append([]string{}, c.pracene...)) // popis teksta uvijek se da zapisati kao JSON
	rub := ""
	if !c.rub.IsZero() {
		rub = c.rub.UTC().Format(time.RFC3339)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO probno_cuvanje (id, mjeseci, pracene, rub, zapisano) VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET mjeseci = excluded.mjeseci, pracene = excluded.pracene, rub = excluded.rub, zapisano = excluded.zapisano`,
		c.mjeseci, string(pracene), rub, kad)
	return err
}

func (probnoPraviloCuvanja) PodOgradom(kanal string) bool { return kanalProbnog(kanal) }

// kanalProbnog: kanal očitanja ili zajednički kanal
func kanalProbnog(kanal string) bool {
	return kanal == "" || strings.HasPrefix(kanal, "ocitanja/")
}

// citajProbno pročita zapisano probno pravilo
func citajProbno(ctx context.Context, q Upitnik) (p probnoCuvanje, zapisano bool, err error) {
	var pracene, rub string
	err = q.QueryRowContext(ctx, `SELECT mjeseci, pracene, rub FROM probno_cuvanje WHERE id = 1`).Scan(&p.mjeseci, &pracene, &rub)
	if errors.Is(err, sql.ErrNoRows) {
		return probnoCuvanje{}, false, nil
	}
	if err != nil {
		return probnoCuvanje{}, false, err
	}
	if rub != "" {
		p.rub, err = time.Parse(time.RFC3339, rub)
	}
	return p, true, errors.Join(err, json.Unmarshal([]byte(pracene), &p.pracene))
}

func (p probnoCuvanje) Ograduje() bool { return p.mjeseci > 0 }

// ProsirenoOd: dulje ili neograničeno razdoblje, nova praćena letva ili rub
// unatrag više od 96 sati
func (p probnoCuvanje) ProsirenoOd(s StanjePravila) bool {
	staro := kaoProbnog(s)
	dulje := staro.mjeseci > 0 && (p.mjeseci == 0 || p.mjeseci > staro.mjeseci)
	nova := slices.ContainsFunc(p.pracene, func(l string) bool { return !slices.Contains(staro.pracene, l) })
	unatrag := !p.rub.IsZero() && p.rub.Before(staro.rub.Add(-96*time.Hour))
	return dulje || nova || unatrag
}

// ZaZapis: sadašnje pravilo, s najvećim rubom dosad; nakon proširenja rub je
// sadašnji
func (p probnoCuvanje) ZaZapis(s StanjePravila, sire bool) StanjePravila {
	if staro := kaoProbnog(s); !sire && staro.rub.After(p.rub) {
		p.rub = staro.rub
	}
	return p
}

// probnoPravilo je probno pravilo čuvanja ovog servisa (fn: mjeseci i
// praćene letve), uz rub ograde iz PostaviStanjePrihvata, kao goCOP-ovo;
// napravi i njegovu tablicu
func (s *Service) probnoPravilo(fn func() (mjeseci int, pracene []string)) PraviloPrihvata {
	if _, err := s.db.Exec(probnaTablicaSQL); err != nil {
		panic(err)
	}
	return probnoPraviloCuvanja{pravilo: fn, rub: func() time.Time { return s.ogradaSada().rub }}
}
