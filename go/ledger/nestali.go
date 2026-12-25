package ledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Nestao ispravak je verzija koja je u času pisanja zamijenila zadnju
// verziju zapisa, a u poretku je ispred nje, jer je onoj drugoj sat bio
// naprijed. Zapis zato i dalje pokazuje zamijenjenu verziju, a ispravak
// stoji samo u knjizi. Dok ga aplikacija ne označi pregledanim
// (OznaciPregledanim), ne brišu ga Compact ni DeleteVersion; ništa ga ne
// vraća samo. PurgeChannel briše i njega, a aplikacija prije toga može
// pitati koliko ih je (NepregledanihUKanalu). Kad zapis dobije noviju
// verziju ili zamijenjena ode iz knjige, ispravak više nije nestao. Brisanje
// koje je stalo ispred drugog brisanja istog zapisa nije nestalo, jer je
// zapis ionako obrisan. Takvo namjerno piše i ArchiveNakon. Entitetu kojem o
// zapisu ne odlučuje uvijek zadnja verzija pravilo daje PostaviNestao.

// ErrNepregledanIspravak: verzija je nestao ispravak koji nitko nije
// pregledao, pa se ne briše
var ErrNepregledanIspravak = errors.New("zapis nije obrisan: to je ispravak koji se ne vidi jer sat na jednom od računala nije bio točan. Najprije ga označi pregledanim")

// ErrNijeNestao: verzija koju treba označiti pregledanom nije nestao
// ispravak, ili to više nije
var ErrNijeNestao = errors.New("ispravak se više ne vodi kao nestao")

// tablicaPregledanih drži oznake pregledanih ispravaka. Vrijedi samo za ovo
// računalo i ne ide u razmjenu ni u Schema, da je ne dobije ni izvezena
// knjiga. Stvori je prvo označavanje; dok je nema, ništa nije pregledano.
const tablicaPregledanih = `CREATE TABLE IF NOT EXISTS pregledani_ispravci (
	version_id TEXT PRIMARY KEY,
	kad DATETIME NOT NULL,
	tko TEXT NOT NULL
)`

// nestao je uvjet za nestao ispravak u retku tablice s nadimkom t. Zadnja
// verzija zapisa je baš ona koju je zamijenio: novija od nje značila bi da
// je zapis u međuvremenu ponovno upisan. Prvi dio uvjeta ima svoj indeks
// (idx_versions_nestale).
func nestao(t string) string { return ispredZamijenjene(t) + ` AND ` + zamijenjenaJeZadnja(t) }

func ispredZamijenjene(t string) string { return t + `.supersedes > ` + t + `.version_id` }

func zamijenjenaJeZadnja(t string) string {
	return t + `.supersedes = ` + zadnjaZapisa(t) + `
		AND NOT (` + t + `.archived = 1 AND EXISTS (SELECT 1 FROM record_versions b WHERE b.version_id = ` + t + `.supersedes AND b.archived = 1))`
}

// nepregledan je uvjet nestao bez ispravaka koji su označeni pregledanima
func nepregledan(ctx context.Context, db Execer, t string) (string, error) {
	return bezPregledanih(ctx, db, t, nestao(t))
}

// mozdaNepregledan je uvjet nepregledan, s argumentima, koji uz entitete iz
// PostaviNestao propušta svaki ispravak ispred zamijenjene verzije: o njima
// odlučuje poPravilu
func mozdaNepregledan(ctx context.Context, db Execer, t string) (string, []any, error) {
	uvjet, err := bezPregledanih(ctx, db, t, ispredZamijenjene(t)+
		` AND (`+t+`.entity IN (SELECT value FROM json_each(?)) OR `+zamijenjenaJeZadnja(t)+`)`)
	return uvjet, []any{entitetiSPravilomNestalih()}, err
}

// poPravilu ostavlja ispravke koji su nestali i po pravilu svog entiteta;
// entitet bez pravila (PostaviNestao) ostaje
func (r *Recorder) poPravilu(ctx context.Context, db Execer, ispravci []Version) ([]Version, error) {
	var out []Version
	for _, v := range ispravci {
		nestao := praviloNestalih(v.Entity)
		if nestao == nil {
			out = append(out, v)
			continue
		}
		povijest, err := r.citajVerzije(ctx, db, `SELECT `+columns+` FROM record_versions
			WHERE entity = ? AND entity_id = ? AND NOT `+izvanGodina+` ORDER BY version_id DESC`, v.Entity, v.EntityID)
		if err != nil {
			return nil, err
		}
		if nestao(v, povijest) {
			out = append(out, v)
		}
	}
	return out, nil
}

// bezPregledanih dodaje uvjetu da ispravak nije označen pregledanim
func bezPregledanih(ctx context.Context, db Execer, t, uvjet string) (string, error) {
	var ima bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pregledani_ispravci')`).Scan(&ima)
	if err != nil {
		return "", fmt.Errorf("pregledani ispravci: %w", err)
	}
	if !ima {
		return uvjet, nil
	}
	return uvjet + ` AND ` + t + `.version_id NOT IN (SELECT version_id FROM pregledani_ispravci)`, nil
}

// NepregledaniZapisi su oznake zapisa jednog entiteta koji imaju nestao
// ispravak, a nitko ga nije pregledao. Brisanje cijelih zapisa ih
// preskače.
func NepregledaniZapisi(ctx context.Context, db *sql.DB, entity string) (map[string]bool, error) {
	uvjet, err := nepregledan(ctx, db, "v")
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT v.entity_id FROM record_versions v WHERE v.entity = ? AND `+uvjet, entity)
	if err != nil {
		return nil, fmt.Errorf("nestali ispravci (%s): %w", entity, err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// upitNepregledanih čita ispravke po uvjetu mozdaNepregledan, od najnovijeg. Plus
// uz version_id u poretku drži upit na idx_versions_nestale: bez njega bi
// poredak po glavnom ključu prošao cijelu knjigu.
func upitNepregledanih(uvjet string) string {
	return `SELECT ` + columns + ` FROM record_versions WHERE ` + uvjet + ` ORDER BY +version_id DESC`
}

// NepregledaniIspravci su svi nestali ispravci koje nitko nije pregledao, od
// najnovijeg
func (r *Recorder) NepregledaniIspravci(ctx context.Context) ([]Version, error) {
	uvjet, args, err := mozdaNepregledan(ctx, r.db, "record_versions")
	if err != nil {
		return nil, err
	}
	ispravci, err := r.query(ctx, upitNepregledanih(uvjet), args...)
	if err != nil {
		return nil, err
	}
	return r.poPravilu(ctx, r.db, ispravci)
}

// NepregledanihUKanalu broji nestale ispravke drugih čvorova koje bi
// PurgeChannel obrisao, a nitko ih nije pregledao
func (r *Recorder) NepregledanihUKanalu(ctx context.Context, tx Execer, channel string) (int, error) {
	uvjet, err := nepregledan(ctx, tx, "v")
	if err != nil {
		return 0, err
	}
	var n int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions v WHERE v.channel = ? AND v.node_id <> ? AND `+uvjet, channel, r.nodeID).Scan(&n)
	return n, err
}

// jeNepregledan javlja je li verzija nestao ispravak koji nitko nije
// pregledao. Ispravak čije se vrijeme nastanka ne da pročitati pravilo ne
// može ocijeniti, pa ostaje nestao.
func (r *Recorder) jeNepregledan(ctx context.Context, db Execer, versionID string) (bool, error) {
	uvjet, args, err := mozdaNepregledan(ctx, db, "v")
	if err != nil {
		return false, err
	}
	var mozda bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM record_versions v WHERE v.version_id = ? AND `+uvjet+`)`,
		append([]any{versionID}, args...)...).Scan(&mozda)
	if err != nil || !mozda {
		return false, err
	}
	v, err := r.citajVerzije(ctx, db, `SELECT `+columns+` FROM record_versions WHERE version_id = ?`, versionID)
	if err != nil || len(v) == 0 {
		return err == nil, err
	}
	v, err = r.poPravilu(ctx, db, v)
	return len(v) > 0, err
}

// OznaciPregledanim upisuje da je tko pregledao nestao ispravak. Zapis se
// time ne mijenja, a održavanje ispravak dalje smije obrisati. Oznaka
// vrijedi samo na ovom računalu.
func (r *Recorder) OznaciPregledanim(ctx context.Context, versionID, tko string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, tablicaPregledanih); err != nil {
		return fmt.Errorf("oznaka pregledanog ispravka: %w", err)
	}
	ceka, err := r.jeNepregledan(ctx, tx, versionID)
	if err != nil {
		return err
	}
	if !ceka {
		return ErrNijeNestao
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pregledani_ispravci (version_id, kad, tko) VALUES (?, ?, ?)`,
		versionID, time.Now().UTC(), tko); err != nil {
		return fmt.Errorf("oznaka pregledanog ispravka: %w", err)
	}
	return tx.Commit()
}
