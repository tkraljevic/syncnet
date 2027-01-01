package ledger

// Popravak vremena nastanka. Verzija s vremenom nastanka izvan godina od 1.
// do 9999. (IspravnoVrijeme) ne prima se i ne šalje, a u knjizi se ponaša kao
// da je nema. Kod nekih zapisa to vrati ranije stanje, npr. obrisan zapis.
// Za vrste koje aplikacija izričito zada popravi se zato samo to vrijeme:
// novo se uzme iz oznake verzije, pa je isto na svakom računalu i ne ovisi o
// satu. Oznaka, autor i sadržaj ostaju isti i ne nastaje nova verzija.
//
// To je iznimka od pravila da se knjiga ne prepisuje. Potpis autora pokriva
// staro vrijeme, pa nad popravljenom verzijom ne vrijedi i skida se: ona je
// dalje verzija bez potpisa. Autor svoju nakon popravka potpiše ponovno
// (PotpisiVlastiteStare), a potpis tada vrijedi i nad verzijom popravljenom
// na drugom računalu.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"
)

// SNastankomIzOznake je ista verzija s vremenom nastanka iz oznake i bez
// potpisa. Verziju s ispravnim vremenom vrati nepromijenjenu, kao i onu iz
// čije se oznake vrijeme ne da uzeti: takvu knjiga i dalje ne prima. Javlja je
// li verzija popravljena.
func SNastankomIzOznake(v Version) (Version, bool) {
	t, ima := VrijemeOznake(v.VersionID)
	if IspravnoVrijeme(v.CreatedAt) || !ima || !IspravnoVrijeme(t) {
		return v, false
	}
	v.CreatedAt, v.Potpis, v.KljucAutora = t, "", ""
	return v, true
}

// PopraviNastanak u knjizi popravi vrijeme nastanka verzija zadanih vrsta,
// živih i brisanja, kojima je izvan godina od 1. do 9999. (SNastankomIzOznake).
// Zove se pri pokretanju, prije svega što knjigu čita ili potpisuje, s istim
// vrstama koje je aplikacija zadala za primanje (PostaviPopravakNastanka u
// paketu sync). Bez vrsta ne radi ništa. Vraća koliko je verzija popravljeno
// i kojima je pritom skinut potpis.
func (r *Recorder) PopraviNastanak(ctx context.Context, entiteti ...string) (popravljeno int, bezPotpisa []string, err error) {
	if len(entiteti) == 0 {
		return 0, nil, nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	verzije, err := sNemogucimNastankom(ctx, tx, entiteti)
	if err == nil {
		bezPotpisa, err = r.upisiNastanak(ctx, tx, verzije)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return 0, nil, fmt.Errorf("popravak vremena nastanka: %w", err)
	}
	return len(verzije), bezPotpisa, nil
}

// upisiNastanak upisuje verzijama vrijeme iz oznake; vraća one kojima je
// skinut potpis. Verzija koju je napisalo ovo računalo prepoznaje se po tome
// što joj je vrijeme primanja jednako vremenu nastanka. Njoj se vrijeme
// primanja briše, pa je naknadni potpis potpiše kao svaku vlastitu bez
// potpisa (PotpisiVlastiteStare).
func (r *Recorder) upisiNastanak(ctx context.Context, tx *sql.Tx, verzije []Version) ([]string, error) {
	var bezPotpisa []string
	for _, v := range verzije {
		nastanak, _ := VrijemeOznake(v.VersionID)
		if err := r.odvojiPrimljenu(ctx, tx, v.VersionID, nastanak); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE record_versions SET created_at = ?1, potpis = '', kljuc_autora = '',
			primljeno = CASE WHEN node_id = ?2 AND primljeno = created_at THEN NULL ELSE primljeno END WHERE version_id = ?3`,
			nastanak, r.nodeID, v.VersionID); err != nil {
			return nil, err
		}
		if v.Potpis != "" {
			bezPotpisa = append(bezPotpisa, v.VersionID)
		}
	}
	return bezPotpisa, nil
}

// odvojiPrimljenu čuva razliku između verzije koju je napisalo ovo računalo i
// one koja je pod njegovim imenom stigla izvana ili za koju se to ne zna. Bez
// vremena primanja brojila bi se među vlastite bez potpisa i
// računalo bi je potpisalo, a kad je stigla baš u trenutku iz oznake, nakon
// popravka izgledala bi kao napisana ovdje (primljeno = created_at). Vrijeme
// primanja joj se zato upiše milisekundu iza nastanka, pa ostane bez potpisa,
// a u dnevnik se zapiše koja je.
func (r *Recorder) odvojiPrimljenu(ctx context.Context, tx *sql.Tx, id string, nastanak time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE record_versions SET primljeno = ?
		WHERE version_id = ? AND node_id = ? AND (primljeno IS NULL OR primljeno = ?)`,
		nastanak.Add(time.Millisecond), id, r.nodeID, nastanak)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if n > 0 {
		log.Printf("knjiga: za verziju %s pod imenom ovog računala ne zna se je li napisana ovdje; nakon popravka vremena nastanka ostaje bez potpisa", id)
	}
	return err
}

// sNemogucimNastankom su oznaka i potpis verzija koje PopraviNastanak mijenja;
// bez onih iz čije se oznake vrijeme ne da uzeti
func sNemogucimNastankom(ctx context.Context, tx *sql.Tx, entiteti []string) ([]Version, error) {
	args := make([]any, len(entiteti))
	for i, e := range entiteti {
		args[i] = e
	}
	rows, err := tx.QueryContext(ctx, `SELECT version_id, potpis FROM record_versions
		WHERE entity IN (?`+strings.Repeat(",?", len(entiteti)-1)+`) AND `+izvanGodina+` ORDER BY version_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for err == nil && rows.Next() {
		var v Version
		err = rows.Scan(&v.VersionID, &v.Potpis)
		if t, ima := VrijemeOznake(v.VersionID); ima && IspravnoVrijeme(t) {
			out = append(out, v)
		}
	}
	if err == nil {
		err = rows.Err()
	}
	return out, err
}
