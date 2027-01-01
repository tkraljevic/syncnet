package ledger

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// zapisaPoBrisanju je koliko se zapisa briše jednom naredbom.
const zapisaPoBrisanju = 500

// ObrisiVerzijeZapisa briše sve verzije zadanih zapisa jednog entiteta. Kao
// Prorijedi, ne briše najveću verziju svakog autora u svakom kanalu ni
// najveću verziju granice (najveceUGranici), pa granica razmjene ostaje i
// druga računala obrisano ne šalju natrag. Takva verzija ostaje u knjizi i
// kad je zapis s površine obrisan; da se ne vrati obnovom površine, brine
// pozivatelj (ograda u KeepVersion).
func (r *Recorder) ObrisiVerzijeZapisa(ctx context.Context, entity string, ids []string) (int64, error) {
	o, err := r.ObrisiSVerzijama(ctx, entity, ids, nil)
	return o.Verzija, err
}

// Obrisano je koliko je brisanje zapisa s verzijama obrisalo, samo iz
// dijelova koji su do kraja upisani.
type Obrisano struct {
	Zapisa  int64 // što je vratila funkcija brisanja s površine
	Verzija int64
}

// BrisanjePovrsine briše jedan dio zapisa s površine u zadanoj transakciji
// i vraća broj obrisanih.
type BrisanjePovrsine func(ctx context.Context, tx *sql.Tx, ids []string) (int64, error)

// ObrisiSVerzijama briše zapise po dijelovima od zapisaPoBrisanju: za svaki
// dio u istoj transakciji najprije povrsina obriše zapise s površine, pa se
// obrišu njihove verzije, uz isto čuvanje granice kao ObrisiVerzijeZapisa.
// Kad bilo što u dijelu padne, dio ostaje cijeli, i na površini i u knjizi,
// pa ga pozivatelj može obrisati drugi put. Prije su se zapisi brisali
// odvojeno od verzija, a verzije zapisa koji su već nestali s površine
// ostajale su u knjizi zauvijek.
//
// Verzije koje ostaju sastave se jednom, prije brisanja: nova verzija koja
// u međuvremenu stigne veća je od njih, pa granicu drži sama. Bez povrsina
// briše samo verzije.
func (r *Recorder) ObrisiSVerzijama(ctx context.Context, entity string, ids []string, povrsina BrisanjePovrsine) (Obrisano, error) {
	var ukupno Obrisano
	if len(ids) == 0 {
		return ukupno, nil
	}
	ispred, err := r.oznakeIspred(ctx, r.db)
	if err != nil {
		return ukupno, fmt.Errorf("brisanje verzija (%s): %w", entity, err)
	}
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return ukupno, fmt.Errorf("brisanje verzija (%s): %w", entity, err)
	}
	defer conn.Close() //nolint:errcheck // veza se vraća u bazen
	if err := sastaviCuvane(ctx, conn, ispred); err != nil {
		return ukupno, fmt.Errorf("brisanje verzija (%s), verzije koje ostaju: %w", entity, err)
	}
	defer conn.ExecContext(context.Background(), `DROP TABLE IF EXISTS temp.cuvane_verzije`) //nolint:errcheck // privremena tablica nestaje i sa zatvaranjem veze
	for pocetak := 0; pocetak < len(ids); pocetak += zapisaPoBrisanju {
		dio := ids[pocetak:min(pocetak+zapisaPoBrisanju, len(ids))]
		o, err := obrisiDioSVerzijama(ctx, conn, entity, dio, povrsina)
		if err != nil {
			return ukupno, fmt.Errorf("brisanje zapisa s verzijama (%s): %w", entity, err)
		}
		ukupno.Zapisa += o.Zapisa
		ukupno.Verzija += o.Verzija
	}
	return ukupno, nil
}

// obrisiDioSVerzijama briše jedan dio u jednoj transakciji.
func obrisiDioSVerzijama(ctx context.Context, conn *sql.Conn, entity string, ids []string,
	povrsina BrisanjePovrsine) (Obrisano, error) {
	var o Obrisano
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return o, err
	}
	defer tx.Rollback()
	if povrsina != nil {
		if o.Zapisa, err = povrsina(ctx, tx, ids); err != nil {
			return Obrisano{}, err
		}
	}
	if o.Verzija, err = obrisiDio(ctx, tx, entity, ids); err != nil {
		return Obrisano{}, err
	}
	if err := tx.Commit(); err != nil {
		return Obrisano{}, err
	}
	return o, nil
}

// sastaviCuvane upiše u privremenu tablicu veze verzije koje se ne brišu:
// najveću verziju svakog autora u svakom kanalu i najveću verziju granice.
func sastaviCuvane(ctx context.Context, conn *sql.Conn, ispred string) error {
	granica, args := najveceUGranici(ispred)
	for _, upit := range []struct {
		sql  string
		args []any
	}{
		{`CREATE TEMP TABLE IF NOT EXISTS cuvane_verzije (version_id TEXT PRIMARY KEY)`, nil},
		{`DELETE FROM temp.cuvane_verzije`, nil},
		{`INSERT OR IGNORE INTO temp.cuvane_verzije
			SELECT MAX(version_id) FROM record_versions GROUP BY node_id, channel`, nil},
		{`INSERT OR IGNORE INTO temp.cuvane_verzije SELECT * FROM ` + granica, args},
	} {
		if _, err := conn.ExecContext(ctx, upit.sql, upit.args...); err != nil {
			return err
		}
	}
	return nil
}

// obrisiDio briše verzije jednog dijela zapisa, osim onih koje ostaju.
func obrisiDio(ctx context.Context, tx *sql.Tx, entity string, ids []string) (int64, error) {
	args := make([]any, 0, len(ids)+1)
	args = append(args, entity)
	for _, id := range ids {
		args = append(args, id)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM record_versions
		WHERE entity = ? AND entity_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)
		  AND version_id NOT IN (SELECT version_id FROM temp.cuvane_verzije)`, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
