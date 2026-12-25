package ledger

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// serijaStarih je koliko starih vlastitih verzija PotpisiVlastiteStare
// pročita i potpiše u jednoj transakciji
const serijaStarih = 500

// PotpisiVlastiteStare naknadno potpiše verzije koje je ovo računalo
// napisalo bez potpisa, samo za zadane entitete.
// Primatelj nepotpisanu verziju prava i mreže od autora koji već potpisuje
// ne prima, pa novo računalo bez ovoga stare zapise prava ne bi dobilo
// nikad. Provjera kod primatelja ostaje ista.
//
// Potpisuje se redak točno kako je spremljen u knjizi, istim potpisnikom
// kao pri upisu. U redak se upišu samo potpis i ključ, i to samo dok su
// prazni (uvjet na prazan potpis u UPDATE). Zapis se ne dira.
//
// Potpisuju se samo verzije bez vremena primanja (primljeno IS NULL): one
// otprije 0.0.70, kad stupca nije bilo, one koje je ovo računalo poslije
// upisalo bez potpisa (upisiVlastitu) i vlastite kojima je popravljeno
// vrijeme nastanka (PopraviNastanak). Verzija s vremenom primanja ostaje
// kakva jest: ili je već potpisana, ili je stigla od drugih (Apply). Tako
// bez potpisa ostaje i vlastita verzija koja se vratila razmjenom nakon
// gubitka baze, i kad je ključ isti. Izdanja 0.0.70–0.0.92 vlastitoj su
// verziji bez potpisa upisivala i vrijeme primanja (jednako vremenu
// nastanka), pa i ona ostaje bez potpisa.
//
// Za verziju otprije 0.0.70 iz knjige se ne vidi tko ju je napisao, pa o
// potpisu odlučuje pozivatelj. Bez prijePrimanja se ne potpisuje ništa.
// Inače se prijePrimanja poziva za svaku potpisanu verziju, da se može
// zapisati i pregledati.
//
// Preskače i retke koje razmjena ne bi primila (ProvjeriPrimljenu: oblik
// oznake, znak | u imenu ili kanalu, vrijeme ispred sata). Redak koji se ne
// da potpisati ostane kakav jest i javi se u grešci, a ostali se svejedno
// potpišu. Drugi poziv ne radi ništa, a bez potpisnika ne radi ništa ni
// prvi. Vraća koliko je redaka potpisano.
func (r *Recorder) PotpisiVlastiteStare(ctx context.Context, entiteti []string, prijePrimanja func(Version)) (int, error) {
	if r.potpisnik.Load() == nil || len(entiteti) == 0 || prijePrimanja == nil {
		return 0, nil
	}
	sada := Sada()
	var ukupno serijaPotpisa
	od := ""
	for {
		s, err := r.potpisiSeriju(ctx, entiteti, prijePrimanja, od, sada)
		ukupno.potpisano += s.potpisano
		if err != nil {
			return ukupno.potpisano, err
		}
		ukupno.nepotpisivo += s.nepotpisivo
		if ukupno.kvar == nil {
			ukupno.kvar = s.kvar
		}
		if s.procitano < serijaStarih {
			break
		}
		od = s.zadnja
	}
	if ukupno.nepotpisivo > 0 {
		return ukupno.potpisano, fmt.Errorf("%d starih verzija ovog računala nije potpisano: %w", ukupno.nepotpisivo, ukupno.kvar)
	}
	return ukupno.potpisano, nil
}

// serijaPotpisa je ishod jedne serije: koliko je redaka pročitano i koja je
// zadnja oznaka, koliko je potpisano, a koliko se nije dalo potpisati, s
// prvim razlogom
type serijaPotpisa struct {
	procitano, potpisano, nepotpisivo int
	zadnja                            string
	kvar                              error
}

// potpisiSeriju potpiše jednu seriju starih vlastitih verzija iza oznake
// od, u jednoj transakciji. prijePrimanja se zove tek nakon upisa, za svaku
// potpisanu verziju.
func (r *Recorder) potpisiSeriju(ctx context.Context, entiteti []string, prijePrimanja func(Version), od string, sada time.Time) (serijaPotpisa, error) {
	var s serijaPotpisa
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return s, err
	}
	defer tx.Rollback()

	serija, err := r.citajStare(ctx, tx, entiteti, od)
	if err != nil {
		return s, err
	}
	potpisane, err := r.upisiPotpiseStarih(ctx, tx, serija, sada, &s)
	if err != nil {
		return s, err
	}
	if err := tx.Commit(); err != nil {
		return s, err
	}
	for _, v := range potpisane {
		prijePrimanja(v)
	}
	s.procitano, s.potpisano = len(serija), len(potpisane)
	return s, nil
}

// BrojStarihBezPotpisa vraća koliko je zapisa zadanih entiteta kojima je
// zadnja verzija napisana pod imenom ovog računala, a nema potpis: takav
// zapis drugo računalo možda ne primi. Broji i verzije koje naknadni potpis
// ne dira: one iz izdanja 0.0.70–0.0.92 (primljeno = created_at) i one koje
// razmjena ne bi primila. Ne broji primljene od drugih ni obrisane zapise:
// obrisani se ne može ponovno spremiti. Zapis se prestane brojati kad dobije
// noviju verziju. Verzija čije se vrijeme nastanka ne da pročitati ne broji
// se, jer je ni naknadni potpis ne bi popravio, i nije zadnja (UvjetVremena).
// Bez potpisnika vraća nulu.
func (r *Recorder) BrojStarihBezPotpisa(ctx context.Context, entiteti []string) (n int, err error) {
	if r.potpisnik.Load() == nil || len(entiteti) == 0 {
		return 0, nil
	}
	args := []any{r.nodeID}
	for _, e := range entiteti {
		args = append(args, e)
	}
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions v
		WHERE v.node_id = ? AND v.archived = 0 AND v.potpis = '' AND v.kljuc_autora = ''
		AND (v.primljeno IS NULL OR v.primljeno = v.created_at)
		AND v.entity IN (?`+strings.Repeat(",?", len(entiteti)-1)+`)
		AND NOT EXISTS (SELECT 1 FROM record_versions n
			WHERE n.entity = v.entity AND n.entity_id = v.entity_id AND n.version_id > v.version_id
			AND `+UvjetVremena("n.created_at")+`)
		AND `+UvjetVremena("v.created_at"), args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("brojanje vlastitih zapisa bez potpisa: %w", err)
	}
	return n, nil
}

// uvjetStarih je SQL uvjet s argumentima za nepotpisane vlastite verzije
// zadanih entiteta bez vremena primanja; entiteta mora biti barem jedan.
// Verziju čije se vrijeme nastanka ne da pročitati izostavi: razmjena je ne
// prima ni potpisanu.
func (r *Recorder) uvjetStarih(entiteti []string) (string, []any) {
	args := []any{r.nodeID}
	for _, e := range entiteti {
		args = append(args, e)
	}
	return `node_id = ? AND potpis = '' AND kljuc_autora = '' AND primljeno IS NULL
		AND entity IN (?` + strings.Repeat(",?", len(entiteti)-1) + `) AND NOT ` + izvanGodina, args
}

// citajStare pročita jednu seriju nepotpisanih vlastitih verzija zadanih
// entiteta bez vremena primanja, iza oznake od
func (r *Recorder) citajStare(ctx context.Context, tx *sql.Tx, entiteti []string, od string) ([]Version, error) {
	uvjet, args := r.uvjetStarih(entiteti)
	rows, err := tx.QueryContext(ctx, `SELECT `+columns+` FROM record_versions
		WHERE `+uvjet+` AND version_id > ?
		ORDER BY version_id LIMIT ?`, append(args, od, serijaStarih)...)
	if err != nil {
		return nil, fmt.Errorf("čitanje starih vlastitih verzija: %w", err)
	}
	defer rows.Close()
	var serija []Version
	for rows.Next() {
		v, err := procitajVerziju(rows)
		if err != nil {
			return nil, err
		}
		serija = append(serija, v)
	}
	return serija, rows.Err()
}

// upisiPotpiseStarih potpiše i u tx upiše potpis svake verzije serije koju
// bi razmjena primila. Zadnju pročitanu oznaku i retke koji se ne daju
// potpisati zapiše u s. Vraća verzije kojima je potpis upisan.
func (r *Recorder) upisiPotpiseStarih(ctx context.Context, tx *sql.Tx, serija []Version, sada time.Time, s *serijaPotpisa) ([]Version, error) {
	var potpisane []Version
	for _, v := range serija {
		s.zadnja = v.VersionID
		if ProvjeriPrimljenu(v, r.nodeID, sada) != nil {
			continue
		}
		potpis, kljuc, err := r.potpisiStaru(v)
		if err != nil {
			s.nepotpisivo++
			if s.kvar == nil {
				s.kvar = err
			}
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE record_versions SET potpis = ?, kljuc_autora = ?
			WHERE version_id = ? AND potpis = '' AND kljuc_autora = ''`, potpis, kljuc, v.VersionID)
		if err != nil {
			return potpisane, fmt.Errorf("potpis stare verzije %s: %w", v.VersionID, err)
		}
		if k, _ := res.RowsAffected(); k > 0 { //nolint:errcheck // SQLite broj promijenjenih redaka uvijek zna
			potpisane = append(potpisane, v)
		}
	}
	return potpisane, nil
}

// potpisiStaru potpiše verziju potpisnikom knjige; prazan potpis ili ključ
// je greška
func (r *Recorder) potpisiStaru(v Version) (string, string, error) {
	potpis, kljuc, err := r.potpisi(v)
	if err == nil && (potpis == "" || kljuc == "") {
		err = fmt.Errorf("potpis verzije %.80q/%.80q je prazan", v.Entity, v.EntityID)
	}
	return potpis, kljuc, err
}
