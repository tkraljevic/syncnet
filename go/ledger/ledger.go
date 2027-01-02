// Paket ledger je knjiga verzija: svaki upis u sinkroniziranu tablicu
// ostavlja novu verziju zapisa, ništa se ne prepisuje ni ne briše.
//
// Zamisao je kao u gitu. Zapis je niz verzija složenih jedna iznad druge;
// "trenutno stanje" u običnoj tablici (stations, sections…) samo je površina —
// slika najnovije verzije. Starija verzija se vraća tako da se njezin sadržaj
// upiše kao NOVA verzija na vrh. Brisanje je arhiviranje: verzija s oznakom
// archived, zapis nestaje s površine, a ostaje u knjizi.
//
// Zato među čvorovima nema sukoba: dva čvora koja bez mreže mijenjaju isti
// zapis proizvedu dvije verzije. Nakon razmjene obje postoje, na površini je
// ona s većim version_id (UUIDv7 nosi vrijeme nastanka), druga je u povijesti.
// Razmjena je samo dodavanje verzija koje drugi čvor nema — idempotentna.
package ledger

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// SchemaVersion je početna shema svakog entiteta; putuje s verzijom da čvor
// s drugom verzijom programa zna što je dobio. Shema pojedinog entiteta
// podiže se s PostaviShemu (shema.go), ne ovdje.
const SchemaVersion = 1

// Version je jedna verzija jednog zapisa
type Version struct {
	VersionID     string          `json:"version_id"` // UUIDv7 — nosi vrijeme nastanka
	Entity        string          `json:"entity"`     // naziv tablice: stations, sections…
	EntityID      string          `json:"entity_id"`  // identifikator zapisa
	NodeID        string          `json:"node_id"`    // čvor na kojem je verzija nastala
	Supersedes    string          `json:"supersedes"` // verzija koja je bila na površini kad je ova nastala
	Archived      bool            `json:"archived"`   // zapis je uklonjen s površine
	Payload       json.RawMessage `json:"payload"`    // cijeli zapis kako ga vidi aplikacija
	CreatedAt     time.Time       `json:"created_at"` // zidni sat čvora, ne za redoslijed
	SchemaVersion int             `json:"schema_version"`
	Channel       string          `json:"channel,omitempty"` // kanal: prazan drže svi, inače vrsta/područje/godina
	// Potpis i KljucAutora su potpis autora nad verzijom i njegov javni
	// ključ, oba base64 (razmjena.PotpisiVerziju). Prazni su kod verzije
	// bez potpisa: sve što je nastalo prije potpisivanja i sve što je
	// stiglo bez potpisa (stariji program, posrednik bez oznake
	// potpis-verzije/1). Stariji program polja zanemari.
	Potpis      string `json:"potpis,omitempty"`
	KljucAutora string `json:"kljuc_autora,omitempty"`
}

// Potpisnik potpisuje verziju koju ovo računalo upisuje u knjigu i vraća
// potpis i javni ključ autora, oba base64. Knjiga ne zna kako se potpisuje
// (to je razmjena), pa ga dobije izvana (PostaviPotpisnika).
type Potpisnik func(v Version) (potpis, kljucAutora string, err error)

// Kanali: što drže svi, i što čvor prati po izboru. Ustroj, registri i
// djelatnici su mali i trebaju svakome, pa idu bez kanala. Očitanja i
// dnevnici rastu godinama i tiču se jednog područja, pa nose kanal
// "ocitanja/16/2026" ili "dnevnici/16/2026": laptop prati svoje područje i
// zadnje dvije godine, uredski čvor sve. Granica razmjene vodi se po
// autoru i kanalu, pa ono što čvor ne prati ne ostavlja rupu u razmjeni.
const (
	ChannelReadings  = "ocitanja"
	ChannelJournals  = "dnevnici"
	ChannelPrijave   = "prijave"
	ChannelVodocuvar = "vodocuvarski"
	// ChannelArhiva je kanal sadržaja arhivskih .cop paketa, "arhiva/područje/0":
	// kazalo paketa drže svi, a sam paket dohvaća čvor koji ga prati
	ChannelArhiva = "arhiva"
)

// ChannelFor slaže kanal iz vrste, područja i godine; bez područja nema
// kanala, jer se takav zapis tiče svih (npr. postaja koju gledaju sva područja)
func ChannelFor(kind string, areaID, year int) string {
	if areaID <= 0 || year <= 0 {
		return ""
	}
	return fmt.Sprintf("%s/%d/%d", kind, areaID, year)
}

// SplitChannel rastavlja kanal na vrstu, područje i godinu; prazan kanal je ("", 0, 0)
func SplitChannel(channel string) (kind string, areaID, year int) {
	if channel == "" {
		return "", 0, 0
	}
	parts := strings.Split(channel, "/")
	if len(parts) != 3 {
		return channel, 0, 0
	}
	fmt.Sscanf(parts[1], "%d", &areaID)
	fmt.Sscanf(parts[2], "%d", &year)
	return parts[0], areaID, year
}

// FrontierKey je ključ granice: autor za zajednički kanal, autor|kanal inače
func FrontierKey(nodeID, channel string) string {
	if channel == "" {
		return nodeID
	}
	return nodeID + "|" + channel
}

// SplitFrontierKey vraća autora i kanal iz ključa granice
func SplitFrontierKey(key string) (nodeID, channel string) {
	if i := strings.IndexByte(key, '|'); i >= 0 {
		return key[:i], key[i+1:]
	}
	return key, ""
}

// Execer je ono što Recorderu treba za upis: *sql.DB ili *sql.Tx.
// Repozitorij zapisuje verziju u ISTOJ transakciji u kojoj mijenja površinu,
// pa ne može postojati površina bez verzije ni obrnuto.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Recorder upisuje verzije u ime jednog čvora
type Recorder struct {
	db     *sql.DB
	nodeID string
	nov    novosti // što je stiglo, a program ne razumije (shema.go)
	// potpisnik potpisuje svaku verziju koju ovo računalo upiše; bez njega
	// verzije idu bez potpisa
	potpisnik atomic.Pointer[Potpisnik]
	// ime je ime aplikacije u porukama „nadogradi …” (PostaviImeAplikacije)
	ime atomic.Pointer[string]
	// javljenaNecitljiva: u dnevnik je zapisano da knjiga ima verziju s
	// nečitljivim vremenom (query)
	javljenaNecitljiva sync.Once
}

// PostaviImeAplikacije zadaje ime aplikacije koje stoji u porukama o
// nadogradnji („nadogradi goCOP prije uređivanja”). Poziva se pri
// pokretanju; bez imena poruka kaže „nadogradi program”.
func (r *Recorder) PostaviImeAplikacije(ime string) { r.ime.Store(&ime) }

// ImeAplikacije je ime zadano s PostaviImeAplikacije, a bez njega „program”
func (r *Recorder) ImeAplikacije() string {
	if r == nil {
		return "program"
	}
	if ime := r.ime.Load(); ime != nil && *ime != "" {
		return *ime
	}
	return "program"
}

// PostaviPotpisnika zadaje kako se potpisuju verzije koje ovo računalo
// upisuje. Poziva se pri pokretanju, prije prvog upisa; nil ostavlja
// verzije bez potpisa.
func (r *Recorder) PostaviPotpisnika(p Potpisnik) {
	if p == nil {
		r.potpisnik.Store(nil)
		return
	}
	r.potpisnik.Store(&p)
}

// potpisi potpisuje verziju zadanim potpisnikom; bez njega vraća prazno
func (r *Recorder) potpisi(v Version) (potpis, kljuc string, err error) {
	p := r.potpisnik.Load()
	if p == nil {
		return "", "", nil
	}
	potpis, kljuc, err = (*p)(v)
	if err != nil {
		return "", "", fmt.Errorf("potpis verzije %.80q/%.80q: %w", v.Entity, v.EntityID, err)
	}
	return potpis, kljuc, nil
}

// Cvor je oznaka ovog čvora. Paket historijata nosi tko ga je sastavio, pa se
// poslije zna odakle je došao.
func (r *Recorder) Cvor() string {
	if r == nil {
		return ""
	}
	return r.nodeID
}

func New(db *sql.DB, nodeID string) *Recorder {
	return &Recorder{db: db, nodeID: nodeID}
}

var ErrNoVersion = errors.New("zapis nema nijednu verziju")

// Record upisuje novu verziju zapisa u zajednički kanal i vraća njezin
// identifikator. Poziva se unutar transakcije u kojoj se mijenja i površina.
func (r *Recorder) Record(ctx context.Context, tx Execer, entity, entityID string, payload any) (string, error) {
	return r.write(ctx, tx, "", entity, entityID, payload, false, "")
}

// RecordIn upisuje novu verziju u zadani kanal
func (r *Recorder) RecordIn(ctx context.Context, tx Execer, channel, entity, entityID string, payload any) (string, error) {
	return r.write(ctx, tx, channel, entity, entityID, payload, false, "")
}

// Archive upisuje verziju koja zapis uklanja s površine. Sadržaj se čuva —
// arhivirani zapis se može vratiti kao i svaka starija verzija.
func (r *Recorder) Archive(ctx context.Context, tx Execer, entity, entityID string, payload any) (string, error) {
	return r.write(ctx, tx, "", entity, entityID, payload, true, "")
}

// ArchiveIn uklanja zapis s površine, u zadanom kanalu
func (r *Recorder) ArchiveIn(ctx context.Context, tx Execer, channel, entity, entityID string, payload any) (string, error) {
	return r.write(ctx, tx, channel, entity, entityID, payload, true, "")
}

// RecordPotpisan je Record za zapis koji vrijedi po vlastitom potpisu, a ne
// po tome koja je verzija zadnja (opoziv, članstvo, ovlast, odluka potpisana
// ključem mreže). Upiše ga i kad pod istom oznakom stoji verzija novije
// sheme: ona ostaje u knjizi, a potpis kaže što vrijedi. Za svaki drugi zapis
// vrijedi Record, koji noviju shemu ne prepisuje (NovijaShemaError).
func (r *Recorder) RecordPotpisan(ctx context.Context, tx Execer, entity, entityID string, payload any) (string, error) {
	return r.upisi(ctx, tx, "", entity, entityID, payload, false, "", true)
}

// ArchivePotpisan je Archive za zapis iz RecordPotpisan
func (r *Recorder) ArchivePotpisan(ctx context.Context, tx Execer, entity, entityID string, payload any) (string, error) {
	return r.upisi(ctx, tx, "", entity, entityID, payload, true, "", true)
}

// ArchiveNakon uklanja zapis s površine verzijom koja u poretku stoji odmah
// iza zadane verzije, ne s današnjim vremenom. Za brisanje kanala, koje
// zapis obrisan na drugom čvoru ostavlja obrisanim: verzija s današnjim
// vremenom bila bi novija od svega što je drugi čvor u međuvremenu napisao,
// a ovaj čvor nije primio, pa bi razmjenom obrisala i to. Ovako ima
// prednost samo pred verzijom iza koje stoji i onima prije nje.
func (r *Recorder) ArchiveNakon(ctx context.Context, tx Execer, channel, entity, entityID string, payload any, nakon string) (string, error) {
	if nakon == "" {
		return "", fmt.Errorf("brisanje %s/%s: nije zadana verzija iza koje se upisuje", entity, entityID)
	}
	return r.write(ctx, tx, channel, entity, entityID, payload, true, nakon)
}

// najvecaMs je najveće vrijeme koje stane u oznaku (48 bita)
const najvecaMs = 1<<48 - 1

// oznakaVerzije je oznaka nove verzije: UUIDv7 s današnjim vremenom, a kad
// je zadana verzija nakon, UUIDv7 s vremenom milisekundu iza nje. Ostatak
// oznake je slučajan, pa dva čvora koja upišu verziju iza iste verzije ne
// dobiju istu oznaku.
func oznakaVerzije(nakon string) (string, error) {
	id, err := uuid.NewV7()
	if err != nil || nakon == "" {
		zapamtiOznaku(id, err)
		return id.String(), err
	}
	prije, err := uuid.Parse(nakon)
	if err != nil || prije.Version() != 7 {
		return "", fmt.Errorf("verzija %s ne nosi vrijeme nastanka, pa se iza nje ne može upisati nova", nakon)
	}
	// Vrijeme je 48 bita: iza najvećeg nema mjesta, a zbrajanje bi ga
	// vratilo na 1970. i nova bi verzija stala ispred svih
	ms := msOznake(prije)
	if ms >= najvecaMs {
		return "", fmt.Errorf("verzija %s nosi najkasnije moguće vrijeme, pa se iza nje ne može upisati nova", nakon)
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], ms+1)
	copy(id[:6], b[2:])
	return id.String(), nil
}

func (r *Recorder) write(ctx context.Context, tx Execer, channel, entity, entityID string, payload any, archived bool, nakon string) (string, error) {
	return r.upisi(ctx, tx, channel, entity, entityID, payload, archived, nakon, false)
}

// upisi je write koji uz potpisan zapis ne gleda shemu prethodne verzije
// (RecordPotpisan)
func (r *Recorder) upisi(ctx context.Context, tx Execer, channel, entity, entityID string, payload any, archived bool, nakon string, potpisan bool) (string, error) {
	if strings.TrimSpace(entity) == "" || strings.TrimSpace(entityID) == "" {
		return "", fmt.Errorf("verzija bez entiteta ili identifikatora")
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("sadržaj verzije se ne može zapisati: %w", err)
	}

	prethodna, err := r.prethodnica(ctx, tx, entity, entityID, potpisan)
	if err != nil {
		return "", err
	}
	body = spojiNepoznata(entity, prethodna.Payload, body, payload)

	id, err := r.novaOznaka(ctx, tx, channel, entity, entityID, nakon)
	if err != nil {
		return "", err
	}

	v := Version{VersionID: id, Entity: entity, EntityID: entityID, NodeID: r.nodeID, Supersedes: prethodna.VersionID,
		Archived: archived, Payload: body, CreatedAt: time.Now().UTC(), SchemaVersion: ShemaEntiteta(entity), Channel: channel}
	if err := r.upisiVlastitu(ctx, tx, v); err != nil {
		return "", err
	}
	return id, nil
}

// prethodnica je verzija na koju se nastavlja nova (prethodnaVerzija): nova je
// zamjenjuje i iz nje prepisuje polja koja ovaj program ne poznaje. Verziju
// koju je napisao noviji program ovaj ne smije prepisati, pa je to
// NovijaShemaError, osim za zapis koji vrijedi po vlastitom potpisu
// (RecordPotpisan).
func (r *Recorder) prethodnica(ctx context.Context, tx Execer, entity, entityID string, potpisan bool) (Version, error) {
	v, err := r.prethodnaVerzija(ctx, tx, entity, entityID)
	if err != nil {
		return Version{}, fmt.Errorf("greška pri traženju prethodne verzije: %w", err)
	}
	if lokalna := ShemaEntiteta(entity); !smijeIza(v.SchemaVersion, lokalna, potpisan) {
		return Version{}, &NovijaShemaError{Entity: entity, EntityID: entityID, Shema: v.SchemaVersion, Lokalna: lokalna, Program: r.ImeAplikacije()}
	}
	return v, nil
}

// SmijePisati vraća grešku zbog koje bi upis nove verzije zapisa pao na
// prethodnoj: ErrNovijaShema kad ju je napisao noviji program
func (r *Recorder) SmijePisati(ctx context.Context, tx Execer, entity, entityID string) error {
	_, err := r.prethodnica(ctx, tx, entity, entityID, false)
	return err
}

// smijeIza javlja smije li ovaj program svoju verziju (shema) upisati iza
// prethodne: iza verzije novije sheme samo zapis koji vrijedi po vlastitom
// potpisu
func smijeIza(prethodna, shema int, potpisan bool) bool { return potpisan || prethodna <= shema }

// upisiVlastitu potpiše verziju ovog računala i upiše je u knjigu.
// Potpisuje se točno ono što ide u knjigu, i vrijeme koje se upisuje.
// Potpisana verzija je primljena kad je nastala. Bez potpisa ostaje bez
// vremena primanja, pa je PotpisiVlastiteStare poslije može potpisati.
func (r *Recorder) upisiVlastitu(ctx context.Context, tx Execer, v Version) error {
	if !IspravnoVrijeme(v.CreatedAt) {
		return fmt.Errorf("verzija %s/%s: %w", v.Entity, v.EntityID, ErrVrijemeIzvan)
	}
	if ispredOznake(v) {
		return fmt.Errorf("verzija %s/%s: %w", v.Entity, v.EntityID, ErrZapisIspredOznake)
	}
	potpis, kljuc, err := r.potpisi(v)
	if err != nil {
		return err
	}
	var primljeno any
	if potpis != "" {
		primljeno = v.CreatedAt
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO record_versions (
			version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel,
			potpis, kljuc_autora, primljeno
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, v.VersionID, v.Entity, v.EntityID, v.NodeID, v.Supersedes, boolInt(v.Archived), string(v.Payload), v.CreatedAt,
		v.SchemaVersion, v.Channel, potpis, kljuc, primljeno)
	if err != nil {
		return fmt.Errorf("greška pri upisu verzije %.80q/%.80q: %w", v.Entity, v.EntityID, err)
	}
	return nil
}

// Latest vraća verziju koja je na površini za zapis
func (r *Recorder) Latest(ctx context.Context, entity, entityID string) (*Version, error) {
	versions, err := r.query(ctx, `
		SELECT `+columns+` FROM record_versions
		WHERE entity = ? AND entity_id = ? AND NOT `+izvanGodina+`
		ORDER BY version_id DESC LIMIT 1
	`, entity, entityID)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, ErrNoVersion
	}
	return &versions[0], nil
}

// LatestOf vraća zadnju verziju svakog zapisa navedenih entiteta, redom
// nastanka; s praznim popisom vraća zadnje verzije svih entiteta
func (r *Recorder) LatestOf(ctx context.Context, entities []string) ([]Version, error) {
	q := `SELECT ` + columns + ` FROM record_versions v
		WHERE version_id = ` + zadnjaZapisa("v")
	var args []any
	if len(entities) > 0 {
		q += ` AND entity IN (?` + strings.Repeat(",?", len(entities)-1) + `)`
		for _, e := range entities {
			args = append(args, e)
		}
	}
	return r.query(ctx, q+` ORDER BY version_id`, args...)
}

// ZadnjeZapisa vraća za svaki navedeni zapis entiteta verziju koja je na
// površini (kao Latest), po identifikatoru zapisa, jednim upitom na
// najviše 500 zapisa. Zapis kojeg nema u knjizi u mapi nema.
func (r *Recorder) ZadnjeZapisa(ctx context.Context, entity string, entityIDs []string) (map[string]Version, error) {
	out := make(map[string]Version, len(entityIDs))
	for pocetak := 0; pocetak < len(entityIDs); pocetak += 500 {
		dio := entityIDs[pocetak:min(pocetak+500, len(entityIDs))]
		args := make([]any, 0, len(dio)+1)
		args = append(args, entity)
		for _, id := range dio {
			args = append(args, id)
		}
		verzije, err := r.query(ctx, `SELECT `+columns+` FROM record_versions v
			WHERE entity = ? AND entity_id IN (?`+strings.Repeat(",?", len(dio)-1)+`)
			AND version_id = `+zadnjaZapisa("v"), args...)
		if err != nil {
			return nil, err
		}
		for _, v := range verzije {
			out[v.EntityID] = v
		}
	}
	return out, nil
}

// Verzije vraća verzije s navedenim identitetima, redom nastanka; identitet
// kojeg nema u knjizi preskače
func (r *Recorder) Verzije(ctx context.Context, versionIDs []string) ([]Version, error) {
	if len(versionIDs) == 0 {
		return nil, nil
	}
	args := make([]any, len(versionIDs))
	for i, id := range versionIDs {
		args[i] = id
	}
	return r.query(ctx, `SELECT `+columns+` FROM record_versions
		WHERE version_id IN (?`+strings.Repeat(",?", len(versionIDs)-1)+`) ORDER BY version_id`, args...)
}

// History vraća sve verzije zapisa, od najnovije prema najstarijoj
func (r *Recorder) History(ctx context.Context, entity, entityID string) ([]Version, error) {
	return r.query(ctx, `
		SELECT `+columns+` FROM record_versions
		WHERE entity = ? AND entity_id = ?
		ORDER BY version_id DESC
	`, entity, entityID)
}

// Ispravna javlja da knjiga verziju prima. Neispravna je verzija bez oznake,
// entiteta ili identifikatora zapisa, jer se ne zna ni što je ni kamo ide,
// i verzija čija oznaka nije u obliku koji upisuje ovaj program
// (IspravnaOznaka), jer se po oznaci slaže poredak i granica razmjene.
// Razmjena takvu verziju iz svoje knjige ni ne šalje.
func Ispravna(v Version) bool {
	return Neispravnost(v) == nil
}

// Ispravne dijeli primljene verzije na one koje knjiga prima (Ispravna) i
// neispravne, redom kojim su stigle.
func Ispravne(versions []Version) (ispravne, neispravne []Version) {
	for _, v := range versions {
		if !Ispravna(v) {
			neispravne = append(neispravne, v)
			continue
		}
		ispravne = append(ispravne, v)
	}
	return ispravne, neispravne
}

// Apply prima verzije s drugog čvora i upisuje one koje ovaj čvor nema.
// Idempotentno: isti paket primljen dvaput ne mijenja ništa. Površinu ne
// dira — nju osvježava sloj koji zna što je koji entitet. Neispravne
// verzije (Ispravne) preskoči, a ostale upiše; greška baze vrati cijeli
// paket.
//
// Potpis i ključ autora upisuju se kakvi su stigli. Knjiga potpis ne
// provjerava (to je razmjena): pozivatelj mora poslati samo verzije čiji je
// potpis provjerio, jer svaki potpisan redak u knjizi vrijedi kao
// provjeren. Uz svaku se upiše kad je primljena.
func (r *Recorder) Apply(ctx context.Context, versions []Version) (applied int, err error) {
	versions, _ = Ispravne(versions)
	if len(versions) == 0 {
		return 0, nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO record_versions (
			version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel, primljeno,
			potpis, kljuc_autora
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(version_id) DO NOTHING
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	primljeno := time.Now().UTC()
	var nove []Version
	for _, v := range versions {
		res, err := stmt.ExecContext(ctx, v.VersionID, v.Entity, v.EntityID, v.NodeID, v.Supersedes,
			boolInt(v.Archived), string(v.Payload), v.CreatedAt.UTC(), v.SchemaVersion, v.Channel, primljeno, v.Potpis, v.KljucAutora)
		if err != nil {
			return 0, fmt.Errorf("greška pri primanju verzije %s: %w", v.VersionID, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			applied++
			nove = append(nove, v)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	// Verzija starijeg programa može stići bez sheme (0); to je prva shema.
	for _, v := range nove {
		r.nov.zabiljezi(v.Entity, max(v.SchemaVersion, SchemaVersion), 1)
	}
	return applied, nil
}

// NepotpisaneMedju su verzije s oznakama iz ids koje su u knjizi bez
// potpisa. Treba ih dopuna potpisa (DopuniPotpise).
func (r *Recorder) NepotpisaneMedju(ctx context.Context, ids []string) ([]Version, error) {
	var out []Version
	for start := 0; start < len(ids); start += 500 {
		dio := ids[start:min(start+500, len(ids))]
		upit := `SELECT ` + columns + ` FROM record_versions WHERE potpis = '' AND version_id IN (?` + strings.Repeat(", ?", len(dio)-1) + `)`
		args := make([]any, len(dio))
		for i, id := range dio {
			args[i] = id
		}
		verzije, err := r.query(ctx, upit, args...)
		if err != nil {
			return nil, err
		}
		out = append(out, verzije...)
	}
	return out, nil
}

// DopuniPotpise upiše potpis i ključ autora u redak koji je u knjizi bez
// potpisa, kad je ista verzija stigla potpisana nakon što je prva stigla
// bez potpisa (npr. kroz starije računalo). Mijenja samo ta dva prazna
// stupca, nikad zapis i nikad postojeći potpis: to je jedina dopuštena
// izmjena primljenog retka. Pozivatelj mora
// provjeriti da potpis vrijedi nad spremljenim retkom. Vraća koliko je
// redaka dopunjeno.
func (r *Recorder) DopuniPotpise(ctx context.Context, versions []Version) (int, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	for _, v := range versions {
		if v.Potpis == "" || v.KljucAutora == "" {
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE record_versions SET potpis = ?, kljuc_autora = ? WHERE version_id = ? AND potpis = ''`,
			v.Potpis, v.KljucAutora, v.VersionID)
		if err != nil {
			return 0, fmt.Errorf("dopuna potpisa verzije %s: %w", v.VersionID, err)
		}
		if k, _ := res.RowsAffected(); k > 0 { //nolint:errcheck // SQLite broj promijenjenih redaka uvijek zna
			n++
		}
	}
	return n, tx.Commit()
}

// Count vraća broj verzija po entitetu — za stranicu Postavke
func (r *Recorder) Count(ctx context.Context) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT entity, COUNT(*) FROM record_versions GROUP BY entity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]int{}
	for rows.Next() {
		var entity string
		var n int
		if err := rows.Scan(&entity, &n); err != nil {
			return nil, err
		}
		out[entity] = n
	}
	return out, rows.Err()
}

const columns = `version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel, potpis, kljuc_autora`

// izvanGodina je uvjet za retke čije je vrijeme nastanka izvan godina od 1.
// do 9999. (IspravnoVrijeme), isto što i jeIzvanGodina
const izvanGodina = `(created_at GLOB '-[0-9]*' OR created_at GLOB '0000-*' OR created_at GLOB '[0-9][0-9][0-9][0-9][0-9]*')`

// UvjetVremena je uvjet za retke knjige čije se vrijeme nastanka
// (stupac created_at, po potrebi s nadimkom tablice) da pročitati i u
// godinama je od 1. do 9999. (IspravnoVrijeme). Redak koji ga ne ispunjava
// mogao je ući prije nego što je knjiga vrijeme provjeravala. Ostaje u
// knjizi kakav jest, a svuda se ponaša kao verzija koju razmjena odbije: ne
// šalje se, ne pomiče granicu i ne odlučuje koja je verzija zapisa zadnja.
// Upit koji sam traži zadnju verziju mora ga imati. Ne treba ga upit koji
// čita sadržaj potpisan sam za sebe (članstvo, ovlast, opoziv): on vrijedi i
// iz verzije koja ne ulazi u knjigu.
func UvjetVremena(stupac string) string {
	return `NOT ` + strings.ReplaceAll(izvanGodina, "created_at", stupac)
}

// zadnjaZapisa je podupit s oznakom zadnje verzije zapisa iz retka tablice s
// nadimkom t (UvjetVremena)
func zadnjaZapisa(t string) string {
	return `(SELECT MAX(z.version_id) FROM record_versions z WHERE z.entity = ` + t + `.entity AND z.entity_id = ` + t + `.entity_id
		AND ` + UvjetVremena("z.created_at") + `)`
}

// jeIzvanGodina: tekst je vrijeme koje je upisao program, ali godine prije
// 1. ili nakon 9999.
func jeIzvanGodina(tekst string) bool {
	godina := strings.TrimPrefix(tekst, "-")
	znamenaka := len(godina) - len(strings.TrimLeft(godina, "0123456789"))
	return znamenaka > 4 || znamenaka > 0 && godina != tekst || strings.HasPrefix(tekst, "0000-")
}

// errNecitljivoVrijeme: redak knjige ima vrijeme nastanka izvan godina od 1.
// do 9999. Takav je mogao ući prije nego što je knjiga vrijeme
// provjeravala (IspravnoVrijeme).
var errNecitljivoVrijeme = errors.New("vrijeme nastanka verzije ne da se pročitati")

// query su verzije iz upita sa stupcima columns. Verziju s nečitljivim
// vremenom preskoči i to jednom zapiše u dnevnik: zbog nje se inače ne bi
// dala pročitati nijedna druga. Svaka druga greška čitanja ide pozivatelju.
func (r *Recorder) query(ctx context.Context, query string, args ...any) ([]Version, error) {
	return r.citajVerzije(ctx, r.db, query, args...)
}

// citajVerzije je query kroz zadanu vezu: *sql.DB ili transakciju pozivatelja,
// da se vidi i ono što je ona već upisala
func (r *Recorder) citajVerzije(ctx context.Context, q citac, query string, args ...any) ([]Version, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("greška pri čitanju verzija: %w", err)
	}
	defer rows.Close()

	var out []Version
	for rows.Next() {
		v, err := procitajVerziju(rows)
		if errors.Is(err, errNecitljivoVrijeme) {
			r.javljenaNecitljiva.Do(func() {
				log.Printf("knjiga: verzija %.80q (entitet %.80q, autor %.80q) ima vrijeme koje se ne da pročitati; takve se verzije preskaču", v.VersionID, v.Entity, v.NodeID)
			})
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Vlastita je verzija pod imenom ovog računala. BezPrimanja kaže da nema
// vremena primanja: upisana je ovdje bez potpisa ili je iz izdanja prije
// 0.0.70, pa se ne vidi tko ju je napisao.
type Vlastita struct {
	Version
	BezPrimanja bool
}

// VlastiteZapisa vraća verzije zapisa pod imenom ovog računala, od
// najnovije, unutar transakcije pozivatelja. Ime samo ne znači da su
// napisane ovdje; to provjerava pozivatelj.
func (r *Recorder) VlastiteZapisa(ctx context.Context, tx *sql.Tx, entity, entityID string) ([]Vlastita, error) {
	// plus ispred node_id drži upit na indeksu po zapisu
	rows, err := tx.QueryContext(ctx, `SELECT `+columns+`, primljeno IS NULL FROM record_versions
		WHERE entity = ? AND entity_id = ? AND +node_id = ? ORDER BY version_id DESC`, entity, entityID, r.nodeID)
	if err != nil {
		return nil, fmt.Errorf("greška pri čitanju vlastitih verzija: %w", err)
	}
	defer rows.Close()
	var out []Vlastita
	for rows.Next() {
		var bezPrimanja bool
		v, err := procitajVerziju(rows, &bezPrimanja)
		if err != nil {
			return nil, err
		}
		out = append(out, Vlastita{Version: v, BezPrimanja: bezPrimanja})
	}
	return out, rows.Err()
}

// VerzijaU čita jednu verziju unutar transakcije pozivatelja. Za verziju čije
// se vrijeme nastanka ne da pročitati javlja da je nema (UvjetVremena).
func (r *Recorder) VerzijaU(ctx context.Context, tx *sql.Tx, versionID string) (Version, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+columns+` FROM record_versions WHERE version_id = ? AND NOT `+izvanGodina, versionID)
	if err != nil {
		return Version{}, fmt.Errorf("greška pri čitanju verzije %.80q: %w", versionID, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return Version{}, errors.Join(fmt.Errorf("verzije %.80q nema u knjizi", versionID), rows.Err())
	}
	return procitajVerziju(rows)
}

// procitajVerziju čita jedan redak upita sa stupcima columns; stupci iza
// njih idu u dodatni. Uz errNecitljivoVrijeme verzija je pročitana, samo
// nema vremena.
func procitajVerziju(rows *sql.Rows, dodatni ...any) (Version, error) {
	var v Version
	var archived int
	var payload string
	nastala := VrijemeIzBaze{T: &v.CreatedAt}
	if err := rows.Scan(append([]any{&v.VersionID, &v.Entity, &v.EntityID, &v.NodeID, &v.Supersedes,
		&archived, &payload, &nastala, &v.SchemaVersion, &v.Channel, &v.Potpis, &v.KljucAutora}, dodatni...)...); err != nil {
		return Version{}, err
	}
	v.Archived = archived != 0
	v.Payload = json.RawMessage(payload)
	switch {
	case nastala.IzvanGodina():
		return v, errNecitljivoVrijeme
	case nastala.Necitljivo != "":
		return Version{}, fmt.Errorf("verzija %s ima vrijeme nastanka %q", v.VersionID, nastala.Necitljivo)
	}
	return v, nil
}

// VrijemeIzBaze čita stupac vremena u T. Kad u stupcu stoji tekst koji
// nije vrijeme, ili vrijeme izvan godina IspravnoVrijeme, Scan ne vrati
// grešku, nego taj tekst stavi u Necitljivo, a T ne dira: pozivatelj tada
// odluči o tom jednom retku. NULL i druge vrste su i dalje greška.
type VrijemeIzBaze struct {
	T          *time.Time
	Necitljivo string
}

// IzvanGodina: vrijeme je nečitljivo zato što mu je godina prije 1. ili
// nakon 9999., a ne zato što u stupcu stoji nešto drugo
func (v VrijemeIzBaze) IzvanGodina() bool { return jeIzvanGodina(v.Necitljivo) }

// Nemoguce je vrijeme izvan godina (IzvanGodina) kakvo stoji u stupcu, u
// obliku u kojem ga knjiga upisuje; false kad se ni tako ne da pročitati.
// Treba samo za provjeru potpisa, jer potpis pokriva i takvo vrijeme.
func (v VrijemeIzBaze) Nemoguce() (time.Time, bool) {
	crtica := strings.LastIndex(v.Necitljivo[:max(0, strings.IndexByte(v.Necitljivo, ' '))], "-")
	if crtica < 3 || !v.IzvanGodina() {
		return time.Time{}, false
	}
	godina, err := strconv.Atoi(v.Necitljivo[:crtica-3])
	if err != nil {
		return time.Time{}, false
	}
	// 2000. je prijestupna, kao i 0. i 10000.
	t, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", "2000"+v.Necitljivo[crtica-3:])
	return t.AddDate(godina-2000, 0, 0), err == nil
}

// Scan je sql.Scanner
func (v *VrijemeIzBaze) Scan(vrijednost any) error {
	switch x := vrijednost.(type) {
	case time.Time:
		if !IspravnoVrijeme(x) { // godinu 0 baza zna pročitati
			v.Necitljivo = x.UTC().String()
			return nil
		}
		*v.T, v.Necitljivo = x, ""
	case string:
		v.Necitljivo = cmp.Or(x, "prazno")
	default:
		return fmt.Errorf("stupac vremena ima vrijednost vrste %T", vrijednost)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Frontier je dokle ovaj čvor zna za svakog autora i kanal: najveći
// version_id koji drži od svakog node_id u svakom kanalu (ključ je
// FrontierKey). Dva čvora razmijene frontiere i svaki pošalje drugome ono
// što drugi od pojedinog autora u tom kanalu još nema — i tuđe verzije koje
// je sam primio, pa promjena stiže i preko posrednika. Kanal koji čvor ne
// prati u granici nema, pa ga ni ne dobiva, a ne ostavlja ni rupu.
//
// Granica se slaže samo od verzija koje bi razmjena danas primila
// (uvjetGranice): verzija s oznakom krivog oblika, iz budućnosti, sa
// znakom | u imenu autora ili s nečitljivim vremenom nastanka, primljena
// prije te provjere, ne pomiče je.
//
// GROUP BY nad cijelom knjigom prolazi svaku verziju (stotine tisuća, oko
// sekunde), a stranice i razmjena granicu traže često. Zato se autori i
// kanali preskaču kroz indekse (rekurzivni min(x) > prethodni), a za svaki
// par se najveća verzija čita izravno iz indeksa (node_id, channel,
// version_id), i samo se njoj čita vrijeme iz retka: isti uvjet, isti
// ishod, nekoliko milisekundi (najviseGranice).
func (r *Recorder) Frontier(ctx context.Context) (map[string]string, error) {
	uvjet, args := uvjetGranice(Sada())
	rows, err := r.db.QueryContext(ctx, najviseGranice("n, c, najvisa", uvjet), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]string{}
	for rows.Next() {
		var node, channel, max string
		if err := rows.Scan(&node, &channel, &max); err != nil {
			return nil, err
		}
		out[FrontierKey(node, channel)] = max
	}
	return out, rows.Err()
}

// najviseGranice je upit koji za svaki par autora (n) i kanala (c) iz knjige
// nađe najveću verziju po uvjetu (najvisa) i vrati zadane stupce
func najviseGranice(stupci, uvjet string) string {
	return `WITH RECURSIVE
		autori(n) AS (
			SELECT min(node_id) FROM record_versions
			UNION ALL
			SELECT (SELECT min(node_id) FROM record_versions WHERE node_id > autori.n) FROM autori WHERE autori.n IS NOT NULL),
		parovi(n, c) AS (
			SELECT n, (SELECT min(channel) FROM record_versions WHERE node_id = autori.n) FROM autori WHERE n IS NOT NULL
			UNION ALL
			SELECT n, (SELECT min(channel) FROM record_versions WHERE node_id = parovi.n AND channel > parovi.c) FROM parovi WHERE parovi.c IS NOT NULL)
		SELECT ` + stupci + ` FROM (
			SELECT n, c, (SELECT MAX(version_id) FROM record_versions
				WHERE node_id = parovi.n AND channel = parovi.c AND ` + uvjet + `) AS najvisa
			FROM parovi WHERE c IS NOT NULL)
		WHERE najvisa IS NOT NULL`
}

// CountByChannel vraća broj verzija po kanalu — za nadzornu ploču i
// odluku što s ovog računala obrisati
func (r *Recorder) CountByChannel(ctx context.Context) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT channel, COUNT(*) FROM record_versions GROUP BY channel`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var ch string
		var n int
		if err := rows.Scan(&ch, &n); err != nil {
			return nil, err
		}
		out[ch] = n
	}
	return out, rows.Err()
}

// PurgeChannel briše s ovog čvora verzije jednog kanala koje su napisali
// drugi čvorovi. To nije arhiviranje nego čišćenje mjesta: tuđe verzije ima
// čvor koji ih je napisao i vraćaju se razmjenom čim ovaj čvor kanal opet
// zatraži. Vlastite verzije ostaju, jer ih možda još nijedan drugi čvor nije
// primio. Tako u knjizi ostaje i najveća vlastita
// verzija kanala, a drugom autoru kanal nestaje cijeli, pa njegova granica
// nema rupu iz koje se obrisano ne bi vratilo.
//
// Uz obrisi=false verzije se samo prebroje, istim uvjetom: potvrda prije
// brisanja tako kaže točno ono što brisanje učini. Vraća broj tuđih
// (obrisanih) i vlastitih verzija kanala.
func (r *Recorder) PurgeChannel(ctx context.Context, tx Execer, channel string, obrisi bool) (tudjih, vlastitih int, err error) {
	if channel == "" {
		return 0, 0, fmt.Errorf("zajednički kanal se ne briše")
	}
	// Autori se nabroje iz indeksa, pa se kanal traži po (node_id, channel).
	// Uz node_id <> ? SQLite bi prošao cijelu knjigu.
	const autori = `WITH RECURSIVE autori(n) AS (
		SELECT min(node_id) FROM record_versions
		UNION ALL
		SELECT (SELECT min(node_id) FROM record_versions WHERE node_id > autori.n) FROM autori WHERE autori.n IS NOT NULL) `
	const tudje = ` FROM record_versions WHERE channel = ? AND node_id IN (SELECT n FROM autori WHERE n <> ?)`
	if obrisi {
		tudjih, err = obrisiRetke(ctx, tx, autori+`DELETE`+tudje, channel, r.nodeID)
	} else {
		err = tx.QueryRowContext(ctx, autori+`SELECT count(*)`+tudje, channel, r.nodeID).Scan(&tudjih)
	}
	if err != nil {
		return 0, 0, err
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM record_versions WHERE channel = ? AND node_id = ?`, channel, r.nodeID).Scan(&vlastitih)
	return tudjih, vlastitih, err
}

// obrisiRetke izvrši brisanje i vrati koliko je redaka obrisano
func obrisiRetke(ctx context.Context, tx Execer, upit string, args ...any) (int, error) {
	res, err := tx.ExecContext(ctx, upit, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// Since vraća verzije novije od zadane, redom nastanka — to je ono što se
// šalje drugom čvoru. Prazan afterVersionID znači sve od početka.
func (r *Recorder) Since(ctx context.Context, afterVersionID string, limit int) ([]Version, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.query(ctx, `
		SELECT `+columns+` FROM record_versions
		WHERE version_id > ? AND NOT `+izvanGodina+`
		ORDER BY version_id ASC LIMIT ?
	`, afterVersionID, limit)
}

// SinceByNode vraća verzije jednog autora u jednom kanalu novije od zadane,
// redom nastanka. One s nečitljivim vremenom izostavi već upit, da ne
// troše limit: inače bi iza mnogo takvih ostatak ključa ostao neposlan.
func (r *Recorder) SinceByNode(ctx context.Context, nodeID, channel, afterVersionID string, limit int) ([]Version, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.query(ctx, `
		SELECT `+columns+` FROM record_versions
		WHERE node_id = ? AND channel = ? AND version_id > ? AND NOT `+izvanGodina+`
		ORDER BY version_id ASC LIMIT ?
	`, nodeID, channel, afterVersionID, limit)
}

// Delta je sve što drugi čvor još nema, prema njegovoj granici: za svakog
// autora i kanal koji ovaj čvor poznaje, verzije iznad onoga što drugi
// drži. wants kaže koje kanale drugi uopće želi; nil znači sve.
//
// Ključevi granice (FrontierKey) idu redom bajtova, a verzije istog ključa
// redom nastanka, pa isti ulaz uvijek daje istu deltu i isti rez. Tko deltu
// reže na veličinu poruke, sljedeću slaže s DeltaIza.
func (r *Recorder) Delta(ctx context.Context, theirs map[string]string, wants func(channel string) bool, limitPerNode int) ([]Version, error) {
	return r.DeltaIza(ctx, nil, theirs, wants, limitPerNode)
}

// DeltaIza je Delta koja kreće od prvog ključa strogo većeg od pocetak i ide
// ukrug, pa ključevi do njega, i on sam, dođu na kraj. Bez početka (nil) red
// je od prvog ključa. Prazan niz nije isto: to je ključ autora bez imena u
// praznom kanalu, i delta tada kreće iza njega.
//
// Verzije koje druga strana ostavi na čekanju (npr. dok ne dobije članstvo
// njihova autora) ne pomiču joj granicu, pa idu svaki put. Kad same popune
// cijelu poruku, a delta uvijek kreće od istog ključa, ključevi iza njih ne
// dođu na red nikad, ni onaj s članstvom koje bi ih pustilo. Zato
// pošiljatelj nakon skraćene poruke nastavi iza ključa zadnje poslane
// verzije.
//
// Ovo ne pomaže unutar jednog ključa. Kad je verzija koje čekaju, zajedno s
// neispravnima, limitPerNode ili više, ili kad sljedeća uz njih ne stane u
// poruku, ostatak ključa ne dođe na red dok ih druga strana ne upiše.
// Članstvo zato mora stajati i u ključu onoga tko ga je izdao, a sažimanje
// ga ondje ne smije obrisati (ZadrziPo).
func (r *Recorder) DeltaIza(ctx context.Context, pocetak *string, theirs map[string]string, wants func(channel string) bool, limitPerNode int) ([]Version, error) {
	mine, err := r.Frontier(ctx)
	if err != nil {
		return nil, err
	}
	var out []Version
	for _, key := range Ukrug(slices.Sorted(maps.Keys(mine)), pocetak) {
		myMax := mine[key]
		node, channel := SplitFrontierKey(key)
		if wants != nil && !wants(channel) {
			continue
		}
		theirMax := theirs[key]
		if theirMax >= myMax {
			continue
		}
		batch, err := r.SinceByNode(ctx, node, channel, theirMax, limitPerNode)
		if err != nil {
			return nil, err
		}
		out = append(out, batch...)
	}
	return out, nil
}

// Ukrug su poredani ključevi od prvog strogo većeg od pocetak, pa ukrug do
// njega; bez početka (nil) red se ne mijenja
func Ukrug(kljucevi []string, pocetak *string) []string {
	if pocetak == nil {
		return kljucevi
	}
	i, ima := slices.BinarySearch(kljucevi, *pocetak)
	if ima {
		i++
	}
	return slices.Concat(kljucevi[i:], kljucevi[:i])
}

// ---------- održavanje knjige ----------

// Compact sažima knjigu: svaki zapis zadržava zadnju verziju, a arhivirani
// zapisi svoj nadgrobni spomenik; starije verzije istog zapisa, nastale
// prije zadanog trenutka, brišu se. Razmjena to ne osjeti: granica je
// najveći version_id po autoru i kanalu, a njega sažimanje ne dira (ta
// verzija ostaje čak i kad je zapis poslije izmijenio netko drugi — inače
// bi granica pala i drugi čvorovi bi je slali natrag svaku razmjenu). Čvor
// koji je dugo šutio može staru verziju poslati natrag; ona uđe u knjigu
// kao povijest, ne dira površinu, i nestane pri sljedećem sažimanju. Verziju
// s nečitljivim vremenom nastanka (UvjetVremena) nijedno sažimanje ni
// prorjeđivanje ne briše, a zadnjom verzijom zapisa je ne smatra. Ne briše
// se ni nestao ispravak dok ga administrator ne pregleda
// (OznaciPregledanim).
func (r *Recorder) Compact(ctx context.Context, olderThan time.Time, zadrzi ...ZadrziPo) (int64, error) {
	return r.CompactOsim(ctx, olderThan, nil, zadrzi...)
}

// CompactOsim je Compact koji ne dira nijednu verziju zapisa s navedenim
// oznakama (entity_id): njihova povijest ostaje cijela, npr. dnevni list
// koji drži dva potpisa. Pravila zadrzi čuvaju i druge verzije entiteta
// (ZadrziPo).
//
// Popis verzija složi se bez zaključavanja upisa, a briše se u kratkim
// transakcijama (ObrisiVerzijeUPaketima). Kad se prekine, vraća grešku i broj
// do tada obrisanih; knjiga je ispravna, a ostatak ode pri idućem sažimanju.
func (r *Recorder) CompactOsim(ctx context.Context, olderThan time.Time, cuvaj []string, zadrzi ...ZadrziPo) (int64, error) {
	ids, err := r.PopisSazimljivih(ctx, r.db, olderThan, cuvaj, zadrzi...)
	if err != nil {
		return 0, err
	}
	return r.ObrisiVerzijeUPaketima(ctx, ids)
}

const (
	paketBrisanja = 5000
	pauzaBrisanja = 20 * time.Millisecond
)

// PopisSazimljivih vraća oznake verzija koje bi CompactOsim obrisao, po
// stanju u transakciji pozivatelja. Aplikacija koja uz sažimanje i sama nešto
// čita tako oboje vidi u istom stanju, a popis zatim preda
// ObrisiVerzijeUPaketima.
func (r *Recorder) PopisSazimljivih(ctx context.Context, tx Execer, olderThan time.Time, cuvaj []string, zadrzi ...ZadrziPo) ([]string, error) {
	uvjet, args, err := r.sazimljive(ctx, tx, olderThan, cuvaj, zadrzi)
	if err != nil {
		return nil, fmt.Errorf("sažimanje knjige: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT version_id FROM record_versions WHERE `+uvjet, args...)
	if err != nil {
		return nil, fmt.Errorf("sažimanje knjige: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("sažimanje knjige: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sažimanje knjige: %w", err)
	}
	return ids, nil
}

// ObrisiVerzijeUPaketima briše verzije s popisa PopisSazimljivih u kratkim
// transakcijama po paketBrisanja, s predahom između njih, da drugi upisi ne
// čekaju cijelo sažimanje. Verzija koja je nakon slaganja popisa ostala zadnja
// ispravna verzija svog zapisa, ili je postala nestao ispravak koji nitko nije
// pregledao, ne briše se. Prekid na pola ostavlja knjigu ispravnom i vraća
// broj do tada obrisanih verzija uz grešku.
func (r *Recorder) ObrisiVerzijeUPaketima(ctx context.Context, ids []string) (int64, error) {
	return r.obrisiVerzijeUPaketima(ctx, ids, paketBrisanja, pauzaBrisanja)
}

// obrisiVerzijeUPaketima briše verzije u paketima zadane veličine. Započeti
// paket dovrši se i kad se kontekst otkaže, pa broj obrisanih uvijek uključi
// sve što je obrisano.
func (r *Recorder) obrisiVerzijeUPaketima(ctx context.Context, ids []string, velicina int, pauza time.Duration) (int64, error) {
	var ukupno int64
	for dio := range slices.Chunk(ids, velicina) {
		err := predPaketom(ctx, ukupno > 0, pauza)
		if err == nil {
			var n int64
			n, err = r.obrisiPaketVerzija(context.WithoutCancel(ctx), dio)
			ukupno += n
		}
		if err != nil {
			return ukupno, fmt.Errorf("sažimanje knjige: %w", err)
		}
	}
	return ukupno, nil
}

// obrisiPaketVerzija briše jedan paket u jednoj transakciji. Uvjeti koji su se
// od slaganja popisa mogli promijeniti gledaju se ponovno.
func (r *Recorder) obrisiPaketVerzija(ctx context.Context, dio []string) (int64, error) {
	ceka, err := nepregledan(ctx, r.db, "record_versions")
	if err != nil {
		return 0, err
	}
	popis, _ := json.Marshal(dio) // popis tekstova uvijek je JSON
	res, err := r.db.ExecContext(ctx, `DELETE FROM record_versions
		WHERE version_id IN (SELECT value FROM json_each(?))
		  AND version_id < `+zadnjaZapisa("record_versions")+`
		  AND NOT (`+ceka+`)`, string(popis))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// predPaketom čeka predah između dva paketa i javi grešku kad je kontekst
// otkazan
func predPaketom(ctx context.Context, sPredahom bool, d time.Duration) error {
	if !sPredahom {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return ctx.Err()
	}
}

// Compactable broji verzije koje bi Compact obrisao, za pregled prije radnje
func (r *Recorder) Compactable(ctx context.Context, olderThan time.Time, zadrzi ...ZadrziPo) (int, error) {
	return r.CompactableIn(ctx, r.db, olderThan, nil, zadrzi...)
}

// CompactableIn broji verzije koje bi uz isti popis cuvaj obrisao CompactOsim,
// po stanju u transakciji pozivatelja: pregled tako vidi i ono što će upisati
// sama radnja
func (r *Recorder) CompactableIn(ctx context.Context, tx Execer, olderThan time.Time, cuvaj []string, zadrzi ...ZadrziPo) (int, error) {
	var n int
	uvjet, args, err := r.sazimljive(ctx, tx, olderThan, cuvaj, zadrzi)
	if err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions WHERE `+uvjet, args...).Scan(&n)
	return n, err
}

// ZadrziPo je pravilo sažimanja za entitet kojem površina ne ovisi samo o
// zadnjoj verziji: osim zadnje verzije zapisa ostaje i zadnja živa i zadnja
// arhivirana verzija svake vrijednosti JSON puta Kljuc u sadržaju (npr.
// svake ovjere akta, "$.ovjera_kod"), i to u svakom kanalu: verzija u kanalu
// koji ne prate svi ne zamjenjuje onu koja ide svima. Uz put "$", i kad
// SQLite sadržaj ne može pročitati kao JSON (npr. dublji je od njegove
// granice), uspoređuje se zapisani tekst sadržaja: ostaje po jedna verzija
// svakoga različitog, da takva verzija ne zamijeni drugu. Bez puta (Kljuc
// prazan) vrsta se uopće ne sažima.
type ZadrziPo struct {
	Entity string
	Kljuc  string
}

// sazimljive je uvjet za verzije koje sažimanje briše, s argumentima: starije
// od roka, nisu zadnja verzija zapisa (ni zadnja koju bi razmjena danas
// primila, zadnjaPrimljiva) ni zadnja verzija autora u kanalu (ni
// zadnja od koje se slaže granica, najveceUGranici), nisu
// verzije zapisa koje se čuvaju cijele (cuvaj), ni zadnja verzija koju čuva
// neko od pravila zadrzi (opet i zadnja koju bi razmjena danas primila), ni
// nestao ispravak koji nitko nije pregledao
func (r *Recorder) sazimljive(ctx context.Context, tx Execer, olderThan time.Time, cuvaj []string, zadrzi []ZadrziPo) (string, []any, error) {
	ceka, err := nepregledan(ctx, tx, "record_versions")
	if err != nil {
		return "", nil, err
	}
	ispred, err := r.oznakeIspred(ctx, tx)
	if err != nil {
		return "", nil, err
	}
	primljiva, argsPrimljive := zadnjaPrimljiva("record_versions", ispred)
	granica, argsGranice := najveceUGranici(ispred)
	uvjet := `created_at < ? AND NOT ` + izvanGodina + `
		  AND version_id <> ` + zadnjaZapisa("record_versions") + `
		  AND version_id IS NOT ` + primljiva + `
		  AND version_id NOT IN (SELECT MAX(version_id) FROM record_versions GROUP BY node_id, channel)
		  AND version_id NOT IN ` + granica
	args := slices.Concat([]any{olderThan.UTC()}, argsPrimljive, argsGranice)
	uvjet += ` AND NOT (` + ceka + `)`
	if len(cuvaj) > 0 {
		// jedan parametar: broj parametara upita je ograničen, a zapisa nije
		popis, _ := json.Marshal(cuvaj) // popis tekstova uvijek je JSON
		uvjet += ` AND entity_id NOT IN (SELECT value FROM json_each(?))`
		args = append(args, string(popis))
	}
	for _, z := range zadrzi {
		cuva, argsCuva := z.uvjet(ispred)
		uvjet += cuva
		args = append(args, argsCuva...)
	}
	return uvjet, args, nil
}

// uvjet izostavlja iz sažimanja zadnje verzije pravila: zadnju među svima i
// zadnju među onima koje bi razmjena danas primila (kao zadnjaPrimljiva). Bez
// puta izostavlja cijelu vrstu.
func (z ZadrziPo) uvjet(ispred string) (string, []any) {
	if z.Kljuc == "" {
		return ` AND entity <> ?`, []any{z.Entity}
	}
	const poKljucu = `
		                         GROUP BY entity_id, archived, channel, json_valid(payload),
		                                  CASE WHEN json_valid(payload) AND ? <> '$' THEN json_extract(payload, ?) ELSE payload END)`
	danas, args := uvjetPrimanja(time.Now(), ispred)
	return `
		  AND version_id NOT IN (SELECT MAX(version_id) FROM record_versions WHERE entity = ? AND NOT ` + izvanGodina + poKljucu + `
		  AND version_id NOT IN (SELECT MAX(version_id) FROM record_versions WHERE entity = ? AND ` + danas + poKljucu,
		slices.Concat([]any{z.Entity, z.Kljuc, z.Kljuc, z.Entity}, args, []any{z.Kljuc, z.Kljuc})
}

// InChannels vraća sve verzije zadanih kanala, redom nastanka — za izvoz u datoteku
func (r *Recorder) InChannels(ctx context.Context, channels []string) ([]Version, error) {
	var out []Version
	for _, ch := range channels {
		batch, err := r.query(ctx, `SELECT `+columns+` FROM record_versions WHERE channel = ? ORDER BY version_id ASC`, ch)
		if err != nil {
			return nil, err
		}
		out = append(out, batch...)
	}
	return out, nil
}

// Stats su brojke knjige za stranicu održavanja
type Stats struct {
	Versions   int            `json:"versions"`
	Records    int            `json:"records"`    // različitih zapisa
	Tombstones int            `json:"tombstones"` // zapisa uklonjenih s površine
	Oldest     *time.Time     `json:"oldest,omitempty"`
	ByEntity   map[string]int `json:"by_entity"`
}

// Stats broji verzije, zapise i spomenike
func (r *Recorder) Stats(ctx context.Context) (Stats, error) {
	st := Stats{ByEntity: map[string]int{}}
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT entity || '|' || entity_id) FROM record_versions`).Scan(&st.Versions, &st.Records); err != nil {
		return st, err
	}
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions a WHERE archived = 1
		AND version_id = `+zadnjaZapisa("a")).Scan(&st.Tombstones); err != nil {
		return st, err
	}
	// MIN() vraća tekst, ne DATETIME, pa se datum čita kao niz i tumači
	var oldest sql.NullString
	if err := r.db.QueryRowContext(ctx, `SELECT MIN(created_at) FROM record_versions WHERE NOT `+izvanGodina).Scan(&oldest); err == nil && oldest.Valid {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, oldest.String); err == nil {
				t = t.UTC()
				st.Oldest = &t
				break
			}
		}
	}
	counts, err := r.Count(ctx)
	if err != nil {
		return st, err
	}
	st.ByEntity = counts
	return st, nil
}

// Recent vraća najnovije verzije zadanih entiteta, najnovija prva — za zid
// događanja. Prije sužava na verzije starije od te (listanje unatrag), a
// od i do na zidni sat nastanka; nula znači bez granice. Indeks za ovaj
// upit (entity, version_id) nije u Schema: dodaje ga aplikacija koja ga
// zove. Bez njega baza slaže sve verzije tih entiteta da bi uzela najnovije.
func (r *Recorder) Recent(ctx context.Context, entities []string, prije string, od, do time.Time, limit int) ([]Version, error) {
	if len(entities) == 0 {
		return nil, nil
	}
	q := `SELECT ` + columns + `
		FROM record_versions WHERE NOT ` + izvanGodina + ` AND entity IN (?` + strings.Repeat(",?", len(entities)-1) + `)`
	args := make([]any, 0, len(entities)+4)
	for _, e := range entities {
		args = append(args, e)
	}
	if prije != "" {
		q += ` AND version_id < ?`
		args = append(args, prije)
	}
	if !od.IsZero() {
		q += ` AND created_at >= ?`
		args = append(args, od.UTC())
	}
	if !do.IsZero() {
		q += ` AND created_at < ?`
		args = append(args, do.UTC())
	}
	q += ` ORDER BY version_id DESC`
	if limit > 0 {
		q += fmt.Sprintf(` LIMIT %d`, limit)
	}
	return r.query(ctx, q, args...)
}

// PurgeArchived briše spomenike zapisa koji u knjizi više nemaju nijednu
// živu verziju, obično nakon sažimanja s rokom 0 (spomeniciZaBrisanje).
// Spomenik zapisa kojem je ostala starija živa verzija ostaje: bez njega bi
// obnova iz knjige pri idućem pokretanju vratila obrisani zapis. Bez
// spomenika zakašnjeli čvor još može obrisani zapis vratiti; zato samo pri
// čišćenju testnog čvora.
func (r *Recorder) PurgeArchived(ctx context.Context) (int64, error) {
	ispred, err := r.oznakeIspred(ctx, r.db)
	if err != nil {
		return 0, fmt.Errorf("brisanje spomenika: %w", err)
	}
	uvjet, args := spomeniciZaBrisanje(ispred)
	res, err := r.db.ExecContext(ctx, `DELETE FROM record_versions WHERE `+uvjet, args...)
	if err != nil {
		return 0, fmt.Errorf("brisanje spomenika: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SpomeniciZaBrisanje broji spomenike koje bi PurgeArchived obrisao, za
// gumb u Održavanju baze
func (r *Recorder) SpomeniciZaBrisanje(ctx context.Context) (int, error) {
	ispred, err := r.oznakeIspred(ctx, r.db)
	if err != nil {
		return 0, err
	}
	var n int
	uvjet, args := spomeniciZaBrisanje(ispred)
	err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions WHERE `+uvjet, args...).Scan(&n)
	return n, err
}

// spomeniciZaBrisanje je uvjet za spomenike koje PurgeArchived briše, s
// argumentima: zapis nema nijednu živu verziju u knjizi, a spomenik nije
// najveća verzija svog autora i kanala, koju čuva i sažimanje (sazimljive),
// da granica ne padne.
func spomeniciZaBrisanje(ispred string) (string, []any) {
	granica, args := najveceUGranici(ispred)
	return `archived = 1 AND NOT ` + izvanGodina + `
		  AND NOT EXISTS (SELECT 1 FROM record_versions z WHERE z.entity = record_versions.entity
		                  AND z.entity_id = record_versions.entity_id AND z.archived = 0)
		  AND version_id NOT IN (SELECT MAX(version_id) FROM record_versions GROUP BY node_id, channel)
		  AND version_id NOT IN ` + granica, args
}

// ErrVazecaVerzija: verzija je zadnja verzija živog zapisa i ne briše se
// zasebno; briše se zapis
var ErrVazecaVerzija = errors.New("to je važeća verzija zapisa; obriši sam zapis, ne povijest")

// ErrZapisOBrisanju: verzija je spomenik, zadnja verzija obrisanog zapisa.
// Bez nje bi zadnja bila starija, živa verzija, pa bi obnova površine i
// svaki novi čvor obrisani zapis vratili.
var ErrZapisOBrisanju = errors.New("ovo je zapis o brisanju i ne briše se: bez njega bi se obrisani zapis vratio u program")

// ErrZadnjiUpisCvora: verzija nije zadnja verzija zapisa (noviju je upisao
// drugi čvor ili je zapis prešao u drugi kanal), ali je najnovija koju njezin
// autor ima u svom kanalu. Bez nje granica tog autora u kanalu padne, pa bi
// druga strana obrisanu verziju poslala natrag već sljedećom razmjenom
// (pravilo kao kod sažimanja).
// Poruku čita uprava na Događanjima, pa kanal kaže riječima: vrsta podataka,
// područje i godina.
var ErrZadnjiUpisCvora = errors.New("zapis nije obrisan: to je zadnje što je jedno računalo upisalo u ovu vrstu podataka za ovo područje i godinu, pa bi ga razmjena vratila. Obrisati se može kad to računalo upiše nešto novije iste vrste za isto područje i godinu")

// ErrZadnjiZajednickiUpisCvora je isti razlog za zajednički kanal, koji
// nema vrstu, područje ni godinu
var ErrZadnjiZajednickiUpisCvora = errors.New("zapis nije obrisan: to je zadnje što je jedno računalo upisalo u zajedničke podatke, npr. ustroj ili registre, pa bi ga razmjena vratila. Obrisati se može kad to računalo upiše bilo što novije u zajedničke podatke")

// stanjeZaBrisanje je upit s argumentima za DeleteVersion: verzija, je li
// zadnja verzija svog zapisa i zadnja verzija svog autora u svom kanalu;
// novija verzija s nečitljivim vremenom ne broji se (UvjetVremena). Zadnja
// autora je i ona na kojoj stoji granica razmjene (uvjetPrimanja), i kad je iza
// nje neispravna, npr. iz budućnosti.
func stanjeZaBrisanje(versionID, ispred string) (string, []any) {
	uvjet, args := uvjetPrimanja(Sada(), ispred)
	primljiva, argsZapisa := zadnjaPrimljiva("v", ispred)
	return `SELECT v.entity, v.entity_id, v.node_id, v.archived, v.payload, v.channel, v.schema_version,
	NOT EXISTS (SELECT 1 FROM record_versions z WHERE z.entity = v.entity AND z.entity_id = v.entity_id AND z.version_id > v.version_id AND ` + UvjetVremena("z.created_at") + `)
		OR v.version_id IS ` + primljiva + `,
	NOT EXISTS (SELECT 1 FROM record_versions g WHERE g.node_id = v.node_id AND g.channel = v.channel AND g.version_id > v.version_id AND ` + UvjetVremena("g.created_at") + `)
		OR (` + uvjet + ` AND NOT EXISTS (SELECT 1 FROM record_versions g WHERE g.node_id = v.node_id AND g.channel = v.channel AND g.version_id > v.version_id AND ` + uvjet + `))
	FROM record_versions v WHERE v.version_id = ?`, slices.Concat(argsZapisa, args, args, []any{versionID})
}

// DeleteVersion briše jednu verziju iz knjige, npr. zapis s oglasne ploče.
// Zadnja verzija zapisa ne briše se: kod živog zapisa površina i knjiga bi
// ostale neusklađene, a bez spomenika bi se obrisani zapis vratio. Kad je
// zadnja iz budućnosti, ne briše se ni zadnja koju bi razmjena danas primila
// (zadnjaPrimljiva), jer se zapis poslije ima vratiti na nju. Ne briše
// se ni zadnji upis autora u kanalu, jer bi ga razmjena vratila, ni nestao
// ispravak koji nitko nije pregledao.
func (r *Recorder) DeleteVersion(ctx context.Context, versionID string) error {
	return r.DeleteVersionUz(ctx, versionID, nil)
}

// DeleteVersionUz briše verziju kao DeleteVersion, ali u istoj transakciji
// provjerava i dodatno pravilo provjera (npr. da verzija nije prikazana na
// površini).
func (r *Recorder) DeleteVersionUz(ctx context.Context, versionID string, provjera func(tx *sql.Tx, v Version) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("čitanje verzije za brisanje: %w", err)
	}
	defer tx.Rollback()
	v, zadnjaZapisa, zadnjaAutora, err := r.citajStanjeBrisanja(ctx, tx, versionID)
	if err != nil {
		return err
	}
	ceka, err := r.jeNepregledan(ctx, tx, versionID)
	if err != nil {
		return fmt.Errorf("čitanje verzije za brisanje: %w", err)
	}
	if ceka {
		return ErrNepregledanIspravak
	}
	if err := provjeriBrisanjeVerzije(tx, v, zadnjaZapisa, zadnjaAutora, provjera); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM record_versions WHERE version_id = ?`, versionID); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Recorder) citajStanjeBrisanja(ctx context.Context, tx *sql.Tx, versionID string) (v Version, zadnjaZapisa, zadnjaAutora bool, err error) {
	v.VersionID = versionID
	var payload string
	ispred, err := r.oznakeIspred(ctx, tx)
	if err != nil {
		return Version{}, false, false, fmt.Errorf("čitanje verzije za brisanje: %w", err)
	}
	upit, args := stanjeZaBrisanje(versionID, ispred)
	err = tx.QueryRowContext(ctx, upit, args...).Scan(
		&v.Entity, &v.EntityID, &v.NodeID, &v.Archived, &payload, &v.Channel, &v.SchemaVersion, &zadnjaZapisa, &zadnjaAutora)
	if err == sql.ErrNoRows {
		return Version{}, false, false, errors.New("zapis više ne postoji")
	}
	if err != nil {
		return Version{}, false, false, fmt.Errorf("čitanje verzije za brisanje: %w", err)
	}
	v.Payload = json.RawMessage(payload)
	return v, zadnjaZapisa, zadnjaAutora, nil
}

func provjeriBrisanjeVerzije(tx *sql.Tx, v Version, zadnjaZapisa, zadnjaAutora bool, provjera func(*sql.Tx, Version) error) error {
	if zadnjaZapisa {
		return zadnjaVerzijaSeNeBrise(v.Archived)
	}
	if provjera != nil {
		if err := provjera(tx, v); err != nil {
			return err
		}
	}
	if zadnjaAutora {
		return zadnjiUpisSeNeBrise(v.Channel)
	}
	return nil
}

// zadnjiUpisSeNeBrise je razlog zašto DeleteVersion odbija zadnji upis
// autora u kanalu: za zajednički kanal poruka je druga cijela rečenica, jer
// se rečenica ne slaže od dijelova (pravilo 8 u docs/CODE_QUALITY.md)
func zadnjiUpisSeNeBrise(kanal string) error {
	if kanal == "" {
		return ErrZadnjiZajednickiUpisCvora
	}
	return ErrZadnjiUpisCvora
}

// zadnjaVerzijaSeNeBrise je razlog zašto DeleteVersion odbija zadnju verziju
func zadnjaVerzijaSeNeBrise(arhivirana bool) error {
	if arhivirana {
		return ErrZapisOBrisanju
	}
	return ErrVazecaVerzija
}

// Prorijedi briše verzije jednog entiteta nastale prije zadanog trenutka,
// cijele zapise a ne samo starije verzije: izdanja prognoze stižu svaki sat i
// nakon dva tjedna više nikome ne trebaju u razmjeni (svaki ih čvor drži u
// svojoj bazi prognoza). Granica razmjene ostaje: zadnja verzija svakog
// autora u svakom kanalu se ne briše, pa se obrisano ne vraća natrag.
func (r *Recorder) Prorijedi(ctx context.Context, entity string, olderThan time.Time) (int64, error) {
	ispred, err := r.oznakeIspred(ctx, r.db)
	if err != nil {
		return 0, fmt.Errorf("prorjeđivanje knjige (%s): %w", entity, err)
	}
	granica, args := najveceUGranici(ispred)
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM record_versions
		WHERE entity = ? AND created_at < ? AND NOT `+izvanGodina+`
		  AND version_id NOT IN (SELECT MAX(version_id) FROM record_versions GROUP BY node_id, channel)
		  AND version_id NOT IN `+granica, append([]any{entity, olderThan.UTC()}, args...)...)
	if err != nil {
		return 0, fmt.Errorf("prorjeđivanje knjige (%s): %w", entity, err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ProrijediZamijenjene briše zamijenjene verzije zapisa jednog entiteta, bez
// obzira na starost: zadnja verzija svakog zapisa ostaje, i zadnja koju bi
// razmjena danas primila (zadnjaPrimljiva). Za entitete kojima
// povijest ne treba (kazalo arhive: vrijedi samo zadnje izdanje letve). Zadnja
// verzija svakog autora u svakom kanalu ostaje, pa se granica ne pomiče.
func (r *Recorder) ProrijediZamijenjene(ctx context.Context, entity string) (int64, error) {
	ispred, err := r.oznakeIspred(ctx, r.db)
	if err != nil {
		return 0, fmt.Errorf("prorjeđivanje zamijenjenih (%s): %w", entity, err)
	}
	primljiva, argsPrimljive := zadnjaPrimljiva("record_versions", ispred)
	granica, argsGranice := najveceUGranici(ispred)
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM record_versions
		WHERE entity = ? AND NOT `+izvanGodina+`
		  AND version_id <> `+zadnjaZapisa("record_versions")+`
		  AND version_id IS NOT `+primljiva+`
		  AND version_id NOT IN (SELECT MAX(version_id) FROM record_versions GROUP BY node_id, channel)
		  AND version_id NOT IN `+granica, slices.Concat([]any{entity}, argsPrimljive, argsGranice)...)
	if err != nil {
		return 0, fmt.Errorf("prorjeđivanje zamijenjenih (%s): %w", entity, err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
