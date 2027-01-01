package sync

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tkraljevic/syncnet/go/internal/adresabaze"
	"github.com/tkraljevic/syncnet/go/ledger"

	_ "modernc.org/sqlite"
)

// Arhiva na disku: kanali se izvoze u zasebnu SQLite datoteku i uvoze iz
// nje. Datoteka nosi samo knjigu verzija tih kanala (ista shema kao u
// programu), pa je uvoz isto što i razmjena: verzije koje čvor nema uđu u
// knjigu, a površina se osvježi iz najnovijih. Tako se godina jednog
// područja odloži na disk ili prenese štapićem bez mreže.

// upravljacArhive je upravljački program kojim se arhiva otvara (SQLite).
// Za upisan program sql.Open ne vraća grešku, pa ga test zamijeni
// nepostojećim da vidi što izvoz i uvoz rade kad se arhiva ne da otvoriti.
var upravljacArhive = "sqlite"

// ExportFile piše verzije zadanih kanala u novu SQLite datoteku, zajedno
// s rupama koje ovaj čvor u njima ima (rupe_uvoz.go). Verzije koje razmjena
// ne šalje (zaIzvoz) ne idu ni u datoteku.
func (s *Service) ExportFile(ctx context.Context, path string, channels []string) (int, error) {
	rupe := s.pocetakRupa(ctx)
	versions, err := s.rec.InChannels(ctx, channels)
	if err != nil {
		return 0, err
	}
	versions = s.zaIzvoz(versions)
	if len(versions) == 0 {
		return 0, fmt.Errorf("nema nijedne verzije u zadanim kanalima")
	}
	jamstvo, _ := json.Marshal(rupe.zaIzvoz(s.rupeMijenja.Load(), versions))
	_ = os.Remove(path)
	out, err := sql.Open(upravljacArhive, adresabaze.Adresa(path))
	if err != nil {
		return 0, err
	}
	defer out.Close()
	if _, err := out.ExecContext(ctx, ledger.Schema); err != nil {
		return 0, fmt.Errorf("shema arhive: %w", err)
	}
	if _, err := out.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS archive_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return 0, err
	}
	for k, v := range map[string]string{
		"program": "goCOP", "node_id": s.node.ID, "exported_at": time.Now().UTC().Format(time.RFC3339),
		"channels": strings.Join(channels, ","), "schema_version": fmt.Sprint(ledger.SchemaVersion),
		"rupe": string(jamstvo),
	} {
		if _, err := out.ExecContext(ctx, `INSERT INTO archive_meta (key, value) VALUES (?, ?)`, k, v); err != nil {
			return 0, err
		}
	}
	tx, err := out.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// potpis autora ide uz verziju; vrijeme primanja je ovog računala, ne putuje
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO record_versions
		(version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel, potpis, kljuc_autora)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for _, v := range versions {
		if _, err := stmt.ExecContext(ctx, v.VersionID, v.Entity, v.EntityID, v.NodeID, v.Supersedes,
			boolInt(v.Archived), string(v.Payload), v.CreatedAt.UTC(), v.SchemaVersion, v.Channel, v.Potpis, v.KljucAutora); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(versions), nil
}

// zaIzvoz su verzije koje razmjena šalje drugim čvorovima
// (ledger.ProvjeriPrimljenu, kao zaSlanje); ostale se zabilježe kao i u
// razmjeni (zabiljeziNeispravne). Arhivu može uvesti i stariji program, koji
// oznaku ne provjerava, pa ih ne smije dobiti ni tim putem. Vlastito ime ne
// gleda, kao ni zaSlanje.
func (s *Service) zaIzvoz(versions []ledger.Version) []ledger.Version {
	sada := ledger.Sada()
	ispravne := make([]ledger.Version, 0, len(versions))
	var neispravne []ledger.Version
	for _, v := range versions {
		if ledger.ProvjeriPrimljenu(v, "", sada) != nil {
			neispravne = append(neispravne, v)
			continue
		}
		ispravne = append(ispravne, v)
	}
	s.zabiljeziNeispravne(neispravne)
	return ispravne
}

// ImportReport kaže što je uvoz donio
type ImportReport struct {
	Versions int            `json:"versions"` // u datoteci
	Applied  int            `json:"applied"`  // novih u knjizi
	Channels map[string]int `json:"channels"` // po kanalu, u datoteci
	From     string         `json:"from"`     // čvor koji je izvezao
}

// nemoguceVrijeme stoji umjesto vremena iz arhive kojem je godina izvan onih
// koje knjiga prima (ledger.IspravnoVrijeme), a ne da se pročitati ni tako
var nemoguceVrijeme = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)

// ImportFile čita arhivu i primjenjuje verzije kao da su stigle razmjenom,
// uz rupe izvoznika (rupeIzArhive). Datoteka se otvara samo za čitanje:
// uvoz je ne smije mijenjati, a kad je nema, ne smije je napraviti.
func (s *Service) ImportFile(ctx context.Context, path string) (ImportReport, error) {
	rep := ImportReport{Channels: map[string]int{}}
	in, err := sql.Open(upravljacArhive, adresabaze.SamoZaCitanje(path))
	if err != nil {
		return rep, err
	}
	defer in.Close()
	var program string
	if err := in.QueryRowContext(ctx, `SELECT value FROM archive_meta WHERE key = 'program'`).Scan(&program); err != nil || program != "goCOP" {
		return rep, fmt.Errorf("datoteka nije goCOP arhiva")
	}
	_ = in.QueryRowContext(ctx, `SELECT value FROM archive_meta WHERE key = 'node_id'`).Scan(&rep.From)

	rows, err := in.QueryContext(ctx, `SELECT version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel, `+potpisiUArhivi(ctx, in)+`
		FROM record_versions ORDER BY version_id`)
	if err != nil {
		return rep, fmt.Errorf("čitanje arhive: %w", err)
	}
	var versions []ledger.Version
	for rows.Next() {
		var v ledger.Version
		var archived int
		var payload string
		nastala := ledger.VrijemeIzBaze{T: &v.CreatedAt}
		if err := rows.Scan(&v.VersionID, &v.Entity, &v.EntityID, &v.NodeID, &v.Supersedes, &archived, &payload, &nastala, &v.SchemaVersion, &v.Channel,
			&v.Potpis, &v.KljucAutora); err != nil {
			rows.Close()
			return rep, err
		}
		if nastala.IzvanGodina() {
			// odbije je ili popravi primanje, kao i razmjenom
			var ima bool
			if v.CreatedAt, ima = nastala.Nemoguce(); !ima {
				v.CreatedAt = nemoguceVrijeme
			}
		} else if nastala.Necitljivo != "" {
			rows.Close()
			return rep, fmt.Errorf("verzija %.80q ima vrijeme nastanka %.80q", v.VersionID, nastala.Necitljivo)
		}
		v.Archived = archived != 0
		v.Payload = []byte(payload)
		versions = append(versions, v)
		rep.Channels[v.Channel]++
	}
	rows.Close()
	if err := rows.Err(); err != nil { // čitanje je stalo prije zadnjeg retka
		return rep, fmt.Errorf("arhiva nije uvezena: datoteka se ne da pročitati do kraja i vjerojatno nije cijela; kopiraj je ili izvezi ponovno (%w)", err)
	}
	rep.Versions = len(versions)
	if len(versions) == 0 {
		return rep, fmt.Errorf("arhiva je prazna")
	}
	// isto kao razmjena: neispravne otpadaju odmah, pa rupe, u knjigu, pa
	// na površinu; arhiva knjige ne prolazi kroz Accept, pa odbijenoga nema.
	// Arhiva upisuje sve kanale, i one koje čvor ne prati, a granica i njih
	// prijeđe, pa se verzije koje čekaju bilježe u svima (zaCekanje). Rupa u
	// kanalu koji se ne prati ne traži se (trazim), ali drugima za nju čvor
	// ne jamči.
	rep.Applied, err = s.primiArhivu(ctx, in, versions)
	return rep, err
}

// primiArhivu primi verzije iz arhive in i vraća koliko ih je novih u knjizi
func (s *Service) primiArhivu(ctx context.Context, in *sql.DB, stiglo []ledger.Version) (int, error) {
	versions, krive, cekaju, err := s.preskociPriUvozu(ctx, stiglo)
	if err != nil {
		return 0, err
	}
	if err := s.upisiPotvrdeIzPoruke(ctx, stiglo, versions, s.uzmiBravu); err != nil {
		return 0, err
	}
	if krive, err = s.kojihNema(ctx, krive); err != nil {
		return 0, err
	}
	odluke := odlukeUvoza{ograda: s.ogradaSada(), cekaju: cekaju}.uzKrive(krive, nil)
	return s.uveziSRupama(ctx, versions, s.promjenaUvoza(ctx, versions, odluke, rupeIzArhive(ctx, in, versions)))
}

// potpisiUArhivi su stupci potpisa autora za čitanje arhive: arhiva
// starijeg programa ih nema, pa su njezine verzije bez potpisa. Arhiva koja
// se ne da pročitati ni ovdje javi grešku upit koji slijedi.
func potpisiUArhivi(ctx context.Context, in *sql.DB) string {
	var n int
	if err := in.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('record_versions')
		WHERE name IN ('potpis', 'kljuc_autora')`).Scan(&n); err != nil || n < 2 {
		return `'', ''`
	}
	return `potpis, kljuc_autora`
}

// ArchiveFileName je naziv datoteke za izvoz: gocop-ocitanja-bp7-2024.db
func ArchiveFileName(kind string, areaID, year int) string {
	if kind == "" {
		kind = "sve"
	}
	return fmt.Sprintf("gocop-%s-bp%d-%d.db", kind, areaID, year)
}

// ChannelsFor vraća kanale ovog čvora koje pokriva vrsta (prazno = obje), područje i godina
func (s *Service) ChannelsFor(ctx context.Context, kind string, areaID, year int) ([]string, error) {
	list, err := s.Channels(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range list {
		if (kind == "" || c.Kind == kind) && (areaID == 0 || c.AreaID == areaID) && (year == 0 || c.Year == year) {
			out = append(out, c.Channel)
		}
	}
	return out, nil
}

// TempArchivePath daje privremenu putanju uz bazu za izvoz ili uvoz
func (s *Service) TempArchivePath(name string) string {
	return filepath.Join(os.TempDir(), "gocop-"+fmt.Sprint(time.Now().UnixNano())+"-"+filepath.Base(name))
}
