package sync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Brisanje kanala s ovog računala. Što pretplata više ne pokriva, korisnik
// smije obrisati da oslobodi mjesto, ali briše se samo ono što je stiglo s
// drugih čvorova. Ono što je nastalo ovdje ostaje, jer ga možda još nijedan
// drugi čvor nema: laptop bez veze napiše list s
// fotografijom, pa makne praćenje svog područja. Do 0.0.38 brisanje je
// odnosilo i takav list.
//
// Pregled prije brisanja i samo brisanje računa ista funkcija
// (brisanjeKanala), istim uvjetima, pa potvrda ne može obećati drukčije od
// onoga što se obriše.
//
// Zapis nastao ovdje koji je drugi čvor poslije mijenjao ili obrisao ostaje
// onakav kakav je nastao ovdje: tuđa izmjena odlazi s površine zajedno s
// tuđom verzijom, a tuđe brisanje ostaje kao vlastiti spomenik. Inače bi
// površina pokazivala ono čega u knjizi više nema, a pokretanje programa
// (ReplaySurface, ObnoviPovrsinu) vratilo bi zapis na zadnju vlastitu
// verziju, i obrisani zapis vratilo u život.

// Brisanje kaže što brisanje jednog kanala odnese s ovog računala i što
// ostavi. Zapis je redak tablice iz koraka kanala koje je prijavila
// aplikacija (PrijaviBrisanje). Dokument je sadržaj po otisku (npr. PDF ili
// fotografija) koji računalo drži. Verzije su povijest zapisa u knjizi.
type Brisanje struct {
	Kanal            string `json:"kanal"`
	Zapisa           int    `json:"zapisa"`
	Dokumenata       int    `json:"dokumenata"`
	Bajtova          int64  `json:"bajtova"`
	Verzija          int    `json:"verzija"`
	OstajeZapisa     int    `json:"ostaje_zapisa"`
	OstajeDokumenata int    `json:"ostaje_dokumenata"`
	OstajeVerzija    int    `json:"ostaje_verzija"`
	// Nepregledanih je koliko je među Verzija ispravaka koji se ne vide, a
	// nitko ih nije pregledao (ledger.NepregledanihUKanalu)
	Nepregledanih int `json:"nepregledanih"`
}

// PregledBrisanja kaže što bi PurgeChannel obrisao, a ne briše ništa
func (s *Service) PregledBrisanja(ctx context.Context, kanal string) (Brisanje, error) {
	return s.brisanjeKanala(ctx, kanal, false)
}

// PurgeChannel briše s ovog računala kanal koji pretplata više ne pokriva:
// zapise i verzije koji su stigli s drugih čvorova i dokumente koji su
// stigli uz njih. Kanal pod pretplatom ne briše se, jer bi se vratio prvom
// razmjenom; prvo se makne pretplata. Nakon brisanja granica knjige u
// kanalu padne, pa se granica odbijenih zaboravi (i kad brisanje ne uspije),
// inače bi obrisano ispod nje izostalo kad se kanal opet zaprati. Brisanje
// koje je obrisalo verzije broji se i kao uvoz (zabiljeziUvoz): vlastiti
// spomenici (vlastitoUKnjizi) upišu se ispod granice knjige, a ponovno
// praćenje donese i verzije koje ovaj čvor prije nije imao, ispod granice
// odbijenih računala kojima šalje (granica_nakon_uvoza.go).
func (s *Service) PurgeChannel(ctx context.Context, kanal string) (Brisanje, error) {
	defer s.zaboraviOdbijene()
	b, err := s.brisanjeKanala(ctx, kanal, true)
	s.zabiljeziUvoz(b.Verzija, true)
	return b, err
}

// brisanjeKanala prebroji ili obriše tuđe u kanalu, a vlastito prebroji.
// Površina i knjiga mijenjaju se u jednoj transakciji. Zatim se zapisi
// nastali ovdje kojima su obrisane tuđe izmjene obnove iz knjige, a sadržaj,
// koji je u svojoj datoteci, briše se zadnji.
func (s *Service) brisanjeKanala(ctx context.Context, kanal string, obrisi bool) (Brisanje, error) {
	koraci, err := s.koraciZaKanal(ctx, kanal)
	if err != nil {
		return Brisanje{Kanal: kanal}, err
	}
	b := Brisanje{Kanal: kanal}
	var obnova []zapisKnjige
	err = s.uTransakciji(ctx, func(tx *sql.Tx) (err error) {
		obnova, err = s.brisanjeUBazi(ctx, tx, &b, koraci, obrisi)
		return err
	})
	if err != nil {
		return Brisanje{Kanal: kanal}, err
	}
	// dokumenti se brišu i kad obnova ne uspije: zapisi su već obrisani, a
	// dokumenti tih zapisa više nemaju čemu služiti
	return b, errors.Join(s.obnoviVlastite(ctx, obnova), s.brisanjeSadrzaja(ctx, &b, obrisi))
}

// koraciZaKanal vraća tablice površine kanala iz prijave brisanja; kanal
// pod pretplatom i kanal koji prijava ne briše (nepoznata vrsta) ne brišu se
func (s *Service) koraciZaKanal(ctx context.Context, kanal string) (KoraciKanala, error) {
	wants, err := s.CurrentWants(ctx)
	if err != nil {
		return KoraciKanala{}, err
	}
	if s.pratiKanal(ctx, wants)(kanal) {
		return KoraciKanala{}, fmt.Errorf("Ništa nije obrisano: ovo računalo to još prati. Najprije makni pretplatu, a zatim obriši.")
	}
	koraci, brise := s.prijavaBrisanja().Za(kanal)
	if !brise {
		return KoraciKanala{}, errors.New("Ništa nije obrisano: ti se podaci s ovog računala ne brišu.")
	}
	return koraci, nil
}

// brisanjeUBazi prođe tablice kanala pa knjigu i zapis rupa. Knjiga ide
// zadnja, jer korak smije svoje retke naći po verziji u knjizi. Vraća
// zapise koje nakon brisanja treba obnoviti iz knjige.
func (s *Service) brisanjeUBazi(ctx context.Context, tx *sql.Tx, b *Brisanje, koraci KoraciKanala, obrisi bool) ([]zapisKnjige, error) {
	args := koraci.ArgumentiZa(b.Kanal, s.rec.Cvor())
	for _, k := range koraci.Koraci {
		obrisano, ostaje, err := k.izvedi(ctx, tx, args, obrisi)
		if err != nil {
			return nil, fmt.Errorf("brisanje kanala %s iz %s: %w", b.Kanal, k.Tablica, err)
		}
		b.Zapisa += obrisano
		b.OstajeZapisa += ostaje
	}
	neupisanih, obnova, err := s.vlastitoUKnjizi(ctx, tx, b.Kanal, obrisi)
	if err != nil {
		return nil, err
	}
	if b.Nepregledanih, err = s.rec.NepregledanihUKanalu(ctx, tx, b.Kanal); err != nil {
		return nil, err
	}
	b.Verzija, b.OstajeVerzija, err = s.rec.PurgeChannel(ctx, tx, b.Kanal, obrisi)
	b.OstajeVerzija += neupisanih
	return obnova, errors.Join(err, obrisiRupeKanala(ctx, tx, b.Kanal, s.rec.Cvor(), obrisi))
}

// zapisKnjige je jedan zapis u knjizi: entitet i oznaka
type zapisKnjige struct{ entitet, id string }

// tudjiSpomeniciVlastitih su zapisi koji imaju vlastitu verziju, a zadnja im
// je verzija tuđi spomenik u kanalu: drugi čvor obrisao je ono što je
// nastalo ovdje. Zadnja se traži samo među verzijama koje bi razmjena danas
// primila (ledger.OznakeGranice, ledger.UvjetVremena): verzija s oznakom
// krivog oblika, iz budućnosti ili s nečitljivim vremenom nastanka,
// primljena prije te provjere, ne broji se, pa se iza nje i ne upisuje
// vlastiti spomenik. Brisanje je tada odnese kao i ostale tuđe.
var tudjiSpomeniciVlastitih = `SELECT z.entity, z.entity_id, z.payload, z.version_id FROM record_versions z
	WHERE z.channel = @kanal AND z.archived = 1 AND z.node_id <> @cvor
	  AND z.version_id = (SELECT MAX(m.version_id) FROM record_versions m WHERE m.entity = z.entity AND m.entity_id = z.entity_id
	                      AND m.version_id GLOB @oblik AND m.version_id <= @najvisa AND ` + ledger.UvjetVremena("m.created_at") + `)
	  AND EXISTS (SELECT 1 FROM record_versions o WHERE o.entity = z.entity AND o.entity_id = z.entity_id AND +o.node_id = @cvor)`

// vlastitoUKnjizi priprema knjigu za brisanje tuđih verzija kanala. Zapis
// nastao ovdje koji je drugi čvor obrisao dobiva vlastiti spomenik u istom
// kanalu, s istim sadržajem: tako ostaje obrisan i kad tuđi spomenik ode, a
// najveća vlastita verzija kanala ostaje u knjizi. Spomenik stoji u poretku
// odmah iza tuđeg (ArchiveNakon): s današnjim vremenom bio bi noviji od
// onoga što je drugi čvor poslije napisao pod istom oznakom, pa bi ga
// razmjenom obrisao i tamo.
//
// Uz obrisi=false spomenici se samo prebroje i vraćaju kao neupisani, jer
// ih pregled broji među verzijama koje ostaju. Uz obrisi=true upišu se, pa
// ih brojanje vlastitih verzija već obuhvati, i vraćaju se zapisi koje
// nakon brisanja treba vratiti iz knjige (UpitObnove).
func (s *Service) vlastitoUKnjizi(ctx context.Context, tx *sql.Tx, kanal string, obrisi bool) (neupisanih int, obnova []zapisKnjige, err error) {
	args := []any{sql.Named("kanal", kanal), sql.Named("cvor", s.rec.Cvor())}
	oblik, najvisa := ledger.OznakeGranice(ledger.Sada())
	spomenici, err := citajZapise(ctx, tx, tudjiSpomeniciVlastitih, append(args, sql.Named("oblik", oblik), sql.Named("najvisa", najvisa)), true)
	if err != nil || !obrisi {
		return len(spomenici), nil, err
	}
	for _, z := range spomenici {
		if _, err := s.rec.ArchiveNakon(ctx, tx, kanal, z.entitet, z.id, json.RawMessage(z.sadrzaj), z.verzija); err != nil {
			return 0, nil, err
		}
	}
	zapisi, err := citajZapise(ctx, tx, s.prijavaBrisanja().UpitObnove(), args, false)
	for _, z := range zapisi {
		obnova = append(obnova, z.zapisKnjige)
	}
	return 0, obnova, err
}

// zapisSadrzajem je zapis knjige s pročitanim sadržajem i oznakom verzije
type zapisSadrzajem struct {
	zapisKnjige
	sadrzaj, verzija string
}

// citajZapise pročita zapise upita; sSadrzajem kaže da upit vraća i sadržaj
// i oznaku verzije
func citajZapise(ctx context.Context, tx *sql.Tx, upit string, args []any, sSadrzajem bool) ([]zapisSadrzajem, error) {
	rows, err := tx.QueryContext(ctx, upit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []zapisSadrzajem
	for rows.Next() {
		var z zapisSadrzajem
		polja := []any{&z.entitet, &z.id}
		if sSadrzajem {
			polja = append(polja, &z.sadrzaj, &z.verzija)
		}
		if err := rows.Scan(polja...); err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// obnoviVlastite vrati na površinu zadnju verziju zapisa kojima je brisanje
// odnijelo tuđe izmjene: nakon brisanja to je vlastita verzija ili vlastiti
// spomenik. Primjena je ista kao za primljeno (OnApplied), pa i isto što
// pokretanje programa učini iz knjige, samo odmah. Zapis bez ijedne verzije
// koja se da pročitati preskoči, a ostale vrati.
func (s *Service) obnoviVlastite(ctx context.Context, zapisi []zapisKnjige) error {
	if len(zapisi) == 0 || s.onApplied == nil {
		return nil
	}
	verzije, err := s.zadnjeVerzije(ctx, zapisi)
	if err != nil {
		return fmt.Errorf(porukaObnove, err)
	}
	if err := s.onApplied(ctx, verzije); err != nil {
		return fmt.Errorf(porukaObnove, err)
	}
	return nil
}

// zadnjeVerzije su zadnje verzije zapisa u knjizi. Zapise bez verzije koja se
// da pročitati preskoči, a u dnevnik upiše koliko ih je po vrsti.
func (s *Service) zadnjeVerzije(ctx context.Context, zapisi []zapisKnjige) ([]ledger.Version, error) {
	verzije := make([]ledger.Version, 0, len(zapisi))
	preskoceno := map[string]int{}
	for _, z := range zapisi {
		v, err := s.rec.Latest(ctx, z.entitet, z.id)
		switch {
		case errors.Is(err, ledger.ErrNoVersion):
			preskoceno[z.entitet]++
		case err != nil:
			return nil, err
		default:
			verzije = append(verzije, *v)
		}
	}
	if len(preskoceno) > 0 {
		log.Printf("brisanje kanala: zapisi bez ijedne ispravne verzije u knjizi nisu vraćeni na stanje napisano ovdje, po vrsti: %v", preskoceno)
	}
	return verzije, nil
}

// porukaObnove: tuđi zapisi su obrisani, a površina se nije dala obnoviti
const porukaObnove = "Obrisani su zapisi koji su stigli s drugih računala, ali zapisi nastali na ovom računalu nisu se mogli vratiti na stanje napisano ovdje. Ponovno pokreni program, pa će se vratiti. (%w)"

// porukaDokumenata: tuđi zapisi su obrisani, a dokumenti nisu
const porukaDokumenata = "Obrisani su zapisi koji su stigli s drugih računala, ali njihovi dokumenti nisu. Pokušaj ponovno obrisati s računala. (%w)"

// brisanjeSadrzaja prebroji ili obriše dokumente kanala u spremištu.
// Dokument koji treba zapisu koji ostaje ne briše se (trebaZapisuKojiOstaje).
func (s *Service) brisanjeSadrzaja(ctx context.Context, b *Brisanje, obrisi bool) error {
	sp := s.spremisteSadrzaja()
	if sp == nil {
		return nil
	}
	pregled := sp.PregledKanala
	if obrisi {
		pregled = sp.ObrisiKanal
	}
	k, err := pregled(ctx, b.Kanal, s.trebaZapisuKojiOstaje)
	b.Dokumenata, b.Bajtova, b.OstajeDokumenata = k.Obrisano, k.Bajtova, k.Ostaje
	if err != nil && obrisi {
		return fmt.Errorf(porukaDokumenata, err)
	}
	return err
}

// trebaZapisuKojiOstaje javlja treba li dokument zapisu koji nakon
// brisanja kanala ostaje na ovom računalu. Nakon brisanja zapis stoji po
// vlastitim verzijama, pa dokument treba ako ga spominje neka vlastita
// verzija: npr. fotografiju s ureda na listu koji je ovdje parafiran, a ne
// PDF ovjere iz ureda kad je ovdje napisan drugi izvornik. Zapis ostaje
// kad mu je zadnja vlastita verzija živa, osim kad mu je zadnja verzija
// tuđe brisanje, koje brisanje kanala ponovi vlastitim spomenikom
// (vlastitoUKnjizi). Odgovor je isti prije i poslije brisanja, pa pregled i
// brisanje broje iste dokumente.
func (s *Service) trebaZapisuKojiOstaje(ctx context.Context, otisak, entitet, id string) (bool, error) {
	var treba bool
	err := s.db.QueryRowContext(ctx, dokumentZapisaKojiOstaje, sql.Named("otisak", otisak), sql.Named("entitet", entitet),
		sql.Named("id", id), sql.Named("cvor", s.rec.Cvor())).Scan(&treba)
	return treba, err
}

// dokumentZapisaKojiOstaje: vlastita verzija spominje otisak, zadnja
// vlastita verzija je živa, a zadnja verzija nije tuđe brisanje; verzija s
// nečitljivim vremenom nije zadnja (ledger.UvjetVremena)
var dokumentZapisaKojiOstaje = `SELECT EXISTS (SELECT 1 FROM record_versions
	    WHERE entity = @entitet AND entity_id = @id AND +node_id = @cvor AND instr(payload, @otisak) > 0)
	AND COALESCE((SELECT archived = 0 FROM record_versions
	    WHERE entity = @entitet AND entity_id = @id AND +node_id = @cvor AND ` + ledger.UvjetVremena("created_at") + ` ORDER BY version_id DESC LIMIT 1), 0)
	AND NOT COALESCE((SELECT archived = 1 AND node_id <> @cvor FROM record_versions
	    WHERE entity = @entitet AND entity_id = @id AND ` + ledger.UvjetVremena("created_at") + ` ORDER BY version_id DESC LIMIT 1), 0)`

// izvedi prebroji ili obriše tuđe retke kanala i prebroji vlastite. Brisanje
// i brojanje dijele isti uvjet.
func (k KorakBrisanja) izvedi(ctx context.Context, tx *sql.Tx, args []any, obrisi bool) (obrisano, ostaje int, err error) {
	if !obrisi {
		return k.prebroji(ctx, tx, args)
	}
	u := k.Upiti()
	obrisano, err = obrisiRetke(ctx, tx, u.Brisanje, args)
	if err != nil {
		return 0, 0, err
	}
	err = tx.QueryRowContext(ctx, u.Ostaje, args...).Scan(&ostaje)
	return obrisano, ostaje, err
}

// prebroji prebroji tuđe i vlastite retke kanala u jednom prolazu, za
// pregled prije brisanja. Uvjet ostaje (npr. traženje vlastite verzije u
// knjizi za svaki redak) tako se računa jednom po retku, a ne
// dvaput, kao u dva zasebna upita. Brojke su iste: uvjet je logički izraz
// (0, 1 ili NULL), a redak s uvjetom NULL ne broji se ni u jedne.
func (k KorakBrisanja) prebroji(ctx context.Context, tx *sql.Tx, args []any) (tudjih, vlastitih int, err error) {
	rows, err := tx.QueryContext(ctx, k.Upiti().Pregled, args...)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var o sql.NullInt64
		var n int
		if err := rows.Scan(&o, &n); err != nil {
			return 0, 0, err
		}
		switch {
		case !o.Valid:
		case o.Int64 != 0:
			vlastitih += n
		default:
			tudjih += n
		}
	}
	return tudjih, vlastitih, rows.Err()
}

// obrisiRetke izvrši brisanje i vrati koliko je redaka obrisano
func obrisiRetke(ctx context.Context, tx *sql.Tx, upit string, args []any) (int, error) {
	res, err := tx.ExecContext(ctx, upit, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}
