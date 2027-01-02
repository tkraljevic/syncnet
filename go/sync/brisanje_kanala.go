package sync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Brisanje kanala s ovog računala. Što pretplata više ne pokriva, korisnik
// smije obrisati da oslobodi mjesto, ali briše se samo ono što je stiglo s
// drugih čvorova. Ono što je nastalo ovdje ostaje, jer ga možda još nijedan
// drugi čvor nema: laptop bez veze napiše list s fotografijom, pa makne
// praćenje svog područja. Do 0.0.38 brisanje je odnosilo i takav list.
//
// Pregled prije brisanja i samo brisanje računa ista funkcija
// (brisanjeKanala), istim uvjetima, pa potvrda ne može obećati drukčije od
// onoga što se obriše.
//
// Zapis nastao ovdje koji je drugi čvor poslije mijenjao ili obrisao ostaje
// onakav kakav je nastao ovdje: tuđa izmjena odlazi s površine zajedno s
// tuđom verzijom, a zapis koji je drugi čvor obrisao dobije vlastiti
// spomenik i ostaje obrisan. Inače bi površina pokazivala ono čega u knjizi
// više nema, a pokretanje programa (ReplaySurface, ObnoviPovrsinu) vratilo
// bi zapis na zadnju vlastitu verziju, i obrisani zapis vratilo u život.
//
// Vlastiti spomenik nosi samo sadržaj napisan ovdje, jer ga ovo računalo
// potpisuje (spomenikZa). Što točno, kaže aplikacija (SpomenikZapisa). Kad
// se zna da zapis nije nastao ovdje, spomenik se ne piše i ništa se dodatno
// ne briše: zapis se na ovom računalu vrati na verziju pod njegovim imenom,
// a brisanje ponovno stigne kad se kanal opet zaprati. Koliko je takvih,
// kaže Brisanje.VracaSeZapisa. Za zapis otprije 0.0.70, bez potpisa i
// vremena primanja, uzima se da je nastao ovdje, a dnevnik to zabilježi.

// Brisanje kaže što brisanje jednog kanala odnese s ovog računala i što
// ostavi. Zapis je redak tablice iz koraka kanala koje je prijavila
// aplikacija (PrijaviBrisanje). Dokument je sadržaj po otisku (npr. PDF ili
// fotografija) koji računalo drži. Verzije su povijest zapisa u knjizi.
// VracaSeZapisa je broj zapisa koje je drugi čvor obrisao, a na ovom će se
// računalu opet pojaviti jer ne dobivaju vlastiti spomenik.
type Brisanje struct {
	Kanal            string `json:"kanal"`
	Zapisa           int    `json:"zapisa"`
	Dokumenata       int    `json:"dokumenata"`
	Bajtova          int64  `json:"bajtova"`
	Verzija          int    `json:"verzija"`
	OstajeZapisa     int    `json:"ostaje_zapisa"`
	OstajeDokumenata int    `json:"ostaje_dokumenata"`
	OstajeVerzija    int    `json:"ostaje_verzija"`
	VracaSeZapisa    int    `json:"vraca_se_zapisa"`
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
	// čita se prije transakcije, jer ide drugom vezom na bazu
	drugiKljuc, err := s.drugiKljucPodImenom(ctx)
	if err != nil {
		return Brisanje{Kanal: kanal}, err
	}
	b := Brisanje{Kanal: kanal}
	var vlastito vlastitoKanala
	err = s.uTransakciji(ctx, func(tx *sql.Tx) (err error) {
		vlastito, err = s.brisanjeUBazi(ctx, tx, &b, koraci, drugiKljuc, obrisi)
		return err
	})
	if err != nil {
		return Brisanje{Kanal: kanal}, err
	}
	for _, z := range vlastito.stari {
		log.Printf("brisanje kanala: zapis %.80q/%.80q obrisalo je drugo računalo i ovdje ostaje obrisan. Verzija pod imenom ovog računala nema potpis, pa se uzima da je nastala ovdje.", z.entitet, z.id)
	}
	// dokumenti se brišu i kad obnova ne uspije: zapisi su već obrisani, a
	// dokumenti tih zapisa više nemaju čemu služiti
	return b, errors.Join(s.obnoviVlastite(ctx, vlastito.obnova), s.brisanjeSadrzaja(ctx, &b, vlastito.spomenici, obrisi))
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
// zadnja, jer korak smije svoje retke naći po verziji u knjizi.
func (s *Service) brisanjeUBazi(ctx context.Context, tx *sql.Tx, b *Brisanje, koraci KoraciKanala, drugiKljuc, obrisi bool) (vlastitoKanala, error) {
	args := koraci.ArgumentiZa(b.Kanal, s.rec.Cvor())
	ostajeU := map[string]int{}
	for _, k := range koraci.Koraci {
		obrisano, ostaje, err := k.izvedi(ctx, tx, args, obrisi)
		if err != nil {
			return vlastitoKanala{}, fmt.Errorf("brisanje kanala %s iz %s: %w", b.Kanal, k.Tablica, err)
		}
		b.Zapisa += obrisano
		b.OstajeZapisa += ostaje
		ostajeU[k.Tablica] += ostaje
	}
	vlastito, err := s.vlastitoUKnjizi(ctx, tx, b.Kanal, drugiKljuc, obrisi)
	if err != nil {
		return vlastitoKanala{}, err
	}
	for entitet, n := range vlastito.nestaju {
		n = min(n, ostajeU[entitet]) // obnova vlastitih makne ih s površine
		b.Zapisa += n
		b.OstajeZapisa -= n
	}
	b.VracaSeZapisa = vlastito.vracaSe
	if b.Nepregledanih, err = s.rec.NepregledanihUKanalu(ctx, tx, b.Kanal); err != nil {
		return vlastitoKanala{}, err
	}
	b.Verzija, b.OstajeVerzija, err = s.rec.PurgeChannel(ctx, tx, b.Kanal, obrisi)
	if !obrisi {
		b.OstajeVerzija += len(vlastito.spomenici) + vlastito.drugih // još nisu upisani
	}
	return vlastito, errors.Join(err, obrisiRupeKanala(ctx, tx, b.Kanal, s.rec.Cvor(), obrisi))
}

// zapisKnjige je jedan zapis u knjizi: entitet i oznaka
type zapisKnjige struct{ entitet, id string }

// vlastitoKanala su zapisi pod imenom ovog računala koje brisanje kanala
// dira: spomenici su oni koji dobivaju vlastiti spomenik, a obnova oni koje
// nakon brisanja treba vratiti iz knjige (UpitObnove). vracaSe je broj onih
// kojima tuđe brisanje ode bez vlastitog spomenika. stari su upisani
// spomenici zapisa bez potpisa, za dnevnik. nestaju je broj zapisa po
// entitetu koji su prije brisanja živi, a zbog vlastitog spomenika ne ostaju.
// drugih je broj vlastitih spomenika uz koje zapis ostaje živ
// (brisanje_ranije_obrisanog.go).
type vlastitoKanala struct {
	spomenici map[zapisKnjige]bool
	nestaju   map[string]int
	obnova    []zapisKnjige
	stari     []zapisKnjige
	vracaSe   int
	drugih    int
}

// zapamtiStari zapiše za dnevnik zapis čiji spomenik ima sadržaj verzije bez
// potpisa
func (v *vlastitoKanala) zapamtiStari(z zapisKnjige, stara bool) {
	if stara {
		v.stari = append(v.stari, z)
	}
}

// tudjiSpomeniciVlastitih su zapisi koji imaju verziju pod imenom ovog
// računala, a zadnja im je verzija tuđi spomenik u kanalu. Je li zapis
// nastao ovdje, odlučuje spomenikZa. Zadnja se traži samo među verzijama
// koje bi razmjena danas primila (ledger.OznakeGranice, ledger.UvjetVremena):
// verzija s oznakom krivog oblika, iz budućnosti ili s nečitljivim vremenom
// nastanka, primljena prije te provjere, ne broji se. Brisanje je odnese kao
// i ostale tuđe.
var tudjiSpomeniciVlastitih = `SELECT z.entity, z.entity_id, z.version_id FROM record_versions z
	WHERE z.channel = @kanal AND z.archived = 1 AND z.node_id <> @cvor
	  AND z.version_id = (SELECT MAX(m.version_id) FROM record_versions m WHERE m.entity = z.entity AND m.entity_id = z.entity_id
	                      AND m.version_id GLOB @oblik AND m.version_id <= @najvisa AND ` + ledger.UvjetVremena("m.created_at") + `)
	  AND EXISTS (SELECT 1 FROM record_versions o WHERE o.entity = z.entity AND o.entity_id = z.entity_id AND +o.node_id = @cvor)`

// zadnjaKojaOstaje je zadnja verzija zapisa koja ostaje nakon brisanja
// kanala: vlastita, ili tuđa iz drugog kanala. Granice oznake iste su kao u
// tudjiSpomeniciVlastitih, da vlastiti spomenik ne dođe iza verzije iz
// budućnosti: razmjena ga ne bi primila, a zapis se više ne bi dao urediti.
var zadnjaKojaOstaje = upitKojaOstaje("")

// upitKojaOstaje je upit za zadnju verziju zapisa koja ostaje nakon brisanja
// kanala, uz dodatni uvjet
func upitKojaOstaje(uvjet string) string {
	return `SELECT version_id, archived FROM record_versions
	WHERE entity = @entitet AND entity_id = @id AND (+node_id = @cvor OR +channel <> @kanal)
	  AND version_id GLOB @oblik AND version_id <= @najvisa AND ` + ledger.UvjetVremena("created_at") + uvjet + `
	ORDER BY version_id DESC LIMIT 1`
}

// vlastitoUKnjizi priprema knjigu za brisanje tuđih verzija kanala. Zapis
// nastao ovdje koji je drugi čvor obrisao dobiva vlastiti spomenik u istom
// kanalu (spomenikZa): tako ostaje obrisan i kad tuđi spomenik ode, a
// najveća vlastita verzija kanala ostaje u knjizi.
//
// Spomenik stoji u poretku odmah iza zadnje verzije koja ostaje
// (zadnjaKojaOstaje), dakle ispred tuđeg brisanja. Ovdje je tako zadnji, a
// drugima zadnje ostaje izvorno brisanje, s onim što je u njega upisao tko
// je brisao. Nikad nije noviji od onoga što je drugi čvor poslije napisao
// pod istom oznakom. Kad je zadnja verzija koja ostaje već brisanje, zapis
// je i bez spomenika obrisan, pa se ne piše još jedan.
//
// Iza tuđeg brisanja pod istom oznakom može stajati novija verzija. I tada
// nastaje vlastiti spomenik, po pravilima iz brisanje_ranije_obrisanog.go.
//
// Uz obrisi=false spomenici se samo nabroje. Uz obrisi=true upišu se i
// vraćaju se zapisi koje nakon brisanja treba vratiti iz knjige.
func (s *Service) vlastitoUKnjizi(ctx context.Context, tx *sql.Tx, kanal string, drugiKljuc, obrisi bool) (vlastitoKanala, error) {
	args := []any{sql.Named("kanal", kanal), sql.Named("cvor", s.rec.Cvor())}
	oblik, najvisa := ledger.OznakeGranice(ledger.Sada())
	uGranicama := append(slices.Clone(args), sql.Named("oblik", oblik), sql.Named("najvisa", najvisa))
	v := vlastitoKanala{spomenici: map[zapisKnjige]bool{}, nestaju: map[string]int{}}
	tudji, err := citajZapise(ctx, tx, tudjiSpomeniciVlastitih, uGranicama, true)
	if err != nil {
		return v, err
	}
	for _, z := range tudji {
		if err := s.ostaviObrisano(ctx, tx, &v, z, kanal, uGranicama, drugiKljuc, obrisi); err != nil {
			return v, err
		}
	}
	if err := s.ponoviRanija(ctx, tx, &v, tudji, brisanjeKanalaU{kanal, uGranicama, drugiKljuc, obrisi}); err != nil {
		return v, err
	}
	if !obrisi {
		return v, nil
	}
	zapisi, err := citajZapise(ctx, tx, s.prijavaBrisanja().UpitObnove(), args, false)
	for _, z := range zapisi {
		v.obnova = append(v.obnova, z.zapisKnjige)
	}
	return v, err
}

// ostaviObrisano odluči što biva sa zapisom z koji je obrisao drugi čvor:
// ostaje obrisan jer je zadnja verzija koja ostaje već brisanje, ostaje živ
// jer je ovdje poslije vraćen, dobije vlastiti spomenik, ili se vraća
// (vracaSe). Uz obrisi spomenik i upiše.
func (s *Service) ostaviObrisano(ctx context.Context, tx *sql.Tx, v *vlastitoKanala, z zapisVerzija, kanal string, uGranicama []any, drugiKljuc, obrisi bool) error {
	var nakon string
	var obrisana bool
	err := tx.QueryRowContext(ctx, zadnjaKojaOstaje, append(slices.Clone(uGranicama), sql.Named("entitet", z.entitet), sql.Named("id", z.id))...).Scan(&nakon, &obrisana)
	switch {
	case errors.Is(err, sql.ErrNoRows): // ostaje samo ono što razmjena ne bi primila
		v.vracaSe++
		return nil
	case err != nil:
		return fmt.Errorf("zadnja verzija zapisa %.80q/%.80q koja ostaje: %w", z.entitet, z.id, err)
	case obrisana:
		return nil
	}
	sp, err := s.spomenikZa(ctx, tx, z, drugiKljuc)
	if pisi := v.trebaSpomenik(z.zapisKnjige, sp, err) && obrisi; !pisi {
		return err
	}
	_, err = s.rec.ArchiveNakon(ctx, tx, kanal, z.entitet, z.id, sp.sadrzaj, nakon)
	if err == nil {
		v.zapamtiStari(z.zapisKnjige, sp.stara)
	}
	return err
}

// trebaSpomenik zabilježi što biva sa zapisom z i javlja dobiva li vlastiti
// spomenik. Kad se spomenik nije dao složiti (err), ne bilježi ništa.
func (v *vlastitoKanala) trebaSpomenik(z zapisKnjige, sp vlastitiSpomenik, err error) bool {
	switch {
	case err != nil || sp.vracen:
		return false
	case len(sp.sadrzaj) == 0:
		v.vracaSe++
		return false
	}
	v.spomenici[z] = true
	return true
}

// vlastitiSpomenik je ono što spomenikZa kaže o zapisu koji je obrisao drugi
// čvor. Uz prazan sadržaj spomenik se ne piše. stara: verzija iz koje je
// sadržaj nema potpis. vracen: zapis je nakon tuđeg brisanja ovdje vraćen, pa
// ostaje živ. djelomicni: spomenik pokriva samo dio sadržaja napisanog ovdje,
// pa zapis na površini možda ostaje živ.
type vlastitiSpomenik struct {
	sadrzaj                   json.RawMessage
	stara, vracen, djelomicni bool
}

// spomenikZa vraća sadržaj vlastitog spomenika za zapis koji je obrisao
// drugi čvor (tudji je njegov spomenik), a prazno kad se spomenik ne piše.
// Sadržaj daje aplikacija (SpomenikZapisa) iz zadnje verzije koja je
// nastala ovdje (nastalaOvdje). Spomenik se ne piše kad:
//   - je ta verzija živa i iza tuđeg brisanja: zapis je ovdje vraćen, a
//     tuđe brisanje je zadnje samo među verzijama koje bi razmjena danas
//     primila, jer je sat pri vraćanju išao naprijed;
//   - nijedna verzija pod imenom ovog računala nije nastala ovdje;
//   - zapis nosi prava ili mrežu (PostaviStrogePotpise): takvi zapisi nisu
//     u kanalima koji se brišu;
//   - zapis je obrisao ili zadnji mijenjao noviji program: ovaj ga ne smije
//     prepisati ni tumačiti njegovo brisanje (poznatoBrisanje);
//   - aplikacija kaže da tuđe brisanje ne obuhvaća ono što je napisano ovdje.
func (s *Service) spomenikZa(ctx context.Context, tx *sql.Tx, tudji zapisVerzija, drugiKljuc bool) (sp vlastitiSpomenik, err error) {
	if s.strogiEntiteti[tudji.entitet] {
		return sp, nil
	}
	vlastite, err := s.rec.VlastiteZapisa(ctx, tx, tudji.entitet, tudji.id)
	if err != nil {
		return sp, err
	}
	i := slices.IndexFunc(vlastite, func(v ledger.Vlastita) bool { return s.nastalaOvdje(v, drugiKljuc) })
	if i < 0 {
		return sp, nil
	}
	nasa := vlastite[i].Version
	if sp.vracen = !nasa.Archived && nasa.VersionID > tudji.verzija; sp.vracen {
		return sp, nil
	}
	return s.spomenikIz(ctx, tx, tudji, nasa)
}

// spomenikIz je spomenik sa sadržajem iz zadnje verzije nastale ovdje (nasa)
func (s *Service) spomenikIz(ctx context.Context, tx *sql.Tx, tudji zapisVerzija, nasa ledger.Version) (sp vlastitiSpomenik, err error) {
	tudje, smije, err := s.poznatoBrisanje(ctx, tx, tudji)
	if err != nil || !smije {
		return sp, err
	}
	if sp.sadrzaj, err = s.prijavaBrisanja().spomenik(tudji.entitet)(ctx, tx, tudje, nasa); err != nil {
		return vlastitiSpomenik{}, fmt.Errorf("spomenik zapisa %.80q/%.80q: %w", tudji.entitet, tudji.id, err)
	}
	sp.stara = syncnet.Nepotpisana(nasa.Potpis, nasa.KljucAutora)
	sp.djelomicni = len(sp.sadrzaj) > 0 && !istiSadrzaj(sp.sadrzaj, nasa.Payload)
	return sp, nil
}

// poznatoBrisanje vraća tuđi spomenik i smije li ga ovaj program tumačiti i
// pisati iza njega: ne smije kad je zapis obrisao ili zadnji mijenjao noviji
// program
func (s *Service) poznatoBrisanje(ctx context.Context, tx *sql.Tx, tudji zapisVerzija) (ledger.Version, bool, error) {
	if err := s.rec.SmijePisati(ctx, tx, tudji.entitet, tudji.id); errors.Is(err, ledger.ErrNovijaShema) {
		return ledger.Version{}, false, nil
	} else if err != nil {
		return ledger.Version{}, false, err
	}
	tudje, err := s.rec.VerzijaU(ctx, tx, tudji.verzija)
	return tudje, err == nil && tudje.SchemaVersion <= ledger.ShemaEntiteta(tudji.entitet), err
}

// nastalaOvdje: verziju pod imenom ovog računala potpisao je njegov ključ,
// ili je bez potpisa i vremena primanja, razmjena bi je danas primila, a pod
// istim imenom nema članstva s drugim ključem (kao kod naknadnog potpisa,
// PotpisiVlastiteStare). Drugi
// uvjet nije potpun dokaz za verzije otprije 0.0.70, pa se po ovome ništa
// ne briše, nego se samo odlučuje piše li se spomenik.
func (s *Service) nastalaOvdje(v ledger.Vlastita, drugiKljuc bool) bool {
	if syncnet.Nepotpisana(v.Potpis, v.KljucAutora) {
		return v.BezPrimanja && !drugiKljuc && ledger.ProvjeriPrimljenu(v.Version, s.rec.Cvor(), ledger.Sada()) == nil
	}
	return v.KljucAutora == s.node.PublicKey() &&
		syncnet.ProvjeriPotpisVerzije(s.protokol(), PodaciVerzije(v.Version), v.Potpis, v.KljucAutora) == nil
}

// istiSadrzaj: dva sadržaja jednaka su u obliku koji ide žicom
func istiSadrzaj(a, b []byte) bool {
	x, errA := syncnet.SazetakSadrzaja(a)
	y, errB := syncnet.SazetakSadrzaja(b)
	return errA == nil && errB == nil && x == y
}

// zapisVerzija je zapis knjige s oznakom jedne njegove verzije
type zapisVerzija struct {
	zapisKnjige
	verzija string
}

// citajZapise pročita zapise upita; sVerzijom kaže da upit vraća i oznaku
// verzije
func citajZapise(ctx context.Context, tx *sql.Tx, upit string, args []any, sVerzijom bool) ([]zapisVerzija, error) {
	rows, err := tx.QueryContext(ctx, upit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []zapisVerzija
	for rows.Next() {
		var z zapisVerzija
		polja := []any{&z.entitet, &z.id}
		if sVerzijom {
			polja = append(polja, &z.verzija)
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
// pokretanje programa učini iz knjige, samo odmah. Zapis koji nema na što
// stati (ErrBezOslonca) nije greška: ni ponovno pokretanje ga ne bi vratilo.
// Zapis bez ijedne verzije koja se da pročitati preskoči, a ostale vrati.
func (s *Service) obnoviVlastite(ctx context.Context, zapisi []zapisKnjige) error {
	if len(zapisi) == 0 || s.onApplied == nil {
		return nil
	}
	verzije, err := s.zadnjeVerzije(ctx, zapisi)
	if err != nil {
		return fmt.Errorf(porukaObnove, err)
	}
	err = s.onApplied(ctx, verzije)
	if errors.Is(err, ErrBezOslonca) {
		log.Printf("brisanje kanala: zapis nastao ovdje ostaje samo u knjizi: %v", err)
		return nil
	}
	if err != nil {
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
func (s *Service) brisanjeSadrzaja(ctx context.Context, b *Brisanje, spomenici map[zapisKnjige]bool, obrisi bool) error {
	sp := s.spremisteSadrzaja()
	if sp == nil {
		return nil
	}
	pregled := sp.PregledKanala
	if obrisi {
		pregled = sp.ObrisiKanal
	}
	k, err := pregled(ctx, b.Kanal, s.trebaZapisuKojiOstaje(b.Kanal, spomenici))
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
// kad mu je zadnja vlastita verzija živa, osim kad ga brisanje kanala
// ostavi obrisanim vlastitim spomenikom (spomenici, vlastitoUKnjizi) ili
// ga je drugi čvor obrisao u drugom kanalu, koji se ne dira. Odgovor je
// isti prije i poslije brisanja, pa pregled i brisanje broje iste
// dokumente.
func (s *Service) trebaZapisuKojiOstaje(kanal string, spomenici map[zapisKnjige]bool) func(ctx context.Context, otisak, entitet, id string) (bool, error) {
	return func(ctx context.Context, otisak, entitet, id string) (treba bool, err error) {
		if spomenici[zapisKnjige{entitet, id}] {
			return false, nil
		}
		err = s.db.QueryRowContext(ctx, dokumentZapisaKojiOstaje, sql.Named("otisak", otisak), sql.Named("entitet", entitet),
			sql.Named("id", id), sql.Named("cvor", s.rec.Cvor()), sql.Named("kanal", kanal)).Scan(&treba)
		return treba, err
	}
}

// dokumentZapisaKojiOstaje: vlastita verzija spominje otisak, zadnja
// vlastita verzija je živa, a zadnja verzija koja ostaje nakon brisanja
// kanala nije tuđe brisanje; verzija s nečitljivim vremenom nije zadnja
// (ledger.UvjetVremena)
var dokumentZapisaKojiOstaje = `SELECT EXISTS (SELECT 1 FROM record_versions
	    WHERE entity = @entitet AND entity_id = @id AND +node_id = @cvor AND instr(payload, @otisak) > 0)
	AND COALESCE((SELECT archived = 0 FROM record_versions
	    WHERE entity = @entitet AND entity_id = @id AND +node_id = @cvor AND ` + ledger.UvjetVremena("created_at") + ` ORDER BY version_id DESC LIMIT 1), 0)
	AND NOT COALESCE((SELECT archived = 1 AND node_id <> @cvor FROM record_versions
	    WHERE entity = @entitet AND entity_id = @id AND (+node_id = @cvor OR +channel <> @kanal)
	    AND ` + ledger.UvjetVremena("created_at") + ` ORDER BY version_id DESC LIMIT 1), 0)`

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
