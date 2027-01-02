package sync

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Tuđa brisanja koja brisanje kanala ne nalazi kao zadnju verziju zapisa
// (ostaviObrisano), a s njima bi se ipak vratilo obrisano:
//
//   - Zapis napisan ovdje drugi je čvor obrisao, pa pod istom oznakom
//     napisao nov. Kad tuđe verzije odu, zadnja ostaje stara verzija odavde.
//   - Zapis je nakon tuđeg brisanja ponovno napisan ovdje. Ostaje živ, ali
//     zapis koji se slaže iz cijele povijesti (UvijekObnovi) bez tog brisanja
//     opet skupi sadržaj iz verzija prije njega.
//
// Brisanje se zato ponovi vlastitim spomenikom, strogo ispred tuđeg
// (ledger.ArchiveIzmedu): nikad nije noviji od onoga što je iza tuđeg
// brisanja napisano, ni ovdje ni na drugom računalu. Sadržaj mu je, kao i
// drugdje, samo ono što je napisano ovdje (spomenikZa).

// brisanjeKanalaU je ono što svi koraci pripreme knjige trebaju: kanal,
// parametri upita s granicama oznake i vremena, postoji li članstvo s drugim ključem pod ovim imenom i
// upisuje li se ili samo broji
type brisanjeKanalaU struct {
	kanal              string
	uGranicama         []any
	drugiKljuc, obrisi bool
}

// zapisa su parametri upita o jednom zapisu
func (k brisanjeKanalaU) zapisa(z zapisKnjige, jos ...any) []any {
	return append(append(slices.Clone(k.uGranicama), sql.Named("entitet", z.entitet), sql.Named("id", z.id)), jos...)
}

// ranijaTudjaBrisanja su tuđi spomenici u kanalu iza kojih stoji novija verzija istog
// zapisa, a zapis ima i verziju pod imenom ovog računala. Granice oznake i
// vremena iste su kao u tudjiSpomeniciVlastitih.
var ranijaTudjaBrisanja = `SELECT z.entity, z.entity_id, z.version_id FROM record_versions z
	WHERE z.channel = @kanal AND z.archived = 1 AND z.node_id <> @cvor
	  AND z.version_id GLOB @oblik AND z.version_id <= @najvisa AND ` + ledger.UvjetVremena("z.created_at") + `
	  AND EXISTS (SELECT 1 FROM record_versions o WHERE o.entity = z.entity AND o.entity_id = z.entity_id
	              AND +o.node_id = @cvor)
	  AND EXISTS (SELECT 1 FROM record_versions n WHERE n.entity = z.entity AND n.entity_id = z.entity_id
	              AND n.version_id > z.version_id AND n.version_id GLOB @oblik AND n.version_id <= @najvisa
	              AND ` + ledger.UvjetVremena("n.created_at") + `)
	ORDER BY z.entity, z.entity_id, z.version_id`

// zadnjaIspredBrisanja je zadnja verzija koja ostaje nakon brisanja kanala, a
// stoji ispred tuđeg brisanja @brisanje
var zadnjaIspredBrisanja = upitKojaOstaje(` AND version_id < @brisanje`)

// ponoviRanija ponovi vlastitim spomenicima tuđa brisanja koja nisu zadnja
// verzija zapisa. tudji su zapisi kojima je tuđe brisanje zadnje; njih je već
// riješio ostaviObrisano.
func (s *Service) ponoviRanija(ctx context.Context, tx *sql.Tx, v *vlastitoKanala, tudji []zapisVerzija, k brisanjeKanalaU) error {
	spomenici, err := citajZapise(ctx, tx, ranijaTudjaBrisanja, k.uGranicama, true)
	if err != nil {
		return err
	}
	r := ranijaBrisanja{rijeseni: map[zapisKnjige]bool{}, iza: map[string]bool{}, vracaSe: map[zapisKnjige]bool{}}
	for _, z := range tudji {
		r.rijeseni[z.zapisKnjige] = true
	}
	for _, z := range spomenici {
		if r.rijeseni[z.zapisKnjige] {
			continue
		}
		if err := s.ponoviRanije(ctx, tx, v, &r, z, k); err != nil {
			return err
		}
	}
	r.zabiljeziNeponovljene(v)
	return nil
}

// ranijaBrisanja pamti što je ponoviRanija već riješila: zapise kojima je
// zadnje tuđe brisanje, verzije iza kojih vlastiti spomenik već stoji (pri
// pregledu ga u knjizi nema) i zapise koji se zbog izostalog spomenika vraćaju
type ranijaBrisanja struct {
	rijeseni, vracaSe map[zapisKnjige]bool
	iza               map[string]bool
}

// zabiljeziNeponovljene bilježi zapise koji se vraćaju jer nijedno njihovo
// brisanje nije ponovljeno vlastitim spomenikom.
func (r *ranijaBrisanja) zabiljeziNeponovljene(v *vlastitoKanala) {
	for z := range r.vracaSe {
		if !v.spomenici[z] {
			v.vracaSe++
		}
	}
}

// ponoviRanije ponovi jedno tuđe brisanje (z) iza kojeg je zapis ponovno
// napisan, ako bi se bez njega nešto vratilo
func (s *Service) ponoviRanije(ctx context.Context, tx *sql.Tx, v *vlastitoKanala, r *ranijaBrisanja, z zapisVerzija, k brisanjeKanalaU) error {
	nakon, obrisana, err := kojaOstaje(ctx, tx, zadnjaIspredBrisanja, z.zapisKnjige, k.zapisa(z.zapisKnjige, sql.Named("brisanje", z.verzija)))
	zadnja, _, errZadnje := kojaOstaje(ctx, tx, zadnjaKojaOstaje, z.zapisKnjige, k.zapisa(z.zapisKnjige))
	if err = errors.Join(err, errZadnje); err != nil || nakon == "" || obrisana || r.iza[nakon] {
		return err
	}
	ozivio := zadnja == nakon
	sp, err := s.spomenikRanijeg(ctx, tx, z, k.drugiKljuc, ozivio)
	if pisi := r.trebaSpomenik(v, z.zapisKnjige, sp, ozivio, err); !pisi {
		return err
	}
	r.iza[nakon] = true
	return s.upisiIspred(ctx, tx, v, z, sp, nakon, k)
}

// trebaSpomenik zabilježi što biva sa zapisom z i javlja dobiva li vlastiti
// spomenik. ozivio: bez njega bi zapis opet bio živ.
func (r *ranijaBrisanja) trebaSpomenik(v *vlastitoKanala, z zapisKnjige, sp vlastitiSpomenik, ozivio bool, err error) bool {
	switch {
	case err != nil || sp.vracen:
		return false
	case len(sp.sadrzaj) == 0:
		if ozivio {
			r.vracaSe[z] = true
		}
		return false
	case ozivio:
		v.spomenici[z] = true
		if !sp.djelomicni {
			v.nestaju[z.entitet]++
		}
	default:
		v.drugih++
	}
	return true
}

// upisiIspred upiše vlastiti spomenik između verzije nakon i tuđeg brisanja z,
// a pri pregledu ništa
func (s *Service) upisiIspred(ctx context.Context, tx *sql.Tx, v *vlastitoKanala, z zapisVerzija, sp vlastitiSpomenik, nakon string, k brisanjeKanalaU) error {
	if !k.obrisi {
		return nil
	}
	_, err := s.rec.ArchiveIzmedu(ctx, tx, k.kanal, z.entitet, z.id, sp.sadrzaj, nakon, z.verzija)
	if err == nil {
		v.zapamtiStari(z.zapisKnjige, sp.stara)
	}
	return err
}

// spomenikRanijeg je sadržaj vlastitog spomenika za brisanje iza kojeg je
// zapis ponovno napisan: ozivio kad bi bez njega zapis opet bio živ
func (s *Service) spomenikRanijeg(ctx context.Context, tx *sql.Tx, tudji zapisVerzija, drugiKljuc, ozivio bool) (vlastitiSpomenik, error) {
	if ozivio {
		return s.spomenikZa(ctx, tx, tudji, drugiKljuc)
	}
	return s.spomenikPrijasnjeg(ctx, tx, tudji, drugiKljuc)
}

// spomenikPrijasnjeg je sadržaj vlastitog spomenika za ono što je ovdje
// napisano prije tuđeg brisanja, kad je zapis poslije opet napisan i ostaje
// živ. Treba samo entitetu koji se slaže iz cijele povijesti (UvijekObnovi).
func (s *Service) spomenikPrijasnjeg(ctx context.Context, tx *sql.Tx, tudji zapisVerzija, drugiKljuc bool) (sp vlastitiSpomenik, err error) {
	if s.strogiEntiteti[tudji.entitet] || !slices.Contains(s.prijavaBrisanja().UvijekObnovi, tudji.entitet) {
		return sp, nil
	}
	vlastite, err := s.rec.VlastiteZapisa(ctx, tx, tudji.entitet, tudji.id)
	if err != nil {
		return sp, err
	}
	i := slices.IndexFunc(vlastite, func(v ledger.Vlastita) bool {
		return v.VersionID < tudji.verzija && s.nastalaOvdje(v, drugiKljuc)
	})
	if i < 0 {
		return sp, nil
	}
	return s.spomenikIz(ctx, tx, tudji, vlastite[i].Version)
}

// kojaOstaje je oznaka verzije koju nađe upit (upitKojaOstaje) i je li ona
// brisanje; prazna kad takve nema
func kojaOstaje(ctx context.Context, tx *sql.Tx, upit string, z zapisKnjige, args []any) (oznaka string, obrisana bool, err error) {
	err = tx.QueryRowContext(ctx, upit, args...).Scan(&oznaka, &obrisana)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("zadnja verzija zapisa %.80q/%.80q koja ostaje: %w", z.entitet, z.id, err)
	}
	return oznaka, obrisana, nil
}
