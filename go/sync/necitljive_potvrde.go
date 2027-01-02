package sync

// Potvrde (članstvo, ovlast, opoziv) koje se ne daju pročitati.
//
// Članstvo i ovlast koji se ne daju pročitati nikad ne vrijede, a ne smetaju
// ostalima: preskoče se, jednom zapišu u dnevnik i vide na ploči i na popisu
// članova. Verziju iz knjige može poslati svaki član, i za računalo koje ne
// postoji, pa se vidi najdulje trajanjeObavijesti. Greška same baze nije takav
// zapis i ostaje greška.
//
// Opoziv je obrnut, jer nečitljiv ne smije tiho značiti „nije opozvan”:
//   - redak tablice opoziva upisalo je ovo računalo, i to samo za opoziv koji
//     vrijedi sam za sebe. Kad se ne da pročitati, potvrde tog ključa ovdje
//     ne vrijede (redoviOpoziva);
//   - sadržaj verzije u knjizi može poslati svaki član, pa nečitljiv ne
//     opoziva ništa: inače bi jedan član mogao isključiti drugoga. Ploča
//     zato kaže na koga se odnosi, dok ga netko ne opozove ili mu računalo s
//     ključem mreže ne obnovi članstvo, a s njim i ovlast (upitna).

import (
	"context"
	"encoding/json"
	"log"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// skener je redak upita
type skener interface{ Scan(...any) error }

// tablicaPotvrda je tablica potvrda vrste T: kako se čita i čiji je redak
type tablicaPotvrda[T any] struct {
	entitet, upit string
	procitaj      func(skener) (T, error)
	racunalo      func(T) string
}

var (
	tablicaClanstava = tablicaPotvrda[syncnet.Membership]{EntityMemberships, `SELECT ` + stupciClanstva + ` FROM memberships `,
		scanMembership, func(m syncnet.Membership) string { return m.DeviceID }}
	tablicaOvlasti = tablicaPotvrda[syncnet.Ovlast]{EntityOvlasti, `SELECT ` + stupciOvlasti + ` FROM ovlasti `,
		scanOvlast, func(o syncnet.Ovlast) string { return o.DeviceID }}
	tablicaOpoziva = tablicaPotvrda[Opoziv]{EntityOpozivi, `SELECT ` + stupciOpoziva + ` FROM opozivi `,
		scanOpoziv, func(op Opoziv) string { return op.NodeID }}
)

// redovi su redovi tablice za uvjet. Redak koji se ne da pročitati ide u
// necitljivi, s onim što je iz njega pročitano, i jednom u dnevnik. Uz grešku
// baze nema ni jednih ni drugih.
func (t tablicaPotvrda[T]) redovi(ctx context.Context, s *Service, q Upitnik, uvjet string, args ...any) (citljivi, necitljivi []T, err error) {
	rows, err := q.QueryContext(ctx, t.upit+uvjet, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var greske []error
	for rows.Next() {
		if x, err := t.procitaj(rows); err != nil {
			necitljivi, greske = append(necitljivi, x), append(greske, err)
		} else {
			citljivi = append(citljivi, x)
		}
	}
	// prekid baze usred čitanja vidi se tek ovdje, i kad je oborio redak
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	for i, x := range necitljivi {
		s.javiPreskocen(t.entitet, t.racunalo(x), greske[i])
	}
	return citljivi, necitljivi, nil
}

// javiPreskocen jednom zapiše u dnevnik da je zapis preskočen
func (s *Service) javiPreskocen(entitet, oznaka string, err error) {
	if _, bilo := s.javljeniNecitljivi.LoadOrStore(entitet+"\x00"+oznaka, true); !bilo {
		log.Printf("razmjena: %s, zapis %.80q se ne da pročitati i preskače se: %v", entitet, oznaka, err)
	}
}

// procitanaVerzija je verzija potvrde iz knjige; greska je zašto joj se
// sadržaj ne da pročitati
type procitanaVerzija struct {
	oznaka, verzija string
	arhivirana      bool
	greska          error
}

// nastala je kad je verzija nastala, po njezinoj oznaci; bez ispravne oznake
// nula
func (v procitanaVerzija) nastala() time.Time {
	kad, _ := ledger.VrijemeOznake(v.verzija)
	return kad
}

// necitljiveVerzije su verzije potvrda vrste T u knjizi kojima se sadržaj ne
// da pročitati, redom nastanka, i po oznaci zapisa njegova zadnja verzija.
// Verzije s vremenom koje se ne da pročitati broji necitljivo_vrijeme.go.
func necitljiveVerzije[T any](ctx context.Context, s *Service, entitet string) ([]procitanaVerzija, map[string]procitanaVerzija, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT entity_id, version_id, archived, payload FROM record_versions WHERE entity = ? AND `+
		ledger.UvjetVremena("created_at")+` ORDER BY version_id`, entitet)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var necitljive []procitanaVerzija
	zadnje := map[string]procitanaVerzija{}
	for rows.Next() {
		var v procitanaVerzija
		var sadrzaj string
		if err := rows.Scan(&v.oznaka, &v.verzija, &v.arhivirana, &sadrzaj); err != nil {
			return nil, nil, err
		}
		if v.greska = json.Unmarshal([]byte(sadrzaj), new(T)); v.greska != nil {
			necitljive = append(necitljive, v)
			s.javiPreskocen(entitet, v.verzija, v.greska)
		}
		zadnje[v.oznaka] = v
	}
	return necitljive, zadnje, rows.Err()
}

// zadnjaNecitljiva su oznake zapisa vrste T kojima se zadnja verzija u
// knjizi ne da pročitati, a nije brisanje ni starija od trajanjeObavijesti
func zadnjaNecitljiva[T any](ctx context.Context, s *Service, entitet string) ([]string, error) {
	_, zadnje, err := necitljiveVerzije[T](ctx, s, entitet)
	od := time.Now().Add(-trajanjeObavijesti)
	maps.DeleteFunc(zadnje, func(_ string, v procitanaVerzija) bool {
		return v.greska == nil || v.arhivirana || v.nastala().Before(od)
	})
	return slices.Sorted(maps.Keys(zadnje)), err
}

// necitljivaClanstva su članstva koja se ne daju pročitati: redovi tablice,
// s onim što je iz njih pročitano, i zadnje verzije iz knjige, od kojih se
// zna samo ime računala
func (s *Service) necitljivaClanstva(ctx context.Context) (uTablici, uKnjizi []syncnet.Membership, err error) {
	_, uTablici, err = tablicaClanstava.redovi(ctx, s, s.db, `ORDER BY node_id`)
	if err != nil {
		return nil, nil, err
	}
	oznake, err := zadnjaNecitljiva[syncnet.Membership](ctx, s, EntityMemberships)
	for _, id := range oznake {
		uKnjizi = append(uKnjizi, syncnet.Membership{DeviceID: id})
	}
	return uTablici, uKnjizi, err
}

// clanstvaKojihNemaNaPopisu su nečitljiva članstva računala kojih nema među
// zadanima, svako računalo jednom
func (s *Service) clanstvaKojihNemaNaPopisu(ctx context.Context, clanstva []syncnet.Membership) ([]syncnet.Membership, error) {
	uTablici, uKnjizi, err := s.necitljivaClanstva(ctx)
	ima := map[string]bool{}
	for _, m := range clanstva {
		ima[m.DeviceID] = true
	}
	return slices.DeleteFunc(append(uTablici, uKnjizi...), func(m syncnet.Membership) bool {
		bilo := ima[m.DeviceID]
		ima[m.DeviceID] = true
		return bilo
	}), err
}

// najviseImena je koliko imena nosi jedno upozorenje o nečitljivim
// potvrdama: zapise i njihove oznake šalje svaki član
const najviseImena = 5

// upozorenjeImena je upozorenje vrste s najviše najviseImena imena i
// ukupnim brojem; nil kad imena nema
func (s *Service) upozorenjeImena(ctx context.Context, vrsta VrstaUpozorenja, oznake []string) []Upozorenje {
	slices.Sort(oznake)
	oznake = slices.Compact(oznake)
	if len(oznake) == 0 {
		return nil
	}
	u := Upozorenje{Vrsta: vrsta, Broj: len(oznake)}
	for _, id := range oznake[:min(len(oznake), najviseImena)] {
		u.Imena = append(u.Imena, s.imeRacunala(ctx, id))
	}
	return []Upozorenje{u}
}

// upozorenjaNecitljivih su upozorenja ploče o potvrdama koje se ne daju
// pročitati. Grešku baze javlja upozorenjeClanstavaNecitljivih.
func (s *Service) upozorenjaNecitljivih(ctx context.Context) []Upozorenje {
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return nil
	}
	ovlasti, err := s.vazeceOvlasti(ctx, func(syncnet.Ovlast) bool { return true })
	if err != nil {
		return nil
	}
	redovi, izKnjige := s.bezCitljivogClanstva(ctx, p)
	redoviOvlasti, ovlastiIzKnjige := s.bezCitljiveOvlasti(ctx, ovlasti)
	out := s.upozorenjeImena(ctx, UpozorenjeRedakNecitljiv, append(redovi, redoviOvlasti...))
	out = append(out, s.upozorenjeImena(ctx, UpozorenjePotvrdaNecitljiva, append(izKnjige, ovlastiIzKnjige...))...)
	out = append(out, s.upozorenjeImena(ctx, UpozorenjeOpozivNeVrijedi, s.opoziviKojiNeVrijede(ctx, p, ovlasti))...)
	return append(out, s.upozorenjeImena(ctx, UpozorenjeOpozivZatvara, s.opoziviKojiZatvaraju(ctx))...)
}

// bezCitljivogClanstva su računala s nečitljivim retkom članstva u tablici
// (redovi), i ona bez valjanog članstva kojima se zadnja verzija u knjizi ne da
// pročitati (izKnjige)
func (s *Service) bezCitljivogClanstva(ctx context.Context, p *poznataClanstva) (redovi, izKnjige []string) {
	uTablici, uKnjizi, _ := s.necitljivaClanstva(ctx) // grešku baze javlja popis članova
	for _, m := range uTablici {
		redovi = append(redovi, m.DeviceID)
	}
	for _, m := range uKnjizi {
		if p.izabrano(ctx, m.DeviceID) == nil {
			izKnjige = append(izKnjige, m.DeviceID)
		}
	}
	return redovi, izKnjige
}

// bezCitljiveOvlasti je isto za ovlasti za primanje; vazece su sve koje
// vrijede
func (s *Service) bezCitljiveOvlasti(ctx context.Context, vazece []syncnet.Ovlast) (redovi, izKnjige []string) {
	_, uTablici, _ := tablicaOvlasti.redovi(ctx, s, s.db, `ORDER BY node_id`) // kao gore
	for _, o := range uTablici {
		redovi = append(redovi, o.DeviceID)
	}
	if uKnjizi, err := zadnjaNecitljiva[syncnet.Ovlast](ctx, s, EntityOvlasti); err == nil {
		izKnjige = slices.DeleteFunc(uKnjizi, func(id string) bool {
			return slices.ContainsFunc(vazece, func(o syncnet.Ovlast) bool { return o.DeviceID == id })
		})
	}
	return redovi, izKnjige
}

// opoziviKojiNeVrijede su računala na koja se odnosi nečitljiv opoziv iz
// knjige: potvrda tog ključa, izdana prije te verzije, još vrijedi. Vrsta i
// ključ se znaju iz oznake zapisa (rasponOznaka).
func (s *Service) opoziviKojiNeVrijede(ctx context.Context, p *poznataClanstva, ovlasti []syncnet.Ovlast) (out []string) {
	necitljivi, _, _ := necitljiveVerzije[Opoziv](ctx, s, EntityOpozivi) // kao gore
	for _, v := range necitljivi {
		kad := v.nastala() // bez ispravne oznake nema ranije potvrde
		vrsta, kljuc := v.opozivZa()
		if vrsta == OpozivOvlasti {
			out = append(out, ovlastiKljuca(ovlasti, kljuc, kad)...)
			continue
		}
		out = append(out, p.valjanaKljuca(ctx, kljuc, kad)...)
	}
	return out
}

// opozivZa su vrsta i ključ računala iz oznake verzije opoziva
func (v procitanaVerzija) opozivZa() (vrsta, kljuc string) {
	vrsta, ostalo, _ := strings.Cut(v.oznaka, ":")
	kljuc, _, _ = strings.Cut(ostalo, ":")
	return vrsta, kljuc
}

// upitna: na potvrdu te vrste i ključa, izdanu računalu id u trenutku izdano,
// odnosi se kasniji nečitljiv opoziv, ili joj se redak tablice ne da pročitati.
// Takvu potvrdu gumb Obnovi zamijeni novom i kad joj rok ne bi produljio.
func (s *Service) upitna(ctx context.Context, vrsta, id, kljuc string, izdano time.Time) bool {
	opozivi, _, _ := necitljiveVerzije[Opoziv](ctx, s, EntityOpozivi) // kao gore
	return s.redakNecitljiv(ctx, vrsta, id) || slices.ContainsFunc(opozivi, func(v procitanaVerzija) bool {
		cega, cijeg := v.opozivZa()
		return cega == vrsta && cijeg == kljuc && izdano.Before(v.nastala())
	})
}

// redakNecitljiv: redak tablice te vrste potvrde za računalo id ne da se
// pročitati
func (s *Service) redakNecitljiv(ctx context.Context, vrsta, id string) bool {
	if vrsta == OpozivOvlasti {
		_, losi, _ := tablicaOvlasti.redovi(ctx, s, s.db, `WHERE node_id = ?`, id) // kao gore
		return len(losi) > 0
	}
	_, losi, _ := tablicaClanstava.redovi(ctx, s, s.db, `WHERE node_id = ?`, id) // kao gore
	return len(losi) > 0
}

// ovlastiKljuca je računalo kojem je zadnja ovlast tog ključa izdana prije kad;
// kad je dobilo noviju, opoziv se na nju ne odnosi
func ovlastiKljuca(ovlasti []syncnet.Ovlast, kljuc string, kad time.Time) []string {
	if o := zadnjaOvlast(ovlasti, kljuc); o != nil && o.IssuedAt.Before(kad) {
		return []string{o.DeviceID}
	}
	return nil
}

// valjanaKljuca su računala kojima zadnje valjano članstvo ima taj ključ, a
// izdano je prije kad
func (p *poznataClanstva) valjanaKljuca(ctx context.Context, kljuc string, kad time.Time) (out []string) {
	for _, m := range p.sva {
		if m.DeviceKey != kljuc {
			continue
		}
		if z := p.izabrano(ctx, m.DeviceID); z != nil && z.DeviceKey == kljuc && z.IssuedAt.Before(kad) {
			out = append(out, m.DeviceID)
		}
	}
	return out
}

// opoziviKojiZatvaraju su računala kojima redak opoziva u bazi ovog računala
// nije čitljiv, pa im ovdje ne vrijedi nijedna potvrda tog ključa
func (s *Service) opoziviKojiZatvaraju(ctx context.Context) (out []string) {
	_, necitljivi, _ := tablicaOpoziva.redovi(ctx, s, s.db, `ORDER BY id`) // kao gore
	for _, op := range necitljivi {
		if _, err := s.opoziviKljuca(ctx, op.Vrsta, op.PublicKey); err != nil {
			out = append(out, op.NodeID)
		}
	}
	return out
}
