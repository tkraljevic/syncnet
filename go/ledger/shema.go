package ledger

// Čvorovi ne rade uvijek na istoj verziji programa: jedan se nadograđuje
// slikom, drugi binarkom, treći kad stigne. Knjiga zato mora
// podnijeti zapis koji je napisao noviji program, a da ga stariji ne pokvari.
//
// Tri pravila:
//
//  1. Nepoznata polja se čuvaju. Čvor mijenja zapis tako da zapiše cijelu
//     strukturu kakvu poznaje; polja koja je dodao noviji program prepisuju se
//     iz prethodne verzije, inače bi stariji čvor svakom izmjenom tiho brisao
//     tuđa nova polja (najnovija verzija pobjeđuje). Poznata polja odlučuje
//     tip u programu, ne ono što je u tijelu: polje s omitempty koje je
//     korisnik ispraznio ne smije oživjeti iz stare verzije.
//  2. Shema je po entitetu. Verzija nosi shemu svog entiteta; podiže se samo
//     kad stariji program zapis više ne smije uređivati (promjena značenja
//     polja), ne za svako novo polje, jer nova polja čuva pravilo 1. Zapis
//     novije sheme stariji čvor sprema, prenosi i prikazuje, ali ga ne uređuje.
//  3. Što čvor ne razumije, javlja: zapise novije sheme i entitete kojih nema
//     u programu, da se zna da treba nadogradnja.

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"sort"
	"strings"
	"sync"
)

var (
	shemeMu      sync.RWMutex
	sheme        = map[string]int{}             // entitet → shema; bez upisa SchemaVersion
	bezPrijenosa = map[string]bool{}            // entiteti kojima se polja ne prenose
	umirovljena  = map[string]map[string]bool{} // entitet → polja koja je program namjerno ukinuo
	poznatiEnt   = map[string]bool{}            // entiteti koje program zna; prazno znači sve
	vremena      = map[string]VrijemeZapisa{}   // entiteti koji u sadržaju nose svoje vrijeme
	prethodne    = map[string]Prethodna{}       // entiteti kojima nova verzija ne nastavlja uvijek zadnju
	nestali      = map[string]Nestao{}          // entiteti s vlastitim pravilom za nestao ispravak
)

// PostaviShemu zadaje shemu entiteta. Podiže se samo kad stariji program
// zapis ne smije uređivati; za novo polje ne treba.
func PostaviShemu(entity string, shema int) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	sheme[entity] = shema
}

// ShemaEntiteta je shema s kojom ovaj program piše i razumije entitet
func ShemaEntiteta(entity string) int {
	shemeMu.RLock()
	defer shemeMu.RUnlock()
	return shemaZa(entity)
}

// shemaZa je ShemaEntiteta za onoga tko već drži shemeMu: drugo RLock iste
// gorutine zastane čim neki upis čeka bravu
func shemaZa(entity string) int {
	if n, ok := sheme[entity]; ok {
		return n
	}
	return SchemaVersion
}

// BezPrijenosaPolja isključuje entitete kojima se nepoznata polja ne
// prepisuju iz prethodne verzije: potpisane zapise (potpis pokriva ono što je
// potpisano sada, a ne staro polje) i neprozirne pakete.
func BezPrijenosaPolja(entities ...string) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	for _, e := range entities {
		bezPrijenosa[e] = true
	}
}

// UmiroviPolja navodi polja koja je program namjerno ukinuo: ona se više ne
// prepisuju iz starih verzija, inače bi zauvijek putovala kao nepoznata.
func UmiroviPolja(entity string, polja ...string) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	if umirovljena[entity] == nil {
		umirovljena[entity] = map[string]bool{}
	}
	for _, p := range polja {
		umirovljena[entity][p] = true
	}
}

// PoznatiEntiteti zadaje entitete koje program zna obraditi. Verzija
// entiteta izvan popisa sprema se i prenosi, ali se javlja kao nepoznata.
// Bez popisa (testovi) svi su poznati.
func PoznatiEntiteti(entities ...string) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	for _, e := range entities {
		poznatiEnt[e] = true
	}
}

// Katalog je ono što ovaj program razumije: za svaki entitet s popisa
// poznatih najviša shema koju zna. Zapis entiteta izvan kataloga program ne
// poznaje, a zapis više sheme ne smije uređivati. Bez popisa poznatih
// (testovi) poznati su svi, a ne mogu se nabrojati, pa je katalog nil.
func Katalog() map[string]int {
	shemeMu.RLock()
	defer shemeMu.RUnlock()
	if len(poznatiEnt) == 0 {
		return nil
	}
	out := make(map[string]int, len(poznatiEnt))
	for e := range poznatiEnt {
		out[e] = shemaZa(e)
	}
	return out
}

func poznatEntitet(entity string) bool {
	shemeMu.RLock()
	defer shemeMu.RUnlock()
	return len(poznatiEnt) == 0 || poznatiEnt[entity]
}

// NovijaShemaError: zapis je zadnji izmijenio noviji program, a ovaj ga ne
// smije prepisati dok se ne nadogradi
type NovijaShemaError struct {
	Entity, EntityID string
	Shema, Lokalna   int
	// Program je ime aplikacije koju treba nadograditi (Recorder.ImeAplikacije)
	Program string
}

func (e *NovijaShemaError) Error() string {
	program := e.Program
	if program == "" {
		program = "program"
	}
	return fmt.Sprintf("zapis %s/%s izmijenio je noviji program (shema %d, ovaj program zna %d) — nadogradi %s prije uređivanja",
		e.Entity, e.EntityID, e.Shema, e.Lokalna, program)
}

// Is omogućuje errors.Is(err, ErrNovijaShema)
func (e *NovijaShemaError) Is(target error) bool { return target == ErrNovijaShema }

// ErrNovijaShema je zajednička oznaka za NovijaShemaError
var ErrNovijaShema = &NovijaShemaError{}

// spojiNepoznata vraća tijelo nove verzije dopunjeno poljima prethodne
// verzije koja program ne poznaje. Kad nema što dopuniti, vraća tijelo kako je.
// Ime koje se od poznatog razlikuje samo veličinom slova nije nepoznato:
// JSON se čita bez obzira na nju, pa bi se uz novu vrijednost prenijela i
// stara vrijednost istog polja.
func spojiNepoznata(entity string, prethodna, tijelo []byte, payload any) []byte {
	if len(prethodna) == 0 {
		return tijelo
	}
	shemeMu.RLock()
	iskljucen := bezPrijenosa[entity]
	ukinuta := umirovljena[entity]
	shemeMu.RUnlock()
	if iskljucen {
		return tijelo
	}
	poznata, ok := poznataPolja(reflect.TypeOf(payload))
	if !ok {
		// mapa ili nešto što nije struktura: sva polja su poznata
		return tijelo
	}
	var stara, nova map[string]json.RawMessage
	if json.Unmarshal(prethodna, &stara) != nil || json.Unmarshal(tijelo, &nova) != nil || nova == nil {
		return tijelo
	}
	nase := maps.Clone(nova) // bez prenesenih: dva prenesena smiju se razlikovati samo veličinom slova
	dopunjeno := false
	for k, v := range stara {
		if imaIme(nase, k) || imaIme(poznata, k) || imaIme(ukinuta, k) {
			continue
		}
		nova[k] = v
		dopunjeno = true
	}
	if !dopunjeno {
		return tijelo
	}
	b, err := json.Marshal(nova)
	if err != nil {
		return tijelo
	}
	return b
}

// imaIme javlja ima li mapa polje tog imena, bez obzira na veličinu slova,
// kako ga traži i encoding/json
func imaIme[V any](polja map[string]V, ime string) bool {
	if _, ima := polja[ime]; ima {
		return true
	}
	for p := range polja {
		if strings.EqualFold(p, ime) {
			return true
		}
	}
	return false
}

var poljaPoTipu sync.Map // reflect.Type → map[string]bool

// poznataPolja su JSON imena polja koja tip zapisuje, s ugrađenim
// strukturama kao što ih slaže encoding/json. ok je false kad tip nije
// struktura (mapa, popis), pa se ne zna što je poznato.
func poznataPolja(t reflect.Type) (map[string]bool, bool) {
	if t == nil {
		return nil, false
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil, false
	}
	if v, ok := poljaPoTipu.Load(t); ok {
		return v.(map[string]bool), true
	}
	out := map[string]bool{}
	skupiPolja(t, out, map[reflect.Type]bool{})
	poljaPoTipu.Store(t, out)
	return out, true
}

func skupiPolja(t reflect.Type, out map[string]bool, vidjeno map[reflect.Type]bool) {
	if vidjeno[t] {
		return
	}
	vidjeno[t] = true
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		ime, _, _ := strings.Cut(tag, ",")
		if tag == "-" {
			continue
		}
		if f.Anonymous && ime == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				skupiPolja(ft, out, vidjeno)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if ime == "" {
			ime = f.Name
		}
		out[ime] = true
	}
}

// Novost je ono što je stiglo, a ovaj program ne razumije do kraja
type Novost struct {
	Entity   string
	Shema    int  // najveća shema koja je stigla
	Lokalna  int  // shema koju ovaj program zna
	Nepoznat bool // entitet kojeg program uopće nema
	Verzija  int  // koliko takvih verzija, otkad je čvor pokrenut ili od početka
}

func (n Novost) String() string {
	if n.Nepoznat {
		return fmt.Sprintf("%s: entitet koji ovaj program ne poznaje (%d verzija)", n.Entity, n.Verzija)
	}
	return fmt.Sprintf("%s: zapisi sheme %d, ovaj program zna %d (%d verzija)", n.Entity, n.Shema, n.Lokalna, n.Verzija)
}

type novosti struct {
	mu   sync.Mutex
	po   map[string]*Novost
	javi func(Novost) // prvi put kad se pojavi, za dnevnik
}

// OstaliEntiteti je ime pod kojim se broje nepoznati entiteti čije ime nije
// ime entiteta (ispravnoImeEntiteta) i nepoznati iznad najviseNovosti; samo
// ime nije ime entiteta, pa se ne poklopi s pravim
const OstaliEntiteti = "(ostali)"

// najviseNovosti je koliko se nepoznatih entiteta pamti zasebno; poznati
// novije sheme pamte se uvijek, njih ima koliko ih program zna
const najviseNovosti = 256

// ispravnoImeEntiteta: ime entiteta je od 1 do 64 mala slova, znamenke, _
// ili -, kao imena tablica (dnevna_izvjesca, karta-dio)
func ispravnoImeEntiteta(e string) bool {
	if e == "" || len(e) > 64 {
		return false
	}
	for _, c := range e {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789_-", c) {
			return false
		}
	}
	return true
}

// kljuc je ime pod kojim se novost pamti: nepoznat entitet neispravnog
// imena ili iznad ograde ide pod OstaliEntiteti. Zove se pod n.mu.
func (n *novosti) kljuc(entity string, nepoznat bool) string {
	if !nepoznat {
		return entity
	}
	if _, ima := n.po[entity]; ima || ispravnoImeEntiteta(entity) && len(n.po) < najviseNovosti {
		return entity
	}
	return OstaliEntiteti
}

func (n *novosti) zabiljezi(entity string, shema, koliko int) {
	lokalna := ShemaEntiteta(entity)
	nepoznat := !poznatEntitet(entity)
	if shema <= lokalna && !nepoznat {
		return
	}
	n.mu.Lock()
	if n.po == nil {
		n.po = map[string]*Novost{}
	}
	entity = n.kljuc(entity, nepoznat)
	x, bilo := n.po[entity]
	if !bilo {
		x = &Novost{Entity: entity, Lokalna: lokalna, Nepoznat: nepoznat}
		n.po[entity] = x
	}
	if shema > x.Shema {
		x.Shema = shema
	}
	x.Verzija += koliko
	kopija := *x
	javi := n.javi
	n.mu.Unlock()
	if !bilo && javi != nil {
		javi(kopija)
	}
}

// NaNovost postavlja što se radi kad prvi put stigne nešto što program ne
// razumije (npr. zapis u dnevnik)
func (r *Recorder) NaNovost(f func(Novost)) {
	r.nov.mu.Lock()
	r.nov.javi = f
	r.nov.mu.Unlock()
}

// Novosti vraća zapise novije sheme i nepoznate entitete u knjizi
func (r *Recorder) Novosti() []Novost {
	r.nov.mu.Lock()
	defer r.nov.mu.Unlock()
	out := make([]Novost, 0, len(r.nov.po))
	for _, x := range r.nov.po {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entity < out[j].Entity })
	return out
}

// Upiti za CekaNadogradnju broje zapise (entity_id), ne verzije. Uvjet
// schema_version > 1 stoji doslovno: SQLite djelomični indeks
// idx_versions_shema uzima samo kad uvjet upita doslovno slijedi iz uvjeta
// indeksa. Kandidate poznatog entiteta daje taj indeks, a zadnju verziju
// svakoga idx_versions_entity. Verzije s nečitljivim vremenom ne broje se
// (UvjetVremena).
var (
	zapisaNepoznatog  = `SELECT COUNT(DISTINCT entity_id) FROM record_versions WHERE entity = ? AND NOT ` + izvanGodina
	zapisaNovijeSheme = `SELECT COUNT(*) FROM (SELECT DISTINCT entity_id FROM record_versions
		WHERE entity = ?1 AND schema_version > 1 AND schema_version > ?2) k
		WHERE (SELECT g.schema_version > ?2 AND g.archived = 0 FROM record_versions g
			WHERE g.entity = ?1 AND g.entity_id = k.entity_id AND ` + UvjetVremena("g.created_at") + ` ORDER BY g.version_id DESC LIMIT 1)`
)

// CekaNadogradnju broji zapise u knjizi koje ovaj program ne razumije do
// kraja (Novosti). Broje se zapisi, ne verzije (Novost.Verzija), jer se tim
// brojem ljudima kaže koliko čeka nadogradnju. Od entiteta koji program ne
// poznaje čekaju svi zapisi, i obrisani: ni brisanje nije primijenio. Od
// poznatog čekaju zapisi kojima je zadnja verzija živa i novije sheme.
// Brisanje novijeg programa poznat entitet odmah makne s površine, a zapis
// čiju je zadnju verziju napisao program stare sheme ovaj smije uređivati,
// pa ni jedan ne čeka. Bez novosti, što je uobičajeno, ne ide nijedan upit.
func (r *Recorder) CekaNadogradnju(ctx context.Context) (int, error) {
	ukupno := 0
	for _, n := range r.Novosti() {
		upit, args := upitCekanja(n)
		var zapisa int
		if err := r.db.QueryRowContext(ctx, upit, args...).Scan(&zapisa); err != nil {
			return 0, err
		}
		ukupno += zapisa
	}
	return ukupno, nil
}

// upitCekanja: nepoznatom entitetu čekaju svi zapisi, poznatom samo oni
// kojima je zadnja verzija živa i sheme više od one koju program zna
func upitCekanja(n Novost) (string, []any) {
	if n.Nepoznat {
		return zapisaNepoznatog, []any{n.Entity}
	}
	return zapisaNovijeSheme, []any{n.Entity, n.Lokalna}
}

// UcitajNovosti pregleda knjigu pri pokretanju: zapise novije sheme (po
// djelomičnom indeksu, pa je brzo) i entitete kojih program nema.
func (r *Recorder) UcitajNovosti(ctx context.Context) error {
	rows, err := r.db.QueryContext(ctx, `SELECT entity, schema_version, COUNT(*) FROM record_versions
		WHERE schema_version > 1 AND NOT `+izvanGodina+` GROUP BY entity, schema_version`)
	if err != nil {
		return err
	}
	type red struct {
		entity string
		shema  int
		n      int
	}
	var redovi []red
	for rows.Next() {
		var x red
		if err := rows.Scan(&x.entity, &x.shema, &x.n); err != nil {
			rows.Close()
			return err
		}
		redovi = append(redovi, x)
	}
	rows.Close()
	ents, err := r.db.QueryContext(ctx, `SELECT entity, COUNT(*) FROM record_versions GROUP BY entity`)
	if err != nil {
		return err
	}
	for ents.Next() {
		var e string
		var n int
		if err := ents.Scan(&e, &n); err != nil {
			ents.Close()
			return err
		}
		if !poznatEntitet(e) {
			redovi = append(redovi, red{e, 0, n})
		}
	}
	ents.Close()
	// Nepoznat entitet broji se jednom, svim verzijama (zato prvi); njegove
	// verzije novije sheme iz prvog upita su već u tom broju i dižu samo shemu.
	sort.SliceStable(redovi, func(i, j int) bool { return redovi[i].shema == 0 && redovi[j].shema != 0 })
	for _, x := range redovi {
		if x.shema > 0 && !poznatEntitet(x.entity) {
			r.nov.zabiljezi(x.entity, x.shema, 0)
			continue
		}
		r.nov.zabiljezi(x.entity, x.shema, x.n)
	}
	return nil
}
