package ledger

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// NajviseUnaprijed je koliko vrijeme u oznaci primljene verzije smije biti
// ispred sata ovog računala. Pet minuta je granica koju za razliku satova
// traži i prijava na domenu (Kerberos), pa računala u uredu nikad nisu toliko
// razmaknuta, a prijenosnik koji je tjednima bio izvan mreže obično nije
// više od minute ili dvije. Verzija s vremenom iza granice ne upisuje se, a
// pošiljatelj je šalje dok joj vrijeme ne dođe, jer se granica primatelja za
// nju nije pomaknula.
const NajviseUnaprijed = 5 * time.Minute

// Zašto se primljena verzija ne upisuje (ProvjeriPrimljenu). Tekst se
// čita iza riječi „verzija”, npr. „verzija … nema oznaku …”.
var (
	ErrBezOznake         = errors.New("nema oznaku, entitet ili identifikator zapisa")
	ErrOblikOznake       = errors.New("ima oznaku koja nije ispravnog oblika")
	ErrIzBuducnosti      = errors.New("ima vrijeme u oznaci predaleko ispred sata ovog računala")
	ErrVlastitaUnaprijed = errors.New("nosi ime ovog računala, a vrijeme u oznaci je ispred njegova sata")
	ErrOblikAutora       = errors.New("ima znak | u imenu autora ili kanala")
	ErrVrijemeIzvan      = errors.New("ima vrijeme nastanka izvan godina od 1. do 9999.")
	ErrZapisIspredOznake = errors.New("nosi zapis s vremenom predaleko ispred vremena u oznaci")
)

// IspravnaOznaka javlja je li oznaka verzije u obliku koji upisuje ovaj
// program (oznakaVerzije): UUIDv7 u kanonskom obliku, 36 znakova, mala
// slova, crtice na svojim mjestima, inačica 7 i varijanta RFC 9562. Na
// tom obliku počiva poredak verzija, pa i granica razmjene.
func IspravnaOznaka(id string) bool {
	if len(id) != 36 {
		return false
	}
	u, err := uuid.Parse(id)
	return err == nil && u.Version() == 7 && u.Variant() == uuid.RFC4122 && u.String() == id
}

// Neispravnost je razlog zbog kojeg knjiga verziju ne prima (Ispravna),
// ili nil. Znak | dijeli autora od kanala u ključu granice (FrontierKey),
// pa ga ni ime autora ni kanal ne smiju imati: imena računala i kanali koje
// program daje ga nemaju. Zadnja dva razloga su kod verzije kojoj je oznaka u
// redu (NeispravnaSOznakom): vrijeme nastanka izvan godina i, za vrstu zapisa
// koja u sadržaju nosi svoje vrijeme, to vrijeme više od NajviseUnaprijed ispred
// vremena u oznaci (PostaviVrijemeZapisa).
func Neispravnost(v Version) error {
	switch {
	case v.VersionID == "" || v.Entity == "" || v.EntityID == "":
		return ErrBezOznake
	case !IspravnaOznaka(v.VersionID):
		return ErrOblikOznake
	case strings.ContainsRune(v.NodeID, '|') || strings.ContainsRune(v.Channel, '|'):
		return ErrOblikAutora
	case !IspravnoVrijeme(v.CreatedAt):
		return ErrVrijemeIzvan
	case ispredOznake(v):
		return ErrZapisIspredOznake
	}
	return nil
}

// NeispravnaSOznakom javlja je li razlog iz Neispravnost ili ProvjeriPrimljenu
// takav da verzija ne ulazi nikad, a oznaka joj je u redu. Takvu primatelj
// smije zapamtiti kao odbijenu.
func NeispravnaSOznakom(zasto error) bool {
	return errors.Is(zasto, ErrVrijemeIzvan) || errors.Is(zasto, ErrZapisIspredOznake)
}

// IspravnoVrijeme javlja je li t u UTC-u u godinama od 1. do 9999. Samo
// takvo se vrijeme iz baze pročita onakvo kakvo je upisano. Aplikacija isto
// provjeri i vremena u tuđem zapisu prije nego što ih upiše u svoje tablice.
func IspravnoVrijeme(t time.Time) bool {
	godina := t.UTC().Year()
	return godina >= 1 && godina <= 9999
}

// VrijemeOznake je trenutak nastanka zapisan u oznaci verzije (prvih 48
// bita, milisekunde od 1. 1. 1970. UTC); false kad oznaka nije ispravna
func VrijemeOznake(id string) (time.Time, bool) {
	if !IspravnaOznaka(id) {
		return time.Time{}, false
	}
	return time.UnixMilli(int64(msOznake(uuid.MustParse(id)))).UTC(), true
}

// msOznake su milisekunde iz prvih šest bajtova oznake
func msOznake(u uuid.UUID) uint64 {
	var ms [8]byte
	copy(ms[2:], u[:6])
	return binary.BigEndian.Uint64(ms[:])
}

// zadnjaMs je vrijeme zadnje oznake koju je knjiga dala novoj verziji s
// današnjim vremenom (oznakaVerzije). Generator oznaka ne ide unatrag ni
// kad sat računala skoči unatrag, pa ni Sada ne ide.
var zadnjaMs atomic.Int64

// zapamtiOznaku pamti vrijeme nove oznake za Sada
func zapamtiOznaku(id uuid.UUID, err error) {
	if err != nil {
		return
	}
	ms := int64(msOznake(id))
	for {
		bilo := zadnjaMs.Load()
		if ms <= bilo || zadnjaMs.CompareAndSwap(bilo, ms) {
			return
		}
	}
}

// Sada je sat po kojem se provjerava vrijeme u primljenoj oznaci: sat
// računala, ili vrijeme zadnje oznake koju je ova knjiga dala, ako je ono
// kasnije. Primljena verzija tako nikad nije „iz budućnosti” u odnosu na
// verzije koje je ovo računalo samo upravo napisalo.
func Sada() time.Time {
	sada := time.Now()
	if zadnja := time.UnixMilli(zadnjaMs.Load()); zadnja.After(sada) {
		return zadnja
	}
	return sada
}

// ProvjeriPrimljenu javlja smije li verzija koja je stigla s drugog
// računala (razmjenom, arhivom ili COP paketom) u knjigu ovog računala:
// nil kad smije, inače razlog. Uz Ispravna traži i da vrijeme u oznaci nije
// više od NajviseUnaprijed ispred sata. Verzija s imenom ovog računala
// (ovajCvor) ne smije biti ni malo ispred sata, jer ju je napisalo samo ovo
// računalo, svojim satom. Starija takva verzija prolazi: tako se računalo
// koje je izgubilo bazu vrati na svoje zapise iz mreže ili iz arhive.
// Razlog iz NeispravnaSOznakom javlja tek kad je oznaka u redu i po satu:
// takva verzija ne ulazi nikad, pa je primatelj smije zapamtiti kao odbijenu.
func ProvjeriPrimljenu(v Version, ovajCvor string, sada time.Time) error {
	zasto := Neispravnost(v)
	if zasto != nil && !NeispravnaSOznakom(zasto) {
		return zasto
	}
	t, _ := VrijemeOznake(v.VersionID)
	switch {
	case ovajCvor != "" && v.NodeID == ovajCvor && t.After(sada):
		return ErrVlastitaUnaprijed
	case t.After(sada.Add(NajviseUnaprijed)):
		return ErrIzBuducnosti
	}
	return zasto
}

// globOznake je uzorak za GLOB koji propušta točno oznake u obliku
// IspravnaOznaka: mala heksadekadska slova, crtice na mjestu, inačica 7 i
// varijanta RFC 9562 (8, 9, a ili b)
var globOznake = func() string {
	h := "[0-9a-f]"
	return strings.Repeat(h, 8) + "-" + strings.Repeat(h, 4) + "-7" + strings.Repeat(h, 3) +
		"-[89ab]" + strings.Repeat(h, 3) + "-" + strings.Repeat(h, 12)
}()

// NeispravneUKnjizi su verzije u knjizi ovog računala koje razmjena ne bi
// primila: oznaka nije ispravnog oblika, vrijeme u njoj je više od
// NajviseIzaPrethodne ispred sada, ime autora ili kanal imaju znak |,
// vrijeme nastanka se ne da pročitati, ili je vrijeme u sadržaju daleko ispred
// oznake (PostaviVrijemeZapisa). Takve su mogle ući prije nego što je
// razmjena to provjeravala. Verzija ispred sata do te granice nije
// neispravna nego čeka svoje vrijeme: može biti i ispravak zapisa napisan
// iza takve verzije (izaZadnjih). Vraća broj i do najvise primjera, redom
// oznake. Knjigu ne mijenja.
func (r *Recorder) NeispravneUKnjizi(ctx context.Context, sada time.Time, najvise int) (int, []Version, error) {
	var broj int
	var primjeri []Version
	err := neispravneIz(ctx, r.db, sada, func(v Version) {
		broj++
		if len(primjeri) < najvise {
			primjeri = append(primjeri, v)
		}
	})
	if err != nil {
		return 0, nil, err
	}
	return broj, primjeri, nil
}

// ErrSatKasni javlja da ObrisiNeispravne nije obrisao ništa, jer sat ovog
// računala možda kasni (satMozdaKasni). Uz sat koji kasni brisanje bi
// odnijelo sve što je napisano poslije vremena koje on pokazuje.
var ErrSatKasni = errors.New("sat ovog računala možda kasni, pa verzije koje izgledaju kao da su iz budućnosti možda nisu neispravne")

// ObrisiNeispravne briše iz knjige verzije koje razmjena ne bi primila
// (NeispravneUKnjizi) i vraća obrisane, redom oznake. Uz PreseliSadrzaj to je
// jedina radnja koja mijenja knjigu; poziva je samo globalni administrator s
// ovog računala ili iz lokalne mreže. Površinu ne
// dira: pozivatelj je nakon toga obnovi iz knjige za obrisane verzije. Kad sat
// ovog računala možda kasni, ne briše ništa i vraća ErrSatKasni, osim kad je
// administrator provjerio sat i potvrdio da je točan (satJeTocan).
func (r *Recorder) ObrisiNeispravne(ctx context.Context, sada time.Time, satJeTocan bool) ([]Version, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if !satJeTocan {
		if err := r.satMozdaKasni(ctx, tx, sada); err != nil {
			return nil, err
		}
	}
	var obrisane []Version
	if err := neispravneIz(ctx, tx, sada, func(v Version) { obrisane = append(obrisane, v) }); err != nil {
		return nil, err
	}
	for _, v := range obrisane {
		if _, err := tx.ExecContext(ctx, `DELETE FROM record_versions WHERE version_id = ?`, v.VersionID); err != nil {
			return nil, fmt.Errorf("brisanje neispravne verzije: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return obrisane, nil
}

// satMozdaKasni vraća ErrSatKasni kad verzije iz budućnosti ne govore jesu li
// krive one ili sat ovog računala. Tako je kad je među njima bar jedna:
//   - koju je ovo računalo upisalo u vrijeme koje po satu još nije došlo;
//   - za koju se ne zna kad je upisana (otprije stupca primljeno);
//   - koju je napisalo ovo računalo. Nakon ispravka sata program do ponovnog
//     pokretanja daje oznake iz budućnosti (Sada), iako je primljeno točno,
//     pa je takva i uredna verzija upisana upravo sada.
//
// Bez potvrde se tako brišu samo tuđe, primljene uz sat koji ne ide unatrag.
func (r *Recorder) satMozdaKasni(ctx context.Context, db Execer, sada time.Time) error {
	var sumnjivih int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions
		WHERE version_id GLOB ? AND version_id > ? AND (primljeno > ? OR primljeno IS NULL OR node_id = ?)`,
		globOznake, oznakaZa(sada.Add(NajviseIzaPrethodne)), sada.UTC(), r.nodeID).Scan(&sumnjivih)
	if err != nil {
		return fmt.Errorf("provjera sata: %w", err)
	}
	if sumnjivih > 0 {
		return ErrSatKasni
	}
	return nil
}

// Buducnost su verzije u knjizi kojima je vrijeme u oznaci toliko ispred
// sata da bi ih ObrisiNeispravne obrisao: koliko ih je, tko ih je napisao
// (poredano) i od kojeg su do kojeg vremena
type Buducnost struct {
	Broj   int
	Autori []string
	Od, Do time.Time
}

// VerzijeIzBuducnosti pokazuje administratoru što bi brisanje odnijelo, da
// prema tome provjeri sat ovog računala. Knjigu ne mijenja.
func (r *Recorder) VerzijeIzBuducnosti(ctx context.Context, sada time.Time) (Buducnost, error) {
	var b Buducnost
	err := neispravneIz(ctx, r.db, sada, func(v Version) {
		t, ok := VrijemeOznake(v.VersionID)
		if !ok || !t.After(sada.Add(NajviseIzaPrethodne)) {
			return
		}
		if b.Broj == 0 {
			b.Od = t // čitaju se redom oznake
		}
		b.Broj, b.Do = b.Broj+1, t
		if i, ima := slices.BinarySearch(b.Autori, v.NodeID); !ima {
			b.Autori = slices.Insert(b.Autori, i, v.NodeID)
		}
	})
	return b, err
}

// citac je baza ili transakcija iz koje se čitaju verzije
type citac interface {
	QueryContext(ctx context.Context, upit string, args ...any) (*sql.Rows, error)
}

// neispravneIz za svaku neispravnu verziju (NeispravneUKnjizi) zove svaka,
// redom oznake
func neispravneIz(ctx context.Context, db citac, sada time.Time, svaka func(Version)) error {
	sada = sada.Add(NajviseIzaPrethodne - NajviseUnaprijed) // ProvjeriPrimljenu dodaje NajviseUnaprijed
	granica := oznakaZa(sada.Add(NajviseUnaprijed))
	rows, err := db.QueryContext(ctx, `SELECT `+columns+` FROM record_versions
		WHERE version_id NOT GLOB ? OR version_id > ? OR instr(node_id, '|') > 0 OR instr(channel, '|') > 0
			OR `+izvanGodina+` OR entity IN (SELECT value FROM json_each(?))
		ORDER BY version_id`, globOznake, granica, entitetiSVremenom())
	if err != nil {
		return fmt.Errorf("greška pri čitanju verzija: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		v, err := procitajVerziju(rows)
		if err != nil && !errors.Is(err, errNecitljivoVrijeme) {
			return err
		}
		if err != nil || ProvjeriPrimljenu(v, "", sada) != nil {
			svaka(v)
		}
	}
	return rows.Err()
}

// oznakaZa je najveća oznaka s vremenom t: sve oznake s vremenom do t su
// leksikografski do nje
func oznakaZa(t time.Time) string {
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(max(t.UnixMilli(), 0)))
	return fmt.Sprintf("%x-%x-7fff-bfff-ffffffffffff", ms[2:6], ms[6:8])
}

// uvjetGranice je uvjet za verzije od kojih se slaže granica (Frontier), s
// argumentima: oznaka ispravnog oblika, vrijeme najviše NajviseUnaprijed
// ispred sada, autor i kanal bez znaka |, vrijeme nastanka koje se da
// pročitati (UvjetVremena). To su verzije koje bi razmjena danas primila
// (ProvjeriPrimljenu bez vlastitog imena). Verzija koja je u knjigu ušla
// prije te provjere tako ne pomiče granicu: ostaje u knjizi (knjiga se ne
// prepisuje), ali drugi čvorovi i dalje šalju ono što autor napiše poslije
// nje. Svi stupci osim vremena su u indeksu idx_versions_channel.
func uvjetGranice(sada time.Time) (string, []any) {
	oblik, najvisa := OznakeGranice(sada)
	return `version_id GLOB ? AND version_id <= ? AND instr(node_id, '|') = 0 AND instr(channel, '|') = 0 AND NOT ` + izvanGodina,
		[]any{oblik, najvisa}
}

// najveceUGranici je podupit s najvećom verzijom po autoru i kanalu među
// verzijama koje bi razmjena danas primila (uvjetPrimanja), s argumentima. Sažimanje i
// prorjeđivanje čuvaju i nju, uz najveću verziju ključa: bez nje bi granica
// pala, a druga strana bi tu verziju slala natrag svakom razmjenom.
func najveceUGranici(ispred string) (string, []any) {
	uvjet, args := uvjetPrimanja(Sada(), ispred)
	return `(` + najviseGranice("najvisa", uvjet) + `)`, args
}

// zadnjaPrimljiva je podupit s oznakom zadnje verzije zapisa iz retka tablice
// record_versions (redak je njezino ime u upitu) među verzijama koje bi razmjena danas primila
// (uvjetGranice), s argumentima; NULL kad takve nema. Sažimanje je čuva uz
// zadnju: kad je zadnja iz budućnosti, brisanje neispravnih je obriše, pa bez
// ove zapisa u knjizi više ne bi bilo. Vrijeme je po satu računala, a ne po
// Sada, jer po njemu mjeri i ObrisiNeispravne, a Sada može biti ispred.
func zadnjaPrimljiva(redak, ispred string) (string, []any) {
	uvjet, args := uvjetPrimanja(time.Now(), ispred)
	return `(SELECT MAX(z.version_id) FROM record_versions z
		WHERE z.entity = ` + redak + `.entity AND z.entity_id = ` + redak + `.entity_id AND ` + uvjet + `)`, args
}

// OznakeGranice su uzorak za GLOB i najveća oznaka za upit koji, kao
// granica (uvjetGranice), uzima samo oznake ispravnog oblika s vremenom
// najviše NajviseUnaprijed ispred sada:
// version_id GLOB oblik AND version_id <= najvisa
func OznakeGranice(sada time.Time) (oblik, najvisa string) {
	return globOznake, oznakaZa(sada.Add(NajviseUnaprijed))
}
