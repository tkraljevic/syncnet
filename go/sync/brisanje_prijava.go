package sync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Spojnica brisanja kanala: aplikacija kaže koje tablice površine pripadaju
// kanalu i koji njihovi redci ostaju jer su nastali ovdje, a razmjena iz
// istih koraka i broji (PregledBrisanja) i briše (PurgeChannel). Tako
// pregled ne može obećati drukčije od onoga što se obriše, ma koje tablice
// aplikacija imala. Bez
// prijave se nijedan kanal ne briše.

// KorakBrisanja je jedna tablica površine u kanalu. UKanalu je SQL uvjet za
// retke kanala, a Ostaje uvjet za one od njih koji ostaju jer su nastali
// ovdje (obično UvjetVlastito). Uvjeti smiju koristiti imenovane parametre
// @kanal i @cvor, koje daje razmjena, i one iz KoraciKanala.Argumenti.
type KorakBrisanja struct {
	Tablica string
	UKanalu string
	Ostaje  string
}

// UpitiKoraka su upiti kojima brisanje kanala radi s jednom tablicom:
// Pregled broji tuđe i vlastite retke kanala u jednom prolazu, Brisanje
// briše tuđe, a Ostaje broji vlastite koji ostaju
type UpitiKoraka struct {
	Pregled, Brisanje, Ostaje string
}

// Upiti su točni upiti koje brisanje kanala za ovaj korak pošalje bazi,
// npr. da ih aplikacija zapiše i drži iste
func (k KorakBrisanja) Upiti() UpitiKoraka {
	return UpitiKoraka{
		Pregled:  "SELECT o, count(*) FROM (SELECT (" + k.Ostaje + ") AS o FROM " + k.Tablica + " WHERE (" + k.UKanalu + ")) GROUP BY o",
		Brisanje: "DELETE FROM " + k.Tablica + " WHERE (" + k.UKanalu + ") AND NOT (" + k.Ostaje + ")",
		Ostaje:   "SELECT count(*) FROM " + k.Tablica + " WHERE (" + k.UKanalu + ") AND (" + k.Ostaje + ")",
	}
}

// KoraciKanala su tablice jednog kanala, djeca prije roditelja, i dodatni
// imenovani parametri njihovih uvjeta (sql.Named)
type KoraciKanala struct {
	Koraci    []KorakBrisanja
	Argumenti []any
}

// PrijavaBrisanja je ono što aplikacija daje brisanju kanala. Za vraća
// korake kanala, a false za kanal koji se s računala ne briše (npr. vrsta
// koju aplikacija ne zna). UvijekObnovi su entiteti čiji se vlastiti zapisi
// u kanalu nakon brisanja uvijek vrate iz knjige, jer se na površini slažu
// iz cijele povijesti zapisa.
//
// Spomenici za svaki entitet iz kanala kažu što piše u vlastitom spomeniku
// zapisa koji je obrisao drugi čvor. Entitet kojeg ondje nema dobije
// spomenik samo kad je sadržaj tuđeg brisanja isti kao u verziji napisanoj
// ovdje; inače se njegov obrisani zapis na ovom računalu opet pojavi.
type PrijavaBrisanja struct {
	Za           func(kanal string) (KoraciKanala, bool)
	UvijekObnovi []string
	Spomenici    map[string]SpomenikZapisa
}

// SpomenikZapisa vraća sadržaj vlastitog spomenika za zapis koji je obrisao
// drugi čvor: tudje je njegovo brisanje, a nasa zadnja verzija zapisa
// napisana ovdje. Prazno znači da se spomenik ne piše, npr. kad brisanje
// nije znalo za ono što je napisano ovdje.
//
// Ovo računalo spomenik potpisuje, pa sadržaj smije nastati samo iz nasa.
// Iz tudje se smije odlučiti hoće li ga biti i što se iz nasa izostavlja.
//
// Kroz tx funkcija smije čitati knjigu, ali ne i pisati. Tuđe verzije kanala
// još su u knjizi. Pri brisanju u njoj već mogu stajati vlastiti spomenici
// drugih zapisa istog kanala, a pri pregledu ih nema i redoslijed zapisa
// nije zadan. Odgovor zato ne smije ovisiti o njima: pregled i brisanje
// moraju dati isto.
type SpomenikZapisa func(ctx context.Context, tx *sql.Tx, tudje, nasa ledger.Version) (json.RawMessage, error)

// NasSadrzaj je SpomenikZapisa za entitet kod kojeg brisanje vrijedi uvijek:
// spomenik nosi cijeli sadržaj napisan ovdje
func NasSadrzaj(_ context.Context, _ *sql.Tx, _, nasa ledger.Version) (json.RawMessage, error) {
	return nasa.Payload, nil
}

// akoJeIsti je SpomenikZapisa za entitet koji aplikacija nije prijavila
func akoJeIsti(_ context.Context, _ *sql.Tx, tudje, nasa ledger.Version) (json.RawMessage, error) {
	if !istiSadrzaj(tudje.Payload, nasa.Payload) {
		return nil, nil
	}
	return nasa.Payload, nil
}

// spomenik je funkcija koju je aplikacija prijavila za entitet, a bez nje
// akoJeIsti
func (p *PrijavaBrisanja) spomenik(entitet string) SpomenikZapisa {
	if f := p.Spomenici[entitet]; f != nil {
		return f
	}
	return akoJeIsti
}

// ErrBezOslonca vrati funkcija iz OnApplied kad je sve primijenila osim
// zapisa koji nemaju na što stati, npr. upis čiji je dnevnik otišao s
// kanalom. Brisanje kanala to ne javlja kao grešku: zapis je u knjizi, a
// pojavi se kad mu se oslonac vrati.
var ErrBezOslonca = errors.New("zapis nema na što stati")

// ErrBrisanjePrijavljeno: brisanje kanala na ovom čvoru je već prijavljeno
var ErrBrisanjePrijavljeno = errors.New("brisanje kanala je već prijavljeno")

// PrijaviBrisanje postavi korake brisanja kanala. Prijavljuje se jednom,
// prije Serve; druga prijava vraća ErrBrisanjePrijavljeno.
func (s *Service) PrijaviBrisanje(p PrijavaBrisanja) error {
	if p.Za == nil {
		return errors.New("prijava brisanja bez koraka (Za)")
	}
	if !s.brisanje.CompareAndSwap(nil, &p) {
		return ErrBrisanjePrijavljeno
	}
	return nil
}

// bezBrisanja vrijedi dok aplikacija ne prijavi brisanje: nijedan kanal
// se ne briše
var bezBrisanja = PrijavaBrisanja{Za: func(string) (KoraciKanala, bool) { return KoraciKanala{}, false }}

// prijavaBrisanja je prijava aplikacije, a bez nje bezBrisanja
func (s *Service) prijavaBrisanja() *PrijavaBrisanja {
	if p := s.brisanje.Load(); p != nil {
		return p
	}
	return &bezBrisanja
}

// brise kaže briše li prijava kanal
func (p *PrijavaBrisanja) brise(kanal string) bool {
	_, brise := p.Za(kanal)
	return brise
}

// UvjetVlastito je uvjet da zapis ima barem jednu verziju koju je napisao
// ovaj čvor, u bilo kojem kanalu; idIzraz je stupac s oznakom zapisa
// (npr. "biljeske.id"). Plus ispred node_id drži upit na indeksu po
// zapisu: bez njega SQLite zna izabrati indeks po čvoru i za svaki redak
// proći sve verzije ovog čvora (na velikoj bazi 36 s umjesto 3 ms).
func UvjetVlastito(entitet, idIzraz string) string {
	return "EXISTS (SELECT 1 FROM record_versions v WHERE v.entity = '" + entitet + "' AND v.entity_id = " + idIzraz + " AND +v.node_id = @cvor)"
}

// ArgumentiZa su imenovani parametri uvjeta u koracima kanala, kojim ih
// redom brisanje šalje bazi: @kanal, zatim Argumenti iz prijave, pa @cvor
// (ime ovog računala)
func (k KoraciKanala) ArgumentiZa(kanal, cvor string) []any {
	args := append([]any{sql.Named("kanal", kanal)}, k.Argumenti...)
	return append(args, sql.Named("cvor", cvor))
}

// UpitObnove je upit kojim brisanje nađe zapise koje nakon brisanja treba
// vratiti iz knjige: zapisi s vlastitom verzijom i tuđom u kanalu, kojima
// brisanje odnese tuđe izmjene, i svi vlastiti zapisi entiteta iz
// UvijekObnovi. Entiteti idu u upit kao tekst, a ne kao parametri, da upit
// ostane isti kao prije spojnice (s parametrima se mijenja plan upita).
func (p *PrijavaBrisanja) UpitObnove() string {
	navodi := make([]string, len(p.UvijekObnovi))
	for i, e := range p.UvijekObnovi {
		navodi[i] = "'" + strings.ReplaceAll(e, "'", "''") + "'"
	}
	return `SELECT DISTINCT t.entity, t.entity_id FROM record_versions t
	WHERE t.channel = @kanal AND (
	  (t.node_id <> @cvor AND EXISTS (SELECT 1 FROM record_versions o WHERE o.entity = t.entity AND o.entity_id = t.entity_id AND +o.node_id = @cvor))
	  OR (t.node_id = @cvor AND t.entity IN (` + strings.Join(navodi, ", ") + `)))`
}
