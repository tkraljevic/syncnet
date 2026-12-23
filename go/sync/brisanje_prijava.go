package sync

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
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
// iz cijele povijesti zapisa. SadrzajBrisanja su ostali entiteti kod kojih
// aplikacija čita i sadržaj brisanja (npr. razlog). Za entitete iz oba
// popisa vlastiti spomenik nastane samo kad je sadržaj tuđeg brisanja isti
// kao u verziji napisanoj ovdje (spomenikZa).
type PrijavaBrisanja struct {
	Za              func(kanal string) (KoraciKanala, bool)
	UvijekObnovi    []string
	SadrzajBrisanja []string
}

// citaBrisanje: aplikacija čita sadržaj brisanja zapisa ovog entiteta
func (p *PrijavaBrisanja) citaBrisanje(entitet string) bool {
	return slices.Contains(p.UvijekObnovi, entitet) || slices.Contains(p.SadrzajBrisanja, entitet)
}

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
