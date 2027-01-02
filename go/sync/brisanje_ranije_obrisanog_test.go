package sync

// Brisanje kanala kad tuđe brisanje nije zadnja verzija zapisa.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/blobs"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// uKanaluU su podaci koje koraci pripreme knjige dobivaju za kanal
func uKanaluU(s *Service, kanal string, obrisi bool) brisanjeKanalaU {
	oblik, najvisa := ledger.OznakeGranice(ledger.Sada())
	return brisanjeKanalaU{kanal: kanal, obrisi: obrisi, uGranicama: []any{
		sql.Named("kanal", kanal), sql.Named("cvor", s.rec.Cvor()), sql.Named("oblik", oblik), sql.Named("najvisa", najvisa),
	}}
}

// uTx je transakcija koja se na kraju testa poništi
func uTx(t *testing.T, s *Service) *sql.Tx {
	t.Helper()
	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// verzija upisuje verziju zapisa s tekstom i vraća njezinu oznaku
func verzija(t *testing.T, s *Service, rec *ledger.Recorder, kanal, entitet, id, tekst string, obrisano bool) string {
	t.Helper()
	pisi := rec.RecordIn
	if obrisano {
		pisi = rec.ArchiveIn
	}
	oznaka, err := pisi(ctxRub, s.db, kanal, entitet, id, map[string]string{"id": id, "tekst": tekst})
	if err != nil {
		t.Fatal(err)
	}
	return oznaka
}

// verzijeZapisa su sve verzije entiteta, i brisanja, redom oznaka
func verzijeZapisa(t *testing.T, s *Service, entitet string) []ledger.Version {
	t.Helper()
	sve, err := s.rec.Since(ctxRub, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(sve, func(v ledger.Version) bool { return v.Entity != entitet })
}

// povijestZapisa je povijest zapisa u knjizi redom nastanka: „tekst” ili
// „-tekst” za brisanje
func povijestZapisa(t *testing.T, s *Service, entitet, id string) string {
	t.Helper()
	var out []string
	for _, v := range verzijeZapisa(t, s, entitet) {
		if v.EntityID != id {
			continue
		}
		var z struct{ Tekst string }
		if err := json.Unmarshal(v.Payload, &z); err != nil {
			t.Fatal(err)
		}
		if v.Archived {
			z.Tekst = "-" + z.Tekst
		}
		out = append(out, v.VersionID+" "+z.Tekst)
	}
	slices.Sort(out)
	for i, x := range out {
		_, out[i], _ = strings.Cut(x, " ")
	}
	return strings.Join(out, " ")
}

// Ured obriše zapis napisan ovdje, a zatim ga pod istom oznakom netko
// ponovno napiše. Nakon brisanja kanala zapis koji je ponovno napisao ured
// ostaje obrisan, a zapis koji je ponovno napisan ovdje ostaje živ. Prijašnji
// tekst vlastitim spomenikom pokriva samo zapis koji se slaže iz cijele
// povijesti. Pregled i brisanje moraju dati isto.
func TestBrisanjeKanalaTudjeBrisanjePaNovaVerzija(t *testing.T) {
	kanal := "listovi/16/2026"
	for _, c := range []struct {
		opis, entitet string
		upisi         []string // „o:” odavde, „u:” iz ureda, minus je brisanje
		ostaje        string
		vracaSe       int
	}{
		{"ured pa ured", "zapisi", []string{"o:prvi", "u:-prvi", "u:drugi"}, "prvi -prvi", 0},
		{"ured dvaput", "zapisi", []string{"o:prvi", "u:-prvi", "u:drugi", "u:-drugi", "u:treci"}, "prvi -prvi", 0},
		{"ured briše zadnji", "zapisi", []string{"o:prvi", "u:-prvi", "u:drugi", "u:-drugi"}, "prvi -prvi", 0},
		{"ured pa ovdje", "zapisi", []string{"o:prvi", "u:-prvi", "o:drugi"}, "prvi drugi", 0},
		{"ured pa ovdje, iz povijesti", "slozeni", []string{"o:prvi", "u:-prvi", "o:drugi"}, "prvi -prvi drugi", 0},
		{"ured pa ovdje pa ured, iz povijesti", "slozeni", []string{"o:prvi", "u:-prvi", "o:drugi", "u:-drugi", "u:treci"}, "prvi -prvi drugi -drugi", 0},
		{"obrisano i ovdje", "zapisi", []string{"o:prvi", "o:-prvi", "u:-prvi", "u:drugi"}, "prvi -prvi", 0},
		{"brisanje ne obuhvaća naše", "drukciji", []string{"o:prvi", "u:-nesto", "u:drugi"}, "prvi", 1},
		{"drugo brisanje obuhvaća naše", "drukciji", []string{"o:prvi", "u:-nesto", "u:drugi", "u:-prvi", "u:treci"}, "prvi -prvi", 0},
		{"brisanje ne obuhvaća naše, iz povijesti", "slozeni", []string{"o:prvi", "u:-nesto", "o:drugi"}, "prvi drugi", 0},
		{"samo ured", "zapisi", []string{"u:prvi", "u:-prvi", "u:drugi"}, "", 0},
	} {
		t.Run(c.opis, func(t *testing.T) {
			s := rubniCvor(t, "laptop-a")
			if err := s.PrijaviBrisanje(PrijavaBrisanja{
				Za:           func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
				UvijekObnovi: []string{"slozeni"},
				Spomenici:    map[string]SpomenikZapisa{"zapisi": NasSadrzaj},
			}); err != nil {
				t.Fatal(err)
			}
			rec := map[string]*ledger.Recorder{"o": s.rec, "u": ledger.New(s.db, "cvor-a-ured")}
			for _, u := range c.upisi {
				tko, tekst, _ := strings.Cut(u, ":")
				verzija(t, s, rec[tko], kanal, c.entitet, "z-1", strings.TrimPrefix(tekst, "-"), strings.HasPrefix(tekst, "-"))
				time.Sleep(3 * time.Millisecond)
			}
			b := obrisiKanal(t, s, kanal)
			if got := povijestZapisa(t, s, c.entitet, "z-1"); got != c.ostaje {
				t.Errorf("u knjizi je ostalo %q, treba %q", got, c.ostaje)
			}
			if n := len(strings.Fields(c.ostaje)); b.OstajeVerzija != n || b.VracaSeZapisa != c.vracaSe {
				t.Errorf("brisanje: %+v, treba ostati %d verzija i vratiti se %d", b, n, c.vracaSe)
			}
			if drugo := obrisiKanal(t, s, kanal); drugo.Verzija != 0 || drugo.OstajeVerzija != b.OstajeVerzija {
				t.Errorf("drugo brisanje: %+v", drugo)
			}
		})
	}
}

// Sve verzije nastale su u istoj milisekundi, a zadnja je iz ureda. Vlastiti
// spomenik ipak ne prestigne nijednu: kad se kanal ponovno zaprati, uredova
// verzija opet je zadnja.
func TestVlastitiSpomenikNePrestigneNovijuVerziju(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	probnoBrisanje(t, s)
	kanal, ured := "prijave/16/2026", ledger.New(s.db, "cvor-a-ured")
	verzija(t, s, s.rec, kanal, "prijave", "p-1", "prvi", false)
	brisanje := verzija(t, s, ured, kanal, "prijave", "p-1", "prvi", true)
	novija := verzija(t, s, ured, kanal, "prijave", "p-1", "drugi", false)
	tudje := verzijeZapisa(t, s, "prijave")
	obrisiKanal(t, s, kanal)
	if _, err := s.rec.Apply(ctxRub, tudje); err != nil {
		t.Fatal(err)
	}
	if got := povijestZapisa(t, s, "prijave", "p-1"); got != "prvi -prvi -prvi drugi" {
		t.Errorf("povijest nakon ponovnog praćenja: %q", got)
	}
	if v, err := s.rec.Latest(ctxRub, "prijave", "p-1"); err != nil || v.VersionID != novija {
		t.Errorf("zadnja verzija %+v, %v", v, err)
	}
	for _, v := range verzijeZapisa(t, s, "prijave") {
		if v.Archived && v.NodeID == s.rec.Cvor() && v.VersionID >= brisanje {
			t.Errorf("vlastiti spomenik %s stoji iza uredova brisanja %s", v.VersionID, brisanje)
		}
	}
}

// Drugo računalo obrisalo je roditelja, a dijete je napisano ovdje. Brisanje
// kanala čuva spomenik roditelja samo dok ovdje ostaje živo dijete, a o

// Slučajni nizovi upisa i brisanja s dva računala, više zapisa odjednom i
// često u istoj milisekundi. Nakon brisanja kanala:
//   - zapis je živ samo kad je zadnji upis odavde stoji iza svakog tuđeg
//     brisanja, a stari tekst ne vrati se nikad;
//   - sve verzije odavde ostaju;
//   - kad tuđe verzije opet stignu, zadnja je ista kao prije brisanja. Iza
//     tuđeg brisanja iz iste milisekunde smije stajati naše (ArchiveNakon),
//     jer je zapis i tada obrisan.
func TestBrisanjeKanalaSlucajniNizovi(t *testing.T) {
	const kanal, zapisa = "listovi/16/2026", 40
	for sjeme := int64(1); sjeme <= 20; sjeme++ {
		t.Run(fmt.Sprint(sjeme), func(t *testing.T) {
			r := rand.New(rand.NewSource(sjeme))
			s := rubniCvor(t, "laptop-a")
			probnoBrisanje(t, s)
			ured := ledger.New(s.db, "cvor-a-ured")
			prije, obrisan := map[string]string{}, map[string]bool{}
			ocekivano, vlastite := map[string]string{}, map[string]bool{}
			for korak := range zapisa * 5 {
				id, odavde, obrisano := fmt.Sprintf("p-%d", r.Intn(zapisa)), r.Intn(2) == 0, r.Intn(5) < 2
				rec := ured
				if odavde {
					rec = s.rec
				}
				tekst := fmt.Sprintf("t%d", korak)
				oznaka := verzija(t, s, rec, kanal, "prijave", id, tekst, obrisano)
				prije[id], obrisan[id] = oznaka, obrisano
				switch {
				case odavde:
					vlastite[oznaka] = true
					ocekivano[id] = tekst
					if obrisano {
						ocekivano[id] = "obrisan"
					}
				case obrisano && ocekivano[id] != "":
					ocekivano[id] = "obrisan"
				}
			}
			tudje := slices.DeleteFunc(verzijeZapisa(t, s, "prijave"), func(v ledger.Version) bool { return v.NodeID == s.rec.Cvor() })
			obrisiKanal(t, s, kanal)
			ostalo := map[string]string{}
			for _, v := range verzijeZapisa(t, s, "prijave") {
				var z struct{ Tekst string }
				if err := json.Unmarshal(v.Payload, &z); err != nil {
					t.Fatal(err)
				}
				if ostalo[v.EntityID] = z.Tekst; v.Archived {
					ostalo[v.EntityID] = "obrisan"
				}
				delete(vlastite, v.VersionID)
			}
			for id := range prije {
				if ostalo[id] != ocekivano[id] {
					t.Errorf("%s: ostalo %q, treba %q", id, ostalo[id], ocekivano[id])
				}
			}
			if len(vlastite) > 0 {
				t.Errorf("nestale su verzije odavde: %v", vlastite)
			}
			if _, err := s.rec.Apply(ctxRub, tudje); err != nil {
				t.Fatal(err)
			}
			for id, oznaka := range prije {
				if v, err := s.rec.Latest(ctxRub, "prijave", id); err != nil || v.VersionID != oznaka && !(v.Archived && obrisan[id]) {
					t.Errorf("%s: nakon ponovnog praćenja zadnja je %+v (%v), treba %s", id, v, err, oznaka)
				}
			}
		})
	}
}

// Nečitljiva knjiga zaustavi svaki korak ponavljanja tuđih brisanja
func TestPonavljanjeBrisanjaNecitljivaKnjiga(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	if err := s.PrijaviBrisanje(PrijavaBrisanja{
		Za:           func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
		UvijekObnovi: []string{"prijave"},
	}); err != nil {
		t.Fatal(err)
	}
	tx := uTx(t, s)
	prekinut, prekini := context.WithCancel(ctxRub)
	prekini()
	k, z := uKanaluU(s, "prijave/16/2026", true), zapisVerzija{zapisKnjige{"prijave", "p-1"}, "v-1"}
	v := vlastitoKanala{spomenici: map[zapisKnjige]bool{}}
	r := ranijaBrisanja{}
	_, errPrijasnji := s.spomenikPrijasnjeg(prekinut, tx, z, false)
	for opis, err := range map[string]error{
		"ranija brisanja": s.ponoviRanija(prekinut, tx, &v, nil, k),
		"jedno brisanje":  s.ponoviRanije(prekinut, tx, &v, &r, z, k),
		"prijašnji":       errPrijasnji,
	} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", opis, err)
		}
	}
}

// Kad aplikacija ne uspije složiti spomenik, ponavljanje stane s tom greškom i
// u knjigu ne upiše ništa. Zapis kojem ništa ne ostaje i verzija za koju se ne
// zna je li nastala ovdje ne dobivaju spomenik.
func TestPonavljanjeBrisanjaSpomenikNijeSlozen(t *testing.T) {
	s, kanal := rubniCvor(t, "laptop-a"), "listovi/16/2026"
	greska := errors.New("spomenik se ne da složiti")
	if err := s.PrijaviBrisanje(PrijavaBrisanja{
		Za:           func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
		UvijekObnovi: []string{"slozeni"},
		Spomenici: map[string]SpomenikZapisa{"zapisi": func(context.Context, *sql.Tx, ledger.Version, ledger.Version) (json.RawMessage, error) {
			return nil, greska
		}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, entitet := range []string{"zapisi", "slozeni"} {
		vlastitaVerzija(t, s, kanal, entitet, "z-1")
		time.Sleep(3 * time.Millisecond)
		tudjiSpomenik(t, s, kanal, entitet, "z-1")
		time.Sleep(3 * time.Millisecond)
		tudjaVerzija(t, s, kanal, entitet, "z-1")
	}
	if _, err := s.PurgeChannel(ctxRub, kanal); !errors.Is(err, greska) {
		t.Errorf("brisanje kanala: %v", err)
	}
	if n := len(verzijeZapisa(t, s, "zapisi")); n != 3 {
		t.Errorf("u knjizi je %d verzija, treba 3", n)
	}

	tx, k := uTx(t, s), uKanaluU(s, kanal, true)
	slozeni := verzijeZapisa(t, s, "slozeni")
	z := zapisVerzija{zapisKnjige{"slozeni", "z-1"}, slozeni[1].VersionID}
	if sp, err := s.spomenikPrijasnjeg(ctxRub, tx, z, true); err != nil || len(sp.sadrzaj) != 0 {
		t.Errorf("uz drugi ključ pod istim imenom: %s %v", sp.sadrzaj, err)
	}
	nema := zapisKnjige{"zapisi", "z-nema"}
	if oznaka, obrisana, err := kojaOstaje(ctxRub, tx, zadnjaKojaOstaje, nema, k.zapisa(nema)); oznaka != "" || obrisana || err != nil {
		t.Errorf("zapis kojeg nema: %q %v %v", oznaka, obrisana, err)
	}
}

// Pregled i brisanje moraju se slagati i kad obrisani vlastiti zapis (koji je
// ured potom ponovno napisao) nosi dokument s ureda, a upiti nad record_versions
// ne smiju skenirati cijelu tablicu ni kad knjiga ima 50.000 redaka.
func TestBrisanjeKanalaDokumentObrisanoPaPonovnoIPlan(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	probnoBrisanje(t, s)
	sp, err := blobs.Otvori("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sp.Zatvori(); err != nil {
			t.Error(err)
		}
	})
	s.SetSpremiste(sp)

	kanal, id := "prijave/16/2026", "p-obrisana-pa-nova"
	ured := ledger.New(s.db, "cvor-a-ured")
	otisak, err := sp.Upisi(ctxRub, "image/jpeg", []byte("JPEG-obrisane-prijave"), "cvor:ured", blobs.Veza{
		Entitet: "prijave", EntitetID: id, Uloga: "slika:1", Kanal: kanal,
	})
	if err != nil {
		t.Fatal(err)
	}
	verzija(t, s, s.rec, kanal, "prijave", id, otisak, false)
	verzija(t, s, ured, kanal, "prijave", id, otisak, true)
	verzija(t, s, ured, kanal, "prijave", id, "druga", false)
	if b := obrisiKanal(t, s, kanal); b.Dokumenata != 1 || b.OstajeDokumenata != 0 || sp.Ima(ctxRub, otisak) {
		t.Errorf("brisanje dokumenta obrisanog pa ponovno pisanog zapisa: %+v, ostao=%v", b, sp.Ima(ctxRub, otisak))
	}

	napuniMjerenjima(t, s, "mjerenja/16/2026", 50000)
	k := uKanaluU(s, "mjerenja/16/2026", false)
	zapis := k.zapisa(zapisKnjige{"prijave", id}, sql.Named("brisanje", "~"))
	for naziv, p := range map[string]struct {
		upit string
		args []any
	}{
		"tudjiSpomeniciVlastitih": {tudjiSpomeniciVlastitih, k.uGranicama},
		"ranijaTudjaBrisanja":     {ranijaTudjaBrisanja, k.uGranicama},
		"zadnjaIspredBrisanja":    {zadnjaIspredBrisanja, zapis},
		"dokumentZapisaKojiOstaje": {dokumentZapisaKojiOstaje, []any{sql.Named("otisak", otisak), sql.Named("entitet", "prijave"),
			sql.Named("id", id), sql.Named("cvor", s.rec.Cvor()), sql.Named("kanal", kanal)}},
	} {
		// idx_versions_arhivirane ima samo brisanja, pa ga smije proći cijelog
		plan := strings.ReplaceAll(planUpita(t, s, p.upit, p.args), "SCAN z USING INDEX idx_versions_arhivirane", "")
		if strings.Contains(strings.ReplaceAll(plan, "SCAN CONSTANT ROW", ""), "SCAN ") {
			t.Errorf("%s čita cijelu tablicu:\n%s", naziv, plan)
		}
	}
	pocetak := time.Now()
	if _, err := s.PregledBrisanja(ctxRub, "mjerenja/16/2026"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(pocetak); d > 5*time.Second {
		t.Errorf("pregled brisanja na 50.000 redaka trajao %v", d)
	}
}

// napuniMjerenjima upiše n tuđih verzija mjerenja, svaku petu u drugom kanalu
func napuniMjerenjima(t *testing.T, s *Service, kanal string, n int) {
	t.Helper()
	err := s.uTransakciji(ctxRub, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctxRub, `INSERT INTO record_versions
			(version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'mjerenja', ?, 'cvor-a-ured', '', 0, '{}', '2026-05-01T00:00:00Z', 1, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for i := range n {
			ch := kanal
			if i%5 == 0 {
				ch = "mjerenja/3/2026"
			}
			if _, err := stmt.ExecContext(ctxRub, fmt.Sprintf("01960000-%04x-7000-8000-%012x", i>>16, i), fmt.Sprintf("r-%d", i), ch); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		_, err = s.db.ExecContext(ctxRub, `ANALYZE`)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// planUpita je plan upita, redak po redak
func planUpita(t *testing.T, s *Service, upit string, args []any) string {
	t.Helper()
	rows, err := s.db.QueryContext(ctxRub, "EXPLAIN QUERY PLAN "+upit, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, roditelj, x int
		var redak string
		if err := rows.Scan(&id, &roditelj, &x, &redak); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(redak + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return plan.String()
}

// Zapis koji je ured obrisao pa ponovno napisao na površini je živ, a nakon
// brisanja kanala ga nema. Pregled i brisanje ga zato broje u obrisane, a ne
// u one koji ostaju. Spomenik koji ne nosi cijeli sadržaj broj ne mijenja.
func TestBrisanjeKanalaBrojiZapisKojiNestaje(t *testing.T) {
	const kanal = "listovi/16/2026"
	for opis, c := range map[string]struct {
		spomenik         SpomenikZapisa
		obrisano, ostaje int
	}{
		"cijeli sadržaj": {NasSadrzaj, 2, 1},
		"dio sadržaja": {func(context.Context, *sql.Tx, ledger.Version, ledger.Version) (json.RawMessage, error) {
			return json.RawMessage(`{"id":"z"}`), nil
		}, 1, 2},
	} {
		t.Run(opis, func(t *testing.T) {
			s := rubniCvor(t, "laptop-a")
			if err := s.PrijaviBrisanje(PrijavaBrisanja{
				Za: func(string) (KoraciKanala, bool) {
					return KoraciKanala{Koraci: []KorakBrisanja{{Tablica: "zapisi", UKanalu: "@kanal <> ''", Ostaje: UvjetVlastito("zapisi", "zapisi.id")}}}, true
				},
				Spomenici: map[string]SpomenikZapisa{"zapisi": c.spomenik},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctxRub, `CREATE TABLE zapisi (id TEXT PRIMARY KEY); INSERT INTO zapisi VALUES ('vracen'), ('nas'), ('uredov')`); err != nil {
				t.Fatal(err)
			}
			ured := ledger.New(s.db, "cvor-a-ured")
			verzija(t, s, s.rec, kanal, "zapisi", "vracen", "prvi", false)
			verzija(t, s, ured, kanal, "zapisi", "vracen", "prvi", true)
			verzija(t, s, ured, kanal, "zapisi", "vracen", "drugi", false)
			verzija(t, s, s.rec, kanal, "zapisi", "nas", "moj", false)
			verzija(t, s, ured, kanal, "zapisi", "uredov", "njihov", false)
			if b := obrisiKanal(t, s, kanal); b.Zapisa != c.obrisano || b.OstajeZapisa != c.ostaje {
				t.Errorf("brisanje: %+v, treba obrisati %d i ostaviti %d", b, c.obrisano, c.ostaje)
			}
		})
	}
}
