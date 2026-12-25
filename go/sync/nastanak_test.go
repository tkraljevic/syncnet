package sync

// Popravak vremena nastanka izvan godina od 1. do 9999. za vrste koje je
// aplikacija zadala (PostaviPopravakNastanka): radi samo za njih, popravljena
// verzija ne prolazi kao potpisana, a ishod je isti na svakom računalu, i kad
// verzija stigne drugim putem ili drugi put.

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// popravljiva je vrsta zapisa kojoj testovi zadaju popravak
const popravljiva = "racuni"

// nemogucaVremena su vremena koja se daju poslati, a u UTC-u su izvan godina
var nemogucaVremena = []time.Time{nakraj, time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)}

// uzStroge je prijem od računala koje potpis prenosi
var uzStroge = prijem{put: "razmjena", strogo: true}

// redakVerzije je redak knjige kakav je u bazi, bez vremena primanja;
// prazno kad ga nema
func redakVerzije(t *testing.T, s *Service, id string) (out string) {
	t.Helper()
	err := s.db.QueryRow(`SELECT version_id || '/' || entity || '/' || entity_id || '/' || node_id || '/' || supersedes || '/' || archived || '/' ||
		payload || '/' || CAST(created_at AS TEXT) || '/' || schema_version || '/' || channel || '/' || potpis || '/' || kljuc_autora
		FROM record_versions WHERE version_id = ?`, id).Scan(&out)
	if err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	return out
}

// verzijaIzKnjige je verzija kakva je u knjizi
func verzijaIzKnjige(t *testing.T, s *Service, id string) ledger.Version {
	t.Helper()
	v, err := s.rec.Verzije(ctxRub, []string{id})
	if err != nil || len(v) != 1 {
		t.Fatalf("%s: verzija %s: %v (%v)", s.node.ID, id, v, err)
	}
	return v[0]
}

// saVremenom je verzija računala a nastala tada, po želji potpisana
// njegovim ključem nad tim vremenom
func saVremenom(t *testing.T, a *Service, vrsta, zapis string, potpisi bool, nastala time.Time) ledger.Version {
	t.Helper()
	v := potpisanaProbe(t, nil, a.node.ID, vrsta, zapis, `{"id":"`+zapis+`"}`)
	v.CreatedAt = nastala
	if potpisi {
		var err error
		if v.Potpis, v.KljucAutora, err = syncnet.PotpisiVerziju(a.node.key, Protocol, PodaciVerzije(v)); err != nil {
			t.Fatal(err)
		}
	}
	return v
}

func zapisiOd(verzije []ledger.Version) (out []string) {
	for _, v := range verzije {
		out = append(out, v.EntityID)
	}
	return out
}

// stigne je primanje verzija u razgovoru: provjera, pa upis pod bravom.
// Vraća zapise koji su prošli, one odbijene zauvijek i one koji čekaju.
func stigne(t *testing.T, s *Service, pr prijem, verzije ...ledger.Version) (prosle, odbijene, cekaju []string) {
	t.Helper()
	ispravne, krive, na := s.preskociNeispravne(ctxRub, pr, verzije)
	if _, err := s.primijeniPodBravom(ctxRub, ispravne, nil); err != nil {
		t.Fatal(err)
	}
	return zapisiOd(ispravne), zapisiOd(krive), zapisiOd(na)
}

// Popravak radi samo za vrste koje je aplikacija zadala, za živu verziju i za
// brisanje. Bez toga se verzija odbija. Kriv ili napola upisan potpis ne
// prolazi ni uz popravak, a ispravnoj se verziji ne mijenja ništa.
func TestPopravakNastankaSamoZadanimVrstama(t *testing.T) {
	for _, nastala := range nemogucaVremena {
		osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c")
		b, c := cl[0], cl[1]
		b.PostaviPopravakNastanka(popravljiva)
		zivi, brisanje := saVremenom(t, osn, popravljiva, "u1", false, nastala), saVremenom(t, osn, popravljiva, "u2", false, nastala)
		brisanje.Archived = true
		potpisana, druga := saVremenom(t, osn, popravljiva, "u3", true, nastala), saVremenom(t, osn, "mjerila", "s1", true, nastala)
		ispravna := saVremenom(t, osn, popravljiva, "u4", true, time.Now().UTC().Add(-time.Hour).Truncate(time.Second))
		drugoVrijeme, bezKljuca, samoKljuc := saVremenom(t, osn, popravljiva, "k1", true, nastala), saVremenom(t, osn, popravljiva, "k2", true, nastala), saVremenom(t, osn, popravljiva, "k3", true, nastala)
		drugoVrijeme.CreatedAt, bezKljuca.KljucAutora, samoKljuc.Potpis = nastala.AddDate(0, 0, 1), "", ""
		krivaOznaka := saVremenom(t, osn, popravljiva, "k4", false, nastala)
		krivaOznaka.VersionID = "ffffffff-ffff-7fff-bfff-ffffffffffff"
		sve := []ledger.Version{zivi, brisanje, potpisana, druga, ispravna, drugoVrijeme, bezKljuca, samoKljuc, krivaOznaka}

		prosle, odbijene, cekaju := stigne(t, b, uzStroge, sve...)
		if !slices.Equal(prosle, []string{"u1", "u2", "u3", "u4"}) || !slices.Equal(odbijene, []string{"s1", "k1", "k2", "k3"}) || len(cekaju) != 0 {
			t.Fatalf("prolaze %v, odbijene %v, čekaju %v", prosle, odbijene, cekaju)
		}
		if n := odbijenoVrijeme(t, b); n != 1 {
			t.Errorf("odbijeno zbog vremena %d, a treba samo nezadana vrsta", n)
		}
		for _, v := range []ledger.Version{zivi, brisanje, potpisana} {
			ima := verzijaIzKnjige(t, b, v.VersionID)
			izOznake, _ := ledger.VrijemeOznake(v.VersionID)
			if !ima.CreatedAt.Equal(izOznake) || ima.Potpis != "" || ima.KljucAutora != "" || ima.Archived != v.Archived || string(ima.Payload) != string(v.Payload) {
				t.Errorf("popravljena: %+v", ima)
			}
		}
		if ima := verzijaIzKnjige(t, b, ispravna.VersionID); !ima.CreatedAt.Equal(ispravna.CreatedAt) || ima.Potpis != ispravna.Potpis || ima.KljucAutora != ispravna.KljucAutora {
			t.Errorf("ispravna verzija promijenjena: %+v", ima)
		}

		prosle, odbijene, _ = stigne(t, c, uzStroge, zivi, brisanje, potpisana, ispravna)
		if !slices.Equal(prosle, []string{"u4"}) || !slices.Equal(odbijene, []string{"u1", "u2", "u3"}) || odbijenoVrijeme(t, c) != 3 {
			t.Errorf("bez zadanih vrsta prolaze %v, odbijene %v", prosle, odbijene)
		}
	}
}

// Popravljena verzija nikad ne prolazi kao potpisana, ni kad je potpis nad
// verzijom kakva je stigla vrijedio. Kod vrste čije se verzije bez potpisa ne
// primaju od autora koji potpisuje čeka isto kao kad ista verzija, već
// popravljena, stigne preko drugog računala. Uđe kad je autor popravi i
// ponovno potpiše, i to posvuda isto.
func TestPopravljenaNeProlaziKaoPotpisana(t *testing.T) {
	for _, nastala := range nemogucaVremena {
		osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c")
		izvorna := saVremenom(t, osn, popravljiva, "u1", true, nastala)
		popravljena, da := ledger.SNastankomIzOznake(izvorna)
		if !da {
			t.Fatal("nije popravljena")
		}
		ponovno := popravljena
		var err error
		if ponovno.Potpis, ponovno.KljucAutora, err = syncnet.PotpisiVerziju(osn.node.key, Protocol, PodaciVerzije(ponovno)); err != nil {
			t.Fatal(err)
		}
		for i, s := range cl {
			s.PostaviStrogePotpise(popravljiva)
			s.PostaviPopravakNastanka(popravljiva)
			// autor već potpisuje
			if prosle, _, _ := stigne(t, s, uzStroge, saVremenom(t, osn, "mjerila", "s1", true, time.Now().UTC())); len(prosle) != 1 {
				t.Fatal("potpisana verzija autora ne prolazi")
			}
			stigla := []ledger.Version{izvorna, popravljena}[i]
			if prosle, odbijene, cekaju := stigne(t, s, uzStroge, stigla); len(prosle)+len(odbijene) != 0 || !slices.Equal(cekaju, []string{"u1"}) {
				t.Errorf("%s: prolaze %v, odbijene %v, čekaju %v", s.node.ID, prosle, odbijene, cekaju)
			}
			if redakVerzije(t, s, izvorna.VersionID) != "" {
				t.Errorf("%s: verzija koja čeka je u knjizi", s.node.ID)
			}
			if prosle, _, _ := stigne(t, s, uzStroge, ponovno); len(prosle) != 1 {
				t.Errorf("%s: ponovno potpisana ne prolazi", s.node.ID)
			}
			vrijediPotpis(t, osn, Protocol, verzijaIzKnjige(t, s, izvorna.VersionID))
		}
		if b, c := redakVerzije(t, cl[0], izvorna.VersionID), redakVerzije(t, cl[1], izvorna.VersionID); b != c {
			t.Errorf("nije isto:\n%s\n%s", b, c)
		}
	}
}

// Redak u knjizi je isti bajt po bajt: kad verzija stigne razmjenom potpisana
// ili bez potpisa, preko računala koje ju je već popravilo, arhivom, provjerom
// kojom ide paket, drugi put, i kad je u knjizi bila od prije pa je popravljena pri pokretanju
func TestPopravljenaIstaSvakimPutem(t *testing.T) {
	for _, nastala := range nemogucaVremena {
		putovi := []string{"laptop-potpisana", "laptop-bez-potpisa", "laptop-preko-drugog", "laptop-arhiva", "laptop-paket", "laptop-pregled", "laptop-od-prije"}
		osn, cl := mrezaPotvrda(t, putovi...)
		v := saVremenom(t, osn, popravljiva, "u1", true, nastala)
		for _, s := range cl {
			s.SetWantsAll(true)
			s.PostaviPopravakNastanka(popravljiva)
		}
		uzPotpis, bez, preko, arhiva, paket, pregled, odPrije := cl[0], cl[1], cl[2], cl[3], cl[4], cl[5], cl[6]
		stigne(t, uzPotpis, uzStroge, v)
		stigne(t, bez, prijem{put: "razmjena"}, bezPotpisa([]ledger.Version{v})...)
		stigne(t, preko, uzStroge, verzijaIzKnjige(t, uzPotpis, v.VersionID))

		// knjiga izvoznika ima ispravno vrijeme, da verzija uđe u izvoz; u
		// arhivi i u paketu je zatim ono nemoguće
		if n, err := osn.rec.Apply(ctxRub, []ledger.Version{saVremenomSada(v)}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
		put := filepath.Join(t.TempDir(), "arhiva.db")
		if _, err := osn.ExportFile(ctxRub, put, []string{""}); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open(upravljacArhive, put)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE record_versions SET created_at = ? WHERE version_id = ?`, nastala.UTC(), v.VersionID); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := arhiva.ImportFile(ctxRub, put); err != nil {
			t.Fatal(err)
		}
		if ispravne, neispravnih := pregled.ispravneZaPregled([]ledger.Version{v}); len(ispravne) != 1 || neispravnih != 0 {
			t.Errorf("pregled paketa: ispravne %v, neispravnih %d", ispravne, neispravnih)
		}
		for _, s := range []*Service{paket, pregled} {
			ispravne, _, _ := s.preskociNeispravne(ctxRub, prijem{put: "uvoz"}, []ledger.Version{v})
			if n, err := s.primijeniPodBravom(ctxRub, ispravne, nil); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		// od prije: program koji vrijeme nije provjeravao upisao je sve, i potpis
		if n, err := odPrije.rec.Apply(ctxRub, []ledger.Version{saVremenomSada(v)}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
		nastalaU(t, odPrije, v.VersionID, nastala)
		if n, bezPotpisa, err := odPrije.rec.PopraviNastanak(ctxRub, popravljiva); n != 1 || len(bezPotpisa) != 1 || err != nil {
			t.Fatalf("popravljeno %d, bez potpisa %v (%v)", n, bezPotpisa, err)
		}

		zelim := redakVerzije(t, uzPotpis, v.VersionID)
		if zelim == "" {
			t.Fatal("verzije nema")
		}
		for _, s := range cl {
			if ima := redakVerzije(t, s, v.VersionID); ima != zelim {
				t.Errorf("%s:\n%s\na treba\n%s", s.node.ID, ima, zelim)
			}
			// drugi put, u oba oblika
			stigne(t, s, uzStroge, v, verzijaIzKnjige(t, uzPotpis, v.VersionID))
			if ima := redakVerzije(t, s, v.VersionID); ima != zelim {
				t.Errorf("%s, drugi put: %s", s.node.ID, ima)
			}
		}
	}
}

// saVremenomSada je ista verzija s ispravnim vremenom, uz isti potpis
func saVremenomSada(v ledger.Version) ledger.Version {
	v.CreatedAt = time.Now().UTC()
	return v
}

// Računalo koje je verziju odbilo prije nego što je aplikacija zadala vrstu
// ponovno je traži kad se pravilo čuvanja proširi, pa na kraju ima isto što i
// računalo koje ju je odmah popravilo
func TestPopravakNakonOdbijanja(t *testing.T) {
	cv := clanovi(t, "ured-a", "laptop-b", "laptop-c")
	a, b, c := cv[0], cv[1], cv[2]
	for _, s := range cv {
		s.SetWantsAll(true)
	}
	if _, err := b.db.Exec(`CREATE TABLE probno_pravilo (id INTEGER PRIMARY KEY, dana INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	pravilo := &probnoPravilo{}
	pravilo.dana.Store(30)
	b.PostaviPraviloPrihvata(pravilo)
	b.PripremiRupe(ctxRub)
	a.PostaviPopravakNastanka(popravljiva)
	c.PostaviPopravakNastanka(popravljiva)

	// b dobije izvornu verziju od računala koje ne popravlja i odbije je
	izvorna := saVremenom(t, a, popravljiva, "u1", false, nakraj)
	kljuc := ledger.FrontierKey(a.node.ID, "")
	if _, odbijene, _ := stigne(t, b, uzStroge, izvorna); len(odbijene) != 1 {
		t.Fatalf("odbijene %v", odbijene)
	}
	p := promjenaRupa{kljucevi: map[string]promjenaKljuca{kljuc: {odbijeno: r("", izvorna.VersionID)}}, ograda: b.ogradaSada()}
	if err := b.rupePodBravom(ctxRub, p, promjenaKljuca.prosiri); err != nil {
		t.Fatal(err)
	}
	stigne(t, a, uzStroge, izvorna)
	novija := saVremenom(t, a, popravljiva, "u2", false, time.Now().UTC())
	if n, err := a.rec.Apply(ctxRub, []ledger.Version{novija}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	stigne(t, b, uzStroge, novija) // granica je sad iznad odbijene
	razgovaraj(t, b, a)
	if redakVerzije(t, b, izvorna.VersionID) != "" {
		t.Fatal("bez proširenja pravila odbijena se ne traži")
	}

	b.PostaviPopravakNastanka(popravljiva)
	pravilo.dana.Store(60)
	b.PripremiRupe(ctxRub)
	razgovaraj(t, b, a)
	razgovaraj(t, c, a)
	if ima, zelim := redakVerzije(t, b, izvorna.VersionID), redakVerzije(t, c, izvorna.VersionID); ima != zelim || zelim == "" {
		t.Errorf("ima %q, a treba %q", ima, zelim)
	}
}

// Autor pri pokretanju popravi vrijeme i verziju ponovno potpiše. Potpis se
// dopiše računalu koje je vrijeme u svojoj knjizi već popravilo. Onome koje
// još nije dopiše se tek kad ga popravi i ponovno primi istu verziju.
func TestDopunaPotpisaPopravljenogNastanka(t *testing.T) {
	for _, nastala := range nemogucaVremena {
		cv := clanovi(t, "ured-a", "laptop-b", "laptop-c")
		autor, popravljeno, staro := cv[0], cv[1], cv[2]
		autor.PostaviStrogePotpise("users")
		v := zapisKorisnika(t, autor, "u1")
		for _, s := range cv {
			s.SetWantsAll(true)
			if s != autor {
				razgovaraj(t, s, autor)
			}
		}
		for _, s := range cv {
			nastalaU(t, s, v.VersionID, nastala)
		}
		if _, err := autor.db.Exec(`UPDATE record_versions SET primljeno = created_at WHERE version_id = ?`, v.VersionID); err != nil {
			t.Fatal(err)
		}
		popravi := func(s *Service) {
			t.Helper()
			if n, _, err := s.rec.PopraviNastanak(ctxRub, "users"); n != 1 || err != nil {
				t.Fatalf("%s: popravljeno %d (%v)", s.node.ID, n, err)
			}
		}
		popravi(autor)
		popravi(popravljeno)
		autor.rec.PostaviPotpisnika(autor.node.PotpisnikVerzija(Protocol))
		if n, err := autor.PotpisiVlastiteStare(ctxRub); n != 1 || err != nil {
			t.Fatalf("autor je potpisao %d (%v)", n, err)
		}
		potpisana := verzijaIzKnjige(t, autor, v.VersionID)
		vrijediPotpis(t, autor, Protocol, potpisana)
		potpisNakon := func(s *Service) string {
			t.Helper()
			if prosle, _, _ := stigne(t, s, uzStroge, potpisana); len(prosle) != 1 {
				t.Fatalf("%s: prolazi %v", s.node.ID, prosle)
			}
			return procitaniRedak(t, s, v.VersionID).Potpis
		}
		if potpisNakon(popravljeno) != potpisana.Potpis || potpisNakon(staro) != "" {
			t.Error("potpis mora ući samo u popravljen zapis")
		}
		popravi(staro)
		if potpisNakon(staro) != potpisana.Potpis {
			t.Error("nakon popravka potpis nije dopisan")
		}
	}
}

// Popravljena verzija dalje ide razmjenom kao svaka druga: treće računalo je
// dobije preko drugog, nitko ne ostavi rupu ni zapis odbijenog, a razmjena se
// smiri
func TestRazmjenaPopravljenogNastanka(t *testing.T) {
	cv := clanovi(t, "ured-a", "laptop-b", "laptop-c")
	a, b, c := cv[0], cv[1], cv[2]
	for _, s := range cv {
		s.SetWantsAll(true)
		s.PostaviPopravakNastanka("users")
	}
	v := zapisKorisnika(t, a, "u-1")
	nastalaU(t, a, v.VersionID, nakraj)
	if n, _, err := a.rec.PopraviNastanak(ctxRub, "users"); n != 1 || err != nil {
		t.Fatalf("popravljeno %d (%v)", n, err)
	}
	a.PripremiRupe(ctxRub)
	razgovaraj(t, b, a)
	razgovaraj(t, c, b)
	for _, s := range cv {
		if ima, zelim := redakVerzije(t, s, v.VersionID), redakVerzije(t, a, v.VersionID); ima != zelim || ima == "" {
			t.Errorf("%s: %s", s.node.ID, ima)
		}
		if rupe := rupeCvora(t, s); len(rupe) != 0 || odbijenoVrijeme(t, s) != 0 {
			t.Errorf("%s: rupe %v, na popisu odbijenog %d", s.node.ID, rupe, odbijenoVrijeme(t, s))
		}
	}
	for _, par := range [][2]*Service{{a, b}, {b, c}, {c, a}} {
		razgovaraj(t, par[0], par[1])
		if p, z := razgovaraj(t, par[0], par[1]); p.sent != 0 || z.sent != 0 {
			t.Errorf("%s i %s i dalje šalju: %d, %d", par[0].node.ID, par[1].node.ID, p.sent, z.sent)
		}
	}
}
