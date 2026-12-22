package sync

// Uloge računala (preuzima, izdaje): zapis, učitavanje,
// stanje u memoriji i što se događa kad baza ne surađuje. Uloge su lokalne,
// pa se sve vidi na jednom čvoru.

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// probnePoznate su uloge koje testovi prijave kao aplikacija. Oznake idu žicom i u bazu, pa su doslovne.
var probnePoznate = []string{"izdaje", "preuzima"}

// prijaviProbneUloge prijavi probnePoznate, kao aplikacija pri pokretanju
func prijaviProbneUloge(t *testing.T, s *Service) {
	t.Helper()
	if err := s.PrijaviUloge(probnePoznate); err != nil {
		t.Fatal(err)
	}
}

// Nova baza nema uloga: učitavanje javlja da ih nitko nije postavio, a u
// memoriji nema ničega ni prije ni poslije učitavanja.
func TestUlogeNoveBazeNisuPostavljene(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	if u := s.TrenutneUloge(); u != nil {
		t.Errorf("prije učitavanja: %+v", u)
	}
	u, postavljeno, err := s.UcitajUloge(ctxRub)
	if err != nil || postavljeno || u != nil {
		t.Errorf("nova baza: %+v postavljeno=%v err=%v", u, postavljeno, err)
	}
}

// Postavljene uloge vrijede odmah (memorija), ostaju u bazi (novo
// učitavanje ih vrati) i javljaju se onome tko prati promjenu. Ponovno
// postavljanje prepisuje staro, ne dodaje.
func TestPostavljeneUlogeVrijedeIOstaju(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	javljeno := make(chan []string, 2)
	s.NaPromjenuUloga(func(u []string) { javljeno <- u })

	// zadane obrnutim redom vrijede redom poznatih
	for _, x := range []struct{ zadane, zeljene []string }{
		{[]string{"preuzima", "izdaje"}, []string{"izdaje", "preuzima"}},
		{[]string{"izdaje"}, []string{"izdaje"}},
		{nil, nil},
	} {
		zeljene := x.zeljene
		if err := s.PostaviUloge(ctxRub, x.zadane); err != nil {
			t.Fatal(err)
		}
		if u := s.TrenutneUloge(); !slices.Equal(u, zeljene) {
			t.Errorf("u memoriji %+v, postavljeno %+v", u, zeljene)
		}
		if u := <-javljeno; !slices.Equal(u, zeljene) {
			t.Errorf("javljeno %+v, postavljeno %+v", u, zeljene)
		}
		drugi := &Service{db: s.db}
		prijaviProbneUloge(t, drugi)
		u, postavljeno, err := drugi.UcitajUloge(ctxRub)
		if err != nil || !postavljeno || !slices.Equal(u, zeljene) {
			t.Errorf("iz baze %+v postavljeno=%v err=%v, postavljeno %+v", u, postavljeno, err, zeljene)
		}
		if !slices.Equal(drugi.TrenutneUloge(), zeljene) {
			t.Errorf("učitavanje nije osvježilo memoriju: %+v", drugi.TrenutneUloge())
		}
	}
	var redaka int
	if err := s.db.QueryRow(`SELECT count(*) FROM uloge_cvora`).Scan(&redaka); err != nil || redaka != 2 {
		t.Errorf("u tablici %d redaka (%v), očekivano 2", redaka, err)
	}
}

// Ključ koji program ne poznaje ne mijenja uloge, ali znači da je netko
// uloge zapisao; vrijednost različita od "1" je isključena uloga.
func TestNepoznatKljucUlogaSePreskace(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	if _, err := s.db.Exec(`INSERT INTO uloge_cvora (kljuc, vrijednost) VALUES ('crta', '1'), ('izdaje', 'da')`); err != nil {
		t.Fatal(err)
	}
	u, postavljeno, err := s.UcitajUloge(ctxRub)
	if err != nil || !postavljeno || u != nil {
		t.Errorf("%+v postavljeno=%v err=%v", u, postavljeno, err)
	}
}

// Kad se uloge ne mogu pročitati, učitavanje to javlja i ne dira uloge u
// memoriji: čvor radi po zadnjima koje je znao.
func TestUcitavanjeUlogaKadBazaNeSuradjuje(t *testing.T) {
	for ime, kvar := range map[string]string{
		"nema tablice": `DROP TABLE uloge_cvora`,
		// ključ NULL prođe u tablicu (PRIMARY KEY koji nije INTEGER), ali se ne čita kao tekst
		"ključ bez vrijednosti": `INSERT INTO uloge_cvora (kljuc, vrijednost) VALUES (NULL, '1')`,
		// prvi redak se pročita, drugi padne usred čitanja
		"čitanje pukne usred popisa": `DROP TABLE uloge_cvora;
			CREATE TABLE izvor_uloga (rb INTEGER PRIMARY KEY, kljuc TEXT, podatak TEXT);
			INSERT INTO izvor_uloga VALUES (1, 'preuzima', '"1"'), (2, 'izdaje', 'nije json');
			CREATE VIEW uloge_cvora AS SELECT kljuc, json_extract(podatak, '$') AS vrijednost FROM izvor_uloga ORDER BY rb`,
	} {
		t.Run(ime, func(t *testing.T) {
			s := rubniCvor(t, "cvor-a")
			zadnje := []string{"izdaje"}
			s.uloge.Store(&zadnje)
			if _, err := s.db.Exec(kvar); err != nil {
				t.Fatal(err)
			}
			u, postavljeno, err := s.UcitajUloge(ctxRub)
			if err == nil || postavljeno || u != nil {
				t.Errorf("%+v postavljeno=%v err=%v", u, postavljeno, err)
			}
			if !slices.Equal(s.TrenutneUloge(), zadnje) {
				t.Errorf("neuspjelo učitavanje promijenilo je uloge u memoriji: %+v", s.TrenutneUloge())
			}
		})
	}
}

// Uloge koje se ne zapišu ne vrijede ni u memoriji i nitko ne dobije
// vijest o promjeni: bez baze, bez transakcije, kad upis padne i kad
// potvrda transakcije padne.
func TestPostavljanjeUlogaKojeSeNeZapisu(t *testing.T) {
	otkazan, otkazi := context.WithCancel(ctxRub)
	otkazi()
	for ime, s := range map[string]struct {
		ctx  context.Context
		kvar func(t *testing.T, s *Service)
	}{
		"otkazan zahtjev": {otkazan, nil},
		"upis padne": {ctxRub, func(t *testing.T, s *Service) {
			kvarUpisa(t, s, "INSERT", "uloge_cvora", "NEW.kljuc = 'izdaje'")
		}},
		// odgođeni strani ključ prođe upis, a padne tek na potvrdi transakcije
		"potvrda padne": {ctxRub, func(t *testing.T, s *Service) {
			if _, err := s.db.Exec(`DROP TABLE uloge_cvora;
				CREATE TABLE roditelj_uloge (id TEXT PRIMARY KEY);
				CREATE TABLE uloge_cvora (kljuc TEXT PRIMARY KEY, vrijednost TEXT NOT NULL,
					roditelj TEXT DEFAULT 'nema' REFERENCES roditelj_uloge(id) DEFERRABLE INITIALLY DEFERRED)`); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(ime, func(t *testing.T) {
			c := rubniCvor(t, "cvor-a")
			if s.kvar != nil {
				s.kvar(t, c)
			}
			javljeno := false
			c.NaPromjenuUloga(func([]string) { javljeno = true })
			if err := c.PostaviUloge(s.ctx, probnePoznate); err == nil {
				t.Fatal("uloge su postavljene iako nisu zapisane")
			}
			if u := c.TrenutneUloge(); u != nil {
				t.Errorf("nezapisane uloge vrijede u memoriji: %+v", u)
			}
			if javljeno {
				t.Error("promjena je javljena iako je nema")
			}
		})
	}

	bezBaze := &Service{}
	if err := bezBaze.PostaviUloge(ctxRub, []string{"izdaje"}); err == nil || bezBaze.TrenutneUloge() != nil {
		t.Errorf("bez baze: %v, %+v", err, bezBaze.TrenutneUloge())
	}

	// uloga koju aplikacija nije prijavila ne zapisuje se
	c := rubniCvor(t, "cvor-a")
	if err := c.PostaviUloge(ctxRub, []string{"izdaje", "brise-sve"}); err == nil || c.TrenutneUloge() != nil {
		t.Errorf("nepoznata uloga: %v, %+v", err, c.TrenutneUloge())
	}
	var redaka int
	if err := c.db.QueryRow(`SELECT count(*) FROM uloge_cvora`).Scan(&redaka); err != nil || redaka != 0 {
		t.Errorf("uz nepoznatu ulogu u tablici %d redaka (%v)", redaka, err)
	}
}

// Prijava uloga: oznake od malih slova, brojki i crtica, svaka jednom i
// ograđene brojem i duljinom. Neispravna prijava ne mijenja prijavljene, a
// bez prijave računalo nema uloga, pa učita nijednu i ne pamti tuđe.
func TestPrijavaUloga(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	s.poznate.Store(nil)
	if _, err := s.db.Exec(`INSERT INTO uloge_cvora (kljuc, vrijednost) VALUES ('izdaje', '1')`); err != nil {
		t.Fatal(err)
	}
	if u, postavljeno, err := s.UcitajUloge(ctxRub); err != nil || !postavljeno || u != nil {
		t.Errorf("bez prijave: %+v postavljeno=%v err=%v", u, postavljeno, err)
	}
	if z := s.mojeZnanje(ctxRub); z.Uloge != nil {
		t.Errorf("bez prijave u znanju: %q", z.Uloge)
	}
	mnogo := make([]string, najviseUloga+1)
	for i := range mnogo {
		mnogo[i] = "u" + strings.Repeat("a", i)
	}
	for ime, poznate := range map[string][]string{
		"prazna":        {"izdaje", ""},
		"velika slova":  {"Izdaje"},
		"razmak":        {"izdaje prognozu"},
		"preduga":       {strings.Repeat("a", najduljaUloga+1)},
		"dvaput":        {"izdaje", "preuzima", "izdaje"},
		"previše uloga": mnogo,
	} {
		if err := s.PrijaviUloge(poznate); err == nil {
			t.Errorf("%s: prijava %q je prošla", ime, poznate)
		}
	}
	if s.poznateUloge() != nil {
		t.Errorf("neispravna prijava promijenila je poznate: %q", s.poznateUloge())
	}
	prijaviProbneUloge(t, s)
	if u, _, err := s.UcitajUloge(ctxRub); err != nil || !slices.Equal(u, []string{"izdaje"}) {
		t.Errorf("nakon prijave: %+v %v", u, err)
	}
	if !slices.Equal(s.poznateUloge(), probnePoznate) {
		t.Errorf("poznate: %q", s.poznateUloge())
	}
}
