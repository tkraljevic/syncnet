package sync

import (
	"database/sql"
	"errors"
	"testing"
)

// Brisanje se prijavljuje jednom: druga prijava i prijava bez koraka se
// odbiju, a prva ostaje
func TestPrijavaBrisanjaJednom(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	if _, brise := s.prijavaBrisanja().Za("ocitanja/16/2026"); brise {
		t.Fatal("bez prijave se kanal da obrisati")
	}
	if err := s.PrijaviBrisanje(PrijavaBrisanja{}); err == nil {
		t.Error("prijava bez koraka je prošla")
	}
	prva := PrijavaBrisanja{Za: func(string) (KoraciKanala, bool) { return KoraciKanala{}, false }}
	if err := s.PrijaviBrisanje(prva); err != nil {
		t.Fatal(err)
	}
	druga := PrijavaBrisanja{Za: func(string) (KoraciKanala, bool) { return KoraciKanala{}, true }}
	if err := s.PrijaviBrisanje(druga); !errors.Is(err, ErrBrisanjePrijavljeno) {
		t.Errorf("druga prijava: %v", err)
	}
	if _, brise := s.prijavaBrisanja().Za("ocitanja/16/2026"); brise {
		t.Error("druga prijava je zamijenila prvu")
	}
}

// Brisanje ide po koracima koje je prijavila aplikacija: tablica koju
// razmjena ne zna broji se i briše, vlastiti redak ostaje, a kanal koji
// prijava ne briše javlja grešku. Prazan popis zapisa za obnovu ne smeta
// (SQLite prima prazan IN ()).
func TestBrisanjePoPrijaviAplikacije(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	if _, err := s.db.Exec(`CREATE TABLE biljeske_terena (id TEXT PRIMARY KEY, kanal TEXT)`); err != nil {
		t.Fatal(err)
	}
	kanal := "teren/16/2026"
	tudjaVerzija(t, s, kanal, "biljeske_terena", "b-1")
	tudjaVerzija(t, s, kanal, "biljeske_terena", "b-2")
	vlastitaVerzija(t, s, kanal, "biljeske_terena", "b-3")
	if _, err := s.db.Exec(`INSERT INTO biljeske_terena VALUES ('b-1', @k), ('b-2', @k), ('b-3', @k), ('b-4', 'teren/3/2026')`, sql.Named("k", kanal)); err != nil {
		t.Fatal(err)
	}
	if err := s.PrijaviBrisanje(PrijavaBrisanja{Za: func(k string) (KoraciKanala, bool) {
		if k != kanal {
			return KoraciKanala{}, false
		}
		return KoraciKanala{
			Koraci:    []KorakBrisanja{{Tablica: "biljeske_terena", UKanalu: "kanal = @mjesto", Ostaje: UvjetVlastito("biljeske_terena", "biljeske_terena.id")}},
			Argumenti: []any{sql.Named("mjesto", k)},
		}, true
	}}); err != nil {
		t.Fatal(err)
	}

	b := obrisiKanal(t, s, kanal)
	if b.Zapisa != 2 || b.OstajeZapisa != 1 || b.Verzija != 2 || b.OstajeVerzija != 1 {
		t.Errorf("brisanje: %+v", b)
	}
	var ostalo []string
	rows, err := s.db.Query(`SELECT id FROM biljeske_terena ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ostalo = append(ostalo, id)
	}
	if len(ostalo) != 2 || ostalo[0] != "b-3" || ostalo[1] != "b-4" {
		t.Errorf("ostalo na površini: %v", ostalo)
	}
	if _, err := s.PregledBrisanja(ctxRub, "ocitanja/16/2026"); err == nil {
		t.Error("kanal koji prijava ne briše: nema greške")
	}
}

// probnoBrisanje prijavi brisanje bez ijedne tablice: svaki kanal se da
// obrisati, a odlaze samo tuđe verzije i dokumenti. Testovi tako ne
// ovise o tablicama aplikacije.
func probnoBrisanje(t *testing.T, s ...*Service) {
	t.Helper()
	for _, c := range s {
		if err := c.PrijaviBrisanje(PrijavaBrisanja{
			Za:        func(string) (KoraciKanala, bool) { return KoraciKanala{}, true },
			Spomenici: map[string]SpomenikZapisa{"prijave": NasSadrzaj},
		}); err != nil {
			t.Fatal(err)
		}
	}
}
