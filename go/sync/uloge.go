package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Uloge su poslovi koje jedno računalo radi za cijelu mrežu. Koje uloge
// postoje zna aplikacija (PrijaviUloge); razmjena ih pamti na ovom
// računalu, a drugima ih javlja u znanju granice samo za prikaz: drugo
// računalo po njima ne radi ništa. Mijenjaju se samo na samom računalu.

// najviseUloga i najduljaUloga ograđuju prijavljene uloge, jer idu u
// granicu svakog razgovora
const (
	najviseUloga  = 16
	najduljaUloga = 32
)

// PrijaviUloge javlja razmjeni koje uloge aplikacija zna, redom kojim idu u
// granicu. Zove se jednom pri pokretanju, prije UcitajUloge. Bez prijave
// računalo nema uloga: ne javlja ih drugima i ne pamti tuđe. Oznaka je od
// malih slova, brojki i crtica.
func (s *Service) PrijaviUloge(poznate []string) error {
	if len(poznate) > najviseUloga {
		return fmt.Errorf("uloga je %d, a najviše ih smije biti %d", len(poznate), najviseUloga)
	}
	for i, u := range poznate {
		if u == "" || len(u) > najduljaUloga || strings.Trim(u, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return fmt.Errorf("neispravna oznaka uloge %q", u)
		}
		if slices.Contains(poznate[:i], u) {
			return fmt.Errorf("uloga %q je prijavljena dvaput", u)
		}
	}
	p := slices.Clone(poznate)
	s.poznate.Store(&p)
	return nil
}

// poznateUloge su prijavljene uloge (PrijaviUloge); bez prijave nijedna
func (s *Service) poznateUloge() []string {
	if p := s.poznate.Load(); p != nil {
		return *p
	}
	return nil
}

// poredaneUloge su uloge iz ukljucene redom poznatih; bez ijedne nil, pa
// granica ostaje bajt po bajt kakva je bila
func (s *Service) poredaneUloge(ukljucene func(string) bool) []string {
	var out []string
	for _, u := range s.poznateUloge() {
		if ukljucene(u) {
			out = append(out, u)
		}
	}
	return out
}

// UcitajUloge čita uključene uloge iz baze u memoriju, redom poznatih;
// postavljeno je false dok ih nitko nije zapisao (novi čvor ili baza od
// prije uloga).
func (s *Service) UcitajUloge(ctx context.Context) ([]string, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kljuc, vrijednost FROM uloge_cvora`)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	ukljucena := map[string]bool{}
	postavljeno := false
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, false, err
		}
		postavljeno = true
		ukljucena[k] = v == "1"
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	u := s.poredaneUloge(func(u string) bool { return ukljucena[u] })
	s.uloge.Store(&u)
	return slices.Clone(u), postavljeno, nil
}

// PostaviUloge zapisuje uloge i odmah ih primjenjuje: sljedeći satni krug
// već radi po njima. Svaka poznata uloga upisuje se kao '1' (uključena) ili
// '0'; uloga koju aplikacija nije prijavila je greška.
func (s *Service) PostaviUloge(ctx context.Context, ukljucene []string) error {
	if err := s.provjeriUloge(ukljucene); err != nil {
		return err
	}
	if err := s.zapisiUloge(ctx, ukljucene); err != nil {
		return err
	}
	u := s.poredaneUloge(func(u string) bool { return slices.Contains(ukljucene, u) })
	s.uloge.Store(&u)
	if f := s.naPromjenuUloga; f != nil {
		go f(slices.Clone(u))
	}
	return nil
}

// provjeriUloge odbija uloge koje se ne mogu zapisati: bez baze, ili
// uloga koju aplikacija nije prijavila
func (s *Service) provjeriUloge(ukljucene []string) error {
	if s.db == nil {
		return errors.New("baza nije otvorena")
	}
	for _, u := range ukljucene {
		if !slices.Contains(s.poznateUloge(), u) {
			return fmt.Errorf("nepoznata uloga %q", u)
		}
	}
	return nil
}

// zapisiUloge u jednoj transakciji upiše svaku poznatu ulogu kao '1' ili '0'
func (s *Service) zapisiUloge(ctx context.Context, ukljucene []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range s.poznateUloge() {
		v := "0"
		if slices.Contains(ukljucene, k) {
			v = "1"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO uloge_cvora (kljuc, vrijednost) VALUES (?, ?)
			ON CONFLICT(kljuc) DO UPDATE SET vrijednost = excluded.vrijednost`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// NaPromjenuUloga postavlja što se radi kad se uloge promijene (npr. upis
// primljenih izdanja kad čvor prestane izdavati prognozu).
func (s *Service) NaPromjenuUloga(f func([]string)) { s.naPromjenuUloga = f }

// TrenutneUloge vraća uključene uloge iz memorije, redom poznatih; prije
// učitavanja nijednu (nil).
func (s *Service) TrenutneUloge() []string {
	if u := s.uloge.Load(); u != nil {
		return slices.Clone(*u)
	}
	return nil
}

// OsvjeziSebe objavljuje zapis ovog čvora kad mu se naziv promijenio (npr.
// upisan je u gocop.toml nakon uparivanja). Drugi čvorovi naziv inače znaju
// samo iz uparivanja, pa bi zauvijek pamtili ime računala.
func (s *Service) OsvjeziSebe(ctx context.Context) error {
	if s.node.Name == "" {
		return nil
	}
	_, err := s.IzmijeniCvor(ctx, s.node.ID, func(stored *Peer) (*Peer, error) {
		// Bez zatečenog zapisa nema što ispraviti (zapis nastaje pri
		// uparivanju), a novi bi s praznim adresama pregazio javne adrese
		// koje su drugi upisali.
		if stored == nil || stored.Name == s.node.Name {
			return nil, nil
		}
		stored.Name = s.node.Name
		return stored, nil
	})
	return err
}
