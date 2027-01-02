package sync

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// PotpisiVlastiteStare potpiše stare nepotpisane verzije prava i mreže
// pod imenom ovog računala: entitete iz
// PostaviStrogePotpise, potpisnikom knjige. Primatelj takvu verziju bez
// potpisa od autora koji već potpisuje ne prima (nepotpisana), pa je novo
// računalo inače ne bi dobilo nikad. Zove se pri pokretanju, iza
// PostaviStrogePotpise; uzima bravu upisa, pa smije i dok razmjena radi.
//
// Potpisuju se samo verzije bez vremena primanja: one otprije 0.0.70 i one
// koje je ovo računalo poslije upisalo bez potpisa, na primjer naredbom
// pokrenutom bez datoteke ključa. Za starije se iz knjige ne vidi tko ih je
// napisao. Zato bez potpisa ostaju sve kad pod ovim imenom postoji članstvo
// s drugim ključem (drugiKljucPodImenom) ili kad se članstva ne daju
// pročitati. Bez potpisa ostaju i vlastite verzije koje su bez ključa
// upisala izdanja 0.0.70–0.0.92, jer su im upisivala i vrijeme primanja.
// Svaka naknadno potpisana verzija zapiše se u dnevnik, da se može
// pregledati. Zapiše se i koliko je zapisa ostalo bez potpisa.
func (s *Service) PotpisiVlastiteStare(ctx context.Context) (int, error) {
	entiteti := slices.Sorted(maps.Keys(s.strogiEntiteti))
	if len(entiteti) == 0 {
		return 0, nil
	}
	if err := s.uzmiBravu(ctx); err != nil {
		return 0, err
	}
	defer s.pustiBravu()
	drugi, err := s.drugiKljucPodImenom(ctx)
	if err != nil {
		return 0, fmt.Errorf("članstva ovog računala ne daju se pročitati, pa verzije upisane bez potpisa ostaju bez njega: %w", err)
	}
	if drugi {
		return 0, s.javiBezPotpisa(ctx, entiteti, " Program ih ne potpisuje sam, jer pod istim imenom postoji članstvo s drugim ključem.")
	}
	n, err := s.rec.PotpisiVlastiteStare(ctx, entiteti, func(v ledger.Version) {
		log.Printf("razmjena: naknadno potpisana verzija pod imenom ovog računala: %.80q/%.80q, verzija %.80q, napisana %s",
			v.Entity, v.EntityID, v.VersionID, v.CreatedAt.UTC().Format("2006-01-02 15:04:05"))
	})
	return n, errors.Join(err, s.javiBezPotpisa(ctx, entiteti, ""))
}

// javiBezPotpisa zapiše u dnevnik koliko zapisa pod imenom ovog računala
// nema potpis i što s njima napraviti; razlog se doda iza broja
func (s *Service) javiBezPotpisa(ctx context.Context, entiteti []string, razlog string) error {
	n, err := s.rec.BrojStarihBezPotpisa(ctx, entiteti)
	if n > 0 {
		log.Printf("razmjena: zapisi prava i mreže pod imenom ovog računala koji nemaju potpis: %d.%s Druga računala ih možda ne prime. Zapis se popravi kad ga na ovom računalu provjeriš i ponovno spremiš.", n, razlog)
	}
	return err
}

// drugiKljucPodImenom: postoji članstvo pod imenom ovog računala s drugim
// ključem. U mreži se broje samo članstva s valjanim potpisom ključa mreže
// (potpisanaImena), i istekla: ponovna instalacija s novim ključem uvijek
// ostavi takvo, a lažno članstvo koje može napisati bilo koji član ne može
// spriječiti potpis. Računalo koje nije ni u jednoj mreži nema čime
// provjeriti potpis, pa broji svako članstvo iz knjige i tablice.
func (s *Service) drugiKljucPodImenom(ctx context.Context) (bool, error) {
	var clanstva []syncnet.Membership
	p, err := s.ucitajClanstva(ctx)
	switch {
	case err == nil:
		clanstva = p.potpisanaImena(s.node.ID)
	case errors.Is(err, errNijeClan):
		if clanstva, err = s.clanstvaBezMreze(ctx); err != nil {
			return false, err
		}
	default:
		return false, err
	}
	return imaDrugiKljuc(clanstva, s.node.ID, s.node.PublicKey()), nil
}

// imaDrugiKljuc: među članstvima je jedno pod imenom id s ključem koji nije
// kljuc
func imaDrugiKljuc(clanstva []syncnet.Membership, id, kljuc string) bool {
	for _, m := range clanstva {
		if m.DeviceID == id && m.DeviceKey != kljuc {
			return true
		}
	}
	return false
}

// clanstvaBezMreze su sva članstva iz knjige i tablice, bez provjere
// potpisa: računalo koje nije ni u jednoj mreži nema ključ mreže. Ime i ključ
// iz retka koji se inače ne da pročitati također se gledaju.
func (s *Service) clanstvaBezMreze(ctx context.Context) ([]syncnet.Membership, error) {
	uKnjizi, err := s.clanstvaUKnjizi(ctx)
	if err != nil {
		return nil, err
	}
	uTablici, necitljiva, err := tablicaClanstava.redovi(ctx, s, s.db, `ORDER BY node_id`)
	if err != nil {
		return nil, err
	}
	return slices.Concat(uKnjizi, uTablici, necitljiva), nil
}
