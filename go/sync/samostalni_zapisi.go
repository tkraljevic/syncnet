package sync

// Zapisi aplikacije koji vrijede sami za sebe. Kao opoziv i članstvo
// (potvrde_iz_poruke.go), i aplikacija može imati zapis koji vrijedi po
// vlastitom potpisu, a ne po autoru verzije koja ga nosi, npr. odluku
// potpisanu ključem mreže (syncnet.PotvrdaPrava). Biblioteka takve zapise ne
// poznaje, pa joj aplikacija prijavi entitet i provjeru.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// ProvjeraZapisa kaže vrijedi li zapis iz verzije v sam za sebe i vraća
// njegov sadržaj u obliku u kojem ga aplikacija piše. Dvije verzije istog
// zapisa moraju dati isti sadržaj bajt po bajt i kad im se razlikuje ono što
// potpis ne pokriva (nepoznata polja, zona vremena, zapis potpisa): po njemu
// se zna da je zapis već u knjizi.
//
// Bez sadržaja zapis ne vrijedi. Ne vrijedi ni dok mu je vrijeme
// (ledger.PostaviVrijemeZapisa) predaleko ispred ovog sata: verzija koju bi
// ovo računalo sad napisalo bila bi neispravna.
//
// Smije gledati samo v.EntityID, v.Archived i v.Payload: autor verzije, njezino
// vrijeme i oznaka nisu provjereni. Koji ključevi vrijede, odlučuje
// aplikacija. Zove se i više puta za isti zapis, i iz više razmjena odjednom.
type ProvjeraZapisa func(ctx context.Context, v ledger.Version) (sadrzaj json.RawMessage, vrijedi bool)

// Greške prijave samostalnog zapisa
var (
	ErrEntitetPrijavljen = errors.New("entitet je već prijavljen kao samostalan zapis")
	ErrEntitetBiblioteke = errors.New("entitet pripada biblioteci")
	ErrNepotpunaProvjera = errors.New("prijava samostalnog zapisa nije potpuna")
)

// entitetiBiblioteke imaju svoja pravila, pa ih aplikacija ne prijavljuje
var entitetiBiblioteke = []string{EntityPeers, EntityOpozivi, EntityMemberships, EntityOvlasti, EntityZahtjeviObnove}

// PrijaviSamostalne prijavi entitet čiji zapisi vrijede sami za sebe. Kad
// verzija koja takav zapis nosi ne može u knjigu, računalo ga upiše kao svoju
// verziju u zajednički kanal i preda ga na površinu (OnApplied), pa vrijedi
// odmah i ide dalje. Zove se prije Serve.
//
// Zapis se upiše i kad ga Accept odbija i kad je verzija koja ga nosi u
// drugom kanalu: samo zajednički kanal ide svima.
//
// Nova verzija nosi današnje vrijeme. Zato ovako smije samo entitet u kojem
// površina ne gleda koja je verzija zadnja, nego sve verzije zapisa ili sam
// sadržaj. Svaka odluka treba svoju oznaku, ili pravilo po kojem je sažimanje
// čuva (ledger.ZadrziPo). To pravilo mora gledati cijeli sadržaj ("$"), a ne
// potpis u njemu: verzija s istim potpisom i drugim sadržajem ne vrijedi, a
// inače bi pri sažimanju zamijenila onu koja vrijedi. Starija od dviju odluka pod istom oznakom inače bi,
// kad je sažimanje obriše, a stigne opet, ušla kao najnovija. Isto se može
// vratiti i zapis obrisan iz knjige.
//
// Površinu tog entiteta aplikacija mora moći obnoviti iz knjige: kad je
// OnApplied vratio grešku, isti zapis joj se više ne predaje. Polja koja
// program ne zna u nju se ne prepisuju (ledger.BezPrijenosaPolja), jer ih
// potpis ne pokriva.
func (s *Service) PrijaviSamostalne(entitet string, provjera ProvjeraZapisa) error {
	switch {
	case entitet == "" || provjera == nil:
		return ErrNepotpunaProvjera
	case slices.Contains(entitetiBiblioteke, entitet):
		return fmt.Errorf("%w: %s", ErrEntitetBiblioteke, entitet)
	case s.samostalni[entitet] != nil:
		return fmt.Errorf("%w: %s", ErrEntitetPrijavljen, entitet)
	}
	if s.samostalni == nil {
		s.samostalni = map[string]ProvjeraZapisa{}
	}
	s.samostalni[entitet] = provjera
	ledger.BezPrijenosaPolja(entitet)
	return nil
}

// samostalneMedju su verzije entiteta koje je aplikacija prijavila
func (s *Service) samostalneMedju(verzije []ledger.Version) (out []ledger.Version) {
	for _, v := range verzije {
		if s.samostalni[v.Entity] != nil && strings.TrimSpace(v.EntityID) != "" {
			out = append(out, v)
		}
	}
	return out
}

// samostalniKojihNema su zapisi iz stiglo koji vrijede sami za sebe, a nema
// ih ni u knjizi ni među verzijama koje u nju upravo ulaze (nove). Svaki je
// jednom, sa sadržajem iz provjere. Verziju koja i sama ulazi ne provjerava.
func (s *Service) samostalniKojihNema(ctx context.Context, stiglo, nove []ledger.Version) (out []ledger.Version, err error) {
	ulazi := poOznaci(nove)
	poznati := map[string]map[string]bool{}
	for _, v := range stiglo {
		if istiZapis(ulazi[v.VersionID], v) {
			continue
		}
		sadrzaj := s.sadrzajSamostalnog(ctx, v)
		if sadrzaj == "" {
			continue
		}
		zapis := v.Entity + "\x00" + v.EntityID
		if poznati[zapis] == nil {
			if poznati[zapis], err = s.poznatiSadrzaji(ctx, v, nove); err != nil {
				return nil, err
			}
		}
		if !poznati[zapis][sadrzaj] {
			poznati[zapis][sadrzaj] = true
			out = append(out, ledger.Version{Entity: v.Entity, EntityID: v.EntityID, Payload: json.RawMessage(sadrzaj)})
		}
	}
	return out, nil
}

// sadrzajSamostalnog je sadržaj iz provjere u obliku u kojem ga knjiga
// zapiše, da se zapis prepozna i kad ga provjera vrati drukčije složenog.
// Prazan je kad zapis ne vrijedi ili sadržaj nije JSON.
func (s *Service) sadrzajSamostalnog(ctx context.Context, v ledger.Version) string {
	sadrzaj, vrijedi := s.samostalni[v.Entity](ctx, v)
	if !vrijedi || len(sadrzaj) == 0 {
		return ""
	}
	b, err := json.Marshal(sadrzaj)
	if err != nil {
		return ""
	}
	if v.Payload = b; ledger.ZapisIspred(v, ledger.Sada()) {
		return ""
	}
	return string(b)
}

// poznatiSadrzaji su sadržaji zapisa iz v koji vrijede, a u zajedničkom
// kanalu knjige su ili ulaze s novima. Verziju s nečitljivim vremenom History preskoči, pa se ne
// broji: ona ni drugima ne ide.
func (s *Service) poznatiSadrzaji(ctx context.Context, v ledger.Version, nove []ledger.Version) (map[string]bool, error) {
	verzije, err := s.rec.History(ctx, v.Entity, v.EntityID)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, x := range slices.Concat(verzije, nove) {
		if x.Entity != v.Entity || x.EntityID != v.EntityID || x.Channel != "" {
			continue
		}
		if sadrzaj := s.sadrzajSamostalnog(ctx, x); sadrzaj != "" {
			out[sadrzaj] = true
		}
	}
	return out, nil
}

// poOznaci su verzije po oznaci verzije
func poOznaci(verzije []ledger.Version) map[string]ledger.Version {
	out := map[string]ledger.Version{}
	for _, v := range verzije {
		out[v.VersionID] = v
	}
	return out
}

// istiZapis: verzije nose isti zapis s istim sadržajem
func istiZapis(a, b ledger.Version) bool {
	return a.Entity == b.Entity && a.EntityID == b.EntityID && a.Archived == b.Archived && string(a.Payload) == string(b.Payload)
}

// upisiSamostalne upiše zapise kao verzije ovog računala i vraća njihove
// oznake; i iza verzije novije sheme (ledger.RecordPotpisan)
func (s *Service) upisiSamostalne(ctx context.Context, tx *sql.Tx, zapisi []ledger.Version) (oznake []string, err error) {
	for _, z := range zapisi {
		id, err := s.rec.RecordPotpisan(ctx, tx, z.Entity, z.EntityID, z.Payload)
		if err != nil {
			return nil, err
		}
		oznake = append(oznake, id)
	}
	return oznake, nil
}

// samostalneNaPovrsinu preda upisane verzije aplikaciji. Greška ide samo u
// dnevnik: verzije su u knjizi, a površinu iz nje obnavlja aplikacija.
func (s *Service) samostalneNaPovrsinu(ctx context.Context, oznake []string) {
	if len(oznake) == 0 {
		return
	}
	log.Printf("razmjena: %d zapisa koji vrijede sami za sebe stiglo je u verzijama koje ne ulaze u knjigu, pa ih je ovo računalo upisalo kao svoje", len(oznake))
	if s.onApplied == nil {
		return
	}
	verzije, err := s.rec.Verzije(ctx, oznake)
	if err == nil {
		err = s.onApplied(ctx, verzije)
	}
	if err != nil {
		log.Printf("razmjena: zapisi koje je ovo računalo upisalo kao svoje nisu na površini: %v", err)
	}
}
