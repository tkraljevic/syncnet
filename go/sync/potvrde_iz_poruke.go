package sync

// Opoziv i članstvo vrijede sami za sebe: potpisao ih je ključ mreže ili
// primatelj s ovlašću, a ne samo autor verzije koja ih nosi. Zato vrijede
// čim stignu, i kad verzija u kojoj su stigli ne može u knjigu: autor joj
// još nije poznat, ili pod njezinom oznakom već stoji drugi zapis. Takav
// opoziv ili članstvo ovo računalo upiše kao svoju verziju, pa ide i dalje.
// Zapis koji je u knjizi ne mijenja se.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"log"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// potvrdePoruke su opozivi, članstva i ovlasti iz verzija poruke. Potpis im
// ovdje nije provjeren.
type potvrdePoruke struct {
	opozivi  []Opoziv
	clanstva []syncnet.Membership
	ovlasti  []syncnet.Ovlast
}

// procitajPotvrde čita potvrde iz verzija pod čijom su oznakom zapisa.
// Opoziv vrijedi i iz arhivirane verzije, a članstvo i ovlast ne.
func procitajPotvrde(verzije []ledger.Version) (p potvrdePoruke) {
	for _, v := range verzije {
		switch v.Entity {
		case EntityOpozivi:
			var op Opoziv
			if json.Unmarshal(v.Payload, &op) == nil && op.ID == v.EntityID {
				p.opozivi = append(p.opozivi, op)
			}
		case EntityMemberships:
			var m syncnet.Membership
			if !v.Archived && json.Unmarshal(v.Payload, &m) == nil && m.DeviceID == v.EntityID {
				p.clanstva = append(p.clanstva, m)
			}
		case EntityOvlasti:
			var o syncnet.Ovlast
			if !v.Archived && json.Unmarshal(v.Payload, &o) == nil && o.DeviceID == v.EntityID {
				p.ovlasti = append(p.ovlasti, o)
			}
		}
	}
	return p
}

// upisiPotvrdeIzPoruke upiše valjane opozive i članstva iz stiglo kojih
// nema u knjizi, a neće ih donijeti ni upis verzija koje slijede (upis).
// Zove se prije tog upisa, s onim što je stiglo i prije ijedne provjere
// verzija: kad ne uspije, granica knjige još nije prešla preko njih, pa će
// stići opet. Bravu uzima (uzmi) samo kad ima što upisati.
func (s *Service) upisiPotvrdeIzPoruke(ctx context.Context, stiglo, upis []ledger.Version, uzmi func(context.Context) error) error {
	p := procitajPotvrde(stiglo)
	if len(p.opozivi)+len(p.clanstva) == 0 {
		return nil
	}
	if fali, err := s.potvrdeKojihNema(ctx, p, upis); err != nil || fali.prazno() {
		return err
	}
	if err := uzmi(ctx); err != nil {
		return err
	}
	defer s.pustiBravu()
	fali, err := s.potvrdeKojihNema(ctx, p, upis) // dok se čekala brava, mogle su stići drugim putem
	if err != nil || fali.prazno() {
		return err
	}
	if err := s.uTransakciji(ctx, func(tx *sql.Tx) error { return s.upisiPotvrde(ctx, tx, fali) }); err != nil {
		return err
	}
	log.Printf("razmjena: %d opoziva i %d članstava stiglo je u verzijama koje ne ulaze u knjigu, pa ih je ovo računalo upisalo kao svoje", len(fali.opozivi), len(fali.clanstva))
	s.javiPromjenuClanstva()
	return nil
}

func (p potvrdePoruke) prazno() bool { return len(p.opozivi)+len(p.clanstva) == 0 }

// potvrdeKojihNema su valjani opozivi i članstva iz p kojih nema u knjizi
// ni među verzijama koje upis u nju donosi. Izvan mreže nema nijedne.
func (s *Service) potvrdeKojihNema(ctx context.Context, p potvrdePoruke, upis []ledger.Version) (fali potvrdePoruke, err error) {
	poznata, err := s.ucitajClanstva(ctx)
	if errors.Is(err, errNijeClan) {
		return fali, nil
	}
	if err != nil {
		return fali, err
	}
	nove, err := s.nezauzete(ctx, upis)
	if err != nil {
		return fali, err
	}
	dolazi := procitajPotvrde(nove)
	if fali.opozivi, err = s.opoziviKojihNema(ctx, poznata, p, dolazi.opozivi); err != nil {
		return fali, err
	}
	fali.clanstva, err = s.clanstvaKojihNema(ctx, poznata.mreza, p.clanstva, dolazi.clanstva)
	return fali, err
}

// nezauzete su verzije čija je oznaka u knjizi slobodna, svaka oznaka
// jednom: samo njih upis stvarno zapiše. Gleda samo verzije s potvrdama.
func (s *Service) nezauzete(ctx context.Context, verzije []ledger.Version) ([]ledger.Version, error) {
	var out []ledger.Version
	vidjeno := map[string]bool{}
	for _, v := range verzije {
		bilo := vidjeno[v.VersionID]
		vidjeno[v.VersionID] = true
		if bilo || v.Entity != EntityOpozivi && v.Entity != EntityMemberships {
			continue
		}
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions WHERE version_id = ?`, v.VersionID).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			out = append(out, v)
		}
	}
	return out, nil
}

// opoziviKojihNema su opozivi iz p koji vrijede (opozivVrijedi), svaki
// jednom, a nisu ni u knjizi ni među onima koji dolaze upisom
func (s *Service) opoziviKojihNema(ctx context.Context, poznata *poznataClanstva, p potvrdePoruke, dolaze []Opoziv) ([]Opoziv, error) {
	var out []Opoziv
	primatelji, err := s.primateljiZaOpoziv(ctx, poznata, p)
	if err != nil {
		return nil, err
	}
	for _, op := range p.opozivi {
		if !opozivVrijedi(op, poznata.mreza, primatelji) || imaOpoziv(dolaze, op) || imaOpoziv(out, op) {
			continue
		}
		uKnjizi, err := sadrzajiVerzija[Opoziv](ctx, s.db, `SELECT payload FROM record_versions WHERE entity = ? AND entity_id = ?`, EntityOpozivi, op.ID)
		if err != nil {
			return nil, err
		}
		if !imaOpoziv(uKnjizi, op) {
			out = append(out, op)
		}
	}
	return out, nil
}

// imaOpoziv: među opozivima je op, ispravan. Pod istom oznakom zapisa može
// stajati i nešto drugo.
func imaOpoziv(opozivi []Opoziv, op Opoziv) bool {
	for _, x := range opozivi {
		if x.ID == op.ID && x.Potpis == op.Potpis && x.Ispravan() {
			return true
		}
	}
	return false
}

// opozivVrijedi: opoziv je ispravan, a potpisao ga je ključ mreže ili, kad
// je opoziv članstva, računalo s ovlašću za primanje (primatelji)
func opozivVrijedi(op Opoziv, mreza ed25519.PublicKey, primatelji map[string]bool) bool {
	return op.Ispravan() && (op.Potpisao(mreza) || op.Vrsta == OpozivClanstva && primatelji[op.Potpisnik])
}

// primateljiZaOpoziv su ključevi računala s ovlašću koja vrijedi
// (ovlastVrijedi): iz knjige i tablice, iz poznatih članstava koja su oni
// izdali i iz same poruke
func (s *Service) primateljiZaOpoziv(ctx context.Context, poznata *poznataClanstva, p potvrdePoruke) (map[string]bool, error) {
	potpisnici := map[string]bool{}
	for _, op := range p.opozivi {
		potpisnici[op.Potpisnik] = true
	}
	trazen := func(o syncnet.Ovlast) bool { return potpisnici[o.DeviceKey] }
	ovlasti, err := s.vazeceOvlasti(ctx, trazen)
	if err != nil {
		return nil, err
	}
	iz := p.ovlasti
	for _, clanstva := range [][]syncnet.Membership{poznata.sva, p.clanstva} {
		for _, m := range clanstva {
			if m.Primatelj != nil {
				iz = append(iz, *m.Primatelj)
			}
		}
	}
	out := map[string]bool{}
	for _, o := range append(ovlasti, s.valjaneOvlasti(ctx, poznata.mreza, iz, trazen)...) {
		out[o.DeviceKey] = true
	}
	return out, nil
}

// clanstvaKojihNema su članstva iz poruke koja sada vrijede, a knjiga ni
// upis (dolaze) nemaju ni njega ni kasnije izdano istog računala i ključa.
// Od više takvih u poruci uzima se zadnje izdano.
func (s *Service) clanstvaKojihNema(ctx context.Context, mreza ed25519.PublicKey, izPoruke, dolaze []syncnet.Membership) ([]syncnet.Membership, error) {
	uKnjizi, err := s.clanstvaUKnjizi(ctx)
	if err != nil {
		return nil, err
	}
	knjiga := &poznataClanstva{s: s, mreza: mreza, sva: append(uKnjizi, dolaze...)}
	var out []syncnet.Membership
	for _, m := range izPoruke {
		if !knjiga.vrijedi(ctx, m) || knjiga.imaNeStarije(m) {
			continue
		}
		knjiga.sva = append(knjiga.sva, m)
		out = append(out, m)
	}
	return zadnjaPoKljucu(out), nil
}

// imaNeStarije: poznato je članstvo istog imena i ključa, valjanog potpisa,
// koje nije izdano prije m
func (p *poznataClanstva) imaNeStarije(m syncnet.Membership) bool {
	for _, x := range p.potpisanaImena(m.DeviceID) {
		if x.DeviceKey == m.DeviceKey && !x.IssuedAt.Before(m.IssuedAt) {
			return true
		}
	}
	return false
}

// zadnjaPoKljucu su od članstava ona zadnja po imenu i ključu. Niz je takav
// da je svako sljedeće istog imena i ključa izdano kasnije.
func zadnjaPoKljucu(clanstva []syncnet.Membership) []syncnet.Membership {
	var out []syncnet.Membership
	mjesto := map[string]int{}
	for _, m := range clanstva {
		k := m.DeviceID + "\x00" + m.DeviceKey
		if i, ima := mjesto[k]; ima {
			out[i] = m
			continue
		}
		mjesto[k] = len(out)
		out = append(out, m)
	}
	return out
}

// upisiPotvrde upiše opozive i članstva u tablice i u knjigu, kao verzije
// ovog računala. Redak članstva mijenja samo kasnije izdano
// (redakJeNoviji), a u knjigu ide svako.
func (s *Service) upisiPotvrde(ctx context.Context, tx *sql.Tx, p potvrdePoruke) error {
	for _, op := range p.opozivi {
		if err := s.upisiOpoziv(ctx, tx, op); err != nil {
			return err
		}
	}
	for _, m := range p.clanstva {
		if err := s.upisiPrimljenoClanstvo(ctx, tx, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) upisiPrimljenoClanstvo(ctx context.Context, tx *sql.Tx, m syncnet.Membership) error {
	redak, err := scanMembership(tx.QueryRowContext(ctx, `SELECT `+stupciClanstva+` FROM memberships WHERE node_id = ?`, m.DeviceID))
	if err == nil && s.redakJeNoviji(redak, m) {
		_, err = s.rec.Record(ctx, tx, EntityMemberships, m.DeviceID, m)
		return err
	}
	return s.upisiClanstvo(ctx, tx, m) // bez retka, ili s retkom koji se ne da pročitati
}

// redakJeNoviji: redak tablice je članstvo valjanog potpisa koje nije
// izdano prije m. Redak piše svaki član, pa se bez potpisa ne gleda.
func (s *Service) redakJeNoviji(redak, m syncnet.Membership) bool {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	pub, err := syncnet.ParsePublicKey(redak.DeviceKey)
	return err == nil && network != nil && redak.Verify(network.Public, pub, redak.IssuedAt) == nil && !redak.IssuedAt.Before(m.IssuedAt)
}
