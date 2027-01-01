package sync

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Popis poznatih računala nastaje uparivanjem. Računalo primljeno na daljinu
// dobije samo članstvo: razmjenjuje, a zapisa o njemu nema nitko. Zato ga
// Stanje razmjene pokazuje po članstvu. Zapis mu se ne upisuje, ni ovdje ni
// kod njega samog: tko kasni s razmjenom upisao bi ga bez adresa i naziva, i
// to bi kao najnovije pregazilo ono što ostali o njemu već znaju.

// clanoviBezZapisa su članovi mreže s važećim članstvom kojih nema među
// poznatim računalima; ime im je oznaka računala, jer članstvo naziv ne nosi.
// Računalo koje je promijenilo oznaku, a ključ mu je isti, na popisu je jednom:
// po zapisu, a bez njega po najnovijem članstvu (clanovi idu od najstarijeg).
func (s *Service) clanoviBezZapisa(ctx context.Context, poznati []Peer, clanovi []Member) []Peer {
	ima := map[string]bool{s.node.ID: true, s.node.PublicKey(): true}
	for _, p := range poznati {
		ima[p.NodeID], ima[p.PublicKey] = true, true
	}
	var out []Peer
	for _, m := range slices.Backward(clanovi) {
		if !m.Valid || ima[m.DeviceID] || ima[m.DeviceKey] || s.maknutoSPopisa(ctx, m.DeviceID, m.IssuedAt) {
			continue
		}
		ima[m.DeviceID], ima[m.DeviceKey] = true, true
		out = append(out, Peer{NodeID: m.DeviceID, PublicKey: m.DeviceKey, CreatedAt: m.IssuedAt})
	}
	return out
}

// maknutoSPopisa kaže je li netko maknuo računalo s popisa otkad ima ovo
// članstvo (od clanOd). Uz novo ili obnovljeno članstvo opet se pokazuje: tko
// ga ne želi u mreži, opozove članstvo. Kad se knjiga ne da pročitati, računalo
// se ne pokazuje.
func (s *Service) maknutoSPopisa(ctx context.Context, id string, clanOd time.Time) bool {
	var obrisan bool
	var kad time.Time
	err := s.db.QueryRowContext(ctx, `SELECT archived, created_at FROM record_versions
		WHERE entity = ? AND entity_id = ? AND `+ledger.UvjetVremena("created_at")+` ORDER BY version_id DESC LIMIT 1`, EntityPeers, id).Scan(&obrisan, &kad)
	if err != nil {
		return !errors.Is(err, sql.ErrNoRows)
	}
	return obrisan && !kad.Before(clanOd)
}

// pozivatelj je računalo koje je nazvalo. Od člana čijeg zapisa ovdje nema
// vraća se samo oznaka, da Stanje razmjene zna kad je zadnji put razmijenio.
// nil kad računalo nije član ili se popis ne da pročitati.
func (s *Service) pozivatelj(ctx context.Context, c *syncnet.Conn) *Peer {
	p, err := s.peerByKey(ctx, c.PeerKey, c.Vjerodajnice)
	if p != nil || err != nil {
		return p
	}
	id, err := s.oznakaDokazanog(ctx, c.PeerKey, c.Vjerodajnice)
	if err != nil || id == "" {
		return nil
	}
	return &Peer{NodeID: id}
}
