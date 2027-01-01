package sync

// Zapis čvora koji je zadnji napisao noviji program ovaj ne prepisuje
// (ledger.ErrNovijaShema). Uparivanje i uvoz potvrde zbog toga ne staju:
// članstvo se izda i zapiše, a kako do čvora doći pamti se samo ovdje.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// upisiCvorPrijema je IzmijeniCvor koji u istoj transakciji upiše i uz, kad
// ga ima. Kad je zapis čvora napisao noviji program, zapis ostaje kakav
// jest, uz se svejedno upiše, a samoOvdje je istina (spremiSamoOvdje).
func (s *Service) upisiCvorPrijema(ctx context.Context, nodeID string, izmjena func(*Peer) (*Peer, error), uz func(*sql.Tx) error) (samoOvdje bool, err error) {
	_, err = s.izmijeniPodBravom(ctx, nodeID, izmjena, func(ctx context.Context, p Peer) error {
		err := s.spremiCvorUz(ctx, p, uz)
		if !errors.Is(err, ledger.ErrNovijaShema) {
			return err
		}
		samoOvdje = true
		return s.spremiSamoOvdje(ctx, p, uz)
	})
	return samoOvdje, err
}

// spremiSamoOvdje upiše uz, a čvor p bez verzije u knjizi: čvor kojeg nema
// na popisu dođe na popis ovog računala, a adrese kojih u njegovu zapisu nema
// idu među naučene (naucene_adrese.go), koje ne putuju
func (s *Service) spremiSamoOvdje(ctx context.Context, p Peer, uz func(*sql.Tx) error) error {
	port := s.exchangePortOf(p)
	izravne, tuneli := izravneITuneli(p.Addresses, port)
	uZapisu := map[string]bool{}
	zatecen, err := s.GetPeer(ctx, p.NodeID)
	if err != nil {
		return err
	}
	if zatecen != nil {
		poznate, _ := izravneITuneli(zatecen.Addresses, port)
		for _, a := range poznate {
			uZapisu[a] = true
		}
	}
	adrese, _ := json.Marshal(dedupe(tuneli)) // popis tekstova uvijek se da zapisati
	err = s.uTransakciji(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO peers (node_id, name, public_key, addresses, is_bootstrap, last_seen, last_sync, last_sync_note, created_at)
			VALUES (?, ?, ?, ?, ?, ?, NULL, '', ?)
			ON CONFLICT(node_id) DO UPDATE SET last_seen = COALESCE(excluded.last_seen, last_seen)
		`, p.NodeID, p.Name, p.PublicKey, string(adrese), boolInt(p.IsBootstrap), utcIliNull(p.LastSeen), time.Now().UTC()); err != nil {
			return err
		}
		return upisiUz(tx, uz)
	})
	if err != nil {
		return err
	}
	sada := time.Now()
	for _, a := range slices.DeleteFunc(dedupe(izravne), func(a string) bool { return uZapisu[a] }) {
		s.upisiNaucenu(ctx, p.NodeID, a, sada)
	}
	return nil
}

// upisiUz upiše uz, kad ga ima
func upisiUz(tx *sql.Tx, uz func(*sql.Tx) error) error {
	if uz == nil {
		return nil
	}
	return uz(tx)
}

// ishodPrijema je ishod prijema drugog čvora: članstvo koje mu se predaje, ili
// razlog zašto ga ovaj čvor ne smije izdati. samoOvdje: podaci o tom čvoru
// zapisani su samo ovdje (upisiCvorPrijema).
type ishodPrijema struct {
	clanstvo  *syncnet.Membership
	razlog    error
	samoOvdje bool
}
