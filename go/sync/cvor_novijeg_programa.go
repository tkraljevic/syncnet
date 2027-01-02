package sync

// Uparivanje i uvoz potvrde čvor upišu samo na ovom računalu: članstvo se
// izda i zapiše, a zapis čvora ide u knjigu tek nakon razmjene
// (objava_cvora.go). Zapis koji je zadnji napisao noviji program ovaj ni tada
// ne prepisuje (ledger.ErrNovijaShema), i to se kaže.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// upisiCvorPrijema upiše čvor iz uparivanja ili potvrde samo na ovom
// računalu, i u istoj transakciji uz, kad ga ima. U knjigu zapis ide tek
// nakon razmjene (objava_cvora.go), osim čvora bezMreze (smijeOdmah).
// samoOvdje je istina kad je zapis čvora napisao noviji program, pa ga ovaj
// ni poslije ne smije dopuniti.
func (s *Service) upisiCvorPrijema(ctx context.Context, nodeID string, bezMreze bool, izmjena func(*Peer) (*Peer, error), uz func(*sql.Tx) error) (samoOvdje bool, err error) {
	_, err = s.izmijeniPodBravom(ctx, nodeID, izmjena, func(ctx context.Context, p Peer) error {
		odmah, err := s.smijeOdmah(ctx, p.NodeID, bezMreze)
		if samoOvdje = errors.Is(err, ledger.ErrNovijaShema); err != nil && !samoOvdje {
			return err
		}
		if odmah {
			return s.spremiCvorUz(ctx, p, uz)
		}
		return s.spremiSamoOvdje(ctx, p, uz)
	})
	return samoOvdje, err
}

// smijeOdmah: zapis čvora smije u knjigu i prije razmjene. Smije kad čvor
// prije uparivanja nije bio ni u jednoj mreži, a ni ovdje se za njega ne zna:
// tada noviji zapis o njemu nema nitko. Greška je ledger.ErrNovijaShema kad ga
// ovaj program ne smije pisati.
func (s *Service) smijeOdmah(ctx context.Context, nodeID string, bezMreze bool) (bool, error) {
	if err := s.rec.SmijePisati(ctx, s.db, EntityPeers, nodeID); err != nil {
		return false, err
	}
	ziv, err := zivUKnjizi(ctx, s.db, nodeID)
	return bezMreze && !ziv && err == nil, err
}

// spremiSamoOvdje upiše uz, a čvor p bez verzije u knjizi. Čvor kojeg knjiga
// nema dođe na popis ovog računala. Zapis koji knjiga ima ostaje kakav jest,
// a adrese kojih u njemu nema idu među naučene (naucene_adrese.go), koje ne
// putuju.
func (s *Service) spremiSamoOvdje(ctx context.Context, p Peer, uz func(*sql.Tx) error) error {
	if err := provjeriCvor(p); err != nil {
		return err
	}
	zatecen, err := s.GetPeer(ctx, p.NodeID)
	if err != nil {
		return err
	}
	var uKnjizi bool
	err = s.uTransakciji(ctx, func(tx *sql.Tx) (err error) {
		if uKnjizi, err = upisiBezKnjige(ctx, tx, p, zatecen); err != nil {
			return err
		}
		return upisiUz(tx, uz)
	})
	if err != nil || !uKnjizi {
		return err
	}
	sada := time.Now()
	for _, a := range s.adreseIzvanZapisa(p, *zatecen) {
		s.upisiNaucenu(ctx, p.NodeID, a, sada)
	}
	return nil
}

// upisiBezKnjige upiše čvor p u tablicu. Kad ga knjiga ima (uKnjizi), zapis
// ostaje kakav je zatečen, a mijenja se samo kad je zadnji put viđen.
func upisiBezKnjige(ctx context.Context, tx *sql.Tx, p Peer, zatecen *Peer) (uKnjizi bool, err error) {
	if zatecen == nil {
		p.CreatedAt = time.Now().UTC()
	} else if zatecen.PublicKey != p.PublicKey {
		return false, fmt.Errorf("%w: %s", ErrIstoImeDrugiKljuc, p.NodeID)
	} else if uKnjizi, err = zivUKnjizi(ctx, tx, p.NodeID); err != nil {
		return false, err
	}
	if uKnjizi {
		_, err = tx.ExecContext(ctx, `UPDATE peers SET last_seen = COALESCE(?, last_seen) WHERE node_id = ?`, utcIliNull(p.LastSeen), p.NodeID)
		return true, err
	}
	adrese, _ := json.Marshal(dedupe(bezTailscalea(p.Addresses))) // popis tekstova uvijek se da zapisati
	return false, upisiRedakCvora(ctx, tx, p, string(adrese))
}

// adreseIzvanZapisa su adrese čvora p kojih u zatečenom zapisu nema, izravne
// s portom pa adrese tunela
func (s *Service) adreseIzvanZapisa(p, zatecen Peer) []string {
	port := s.exchangePortOf(p)
	izravne, tuneli := izravneITuneli(p.Addresses, port)
	zapisane, zapisaniTuneli := izravneITuneli(zatecen.Addresses, port)
	zapisane = append(zapisane, zapisaniTuneli...)
	return slices.DeleteFunc(dedupe(append(izravne, tuneli...)), func(a string) bool { return slices.Contains(zapisane, a) })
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
