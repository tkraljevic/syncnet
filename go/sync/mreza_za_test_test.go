package sync

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/tkraljevic/syncnet/go"
)

// mustClanstvo je članstvo koje čvor a ima zapisano za čvor b
func mustClanstvo(t *testing.T, a, b *Service) syncnet.Membership {
	t.Helper()
	m, err := a.getMembership(ctxRub, b.node.ID)
	if err != nil || m == nil {
		t.Fatalf("članstvo %s: %v", b.node.ID, err)
	}
	return *m
}

// getMembership je red tablice članstava za čvor nodeID, ili nil. Program
// članstvo bira iz knjige i tablice (izabranoClanstvo, myMembership).
func (s *Service) getMembership(ctx context.Context, nodeID string) (*syncnet.Membership, error) {
	m, err := scanMembership(s.db.QueryRowContext(ctx, `SELECT `+stupciClanstva+` FROM memberships WHERE node_id = ?`, nodeID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}
