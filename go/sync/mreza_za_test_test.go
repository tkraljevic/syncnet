package sync

import (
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
