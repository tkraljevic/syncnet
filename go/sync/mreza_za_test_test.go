package sync

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
	"github.com/tkraljevic/syncnet/go/ledger"
)

const dan = 24 * time.Hour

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

// sPovrsinom: čvor primljene zapise mreže stavlja i u tablice, kao aplikacija
func sPovrsinom(s *Service) {
	s.OnApplied(func(ctx context.Context, vv []ledger.Version) error {
		return ispitnabaza.PrimijeniMrezu(ctx, s.db, s.rec, vv)
	})
}

// ponovnoPokrenut je novi servis nad istom bazom i ključem
func ponovnoPokrenut(t *testing.T, s *Service) *Service {
	t.Helper()
	n, err := NewService(s.db, ledger.New(s.db, s.node.ID), s.node, Ports{})
	if err != nil {
		t.Fatal(err)
	}
	n.PostaviPretplate(pretplateNa(n))
	return n
}

// potpisanoClanstvo je članstvo koje ključ mreže priv potpiše s
// proizvoljnim trenutkom izdavanja i isteka (kanonski oblik v1,
// syncnet.Membership.signedBytes)
func potpisanoClanstvo(t *testing.T, priv ed25519.PrivateKey, id string, kljuc ed25519.PublicKey, izdano, istek time.Time) syncnet.Membership {
	t.Helper()
	m := syncnet.Membership{Network: syncnet.PublicKeyString(priv.Public().(ed25519.PublicKey)), DeviceID: id,
		DeviceKey: syncnet.PublicKeyString(kljuc), IssuedBy: "racunalo-x", IssuedAt: izdano.UTC().Truncate(time.Second), ExpiresAt: istek.UTC().Truncate(time.Second)}
	b, err := json.Marshal(struct {
		V         int    `json:"v"`
		Network   string `json:"network"`
		DeviceID  string `json:"deviceId"`
		DeviceKey string `json:"deviceKey"`
		IssuedBy  string `json:"issuedBy"`
		IssuedAt  int64  `json:"issuedAt"`
		ExpiresAt int64  `json:"expiresAt"`
	}{1, m.Network, m.DeviceID, m.DeviceKey, m.IssuedBy, m.IssuedAt.Unix(), m.ExpiresAt.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))
	return m
}

// potpisanaOvlast je ovlast za primanje koju ključ mreže priv potpiše s
// proizvoljnim trenutkom izdavanja i isteka (syncnet.Ovlast.signedBytes)
func potpisanaOvlast(t *testing.T, priv ed25519.PrivateKey, id string, kljuc ed25519.PublicKey, izdano, istek time.Time) syncnet.Ovlast {
	t.Helper()
	o := syncnet.Ovlast{Network: syncnet.PublicKeyString(priv.Public().(ed25519.PublicKey)), DeviceID: id,
		DeviceKey: syncnet.PublicKeyString(kljuc), IssuedBy: "racunalo-x", IssuedAt: izdano.UTC().Truncate(time.Second), ExpiresAt: istek.UTC().Truncate(time.Second)}
	b, err := json.Marshal(struct {
		V         string `json:"v"`
		Network   string `json:"network"`
		DeviceID  string `json:"deviceId"`
		DeviceKey string `json:"deviceKey"`
		IssuedBy  string `json:"issuedBy"`
		IssuedAt  int64  `json:"issuedAt"`
		ExpiresAt int64  `json:"expiresAt"`
	}{"ovlast/1", o.Network, o.DeviceID, o.DeviceKey, o.IssuedBy, o.IssuedAt.Unix(), o.ExpiresAt.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	o.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))
	if err := o.Verify(priv.Public().(ed25519.PublicKey), o.IssuedAt); err != nil {
		t.Fatalf("ovlast iz testa ne prolazi provjeru: %v", err)
	}
	return o
}

// clanstvoPrimateljaOd je članstvo koje primatelj p potpiše uz ovlast o s
// trenutkom izdavanja od
func clanstvoPrimateljaOd(t *testing.T, p *Service, o syncnet.Ovlast, id string, kljuc ed25519.PublicKey, od time.Time) syncnet.Membership {
	t.Helper()
	m, err := syncnet.AdmitAsOd(p.node.key, o, id, kljuc, od, MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// primiVerziju upisuje verziju drugog člana u knjigu i na površinu, kao
// razmjena
func primiVerziju(t *testing.T, s *Service, entitet, oznaka, autor string, arhivirano bool, sadrzaj any) ledger.Version {
	t.Helper()
	p, err := json.Marshal(sadrzaj)
	if err != nil {
		t.Fatal(err)
	}
	v := ledger.Version{VersionID: uuid.Must(uuid.NewV7()).String(), Entity: entitet, EntityID: oznaka, NodeID: autor,
		Archived: arhivirano, Payload: p, CreatedAt: time.Now().UTC(), SchemaVersion: 1}
	if _, err := s.rec.Apply(ctxRub, []ledger.Version{v}); err != nil {
		t.Fatal(err)
	}
	if err := ispitnabaza.PrimijeniMrezu(ctxRub, s.db, s.rec, []ledger.Version{v}); err != nil {
		t.Fatal(err)
	}
	return v
}

// uMrezuS: članstvo m od b upiše se kod a i b. Kad b još nije u mreži od
// a, ulazi bez provjere roka, kao da je primljen davno.
func uMrezuS(t *testing.T, a, b *Service, m syncnet.Membership) {
	t.Helper()
	if err := a.saveMembership(ctxRub, m); err != nil {
		t.Fatal(err)
	}
	if b.NetworkInfo() == nil {
		n := a.NetworkInfo()
		if _, err := b.db.Exec(`INSERT INTO network (id, name, public_key, joined_at, protokol) VALUES (1, ?, ?, ?, ?)`, n.Name, n.PublicKey, time.Now().UTC(), b.protokol()); err != nil {
			t.Fatal(err)
		}
		kljuc := syncnet.PublicNetwork(n.Name, a.network.Public)
		b.mu.Lock()
		b.network = &kljuc
		b.mu.Unlock()
	}
	if err := b.saveMembership(ctxRub, m); err != nil {
		t.Fatal(err)
	}
}

// primateljBezObnove: primatelj p s članstvom do clanstvoDo i ovlasti do
// ovlastDo, oboje potpisano ključem mreže od a i oboje u punom trajanju
// (članstvo 365 dana, ovlast 730). Računalo s ključem mreže a ne sluša, pa
// nitko primatelju ne obnavlja ni članstvo ni ovlast.
func primateljBezObnove(t *testing.T, a *Service, id string, clanstvoDo, ovlastDo time.Time) (*Service, syncnet.Ovlast, syncnet.Membership) {
	t.Helper()
	p := rubniCvor(t, id)
	mp := potpisanoClanstvo(t, a.network.Private(), p.node.ID, p.javni(), clanstvoDo.Add(-MembershipValidity), clanstvoDo)
	uMrezuS(t, a, p, mp)
	o := potpisanaOvlast(t, a.network.Private(), p.node.ID, p.javni(), ovlastDo.Add(-OvlastValidity), ovlastDo)
	for _, s := range []*Service{a, p} {
		if err := s.saveOvlast(ctxRub, o); err != nil {
			t.Fatal(err)
		}
	}
	return p, o, mp
}

// oznakaZaVrijeme je ispravna oznaka verzije (UUIDv7) s tim vremenom
func oznakaZaVrijeme(t *testing.T, kad time.Time) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	ms := kad.UnixMilli()
	for i := range 6 {
		id[i] = byte(ms >> (40 - 8*i))
	}
	return id.String()
}
