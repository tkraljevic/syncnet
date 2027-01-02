package ispitnabaza

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// PrimijeniMrezu stavlja primljene zapise mreže u tablice, kao što to radi
// aplikacija kad joj razmjena javi što je stiglo: računala, članstva, ovlasti
// i opozive. Za svaki zapis vrijedi zadnja verzija iz knjige. Potpis se ne
// provjerava, jer ga paket sync provjerava pri upotrebi. Ostale zapise, i
// one čija se oznaka ne slaže sa sadržajem, preskače.
func PrimijeniMrezu(ctx context.Context, b *sql.DB, rec *ledger.Recorder, verzije []ledger.Version) error {
	zapisi := map[[2]string]bool{}
	for _, v := range verzije {
		if primjene[v.Entity].upis != nil {
			zapisi[[2]string{v.Entity, v.EntityID}] = true
		}
	}
	redom := slices.SortedFunc(maps.Keys(zapisi), func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	for _, z := range redom {
		if err := primijeniZapis(ctx, b, rec, z[0], z[1]); err != nil {
			return err
		}
	}
	return nil
}

// primjena jednog entiteta: upis zadnje verzije u tablicu i brisanje retka.
// oznaka je polje sadržaja s oznakom zapisa. Bez brisanja redak ostaje i kad je zapis arhiviran.
type primjena struct {
	upis     func(ctx context.Context, b *sql.DB, v ledger.Version) error
	brisanje string
	oznaka   string
}

var primjene = map[string]primjena{
	"peers":       {upisiRacunalo, `DELETE FROM peers WHERE node_id = ?`, "node_id"},
	"memberships": {upisiClanstvo, `DELETE FROM memberships WHERE node_id = ?`, "deviceId"},
	"ovlasti":     {upisiOvlast, `DELETE FROM ovlasti WHERE node_id = ?`, "deviceId"},
	"opozivi":     {upisiOpoziv, "", "id"},
}

func primijeniZapis(ctx context.Context, b *sql.DB, rec *ledger.Recorder, entitet, id string) error {
	povijest, err := rec.History(ctx, entitet, id)
	if err != nil || len(povijest) == 0 {
		return err
	}
	zadnja, p := povijest[0], primjene[entitet]
	if entitet == "opozivi" {
		i := slices.IndexFunc(povijest, opozivVrijedi)
		if i < 0 {
			return nil
		}
		zadnja = povijest[i]
	}
	if zadnja.Archived {
		_, err := b.ExecContext(ctx, p.brisanje, id)
		return err
	}
	var sadrzaj map[string]any
	if err := json.Unmarshal(zadnja.Payload, &sadrzaj); err != nil || sadrzaj[p.oznaka] != id {
		return err
	}
	return p.upis(ctx, b, zadnja)
}

// opozivVrijedi: živa verzija nosi ispravan opoziv pod svojom oznakom
func opozivVrijedi(v ledger.Version) bool {
	var op syncnet.Opoziv
	return !v.Archived && json.Unmarshal(v.Payload, &op) == nil && op.ID == v.EntityID && op.Ispravan()
}

func upisiRacunalo(ctx context.Context, b *sql.DB, v ledger.Version) error {
	var p struct {
		NodeID      string     `json:"node_id"`
		Name        string     `json:"name"`
		PublicKey   string     `json:"public_key"`
		Addresses   []string   `json:"addresses"`
		IsBootstrap bool       `json:"is_bootstrap"`
		LastSeen    *time.Time `json:"last_seen"`
		CreatedAt   time.Time  `json:"created_at"`
	}
	if err := json.Unmarshal(v.Payload, &p); err != nil {
		return err
	}
	adrese, err := json.Marshal(append([]string{}, p.Addresses...))
	if err != nil {
		return err
	}
	var viden any
	if p.LastSeen != nil {
		viden = p.LastSeen.UTC()
	}
	_, err = b.ExecContext(ctx, `
		INSERT INTO peers (node_id, name, public_key, addresses, is_bootstrap, last_seen, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			name = excluded.name, public_key = excluded.public_key, addresses = excluded.addresses,
			is_bootstrap = excluded.is_bootstrap
	`, p.NodeID, p.Name, p.PublicKey, string(adrese), p.IsBootstrap, viden, p.CreatedAt.UTC())
	return err
}

func upisiClanstvo(ctx context.Context, b *sql.DB, v ledger.Version) error {
	var m syncnet.Membership
	if err := json.Unmarshal(v.Payload, &m); err != nil {
		return err
	}
	primatelj := ""
	if m.Primatelj != nil {
		p, err := json.Marshal(m.Primatelj.UTC())
		if err != nil {
			return err
		}
		primatelj = string(p)
	}
	_, err := b.ExecContext(ctx, `
		INSERT INTO memberships (node_id, public_key, network, issued_by, issued_at, expires_at, signature, created_at, primatelj)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			public_key = excluded.public_key, network = excluded.network, issued_by = excluded.issued_by,
			issued_at = excluded.issued_at, expires_at = excluded.expires_at, signature = excluded.signature,
			primatelj = excluded.primatelj
	`, m.DeviceID, m.DeviceKey, m.Network, m.IssuedBy, m.IssuedAt.UTC(), m.ExpiresAt.UTC(), m.Signature, v.CreatedAt.UTC(), primatelj)
	return err
}

func upisiOvlast(ctx context.Context, b *sql.DB, v ledger.Version) error {
	var o syncnet.Ovlast
	if err := json.Unmarshal(v.Payload, &o); err != nil {
		return err
	}
	_, err := b.ExecContext(ctx, `
		INSERT INTO ovlasti (node_id, public_key, network, issued_by, issued_at, expires_at, signature, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			public_key = excluded.public_key, network = excluded.network, issued_by = excluded.issued_by,
			issued_at = excluded.issued_at, expires_at = excluded.expires_at, signature = excluded.signature
	`, o.DeviceID, o.DeviceKey, o.Network, o.IssuedBy, o.IssuedAt.UTC(), o.ExpiresAt.UTC(), o.Signature, v.CreatedAt.UTC())
	return err
}

func upisiOpoziv(ctx context.Context, b *sql.DB, v ledger.Version) error {
	var op syncnet.Opoziv
	if err := json.Unmarshal(v.Payload, &op); err != nil {
		return err
	}
	_, err := b.ExecContext(ctx, `
		INSERT INTO opozivi (id, vrsta, node_id, public_key, issued_at, opozvano_at, opozvao, potpisnik, potpis)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			vrsta = excluded.vrsta, node_id = excluded.node_id, public_key = excluded.public_key,
			issued_at = excluded.issued_at, opozvano_at = excluded.opozvano_at, opozvao = excluded.opozvao,
			potpisnik = excluded.potpisnik, potpis = excluded.potpis
	`, op.ID, op.Vrsta, op.NodeID, op.PublicKey, op.IssuedAt.UTC(), op.OpozvanoAt.UTC(), op.Opozvao, op.Potpisnik, op.Potpis)
	return err
}
