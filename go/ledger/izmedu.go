package ledger

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
)

// ArchiveIzmedu ponavlja brisanje koje je stiglo s drugog računala kao
// vlastito: piše spomenik koji u poretku stoji odmah iza verzije nakon, a
// strogo ispred brisanja koje ponavlja i svega što je nastalo poslije njega.
// Tako ne može prestići noviju verziju zapisa ni kad su sve nastale u istoj
// milisekundi, što ArchiveNakon ne jamči. Bez verzije nakon stoji milisekundu
// ispred brisanja.
//
// Spomenik zamjenjuje brisanje koje ponavlja, a ne zadnju verziju zapisa: iza
// brisanja smije već stajati novija verzija, a njoj spomenik nije nasljednik.
// Zapis koji je zadnji mijenjao noviji program pozivatelj provjeri sam
// (SmijePisati); ovdje se gleda samo shema brisanja.
func (r *Recorder) ArchiveIzmedu(ctx context.Context, tx Execer, channel, entity, entityID string, payload any, nakon, brisanje string) (string, error) {
	tudje, err := r.brisanjeZapisa(ctx, tx, entity, entityID, brisanje)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("sadržaj verzije se ne može zapisati: %w", err)
	}
	id, err := oznakaIzmedu(nakon, brisanje)
	if err != nil {
		return "", err
	}
	v := Version{VersionID: id, Entity: entity, EntityID: entityID, NodeID: r.nodeID, Supersedes: brisanje, Archived: true,
		Payload: spojiNepoznata(entity, tudje.Payload, body, payload), CreatedAt: time.Now().UTC(), SchemaVersion: ShemaEntiteta(entity), Channel: channel}
	if err := r.upisiVlastitu(ctx, tx, v); err != nil {
		return "", err
	}
	return id, nil
}

// brisanjeZapisa čita brisanje zapisa pod zadanom oznakom. Greška je kad ga
// nema, kad ta verzija nije brisanje tog zapisa i kad ga je napisao noviji
// program (NovijaShemaError).
func (r *Recorder) brisanjeZapisa(ctx context.Context, tx Execer, entity, entityID, oznaka string) (Version, error) {
	verzije, err := r.citajVerzije(ctx, tx, `SELECT `+columns+` FROM record_versions
		WHERE version_id = ? AND entity = ? AND entity_id = ? AND archived = 1 AND NOT `+izvanGodina, oznaka, entity, entityID)
	if err != nil {
		return Version{}, err
	}
	if len(verzije) == 0 {
		return Version{}, fmt.Errorf("brisanje %s/%s: u knjizi nema brisanja %q koje treba ponoviti", entity, entityID, oznaka)
	}
	if shema, lokalna := verzije[0].SchemaVersion, ShemaEntiteta(entity); !smijeIza(shema, lokalna, false) {
		return Version{}, &NovijaShemaError{Entity: entity, EntityID: entityID, Shema: shema, Lokalna: lokalna, Program: r.ImeAplikacije()}
	}
	return verzije[0], nil
}

// parsirajV7 provjerava da oznaka nosi vrijeme nastanka i vraća je raščlanjenu
func parsirajV7(id string) (uuid.UUID, error) {
	u, err := uuid.Parse(id)
	if err != nil || u.Version() != 7 {
		return uuid.UUID{}, fmt.Errorf("verzija %s ne nosi vrijeme nastanka, pa se uz nju ne može upisati nova", id)
	}
	return u, nil
}

// oznakaIzmedu je nova oznaka strogo između nakon i prije, najviše
// milisekundu iza nakon. Kad nakon nije zadan, stoji milisekundu ispred prije.
func oznakaIzmedu(nakon, prije string) (string, error) {
	b, err := parsirajV7(prije)
	if err != nil {
		return "", err
	}
	if nakon == "" {
		return oznakaIspred(b)
	}
	a, err := parsirajV7(nakon)
	if err != nil {
		return "", err
	}
	if msOznake(b) >= msOznake(a)+2 {
		return oznakaVerzije(nakon)
	}
	return slucajnaIzmedu(a, b)
}

// oznakaIspred je nova oznaka s vremenom milisekundu ispred prije
func oznakaIspred(prije uuid.UUID) (string, error) {
	ms := msOznake(prije)
	if ms == 0 {
		return "", fmt.Errorf("verzija %s nosi najranije moguće vrijeme, pa se ispred nje ne može upisati nova", prije)
	}
	id, err := uuid.NewV7()
	return saVremenom(id, ms-1).String(), err
}

// slucajnaIzmedu bira slučajnu oznaku strogo između a i b
func slucajnaIzmedu(a, b uuid.UUID) (string, error) {
	va, vb := uuid7Broj(a), uuid7Broj(b)
	raspon := new(big.Int).Sub(vb, va)
	raspon.Sub(raspon, big.NewInt(1))
	if raspon.Sign() <= 0 {
		return "", fmt.Errorf("između verzija %s i %s nema mjesta za novu oznaku", a, b)
	}
	slucajni, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	pomak := new(big.Int).Mod(uuid7Broj(slucajni), raspon)
	mid := new(big.Int).Add(va, big.NewInt(1))
	mid.Add(mid, pomak)
	return brojUuid7(mid).String(), nil
}

// uuid7Broj izvlači 122 promjenjiva bita iz UUIDv7 u redoslijedu usporedbe
// oznaka (48 bita vremena, 12 bita rand_a, 62 bita rand_b).
func uuid7Broj(u uuid.UUID) *big.Int {
	hi := msOznake(u)<<12 | uint64(u[6]&0x0f)<<8 | uint64(u[7])
	lo := uint64(u[8]&0x3f) << 56
	for i := 9; i < 16; i++ {
		lo |= uint64(u[i]) << (8 * (15 - i))
	}
	n := new(big.Int).SetUint64(hi)
	n.Lsh(n, 62)
	return n.Or(n, new(big.Int).SetUint64(lo))
}

// brojUuid7 slaže kanonski UUIDv7 iz 122 promjenjiva bita (obrnuto od uuid7Broj).
func brojUuid7(n *big.Int) uuid.UUID {
	var u uuid.UUID
	hi := new(big.Int).Rsh(n, 62).Uint64()
	lo := n.Uint64() & ((1 << 62) - 1)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], hi>>12)
	copy(u[:6], b[2:])
	u[6] = 0x70 | byte((hi>>8)&0x0f)
	u[7] = byte(hi & 0xff)
	u[8] = 0x80 | byte((lo>>56)&0x3f)
	for i := 9; i < 16; i++ {
		u[i] = byte(lo >> (8 * (15 - i)))
	}
	return u
}
