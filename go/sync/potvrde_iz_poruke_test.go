package sync

// Opoziv i članstvo iz primljene verzije vrijede i kad verzija ne može u
// knjigu (potvrde_iz_poruke.go), i idu dalje kao verzija ovog računala.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// mrezaPotvrda: osnivač i članovi, svi poznaju članstva svih
func mrezaPotvrda(t *testing.T, imena ...string) (osn *Service, cl []*Service) {
	t.Helper()
	osn = rubnaMreza(t, "ured-a")
	for _, ime := range imena {
		c := rubniCvor(t, ime)
		primiIzravno(t, osn, c)
		cl = append(cl, c)
	}
	for _, c := range cl {
		razgovaraj(t, c, osn)
	}
	return osn, cl
}

// pusta: računalo s na vratima razmjene priznaje računalo x
func pusta(t *testing.T, s, x *Service) bool {
	t.Helper()
	id, err := s.oznakaDokazanog(ctxRub, x.javni(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return id == x.node.ID
}

// verzijeEntiteta su verzije entiteta u knjizi čvora s, redom nastanka
func verzijeEntiteta(t *testing.T, s *Service, entitet string) (out []ledger.Version) {
	t.Helper()
	rows, err := s.db.Query(`SELECT version_id, entity_id, node_id, payload FROM record_versions WHERE entity = ? ORDER BY version_id`, entitet)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		v := ledger.Version{Entity: entitet}
		var payload string
		if err := rows.Scan(&v.VersionID, &v.EntityID, &v.NodeID, &payload); err != nil {
			t.Fatal(err)
		}
		v.Payload = json.RawMessage(payload)
		out = append(out, v)
	}
	return out
}

// zauzmi u knjigu čvora s pod oznake verzija upiše druge zapise autora k
func zauzmi(t *testing.T, s, k *Service, verzije []ledger.Version) {
	t.Helper()
	if len(verzije) == 0 {
		t.Fatal("nema verzija")
	}
	for _, v := range verzije {
		d := ledger.Version{VersionID: v.VersionID, Entity: entitetProbe, EntityID: "drugo-" + v.VersionID, NodeID: k.node.ID,
			Payload: json.RawMessage(`{"a":1}`), CreatedAt: time.Now().UTC(), SchemaVersion: 1}
		var err error
		if d.Potpis, d.KljucAutora, err = syncnet.PotpisiVerziju(k.node.key, Protocol, PodaciVerzije(d)); err != nil {
			t.Fatal(err)
		}
		if n, err := s.primijeniPodBravom(ctxRub, []ledger.Version{d}, nil); n != 1 || err != nil {
			t.Fatalf("zauzimanje: %d %v", n, err)
		}
	}
}

// sadrzajKnjige su svi retci knjige čvora s po oznaci
func sadrzajKnjige(t *testing.T, s *Service) map[string]string {
	t.Helper()
	rows, err := s.db.Query(`SELECT version_id, entity || '|' || entity_id || '|' || node_id || '|' || payload || '|' || potpis FROM record_versions`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, x string
		if err := rows.Scan(&id, &x); err != nil {
			t.Fatal(err)
		}
		out[id] = x
	}
	return out
}

func TestOpozivVrijediKadMuJeOznakaZauzeta(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c", "laptop-d", "laptop-x")
	b, c, d, x := cl[0], cl[1], cl[2], cl[3]
	razgovaraj(t, c, osn)
	if !pusta(t, c, x) {
		t.Fatal("polazno: član nije poznat")
	}
	if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
		t.Fatal(err)
	}
	zauzmi(t, c, b, verzijeEntiteta(t, osn, EntityOpozivi))
	prije := sadrzajKnjige(t, c)

	razgovaraj(t, c, osn)
	if pusta(t, c, x) {
		t.Error("opozvano računalo i dalje je član")
	}
	poslije := sadrzajKnjige(t, c)
	for id, red := range prije {
		if poslije[id] != red {
			t.Errorf("redak %s je promijenjen", id)
		}
	}
	vlastite := verzijeEntiteta(t, c, EntityOpozivi)
	if len(vlastite) == 0 || len(vlastite) != len(verzijeEntiteta(t, osn, EntityOpozivi)) {
		t.Errorf("opoziva u knjizi: %d", len(vlastite))
	}
	for _, v := range vlastite {
		if v.NodeID != "laptop-c" {
			t.Errorf("autor verzije opoziva: %s", v.NodeID)
		}
	}
	if o, err := c.ListOpozivi(ctxRub); err != nil || len(o) != len(vlastite) {
		t.Errorf("opoziva u tablici: %d, %v", len(o), err)
	}
	// ide dalje i računalu koje razgovara samo s ovim
	razgovaraj(t, d, c)
	if pusta(t, d, x) {
		t.Error("opoziv nije otišao dalje")
	}
	// ponovljena razmjena ne dodaje ništa
	razgovaraj(t, c, osn)
	if n := len(verzijeEntiteta(t, c, EntityOpozivi)); n != len(vlastite) {
		t.Errorf("ponovljena razmjena: %d opoziva", n)
	}
}

// Kad verzije uđu u knjigu same, računalo ne piše ništa svoje.
func TestPotvrdeRedovnimPutemBezVlastitihVerzija(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
		t.Fatal(err)
	}
	razgovaraj(t, cl[0], osn)
	for _, e := range []string{EntityOpozivi, EntityMemberships} {
		for _, v := range verzijeEntiteta(t, cl[0], e) {
			if v.NodeID == "laptop-b" && v.EntityID != "laptop-b" {
				t.Errorf("vlastita verzija: %s %s", v.Entity, v.EntityID)
			}
		}
	}
	if pusta(t, cl[0], cl[1]) {
		t.Error("opozvano računalo i dalje je član")
	}
}

// opozivUVerziji je opoziv članstva računala x, potpisan ključem čvora s,
// u verziji autora kojeg nitko ne poznaje
func opozivUVerziji(t *testing.T, vrsta string, x, s *Service, mrezni bool) ledger.Version {
	t.Helper()
	kljuc := s.node.key
	if mrezni {
		kljuc = s.network.Private()
	}
	sada := time.Now().UTC().Truncate(time.Second)
	op := Opoziv{Vrsta: vrsta, NodeID: x.node.ID, PublicKey: x.node.PublicKey(), IssuedAt: sada, OpozvanoAt: sada, Opozvao: s.node.ID}.Potpisi(kljuc)
	sadrzaj, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	return potpisanaProbe(t, rubniCvor(t, "nepoznat").node.key, "nepoznat", EntityOpozivi, op.ID, string(sadrzaj))
}

// vlastitihVerzija je broj verzija zapisa koje je napisalo računalo s
func vlastitihVerzija(t *testing.T, s *Service, entitet, zapis string) (n int) {
	t.Helper()
	for _, v := range verzijeEntiteta(t, s, entitet) {
		if v.NodeID == s.node.ID && v.EntityID == zapis {
			n++
		}
	}
	return n
}

// Neispravan opoziv koji ulazi u knjigu ne zamjenjuje ispravan pod istom
// oznakom iz iste poruke
func TestNeispravanOpozivUzIspravan(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	ispravan := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	op := opozivIz(t, ispravan)
	op.IssuedAt = op.IssuedAt.Add(-time.Hour)
	if op.Ispravan() {
		t.Fatal("izmijenjen opoziv je ispravan")
	}
	neispravan := sOpozivom(t, opozivUVerziji(t, OpozivClanstva, x, osn, true), op)
	neispravan.EntityID = op.ID
	if err := b.upisiPotvrdeIzPoruke(ctxRub, []ledger.Version{neispravan, ispravan}, []ledger.Version{neispravan}, b.uzmiBravu); err != nil {
		t.Fatal(err)
	}
	if n := vlastitihVerzija(t, b, EntityOpozivi, op.ID); n != 1 || pusta(t, b, x) {
		t.Errorf("upisanih opoziva %d, član %v", n, pusta(t, b, x))
	}
}

func (s *Service) potvrdeZaTest(verzije ...ledger.Version) error {
	upis, _, _ := s.preskociNeispravne(ctxRub, prijem{put: "razmjena"}, verzije)
	return s.upisiPotvrdeIzPoruke(ctxRub, verzije, upis, s.uzmiBravu)
}

// Opoziv vrijedi po svojem potpisu, a ne po autoru verzije: ključ mreže,
// ili računalo s ovlašću kad opoziva članstvo.
func TestOpozivIzVerzijeKojaCeka(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "primatelj-c", "laptop-d")
	b, c, d := cl[0], cl[1], cl[2]
	if _, err := osn.IzdajOvlast(ctxRub, "primatelj-c"); err != nil {
		t.Fatal(err)
	}
	razgovaraj(t, b, osn)
	for _, k := range []struct {
		opis   string
		v      ledger.Version
		upisan bool
	}{
		{"član bez ovlasti", opozivUVerziji(t, OpozivClanstva, c, d, false), false},
		{"primatelj opoziva ovlast", opozivUVerziji(t, OpozivOvlasti, d, c, false), false},
		{"primatelj opoziva članstvo", opozivUVerziji(t, OpozivClanstva, d, c, false), true},
		{"ključ mreže", opozivUVerziji(t, OpozivClanstva, d, osn, true), true},
	} {
		if ispravne, _, _ := b.preskociNeispravne(ctxRub, prijem{put: "razmjena"}, []ledger.Version{k.v}); len(ispravne) != 0 {
			t.Fatalf("%s: verzija nepoznatog autora ulazi u knjigu", k.opis)
		}
		prije := len(verzijeEntiteta(t, b, EntityOpozivi))
		if err := b.potvrdeZaTest(k.v, k.v); err != nil {
			t.Fatal(err)
		}
		if n := len(verzijeEntiteta(t, b, EntityOpozivi)) - prije; (n == 1) != k.upisan || n > 1 {
			t.Errorf("%s: upisano %d", k.opis, n)
		}
	}
	if pusta(t, b, d) {
		t.Error("opozvano računalo i dalje je član")
	}
	// izmijenjen sadržaj pod ispravnom oznakom
	v := opozivUVerziji(t, OpozivClanstva, c, osn, true)
	var op Opoziv
	if err := json.Unmarshal(v.Payload, &op); err != nil {
		t.Fatal(err)
	}
	op.IssuedAt = op.IssuedAt.Add(time.Hour)
	v.Payload, _ = json.Marshal(op) // opoziv je obična struktura, Marshal ne pada
	prije := len(verzijeEntiteta(t, b, EntityOpozivi))
	if err := b.potvrdeZaTest(v); err != nil || len(verzijeEntiteta(t, b, EntityOpozivi)) != prije {
		t.Errorf("izmijenjen opoziv je upisan: %v", err)
	}
	// ispravan potpis pod oznakom koja nije njegova
	v = opozivUVerziji(t, OpozivClanstva, c, osn, true)
	if err := json.Unmarshal(v.Payload, &op); err != nil {
		t.Fatal(err)
	}
	op.ID, v.EntityID = "druga-oznaka", "druga-oznaka"
	v.Payload, _ = json.Marshal(op) // opoziv je obična struktura, Marshal ne pada
	if err := b.potvrdeZaTest(v); err != nil || len(verzijeEntiteta(t, b, EntityOpozivi)) != prije {
		t.Errorf("opoziv pod drugom oznakom je upisan: %v", err)
	}
}

// clanstvoUVerziji je članstvo u verziji autora kojeg nitko ne poznaje
func clanstvoUVerziji(t *testing.T, m syncnet.Membership) ledger.Version {
	t.Helper()
	sadrzaj, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return potpisanaProbe(t, rubniCvor(t, "nepoznat").node.key, "nepoznat", EntityMemberships, m.DeviceID, string(sadrzaj))
}

// Članstvo iz verzije koja čeka vrijedi odmah, a starije ne mijenja ni
// redak ni knjigu.
func TestClanstvoIzVerzijeKojaCeka(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b, x := cl[0], rubniCvor(t, "laptop-x")
	izdano := func(prije time.Duration) syncnet.Membership {
		t.Helper()
		m, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", time.Now().Add(-prije), MembershipValidity)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	redak := func() string {
		t.Helper()
		m, err := b.getMembership(ctxRub, "laptop-x")
		if err != nil || m == nil {
			t.Fatalf("redak: %+v, %v", m, err)
		}
		return m.Signature
	}
	staro, srednje, novo := izdano(72*time.Hour), izdano(48*time.Hour), izdano(24*time.Hour)

	if err := b.potvrdeZaTest(clanstvoUVerziji(t, staro), clanstvoUVerziji(t, srednje)); err != nil {
		t.Fatal(err)
	}
	if !pusta(t, b, x) || redak() != srednje.Signature || zapisaClanstva(t, b, "laptop-x") != 1 {
		t.Errorf("prvo: %d zapisa", zapisaClanstva(t, b, "laptop-x"))
	}
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, novo)); err != nil {
		t.Fatal(err)
	}
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, staro), clanstvoUVerziji(t, novo)); err != nil {
		t.Fatal(err)
	}
	if redak() != novo.Signature || zapisaClanstva(t, b, "laptop-x") != 2 {
		t.Errorf("nakon starijeg: %d zapisa", zapisaClanstva(t, b, "laptop-x"))
	}

	// Drugi ključ istog imena, izdan ranije: ide u knjigu, a redak ostaje.
	y := rubniCvor(t, "laptop-x")
	drugo, err := osn.network.AdmitOd("laptop-x", y.javni(), "ured-a", time.Now().Add(-96*time.Hour), MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, drugo)); err != nil {
		t.Fatal(err)
	}
	if redak() != novo.Signature || zapisaClanstva(t, b, "laptop-x") != 3 {
		t.Errorf("drugi ključ: %d zapisa", zapisaClanstva(t, b, "laptop-x"))
	}

	// Bez vrijednosti: tuđa mreža, isteklo, tuđa oznaka zapisa.
	druga := rubnaMreza(t, "ured-z")
	tudje, err := druga.network.Admit("laptop-w", x.javni(), "ured-z", MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	isteklo, err := osn.network.AdmitOd("laptop-w", x.javni(), "ured-a", time.Now().Add(-3*MembershipValidity), MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	z := rubniCvor(t, "laptop-z")
	valjano, err := osn.network.Admit("laptop-z", z.javni(), "ured-a", MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	podDrugim := clanstvoUVerziji(t, valjano)
	podDrugim.EntityID = "laptop-w"
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, tudje), clanstvoUVerziji(t, isteklo), podDrugim); err != nil {
		t.Fatal(err)
	}
	for _, ime := range []string{"laptop-w", "laptop-z"} {
		if n := zapisaClanstva(t, b, ime); n != 0 {
			t.Errorf("nevaljana, %s: %d zapisa", ime, n)
		}
	}
}

// Redak tablice bez valjanog potpisa ne sprječava upis.
func TestClanstvoZamijeniNeispravanRedak(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b, x := cl[0], rubniCvor(t, "laptop-x")
	m, err := osn.network.Admit("laptop-x", x.javni(), "ured-a", MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	krivo := m
	krivo.IssuedAt, krivo.Signature = m.IssuedAt.Add(24*time.Hour), "krivo"
	if err := b.uTransakciji(ctxRub, func(tx *sql.Tx) error { return b.upisiClanstvo(ctxRub, tx, krivo) }); err != nil {
		t.Fatal(err)
	}
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, m)); err != nil {
		t.Fatal(err)
	}
	if r, err := b.getMembership(ctxRub, "laptop-x"); err != nil || r.Signature != m.Signature {
		t.Errorf("redak: %+v, %v", r, err)
	}
}

// Zauzet upis i greška baze vraćaju grešku, a ništa nije upisano: verzije
// tada stignu opet. Izvan mreže se ne gleda ništa.
func TestPotvrdeKadUpisNeUspije(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	v := []ledger.Version{opozivUVerziji(t, OpozivClanstva, x, osn, true)}
	zauzeto := func(context.Context) error { return errUpisZauzet }
	if err := b.upisiPotvrdeIzPoruke(ctxRub, v, nil, zauzeto); !errors.Is(err, errUpisZauzet) {
		t.Errorf("zauzet upis: %v", err)
	}
	if !pusta(t, b, x) {
		t.Error("opoziv je upisan bez brave")
	}
	if err := rubniCvor(t, "samac").potvrdeZaTest(v...); err != nil {
		t.Errorf("izvan mreže: %v", err)
	}
	pokvariTablicu(t, b, "opozivi")
	if err := b.potvrdeZaTest(v...); err == nil {
		t.Error("bez tablice opoziva nema greške")
	}
	if n := len(verzijeEntiteta(t, b, EntityOpozivi)); n != 0 {
		t.Errorf("verzija bez retka: %d", n)
	}
}

// Opoziv vrijedi i iz arhivirane verzije, a članstvo ne. Upis javi promjenu
// članstva, a ponovljena poruka više ne.
func TestPotvrdeIzArhiviraneVerzije(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	javljeno := 0
	javi := func() { javljeno++ }
	b.promjenaClanstva.Store(&javi)
	novi := rubniCvor(t, "tablet-c")
	m, err := osn.izdajClanstvo(ctxRub, "tablet-c", novi.javni())
	if err != nil {
		t.Fatal(err)
	}
	sadrzaj, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	clanstvo := potpisanaProbe(t, rubniCvor(t, "nepoznat").node.key, "nepoznat", EntityMemberships, "tablet-c", string(sadrzaj))
	arhivirano := clanstvo
	arhivirano.Archived = true
	if err := b.potvrdeZaTest(arhivirano); err != nil {
		t.Fatal(err)
	}
	if pusta(t, b, novi) || javljeno != 0 {
		t.Errorf("članstvo iz arhivirane verzije je preuzeto, javljeno %d", javljeno)
	}
	for range 2 {
		if err := b.potvrdeZaTest(clanstvo); err != nil {
			t.Fatal(err)
		}
	}
	if !pusta(t, b, novi) || javljeno != 1 {
		t.Errorf("članstvo iz žive verzije nije preuzeto, javljeno %d", javljeno)
	}
	opoziv := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	opoziv.Archived = true
	if err := b.potvrdeZaTest(opoziv); err != nil {
		t.Fatal(err)
	}
	if pusta(t, b, x) || javljeno != 2 {
		t.Errorf("opoziv iz arhivirane verzije nije preuzet, javljeno %d", javljeno)
	}
}

// Isto vrijedi za uvoz arhive knjige.
func TestOpozivIzArhiveKadMuJeOznakaZauzeta(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c", "laptop-x")
	b, c, x := cl[0], cl[1], cl[2]
	razgovaraj(t, c, osn)
	if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
		t.Fatal(err)
	}
	zauzmi(t, c, b, verzijeEntiteta(t, osn, EntityOpozivi))
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := osn.ExportFile(ctxRub, put, []string{""}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ImportFile(ctxRub, put); err != nil {
		t.Fatal(err)
	}
	if pusta(t, c, x) {
		t.Error("opozvano računalo i dalje je član")
	}
}

// Kad autora verzije nitko ne poznaje, verzija čeka, a opoziv iz nje vrijedi
// i nakon razmjene i nakon uvoza COP paketa.
func TestOpozivNepoznatogAutoraRazmjenomIPaketom(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c", "laptop-x")
	b, c, x := cl[0], cl[1], cl[2]
	razgovaraj(t, b, osn)
	razgovaraj(t, c, osn)
	v := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{v}); n != 1 || err != nil {
		t.Fatalf("upis u knjigu: %d %v", n, err)
	}

	razgovaraj(t, b, osn)
	if pusta(t, b, x) {
		t.Error("razmjena: opozvano računalo i dalje je član")
	}

	// izdavač paketa provjerava se u tablici članstava, koju razmjenom puni aplikacija
	if err := c.saveMembership(ctxRub, *osn.myMembership(ctxRub)); err != nil {
		t.Fatal(err)
	}
	put := filepath.Join(t.TempDir(), "paket.cop")
	f, err := os.Create(put)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := osn.IzveziCop(ctxRub, CopObuhvat{}, []string{""}, false, f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UveziCop(ctxRub, put); err != nil {
		t.Fatal(err)
	}
	if pusta(t, c, x) {
		t.Error("paket: opozvano računalo i dalje je član")
	}
	for _, s := range []*Service{b, c} {
		if o := verzijeEntiteta(t, s, EntityOpozivi); len(o) != 1 || o[0].NodeID != s.node.ID {
			t.Errorf("%s: %+v", s.node.ID, o)
		}
	}
}

// Primljeno članstvo ide u knjigu i kad je u tablici pod istim imenom
// kasnije izdano, a pod istom oznakom stoji zapis novije sheme. Redak ostaje.
func TestRanijeClanstvoIzaNovijeSheme(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b, novi, drugi := cl[0], rubniCvor(t, "laptop-n"), rubniCvor(t, "laptop-n")
	izdano := func(x *Service, prije time.Duration) syncnet.Membership {
		t.Helper()
		m, err := osn.network.AdmitOd("laptop-n", x.javni(), "ured-a", time.Now().Add(-prije), MembershipValidity)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	ranije, kasnije := izdano(novi, 2*time.Hour), izdano(drugi, time.Hour)
	if err := b.saveMembership(ctxRub, kasnije); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`DELETE FROM record_versions WHERE entity = ? AND entity_id = 'laptop-n'`, EntityMemberships); err != nil {
		t.Fatal(err)
	}
	novija := potpisanaProbe(t, nil, "laptop-c", EntityMemberships, "laptop-n", `{"novo":1}`)
	novija.SchemaVersion = 99
	if n, err := b.rec.Apply(ctxRub, []ledger.Version{novija}); n != 1 || err != nil {
		t.Fatalf("zapis novije sheme: %d %v", n, err)
	}
	for range 2 {
		if err := b.potvrdeZaTest(clanstvoUVerziji(t, ranije)); err != nil {
			t.Fatal(err)
		}
	}
	var kljuc string
	if err := b.db.QueryRow(`SELECT public_key FROM memberships WHERE node_id = 'laptop-n'`).Scan(&kljuc); err != nil {
		t.Fatal(err)
	}
	if n := vlastitihVerzija(t, b, EntityMemberships, "laptop-n"); n != 1 || kljuc != kasnije.DeviceKey || !pusta(t, b, novi) {
		t.Errorf("verzija %d, redak kasnijeg %v, član %v", n, kljuc == kasnije.DeviceKey, pusta(t, b, novi))
	}
}
