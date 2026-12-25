package sync

// Isto članstvo ili opoziv može stići u više oblika i prijepisa, pod
// oznakom koju knjiga ne smije prepisati i s vremenom koje baza ne zna
// pročitati. Ništa od toga ne smije zaustaviti razmjenu, umnožiti zapise ni
// skloniti opoziv.

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// uZoni je isti trenutak u zoni bez imena, različitoj od UTC-a i od zone
// ovog računala
func uZoni(kad time.Time) time.Time { return kad.In(time.FixedZone("", 5*3600+1800)) }

// opozivIz je opoziv iz verzije v
func opozivIz(t *testing.T, v ledger.Version) (op Opoziv) {
	t.Helper()
	if err := json.Unmarshal(v.Payload, &op); err != nil {
		t.Fatal(err)
	}
	return op
}

// sOpozivom je verzija v s opozivom op umjesto dosadašnjeg
func sOpozivom(t *testing.T, v ledger.Version, op Opoziv) ledger.Version {
	t.Helper()
	b, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	v.Payload = b
	return v
}

func TestOpozivIzDrugeZone(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	v := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	op := opozivIz(t, v)
	op.IssuedAt, op.OpozvanoAt = uZoni(op.IssuedAt), uZoni(op.OpozvanoAt)
	if err := b.potvrdeZaTest(sOpozivom(t, v, op)); err != nil {
		t.Fatal(err)
	}
	popis, err := b.ListOpozivi(ctxRub)
	if err != nil || len(popis) != 1 || !popis[0].IssuedAt.Equal(op.IssuedAt) {
		t.Fatalf("popis opoziva: %+v, %v", popis, err)
	}
	if pusta(t, b, x) {
		t.Error("opozvano računalo i dalje je član")
	}
	// opoziv ne pogađa članstvo istog ključa izdano poslije njega
	m, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", op.IssuedAt.Add(time.Second), MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, m)); err != nil {
		t.Fatal(err)
	}
	if !pusta(t, b, x) {
		t.Error("ponovno primljeno računalo nije član")
	}
}

// Potvrda s vremenom izvan godina od 1. do 9999. u UTC-u ne upisuje se, a
// redak tablice s takvim vremenom ne zaustavi čitanje ostalih.
func TestVremenaIzvanGodina(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x", "laptop-y")
	b, x, y := cl[0], cl[1], cl[2]
	daleko := time.Date(10000, 1, 1, 0, 30, 0, 0, time.UTC)

	op := Opoziv{Vrsta: OpozivClanstva, NodeID: "laptop-x", PublicKey: x.node.PublicKey(), IssuedAt: daleko, OpozvanoAt: daleko, Opozvao: "ured-a"}.Potpisi(osn.network.Private())
	op.IssuedAt, op.OpozvanoAt = daleko.In(time.FixedZone("", -5*3600)), daleko.In(time.FixedZone("", -5*3600))
	if err := b.potvrdeZaTest(sOpozivom(t, potpisanaProbe(t, rubniCvor(t, "nepoznat").node.key, "nepoznat", EntityOpozivi, op.ID, "{}"), op)); err != nil {
		t.Fatal(err)
	}
	if n := len(verzijeEntiteta(t, b, EntityOpozivi)); n != 0 {
		t.Errorf("upisan je opoziv nečitljivog vremena: %d", n)
	}
	predugo, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", daleko.Add(-time.Hour), 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	predugo.IssuedAt, predugo.ExpiresAt = predugo.IssuedAt.In(time.FixedZone("", -5*3600)), predugo.ExpiresAt.In(time.FixedZone("", -5*3600))
	prije := len(verzijeEntiteta(t, b, EntityMemberships))
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, predugo)); err != nil || len(verzijeEntiteta(t, b, EntityMemberships)) != prije {
		t.Errorf("članstvo s rokom izvan godina: %v", err)
	}
	m := *b.myMembership(ctxRub)
	for ime, upisi := range map[string]func(tx *sql.Tx) error{
		"opoziv": func(tx *sql.Tx) error { return b.upisiOpoziv(ctxRub, tx, op) },
		"članstvo": func(tx *sql.Tx) error {
			m := m
			m.ExpiresAt = daleko
			return b.upisiClanstvo(ctxRub, tx, m)
		},
		"članstvo s ovlašću": func(tx *sql.Tx) error {
			m := m
			m.Primatelj = &syncnet.Ovlast{IssuedAt: m.IssuedAt, ExpiresAt: daleko}
			return b.upisiClanstvo(ctxRub, tx, m)
		},
		"ovlast": func(tx *sql.Tx) error {
			return b.upisiOvlast(ctxRub, tx, syncnet.Ovlast{DeviceID: "x", IssuedAt: m.IssuedAt, ExpiresAt: daleko})
		},
	} {
		if err := b.uTransakciji(ctxRub, upisi); !errors.Is(err, ledger.ErrVrijemeIzvan) {
			t.Errorf("%s: %v", ime, err)
		}
	}

	for _, upit := range []string{
		`UPDATE memberships SET expires_at = ? WHERE node_id = 'laptop-x'`,
		`UPDATE peers SET last_seen = ? WHERE node_id = 'ured-a'`,
		`INSERT INTO ovlasti (node_id, public_key, network, issued_by, issued_at, expires_at, signature, created_at) VALUES ('laptop-x', 'k', 'n', 'i', ?1, ?1, 's', ?1)`,
	} {
		if _, err := osn.db.Exec(upit, daleko); err != nil {
			t.Fatal(err)
		}
	}
	if !pusta(t, osn, x) || !pusta(t, osn, y) {
		t.Error("zbog jednog retka članovi se više ne prepoznaju")
	}
	if svi, err := osn.svaClanstva(ctxRub); err != nil || len(svi) != 3 {
		t.Errorf("članstva iz tablice: %d, %v", len(svi), err)
	}
	if _, err := osn.ListPeers(ctxRub); err != nil {
		t.Errorf("popis računala: %v", err)
	}
	if _, err := osn.IzdajOvlast(ctxRub, "laptop-y"); err != nil {
		t.Errorf("ovlast: %v", err)
	}
	if popis, err := osn.ListOvlasti(ctxRub); err != nil || len(popis) != 1 {
		t.Errorf("popis ovlasti: %d, %v", len(popis), err)
	}
	if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
		t.Errorf("opoziv: %v", err)
	}

	// Nečitljiv redak opoziva preskoči se samo uz ispravan opoziv u knjizi.
	if _, err := osn.db.Exec(`UPDATE opozivi SET opozvano_at = ?`, daleko); err != nil {
		t.Fatal(err)
	}
	if _, err := osn.ListOpozivi(ctxRub); err != nil {
		t.Errorf("popis opoziva: %v", err)
	}
	if pusta(t, osn, x) || !pusta(t, osn, y) {
		t.Error("opoziv iz knjige ne vrijedi samo za svoje računalo")
	}
	// Vrijedi i kad je u knjizi samo u verziji koja ne ide drugima.
	necitljivoU(t, osn, verzijeEntiteta(t, osn, EntityOpozivi)[0].VersionID)
	if _, err := osn.ListOpozivi(ctxRub); err != nil || pusta(t, osn, x) || !pusta(t, osn, y) {
		t.Errorf("opoziv iz verzije koja ne ide drugima: %v", err)
	}
	oznaka := OpozivClanstva + ":" + y.node.PublicKey() + ":proba"
	if _, err := osn.db.Exec(`INSERT INTO opozivi (id, vrsta, node_id, public_key, issued_at, opozvano_at, opozvao)
		VALUES (?, ?, 'laptop-y', ?, ?, ?, 'x')`, oznaka, OpozivClanstva, y.node.PublicKey(), daleko, daleko); err != nil {
		t.Fatal(err)
	}
	if _, err := osn.ListOpozivi(ctxRub); err == nil {
		t.Error("nečitljiv opoziv kojeg nema u knjizi je preskočen")
	}
	if pusta(t, osn, y) {
		t.Error("nečitljiv opoziv kojeg nema u knjizi ne poništava članstvo")
	}
}

// Potvrda se upiše i iza zapisa novije sheme pod istom oznakom, jednom, pa
// ide i računalu koje razgovara samo s ovim. Zapis novije sheme ostaje, a
// ostali zapisi iste razmjene stignu.
func TestPotvrdaPodZapisomNovijeSheme(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x", "laptop-c")
	b, x, c := cl[0], cl[1], cl[2]
	v := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	novi := rubniCvor(t, "laptop-n")
	m, err := osn.network.Admit("laptop-n", novi.javni(), "ured-a", MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	for entitet, zapis := range map[string]string{EntityOpozivi: v.EntityID, EntityMemberships: "laptop-n"} {
		novija := potpisanaProbe(t, nil, "laptop-b", entitet, zapis, `{"novo":1}`)
		novija.SchemaVersion = 99
		if n, err := b.rec.Apply(ctxRub, []ledger.Version{novija}); n != 1 || err != nil {
			t.Fatalf("zapis novije sheme: %d %v", n, err)
		}
	}
	proba := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "proba-1", `{"a":1}`)
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{v, clanstvoUVerziji(t, m), proba}); n != 3 || err != nil {
		t.Fatalf("polazno: %d %v", n, err)
	}
	for range 2 {
		razgovaraj(t, b, osn)
	}
	if len(verzijeEntiteta(t, b, entitetProbe)) != 1 {
		t.Error("ostali zapisi nisu stigli")
	}
	razgovaraj(t, c, b)
	for _, s := range []*Service{b, c} {
		if pusta(t, s, x) {
			t.Errorf("%s: opozvano računalo i dalje je član", s.node.ID)
		}
		if !pusta(t, s, novi) {
			t.Errorf("%s: primljeno računalo nije član", s.node.ID)
		}
	}
	// druga verzija od laptop-b je polazni zapis novije sheme
	for entitet, zapis := range map[string]string{EntityOpozivi: v.EntityID, EntityMemberships: "laptop-n"} {
		if n := vlastitihVerzija(t, b, entitet, zapis); n != 2 {
			t.Errorf("%s: %d verzija, očekivane 2", entitet, n)
		}
	}
	kvarUpisa(t, b, "INSERT", "opozivi", "")
	kvarUpisa(t, b, "UPDATE", "opozivi", "")
	if err := b.potvrdeZaTest(opozivUVerziji(t, OpozivClanstva, novi, osn, true)); err == nil {
		t.Error("greška baze nije javljena")
	}
}

// Potpisane potvrde u knjigu idu točno onakve kakve jesu: polje iz ranije
// verzije istog zapisa, koje program ne zna ili ga zna pod drugim velikim i
// malim slovima, ne prenosi se.
func TestPotvrdeBezTudjihPolja(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c", "laptop-x")
	b, c, x := cl[0], cl[1], cl[2]
	razgovaraj(t, b, osn)
	v := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	op := opozivIz(t, v)
	podmetni := func(s *Service, entitet, zapis string) {
		t.Helper()
		ranije := potpisanaProbe(t, s.node.key, s.node.ID, entitet, zapis, `{"issuedat":"2001-01-01T00:00:00Z","issued_AT":"2001-01-01T00:00:00Z","tudje":1}`)
		if n, err := s.rec.Apply(ctxRub, []ledger.Version{ranije}); n != 1 || err != nil {
			t.Fatalf("polazno: %d %v", n, err)
		}
	}
	podmetni(b, EntityOpozivi, op.ID)
	if err := b.potvrdeZaTest(v); err != nil {
		t.Fatal(err)
	}
	razgovaraj(t, c, b)
	for _, s := range []*Service{b, c} {
		if pusta(t, s, x) {
			t.Errorf("%s: opozvano računalo i dalje je član", s.node.ID)
		}
	}
	podmetni(osn, EntityOvlasti, "laptop-c")
	podmetni(osn, EntityMemberships, "laptop-c")
	podmetni(c, EntityZahtjeviObnove, "laptop-c")
	if _, err := c.ZatraziObnovu(ctxRub); err != nil {
		t.Fatal(err)
	}
	if _, err := osn.IzdajOvlast(ctxRub, "laptop-c"); err != nil {
		t.Fatal(err)
	}
	if err := osn.saveMembership(ctxRub, *c.myMembership(ctxRub)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		s       *Service
		entitet string
	}{{b, EntityOpozivi}, {osn, EntityOvlasti}, {osn, EntityMemberships}, {c, EntityZahtjeviObnove}} {
		sve := verzijeEntiteta(t, p.s, p.entitet)
		if zadnja := string(sve[len(sve)-1].Payload); strings.Contains(zadnja, "tudje") || strings.Contains(zadnja, "2001") {
			t.Errorf("%s nosi tuđa polja: %s", p.entitet, zadnja)
		}
	}
}

// Članstvo koje knjiga već ima ne upisuje se opet, ma kako bilo zapisano i
// istječe li, a kasnije izdano koje više ne vrijedi ne sprječava upis.
func TestIstoClanstvoUDrugomObliku(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c")
	b, c, x := cl[0], cl[1], rubniCvor(t, "laptop-x")
	razgovaraj(t, b, c)
	sada := time.Now()
	izdaj := func(od time.Time, traje time.Duration) syncnet.Membership {
		t.Helper()
		m, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", od, traje)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// rok prije izdavanja: ne upisuje se, i ne kruži
	naopako := izdaj(sada, -time.Hour)
	for _, s := range []*Service{b, c, b} {
		if err := s.potvrdeZaTest(clanstvoUVerziji(t, naopako)); err != nil {
			t.Fatal(err)
		}
	}
	if n := zapisaClanstva(t, b, "laptop-x") + zapisaClanstva(t, c, "laptop-x"); n != 0 {
		t.Errorf("rok prije izdavanja: %d zapisa", n)
	}

	// kasnije izdano, ali više ne vrijedi: valjano ulazi
	kratko := izdaj(sada.Add(-60*24*time.Hour), 24*time.Hour)
	if n, err := b.rec.Apply(ctxRub, []ledger.Version{clanstvoUVerziji(t, kratko)}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	m := izdaj(sada.Add(-90*24*time.Hour), MembershipValidity)
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, m)); err != nil {
		t.Fatal(err)
	}
	if n := zapisaClanstva(t, b, "laptop-x"); n != 2 || !pusta(t, b, x) {
		t.Errorf("valjano uz kasnije nevaljano: %d zapisa", n)
	}

	oblici := func(m syncnet.Membership) (out []ledger.Version) {
		zona, dio, potpis := m, m, m
		zona.IssuedAt, zona.ExpiresAt = uZoni(m.IssuedAt), uZoni(m.ExpiresAt)
		dio.IssuedAt, dio.ExpiresAt = m.IssuedAt.Add(300*time.Millisecond), m.ExpiresAt.Add(700*time.Millisecond)
		potpis.Signature = m.Signature[:10] + "\n" + m.Signature[10:]
		for _, x := range []syncnet.Membership{zona, dio, potpis, m} {
			out = append(out, clanstvoUVerziji(t, x))
		}
		return out
	}
	for range 3 {
		if err := b.potvrdeZaTest(oblici(m)...); err != nil {
			t.Fatal(err)
		}
	}
	if n := zapisaClanstva(t, b, "laptop-x"); n != 2 {
		t.Errorf("isto u drugom obliku: %d zapisa", n)
	}
	// i kad ga knjiga nema, uđe jednom, u obliku u kojem je izdano
	novo := izdaj(sada, MembershipValidity)
	if err := b.potvrdeZaTest(oblici(novo)...); err != nil {
		t.Fatal(err)
	}
	redak, err := b.getMembership(ctxRub, "laptop-x")
	if n := zapisaClanstva(t, b, "laptop-x"); n != 3 || err != nil || kljucSadrzaja(*redak) != kljucSadrzaja(novo) {
		t.Errorf("novo u više oblika: %d zapisa, %+v, %v", n, redak, err)
	}

	// Zapis u knjizi koji se od valjanog razlikuje, pa sam ne vrijedi, ne
	// uzima se za isti.
	y := rubniCvor(t, "laptop-y")
	pravo, err := osn.network.Admit("laptop-y", y.javni(), "ured-a", MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	izmijenjeno := pravo
	izmijenjeno.ExpiresAt = pravo.ExpiresAt.Add(time.Hour)
	if n, err := b.rec.Apply(ctxRub, []ledger.Version{clanstvoUVerziji(t, izmijenjeno)}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if err := b.potvrdeZaTest(clanstvoUVerziji(t, pravo)); err != nil || !pusta(t, b, y) {
		t.Errorf("izmijenjen zapis sprječava upis valjanog: %v", err)
	}
}

// Isti opoziv s drukčije zapisanim potpisom ne daje nove zapise.
func TestIstiOpozivUDrugomObliku(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	v := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	drugi := opozivIz(t, v)
	drugi.Potpis = "\n" + drugi.Potpis
	for range 2 {
		if err := b.potvrdeZaTest(sOpozivom(t, v, drugi), v, v); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(verzijeEntiteta(t, b, EntityOpozivi)); n != 1 {
		t.Errorf("opoziva u knjizi: %d", n)
	}
	// zapis pod istom oznakom koji sam ne vrijedi ne uzima se za opoziv
	ispravna := opozivUVerziji(t, OpozivClanstva, b, osn, true)
	pokvaren := opozivIz(t, ispravna)
	pokvaren.Potpis = base64.StdEncoding.EncodeToString(make([]byte, 64))
	oznaka := potpisanaProbe(t, nil, "x", EntityOpozivi, ispravna.EntityID, "{}")
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{sOpozivom(t, oznaka, pokvaren)}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if err := osn.potvrdeZaTest(ispravna); err != nil {
		t.Fatal(err)
	}
	if n := len(verzijeEntiteta(t, osn, EntityOpozivi)); n != 2 {
		t.Errorf("pokvaren zapis sprječava upis ispravnog: %d", n)
	}
}

// Prijepisi istog članstva i opoziva, u knjizi i u poruci, gledaju se
// jednom: trajanje ne raste s umnoškom njihova broja.
func TestMnogoPrijepisaPotvrda(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	const n = 600
	clanstvo := *osn.myMembership(ctxRub)
	staro, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", time.Now().Add(-time.Hour), MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	op := opozivUVerziji(t, OpozivOvlasti, x, osn, true)
	predlozak := []ledger.Version{clanstvoUVerziji(t, clanstvo), clanstvoUVerziji(t, staro), op}
	var uKnjizi, uPoruci []ledger.Version
	for range n {
		for _, p := range predlozak {
			uKnjizi = append(uKnjizi, potpisanaProbe(t, nil, "x", p.Entity, p.EntityID, string(p.Payload)))
			uPoruci = append(uPoruci, potpisanaProbe(t, nil, "x", p.Entity, p.EntityID, string(p.Payload)))
		}
	}
	if k, err := b.rec.Apply(ctxRub, uKnjizi); k != len(uKnjizi) || err != nil {
		t.Fatal(k, err)
	}
	pocetak := time.Now()
	fali, err := b.potvrdeKojihNema(ctxRub, procitajPotvrde(uPoruci), nil)
	if err != nil || !fali.prazno() {
		t.Errorf("poznate potvrde: %+v, %v", fali, err)
	}
	if trajalo := time.Since(pocetak); trajalo > 5*time.Second {
		t.Errorf("%d prijepisa: %v", n, trajalo)
	} else {
		t.Logf("%d prijepisa: %v", n, trajalo)
	}
}

// Računalo s imenom koje pravilo više ne prihvaća zadržava ga i kad je
// ovlast oduzeta onome tko ga je primio; nakon opoziva njega samog ne.
func TestStaroImeNakonOduzeteOvlasti(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "primatelj-c")
	c, stari := cl[0], rubniCvor(t, "Stari_Laptop")
	if _, err := osn.IzdajOvlast(ctxRub, "primatelj-c"); err != nil {
		t.Fatal(err)
	}
	razgovaraj(t, c, osn)
	if ovlast, err := osn.getOvlast(ctxRub, "primatelj-c"); err != nil || ovlast == nil {
		t.Fatal(ovlast, err)
	} else if err := c.saveOvlast(ctxRub, *ovlast); err != nil {
		t.Fatal(err)
	}
	primiIzravno(t, c, stari)
	razgovaraj(t, c, osn)
	osn.PostaviPraviloImena(strogoIme)
	pogodjeni, err := osn.OpozoviOvlast(ctxRub, "primatelj-c")
	if err != nil || len(pogodjeni) != 1 || pogodjeni[0] != "Stari_Laptop" {
		t.Fatalf("pogođeni: %v, %v", pogodjeni, err)
	}
	if ishod, m := upariIme(t, osn, stari); ishod.Ishod != IshodPrimio || m == nil {
		t.Fatalf("ponovno uparivanje: %+v", ishod)
	}
	if _, err := osn.RevokeMembership(ctxRub, "Stari_Laptop"); err != nil {
		t.Fatal(err)
	}
	if ishod, m := upariIme(t, osn, stari); ishod.Ishod == IshodPrimio || m != nil {
		t.Errorf("nakon opoziva: %+v", ishod)
	}
}

// Verzija s vremenom nastanka izvan godina od 1. do 9999. ne ulazi ni
// razmjenom ni uvozom arhive, a ona koja je u knjizi od prije ne zaustavi
// razmjenu ni izvoz.
func TestVerzijaIzvanGodinaNeZaustaviRazmjenu(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c")
	b, c := cl[0], cl[1]
	daleko := time.Date(10000, 1, 1, 0, 30, 0, 0, time.UTC)
	losa := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "losa", `{"a":1}`)
	losa.CreatedAt = daleko.In(time.FixedZone("", -5*3600))
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{losa}); n != 0 || err != nil {
		t.Errorf("upis: %d, %v", n, err)
	}
	losa.CreatedAt = time.Now().UTC()
	dobra := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "dobra", `{"a":1}`)
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{losa, dobra}); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := osn.ExportFile(ctxRub, put, []string{""}); err != nil {
		t.Fatal(err)
	}
	arhiva, err := sql.Open(upravljacArhive, put)
	if err != nil {
		t.Fatal(err)
	}
	defer arhiva.Close()
	for _, db := range []*sql.DB{osn.db, arhiva} {
		if _, err := db.Exec(`UPDATE record_versions SET created_at = ? WHERE entity_id = 'losa'`, daleko); err != nil {
			t.Fatal(err)
		}
	}
	razgovaraj(t, b, osn)
	if _, err := c.ImportFile(ctxRub, put); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Service{b, c} {
		if v := verzijeEntiteta(t, s, entitetProbe); len(v) != 1 || v[0].EntityID != "dobra" {
			t.Errorf("%s: %d zapisa", s.node.ID, len(v))
		}
	}
	if _, err := osn.ExportFile(ctxRub, filepath.Join(t.TempDir(), "druga.db"), []string{""}); err != nil {
		t.Errorf("izvoz: %v", err)
	}
	if _, err := arhiva.Exec(`UPDATE record_versions SET created_at = 'nije vrijeme' WHERE entity_id = 'losa'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ImportFile(ctxRub, put); err == nil {
		t.Error("pokvarena arhiva uvezena je bez greške")
	}
}

// Članstvo izdano uz ovlast čiji je potpis drukčije zapisan (prelomljen u dva
// retka) vrijedi i upiše se jednom, s istim zapisom: potpis članstva ga pokriva.
func TestClanstvoUzDrukcijeZapisanPotpisOvlasti(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "primatelj-c")
	b, c, x := cl[0], cl[1], rubniCvor(t, "laptop-x")
	ovlast, err := osn.IzdajOvlast(ctxRub, "primatelj-c")
	if err != nil {
		t.Fatal(err)
	}
	ovlast.Signature = ovlast.Signature[:10] + "\n" + ovlast.Signature[10:]
	m, err := syncnet.AdmitAs(c.node.key, ovlast, "laptop-x", x.javni(), MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := b.potvrdeZaTest(clanstvoUVerziji(t, m)); err != nil {
			t.Fatal(err)
		}
	}
	if n := zapisaClanstva(t, b, "laptop-x"); n != 1 || !pusta(t, b, x) {
		t.Errorf("zapisa članstva %d", n)
	}
}

// Pokvaren opoziv ispred ispravnog s istom oznakom, u istoj poruci, ne
// zakloni ispravan
func TestPokvarenOpozivIspredIspravnog(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-x")
	b, x := cl[0], cl[1]
	v := opozivUVerziji(t, OpozivClanstva, x, osn, true)
	op := opozivIz(t, v)
	op.NodeID = "laptop-y"
	prva := sOpozivom(t, potpisanaProbe(t, rubniCvor(t, "nepoznat").node.key, "nepoznat", EntityOpozivi, op.ID, "{}"), op)
	if err := b.potvrdeZaTest(prva, v); err != nil {
		t.Fatal(err)
	}
	if n := len(verzijeEntiteta(t, b, EntityOpozivi)); n != 1 || pusta(t, b, x) {
		t.Errorf("upisano opoziva %d, opozvano računalo je član: %v", n, pusta(t, b, x))
	}
}

// Redak tablice s vremenom u godini 0 preskoči se kao i onaj nakon 9999., a
// članstvo vrijedi iz knjige
func TestRedakUGodiniNula(t *testing.T) {
	osn, _ := mrezaPotvrda(t, "laptop-b", "laptop-x")
	if _, err := osn.db.Exec(`UPDATE memberships SET issued_at = ? WHERE node_id = 'laptop-x'`, time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := osn.getMembership(ctxRub, "laptop-x"); !errors.As(err, new(*necitljivoVrijeme)) {
		t.Errorf("redak: %v", err)
	}
	if m, err := osn.izabranoClanstvo(ctxRub, "laptop-x"); err != nil || m.IssuedAt.Year() < 2000 {
		t.Errorf("članstvo: %+v, %v", m, err)
	}
}

// Opoziv, obnova i ovlast prolaze i kad u knjizi stoji zapis novije sheme
// koji je o svojem članstvu i ovlasti napisao sam član
func TestOdlukeOClanuUzZapisNovijeSheme(t *testing.T) {
	for ime, odluka := range map[string]struct {
		radnja       func(osn *Service) error
		clan, ovlast bool
	}{
		"opoziv članstva": {func(osn *Service) error { _, err := osn.RevokeMembership(ctxRub, "laptop-x"); return err }, false, false},
		"opoziv ovlasti":  {func(osn *Service) error { _, err := osn.OpozoviOvlast(ctxRub, "laptop-x"); return err }, true, false},
		"obnova članstva": {func(osn *Service) error { _, err := osn.ObnoviClana(ctxRub, "laptop-x"); return err }, true, true},
		"nova ovlast":     {func(osn *Service) error { _, err := osn.IzdajOvlast(ctxRub, "laptop-x"); return err }, true, true},
	} {
		osn, x := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-x")
		m, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", time.Now().Add(-time.Hour), 40*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := osn.saveMembership(ctxRub, m); err != nil {
			t.Fatal(err)
		}
		n := osn.NetworkInfo()
		if err := x.joinNetwork(ctxRub, welcomePack{NetworkName: n.Name, NetworkKey: n.PublicKey, ForYou: &m}); err != nil {
			t.Fatal(err)
		}
		if _, err := osn.IzdajOvlast(ctxRub, "laptop-x"); err != nil {
			t.Fatal(err)
		}
		razgovaraj(t, x, osn)
		for _, entitet := range []string{EntityMemberships, EntityOvlasti} {
			v := potpisanaProbe(t, nil, "laptop-x", entitet, "laptop-x", `{"novo":1}`)
			v.SchemaVersion = 99
			if v.Potpis, v.KljucAutora, err = syncnet.PotpisiVerziju(x.node.key, Protocol, PodaciVerzije(v)); err != nil {
				t.Fatal(err)
			}
			if n, err := x.rec.Apply(ctxRub, []ledger.Version{v}); n != 1 || err != nil {
				t.Fatalf("polazno: %d %v", n, err)
			}
		}
		razgovaraj(t, x, osn)
		for _, entitet := range []string{EntityMemberships, EntityOvlasti} {
			if v, err := osn.rec.Latest(ctxRub, entitet, "laptop-x"); err != nil || v.SchemaVersion != 99 {
				t.Fatalf("%s: zapis novije sheme nije stigao: %+v, %v", entitet, v, err)
			}
		}
		if err := odluka.radnja(osn); err != nil {
			t.Errorf("%s: %v", ime, err)
			continue
		}
		razgovaraj(t, x, osn) // odluka je u knjizi, pa je i član dobije
		for _, s := range []*Service{osn, x} {
			ovlasti, err := s.ovlastiCvora(ctxRub, "laptop-x")
			if err != nil {
				t.Fatal(err)
			}
			if pusta(t, s, x) != odluka.clan || (len(ovlasti) > 0) != odluka.ovlast {
				t.Errorf("%s, %s: član %v, ovlasti %d", ime, s.node.ID, pusta(t, s, x), len(ovlasti))
			}
		}
	}
}
