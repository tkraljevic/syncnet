package sync

// Prijem verzija s vremenom ispred sata: dnevnik i ploča, krug razgovora
// koji ne pomiče ništa, izvoz arhive, uvoz paketa i brisanje kanala uz
// verzije koje je knjiga primila prije provjere oznake.

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Verzije koje stignu s vremenom ispred sata ne pamte se jedna po jedna:
// u dnevniku je jedan redak po autoru, a autor kojeg ovo računalo poznaje
// ide na ploču dok mu takve verzije stižu, a sat mu ide naprijed: laptop-c
// piše po točnom satu, samo iza verzije koja je ispred. Neispravna verzija i dalje ide
// u dnevnik jednom.
func TestKasneVerzijeJednimRetkomPoAutoru(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	dnevnik := snimiDnevnik(t)
	sada := time.Now()
	stiglo := []ledger.Version{
		verzijaProbe(oznakaVremena(sada.Add(time.Hour), 1), "cvor-a", "z1"),
		verzijaProbe(oznakaVremena(sada.Add(time.Hour), 2), "cvor-a", "z2"),
		verzijaProbe(oznakaVremena(sada.Add(2*time.Hour), 3), "cvor-a", "z3"),
		verzijaProbe(oznakaVremena(sada.Add(time.Minute), 4), "laptop-a", "z4"),
		verzijaProbe(oznakaVremena(sada.Add(time.Hour), 5), "nepoznat", "z5"),
		verzijaProbe("~", "cvor-a", "z6"),
		verzijaProbe(oznakaVremena(sada.Add(-time.Minute), 7), "cvor-a", "z7"),
		verzijaProbe(oznakaVremena(sada.Add(6*time.Minute), 8), "laptop-c", "z8"),
	}
	for range 2 {
		if got, _, _ := s.preskociNeispravne(ctxRub, prijem{put: "razmjena"}, stiglo); len(got) != 1 || got[0].EntityID != "z7" {
			t.Fatalf("prošlo %v", got)
		}
	}
	if n := len(dnevnik.sa("razmjena: primljena verzija", "takvih u poruci")); n != 8 {
		t.Errorf("redaka o verzijama koje kasne %d: %q", n, dnevnik.sa("takvih u poruci"))
	}
	if n := len(dnevnik.sa(`autora "cvor-a"`, "takvih u poruci 3")); n != 2 {
		t.Errorf("redak za autora: %q", dnevnik.sa(`autora "cvor-a"`))
	}
	if n := len(dnevnik.sa(`"~"`)); n != 1 {
		t.Errorf("neispravna u dnevniku %d puta", n)
	}
	n := 0
	s.preskocene.Range(func(_, _ any) bool { n++; return true })
	if n != 1 {
		t.Errorf("zapamćenih preskočenih %d", n)
	}

	st := &Status{Peers: []PeerStatus{{Peer: Peer{NodeID: "cvor-a", Name: "Čvor A"}}, {Peer: Peer{NodeID: "laptop-a"}}, {Peer: Peer{NodeID: "laptop-c"}}}}
	u := s.upozorenjaSata(st, time.Now())
	if len(u) != 1 || u[0].Vrsta != UpozorenjeSatOdstupa || u[0].Racunalo != "Čvor A" {
		t.Errorf("ploča: %+v", u)
	}
	if u := s.upozorenjaSata(st, time.Now().Add(satOdstupaDo+time.Minute)); len(u) != 0 {
		t.Errorf("ploča nakon %v: %+v", satOdstupaDo, u)
	}
}

// Autora se pamti najviše najviseSatiDrugih, a stari zapisi otpadnu
func TestSatiDrugihOgradjeni(t *testing.T) {
	var z satiDrugih
	sada := time.Now()
	for i := range najviseSatiDrugih + 5 {
		z.zapamti(fmt.Sprint("autor-", i), sada)
	}
	if n := len(z.nedavno(sada)); n != najviseSatiDrugih {
		t.Errorf("zapamćeno %d autora", n)
	}
	z.zapamti("autor-0", sada)
	kasnije := sada.Add(satOdstupaDo + time.Second)
	z.zapamti("novi", kasnije)
	if got := z.nedavno(kasnije); len(got) != 1 || got[0] != "novi" {
		t.Errorf("nakon isteka: %v", got)
	}
}

// Vlastita verzija s vremenom ispred sata (napisana dok je sat bio
// naprijed, prije ponovnog pokretanja) ne ide drugima, ali nije ni
// neispravna: ne broji se na ploči i ne pomiče zapamćenu granicu druge
// strane, pa i dalje čeka da joj vrijeme dođe
func TestKasnaVlastitaVerzijaCeka(t *testing.T) {
	a, b := izdavacIPrimatelj(t)
	const kanal = "ocitanja/16/2026"
	dobra := oznakaVremena(time.Now().Add(-time.Minute), 1)
	upisiRedakKnjige(t, b, dobra, kanal, `{"n":1}`)
	upisiRedakKnjige(t, b, oznakaVremena(time.Now().Add(time.Hour), 2), kanal, `{"n":2}`)
	kljuc := ledger.FrontierKey(b.node.ID, kanal)
	mine, err := b.rec.Frontier(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	granica := map[string]string{}
	for k := range mine {
		if k != kljuc {
			granica[k] = mine[k]
		}
	}
	var stiglo deltaMsg
	o := nazoviSkriptu(t, b, a, false, primiDeltu(granica, &stiglo))
	if o.err != nil || o.sent != 1 || idoviVerzija(stiglo.Versions) != dobra {
		t.Fatalf("poslano %d (%s), %v", o.sent, idoviVerzija(stiglo.Versions), o.err)
	}
	if got := o.theirs.Frontier[kljuc]; got != dobra {
		t.Errorf("zapamćena granica druge strane %q, očekivano %q", got, dobra)
	}
	if u := b.upozorenjeNeispravnih(); u != nil {
		t.Errorf("ploča: %+v", u)
	}
}

// Ni paket ne nosi vlastitu verziju s vremenom ispred sata, a ni on je ne
// broji na ploči kao neispravnu
func TestIzvozCopaBezKasneVerzije(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	const kanal = "ocitanja/16/2026"
	upisiOcitanja(t, a, kanal, "r-1")
	upisiRedakKnjige(t, a, oznakaVremena(time.Now().Add(time.Hour), 2), kanal, `{"n":2}`)
	vrsta, podrucje, godina := ledger.SplitChannel(kanal)
	if m, _ := izvezi(t, a, CopObuhvat{Vrsta: vrsta, AreaID: podrucje, Od: godina, Do: godina}, []string{kanal}, false); m.Zapisa != 1 {
		t.Errorf("paket: %d zapisa", m.Zapisa)
	}
	if u := a.upozorenjeNeispravnih(); u != nil {
		t.Errorf("ploča: %+v", u)
	}
}

// Krug razgovora s istim čvorom staje kad dva zaredom ništa ne pomaknu:
// druga strana preskoči sve poslano (verzije s njezinim imenom i
// vremenom ispred njezina sata), pa bi skraćena delta inače išla 200 puta.
// Skraćena delta koju druga strana upiše i dalje ide dok ne stigne sve.
func TestKrugBezNapretkaStane(t *testing.T) {
	a, b := serverILaptop(t)
	par := clanovi(t, "cvor-a-2", "laptop-drugi")
	c, d := par[0], par[1]
	c.SetWantsAll(true)
	d.SetWantsAll(true)
	izjednaci(t, c, d)
	defer SuziDeltu(300)()
	kanal := "ocitanja/16/2026"
	peer, err := a.GetPeer(ctxRub, b.node.ID)
	if err != nil || peer == nil {
		t.Fatalf("laptop u popisu servera: %v", err)
	}
	for i := 1; i <= 3; i++ {
		upisiStalno(t, a, stalnaVerzija(oznakaVremena(time.Now().Add(2*time.Minute), i), b.node.ID, kanal, fmt.Sprint("z", i), `{"n":1}`))
	}
	out := a.syncPeers(ctxRub, []Peer{*peer})
	if got := out[b.node.ID]; got != (IshodRazmjene{Poslano: 3, Krugova: 3}) {
		t.Errorf("krug bez napretka: %+v", got)
	}

	// isto, a druga strana upisuje: ide dok ne stigne sve
	for i := 1; i <= 3; i++ {
		upisiStalno(t, c, stalnaVerzija(oznakaVremena(time.Now().Add(-time.Minute), i), c.node.ID, kanal, fmt.Sprint("z", i), `{"n":1}`))
	}
	peer, err = c.GetPeer(ctxRub, d.node.ID)
	if err != nil || peer == nil {
		t.Fatalf("drugi laptop u popisu: %v", err)
	}
	out = c.syncPeers(ctxRub, []Peer{*peer})
	if got := out[d.node.ID]; got != (IshodRazmjene{Poslano: 3, Krugova: 3}) {
		t.Errorf("krug koji upisuje: %+v", got)
	}
}

// Razgovor koji nije stigao do granica nema otisak, pa se krug ne prekida
// zbog njega; prekida ga isti otisak triput zaredom, a novi broji iznova
func TestPomakloBezOtiska(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	var n napredakKruga
	if !s.pomaklo("cvor-a", &n) {
		t.Error("bez otiska nije pomaknuto")
	}
	s.otisci.Store("cvor-a", "")
	if !s.pomaklo("cvor-a", &n) {
		t.Error("prazan otisak nije pomaknuto")
	}
	for i, ocekivano := range []bool{true, true, true, true, false} {
		s.otisci.Store("cvor-a", []string{"a", "a", "b", "b", "b"}[i])
		if got := s.pomaklo("cvor-a", &n); got != ocekivano {
			t.Errorf("otisak %d: pomaknuto %v", i, got)
		}
	}
}

// Arhiva knjige (.db) ne nosi verzije koje razmjena ne šalje: uvezao bi ih
// i stariji program, koji oznaku ne provjerava
func TestIzvozArhiveBezNeispravneOznake(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	const kanal = "ocitanja/16/2026"
	upisiOcitanja(t, a, kanal, "r-1")
	upisiRedakKnjige(t, a, "~", kanal, `{"n":2}`)
	upisiRedakKnjige(t, a, "ffffffff-ffff-7fff-bfff-ffffffffffff", kanal, `{"n":3}`)
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if n, err := a.ExportFile(ctxRub, put, []string{kanal}); err != nil || n != 1 {
		t.Fatalf("izvoz: %d %v", n, err)
	}
	arhiva, err := sql.Open("sqlite", put)
	if err != nil {
		t.Fatal(err)
	}
	defer arhiva.Close()
	var n int
	if err := arhiva.QueryRow(`SELECT count(*) FROM record_versions WHERE entity_id = 'r-1'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("u arhivi %d verzija zapisa r-1, %v", n, err)
	}
	if err := arhiva.QueryRow(`SELECT count(*) FROM record_versions`).Scan(&n); err != nil || n != 1 {
		t.Errorf("u arhivi %d verzija, %v", n, err)
	}

	// knjiga sa samo takvim verzijama ne daje arhivu
	b := rubnaMreza(t, "cvor-b")
	upisiRedakKnjige(t, b, "~", kanal, `{"n":2}`)
	if _, err := b.ExportFile(ctxRub, filepath.Join(t.TempDir(), "prazna.db"), []string{kanal}); err == nil {
		t.Error("izvoz bez ijedne ispravne verzije")
	}
}

// Uvoz paketa: verzija iz budućnosti koju bi ograda prihvata odbila ne
// ulazi među odbijene, jer otpadne prije nje. Ispravna odbijena ulazi kao
// i prije.
func TestUvozCopaOdbijenoBezVerzijeIzBuducnosti(t *testing.T) {
	a, b := izdavacIPrimatelj(t)
	b.Accept(odbijaStaro)
	const kanal = "ocitanja/16/2024"
	staro := verzijaProbe(oznakaVremena(time.Now().Add(-time.Hour), 1), a.node.ID, "staro-1")
	buduce := verzijaProbe(oznakaVremena(time.Now().Add(time.Hour), 2), a.node.ID, "staro-2")
	staro.Channel, buduce.Channel = kanal, kanal
	if _, err := b.UveziCop(ctxRub, copSaZapisima(t, a, kanal, []ledger.Version{staro, buduce})); err != nil {
		t.Fatal(err)
	}
	var od, do string
	if err := b.db.QueryRow(`SELECT odbijeno_od, odbijeno_do FROM rupe_knjige WHERE node_id = ? AND channel = ?`, a.node.ID, kanal).Scan(&od, &do); err != nil {
		t.Fatal(err)
	}
	if do != staro.VersionID {
		t.Errorf("odbijeno do %q, očekivano %q", do, staro.VersionID)
	}
}

// Rupe izdavača paketa ograde se do najveće verzije ključa koja je prošla
// provjeru, kao kod arhive knjige: verzija iz budućnosti ne širi ono što
// ovo računalo poslije traži
func TestUvozCopaRupeBezVerzijeIzBuducnosti(t *testing.T) {
	a, b := izdavacIPrimatelj(t)
	const kanal = "ocitanja/16/2026"
	prava := verzijaProbe(oznakaVremena(time.Now().Add(-time.Hour), 1), a.node.ID, "z1")
	buduca := verzijaProbe(oznakaVremena(time.Now().Add(time.Hour), 2), a.node.ID, "z2")
	prava.Channel, buduca.Channel = kanal, kanal
	kljuc := ledger.FrontierKey(a.node.ID, kanal)
	put := copSaZapisimaIRupama(t, a, kanal, []ledger.Version{prava, buduca}, map[string]raspon{kljuc: {Do: beskraj}})
	if rep, err := b.UveziCop(ctxRub, put); err != nil || rep.Novih != 1 {
		t.Fatalf("uvoz: %+v %v", rep, err)
	}
	var do string
	if err := b.db.QueryRow(`SELECT trazi_do FROM rupe_knjige WHERE node_id = ? AND channel = ?`, a.node.ID, kanal).Scan(&do); err != nil {
		t.Fatal(err)
	}
	if do != prava.VersionID {
		t.Errorf("traži do %q, očekivano %q", do, prava.VersionID)
	}
}

// Brisanje kanala ne upisuje vlastiti spomenik iza tuđeg spomenika koji
// knjiga ima od prije provjere oznake: takav se ne broji, pa brisanje prođe
// i odnese ga kao i ostale tuđe verzije. Iza ispravnog tuđeg spomenika
// vlastiti se upiše kao i prije.
func TestBrisanjeKanalaPrekoNeispravnogSpomenika(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	probnoBrisanje(t, s)
	kanal := "prijave/16/2026"
	vlastitaVerzija(t, s, kanal, "prijave", "p-nasa")
	vlastitaVerzija(t, s, kanal, "prijave", "p-obrisana")
	tudjiSpomenik(t, s, kanal, "prijave", "p-obrisana")
	// spomenici s drugog računala, primljeni prije provjere oznake
	for _, z := range []struct{ id, zapis string }{
		{"ffffffff-ffff-7fff-bfff-ffffffffffff", "p-nasa"},
		{"ffffffff-fffe-7fff-bfff-ffffffffffff", "p-obrisana"},
	} {
		if _, err := s.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'prijave', ?, 'cvor-a-ured', '', 1, '{}', ?, 1, ?)`, z.id, z.zapis, time.Now().UTC(), kanal); err != nil {
			t.Fatal(err)
		}
	}
	s.OnApplied(func(context.Context, []ledger.Version) error { return nil })
	if _, err := s.PurgeChannel(ctxRub, kanal); err != nil {
		t.Fatalf("brisanje: %v", err)
	}
	nasa, err := s.rec.Latest(ctxRub, "prijave", "p-nasa")
	if err != nil || nasa.Archived || nasa.NodeID != s.node.ID {
		t.Errorf("p-nasa nakon brisanja: %+v %v", nasa, err)
	}
	obrisana, err := s.rec.Latest(ctxRub, "prijave", "p-obrisana")
	if err != nil || !obrisana.Archived || obrisana.NodeID != s.node.ID || strings.HasPrefix(obrisana.VersionID, "ffff") {
		t.Errorf("p-obrisana nakon brisanja: %+v %v", obrisana, err)
	}
}

// Sat autora odstupa kad je naprijed vrijeme nastanka ili kad je oznaka
// daleko, a ne stoji odmah iza prethodne verzije istog zapisa: tako piše
// računalo kojem je sat ispravljen, a program nije ponovno pokrenut.
func TestSatIdeNaprijed(t *testing.T) {
	sada := time.Now()
	for _, p := range []struct {
		oznaka, nastala, prethodna time.Duration
		naprijed                   bool
	}{
		{6 * time.Minute, 0, 0, false},
		{6 * time.Minute, 4 * time.Minute, 0, false},
		{6 * time.Minute, 6 * time.Minute, 0, true},
		{9 * time.Minute, 0, 0, false},
		{11 * time.Minute, 0, 0, true},
		{90 * 24 * time.Hour, 90 * 24 * time.Hour, 0, true}, // kasni sat ovog računala
		{3 * time.Hour, 0, 3*time.Hour - time.Second, true},
		{3 * time.Hour, 0, 3*time.Hour - 2*time.Millisecond, false},
		{3 * time.Hour, 0, 30 * time.Hour, false},
		{3 * time.Hour, 3 * time.Hour, 3*time.Hour - 2*time.Millisecond, true},
	} {
		v := verzijaProbe(oznakaVremena(sada.Add(p.oznaka), 1), "cvor-a", "z")
		v.CreatedAt = sada.Add(p.nastala)
		if p.prethodna != 0 {
			v.Supersedes = oznakaVremena(sada.Add(p.prethodna), 2)
		}
		if n := satIdeNaprijed(v, sada); n != p.naprijed {
			t.Errorf("%+v: %v", p, n)
		}
	}
}
