package sync

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// verzijaCvora je broj verzija zapisa računala u knjizi
func verzijaCvora(t *testing.T, s *Service, id string) (n int) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT count(*) FROM record_versions WHERE entity = ? AND entity_id = ?`, EntityPeers, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// primiNaDaljinu: a primi b zahtjevom i potvrdom, kao na stranici
func primiNaDaljinu(t *testing.T, a, b *Service) {
	t.Helper()
	zahtjev, kod, err := b.NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	potvrda, err := a.PrimiZahtjev(ctxRub, zahtjev, kod, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.UveziPotvrdu(ctxRub, potvrda); err != nil {
		t.Fatal(err)
	}
}

// naPopisu je redak računala id u Stanju razmjene (nil kad ga nema)
func naPopisu(t *testing.T, s *Service, id string) *PeerStatus {
	t.Helper()
	st, err := s.Status(ctxRub, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != len(st.Peers) {
		t.Errorf("ukupno %d, a redaka %d", st.Total, len(st.Peers))
	}
	for i := range st.Peers {
		if st.Peers[i].NodeID == id {
			return &st.Peers[i]
		}
	}
	return nil
}

// razmijeniDoKraja: a zove b dok ne ostane ništa što nije stiglo
func razmijeniDoKraja(t *testing.T, a, b *Service) {
	t.Helper()
	for range 6 {
		primljeno, poslano, err := a.SyncWith(ctxRub, b.node.ID)
		if err != nil {
			t.Fatal(err)
		}
		if primljeno+poslano == 0 {
			return
		}
	}
	t.Fatal("razmjena nema kraja")
}

// Računalo primljeno na daljinu odmah je u Stanju razmjene, po članstvu. Zapis
// o njemu ne upisuje nitko, ni ono samo: prazan bi mogao pregaziti adrese koje
// drugi znaju. Maknuto s popisa ostaje maknuto dok ne dobije novo članstvo.
func TestPrimljenoNaDaljinuJeNaPopisu(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "laptop-b")
	b.node.Name = "Laptop B"
	naPetlji(t, a)
	primiNaDaljinu(t, a, b)
	p := naPopisu(t, a, b.node.ID)
	if p == nil || !p.SamoClanstvo || !p.Member || p.Name != "" || p.PublicKey != b.node.PublicKey() || p.Reachability != "never" {
		t.Fatalf("redak po članstvu: %+v", p)
	}
	upoznaj(t, b, a, adresaNaPetlji(a))
	m, err := a.izabranoClanstvo(ctxRub, a.node.ID)
	if err != nil || b.saveMembership(ctxRub, *m) != nil {
		t.Fatalf("članstvo računala koje prima: %v", err)
	}
	razmijeniDoKraja(t, b, a)
	cekajBiljeske(t, a)
	if p = naPopisu(t, a, b.node.ID); p == nil || !p.SamoClanstvo || p.Reachability != "online" {
		t.Errorf("razmjena člana bez zapisa nije zabilježena: %+v", p)
	}
	if na, nb := verzijaCvora(t, a, b.node.ID), verzijaCvora(t, b, b.node.ID); na+nb != 0 {
		t.Errorf("zapis računala upisan je sam: %d i %d", na, nb)
	}
	if naPopisu(t, b, b.node.ID) != nil {
		t.Error("računalo je na vlastitom popisu")
	}

	// zapis dodan pa maknut: članstvo od prije ga ne vraća, novije vraća
	if err := a.SavePeer(ctxRub, Peer{NodeID: b.node.ID, PublicKey: b.node.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	if p = naPopisu(t, a, b.node.ID); p == nil || p.SamoClanstvo {
		t.Errorf("redak uz zapis: %+v", p)
	}
	if err := a.ForgetPeer(ctxRub, b.node.ID); err != nil {
		t.Fatal(err)
	}
	if p = naPopisu(t, a, b.node.ID); p != nil {
		t.Errorf("maknuto računalo opet je na popisu: %+v", p)
	}
	if a.maknutoSPopisa(ctxRub, b.node.ID, time.Now().Add(time.Hour)) {
		t.Error("maknuto prije novog članstva i dalje se ne pokazuje")
	}
	// brisanje s nemogućim vremenom nastanka ne miče računalo s popisa
	if _, err := a.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, archived, payload, created_at, channel)
		VALUES ('0190a000-0000-7000-8000-000000000001', ?, 'ured-c', 'x', 1, '{}', '10000-01-01 00:00:00+00:00', '')`, EntityPeers); err != nil {
		t.Fatal(err)
	}
	if a.maknutoSPopisa(ctxRub, "ured-c", time.Now()) {
		t.Error("računalo je maknuto brisanjem s nemogućim vremenom")
	}
	pokvariTablicu(t, a, "record_versions")
	if !a.maknutoSPopisa(ctxRub, "ured-b", time.Now()) {
		t.Error("uz nečitljivu knjigu računalo se pokazuje")
	}
}

// Računalo koje je promijenilo oznaku, a ključ mu je isti, na popisu je jednom.
func TestIstiKljucNaPopisuJednom(t *testing.T) {
	s := rubnaMreza(t, "cvor-a")
	poznati := []Peer{{NodeID: "ured-staro", PublicKey: "k1"}}
	clan := func(id, kljuc string, valja bool) Member {
		return Member{Membership: syncnet.Membership{DeviceID: id, DeviceKey: kljuc}, Valid: valja}
	}
	got := s.clanoviBezZapisa(ctxRub, poznati, []Member{
		clan("ured-novo", "k1", true), clan("cvor-staro", s.node.PublicKey(), true), clan("laptop-c", "k2", true),
		clan("laptop-c-2", "k2", true), clan("laptop-istekao", "k3", false),
	})
	if len(got) != 1 || got[0].NodeID != "laptop-c-2" {
		t.Errorf("članovi bez zapisa: %+v", got)
	}
}

// Opozvano računalo nije na popisu po članstvu.
func TestOpozvanoNijeNaPopisuPoClanstvu(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "laptop-b")
	primiNaDaljinu(t, a, b)
	if _, err := a.RevokeMembership(ctxRub, b.node.ID); err != nil {
		t.Fatal(err)
	}
	if p := naPopisu(t, a, b.node.ID); p != nil {
		t.Errorf("opozvano računalo: %+v", p)
	}
	if p := a.pozivatelj(ctxRub, &syncnet.Conn{PeerKey: b.javni()}); p != nil {
		t.Errorf("poziv opozvanog računala: %+v", p)
	}
}

// Računalo bez adrese traži pažnju samo kad do njega podaci ne mogu: nije na
// mreži, nema Tailscale adrese, a nema ni stalno izloženog čvora na mreži.
func TestNedostizanSamoBezDrugogPuta(t *testing.T) {
	bez := PeerStatus{Peer: Peer{NodeID: "laptop-c"}, Member: true, Reachability: "never"}
	naMrezi, tailscale, nijeClan := bez, bez, bez
	naMrezi.Reachability = "online"
	tailscale.State.Tailscale = []string{"100.64.0.7:4710"}
	tailscaleOvdje := tailscale
	tailscaleOvdje.tailscaleOvdje = true
	bezZapisa := tailscaleOvdje
	bezZapisa.SamoClanstvo = true
	nijeClan.Member = false
	for _, c := range []struct {
		opis      string
		p         PeerStatus
		posrednik bool
		zeli      bool
	}{
		{"bez posrednika", bez, false, true},
		{"uz posrednika", bez, true, false},
		{"na mreži", naMrezi, false, false},
		{"Tailscale na oba", tailscaleOvdje, false, false},
		{"Tailscale samo ondje", tailscale, false, true},
		{"Tailscale člana bez zapisa", bezZapisa, false, true},
		{"nije član", nijeClan, true, true},
	} {
		if got := c.p.nedostizan(c.posrednik); got != c.zeli {
			t.Errorf("%s: %v, želim %v", c.opis, got, c.zeli)
		}
	}
	s := rubnaMreza(t, "cvor-a")
	posrednik := PeerStatus{Peer: Peer{NodeID: "ured-b", IsBootstrap: true, Addresses: []string{"192.0.2.7:4710"}}, Member: true}
	st := &Status{Network: s.NetworkInfo(), Total: 2, Peers: []PeerStatus{bez, posrednik}}
	bezAdrese := Upozorenje{Vrsta: UpozorenjeBezAdrese, Racunalo: "laptop-c"}
	if a := s.alerts(st, time.Minute, time.Now()); !imaUpozorenje(a, bezAdrese) {
		t.Errorf("posrednik nije na mreži, a upozorenja nema: %v", a)
	}
	st.Peers[1].Reachability = "online"
	if a := s.alerts(st, time.Minute, time.Now()); imaUpozorenje(a, bezAdrese) {
		t.Errorf("podaci idu preko posrednika, a ploča javlja: %v", a)
	}

	// ovo računalo je stalno izloženo: dovoljno je da mu se drugo javlja
	st = &Status{Network: s.NetworkInfo(), Total: 1, Peers: []PeerStatus{bez}}
	st.Peers[0].Reachability = "offline"
	for prije, zeli := range map[time.Duration]bool{2 * time.Hour: false, rokJavljanja + time.Hour: true} {
		kad := time.Now().Add(-prije)
		st.Peers[0].State.LastOK = &kad
		if a := st.upozorenjaPopisa(true, time.Now()); imaUpozorenje(a, bezAdrese) != zeli || len(a) > 1 {
			t.Errorf("zadnja razmjena prije %v: %v", prije, a)
		}
	}
	posrednik.Reachability = "online"
	uzDrugo := &Status{Network: s.NetworkInfo(), Total: 2, Peers: []PeerStatus{bez, posrednik}}
	if a := uzDrugo.upozorenjaPopisa(true, time.Now()); !imaUpozorenje(a, bezAdrese) {
		t.Errorf("dva izložena računala prešutjela su ono koje se ne javlja: %v", a)
	}
	if a := st.upozorenjaPopisa(false, time.Now()); !imaUpozorenje(a, Upozorenje{Vrsta: UpozorenjeBezJavneAdrese}) {
		t.Errorf("nijedno računalo nije izloženo, a ploča šuti: %v", a)
	}
}

// Da za računalo nema adrese, u dnevnik ide jednom, dok se stanje ne promijeni.
func TestBezAdreseUDnevnikuJednom(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	var zapisano []string
	s.PostaviZapisIshoda(func(_ PovodRazmjene, cvor string, _ IshodRazmjene) { zapisano = append(zapisano, cvor) })
	if err := s.SavePeer(ctxRub, Peer{NodeID: "laptop-c", PublicKey: javniKljuc(t)}); err != nil {
		t.Fatal(err)
	}
	bez := map[string]IshodRazmjene{"laptop-c": {Greska: fmt.Errorf("za čvor laptop-c nije poznata %w", errBezKandidata)}}
	druga := map[string]IshodRazmjene{"laptop-c": {Greska: errors.New("istek roka")}}
	for i, c := range []struct {
		ishod map[string]IshodRazmjene
		zeli  int
	}{{bez, 1}, {bez, 1}, {druga, 2}, {druga, 3}, {bez, 4}, {bez, 4}} {
		s.zapisiIshode(PovodKrug, c.ishod)
		if len(zapisano) != c.zeli {
			t.Errorf("korak %d: zapisano %d, želim %d", i, len(zapisano), c.zeli)
		}
	}
}

// Ponovno uparivanje s računalom koje u postavi nema naziv ne briše naziv koji
// je već poznat.
func TestUparivanjeBezNazivaZadrziPoznati(t *testing.T) {
	s := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "ured-b")
	if err := s.SavePeer(ctxRub, Peer{NodeID: "ured-b", Name: "Ured B", PublicKey: b.node.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.spremiUparenog(ctxRub, &syncnet.PairResult{Peer: syncnet.Hello{DeviceID: "ured-b"}, PeerKey: b.javni()}); err != nil {
		t.Fatal(err)
	}
	if p, err := s.GetPeer(ctxRub, "ured-b"); err != nil || p.Name != "Ured B" {
		t.Errorf("naziv nakon uparivanja: %+v %v", p, err)
	}
}

// Računalo bez naziva u postavi u potvrdi i uz novu adresu šalje naziv iz
// svog zapisa: prazan bi ga obrisao na svim računalima.
func TestRacunaloBezNazivaUPostaviZadrziNaziv(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	if err := a.SavePeer(ctxRub, Peer{NodeID: a.node.ID, Name: "Ured A", PublicKey: a.node.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	a.node.Name = ""
	if p, err := a.PublicAddress(ctxRub, a.node.ID, "cvor.example", ""); err != nil || p.Name != "Ured A" {
		t.Errorf("naziv uz novu adresu: %+v %v", p, err)
	}
	b := rubniCvor(t, "laptop-b")
	zahtjev, kod, err := b.NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	potvrda, err := a.PrimiZahtjev(ctxRub, zahtjev, kod, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.UveziPotvrdu(ctxRub, potvrda); err != nil {
		t.Fatal(err)
	}
	if p, err := b.GetPeer(ctxRub, a.node.ID); err != nil || p == nil || p.Name != "Ured A" {
		t.Errorf("naziv primatelja na novom računalu: %+v %v", p, err)
	}
	// prazan naziv iz potvrde (primatelj na starijem programu) ne briše poznati
	var iz Potvrda
	if err := json.Unmarshal(potvrda, &iz); err != nil || len(iz.Cvorovi) != 1 {
		t.Fatalf("računala u potvrdi: %+v %v", iz.Cvorovi, err)
	}
	mrezni, err := syncnet.ParsePublicKey(iz.KljucMreze)
	if err != nil {
		t.Fatal(err)
	}
	iz.Cvorovi[0].Name = ""
	if upisani, _, err := b.upisiCvoroveIzPotvrde(ctxRub, mrezni, iz.Cvorovi); err != nil || len(upisani) != 1 {
		t.Fatalf("upisana računala: %v %v", upisani, err)
	}
	if p, err := b.GetPeer(ctxRub, a.node.ID); err != nil || p.Name != "Ured A" {
		t.Errorf("naziv nakon potvrde bez njega: %+v %v", p, err)
	}
	a.node.Name = "Ured Novo"
	if p, err := a.SelfPeer(ctxRub); err != nil || p.Name != "Ured Novo" {
		t.Errorf("naziv iz postave ima prednost: %+v %v", p, err)
	}
}
