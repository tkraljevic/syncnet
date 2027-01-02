package sync

// Uparivanje, uvoz potvrde, zaborav i zahtjev za obnovu kad je zapis o
// računalu zadnji napisao noviji program (cvor_novijeg_programa.go). Imena
// su izmišljena.

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// noviji upiše u knjigu čvora s verziju sheme 99, a živ zapis o računalu i u
// tablicu, kao što bi aplikacija
func noviji(t *testing.T, s *Service, entitet, zapis, sadrzaj string, obrisan bool) ledger.Version {
	t.Helper()
	v := potpisanaProbe(t, nil, "noviji", entitet, zapis, sadrzaj)
	v.SchemaVersion, v.Archived = 99, obrisan
	if n, err := s.rec.Apply(ctxRub, []ledger.Version{v}); n != 1 || err != nil {
		t.Fatalf("zapis novije sheme: %d %v", n, err)
	}
	if entitet != EntityPeers || obrisan {
		return v
	}
	var p Peer
	if err := json.Unmarshal(v.Payload, &p); err != nil {
		t.Fatal(err)
	}
	adrese, err := json.Marshal(p.Addresses)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO peers (node_id, name, public_key, addresses, created_at) VALUES (?, ?, ?, ?, ?)`,
		p.NodeID, p.Name, p.PublicKey, string(adrese), p.CreatedAt); err != nil {
		t.Fatal(err)
	}
	return v
}

// cvorUZapisu je sadržaj zapisa o računalu x, s poljem koje ovaj program ne zna
func cvorUZapisu(t *testing.T, x *Service, adrese ...string) string {
	t.Helper()
	b, err := json.Marshal(struct {
		Peer
		Novo int `json:"novo"`
	}{Peer{NodeID: x.node.ID, Name: "Iz zapisa", PublicKey: x.node.PublicKey(), Addresses: adrese, CreatedAt: time.Now().UTC()}, 1})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// samoNoviji: zapis o računalu id ima u knjizi čvora s samo verziju v
func samoNoviji(t *testing.T, s *Service, id string, v ledger.Version) {
	t.Helper()
	povijest, err := s.rec.History(ctxRub, EntityPeers, id)
	if err != nil || len(povijest) != 1 || povijest[0].VersionID != v.VersionID {
		t.Errorf("zapis o računalu je mijenjan: %+v, %v", povijest, err)
	}
}

func TestUparivanjeUzZapisNovijegPrograma(t *testing.T) {
	const upisana = "192.0.2.10:4710"
	for ime, obrisan := range map[string]bool{"na popisu": false, "zaboravljen": true} {
		t.Run(ime, func(t *testing.T) {
			a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
			v := noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b, upisana), obrisan)
			out, m := upariIme(t, a, b)
			if out.Ishod != IshodPrimio || !out.Primljen || !out.NovijiProgram || m == nil || !pusta(t, a, b) {
				t.Fatalf("ishod: %+v, članstvo %+v", out, m)
			}
			samoNoviji(t, a, "laptop-b", v)
			p, err := a.GetPeer(ctxRub, "laptop-b")
			if err != nil || p == nil || p.LastSeen == nil {
				t.Fatalf("računalo nije na popisu: %+v, %v", p, err)
			}
			if slices.Contains(p.Addresses, upisana) == obrisan || len(p.Addresses) != 1 {
				t.Errorf("adrese u zapisu: %v", p.Addresses)
			}
			if !slices.ContainsFunc(a.adreseZaSpajanje(ctxRub, p), func(k kandidat) bool { return strings.HasPrefix(k.adresa, "127.0.0.1:") }) {
				t.Error("adresa iz uparivanja se ne zove")
			}

			// nakon nadogradnje ponovno uparivanje dopuni zapis, a onaj
			// koji knjiga ima tek nakon razmjene
			t.Cleanup(func() { ledger.PostaviShemu(EntityPeers, ledger.SchemaVersion) })
			ledger.PostaviShemu(EntityPeers, 99)
			out, _ = upariIme(t, a, b)
			a.objaviNakonRazmjene(ctxRub, p, syncOutcome{})
			zadnja, err := a.rec.Latest(ctxRub, EntityPeers, "laptop-b")
			if err != nil || out.NovijiProgram || zadnja.Archived || zadnja.NodeID != "ured-a" ||
				!strings.Contains(string(zadnja.Payload), `"127.0.0.1"`) {
				t.Errorf("nakon nadogradnje: %+v, %+v, %v", out, zadnja, err)
			}
		})
	}
}

// upisiPrijem upiše u čvor a podatke o čvoru b kao uparivanje; javlja zna li
// ih samo ovo računalo
func upisiPrijem(t *testing.T, a, b *Service, adresa string) bool {
	t.Helper()
	samoOvdje, err := a.upisiCvorPrijema(ctxRub, b.node.ID, true, func(zatecen *Peer) (*Peer, error) {
		p := Peer{NodeID: b.node.ID, Name: "Laptop B", PublicKey: b.node.PublicKey(), Addresses: []string{adresa}}
		if zatecen != nil {
			p.CreatedAt = zatecen.CreatedAt
		}
		return &p, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return samoOvdje
}

// Verzija s nečitljivim vremenom nastanka ne odlučuje je li računalo u
// knjizi. Živa iza brisanja ne zaustavi upis podataka, a brisanje s kasnijom
// oznakom ne traži da se pri svakom uparivanju upišu ponovno.
func TestPodaciOCvoruUzNecitljivoVrijeme(t *testing.T) {
	t.Cleanup(func() { ledger.PostaviShemu(EntityPeers, ledger.SchemaVersion) })
	const kasnija = "ffffffff-ffff-7000-8000-000000000001"
	for _, obrisana := range []bool{false, true} {
		ledger.PostaviShemu(EntityPeers, ledger.SchemaVersion)
		a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
		noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b), true)
		if !upisiPrijem(t, a, b, "100.64.0.5:4710") {
			t.Fatal("podaci su otišli u knjigu preko novijeg programa")
		}
		oznaka := kasnija
		if !obrisana {
			oznaka = potpisanaProbe(t, nil, "x", EntityPeers, "laptop-b", `{}`).VersionID
		}
		if _, err := a.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, supersedes, archived, payload, created_at, schema_version, channel)
			VALUES (?, 'peers', 'laptop-b', 'x', '', ?, '{}', '10000-01-01 00:00:00+00:00', 1, '')`, oznaka, obrisana); err != nil {
			t.Fatal(err)
		}
		ledger.PostaviShemu(EntityPeers, 99)
		for range 2 {
			if upisiPrijem(t, a, b, "100.64.0.5:4710") {
				t.Error("nakon nadogradnje podatke i dalje zna samo ovo računalo")
			}
		}
		var vlastitih int
		if err := a.db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE entity = 'peers' AND entity_id = 'laptop-b'
			AND node_id = 'ured-a' AND archived = 0`).Scan(&vlastitih); err != nil || vlastitih != 1 {
			t.Errorf("nečitljiva obrisana %v: podaci su upisani %d puta, %v", obrisana, vlastitih, err)
		}
	}
}

// Adresa koja ne ide u zapis (Tailscale) i ona koja u njemu već stoji ne
// mijenjaju redak na popisu. Podaci svejedno dođu u knjigu čim program smije,
// a dotad se i svaki put kaže da ih zna samo ovo računalo.
func TestNakonNadogradnjeZapisDodjeUKnjiguIBezNoveAdrese(t *testing.T) {
	t.Cleanup(func() { ledger.PostaviShemu(EntityPeers, ledger.SchemaVersion) })
	for _, adresa := range []string{"100.64.0.5:4710", "wss://primjer.test/razmjena/tunel"} {
		ledger.PostaviShemu(EntityPeers, ledger.SchemaVersion)
		a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
		noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b), true)
		upari := func() bool { return upisiPrijem(t, a, b, adresa) }
		for i := range 2 {
			if !upari() {
				t.Errorf("%s, %d. put: nije javljeno da podatke zna samo ovo računalo", adresa, i+1)
			}
		}
		ledger.PostaviShemu(EntityPeers, 99)
		for range 2 { // drugi put nema što upisati
			if upari() {
				t.Errorf("%s: nakon nadogradnje podaci su i dalje samo ovdje", adresa)
			}
		}
		povijest, err := a.rec.History(ctxRub, EntityPeers, "laptop-b")
		if err != nil || len(povijest) != 2 {
			t.Fatalf("%s: verzije %+v, %v", adresa, povijest, err)
		}
		if zadnja, err := a.rec.Latest(ctxRub, EntityPeers, "laptop-b"); err != nil || zadnja.Archived || zadnja.NodeID != "ured-a" {
			t.Errorf("%s: zadnja verzija %+v, %v", adresa, zadnja, err)
		}
	}
	// knjiga koja se ne da pročitati
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	p := Peer{NodeID: "laptop-b", Name: "Laptop B", PublicKey: b.node.PublicKey()}
	if err := a.SavePeer(ctxRub, p); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`DROP TABLE record_versions`); err != nil {
		t.Fatal(err)
	}
	if err := a.SavePeer(ctxRub, p); err == nil {
		t.Error("greška čitanja knjige nije javljena")
	}
}

// Računalo koje drugo ne smije primiti upari ga i uz takav zapis.
func TestUparivanjeBezPrimanjaUzZapisNovijegPrograma(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	v := noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b), false)
	naA, naB := dogovoreno(t, a, b)
	ishod := potvrdi(a, naA.SAS, true, false)
	if _, _, err := naB.Finish(true, nil); err != nil {
		t.Fatal(err)
	}
	if i := ishodOd(t, ishod); i.err != nil || i.out.Ishod != IshodNijeClan || !i.out.NovijiProgram {
		t.Errorf("ishod: %+v", i)
	}
	samoNoviji(t, a, "laptop-b", v)
}

// Veza koja pukne nakon zapisa članstva: i tada se kaže da podaci o drugom
// računalu nisu mijenjani.
func TestPrekidUzZapisNovijegPrograma(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	v := noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b), false)
	naA, naB, veza := dogovorenoUzVezu(t, a, b, b.identityPozivatelja(ctxRub))
	a.rec.PostaviPotpisnika(func(v ledger.Version) (string, string, error) {
		if v.Entity == EntityMemberships {
			veza.Close()
		}
		return "", "", nil
	})
	ishod := potvrdi(a, naA.SAS, true, true)
	if ok, _, err := naB.Finish(true, nil); ok || err == nil {
		t.Errorf("druga strana: %v %v", ok, err)
	}
	if i := ishodOd(t, ishod); i.err != nil || i.out.Ishod != IshodPrimljenPrekid || !i.out.NovijiProgram {
		t.Errorf("ishod: %+v", i)
	}
	samoNoviji(t, a, "laptop-b", v)
}

// Kad se članstvo ili računalo ne da zapisati, ne ostane ni jedno ni drugo,
// ni naučena adresa.
func TestUparivanjeUzZapisNovijegProgramaIGresku(t *testing.T) {
	for _, tablica := range []string{"memberships", "peers"} {
		a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
		noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b), true)
		kvarUpisa(t, a, "INSERT", tablica, "")
		kvarUpisa(t, a, "INSERT", "peer_sync", "")
		naA, naB := dogovoreno(t, a, b)
		ishod := potvrdi(a, naA.SAS, true, true)
		if ok, _, err := naB.Finish(true, nil); ok || err != nil {
			t.Errorf("%s: druga strana: %v %v", tablica, ok, err)
		}
		if i := ishodOd(t, ishod); i.err != nil || i.out.Ishod != IshodGreska || i.out.Primljen {
			t.Errorf("%s: ishod: %+v", tablica, i)
		}
		bezTraga(t, a, "laptop-b")
	}
	// zapis čvora koji se ne da pročitati
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	pokvariTablicu(t, a, "peers")
	if err := a.spremiSamoOvdje(ctxRub, Peer{NodeID: "laptop-b", PublicKey: b.node.PublicKey()}, nil); err == nil {
		t.Error("greška čitanja nije javljena")
	}
}

// Uvoz potvrde upiše članstvo i uz takav zapis; adrese koje program ne smije
// upisati u zapis zna samo ovo računalo.
func TestUvozCvoraUzZapisNovijegPrograma(t *testing.T) {
	const izravna, tunel, upisana = "192.168.1.20:4710", "wss://primjer.test/razmjena/tunel", "192.168.1.30:4710"
	for ime, obrisan := range map[string]bool{"na popisu": false, "zaboravljen": true} {
		a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
		v := noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b, upisana), obrisan)
		if _, err := a.db.Exec(`UPDATE peers SET last_seen = '2026-01-02 03:04:05' WHERE node_id = 'laptop-b'`); err != nil {
			t.Fatal(err)
		}
		m, err := a.network.Admit("laptop-b", b.javni(), "ured-a", MembershipValidity)
		if err != nil {
			t.Fatal(err)
		}
		c := CvorPotvrde{Peer: Peer{NodeID: "laptop-b", Name: "Laptop B", PublicKey: b.node.PublicKey(), Addresses: []string{izravna, tunel, upisana}}, Clanstvo: &m}
		if upisani, samoOvdje, err := a.upisiCvoroveIzPotvrde(ctxRub, a.network.Public, []CvorPotvrde{c}); len(upisani) != 1 ||
			!slices.Equal(samoOvdje, upisani) || err != nil || !pusta(t, a, b) {
			t.Fatalf("%s: upisani %v, samo ovdje %v, %v", ime, upisani, samoOvdje, err)
		}
		samoNoviji(t, a, "laptop-b", v)
		p, err := a.GetPeer(ctxRub, "laptop-b")
		if err != nil || p == nil {
			t.Fatalf("%s: %+v, %v", ime, p, err)
		}
		if !obrisan && p.LastSeen == nil {
			t.Errorf("%s: uvoz je obrisao kad je računalo zadnji put viđeno", ime)
		}
		uZapisu, naucene := []string{upisana}, []string{izravna, tunel}
		if obrisan {
			uZapisu, naucene = []string{izravna, tunel, upisana}, nil
		}
		if got := a.naucene(ctxRub, "laptop-b"); !slices.Equal(p.Addresses, uZapisu) || !slices.Equal(got, naucene) {
			t.Errorf("%s: u zapisu %v, naučene %v", ime, p.Addresses, got)
		}
		a.objaviNakonRazmjene(ctxRub, p, syncOutcome{})
		samoNoviji(t, a, "laptop-b", v)
	}
}

// Zaborav takvog računala ne uspije i kaže što treba napraviti.
func TestZaboravUzZapisNovijegPrograma(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	v := noviji(t, a, EntityPeers, "laptop-b", cvorUZapisu(t, b), false)
	err := a.ForgetPeer(ctxRub, "laptop-b")
	if !errors.Is(err, ledger.ErrNovijaShema) || !strings.Contains(err.Error(), "Najprije nadogradi program na ovom računalu") ||
		strings.Contains(err.Error(), "peers/") {
		t.Errorf("poruka: %v", err)
	}
	if p, err := a.GetPeer(ctxRub, "laptop-b"); err != nil || p == nil {
		t.Errorf("računalo je nestalo s popisa: %v", err)
	}
	samoNoviji(t, a, "laptop-b", v)
}

// Zahtjev za obnovu vrijedi po svojem potpisu, pa se piše i iza zahtjeva
// novijeg programa.
func TestZahtjevZaObnovuIzaNovijegPrograma(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	noviji(t, b, EntityZahtjeviObnove, "laptop-b", `{"novo":1}`, false)
	if _, err := b.ZatraziObnovu(ctxRub); err != nil {
		t.Fatal(err)
	}
	razgovaraj(t, osn, b)
	zahtjevi, err := osn.zahtjeviObnove(ctxRub, syncnet.PublicKeyString(osn.network.Public))
	if err != nil || zahtjevi["laptop-b"].NodeID != "laptop-b" {
		t.Errorf("zahtjev nije stigao: %+v, %v", zahtjevi, err)
	}
}

// Opoziv imena s više valjanih članstava arhivira svako, i iza zapisa
// novijeg programa.
func TestOpozivArhiviraSvakoClanstvo(t *testing.T) {
	for _, izaNovijeg := range []bool{false, true} {
		osn, x := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-x")
		potpisi := map[string]bool{}
		for i := range 3 {
			m, err := osn.network.AdmitOd("laptop-x", x.javni(), "ured-a", time.Now().Add(-time.Duration(i+1)*time.Hour), MembershipValidity)
			if err != nil {
				t.Fatal(err)
			}
			if err := osn.saveMembership(ctxRub, m); err != nil {
				t.Fatal(err)
			}
			potpisi[m.Signature] = true
		}
		if izaNovijeg {
			v := potpisanaProbe(t, nil, "noviji", EntityMemberships, "laptop-x", `{"novo":1}`)
			v.SchemaVersion = 99
			if n, err := osn.rec.Apply(ctxRub, []ledger.Version{v}); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		if _, err := osn.RevokeMembership(ctxRub, "laptop-x"); err != nil {
			t.Fatal(err)
		}
		povijest, err := osn.rec.History(ctxRub, EntityMemberships, "laptop-x")
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range povijest {
			var m syncnet.Membership
			if v.Archived && json.Unmarshal(v.Payload, &m) == nil {
				delete(potpisi, m.Signature)
			}
		}
		if len(potpisi) != 0 {
			t.Errorf("iza novijeg %v: %d članstava nije arhivirano", izaNovijeg, len(potpisi))
		}
	}
}

// Uvoz potvrde javlja za koja računala podatke nije smio dopuniti, a poznatom
// računalu ključ ne mijenja ni izravan upis.
func TestUvozPotvrdeJavljaZapiseNovijegPrograma(t *testing.T) {
	a, f := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	v := noviji(t, f, EntityPeers, "ured-a", cvorUZapisu(t, a, "192.0.2.10:4710"), false)
	zahtjev, kod, err := f.NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	potvrda, err := a.PrimiZahtjev(ctxRub, zahtjev, kod, false)
	if err != nil {
		t.Fatal(err)
	}
	uvoz, err := f.UveziPotvrdu(ctxRub, potvrdaSKodom(t, f, potvrda, func(p *Potvrda) {
		ma, err := a.getMembership(ctxRub, a.node.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.Cvorovi = []CvorPotvrde{{Peer: Peer{NodeID: "ured-a", PublicKey: a.node.PublicKey(), Addresses: []string{"192.168.1.20:4710"}}, Clanstvo: ma}}
	}))
	if err != nil || !slices.Equal(uvoz.Cvorovi, []string{"ured-a"}) || !slices.Equal(uvoz.NovijiProgram, uvoz.Cvorovi) {
		t.Fatalf("uvoz: %+v, %v", uvoz, err)
	}
	samoNoviji(t, f, "ured-a", v)

	drugi := rubniCvor(t, "ured-a")
	if err := f.SavePeer(ctxRub, Peer{NodeID: "ured-a", Name: "Ured A", PublicKey: drugi.node.PublicKey()}); !errors.Is(err, ErrIstoImeDrugiKljuc) {
		t.Errorf("upis s drugim ključem: %v", err)
	}
	if p, err := f.GetPeer(ctxRub, "ured-a"); err != nil || p == nil || p.PublicKey != a.node.PublicKey() {
		t.Errorf("ključ poznatog računala: %+v, %v", p, err)
	}
}
