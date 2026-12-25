package sync

// Zapis aplikacije koji vrijedi sam za sebe (samostalni_zapisi.go), na
// potvrdi prava potpisanoj ključem mreže. Imena su izmišljena.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

const entitetPotvrda = "potvrde_za_test"

// prijaviPotvrde prijavi potvrde prava na čvoru s i broji provjere
func prijaviPotvrde(t *testing.T, s *Service) *atomic.Int64 {
	t.Helper()
	var provjera atomic.Int64
	if err := s.PrijaviSamostalne(entitetPotvrda, func(_ context.Context, v ledger.Version) (json.RawMessage, bool) {
		provjera.Add(1)
		var p syncnet.PotvrdaPrava
		if json.Unmarshal(v.Payload, &p) != nil || p.ID != v.EntityID || !p.Vrijedi(s.network.Public) {
			return v.Payload, false // sadržaj uz „ne vrijedi” se ne gleda
		}
		b, err := json.Marshal(p.UIzdanomObliku())
		return b, err == nil
	}); err != nil {
		t.Fatal(err)
	}
	return &provjera
}

// zapisiPotvrdu na čvoru s ključem mreže potpiše i upiše potvrdu o zapisu
func zapisiPotvrdu(t *testing.T, osn *Service, zapis string) syncnet.PotvrdaPrava {
	t.Helper()
	p, ok := osn.PotpisiPotvrdu(syncnet.PotvrdaPrava{Odluka: syncnet.OdlukaPotvrdeno, VersionID: "v1", Entitet: "racuni", Zapis: zapis,
		Prava: `{"razina":1}`, Nacin: syncnet.NacinIzmjena})
	if !ok {
		t.Fatal("potvrda nije potpisana")
	}
	if err := osn.uTransakciji(ctxRub, func(tx *sql.Tx) error {
		_, err := osn.rec.Record(ctxRub, tx, entitetPotvrda, p.ID, p)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return p
}

// potvrdaUVerziji je potvrda u verziji nepoznatog autora
func potvrdaUVerziji(t *testing.T, p syncnet.PotvrdaPrava) ledger.Version {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return potpisanaProbe(t, rubniCvor(t, "nepoznat").node.key, "nepoznat", entitetPotvrda, p.ID, string(b))
}

// naPovrsini bilježi verzije koje čvor s preda aplikaciji
func naPovrsini(s *Service) *[]ledger.Version {
	var out []ledger.Version
	prije := s.onApplied
	s.OnApplied(func(ctx context.Context, verzije []ledger.Version) error {
		for _, v := range verzije {
			if v.Entity == entitetPotvrda {
				out = append(out, v)
			}
		}
		if prije == nil {
			return nil
		}
		return prije(ctx, verzije)
	})
	return &out
}

func TestSamostalanZapisVrijediKadMuJeOznakaZauzeta(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c", "laptop-d")
	b, c, d := cl[0], cl[1], cl[2]
	provjera := prijaviPotvrde(t, b)
	prijaviPotvrde(t, c)
	prijaviPotvrde(t, d)
	povrsina := naPovrsini(c)
	p := zapisiPotvrdu(t, osn, "racun-1")

	// redovnim putem uđe izvorna verzija, bez provjere i bez svoje
	razgovaraj(t, b, osn)
	if v := verzijeEntiteta(t, b, entitetPotvrda); len(v) != 1 || v[0].NodeID != "ured-a" || provjera.Load() != 0 {
		t.Errorf("redovnim putem: %+v, provjera %d", v, provjera.Load())
	}

	zauzmi(t, c, b, verzijeEntiteta(t, osn, entitetPotvrda))
	prije := sadrzajKnjige(t, c)
	razgovaraj(t, c, osn)
	razgovaraj(t, c, osn) // druga razmjena ne piše ništa novo
	vlastite := verzijeEntiteta(t, c, entitetPotvrda)
	if len(vlastite) != 1 || vlastite[0].NodeID != "laptop-c" || vlastite[0].EntityID != p.ID {
		t.Fatalf("potvrda u knjizi: %+v", vlastite)
	}
	if len(*povrsina) == 0 || (*povrsina)[0].VersionID != vlastite[0].VersionID {
		t.Errorf("na površinu je otišlo: %+v", *povrsina)
	}
	poslije := sadrzajKnjige(t, c)
	for id, red := range prije {
		if poslije[id] != red {
			t.Errorf("redak %s je promijenjen", id)
		}
	}
	// ide dalje i računalu koje razgovara samo s ovim
	razgovaraj(t, d, c)
	if v := verzijeEntiteta(t, d, entitetPotvrda); len(v) != 1 || v[0].NodeID != "laptop-c" {
		t.Errorf("na trećem računalu: %+v", v)
	}
}

func TestSamostalanZapisJednom(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	prijaviPotvrde(t, b)
	p := zapisiPotvrdu(t, osn, "racun-1")
	upisano := func() int { t.Helper(); return len(verzijeEntiteta(t, b, entitetPotvrda)) }

	// isti zapis u drugom obliku: zona, dijelovi sekunde, prijelom u
	// potpisu, tuđe polje, spomenik
	zona, prijelom := p, p
	zona.Kad = uZoni(p.Kad).Add(300 * time.Millisecond)
	prijelom.Potpis = p.Potpis[:8] + "\n" + p.Potpis[8:]
	polje := potvrdaUVerziji(t, p)
	polje.Payload = json.RawMessage(strings.Replace(string(polje.Payload), "{", `{"tudje":1,`, 1))
	spomenik := potvrdaUVerziji(t, p)
	spomenik.Archived = true
	oblici := []ledger.Version{polje, potvrdaUVerziji(t, zona), potvrdaUVerziji(t, prijelom), spomenik, potvrdaUVerziji(t, p)}
	if err := b.potvrdeZaTest(oblici...); err != nil || upisano() != 1 {
		t.Fatalf("jedna poruka: %v, upisano %d", err, upisano())
	}
	for _, v := range oblici {
		if err := b.potvrdeZaTest(v); err != nil {
			t.Fatal(err)
		}
	}
	if upisano() != 1 {
		t.Errorf("ponovljeno: upisano %d", upisano())
	}
	if s := string(verzijeEntiteta(t, b, entitetPotvrda)[0].Payload); strings.Contains(s, "tudje") {
		t.Errorf("tuđe polje je prepisano: %s", s)
	}

	// koji ne vrijede: promijenjena prava, tuđa oznaka, nije zapis, bez oznake
	kriva := p
	kriva.Prava = `{"razina":9}`
	tudja, smece, bez := potvrdaUVerziji(t, p), potvrdaUVerziji(t, p), potvrdaUVerziji(t, p)
	tudja.EntityID, smece.Payload, bez.EntityID = "racuni:racun-2:v1:potvrdeno", json.RawMessage(`[]`), ""
	if err := b.potvrdeZaTest(potvrdaUVerziji(t, kriva), tudja, smece, bez); err != nil || upisano() != 1 {
		t.Errorf("neispravne: %v, upisano %d", err, upisano())
	}

	// druga odluka o istoj verziji je drugi zapis
	if odbijena, ok := osn.PotpisiPotvrdu(syncnet.PotvrdaPrava{Odluka: syncnet.OdlukaOdbijeno, VersionID: "v1", Entitet: "racuni", Zapis: "racun-1"}); !ok {
		t.Fatal("odbijanje nije potpisano")
	} else if err := b.potvrdeZaTest(potvrdaUVerziji(t, odbijena)); err != nil || upisano() != 2 {
		t.Errorf("odbijanje: %v, upisano %d", err, upisano())
	}
}

// Isti zapis iz dvije razmjene koje obje čekaju bravu upisa: druga ga nakon
// čekanja nađe u knjizi, pa je upisan jednom
func TestSamostalanZapisIzDvijeRazmjene(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	prijaviPotvrde(t, b)
	v := potvrdaUVerziji(t, zapisiPotvrdu(t, osn, "racun-1"))
	if err := b.uzmiBravu(ctxRub); err != nil {
		t.Fatal(err)
	}
	ceka, gotovo := make(chan struct{}, 2), make(chan error, 2)
	for range 2 {
		go func() {
			gotovo <- b.upisiPotvrdeIzPoruke(ctxRub, []ledger.Version{v}, nil, func(ctx context.Context) error {
				ceka <- struct{}{}
				return b.uzmiBravu(ctx)
			})
		}()
	}
	<-ceka
	<-ceka
	b.pustiBravu()
	for range 2 {
		if err := <-gotovo; err != nil {
			t.Error(err)
		}
	}
	if n := len(verzijeEntiteta(t, b, entitetPotvrda)); n != 1 {
		t.Errorf("upisano %d", n)
	}
}

// Provjera aplikacije koja sadržaj vrati kakav je stigao, ili uopće nije
// JSON, ne piše isti zapis iznova i ne zaustavi ostale iz poruke
func TestSamostalanZapisUzNepreciznuProvjeru(t *testing.T) {
	s := rubniCvor(t, "laptop-b")
	const entitet = "kako_je_stiglo"
	if err := s.PrijaviSamostalne(entitet, func(_ context.Context, v ledger.Version) (json.RawMessage, bool) {
		return v.Payload, true
	}); err != nil {
		t.Fatal(err)
	}
	zapis := func(id, sadrzaj string) ledger.Version {
		return ledger.Version{Entity: entitet, EntityID: id, Payload: json.RawMessage(sadrzaj)}
	}
	for range 3 {
		if err := s.potvrdeZaTest(zapis(" ", `{"a":1}`), zapis("smece", `{"a":`), zapis("z", `{ "a": "<b>" }`)); err != nil {
			t.Fatal(err)
		}
	}
	if v := verzijeEntiteta(t, s, entitet); len(v) != 1 || v[0].EntityID != "z" {
		t.Errorf("upisano: %+v", v)
	}
}

// Zapis koji ne donosi verzija iz iste poruke, nego jedna iza zauzete oznake
func TestSamostalanZapisUzVerzijuKojaUlazi(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	prijaviPotvrde(t, b)
	p := zapisiPotvrdu(t, osn, "racun-1")
	ulazi := potvrdaUVerziji(t, p)
	nikad := func(context.Context) error { return errors.New("brava je uzeta bez potrebe") }
	if err := b.upisiPotvrdeIzPoruke(ctxRub, []ledger.Version{potvrdaUVerziji(t, p), ulazi}, []ledger.Version{ulazi}, nikad); err != nil {
		t.Fatal(err)
	}
	// pod istom oznakom u poruci najprije stoji drugi sadržaj: ulazi samo on
	druga := ulazi
	druga.Payload = json.RawMessage(`{"a":1}`)
	if err := b.upisiPotvrdeIzPoruke(ctxRub, []ledger.Version{druga, ulazi}, []ledger.Version{druga, ulazi}, b.uzmiBravu); err != nil {
		t.Fatal(err)
	}
	if n := len(verzijeEntiteta(t, b, entitetPotvrda)); n != 1 {
		t.Errorf("upisano %d", n)
	}
}

// Verzija s vremenom izvan godina 1–9999 ponaša se kao odbijena: zapis iz nje
// vrijedi, a u knjizi ne vrijedi kao da ga već ima, jer dalje ne ide.
func TestSamostalanZapisUzNemoguceVrijeme(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	prijaviPotvrde(t, b)
	v := potvrdaUVerziji(t, zapisiPotvrdu(t, osn, "racun-1"))
	if _, err := b.rec.Apply(ctxRub, []ledger.Version{v}); err != nil {
		t.Fatal(err)
	}
	necitljivoU(t, b, v.VersionID)
	nemoguca := v
	nemoguca.CreatedAt = nakraj
	for range 2 { // drugi put ne piše ništa novo
		if err := b.potvrdeZaTest(nemoguca); err != nil {
			t.Fatal(err)
		}
	}
	var vlastite int
	for _, u := range verzijeEntiteta(t, b, entitetPotvrda) {
		if u.NodeID == "laptop-b" && ledger.IspravnoVrijeme(u.CreatedAt) {
			vlastite++
		}
	}
	if vlastite != 1 {
		t.Errorf("vlastitih verzija %d, očekivana 1", vlastite)
	}
}

func TestSamostalanZapisNovijaShemaIGreske(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	prijaviPotvrde(t, b)
	p, q := zapisiPotvrdu(t, osn, "racun-1"), zapisiPotvrdu(t, osn, "racun-2")
	novija := potvrdaUVerziji(t, p)
	novija.Payload, novija.SchemaVersion = json.RawMessage(`{"novo":1}`), 99
	if _, err := b.rec.Apply(ctxRub, []ledger.Version{novija}); err != nil {
		t.Fatal(err)
	}
	// iza zapisa novije sheme potvrda se upiše kao i ostale, i kad površina ne
	// prođe; ponovljena poruka ne piše ništa
	b.OnApplied(func(context.Context, []ledger.Version) error { return errors.New("površina ne radi") })
	for range 2 {
		if err := b.potvrdeZaTest(potvrdaUVerziji(t, p), potvrdaUVerziji(t, q)); err != nil {
			t.Fatal(err)
		}
	}
	if sve, vp, vq := len(verzijeEntiteta(t, b, entitetPotvrda)), vlastitihVerzija(t, b, entitetPotvrda, p.ID), vlastitihVerzija(t, b, entitetPotvrda, q.ID); sve != 3 || vp != 1 || vq != 1 {
		t.Errorf("u knjizi %d, vlastitih %d i %d", sve, vp, vq)
	}
	// bez aplikacije na površini zapis ostaje u knjizi
	b.onApplied = nil
	r := zapisiPotvrdu(t, osn, "racun-3")
	if err := b.potvrdeZaTest(potvrdaUVerziji(t, r)); err != nil || len(verzijeEntiteta(t, b, entitetPotvrda)) != 4 {
		t.Errorf("bez površine: %v", err)
	}
	// greška baze zaustavi primanje, pa poruka stigne opet
	kvarUpisa(t, b, "INSERT", "record_versions", "")
	if err := b.potvrdeZaTest(potvrdaUVerziji(t, zapisiPotvrdu(t, osn, "racun-4"))); err == nil {
		t.Error("greška upisa nije javljena")
	}
	pokvariTablicu(t, b, "record_versions")
	if err := b.potvrdeZaTest(potvrdaUVerziji(t, zapisiPotvrdu(t, osn, "racun-5"))); err == nil {
		t.Error("greška čitanja nije javljena")
	}
}

// Potvrda koja je u knjizi s poljem koje potpis ne pokriva ista je potvrda:
// kad stigne bez njega, ne upisuje se opet
func TestPotvrdaSNepoznatimPoljemVecUKnjizi(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	prijaviPotvrde(t, b)
	p := zapisiPotvrdu(t, osn, "racun-1")
	bezPolja := potvrdaUVerziji(t, p)
	sPoljem := potpisanaProbe(t, nil, "laptop-c", entitetPotvrda, p.ID, `{"tudje":1,`+string(bezPolja.Payload[1:]))
	if n, err := b.rec.Apply(ctxRub, []ledger.Version{sPoljem}); n != 1 || err != nil {
		t.Fatalf("polazno: %d %v", n, err)
	}
	if err := b.potvrdeZaTest(bezPolja); err != nil || len(verzijeEntiteta(t, b, entitetPotvrda)) != 1 {
		t.Errorf("verzija potvrde %d, očekivana 1: %v", len(verzijeEntiteta(t, b, entitetPotvrda)), err)
	}
}

func TestPrijaviSamostalne(t *testing.T) {
	s := rubniCvor(t, "laptop-b")
	provjera := func(context.Context, ledger.Version) (json.RawMessage, bool) { return nil, true }
	for ime, sl := range map[string]struct {
		entitet  string
		provjera ProvjeraZapisa
		greska   error
	}{
		"bez entiteta":       {"", provjera, ErrNepotpunaProvjera},
		"bez provjere":       {entitetPotvrda, nil, ErrNepotpunaProvjera},
		"entitet biblioteke": {EntityOvlasti, provjera, ErrEntitetBiblioteke},
		"zapisi računala":    {EntityPeers, provjera, ErrEntitetBiblioteke},
		"ispravna":           {entitetPotvrda, provjera, nil},
	} {
		if err := s.PrijaviSamostalne(sl.entitet, sl.provjera); !errors.Is(err, sl.greska) {
			t.Errorf("%s: %v", ime, err)
		}
	}
	if err := s.PrijaviSamostalne(entitetPotvrda, provjera); !errors.Is(err, ErrEntitetPrijavljen) {
		t.Errorf("druga prijava: %v", err)
	}
	// izvan mreže odlučuje provjera aplikacije; bez sadržaja zapis ne vrijedi
	if err := s.potvrdeZaTest(potvrdaUVerziji(t, syncnet.PotvrdaPrava{ID: "racuni:racun-1:v1:potvrdeno"})); err != nil || len(verzijeEntiteta(t, s, entitetPotvrda)) != 0 {
		t.Errorf("bez sadržaja: %v", err)
	}
	// zapis bez identifikatora ne može u knjigu, pa ne smije zaustaviti poruku
	if err := s.PrijaviSamostalne("uvijek_vrijedi", func(context.Context, ledger.Version) (json.RawMessage, bool) {
		return json.RawMessage(`{"a":1}`), true
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.potvrdeZaTest(ledger.Version{Entity: "uvijek_vrijedi"}, ledger.Version{Entity: "uvijek_vrijedi", EntityID: "z"}); err != nil ||
		len(verzijeEntiteta(t, s, "uvijek_vrijedi")) != 1 {
		t.Errorf("bez identifikatora: %v", err)
	}
	// ni kad ga aplikacija sama piše, polja koja ne zna ne prelaze u novu verziju
	type zapis struct {
		A int `json:"a"`
	}
	for _, sadrzaj := range []any{json.RawMessage(`{"a":1,"tudje":2}`), zapis{A: 3}} {
		if _, err := s.rec.Record(ctxRub, s.db, "uvijek_vrijedi", "polja", sadrzaj); err != nil {
			t.Fatal(err)
		}
	}
	if v := verzijeEntiteta(t, s, "uvijek_vrijedi"); string(v[len(v)-1].Payload) != `{"a":3}` {
		t.Errorf("tuđe polje je prepisano: %s", v[len(v)-1].Payload)
	}
}
