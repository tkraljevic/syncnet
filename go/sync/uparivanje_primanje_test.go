package sync

// Računalo koje prima članstvo izda, zapiše i pošalje tek kad druga strana
// potvrdi uparivanje.

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// dogovoreno spoji dva čvora do koda: b je nazvao a. Oba uparivanja čekaju
// odluku; vraća i ishode rukovanja za test koji jednu stranu vodi sam.
func dogovoreno(t *testing.T, a, b *Service) (naA, naB *syncnet.PairResult) {
	t.Helper()
	naA, naB, _ = dogovorenoUzVezu(t, a, b)
	return naA, naB
}

// dogovorenoUzVezu je dogovoreno koje vrati i vezu na strani a, za test
// koji je prekine
func dogovorenoUzVezu(t *testing.T, a, b *Service) (naA, naB *syncnet.PairResult, naStraniA net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	primljeno, veze := make(chan *syncnet.PairResult, 1), make(chan net.Conn, 1)
	go func() {
		defer close(primljeno)
		v, err := ln.Accept()
		if err != nil {
			return
		}
		veze <- v
		if res, err := syncnet.AcceptOn(v, a.node.key, a.identity()); err == nil {
			primljeno <- res
		}
	}()
	naB, err = b.nazoviUparivanje(ctxRub, ln.Addr().String())
	naA = <-primljeno
	if err != nil || naA == nil || naA.SAS != naB.SAS {
		t.Fatalf("rukovanje: %v", err)
	}
	ceka := func(s *Service, res *syncnet.PairResult, pozvao bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pending, s.pozvao = res, pozvao
	}
	ceka(a, naA, false)
	ceka(b, naB, true)
	return naA, naB, <-veze
}

// ishodOd dočeka kraj potvrde uparivanja
func ishodOd(t *testing.T, ch <-chan ishodPotvrde) ishodPotvrde {
	t.Helper()
	out, err := docekaj(t, ch)
	return ishodPotvrde{out, err}
}

// zapisaClanstva je broj verzija članstva računala id u knjizi čvora s
func zapisaClanstva(t *testing.T, s *Service, id string) (n int) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM record_versions WHERE entity = ? AND entity_id = ?`, EntityMemberships, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// bezTraga: računalo id nije ni na popisu ni među članovima
func bezTraga(t *testing.T, s *Service, id string) {
	t.Helper()
	if p, err := s.GetPeer(ctxRub, id); err != nil || p != nil {
		t.Errorf("računalo %s je na popisu: %+v, %v", id, p, err)
	}
	if n := zapisaClanstva(t, s, id); n != 0 {
		t.Errorf("članstva računala %s: %d", id, n)
	}
}

// Dok druga strana ne odluči, ne pošalje se ništa; kad odbije ili nestane,
// članstvo nije ni izdano ni zapisano.
func TestClanstvoTekNakonPotvrdeDrugeStrane(t *testing.T) {
	t.Run("odbila", func(t *testing.T) {
		a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
		naA, naB := dogovoreno(t, a, b)
		ishod := potvrdi(a, naA.SAS, true, true)
		if ok, paket, err := naB.Finish(false, nil); ok || paket != nil || err != nil {
			t.Errorf("druga strana: %v %s %v", ok, paket, err)
		}
		if i := ishodOd(t, ishod); i.err != nil || i.out.Paired || i.out.Ishod != IshodOdbijeno {
			t.Errorf("ishod: %+v", i)
		}
		bezTraga(t, a, "laptop-b")
	})
	t.Run("nestala", func(t *testing.T) {
		a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
		naA, naB := dogovoreno(t, a, b)
		ishod := potvrdi(a, naA.SAS, true, true)
		// paket koji se ne da složiti: veza se zatvori bez ijedne poruke
		if ok, _, err := naB.Finish(true, make(chan int)); ok || err == nil {
			t.Errorf("druga strana: %v %v", ok, err)
		}
		if i := ishodOd(t, ishod); i.err == nil || i.out.Paired {
			t.Errorf("ishod: %+v", i)
		}
		bezTraga(t, a, "laptop-b")
	})
}

// Stariji program šalje svoju potvrdu prvi i dobije članstvo; na računalu
// koje prima tada je već zapisano i da se opozvati.
func TestClanstvoZapisanoPrijeSlanja(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	naA, naB := dogovoreno(t, a, b)
	ishod := potvrdi(a, naA.SAS, true, true)
	ok, raw, err := naB.Finish(true, nil)
	if !ok || err != nil {
		t.Fatalf("druga strana: %v %v", ok, err)
	}
	if n := zapisaClanstva(t, a, "laptop-b"); n != 1 {
		t.Errorf("zapisa članstva kad je paket stigao: %d", n)
	}
	paket, err := procitajDobrodoslicu(raw)
	if err != nil || paket.ForYou == nil || paket.ForYou.DeviceID != "laptop-b" {
		t.Fatalf("paket: %+v, %v", paket, err)
	}
	if i := ishodOd(t, ishod); i.err != nil || !i.out.Primljen || !i.out.Member || i.out.Ishod != IshodPrimio {
		t.Errorf("ishod: %+v", i)
	}
	if n := zapisaClanstva(t, a, "laptop-b"); n != 1 {
		t.Errorf("zapisa članstva na kraju: %d", n)
	}
	if _, err := a.RevokeMembership(ctxRub, "laptop-b"); err != nil {
		t.Errorf("opoziv primljenog: %v", err)
	}
}

// Računalo koje članstvo nije sačuvalo uparuje se ponovno i dobije isto,
// već zapisano; ono kojem rok istječe dobije novo.
func TestPonovnoUparivanjePredajeIstoClanstvo(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	upari := func() *syncnet.Membership {
		t.Helper()
		naA, naB := dogovoreno(t, a, b)
		ishod := potvrdi(a, naA.SAS, true, true)
		_, raw, err := naB.Finish(true, nil)
		if err != nil {
			t.Fatal(err)
		}
		ishodOd(t, ishod)
		paket, err := procitajDobrodoslicu(raw)
		if err != nil || paket.ForYou == nil {
			t.Fatalf("paket: %s, %v", raw, err)
		}
		return paket.ForYou
	}
	prvo, drugo := upari(), upari()
	if prvo.Signature != drugo.Signature || zapisaClanstva(t, a, "laptop-b") != 1 {
		t.Errorf("ponovno uparivanje izdalo je novo članstvo: %d zapisa", zapisaClanstva(t, a, "laptop-b"))
	}

	c := rubniCvor(t, "laptop-c")
	kratko, err := a.network.Admit("laptop-c", c.javni(), a.node.ID, RokUpozorenja/2)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, kratko); err != nil {
		t.Fatal(err)
	}
	if m, novo, err := a.clanstvoZaPrijem(ctxRub, "laptop-c", c.javni()); err != nil || !novo || !m.ExpiresAt.After(kratko.ExpiresAt) {
		t.Errorf("članstvo kojem rok istječe: %+v, novo %v, %v", m, novo, err)
	}
}

// Kad se računalo ili članstvo ne da zapisati, ili je ime u međuvremenu
// zauzeto, druga strana dobije odbijanje bez paketa.
func TestPrimanjeKojeSeNeDaZapisati(t *testing.T) {
	for _, c := range []struct {
		ime    string
		kvar   func(*testing.T, *Service)
		paket  any
		greska string
	}{
		{"članstvo", func(t *testing.T, a *Service) { kvarUpisa(t, a, "INSERT", "memberships", "") }, nil, ""},
		{"računalo", func(t *testing.T, a *Service) { kvarUpisa(t, a, "INSERT", "peers", "") }, nil, ""},
		{"paket", func(*testing.T, *Service) {}, "nije paket", "ne može pročitati"},
	} {
		t.Run(c.ime, func(t *testing.T) {
			a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
			naA, naB := dogovoreno(t, a, b)
			c.kvar(t, a)
			ishod := potvrdi(a, naA.SAS, true, true)
			if ok, raw, err := naB.Finish(true, c.paket); ok || raw != nil || err != nil {
				t.Errorf("druga strana: %v %s %v", ok, raw, err)
			}
			i := ishodOd(t, ishod)
			if i.err != nil || i.out.Paired || i.out.Primljen || i.out.Ishod != IshodGreska || i.out.Greska == nil || !strings.Contains(i.out.Greska.Error(), c.greska) {
				t.Errorf("ishod: %+v", i)
			}
			if n := zapisaClanstva(t, a, "laptop-b"); n != 0 {
				t.Errorf("zapisa članstva: %d", n)
			}
		})
	}
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	naA, _ := dogovoreno(t, a, b)
	// dok se čeka potvrda, isto ime razmjenom dobije članstvo s drugim ključem
	tudje, err := a.izdajClanstvo(ctxRub, "laptop-b", izmisljeniKljuc(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, tudje); err != nil {
		t.Fatal(err)
	}
	if _, err := a.primiNakonPotvrde(ctxRub, naA, nil); err == nil || !strings.Contains(err.Error(), "već ima drugo računalo") {
		t.Errorf("ime zauzeto dok se čekalo: %v", err)
	}
	if n := zapisaClanstva(t, a, "laptop-b"); n != 1 {
		t.Errorf("zauzeto ime dobilo je drugo članstvo: %d", n)
	}
}

// Dvije strane koje obje smiju primati ne čekaju jedna drugu, u istoj ni u
// različitim mrežama, bez obzira na to tko je nazvao.
func TestDvaPrimateljaNeCekajuJedanDrugoga(t *testing.T) {
	osnivac := rubnaMreza(t, "osnivac-mreze")
	primatelj := func(id string) *Service {
		s := rubniCvor(t, id)
		primiIzravno(t, osnivac, s)
		o, err := osnivac.IzdajOvlast(ctxRub, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.saveOvlast(ctxRub, o); err != nil {
			t.Fatal(err)
		}
		if !s.smijePrimati(ctxRub) {
			t.Fatalf("%s ne smije primati", id)
		}
		return s
	}
	// uredi se međusobno ne poznaju: članstvo onog drugog ovdje nije zapisano
	uredA, uredB := primatelj("ured-a"), primatelj("ured-b")
	uredC, uredD := primatelj("ured-c"), primatelj("ured-d")
	drugaMreza := rubnaMreza(t, "druga-mreza")
	upari := func(a, b *Service) (ishodPotvrde, ishodPotvrde) {
		naA, naB := dogovoreno(t, a, b)
		chA, chB := potvrdi(a, naA.SAS, true, true), potvrdi(b, naB.SAS, true, true)
		return ishodOd(t, chA), ishodOd(t, chB)
	}
	for _, par := range [][2]*Service{{uredA, uredB}, {uredD, uredC}} {
		// čeka i prima pozivatelj, pa se gleda njegova knjiga
		prije := zapisaClanstva(t, par[1], par[0].node.ID)
		x, y := upari(par[0], par[1])
		for _, i := range []ishodPotvrde{x, y} {
			if i.err != nil || !i.out.Member || i.out.Primljen || i.out.Ishod != IshodVecClan {
				t.Errorf("ista mreža: %+v", i)
			}
		}
		// zapiše se samo članstvo koje je druga strana pokazala
		if n := zapisaClanstva(t, par[1], par[0].node.ID); n != prije+1 {
			t.Errorf("zapisa članstva: %d, prije %d", n, prije)
		}
	}
	for _, par := range [][2]*Service{{osnivac, drugaMreza}, {drugaMreza, osnivac}} {
		x, y := upari(par[0], par[1])
		for _, i := range []ishodPotvrde{x, y} {
			if i.err != nil || i.out.Member || i.out.Ishod != IshodGreska || !strings.Contains(i.out.Greska.Error(), "pripada drugoj mreži") {
				t.Errorf("različite mreže: %+v", i)
			}
		}
		if n := zapisaClanstva(t, par[0], par[1].node.ID) + zapisaClanstva(t, par[1], par[0].node.ID); n != 0 {
			t.Errorf("računalo druge mreže dobilo je članstvo: %d", n)
		}
	}
}

// Najavljuje samo pozivatelj koji smije primati; strana koja čeka poziv
// nikad. Čeka točno onaj tko prima, a kad primaju obje, pozivatelj.
func TestTkoCekaDruguStranu(t *testing.T) {
	a, b, c := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b"), rubnaMreza(t, "ured-c")
	for _, k := range []struct {
		pozvani, pozivatelj     *Service
		cekaPozvani, cekaPoziva bool
	}{
		{a, b, true, false},
		{b, a, false, true},
		{a, c, false, true},
	} {
		naPozvanom, naPozivatelju := dogovoreno(t, k.pozvani, k.pozivatelj)
		if naPozivatelju.Peer.Meta[syncnet.MetaPrima] != "" {
			t.Errorf("%s koje čeka poziv najavljuje: %v", k.pozvani.node.ID, naPozivatelju.Peer.Meta)
		}
		if d := naPozvanom.CekaDrugu(k.pozvani.smijePrimati(ctxRub)); d != k.cekaPozvani {
			t.Errorf("pozvano %s čeka: %v", k.pozvani.node.ID, d)
		}
		if d := naPozivatelju.CekaDrugu(k.pozivatelj.smijePrimati(ctxRub)); d != k.cekaPoziva {
			t.Errorf("pozivatelj %s čeka: %v", k.pozivatelj.node.ID, d)
		}
		go func() { _, _, _ = naPozvanom.Finish(false, nil) }() // svaka strana čeka drugu
		_, _, _ = naPozivatelju.Finish(false, nil)
	}
}

// Bez dopuštenja čovjeka (primi) računalo ne čeka i ne izdaje članstvo.
func TestPotvrdaBezPravaPrimanja(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	naA, naB := dogovoreno(t, a, b)
	raw := make(chan json.RawMessage, 1)
	go func() {
		_, p, _ := naB.Finish(true, nil)
		raw <- p
	}()
	if out, err := a.ConfirmPair(ctxRub, naA.SAS, true, false); err != nil || out.Primljen || out.Ishod != IshodNijeClan {
		t.Errorf("potvrda bez prava primanja: %+v, %v", out, err)
	}
	if p, err := procitajDobrodoslicu(<-raw); err != nil || p.ForYou != nil {
		t.Errorf("paket bez prava primanja: %+v, %v", p, err)
	}
}

// Veza koja pukne nakon zapisa: računalo ostaje na popisu, a poruka kaže
// da se ne zna je li članstvo stiglo i što napraviti.
func TestPrekidNakonZapisaClanstva(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	naA, naB, veza := dogovorenoUzVezu(t, a, b)
	// veza pukne dok se članstvo zapisuje, prije slanja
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
	i := ishodOd(t, ishod)
	if i.err != nil || i.out.Paired || i.out.Ishod != IshodGreska || i.out.Greska == nil || !strings.Contains(i.out.Greska.Error(), "upari ga ponovno ili mu opozovi članstvo") {
		t.Errorf("ishod: %+v", i)
	}
	if p, err := a.GetPeer(ctxRub, "laptop-b"); err != nil || p == nil || zapisaClanstva(t, a, "laptop-b") != 1 {
		t.Errorf("računalo nije ostalo na popisu: %+v, %v", p, err)
	}
	if _, err := a.RevokeMembership(ctxRub, "laptop-b"); err != nil {
		t.Errorf("opoziv: %v", err)
	}
}
