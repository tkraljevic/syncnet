package sync

// Računalo koje prima članstvo izda, zapiše i pošalje tek kad druga strana
// potvrdi uparivanje.

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// dogovoreno spoji dva čvora do koda: b je nazvao a. Oba uparivanja čekaju
// odluku; vraća i ishode rukovanja za test koji jednu stranu vodi sam.
func dogovoreno(t *testing.T, a, b *Service) (naA, naB *syncnet.PairResult) {
	t.Helper()
	naA, naB, _ = dogovorenoUzVezu(t, a, b, b.identityPozivatelja(ctxRub))
	return naA, naB
}

// dogovorenoUzVezu je dogovoreno koje vrati i vezu na strani a, za test
// koji je prekine; najava je ono što b pošalje o sebi
func dogovorenoUzVezu(t *testing.T, a, b *Service, najava syncnet.Identity) (naA, naB *syncnet.PairResult, naStraniA net.Conn) {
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
	v, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	naB, err = syncnet.DialOn(v, b.node.key, najava)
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
// zauzeto, druga strana dobije odbijanje bez paketa, a ovdje ne ostane ni
// računalo ni članstvo.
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
			bezTraga(t, a, "laptop-b")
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
	if _, _, err := a.primiNakonPotvrde(ctxRub, naA, nil, nil); err == nil || !strings.Contains(err.Error(), "već ima drugo računalo") {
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
		go func() { // svaka strana čeka drugu
			_, _, _ = naPozvanom.Finish(false, nil) // odbijanje samo zatvori uparivanje; ishod se ne gleda
		}()
		_, _, _ = naPozivatelju.Finish(false, nil) // isto
	}
}

// Bez dopuštenja čovjeka (primi) računalo ne čeka i ne izdaje članstvo.
func TestPotvrdaBezPravaPrimanja(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	naA, naB := dogovoreno(t, a, b)
	raw := make(chan json.RawMessage, 1)
	go func() {
		_, p, _ := naB.Finish(true, nil) // bez paketa pada provjera koja slijedi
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
	naA, naB, veza := dogovorenoUzVezu(t, a, b, b.identityPozivatelja(ctxRub))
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
	if i.err != nil || i.out.Paired || !i.out.Primljen || !i.out.Member || i.out.Ishod != IshodPrimljenPrekid ||
		i.out.Racunalo != "laptop-b" || i.out.Mreza != "Probna mreža" || i.out.Greska == nil || !strings.Contains(i.out.Greska.Error(), "upari ga ponovno, ili mu opozovi članstvo") {
		t.Errorf("ishod: %+v", i)
	}
	if p, err := a.GetPeer(ctxRub, "laptop-b"); err != nil || p == nil || zapisaClanstva(t, a, "laptop-b") != 1 {
		t.Errorf("računalo nije ostalo na popisu: %+v, %v", p, err)
	}
	if _, err := a.RevokeMembership(ctxRub, "laptop-b"); err != nil {
		t.Errorf("opoziv: %v", err)
	}
}

// uloge su računala s kojima se uparuje, svako u svojoj probi
var uloge = map[string]func(t *testing.T, osnivac *Service, id string) *Service{
	"prima": func(t *testing.T, osnivac *Service, id string) *Service {
		s := rubniCvor(t, id)
		primiIzravno(t, osnivac, s)
		dajOvlast(t, osnivac, s)
		return s
	},
	"član": func(t *testing.T, osnivac *Service, id string) *Service {
		s := rubniCvor(t, id)
		primiIzravno(t, osnivac, s)
		return s
	},
	"novo":        func(t *testing.T, _ *Service, id string) *Service { return rubniCvor(t, id) },
	"druga mreža": func(t *testing.T, _ *Service, id string) *Service { return rubnaMreza(t, id) },
}

// dajOvlast daje članu s ovlast za primanje, kao da je stigla razmjenom
func dajOvlast(t *testing.T, osnivac, s *Service) {
	t.Helper()
	o, err := osnivac.IzdajOvlast(ctxRub, s.node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveOvlast(ctxRub, o); err != nil {
		t.Fatal(err)
	}
}

// potvrdiStaro potvrdi uparivanje kao program prije najave (MetaPrima):
// uvijek šalje prvi, a kad smije primati, članstvo šalje odmah
func potvrdiStaro(s *Service, res *syncnet.PairResult) <-chan ishodPotvrde {
	gotovo := make(chan ishodPotvrde, 1)
	go func() {
		paket := s.paketMreze(ctxRub)
		if s.smijePrimati(ctxRub) {
			if m, err := s.izdajClanstvo(ctxRub, res.Peer.DeviceID, res.PeerKey); err == nil {
				paket.ForYou = &m
			}
		}
		ok, stigao, err := res.Finish(true, paket)
		if err != nil || !ok {
			gotovo <- ishodPotvrde{PairOutcome{Ishod: IshodOdbijeno}, err}
			return
		}
		gotovo <- ishodPotvrde{s.primiDobrodoslicu(ctxRub, res, stigao, paket), nil}
	}()
	return gotovo
}

// Svaki par uloga, u oba smjera poziva, i kad jedna strana ima program
// prije najave: nitko ne čeka drugoga, a članstvo dobije točno ono računalo
// koje ga nema, od onoga koje smije primati.
func TestUparivanjeSvihUloga(t *testing.T) {
	ocekivano := func(ja, drugi string) IshodUparivanja {
		prima := func(u string) bool { return u == "prima" || u == "druga mreža" }
		switch {
		case ja == "novo" && prima(drugi):
			return IshodUsaoUMrezu
		case ja == "novo":
			return IshodGreska // nitko ga ne može primiti
		case drugi == "novo" && prima(ja):
			return IshodPrimio
		case drugi == "novo":
			return IshodNijeClan
		case (ja == "druga mreža") || (drugi == "druga mreža"):
			return IshodGreska
		}
		return IshodVecClan
	}
	for pozvaniUloga, pozvani := range uloge {
		for pozivateljUloga, pozivatelj := range uloge {
			for _, staro := range []string{"", "pozvani", "pozivatelj"} {
				t.Run("zove "+pozivateljUloga+", čeka "+pozvaniUloga+", staro "+staro, func(t *testing.T) {
					osnivac := rubnaMreza(t, "osnivac-mreze")
					a, b := pozvani(t, osnivac, "ured-a"), pozivatelj(t, osnivac, "ured-b")
					najava := b.identityPozivatelja(ctxRub)
					if staro == "pozivatelj" {
						najava = b.identity()
					}
					naA, naB, _ := dogovorenoUzVezu(t, a, b, najava)
					potvrdaOd := func(s *Service, res *syncnet.PairResult, jeStaro bool) <-chan ishodPotvrde {
						if jeStaro {
							return potvrdiStaro(s, res)
						}
						return potvrdi(s, res.SAS, true, true)
					}
					chA, chB := potvrdaOd(a, naA, staro == "pozvani"), potvrdaOd(b, naB, staro == "pozivatelj")
					rok := time.After(10 * time.Second)
					for _, k := range []struct {
						ch           <-chan ishodPotvrde
						s            *Service
						ja, drugi    string
						drugiCvor    *Service
						stariProgram bool
					}{
						{chA, a, pozvaniUloga, pozivateljUloga, b, staro == "pozvani"},
						{chB, b, pozivateljUloga, pozvaniUloga, a, staro == "pozivatelj"},
					} {
						select {
						case i := <-k.ch:
							if want := ocekivano(k.ja, k.drugi); i.err != nil || i.out.Ishod != want {
								t.Errorf("%s: ishod %d, očekivan %d: %+v", k.s.node.ID, want, i.out.Ishod, i)
							}
							if i.out.Ishod == IshodNijeClan && !k.stariProgram && i.out.Greska == nil {
								t.Errorf("%s ne kaže zašto drugo nije primljeno", k.s.node.ID)
							}
						case <-rok:
							t.Fatalf("%s još čeka drugu stranu", k.s.node.ID)
						}
						if k.stariProgram {
							continue
						}
						clan, err := k.s.izabranoClanstvo(ctxRub, k.drugiCvor.node.ID)
						if primio := k.drugi == "novo" && (k.ja == "prima" || k.ja == "druga mreža"); primio != (k.drugi == "novo" && err == nil) {
							t.Errorf("%s ima članstvo drugoga: %+v, %v", k.s.node.ID, clan, err)
						}
						if (k.ja == "druga mreža") != (k.drugi == "druga mreža") && k.ja != "novo" && k.drugi != "novo" && zapisaClanstva(t, k.s, k.drugiCvor.node.ID) != 0 {
							t.Errorf("%s je zapisao članstvo računala druge mreže", k.s.node.ID)
						}
					}
				})
			}
		}
	}
}

// Tko prima, odredi se pri pozivu. Kad ovo računalo drugo ne primi, ishod
// kaže zašto i što dalje, a članstvo se ne izda.
func TestRazlogZastoRacunaloNijePrimljeno(t *testing.T) {
	osnivac := rubnaMreza(t, "osnivac-mreze")
	for _, k := range []struct {
		ime              string
		pozvani, zove    string
		prije, nakonKoda func(t *testing.T, pozvani, pozivatelj *Service)
		osobaPozivatelja bool
		gledaPozivatelja bool
		razlog           string
	}{
		{"osoba ne smije primati", "novo", "prima", nil, nil, false, true, "neka uparivanje ponovi osoba koja smije primati"},
		{"ovlast nestala nakon poziva", "novo", "prima", nil, func(t *testing.T, _, b *Service) {
			for _, q := range []string{`DELETE FROM ovlasti`, `DELETE FROM record_versions WHERE entity = 'ovlasti'`} {
				if _, err := b.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
		}, true, true, "nema ključ mreže ni ovlast za primanje"},
		{"ovlast stigla nakon poziva", "novo", "član", nil, func(t *testing.T, _, b *Service) { dajOvlast(t, osnivac, b) }, true, true, "tek nakon početka uparivanja"},
		{"opozvano računalo", "novo", "prima", func(t *testing.T, a, b *Service) {
			primiIzravno(t, b, a)
			if _, err := b.RevokeMembership(ctxRub, a.node.ID); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{`DELETE FROM memberships`, `DELETE FROM network`} {
				if _, err := a.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			a.network = nil
		}, nil, true, true, "je opozvano; ponovno ga može primiti samo računalo s ključem mreže"},
		{"pozivatelju je članstvo isteklo", "prima", "prima", func(t *testing.T, _, b *Service) {
			b.network = osnivac.network // drži ključ mreže, a članstva nema
			for _, q := range []string{`DELETE FROM memberships`, `DELETE FROM record_versions WHERE entity = 'memberships'`} {
				if _, err := b.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
		}, nil, true, false, "pokreni uparivanje s ovog računala, ili ondje obnovi članstvo"},
	} {
		t.Run(k.ime, func(t *testing.T) {
			ured := strings.ReplaceAll(k.ime, " ", "-")
			a, b := uloge[k.pozvani](t, osnivac, "pozvani-"+ured), uloge[k.zove](t, osnivac, "zove-"+ured)
			if k.prije != nil {
				k.prije(t, a, b)
			}
			naA, naB := dogovoreno(t, a, b)
			if k.nakonKoda != nil {
				k.nakonKoda(t, a, b)
			}
			prijeA, prijeB := zapisaClanstva(t, a, b.node.ID), zapisaClanstva(t, b, a.node.ID)
			chA, chB := potvrdi(a, naA.SAS, true, true), potvrdi(b, naB.SAS, true, k.osobaPozivatelja)
			iA, iB := ishodOd(t, chA), ishodOd(t, chB)
			i := iA
			if k.gledaPozivatelja {
				i = iB
			}
			if i.err != nil || i.out.Primljen || i.out.Ishod != IshodNijeClan || i.out.Greska == nil || !strings.Contains(i.out.Greska.Error(), k.razlog) {
				t.Errorf("ishod: %+v", i)
			}
			if x, y := zapisaClanstva(t, a, b.node.ID), zapisaClanstva(t, b, a.node.ID); k.gledaPozivatelja && y != prijeB || !k.gledaPozivatelja && x != prijeA {
				t.Errorf("zapisano članstvo: %d i %d, prije %d i %d", x, y, prijeA, prijeB)
			}
		})
	}
}

// Računalo s ključem mreže nazove novo i primi ga: pozivatelj u pozivu
// kaže da smije primati, a novo je upravo ušlo u mrežu.
func TestPozivateljPrimaNovo(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	if err := a.DialPair(ctxRub, cekaPoziv(t, b)); err != nil {
		t.Fatal(err)
	}
	chB := potvrdi(b, naOdluci(t, b).SAS, true, true)
	chA := potvrdi(a, naOdluci(t, a).SAS, true, true)
	if i := ishodOd(t, chA); i.err != nil || !i.out.Paired || i.out.Ishod != IshodPrimio {
		t.Errorf("pozivatelj s ključem mreže: %+v", i)
	}
	if i := ishodOd(t, chB); i.err != nil || !i.out.Paired || i.out.Ishod != IshodUsaoUMrezu {
		t.Errorf("novo računalo: %+v", i)
	}
}

// Poruka o opozivu koji stigne dok se čeka potvrda kaže tko računalo može
// ponovno primiti: ključ mreže ponovnim uparivanjem, a računalo s ovlašću ne.
func TestPorukaONovomOpozivu(t *testing.T) {
	osnivac := rubnaMreza(t, "ured-a")
	sOvlascu, laptop := rubniCvor(t, "ured-b"), rubniCvor(t, "laptop-c")
	primiIzravno(t, osnivac, sOvlascu)
	dajOvlast(t, osnivac, sOvlascu)
	for _, k := range []struct {
		s      *Service
		poruka string
	}{{sOvlascu, "ponovno ga može primiti samo računalo s ključem mreže"}, {osnivac, "ako ga ipak treba primiti, upari ga ponovno"}} {
		primiIzravno(t, k.s, laptop)
		prije, err := k.s.opoziviPrijema(ctxRub, laptop.javni())
		if err != nil {
			t.Fatal(err)
		}
		if err := k.s.provjeriNoviOpoziv(ctxRub, "laptop-c", laptop.javni(), prije); err != nil {
			t.Errorf("%s, bez novog opoziva: %v", k.s.node.ID, err)
		}
		if _, err := k.s.RevokeMembership(ctxRub, "laptop-c"); err != nil {
			t.Fatal(err)
		}
		if err := k.s.provjeriNoviOpoziv(ctxRub, "laptop-c", laptop.javni(), prije); err == nil || !strings.Contains(err.Error(), k.poruka) {
			t.Errorf("%s: %v", k.s.node.ID, err)
		}
	}
}

// Novi opoziv prepoznaje se po oznaci izračunatoj iz sadržaja, a ne po
// upisanoj
func TestNoviOpozivPoIzracunatojOznaci(t *testing.T) {
	a, laptop := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-c")
	primiIzravno(t, a, laptop)
	if _, err := a.RevokeMembership(ctxRub, "laptop-c"); err != nil {
		t.Fatal(err)
	}
	prije, err := a.opoziviPrijema(ctxRub, laptop.javni())
	if err != nil || len(prije) == 0 {
		t.Fatal(prije, err)
	}
	kad := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	novi := Opoziv{Vrsta: OpozivClanstva, NodeID: "laptop-c", PublicKey: laptop.node.PublicKey(), IssuedAt: kad, OpozvanoAt: kad, Opozvao: "ured-a"}.Potpisi(a.network.Private())
	if novi.ID == prije[0] {
		t.Fatal("ista oznaka")
	}
	if _, err := a.db.Exec(`DELETE FROM opozivi`); err != nil {
		t.Fatal(err)
	}
	novi.ID = prije[0]
	if err := a.uTransakciji(ctxRub, func(tx *sql.Tx) error { return a.upisiOpoziv(ctxRub, tx, novi) }); err != nil {
		t.Fatal(err)
	}
	if err := a.provjeriNoviOpoziv(ctxRub, "laptop-c", laptop.javni(), prije); err == nil {
		t.Error("novi opoziv nije javljen")
	}
}

// Računalo koje je u mreži, a nema valjano članstvo, dobije ga ponovnim
// uparivanjem i zapiše ga. Tuđe, starije i neispravno članstvo ne zapiše.
func TestNovoClanstvoUPoznatojMrezi(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	primiIzravno(t, a, b)
	izdaj := func(id string, kljuc ed25519.PublicKey) syncnet.Membership {
		t.Helper()
		m, err := a.izdajClanstvo(ctxRub, id, kljuc)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	prvo := b.myMembership(ctxRub)
	tudje, drugiKljuc, pokvareno := izdaj("tablet-c", b.javni()), izdaj("laptop-b", a.javni()), izdaj("laptop-b", b.javni())
	pokvareno.IssuedAt = pokvareno.IssuedAt.Add(time.Minute)
	zapisa := zapisaClanstva(t, b, "laptop-b")
	for _, m := range []syncnet.Membership{*prvo, tudje, drugiKljuc, pokvareno} {
		b.spremiNovijeVlastito(ctxRub, a.network.Public, m)
	}
	if n := zapisaClanstva(t, b, "laptop-b"); n != zapisa {
		t.Errorf("zapisa članstva %d, prije %d", n, zapisa)
	}
	if _, err := a.RevokeMembership(ctxRub, "laptop-b"); err != nil {
		t.Fatal(err)
	}
	// ni računalo bez ijednog članstva ne zapiše članstvo pod tuđim imenom
	d := rubniCvor(t, "laptop-d")
	primiIzravno(t, a, d)
	for _, q := range []string{`DELETE FROM memberships`, `DELETE FROM record_versions WHERE entity = 'memberships'`} {
		if _, err := d.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// kasnije izdano članstvo istog imena, ali drugog ključa, ne sprječava upis
	zadnje := izdaj("laptop-d", d.javni())
	if tudjiKljuc, err := a.network.AdmitOd("laptop-d", b.javni(), "ured-a", time.Now().Add(time.Minute), MembershipValidity); err != nil {
		t.Fatal(err)
	} else if err := d.saveMembership(ctxRub, tudjiKljuc); err != nil {
		t.Fatal(err)
	}
	d.spremiNovijeVlastito(ctxRub, a.network.Public, zadnje)
	if n := zapisaClanstva(t, d, "laptop-d"); n != 2 {
		t.Errorf("zapisa vlastitog članstva uz tuđi ključ: %d", n)
	}
	if d.spremiNovijeVlastito(ctxRub, a.network.Public, izdaj("tablet-c", d.javni())); zapisaClanstva(t, d, "tablet-c") != 0 {
		t.Error("zapisano je članstvo pod tuđim imenom")
	}
	razmijeniOpozive(t, a, b)
	if m, err := b.izabranoClanstvo(ctxRub, "laptop-b"); err == nil {
		t.Fatalf("opozvano članstvo vrijedi: %+v", m)
	}
	var javljeno atomic.Int32
	javi := func() { javljeno.Add(1) }
	b.promjenaClanstva.Store(&javi)
	naA, naB := dogovoreno(t, a, b)
	chA, chB := potvrdi(a, naA.SAS, true, true), potvrdi(b, naB.SAS, true, true)
	if i := ishodOd(t, chA); i.err != nil || i.out.Ishod != IshodPrimio {
		t.Errorf("ponovni prijem: %+v", i)
	}
	ishodOd(t, chB)
	if m, err := b.izabranoClanstvo(ctxRub, "laptop-b"); err != nil || m.Signature == prvo.Signature {
		t.Errorf("članstvo nakon ponovnog prijema: %+v, %v", m, err)
	}
	if javljeno.Load() == 0 {
		t.Error("promjena članstva nije javljena")
	}
}

// razmijeniOpozive upiše u knjigu čvora b opozive iz knjige čvora a
func razmijeniOpozive(t *testing.T, a, b *Service) {
	t.Helper()
	if _, err := b.rec.Apply(ctxRub, verzijeEntiteta(t, a, EntityOpozivi)); err != nil {
		t.Fatal(err)
	}
}

// Opozvano računalo koje ključ mreže ponovno primi dobije novo članstvo.
// Opoziv koji stigne dok se čeka potvrda zaustavi prijem.
func TestUparivanjeOpozvanog(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	staro := primiIzravno(t, a, rubniCvor(t, "tablet-c"))
	prvo, err := a.izdajClanstvo(ctxRub, "laptop-b", b.javni())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, prvo); err != nil {
		t.Fatal(err)
	}
	naA, naB := dogovoreno(t, a, b)
	prije, err := a.opoziviPrijema(ctxRub, b.javni())
	if err != nil || len(prije) != 0 {
		t.Fatalf("opozivi: %v, %v", prije, err)
	}
	if _, err := a.RevokeMembership(ctxRub, "laptop-b"); err != nil {
		t.Fatal(err)
	}
	zapisa := zapisaClanstva(t, a, "laptop-b")
	if _, _, err := a.primiNakonPotvrde(ctxRub, naA, nil, prije); err == nil || !strings.Contains(err.Error(), "opozvano je dok se čekala potvrda") {
		t.Errorf("opoziv dok se čekalo: %v", err)
	}
	if n := zapisaClanstva(t, a, "laptop-b"); n != zapisa {
		t.Errorf("zapisa članstva %d, prije %d", n, zapisa)
	}
	chA, chB := potvrdi(a, naA.SAS, true, true), potvrdi(b, naB.SAS, true, true)
	if i := ishodOd(t, chA); i.err != nil || i.out.Ishod != IshodPrimio {
		t.Errorf("ponovni prijem opozvanog: %+v", i)
	}
	if i := ishodOd(t, chB); i.err != nil || i.out.Ishod != IshodUsaoUMrezu {
		t.Errorf("opozvano računalo: %+v", i)
	}
	if m := b.myMembership(ctxRub); m == nil || m.Signature == prvo.Signature || a.provjeriClanstvo(ctxRub, a.network.Public, *m, b.javni()) != nil {
		t.Errorf("članstvo nakon ponovnog prijema: %+v", m)
	}
	// članstvo vrijedi samo za svoje ime, i uz isti ključ
	c, err := syncnet.ParsePublicKey(staro.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	if paket := (welcomePack{Mine: &staro}); !a.pokazaoClanstvo(ctxRub, paket, "tablet-c", c) || a.pokazaoClanstvo(ctxRub, paket, "tablet-d", c) {
		t.Error("članstvo pod drugim imenom")
	}
}

// Da smije primati, računalo kaže samo onome koga samo nazove. Onaj tko
// nazove njega, i tko ga traži u lokalnoj mreži, to ne sazna.
func TestCekanjeNeJavljaTkoPrima(t *testing.T) {
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, "laptop-b")
	zadajPortUparivanja(a, slobodanPort(t))
	if err := a.StartListening(); err != nil {
		t.Fatal(err)
	}
	if m := a.beacon(); m.PairPort == 0 || len(m.Meta) != 0 {
		t.Errorf("odgovor na traženje u mreži: %+v", m)
	}
	adresa := fmt.Sprintf("127.0.0.1:%d", a.ports.Pair)
	var res *syncnet.PairResult
	cekajDa(t, "poziv na uparivanje", func() bool {
		r, err := syncnet.Dial(ctxRub, b.node.key, b.identity(), adresa)
		res = r
		return err == nil
	})
	if v, ima := res.Peer.Meta[syncnet.MetaPrima]; ima {
		t.Errorf("pozvano računalo javlja da prima: %q", v)
	}
	if v := a.identityPozivatelja(ctxRub).Meta[syncnet.MetaPrima]; v != "1" {
		t.Errorf("pozivatelj ne javlja da prima: %q", v)
	}

	// obje strane odbiju, da nijedna ne čeka istek roka
	cekajDa(t, "poziv čeka odluku", func() bool { return a.PairStatus().Pending })
	odbio := make(chan error, 1)
	go func() { _, err := a.ConfirmPair(ctxRub, "", false, false); odbio <- err }()
	if ok, _, err := res.Finish(false, nil); ok || err != nil {
		t.Errorf("odbijanje: %v, %v", ok, err)
	}
	if err := <-odbio; err != nil {
		t.Error(err)
	}
}
