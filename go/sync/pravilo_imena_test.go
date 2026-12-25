package sync

// Pravilo za ime računala koje se prima daje aplikacija
// (PostaviPraviloImena). Bez pravila zahtjev za primanje na daljinu ide
// ravno na potpis; s pravilom se ime provjerava nakon oblika, a prije
// potpisa i koda, i greška glasi „ime čvora u zahtjevu: …”. Pri
// uparivanju pravilo vrijedi za računalo koje se tek prima.

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// errImeTesta je greška izmišljenog pravila imena u testovima
var errImeTesta = errors.New("ime ima velika slova ili razmak")

// praviloImenaTesta je izmišljeno pravilo imena: bez velikih slova i
// razmaka
func praviloImenaTesta(ime string) error {
	if ime != strings.ToLower(ime) || strings.Contains(ime, " ") {
		return errImeTesta
	}
	return nil
}

func TestPraviloImenaZahtjeva(t *testing.T) {
	f := rubniCvor(t, "Velika Slova")
	zahtjev, kod, err := f.NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(zahtjev, &m); err != nil {
		t.Fatal(err)
	}
	m["cvor"] = "Drugo Ime"
	mijenjan, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	// bez pravila: ime se ne provjerava, ispravno potpisan zahtjev prolazi,
	// a mijenjan pada tek na potpisu
	p := rubnaMreza(t, "cvor-a")
	if z, err := p.ProcitajZahtjev(zahtjev); err != nil || z.Cvor != "Velika Slova" {
		t.Fatalf("bez pravila: %+v %v", z, err)
	}
	if _, err := p.ProcitajZahtjev(mijenjan); err == nil || err.Error() != "potpis zahtjeva ne štima — datoteka je mijenjana" {
		t.Errorf("bez pravila, mijenjan: %v", err)
	}

	// s pravilom: pravilo dobije ime iz zahtjeva, a njegova greška dolazi
	// prije potpisa, omotana i s točnim tekstom
	var dobio []string
	p.PostaviPraviloImena(func(ime string) error {
		dobio = append(dobio, ime)
		return praviloImenaTesta(ime)
	})
	ocekivano := "ime čvora u zahtjevu: " + errImeTesta.Error()
	for ime, raw := range map[string][]byte{"ispravno potpisan": zahtjev, "mijenjan": mijenjan} {
		_, err := p.ProcitajZahtjev(raw)
		if err == nil || err.Error() != ocekivano || !errors.Is(err, errImeTesta) {
			t.Errorf("s pravilom, %s: %v", ime, err)
		}
	}
	slices.Sort(dobio)
	if !slices.Equal(dobio, []string{"Drugo Ime", "Velika Slova"}) {
		t.Errorf("pravilo je dobilo imena %q", dobio)
	}

	// isto pravilo vrijedi i pri primanju, i to prije koda: s krivim kodom
	// greška je opet ona od imena
	for _, k := range []string{kod, "krivi", "AAAA-AAAA"} {
		if _, err := p.PrimiZahtjev(ctxRub, zahtjev, k, false); err == nil || err.Error() != ocekivano || errors.Is(err, ErrKodPrimanja) {
			t.Errorf("primanje s pravilom, kod %q: %v", k, err)
		}
	}

	// oblik se provjerava prije imena: pravilo koje odbija svako ime ne
	// mijenja grešku za zahtjev koji nije dobrog oblika
	s := rubnaMreza(t, "cvor-a")
	s.PostaviPraviloImena(func(string) error { return errImeTesta })
	druga := map[string]any{}
	for k, x := range m {
		druga[k] = x
	}
	druga["v"] = "gocop-zahtjev/9"
	drugaInacica, err := json.Marshal(druga)
	if err != nil {
		t.Fatal(err)
	}
	for ime, raw := range map[string][]byte{
		"prevelik":      make([]byte, najveciZahtjev+1),
		"nije JSON":     []byte("nije json"),
		"prazno":        []byte("{}"),
		"druga inačica": drugaInacica,
	} {
		if _, err := s.ProcitajZahtjev(raw); err == nil || errors.Is(err, errImeTesta) || strings.HasPrefix(err.Error(), "ime čvora") {
			t.Errorf("oblik prije imena, %s: %v", ime, err)
		}
	}

	// ime koje pravilo prihvaća prolazi do kraja
	dobar, _, err := rubniCvor(t, "korisnik-1").NapraviZahtjev()
	if err != nil {
		t.Fatal(err)
	}
	if z, err := p.ProcitajZahtjev(dobar); err != nil || z.Cvor != "korisnik-1" {
		t.Errorf("ispravno ime s pravilom: %+v %v", z, err)
	}
}

// strogoIme je izmišljeno pravilo: samo mala slova, brojke i crtica, do 40
// znakova
func strogoIme(ime string) error {
	if len(ime) > 40 || strings.Trim(ime, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return errImeTesta
	}
	return nil
}

// upariIme uparuje čvor s imenom i ključem čvora b, koji zove; vraća ishod
// na čvoru a i članstvo koje je b dobio
func upariIme(t *testing.T, a, b *Service) (PairOutcome, *syncnet.Membership) {
	t.Helper()
	naA, naB := dogovoreno(t, a, b)
	ishod := potvrdi(a, naA.SAS, true, true)
	ok, raw, err := naB.Finish(true, nil)
	i := ishodOd(t, ishod)
	if err != nil || i.err != nil {
		t.Fatalf("uparivanje: %v, %v", err, i.err)
	}
	if !ok {
		return i.out, nil
	}
	paket, err := procitajDobrodoslicu(raw)
	if err != nil {
		t.Fatal(err)
	}
	return i.out, paket.ForYou
}

func TestPraviloImenaPriUparivanju(t *testing.T) {
	a := rubnaMreza(t, "ured-a")
	a.PostaviPraviloImena(strogoIme)
	for opis, ime := range map[string]string{
		"veliko slovo":    "Laptop-b",
		"razmak na kraju": "laptop-b ",
		"nevidljiv znak":  "laptop-b\u200b",
		"predugo":         strings.Repeat("x", 5000),
	} {
		out, m := upariIme(t, a, rubniCvor(t, ime))
		if out.Paired || out.Ishod != IshodGreska || !errors.Is(out.Greska, errImeTesta) || m != nil {
			t.Errorf("%s: %+v, %+v", opis, out.Ishod, out.Greska)
		}
		bezTraga(t, a, ime)
	}
	if out, m := upariIme(t, a, rubniCvor(t, "laptop-b")); !out.Primljen || m == nil {
		t.Errorf("ispravno ime: %+v", out)
	}
	// računalo koje se samo pridružuje ne provjerava ime računala koje prima
	c, d := rubnaMreza(t, "Stari_Ured"), rubniCvor(t, "laptop-d")
	d.PostaviPraviloImena(strogoIme)
	naC, naD := dogovoreno(t, c, d)
	ishod := potvrdi(c, naC.SAS, true, true)
	if out, err := d.ConfirmPair(ctxRub, naD.SAS, true, false); err != nil || !out.Member {
		t.Errorf("pridruživanje: %+v, %v", out, err)
	}
	if i := ishodOd(t, ishod); i.err != nil || !i.out.Primljen {
		t.Errorf("primanje: %+v", i)
	}
}

// Računalo koje je primljeno prije pravila zadržava ime: članstvo mu se
// obnavlja i ponovno uparivanje prolazi, i kad je isteklo. Drugi ključ i
// opozvano računalo primaju se kao novi.
func TestPraviloImenaNeDiraPostojece(t *testing.T) {
	const ime = "Stari_Laptop"
	a, b := rubnaMreza(t, "ured-a"), rubniCvor(t, ime)
	isteklo, err := a.network.AdmitOd(ime, b.javni(), a.node.ID, time.Now().Add(-3*MembershipValidity), MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, isteklo); err != nil {
		t.Fatal(err)
	}
	a.PostaviPraviloImena(strogoIme)
	if out, _ := upariIme(t, a, rubniCvor(t, ime)); out.Paired || !errors.Is(out.Greska, errImeTesta) {
		t.Errorf("drugi ključ: %+v", out)
	}
	if out, m := upariIme(t, a, b); !out.Primljen || m == nil || !m.ExpiresAt.After(time.Now()) {
		t.Fatalf("isteklo: %+v", out)
	}
	c := rubniCvor(t, "Stari_Server")
	kratko, err := a.network.Admit("Stari_Server", c.javni(), a.node.ID, RokUpozorenja/2)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, kratko); err != nil {
		t.Fatal(err)
	}
	if m, err := a.ObnoviClana(ctxRub, "Stari_Server"); err != nil || !m.ExpiresAt.After(kratko.ExpiresAt) {
		t.Errorf("obnova: %+v, %v", m, err)
	}
	if _, err := a.RevokeMembership(ctxRub, ime); err != nil {
		t.Fatal(err)
	}
	if out, m := upariIme(t, a, b); out.Paired || !errors.Is(out.Greska, errImeTesta) || m != nil {
		t.Errorf("nakon opoziva: %+v", out)
	}
}
