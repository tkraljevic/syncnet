package sync

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go/internal/ispitnepretplate"
)

// probnePretplate su pravila aplikacije drukčijeg oblika od ispitnih:
// popis vrsta kanala, uz rok u danima za svaku. Neispravan JSON ili
// pokvarene Pretplate (kvar) daju grešku.
type probnePretplate struct {
	moja json.RawMessage
	kvar error
}

func (p probnePretplate) Pravila(context.Context) (json.RawMessage, error) { return p.moja, p.kvar }

func (p probnePretplate) vrste(pravila json.RawMessage) (map[string]int, error) {
	vrste := map[string]int{}
	if p.kvar != nil {
		return nil, p.kvar
	}
	if len(pravila) == 0 {
		return vrste, nil
	}
	return vrste, json.Unmarshal(pravila, &vrste)
}

func vrstaKanala(kanal string) string { v, _, _ := strings.Cut(kanal, "/"); return v }

func (p probnePretplate) Prati(_ context.Context, pravila json.RawMessage) (func(string) bool, error) {
	vrste, err := p.vrste(pravila)
	return func(k string) bool { _, ima := vrste[vrstaKanala(k)]; return k == "" || ima }, err
}

func (p probnePretplate) ZeliSadrzaj(_ context.Context, pravila json.RawMessage) (func(string, string) bool, error) {
	vrste, err := p.vrste(pravila)
	return func(k, vrsta string) bool { _, ima := vrste[vrstaKanala(k)]; return ima && vrsta == "application/pdf" }, err
}

func (p probnePretplate) DrziDana(_ context.Context, pravila json.RawMessage) (func(string) int, int, error) {
	vrste, err := p.vrste(pravila)
	najkraci := 0
	for _, d := range vrste {
		if d > 0 && (najkraci == 0 || d < najkraci) {
			najkraci = d
		}
	}
	return func(k string) int { return vrste[vrstaKanala(k)] }, najkraci, err
}

// Razmjena pita Pretplate koje postavi aplikacija: vlastita pravila idu u
// granicu kakva jesu, a tuđa tumači aplikacija. Kad čvor prati sve,
// pravila se ne gledaju. Pravila koja se ne daju pročitati znače samo
// zajednički kanal, bez sadržaja i bez roka, a granicu s njima razmjena
// odbije. Postavljanje Pretplata i javljanje promjene zaborave odbijeno.
// Bez Pretplata aplikacije vlastitih pravila nema, a tuđa znače samo
// zajednički kanal.
func TestPretplateAplikacije(t *testing.T) {
	s := rubniCvor(t, "laptop-spojnica")
	s.SetWantsAll(false)
	moja := json.RawMessage(`{"prijave":30,"ocitanja":0}`)
	z := s.odbijene.zaborava
	s.PostaviPretplate(probnePretplate{moja: moja})
	if s.odbijene.zaborava == z {
		t.Error("postavljene Pretplate nisu zaboravile odbijeno")
	}
	z = s.odbijene.zaborava
	s.PretplatePromijenjene()
	if s.odbijene.zaborava == z {
		t.Error("promjena pretplata nije zaboravila odbijeno")
	}

	w, err := s.CurrentWants(ctxRub)
	if err != nil || w.All || string(w.Rules) != string(moja) {
		t.Fatalf("vlastite pretplate: %+v %v", w, err)
	}
	prati := s.wantsFunc(ctxRub, &w)
	if !prati("") || !prati("prijave/16/2026") || prati("dnevnici/16/2026") {
		t.Error("ograda po pravilima aplikacije je kriva")
	}
	if zeli := s.zeliSadrzajZa(ctxRub, w); !zeli("prijave/16/2026", "application/pdf") || zeli("prijave/16/2026", "image/jpeg") {
		t.Error("sadržaj po pravilima aplikacije je kriv")
	}
	if najkraci, rokZa := s.rokoviZa(ctxRub, w); najkraci != 30 || rokZa("prijave/16/2026") != 30 || rokZa("ocitanja/16/2026") != 0 {
		t.Errorf("rokovi po pravilima aplikacije: najkraći %d", najkraci)
	}

	// prati sve: pravila se ne gledaju, ni neispravna
	sve := Wants{All: true, Rules: json.RawMessage(`"x"`)}
	if s.wantsFunc(ctxRub, &sve) != nil || s.wantsFunc(ctxRub, nil) != nil {
		t.Error("ograda za čvor koji prati sve nije nil")
	}
	if !s.pratiKanal(ctxRub, sve)("dnevnici/1/2026") || !s.zeliSadrzajZa(ctxRub, sve)("dnevnici/1/2026", "image/png") {
		t.Error("čvor koji prati sve ne prima sve")
	}
	if najkraci, rokZa := s.rokoviZa(ctxRub, sve); najkraci != 0 || rokZa("prijave/16/2026") != 0 {
		t.Error("čvor koji prati sve ima rok")
	}

	// omotnica krivog oblika ne dekodira se, kao ni prije
	var kriva Wants
	if err := json.Unmarshal([]byte(`{"all":"x"}`), &kriva); err == nil {
		t.Error("omotnica s \"all\":\"x\" je dekodirana")
	}

	// neispravna tuđa pravila
	losa := Wants{Rules: json.RawMessage(`"x"`)}
	if s.provjeriPravila(ctxRub, &losa) == nil {
		t.Error("granica s neispravnim pravilima nije odbijena")
	}
	if err := s.provjeriPravila(ctxRub, nil); err != nil {
		t.Errorf("granica bez pretplata: %v", err)
	}
	if err := s.provjeriPravila(ctxRub, &w); err != nil {
		t.Errorf("granica s ispravnim pravilima: %v", err)
	}
	if prati := s.pratiKanal(ctxRub, losa); !prati("") || prati("prijave/16/2026") {
		t.Error("neispravna pravila ne znače samo zajednički kanal")
	}
	if s.zeliSadrzajZa(ctxRub, losa)("prijave/16/2026", "application/pdf") {
		t.Error("uz neispravna pravila traži se sadržaj")
	}
	if najkraci, rokZa := s.rokoviZa(ctxRub, losa); najkraci != 0 || rokZa("prijave/16/2026") != 0 {
		t.Error("uz neispravna pravila postoji rok")
	}

	// pokvarene Pretplate: vlastite pretplate se ne daju pročitati
	kvar := errors.New("pravila nisu dostupna")
	s.PostaviPretplate(probnePretplate{kvar: kvar})
	if _, err := s.CurrentWants(ctxRub); !errors.Is(err, kvar) {
		t.Errorf("greška vlastitih pravila: %v", err)
	}

	// bez Pretplata aplikacije čvor nema vlastitih pravila, ni kad ih
	// aplikacija ima u svojoj tablici, a svaka tuđa pravila znače samo
	// zajednički kanal, bez roka
	if _, err := pretplateNa(s).AddSubscription(ctxRub, ispitnepretplate.Subscription{Kind: "prijave", AreaID: 16}); err != nil {
		t.Fatal(err)
	}
	s.PostaviPretplate(nil)
	if w, err := s.CurrentWants(ctxRub); err != nil || w.Rules != nil {
		t.Errorf("bez Pretplata aplikacije granica nosi pravila: %+v %v", w, err)
	}
	for _, tudja := range []Wants{losa, {Rules: moja}} {
		if s.provjeriPravila(ctxRub, &tudja) != nil {
			t.Errorf("bez Pretplata aplikacije granica s pravilima %s je odbijena", tudja.Rules)
		}
		if prati := s.pratiKanal(ctxRub, tudja); !prati("") || prati("prijave/16/2026") {
			t.Errorf("bez Pretplata aplikacije pravila %s ne znače samo zajednički kanal", tudja.Rules)
		}
		if zeli := s.zeliSadrzajZa(ctxRub, tudja); !zeli("", "application/pdf") || zeli("prijave/16/2026", "application/pdf") {
			t.Errorf("bez Pretplata aplikacije sadržaj uz pravila %s", tudja.Rules)
		}
		if najkraci, rokZa := s.rokoviZa(ctxRub, tudja); najkraci != 0 || rokZa("prijave/16/2026") != 0 {
			t.Errorf("bez Pretplata aplikacije pravila %s imaju rok", tudja.Rules)
		}
	}
}
