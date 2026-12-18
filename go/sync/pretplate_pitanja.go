package sync

import (
	"bytes"
	"context"
	"encoding/json"
)

// Pitanja o pretplatama: ostatak paketa pita samo ovdje prati li čvor
// kanal, želi li sadržaj i koliko ga dugo drži. Razmjena zna samo omotnicu
// pretplata (Wants: prati li čvor sve); pravila su JSON koji tumači
// aplikacija kroz sučelje Pretplate.

// Wants su pretplate čvora kakve idu u granici: prati li sve i pravila
// aplikacije. Pravila razmjena ne čita, nego ih predaje Pretplatama; nil
// je bez pravila. Kad čvor prati sve, pravila se ne gledaju.
type Wants struct {
	All   bool            `json:"all"`
	Rules json.RawMessage `json:"rules,omitempty"`
}

// UnmarshalJSON čita omotnicu kao i prije: "rules":null je bez pravila,
// pa ponovno zapisana granica nema "rules"
func (w *Wants) UnmarshalJSON(b []byte) error {
	type omotnica Wants
	var o omotnica
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	if bytes.Equal(o.Rules, []byte("null")) {
		o.Rules = nil
	}
	*w = Wants(o)
	return nil
}

// Pretplate tumače pravila pretplate. Daje ih aplikacija (PostaviPretplate);
// razmjena pita samo za pravila u omotnici koja ne prati sve.
type Pretplate interface {
	// Pravila su vlastita pravila za granicu; nil kad ih nema
	Pravila(ctx context.Context) (json.RawMessage, error)
	// Prati javlja pokrivaju li pravila kanal. Greška znači neispravna
	// pravila, pa razmjena odbije granicu koja ih nosi.
	Prati(ctx context.Context, pravila json.RawMessage) (func(kanal string) bool, error)
	// ZeliSadrzaj javlja dohvaća li čvor s tim pravilima sadržaj te vrste
	// u kanalu
	ZeliSadrzaj(ctx context.Context, pravila json.RawMessage) (func(kanal, vrsta string) bool, error)
	// DrziDana daje rok držanja primljenog sadržaja za kanal i najkraći rok
	// među pravilima (0: bez roka)
	DrziDana(ctx context.Context, pravila json.RawMessage) (func(kanal string) int, int, error)
}

// PostaviPretplate daje razmjeni pravila pretplate aplikacije. Bez toga (i
// uz nil) čvor nema vlastitih pravila, a tuđa pravila znače samo
// zajednički kanal.
func (s *Service) PostaviPretplate(p Pretplate) {
	s.pretplate = p
	s.zaboraviOdbijene()
}

// PretplatePromijenjene javlja da su se pravila promijenila: razmjena tada
// zaboravi što je odbila od drugih, jer bi to sad možda primila
func (s *Service) PretplatePromijenjene() { s.zaboraviOdbijene() }

// pretplateCvora su Pretplate koje razmjena pita
func (s *Service) pretplateCvora() Pretplate {
	if s.pretplate == nil {
		return bezPretplata{}
	}
	return s.pretplate
}

// samoZajednicki je ograda kad se pravila ne daju pročitati: samo
// zajednički kanal
func samoZajednicki(kanal string) bool { return kanal == "" }

// wantsFunc pretvara tuđe (ili vlastite) pretplate u ogradu za Delta; nil
// znači sve, što vrijedi za čvor koji pretplate još ne šalje
func (s *Service) wantsFunc(ctx context.Context, w *Wants) func(string) bool {
	if w == nil || w.All {
		return nil
	}
	return s.pratiKanal(ctx, *w)
}

// pratiKanal javlja pokrivaju li pretplate w kanal; za razliku od
// wantsFunc nikad nije nil, pa ga zove tko pita za jedan kanal
func (s *Service) pratiKanal(ctx context.Context, w Wants) func(string) bool {
	if w.All {
		return func(string) bool { return true }
	}
	prati, err := s.pretplateCvora().Prati(ctx, w.Rules)
	if err != nil {
		return samoZajednicki
	}
	return prati
}

// provjeriPravila odbije tuđu granicu s pravilima koja Pretplate ne znaju
// pročitati
func (s *Service) provjeriPravila(ctx context.Context, w *Wants) error {
	if w == nil {
		return nil
	}
	_, err := s.pretplateCvora().Prati(ctx, w.Rules)
	return err
}

// zeliSadrzajZa javlja dohvaća li čvor s pretplatama w sadržaj te vrste
// u tom kanalu
func (s *Service) zeliSadrzajZa(ctx context.Context, w Wants) func(kanal, vrsta string) bool {
	if w.All {
		return func(string, string) bool { return true }
	}
	zeli, err := s.pretplateCvora().ZeliSadrzaj(ctx, w.Rules)
	if err != nil {
		return func(string, string) bool { return false }
	}
	return zeli
}

// rokoviZa daje najkraći rok držanja primljenog sadržaja među pravilima
// (0 kad nijedno pravilo nema roka ili čvor prati sve) i rok za pojedini
// kanal
func (s *Service) rokoviZa(ctx context.Context, w Wants) (int, func(kanal string) int) {
	bezRoka := func(string) int { return 0 }
	if w.All {
		return 0, bezRoka
	}
	rokZa, najkraci, err := s.pretplateCvora().DrziDana(ctx, w.Rules)
	if err != nil {
		return 0, bezRoka
	}
	return najkraci, rokZa
}

// bezPretplata vrijede dok aplikacija ne postavi svoje: vlastitih pravila
// nema, a tuđa pravila znače samo zajednički kanal, bez roka držanja
type bezPretplata struct{}

func (bezPretplata) Pravila(context.Context) (json.RawMessage, error) { return nil, nil }

func (bezPretplata) Prati(context.Context, json.RawMessage) (func(string) bool, error) {
	return samoZajednicki, nil
}

func (bezPretplata) ZeliSadrzaj(context.Context, json.RawMessage) (func(kanal, vrsta string) bool, error) {
	return func(kanal, _ string) bool { return samoZajednicki(kanal) }, nil
}

func (bezPretplata) DrziDana(context.Context, json.RawMessage) (func(string) int, int, error) {
	return func(string) int { return 0 }, 0, nil
}
