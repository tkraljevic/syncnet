package sync

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
)

// Ishod razmjene koja je krenula sama ide u zapis koji je postavila
// aplikacija; bez njega u zadani redak dnevnika, s brojevima i greškom
func TestZapisIshodaRazmjene(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	ishodi := map[string]IshodRazmjene{"ured-b": {Primljeno: 3, Krugova: 1}}

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	s.zapisiIshode(PovodKrug, map[string]IshodRazmjene{"los-kljuc": {Greska: errors.New("veza odbijena")}})
	if got := buf.String(); !strings.Contains(got, "razmjena s los-kljuc (povod 0): primljeno=0 poslano=0 razgovora=0 greska=veza odbijena") {
		t.Errorf("zadani zapis: %q", got)
	}

	type zapis struct {
		povod PovodRazmjene
		cvor  string
		ishod IshodRazmjene
	}
	var zapisano []zapis
	s.PostaviZapisIshoda(func(p PovodRazmjene, c string, i IshodRazmjene) { zapisano = append(zapisano, zapis{p, c, i}) })
	s.zapisiIshode(PovodUparivanje, ishodi)
	if len(zapisano) != 1 || zapisano[0] != (zapis{PovodUparivanje, "ured-b", ishodi["ured-b"]}) {
		t.Errorf("zapis aplikacije: %+v", zapisano)
	}

	buf.Reset()
	s.PostaviZapisIshoda(nil)
	s.zapisiIshode(PovodPriprema, ishodi)
	if len(zapisano) != 1 || !strings.Contains(buf.String(), "razmjena s ured-b (povod 2): primljeno=3") {
		t.Errorf("nakon vraćanja zadanog: %+v %q", zapisano, buf.String())
	}
}

// zapisIshodaTest je jedan ishod koji je razmjena zapisala
type zapisIshodaTest struct {
	povod PovodRazmjene
	cvor  string
	ishod IshodRazmjene
}

// zapisnikIshoda pamti ishode razmjena koje su krenule same; stiglo se
// zatvori kod prvog zapisa koji zadovolji uvjet
type zapisnikIshoda struct {
	mu     sync.Mutex
	zapisi []zapisIshodaTest
	uvjet  func(zapisIshodaTest) bool
	stiglo chan struct{}
}

// biljeziIshode postavlja zapisnik ishoda na servise
func biljeziIshode(uvjet func(zapisIshodaTest) bool, servisi ...*Service) *zapisnikIshoda {
	z := &zapisnikIshoda{uvjet: uvjet, stiglo: make(chan struct{})}
	for _, s := range servisi {
		s.PostaviZapisIshoda(z.zapisi1)
	}
	return z
}

func (z *zapisnikIshoda) zapisi1(p PovodRazmjene, c string, i IshodRazmjene) {
	z.mu.Lock()
	defer z.mu.Unlock()
	zap := zapisIshodaTest{p, c, i}
	z.zapisi = append(z.zapisi, zap)
	if z.uvjet != nil && z.uvjet(zap) {
		z.uvjet = nil
		close(z.stiglo)
	}
}

// povodom su zapisani ishodi s tim povodom
func (z *zapisnikIshoda) povodom(p PovodRazmjene) []zapisIshodaTest {
	z.mu.Lock()
	defer z.mu.Unlock()
	var out []zapisIshodaTest
	for _, x := range z.zapisi {
		if x.povod == p {
			out = append(out, x)
		}
	}
	return out
}
