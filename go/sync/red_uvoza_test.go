package sync

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Uvoz piše u serijama od 2000 zapisa, redom nastanka. Kad stane iza prve
// serije, ono što nije upisano mora biti iznad granice knjige: tada ga donese
// sljedeća razmjena, bez ponovnog uvoza i bez zapisa rupa.

// punaSerija je broj zapisa jedne serije uvoza
const punaSerija = 2000

// kvarNakonPrveSerije je način na koji uvoz stane iza prve serije
type kvarNakonPrveSerije struct {
	ime string
	// pokvari pripremi kvar i vrati što ga uklanja; zadnji je zapis druge serije
	pokvari func(t *testing.T, b *Service, zadnji string) (popravi func())
}

var kvaroviNakonPrveSerije = []kvarNakonPrveSerije{
	{"članstva se ne daju pročitati", func(t *testing.T, b *Service, _ string) func() {
		vrati := func() {}
		iza(b, func() { vrati = clanstvaNecitljiva(t, b) })
		return func() { vrati() }
	}},
	{"upis padne", func(t *testing.T, b *Service, zadnji string) func() {
		kvarUpisa(t, b, "INSERT", "record_versions", "NEW.entity_id = '"+zadnji+"'")
		okidac := fmt.Sprintf("kvar_%d", brojKvarova)
		return func() {
			if _, err := b.db.Exec("DROP TRIGGER " + okidac); err != nil {
				t.Fatal(err)
			}
		}
	}},
	{"program se ugasi", func(_ *testing.T, b *Service, _ string) func() {
		iza(b, runtime.Goexit)
		return func() {}
	}},
}

// iza jednom pozove f kad primljeno prvi put ode na površinu
func iza(b *Service, f func()) {
	prije, bilo := b.onApplied, false
	b.OnApplied(func(ctx context.Context, v []ledger.Version) error {
		var err error
		if prije != nil {
			err = prije(ctx, v)
		}
		if !bilo {
			bilo = true
			f()
		}
		return err
	})
}

// prekiniUvoz: b uvozi od a, a uvoz stane iza prve serije
func prekiniUvoz(t *testing.T, put putUvoza, k kvarNakonPrveSerije, b, a *Service, zadnji string) {
	t.Helper()
	prije := b.onApplied
	popravi := k.pokvari(t, b, zadnji)
	mapa := t.TempDir()
	dovrsen := false
	gotovo := make(chan struct{})
	go func() { // u svojoj gorutini, da je gašenje programa može prekinuti
		defer close(gotovo)
		_, err := put.uvezi(b, a, "", mapa)
		dovrsen = err == nil
	}()
	<-gotovo
	b.OnApplied(prije)
	popravi()
	if dovrsen {
		t.Fatal("uvoz je trebao stati iza prve serije")
	}
}

// uKnjiguIzvora upiše verzije u knjigu čvora od kojeg se uvozi, bez provjere
func uKnjiguIzvora(t *testing.T, s *Service, vv []ledger.Version) {
	t.Helper()
	if n, err := s.rec.Apply(ctxRub, vv); err != nil || n != len(vv) {
		t.Fatalf("knjiga izvora: %d od %d, %v", n, len(vv), err)
	}
}

// nemaIIspod su verzije vv kojih u knjizi čvora s nema i koliko ih je od toga
// ispod granice knjige, gdje ih razmjena više ne bi poslala
func nemaIIspod(t *testing.T, s *Service, vv []ledger.Version) (nema, ispod int) {
	t.Helper()
	g, err := s.rec.Frontier(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vv {
		if procitaniRedak(t, s, v.VersionID) != nil {
			continue
		}
		nema++
		if v.VersionID <= g[ledger.FrontierKey(v.NodeID, v.Channel)] {
			ispod++
		}
	}
	return nema, ispod
}

func TestPrekinutUvozDovrsiRazmjena(t *testing.T) {
	for _, put := range putoviUvoza {
		for _, k := range kvaroviNakonPrveSerije {
			t.Run(put.ime+", "+k.ime, func(t *testing.T) {
				a := rubnaMreza(t, "ured-a")
				b := primateljOd(t, a)
				var vv []ledger.Version
				for i := range punaSerija + 3 {
					vv = append(vv, potpisanaU(t, a.node.key, a.node.ID, "", fmt.Sprintf("z-%d", i)))
				}
				uKnjiguIzvora(t, a, vv)
				primiIzravno(t, a, rubniCvor(t, "novi-clan")) // članstvo novije od svih zapisa

				prekiniUvoz(t, put, k, b, a, vv[len(vv)-1].EntityID)
				if nema, ispod := nemaIIspod(t, b, vv); nema == 0 || nema == len(vv) || ispod != 0 {
					t.Errorf("nakon prekida nema %d zapisa, ispod granice %d", nema, ispod)
				}
				if r := rupeCvora(t, b); len(r) != 0 {
					t.Errorf("zapisane rupe: %+v", r)
				}
				razgovaraj(t, b, a)
				if nema, _ := nemaIIspod(t, b, vv); nema != 0 {
					t.Errorf("ni razmjena nije donijela %d zapisa", nema)
				}
			})
		}
	}
}

// opozvanAutor je računalo koje potpisuje zapise, a u datoteci mu stižu
// članstvo i opoziv
type opozvanAutor struct {
	ime string
	// zapisi slaže redoslijed: autorove zapise z, primanje u mrežu, opoziv i
	// ispunu do pune serije
	redom func(z func(string), primi, opozovi, ispuna func())
}

// Zapis opozvanog računala uvozi se kao i prije: ključ je uz ime vezan
// članstvom koje je ikad vrijedilo, pa zapis ulazi u knjigu, a računalo nije
// član. Tako je i kad su članstvo ili opoziv u kasnijoj seriji od zapisa.
func TestUvozZapisaOpozvanogRacunala(t *testing.T) {
	for _, o := range []opozvanAutor{
		{"sve u jednoj seriji", func(z func(string), primi, opozovi, _ func()) { primi(); z("prije"); opozovi(); z("poslije") }},
		{"opoziv u drugoj seriji", func(z func(string), primi, opozovi, ispuna func()) {
			primi()
			z("prije")
			ispuna()
			opozovi()
			z("poslije")
		}},
		{"članstvo i opoziv u drugoj seriji", func(z func(string), primi, opozovi, ispuna func()) {
			z("prije")
			ispuna()
			primi()
			opozovi()
			z("poslije")
		}},
	} {
		for _, put := range putoviUvoza {
			t.Run(o.ime+", "+put.ime, func(t *testing.T) {
				a := rubnaMreza(t, "ured-a")
				b := primateljOd(t, a)
				x, stranac := rubniCvor(t, "opozvani"), rubniCvor(t, "stranac")
				var vv []ledger.Version
				zapis := func(s *Service, id string) {
					vv = append(vv, potpisanaU(t, s.node.key, s.node.ID, "", id))
				}
				o.redom(func(id string) { zapis(x, id) }, func() { primiIzravno(t, a, x) }, func() {
					if _, err := a.RevokeMembership(ctxRub, x.node.ID); err != nil {
						t.Fatal(err)
					}
				}, func() {
					for i := range punaSerija {
						zapis(a, fmt.Sprintf("z-%d", i))
					}
				})
				zapis(stranac, "bez-clanstva")
				tudji := vv[len(vv)-1]
				uKnjiguIzvora(t, a, vv)

				if _, err := put.uvezi(b, a, "", t.TempDir()); err != nil {
					t.Fatal(err)
				}
				if nema, _ := nemaIIspod(t, b, vv[:len(vv)-1]); nema != 0 {
					t.Errorf("nije upisano %d zapisa", nema)
				}
				if procitaniRedak(t, b, tudji.VersionID) != nil {
					t.Error("upisan je zapis računala koje nikad nije bilo član")
				}
				if pusta(t, b, x) {
					t.Error("opozvano računalo je član")
				}
				r := rupeCvora(t, b)
				delete(r, ledger.FrontierKey(stranac.node.ID, "")) // njegov zapis čeka
				if len(r) != 0 {
					t.Errorf("zapisane rupe: %+v", r)
				}
			})
		}
	}
}

// Kad se prije prve serije ne da pročitati koja su članstva već u knjizi,
// uvoz ne upiše ništa
func TestUvozStaneKadSeClanstvaNeDajuUsporediti(t *testing.T) {
	a := rubnaMreza(t, "ured-a")
	b := primateljOd(t, a)
	m := potpisanaProbe(t, a.node.key, a.node.ID, EntityMemberships, "x", `{}`)
	ctx, otkazi := context.WithCancel(ctxRub)
	otkazi()
	prije := tragoviUvoza(t, b)
	if n, err := b.uveziSRupama(ctx, []ledger.Version{m}, promjenaRupa{}); n != 0 || !errors.Is(err, errPodaciMreze) {
		t.Fatalf("uvoz: %d %v", n, err)
	}
	if poslije := tragoviUvoza(t, b); fmt.Sprint(prije) != fmt.Sprint(poslije) {
		t.Errorf("tragovi %v, prije %v", poslije, prije)
	}
}
