package sync

// Upisi koje drugo računalo neće zatražiti jer od ovog već ima zapis s
// kasnijim vremenom (upisi_ispod_granice.go): ploča to kaže dok traje, a
// pravilo razmjene ostaje isto.

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// upisSaSatom je zapis koji računalo upiše kad mu je sat za pomak od
// pravoga
func upisSaSatom(t *testing.T, s *Service, zapis string, pomak time.Duration) string {
	t.Helper()
	kad := time.Now().Add(pomak)
	v := potpisanaProbe(t, nil, s.node.ID, entitetProbe, zapis, `{"broj":1}`)
	v.VersionID, v.CreatedAt = oznakaZaVrijeme(t, kad), kad.UTC()
	if _, err := s.rec.Apply(ctxRub, []ledger.Version{v}); err != nil {
		t.Fatal(err)
	}
	return v.VersionID
}

// Računalo čiji sat kasni dva sata upiše zapis, a druga dva od njega već
// imaju kasniji: zapis im ne stigne, ni izravno ni preko trećeg računala.
// Ploča to javi na računalu čiji zapisi ne stižu, tko god da je nazvao, i
// prestane čim sat bude točan. Zapis koji se tada ponovno spremi stigne
// svima.
func TestUpisiKojiNeStizuSeJave(t *testing.T) {
	for _, obrnuto := range []bool{false, true} {
		t.Run(fmt.Sprintf("obrnuto %v", obrnuto), func(t *testing.T) {
			a := rubnaMreza(t, "cvor-a")
			b, c := rubniCvor(t, "cvor-b"), rubniCvor(t, "laptop-c")
			mb, mc := primiIzravno(t, a, b), primiIzravno(t, a, c)
			mrezaNaPetlji(t, []*Service{a, b, c}, clanstvoKod(t, a, a.node.ID), mb, mc)
			svi := func() {
				t.Helper()
				for _, par := range [][2]*Service{{a, b}, {a, c}, {b, c}} {
					if obrnuto {
						par[0], par[1] = par[1], par[0]
					}
					moraRazmijeniti(t, par[0], par[1])
				}
			}
			imaju := func(oznaka string, ocekivano bool) {
				t.Helper()
				for _, s := range []*Service{b, c} {
					if ima := procitaniRedak(t, s, oznaka) != nil; ima != ocekivano {
						t.Errorf("%s ima zapis: %v", s.node.ID, ima)
					}
				}
			}
			zadnji := upisSaSatom(t, a, "z-1", 0)
			svi()
			imaju(zadnji, true)
			saljeUpozorenje(t, a, UpozorenjeUpisiNeStizu)

			dnevnik := brojiDnevnik(t, "ono neće zatražiti")
			a.satGranice = func() time.Time { return time.Now().Add(-2 * time.Hour) }
			kasni := upisSaSatom(t, a, "z-2", -2*time.Hour)
			svi()
			svi()
			imaju(kasni, false)
			cekajDa(t, "upozorenje", func() bool {
				u := upozorenjeVrste(t, a, UpozorenjeUpisiNeStizu)
				return u != nil && u.Broj == 2
			})
			saljeUpozorenje(t, a, UpozorenjeUpisiNeStizu, b.node.ID, c.node.ID)
			if u := upozorenjeVrste(t, a, UpozorenjeUpisiNeStizu); u.Do.Before(vrijemeOd(t, zadnji)) {
				t.Errorf("vrijeme %v je prije zadnjeg zapisa koji drugi imaju", u.Do)
			}
			for _, s := range []*Service{b, c} {
				saljeUpozorenje(t, s, UpozorenjeUpisiNeStizu)
			}
			if n, _ := dnevnik.broj(); n != 2 { // jednom po računalu
				t.Errorf("u dnevniku %d puta", n)
			}

			a.satGranice = nil
			saljeUpozorenje(t, a, UpozorenjeUpisiNeStizu)
			ponovno, err := a.rec.Record(ctxRub, a.db, entitetProbe, "z-2", map[string]int{"broj": 1})
			if err != nil {
				t.Fatal(err)
			}
			svi()
			imaju(ponovno, true)
			imaju(kasni, false)
			saljeUpozorenje(t, a, UpozorenjeUpisiNeStizu)
		})
	}
}

func vrijemeOd(t *testing.T, oznaka string) time.Time {
	t.Helper()
	v, ok := ledger.VrijemeOznake(oznaka)
	if !ok {
		t.Fatalf("oznaka %q nije ispravna", oznaka)
	}
	return v
}

// Dok je razlika do deset minuta, novi zapis dobije oznaku iza prethodnog i
// stigne, pa nema ni upozorenja
func TestMaliPomakSataNijeUpozorenje(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	b := rubniCvor(t, "cvor-b")
	mb := primiIzravno(t, a, b)
	mrezaNaPetlji(t, []*Service{a, b}, clanstvoKod(t, a, a.node.ID), mb)
	prije := upisSaSatom(t, a, "z-1", 4*time.Minute)
	moraRazmijeniti(t, a, b)
	nov, err := a.rec.Record(ctxRub, a.db, entitetProbe, "z-2", map[string]int{"broj": 2})
	if err != nil {
		t.Fatal(err)
	}
	moraRazmijeniti(t, a, b)
	if procitaniRedak(t, b, prije) == nil || procitaniRedak(t, b, nov) == nil {
		t.Error("zapis nije stigao")
	}
	saljeUpozorenje(t, a, UpozorenjeUpisiNeStizu)
}

// Iz granice se gledaju svi kanali ovog računala, a tuđi zapisi i oznake
// koje nisu ispravne ne
func TestDokleDrugiImaNaseZapise(t *testing.T) {
	sada := time.Now().Truncate(time.Millisecond)
	o := func(d time.Duration) string { return oznakaZaVrijeme(t, sada.Add(d)) }
	for ime, sl := range map[string]struct {
		granica map[string]string
		do      time.Duration
		ima     bool
	}{
		"prazna":          {nil, 0, false},
		"bez nas":         {map[string]string{"cvor-b": o(time.Hour), "cvor-ab|listovi/15/2027": o(time.Hour)}, 0, false},
		"neispravna":      {map[string]string{"cvor-a": "zzz"}, 0, false},
		"zajednički":      {map[string]string{"cvor-a": o(time.Hour), "cvor-b": o(2 * time.Hour)}, time.Hour, true},
		"najdalji od dva": {map[string]string{"cvor-a": o(-time.Hour), "cvor-a|mjerenja/15/2027": o(3 * time.Hour), "cvor-a|listovi/15/2027": o(time.Hour)}, 3 * time.Hour, true},
	} {
		got := zadnjaOd("cvor-a", sl.granica)
		if got.IsZero() == sl.ima || sl.ima && !got.Equal(sada.Add(sl.do)) {
			t.Errorf("%s: %v", ime, got)
		}
	}
}

// Jedno upozorenje za sva računala: najviše pet imena, ukupan broj i
// najkasnije vrijeme. Računalo koje više nije na popisu se ne spominje, a
// razgovor koji je pao prije granice ništa ne mijenja.
func TestUpisiNeStizuNaViseRacunala(t *testing.T) {
	s := &Service{}
	st := &Status{}
	sada := ledger.Sada()
	for i := range 7 {
		id := fmt.Sprintf("laptop-%d", i)
		st.Peers = append(st.Peers, PeerStatus{Peer: Peer{NodeID: id}})
		s.zapamtiSat(id, syncOutcome{naseDo: sada.Add(time.Duration(i+1) * time.Hour)})
	}
	s.zapamtiSat("zaboravljen", syncOutcome{naseDo: sada.Add(99 * time.Hour)})
	s.zapamtiSat("laptop-6", syncOutcome{err: errors.New("veza")})
	u := s.upozorenjeNasihIspred(st, sada)
	if len(u) != 1 || u[0].Broj != 7 || len(u[0].Imena) != najviseImena || !u[0].Do.Equal(sada.Add(7*time.Hour)) {
		t.Errorf("upozorenje %+v", u)
	}
	s.zapamtiSat("laptop-6", syncOutcome{naseDo: sada})
	if u := s.upozorenjeNasihIspred(st, sada); len(u) != 1 || u[0].Broj != 6 || !u[0].Do.Equal(sada.Add(6*time.Hour)) {
		t.Errorf("nakon razgovora s laptop-6: %+v", u)
	}
}
