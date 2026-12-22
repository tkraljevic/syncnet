package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/blobs"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// probniKorak je korak razgovora bez ijedne riječi karte koji u razgovoru
// nikad ne počne
type probniKorak struct{}

func (*probniKorak) Zapocni(context.Context, VezaKoraka) TijekKoraka { return nil }
func (*probniKorak) Odbaci([]StavkaKoraka)                           {}

// probnaPrijava je ispravna prijava probnog koraka
func probnaPrijava() PrijavaKoraka {
	return PrijavaKoraka{Oznaka: "probni-korak/1", Vrsta: "probna-stavka", NajviseDodatnih: 3, Korak: &probniKorak{}}
}

// bezPrijave je čvor bez prijavljenog koraka. NewService ne prijavljuje
// nijedan korak, pa se tu samo provjeri da ga nema.
func bezPrijave(t *testing.T, id string) *Service {
	t.Helper()
	s := rubniCvor(t, id)
	if p := s.korak.Load(); p != nil {
		t.Fatalf("NewService je prijavio korak: %+v", p)
	}
	return s
}

// Ime protokola u oznaci koju prijavljuje aplikacija ne smeta: uz svako od pet
// imena protokola prijavi se i oznaka s imenom protokola kao prvim dijelom i
// dijelovi-karte/21, a ostale provjere vrijede i za oznaku karte
// dijelovi-karte/1, koja prolazi i uz probni korak, bez karte.
func TestPrijaviKorakImeProtokolaUTudjojOznaci(t *testing.T) {
	for _, ime := range []string{"karte", "dijelovi", "e", "1", "dijelovi-karte"} {
		for _, oznaka := range []string{ime + "-korak/1", "dijelovi-karte/21"} {
			s := bezPrijave(t, "cvor-a")
			s.PostaviProtokol(ime)
			p := probnaPrijava()
			p.Oznaka = oznaka
			if err := s.PrijaviKorak(p); err != nil {
				t.Errorf("%s, %s: %v", ime, oznaka, err)
			}
			if k := s.korak.Load(); k == nil || k.Oznaka != oznaka {
				t.Fatalf("%s, %s: prijavljeno %+v", ime, oznaka, k)
			}
		}
		s := bezPrijave(t, "cvor-a")
		s.PostaviProtokol(ime)
		// ostale provjere vrijede i za oznaku karte
		p := probnaPrijava()
		p.Oznaka, p.Vrsta = "dijelovi-karte/1", ""
		if err := s.PrijaviKorak(p); !errors.Is(err, ErrNeispravanKorak) {
			t.Errorf("%s: oznaka karte bez vrste: %v", ime, err)
		}
		// a ispravna prijava s oznakom karte prolazi i bez karte, uz probni
		// korak
		p = probnaPrijava()
		p.Oznaka = "dijelovi-karte/1"
		if err := s.PrijaviKorak(p); err != nil {
			t.Errorf("%s: probni korak s oznakom karte: %v", ime, err)
		}
		if k := s.korak.Load(); k == nil || k.Oznaka != p.Oznaka || k.Korak != p.Korak {
			t.Errorf("%s: prijavljeno %+v", ime, k)
		}
	}
}

// Neispravna prijava se odbije i ne ostavlja trag
func TestPrijaviKorakOdbija(t *testing.T) {
	s := bezPrijave(t, "cvor-a")
	s.PostaviProtokol("proba-n04")
	for _, k := range []struct {
		ime     string
		izmjena func(*PrijavaKoraka)
		greska  error
	}{
		{"bez broja", func(p *PrijavaKoraka) { p.Oznaka = "probni-korak" }, syncnet.ErrNeispravnaOznaka},
		{"nula", func(p *PrijavaKoraka) { p.Oznaka = "probni-korak/0" }, syncnet.ErrNeispravnaOznaka},
		{"velika slova", func(p *PrijavaKoraka) { p.Oznaka = "Probni/1" }, syncnet.ErrNeispravnaOznaka},
		{"prazna", func(p *PrijavaKoraka) { p.Oznaka = "" }, syncnet.ErrNeispravnaOznaka},
		{"razmjena", func(p *PrijavaKoraka) { p.Oznaka = "razmjena/2" }, ErrOznakaBiblioteke},
		{"granica odbijenih", func(p *PrijavaKoraka) { p.Oznaka = syncnet.OznakaGranicaOdbijenih }, ErrOznakaBiblioteke},
		{"rupe", func(p *PrijavaKoraka) { p.Oznaka = "rupe/2" }, ErrOznakaBiblioteke},
		{"potpis verzije", func(p *PrijavaKoraka) { p.Oznaka = syncnet.OznakaPotpisVerzije }, ErrOznakaBiblioteke},
		{"web", func(p *PrijavaKoraka) { p.Oznaka = syncnet.OznakaWeb }, ErrOznakaBiblioteke},
		{"sadrzaj", func(p *PrijavaKoraka) { p.Oznaka = "sadrzaj/1" }, ErrOznakaBiblioteke},
		{"bez vrste", func(p *PrijavaKoraka) { p.Vrsta = "" }, ErrNeispravanKorak},
		{"manje od nule", func(p *PrijavaKoraka) { p.NajviseDodatnih = -1 }, ErrNeispravanKorak},
		{"bez koraka", func(p *PrijavaKoraka) { p.Korak = nil }, ErrNeispravanKorak},
	} {
		p := probnaPrijava()
		k.izmjena(&p)
		if err := s.PrijaviKorak(p); !errors.Is(err, k.greska) {
			t.Errorf("%s: %v", k.ime, err)
		}
		if s.korak.Load() != nil {
			t.Fatalf("%s: prijava je ostala", k.ime)
		}
	}
	p := probnaPrijava()
	p.Oznaka = "proba-n04-korak/1"
	if err := s.PrijaviKorak(p); err != nil {
		t.Errorf("uz ime protokola u oznaci: %v", err)
	}
	if err := bezPrijave(t, "laptop-a").PrijaviKorak(PrijavaKoraka{Oznaka: "gocop-korak/1", Vrsta: "x", Korak: &probniKorak{}}); err != nil {
		t.Errorf("uz zadano ime protokola: %v", err)
	}
}

// Ime protokola u oznaci, kao cijeli dio imena ili unutar njega, ne odbija
// prijavu; prazno ime protokola je čvor bez PostaviProtokol, uz zadano ime
// gocop.
func TestPrijaviKorakImeProtokolaKaoDio(t *testing.T) {
	for _, k := range []struct{ protokol, oznaka string }{
		{"karte", "probni-korak/1"},
		{"karte", "kartesko-korak/1"},
		{"karte", "karte/1"},
		{"karte", "x-karte/1"},
		{"karte", "karte-x/1"},
		{"karte", "x-karte-y/1"},
		{"1", "x/1"},
		{"1", "x-1/1"},
		{"proba-n04", "proba-korak/1"},
		{"proba-n04", "x-proba-n04/1"},
		{"gocop-proba", "gocop-korak/1"},
		{"gocop", "gocop-korak/1"},
		{"", "gocop-korak/1"},
		{"", "probni-korak/1"},
	} {
		s := bezPrijave(t, "cvor-a")
		if k.protokol != "" {
			s.PostaviProtokol(k.protokol)
		}
		p := probnaPrijava()
		p.Oznaka = k.oznaka
		if err := s.PrijaviKorak(p); err != nil {
			t.Errorf("protokol %q, oznaka %s: %v", k.protokol, k.oznaka, err)
		}
		if prijavljeno := s.korak.Load(); prijavljeno == nil || prijavljeno.Oznaka != k.oznaka {
			t.Errorf("protokol %q, oznaka %s: prijavljeno %+v", k.protokol, k.oznaka, prijavljeno)
		}
	}
}

// Popis imena biblioteke ne zaostaje za NaseMogucnosti: ima svako ime iz nje i
// uz to web i sadrzaj.
func TestImenaBibliotekeUzNaseMogucnosti(t *testing.T) {
	treba := []string{syncnet.ImeWeb, "sadrzaj"}
	for _, o := range syncnet.NaseMogucnosti() {
		ime, _, err := syncnet.ProvjeriOznaku(o)
		if err != nil {
			t.Fatal(err)
		}
		treba = append(treba, ime)
	}
	got := slices.Clone(imenaBiblioteke)
	slices.Sort(got)
	slices.Sort(treba)
	if !slices.Equal(got, treba) {
		t.Errorf("imenaBiblioteke: %v, treba %v", got, treba)
	}
}

// Prijavljena oznaka ide u granicu poredana, bez ponavljanja, a uz WEB sync
// i web/1; bez prijave popis je onaj biblioteke
func TestPrijaviKorakMogucnosti(t *testing.T) {
	s := bezPrijave(t, "cvor-a")
	if got := s.mojeMogucnosti(); !slices.Equal(got, syncnet.NaseMogucnosti()) {
		t.Errorf("bez prijave: %v", got)
	}
	if s.vrstaKoraka() != "" {
		t.Errorf("vrsta bez prijave: %q", s.vrstaKoraka())
	}
	if err := s.PrijaviKorak(probnaPrijava()); err != nil {
		t.Fatal(err)
	}
	ocekivano := append(syncnet.NaseMogucnosti(), "probni-korak/1")
	slices.Sort(ocekivano)
	if got := s.mojeMogucnosti(); !slices.Equal(got, ocekivano) {
		t.Errorf("uz prijavu: %v", got)
	}
	if got := s.mojeZnanje(ctxRub).Mogucnosti; !slices.Equal(got, ocekivano) {
		t.Errorf("u granici: %v", got)
	}
	s.web.Store(&webSyncServisa{ctx: ctxRub, ukljucen: true})
	uzWeb := append(slices.Clone(ocekivano), syncnet.OznakaWeb)
	slices.Sort(uzWeb)
	if got := s.mojeMogucnosti(); !slices.Equal(got, uzWeb) {
		t.Errorf("uz WEB sync: %v", got)
	}
	if got := s.prednost(); !slices.Equal(got, append(syncnet.NaseMogucnosti(), "probni-korak/1")) {
		t.Errorf("prednost: %v", got)
	}
}

// Prijavljena oznaka druge strane nije nepoznata i ne ispada iz ograde od
// 32 oznake, ni u ishodu razmjene ni u spremljenom znanju
func TestPrijaviKorakZnanjeDrugeStrane(t *testing.T) {
	s := bezPrijave(t, "cvor-a")
	if err := s.PrijaviKorak(probnaPrijava()); err != nil {
		t.Fatal(err)
	}
	mnogo := []string{"probni-korak/1"}
	for i := range 40 {
		mnogo = append(mnogo, fmt.Sprintf("a%02d/1", i))
	}
	o := ishodRazmjene(0, 0, frontierMsg{Program: "x", Znanje: syncnet.Znanje{Mogucnosti: mnogo}}, s.prednost(), s.poznateUloge(), 0, nil)
	if !slices.Contains(o.znanje.Mogucnosti, "probni-korak/1") || len(o.znanje.Mogucnosti) != 32 {
		t.Errorf("u ishodu: %v", o.znanje.Mogucnosti)
	}
	if err := s.SavePeer(ctxRub, Peer{NodeID: "ured-b", PublicKey: javniKljuc(t)}); err != nil {
		t.Fatal(err)
	}
	s.zapamtiZnanje(ctxRub, "ured-b", o)
	st, err := s.syncStates(ctxRub)
	if err != nil || !slices.Contains(st["ured-b"].Mogucnosti, "probni-korak/1") {
		t.Errorf("spremljeno: %+v %v", st["ured-b"], err)
	}

	// i neočišćeno znanje spremi se uz prijavljenu oznaku
	s.zapamtiZnanje(ctxRub, "ured-b", syncOutcome{program: "x", znanje: syncnet.Znanje{Mogucnosti: mnogo}})
	st, err = s.syncStates(ctxRub)
	if m := st["ured-b"].Mogucnosti; err != nil || len(m) != 32 || !slices.Contains(m, "probni-korak/1") {
		t.Errorf("spremljeno neočišćeno: %v %v", m, err)
	}

	p := &Peer{NodeID: "ured-b"}
	s.zabiljeziIshod(ctxRub, p, syncOutcome{program: "x", znanje: syncnet.Znanje{Mogucnosti: []string{syncnet.OznakaRazmjena, "probni-korak/1", "stranice/2"}}})
	zapis, err := s.Odbijeno(ctxRub, 10)
	if err != nil || len(zapis) != 1 || zapis[0].Razlog != RazlogOznaka+" stranice/2" {
		t.Errorf("nepoznate oznake: %+v %v", zapis, err)
	}
}

// Od primljenoga se odvajaju samo stavke prijavljene vrste; bez prijave
// nijedna, ni stavka bez vrste
func TestPrijaviKorakRazdvajaPoVrsti(t *testing.T) {
	stavke := []stavkaSadrzaja{{Otisak: "a", Vrsta: "probna-stavka"}, {Otisak: "b", Vrsta: "karta-dio"}, {Otisak: "c", Vrsta: "application/pdf"}, {Otisak: "d"}}
	koraka, ostalo := razdvojiPrimljeno(stavke, "probna-stavka")
	if len(koraka) != 1 || koraka[0].Otisak != "a" || len(ostalo) != 3 {
		t.Errorf("uz probnu vrstu: %v, %v", koraka, ostalo)
	}
	koraka, ostalo = razdvojiPrimljeno(stavke, "")
	if len(koraka) != 0 || len(ostalo) != 4 {
		t.Errorf("bez prijave: %v, %v", koraka, ostalo)
	}
	s := bezPrijave(t, "cvor-a")
	if err := s.PrijaviKorak(probnaPrijava()); err != nil {
		t.Fatal(err)
	}
	if s.vrstaKoraka() != "probna-stavka" {
		t.Errorf("vrsta: %q", s.vrstaKoraka())
	}
}

// U razgovoru se primljena stavka prijavljene vrste odvoji od sadržaja i
// ne ide u spremište, i kad joj je otisak otisak PDF-a koji čvor traži.
// Za obje uloge. Oznake čvora ostaju one iz ostalih testova tijeka.
func TestPrijaviKorakRazgovorOdvajaPoVrsti(t *testing.T) {
	a, b := cistiPar(t)
	b.korak.Store(nil)
	if err := b.PrijaviKorak(probnaPrijava()); err != nil {
		t.Fatal(err)
	}
	b.mogucnosti = syncnet.NaseMogucnosti
	var sp *blobs.Spremiste
	probna := salje(kindSadrzaj, sadrzajMsg{Stavke: []stavkaSadrzaja{
		{Otisak: otisakTudji, Vrsta: "probna-stavka", Bajtova: len(pdfTudji), Podaci: []byte(pdfTudji)},
	}})
	delta := salje(kindDelta, deltaMsg{Versions: []ledger.Version{dolaznaD1}})
	ishod := append(nakonDelte("nil"), "spremište ima tuđi=false, traži tuđi=true, zatražen=true")
	pripremi := func() { sp = sSadrzajem(t, b) }
	provjeriSlucajeve(t, a, b, true, []slucaj{{ime: "probna stavka", pripremi: pripremi, nakon: stanjeSadrzaja(&sp), ishod: ishod, potezi: []potez{
		cita(granicaV1), salje(kindFrontier, granicaDrugog),
		cita(deltaV1), delta,
		cita(zeljeCvora), salje(kindZelje, zeljeMsg{}),
		cita(sadrzajPrazan), probna,
		cita(krajCvora(1)), salje(kindDone, doneMsg{Applied: 1}),
		cita(krajVeze),
	}}})
	provjeriSlucajeve(t, a, b, false, []slucaj{{ime: "probna stavka", pripremi: pripremi, nakon: stanjeSadrzaja(&sp), ishod: ishod, potezi: []potez{
		salje(kindFrontier, granicaDrugog), cita(granicaV1),
		delta, cita(deltaV1),
		salje(kindZelje, zeljeMsg{}), cita(zeljeCvora),
		probna, cita(sadrzajPrazan),
		salje(kindDone, doneMsg{Applied: 1}), cita(krajCvora(1)),
		cita(krajVeze),
	}}})
}
