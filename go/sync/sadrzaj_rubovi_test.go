package sync

// Sadržaj na jednom čvoru, bez mreže: otpuštanje primljenog sadržaja kad mu
// istekne rok, što se šalje drugom čvoru na njegove želje, što se od
// primljenog upiše i opis za dnevnik razmjene.

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go/blobs"
	"github.com/tkraljevic/syncnet/go/internal/ispitnepretplate"

	_ "modernc.org/sqlite"
)

// spremisteNaDisku otvara spremište u datoteci i vezu na istu datoteku,
// kojom test pomiče vrijeme primitka
func spremisteNaDisku(t *testing.T) (*blobs.Spremiste, *sql.DB) {
	t.Helper()
	put := filepath.Join(t.TempDir(), "sadrzaj.db")
	sp, err := blobs.Otvori(put)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Zatvori() })
	veza, err := sql.Open("sqlite", put+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { veza.Close() })
	return sp, veza
}

// primljenPrije upiše sadržaj kao da je stigao s drugog čvora prije zadanog
// broja dana
func primljenPrije(t *testing.T, sp *blobs.Spremiste, veza *sql.DB, izvor, kanal, tekst string, dana int) string {
	t.Helper()
	b := []byte("%PDF-1.4 " + tekst)
	o, err := sp.Upisi(ctxRub, "application/pdf", b, izvor, blobs.Veza{Entitet: "prijave", EntitetID: tekst, Uloga: "izvornik", Kanal: kanal})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := veza.Exec(`UPDATE sadrzaj SET primljeno = ? WHERE otisak = ?`, time.Now().UTC().AddDate(0, 0, -dana), o); err != nil {
		t.Fatal(err)
	}
	return o
}

// Primljeni sadržaj kojem je po pretplati istekao rok miče se s računala;
// sadržaj u roku, sadržaj kanala bez roka i vlastiti sadržaj ostaju.
func TestOtpustanjeStarogSadrzaja(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	if n, b, err := s.OtpustiStare(ctxRub); n != 0 || b != 0 || err != nil {
		t.Errorf("bez spremišta: %d %d %v", n, b, err)
	}
	sp, veza := spremisteNaDisku(t)
	s.SetSpremiste(sp)
	star := primljenPrije(t, sp, veza, "cvor:ured", "prijave/16/2026", "stara prijava BP 16", 100)
	nov := primljenPrije(t, sp, veza, "cvor:ured", "prijave/16/2026", "nova prijava BP 16", 1)
	trajan := primljenPrije(t, sp, veza, "cvor:ured", "prijave/3/2026", "stara prijava BP 3", 100)
	duzi := primljenPrije(t, sp, veza, "cvor:ured", "prijave/17/2026", "prijava BP 17 s duljim rokom", 50)
	vlastit := primljenPrije(t, sp, veza, "ovdje", "prijave/16/2026", "vlastita prijava", 100)

	// bez pravila s rokom ništa se ne otpušta
	if _, err := pretplateNa(s).AddSubscription(ctxRub, ispitnepretplate.Subscription{Kind: "prijave", AreaID: 3}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := s.OtpustiStare(ctxRub); n != 0 || err != nil {
		t.Errorf("bez roka: %d %v", n, err)
	}
	for _, r := range []ispitnepretplate.Subscription{{Kind: "prijave", AreaID: 16, DrziDana: 30}, {Kind: "prijave", AreaID: 17, DrziDana: 90}} {
		if _, err := pretplateNa(s).AddSubscription(ctxRub, r); err != nil {
			t.Fatal(err)
		}
	}
	n, bajtova, err := s.OtpustiStare(ctxRub)
	if err != nil || n != 1 || bajtova != int64(len("%PDF-1.4 stara prijava BP 16")) {
		t.Fatalf("otpušteno %d (%d B), %v", n, bajtova, err)
	}
	if sp.Ima(ctxRub, star) || !sp.Ima(ctxRub, nov) || !sp.Ima(ctxRub, trajan) || !sp.Ima(ctxRub, vlastit) || !sp.Ima(ctxRub, duzi) {
		t.Errorf("nakon otpuštanja: stari %v, novi %v, bez roka %v, vlastiti %v, s duljim rokom %v",
			sp.Ima(ctxRub, star), sp.Ima(ctxRub, nov), sp.Ima(ctxRub, trajan), sp.Ima(ctxRub, vlastit), sp.Ima(ctxRub, duzi))
	}

	// uredski čvor drži sve
	s.SetWantsAll(true)
	primljenPrije(t, sp, veza, "cvor:ured", "prijave/16/2026", "još jedna stara", 100)
	if n, _, err := s.OtpustiStare(ctxRub); n != 0 || err != nil {
		t.Errorf("uredski čvor otpušta: %d %v", n, err)
	}
	s.SetWantsAll(false)

	if err := sp.Zatvori(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.OtpustiStare(ctxRub); err == nil {
		t.Error("otpuštanje iz zatvorenog spremišta bez greške")
	}
	pokvariTablicu(t, s, "subscriptions")
	if _, _, err := s.OtpustiStare(ctxRub); err == nil {
		t.Error("otpuštanje bez čitljivih pretplata bez greške")
	}
}

// Rok držanja otpušta i primljene pakete arhive, kao ostali sadržaj: paket je
// tada već ugrađen u arhivu, koja ostaje. Uz pravilo „sve vrste” za sva
// područja s godinom početka rok vrijedi i za pakete bez područja, a razina
// „Samo kazalo” ga ne mijenja.
func TestRokDrzanjaOtpustaPaketeArhive(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	sp, veza := spremisteNaDisku(t)
	s.SetSpremiste(sp)
	paket := func(kanal, tekst string, dana int) string {
		t.Helper()
		o, err := sp.Upisi(ctxRub, "application/vnd.gocop.arhiva", []byte(tekst), "cvor:ured", blobs.Veza{Entitet: "arhiva_paket", EntitetID: tekst, Uloga: "paket", Kanal: kanal})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := veza.Exec(`UPDATE sadrzaj SET primljeno = ? WHERE otisak = ?`, time.Now().UTC().AddDate(0, 0, -dana), o); err != nil {
			t.Fatal(err)
		}
		return o
	}
	stariStrani := paket("arhiva/0/0", "paket bez područja", 40)
	stari16 := paket("arhiva/16/0", "paket područja 16", 40)
	novi3 := paket("arhiva/3/0", "paket područja 3", 10)
	if _, err := pretplateNa(s).AddSubscription(ctxRub, ispitnepretplate.Subscription{YearFrom: 2025, Razina: ispitnepretplate.RazinaKazalo, DrziDana: 30}); err != nil {
		t.Fatal(err)
	}
	n, _, err := s.OtpustiStare(ctxRub)
	if err != nil || n != 2 {
		t.Fatalf("otpušteno %d paketa, %v", n, err)
	}
	if sp.Ima(ctxRub, stariStrani) || sp.Ima(ctxRub, stari16) || !sp.Ima(ctxRub, novi3) {
		t.Errorf("nakon otpuštanja: strani %v, BP 16 %v, BP 3 u roku %v", sp.Ima(ctxRub, stariStrani), sp.Ima(ctxRub, stari16), sp.Ima(ctxRub, novi3))
	}
}

// Na želje druge strane čvor šalje ono što drži i što druga strana po
// svojim pretplatama smije dobiti, najviše 200 stavki jednom razmjenom.
func TestSadrzajNaZeljeDrugeStrane(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	if s.sadrzajZa(ctxRub, []string{"x"}, nil) != nil {
		t.Error("bez spremišta poslan sadržaj")
	}
	sp, err := blobs.Otvori("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Zatvori() })
	s.SetSpremiste(sp)
	upisi := func(kanal, tekst string) string {
		t.Helper()
		o, err := sp.Upisi(ctxRub, "application/pdf", []byte(tekst), "ovdje", blobs.Veza{Entitet: "prijave", EntitetID: tekst, Uloga: "izvornik", Kanal: kanal})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	o16 := upisi("prijave/16/2026", "prijava BP 16")
	o3 := upisi("prijave/3/2026", "prijava BP 3")
	zajednicki := upisi("", "akt bez kanala")
	if s.sadrzajZa(ctxRub, nil, nil) != nil {
		t.Error("bez želja poslan sadržaj")
	}
	njihove := &Wants{Rules: pravilaIz([]ispitnepretplate.Subscription{{Kind: "prijave", AreaID: 16}})}
	stavke := s.sadrzajZa(ctxRub, []string{"nema-ga", o3, o16, zajednicki}, njihove)
	if len(stavke) != 2 || stavke[0].Otisak != o16 || stavke[0].Kanal != "prijave/16/2026" || string(stavke[0].Podaci) != "prijava BP 16" ||
		stavke[1].Otisak != zajednicki || stavke[1].Bajtova != len("akt bez kanala") {
		t.Fatalf("poslano: %+v", stavke)
	}

	var mnogo []string
	for i := 0; i < najviseSadrzajaPoRazmjeni+5; i++ {
		mnogo = append(mnogo, upisi("prijave/16/2026", fmt.Sprintf("prijava br. %d", i)))
	}
	if stavke := s.sadrzajZa(ctxRub, mnogo, nil); len(stavke) != najviseSadrzajaPoRazmjeni {
		t.Errorf("jednom razmjenom poslano %d stavki", len(stavke))
	}
}

// Od primljenog se upiše samo ono što prođe provjeru otiska; čvor bez
// spremišta ne upisuje ništa.
func TestPrimljeniSadrzajProlaziOtisak(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	dobar := []byte("%PDF-1.4 ispravan izvornik")
	stavke := []stavkaSadrzaja{
		{Otisak: blobs.Otisak(dobar), Vrsta: "application/pdf", Kanal: "prijave/16/2026", Podaci: dobar},
		{Otisak: blobs.Otisak([]byte("nešto drugo")), Vrsta: "application/pdf", Podaci: []byte("%PDF-1.4 podmetnuto")},
	}
	if n := s.primiSadrzaj(ctxRub, "ured-b", stavke); n != 0 {
		t.Errorf("bez spremišta upisano %d", n)
	}
	sp, err := blobs.Otvori("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Zatvori() })
	s.SetSpremiste(sp)
	if n := s.primiSadrzaj(ctxRub, "ured-b", stavke); n != 1 {
		t.Errorf("upisano %d, očekivan samo ispravan", n)
	}
	if !sp.Ima(ctxRub, stavke[0].Otisak) || sp.Ima(ctxRub, stavke[1].Otisak) {
		t.Error("u spremištu je krivi sadržaj")
	}
}

// Sadržaj koji se ne da otpustiti ostaje i ne broji se, a otpuštanje
// ostalih ide dalje bez greške.
func TestOtpustanjeKojeNeProdeOstavljaSadrzaj(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	sp, veza := spremisteNaDisku(t)
	s.SetSpremiste(sp)
	star := primljenPrije(t, sp, veza, "cvor:ured", "prijave/16/2026", "stara prijava BP 16", 100)
	if _, err := pretplateNa(s).AddSubscription(ctxRub, ispitnepretplate.Subscription{Kind: "prijave", AreaID: 16, DrziDana: 30}); err != nil {
		t.Fatal(err)
	}
	if _, err := veza.Exec(`CREATE TRIGGER ne_otpustaj BEFORE DELETE ON sadrzaj BEGIN SELECT RAISE(ABORT, 'ne'); END`); err != nil {
		t.Fatal(err)
	}
	if n, bajtova, err := s.OtpustiStare(ctxRub); n != 0 || bajtova != 0 || err != nil {
		t.Errorf("otpušteno %d (%d B), %v", n, bajtova, err)
	}
	if !sp.Ima(ctxRub, star) {
		t.Error("sadržaj koji se nije dao otpustiti nestao je")
	}
}
