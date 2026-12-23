package sync

// Zapis odbijenih i djelomično razumljenih poruka razmjene (odbijeno.go):
// zbroj po danu, čišćenje starijeg od 30 dana, vrata, ishod razgovora, novosti
// iz knjige i kvarovi za pločicu.

import (
	"crypto/ed25519"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

func zapisOdbijenog(t *testing.T, s *Service) []ZapisOdbijenog {
	t.Helper()
	z, err := s.Odbijeno(ctxRub, 7)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

// Isti događaj u istom danu zbraja se u jedan redak; drugo računalo je
// drugi redak, a redak stariji od 30 dana briše se jednom na dan.
func TestZapisOdbijenogZbrajaICisti(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	staro := func(razlog string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO razmjena_odbijeno (dan, vrsta, put, razlog, racunalo, broj, zadnje) VALUES (?, 'vrata', 'port', ?, '', 1, ?)`,
			time.Now().UTC().AddDate(0, 0, -40).Format(time.DateOnly), razlog, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	staro("prvo")
	for range 3 {
		s.zabiljeziOdbijeno(ctxRub, VrstaVrata, PutVrataPort, "zauzeto", "laptop-a")
	}
	staro("drugo")
	s.zabiljeziOdbijeno(ctxRub, VrstaVrata, PutVrataPort, "zauzeto", "ured-b")
	z := zapisOdbijenog(t, s)
	if len(z) != 2 || z[0].Broj != 3 || z[0].Racunalo != "laptop-a" || z[1].Broj != 1 {
		t.Fatalf("zapis %+v", z)
	}
	var starih []string
	rows, err := s.db.Query(`SELECT razlog FROM razmjena_odbijeno WHERE dan < date('now', '-30 day') ORDER BY razlog`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			t.Fatal(err)
		}
		starih = append(starih, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(starih, ",") != "drugo" {
		t.Errorf("stari retci %v: prvi je obrisan prvim upisom dana, drugi čeka sutra", starih)
	}
}

// Zapis koji se ne da upisati ili očistiti ide samo u dnevnik; zapis koji
// se ne da pročitati stranica i pločica javljaju.
func TestZapisOdbijenogKadBazaNeRadi(t *testing.T) {
	dnevnik := dnevnikTesta(t)
	s := rubniCvor(t, "cvor-a")
	if _, err := s.db.Exec(`INSERT INTO razmjena_odbijeno (dan, vrsta, put, razlog, racunalo, broj, zadnje) VALUES ('2026-01-02', 'vrata', 'port', 'zauzeto', '', 1, ?)`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	kvarUpisa(t, s, "DELETE", "razmjena_odbijeno", "")
	s.zabiljeziOdbijeno(ctxRub, VrstaVrata, PutVrataPort, "zauzeto", "")
	if !strings.Contains(dnevnik.String(), "stari zapis odbijenog nije obrisan") {
		t.Errorf("dnevnik bez greške čišćenja:\n%s", dnevnik)
	}
	if _, err := s.db.Exec(`UPDATE razmjena_odbijeno SET broj = 'mnogo'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Odbijeno(ctxRub, 7); err == nil {
		t.Error("pokvaren redak pročitan bez greške")
	}
	pokvariTablicu(t, s, "razmjena_odbijeno")
	s.zabiljeziOdbijeno(ctxRub, VrstaVrata, PutVrataPort, "zauzeto", "")
	if !strings.Contains(dnevnik.String(), "zapis odbijenog nije spremljen") {
		t.Errorf("dnevnik bez greške upisa:\n%s", dnevnik)
	}
	if k, err := s.KvaroviRazmjene(ctxRub); k != nil || err == nil {
		t.Errorf("kvarovi bez tablice: %v, %v", k, err)
	}
}

// Vrata zapišu razlog i poznato računalo s tim ključem; nepoznat ključ i
// veza bez ključa ostaju bez imena. Odbijanje s ovog računala ide pod
// odbili-smo.
func TestOdbijenoNaVratimaIOdbiliSmo(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	poznat, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SavePeer(ctxRub, Peer{NodeID: "laptop-a", Name: "Laptop A", PublicKey: syncnet.PublicKeyString(poznat)}); err != nil {
		t.Fatal(err)
	}
	drugi, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.naVratima(PutVrataTunel)(syncnet.VrataNijeClan, poznat)
	s.naVratima(PutVrataPort)(syncnet.VrataNijeClan, drugi)
	s.naVratima(PutVrataPort)(syncnet.VrataRukovanje, nil)
	s.odbiliSmo(RazlogBezTailscalea, poznat)
	got := map[string]bool{}
	for _, z := range zapisOdbijenog(t, s) {
		got[z.Vrsta+"|"+z.Put+"|"+z.Razlog+"|"+z.Racunalo] = true
	}
	for _, want := range []string{"vrata|tunel|nije-clan|laptop-a", "vrata|port|nije-clan|", "vrata|port|rukovanje|", "odbili-smo||bez-tailscalea|laptop-a"} {
		if !got[want] {
			t.Errorf("nema retka %s u %v", want, got)
		}
	}
}

// Odbijenica druge strane zapiše se po kodu, a nepoznat kod kao broj;
// oznake mogućnosti koje ovaj program ne zna idu pod djelomično razumljeno.
func TestOdbijenoIzIshodaRazgovora(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	p := &Peer{NodeID: "ured-b"}
	for _, kod := range []syncnet.KodRazloga{syncnet.KodZauzet, syncnet.KodNijeClan, syncnet.KodUpisZauzet, syncnet.KodBezTailscalea, 0x0999} {
		s.zabiljeziIshod(ctxRub, p, syncOutcome{err: odbijenaRazmjena{razlog: "odbijeno", kod: kod}})
	}
	s.zabiljeziIshod(ctxRub, p, syncOutcome{err: errors.New("veza je pukla"), znanje: syncnet.Znanje{Mogucnosti: []string{syncnet.OznakaRazmjena, "stranice/2"}}})
	got := map[string]bool{}
	for _, z := range zapisOdbijenog(t, s) {
		got[z.Vrsta+"|"+z.Razlog] = z.Racunalo == "ured-b"
	}
	for _, want := range []string{"odbili-su|zauzeto", "odbili-su|nije-clan", "odbili-su|upis-zauzet", "odbili-su|bez-tailscalea", "odbili-su|kod 0x0999", "djelomicno|oznaka stranice/2"} {
		if !got[want] {
			t.Errorf("nema retka %s za ured-b u %v", want, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("zapisano %v, a pukla veza nije odbijenica", got)
	}
}

// Zapis koji program ne razumije ide u dnevnik i pod djelomično razumljeno.
func TestNovostiUZapisuOdbijenog(t *testing.T) {
	dnevnik := dnevnikTesta(t)
	s := rubniCvor(t, "cvor-a")
	s.rec.PostaviImeAplikacije("goCOP")
	s.PratiNovosti(s.rec)
	p := pracenjeNovosti{s, s.rec}
	p.novost(ledger.Novost{Entity: "uredaji", Nepoznat: true, Verzija: 3})
	p.novost(ledger.Novost{Entity: "postaje", Shema: 4, Lokalna: 3, Verzija: 1})
	got := map[string]bool{}
	for _, z := range zapisOdbijenog(t, s) {
		got[z.Vrsta+"|"+z.Razlog] = true
	}
	if !got["djelomicno|nepoznat-zapis uredaji"] || !got["djelomicno|novija-shema postaje"] || strings.Count(dnevnik.String(), "nadogradi goCOP") != 2 {
		t.Errorf("zapis %v, dnevnik:\n%s", got, dnevnik)
	}
}

// Na pločicu ide poznato računalo koje u zadnja 24 sata zove, a ovdje nije
// član, jednom i s imenom; starije, nepoznato i drugi razlozi ne idu.
func TestKvaroviRazmjene(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	if err := s.SavePeer(ctxRub, Peer{NodeID: "laptop-a", Name: "Laptop A", PublicKey: javniKljuc(t)}); err != nil {
		t.Fatal(err)
	}
	upisi := func(put, razlog, racunalo string, zadnje time.Time) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO razmjena_odbijeno (dan, vrsta, put, razlog, racunalo, broj, zadnje) VALUES (?, 'vrata', ?, ?, ?, 2, ?)`,
			zadnje.Format(time.DateOnly), put, razlog, racunalo, zadnje); err != nil {
			t.Fatal(err)
		}
	}
	sada := time.Now().UTC()
	upisi(PutVrataPort, "nije-clan", "laptop-a", sada)
	upisi(PutVrataTunel, "nije-clan", "laptop-a", sada.Add(-time.Hour))
	upisi(PutVrataPort, "nije-clan", "ured-b", sada)
	upisi(PutVrataPort, "nije-clan", "", sada)
	upisi(PutVrataPort, "zauzeto", "windows-a", sada)
	upisi(PutVrataPort, "nije-clan", "ured-c", sada.Add(-25*time.Hour))
	k, err := s.KvaroviRazmjene(ctxRub)
	if err != nil || !reflect.DeepEqual(k, []Upozorenje{{Vrsta: UpozorenjeZoveNijeClan, Racunalo: "Laptop A"},
		{Vrsta: UpozorenjeZoveNijeClan, Racunalo: "ured-b"}}) {
		t.Errorf("kvarovi %+v, %v", k, err)
	}
}

// Promjene s krivim potpisom autora idu na pločicu jednom po računalu od
// kojeg su stigle i jednom za uvoz, samo iz zadnja 24 sata
func TestKvaroviPotpisa(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	if err := s.SavePeer(ctxRub, Peer{NodeID: "laptop-a", Name: "Laptop A", PublicKey: javniKljuc(t)}); err != nil {
		t.Fatal(err)
	}
	sada := time.Now().UTC()
	upisi := func(razlog, racunalo string, zadnje time.Time) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO razmjena_odbijeno (dan, vrsta, put, razlog, racunalo, broj, zadnje) VALUES (?, ?, '', ?, ?, 3, ?)`,
			zadnje.Format(time.DateOnly), VrstaVerzija, razlog, racunalo, zadnje); err != nil {
			t.Fatal(err)
		}
	}
	upisi(RazlogKrivPotpis, "laptop-a", sada)
	upisi(RazlogKrivPotpis, "", sada)
	upisi(RazlogKrivPotpis, "ured-c", sada.Add(-25*time.Hour))
	upisi("drugo", "ured-b", sada)
	s.zabiljeziOdbijenoBroj(ctxRub, VrstaVerzija, "", RazlogKrivPotpis, "laptop-a", 2)
	k, err := s.KvaroviRazmjene(ctxRub)
	if err != nil || !reflect.DeepEqual(k, []Upozorenje{{Vrsta: UpozorenjeKrivPotpis, Racunalo: "Laptop A"},
		{Vrsta: UpozorenjeKrivPotpis}}) {
		t.Errorf("kvarovi %+v, %v", k, err)
	}
	if z, err := s.Odbijeno(ctxRub, 1); err != nil || len(z) == 0 || z[0].Broj != 5 {
		t.Errorf("zbroj: %+v, %v", z, err)
	}
}

// Vrata ne čekaju bazu, a mnogo odbijenih veza je malo upisa: prva odmah, a
// ostale kao zbroj. Pregled ih svejedno pokazuje sve, i dok zbroj čeka.
func TestOdbijenoNaVratimaNeCekaBazu(t *testing.T) {
	s := rubniCvor(t, "cvor-a")
	if _, err := s.db.Exec(`CREATE TABLE brojac (n INTEGER);
		CREATE TRIGGER upis_novi AFTER INSERT ON razmjena_odbijeno BEGIN INSERT INTO brojac VALUES (1); END;
		CREATE TRIGGER upis_zbroj AFTER UPDATE ON razmjena_odbijeno BEGIN INSERT INTO brojac VALUES (1); END`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM brojac`); err != nil { // drži bravu upisa
		t.Fatal(err)
	}
	const veza = 300
	pocetak := time.Now()
	for range veza {
		s.naVratima(PutVrataWeb)(syncnet.VrataRukovanje, nil)
	}
	if trajalo := time.Since(pocetak); trajalo > time.Second {
		t.Errorf("vrata su čekala bazu %s", trajalo)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	z := zapisOdbijenog(t, s)
	if len(z) != 1 || z[0].Broj != veza || z[0].Put != PutVrataWeb {
		t.Errorf("pregled: %+v, a odbijeno je %d", z, veza)
	}
	var upisa int
	if err := s.db.QueryRow(`SELECT count(*) FROM brojac`).Scan(&upisa); err != nil || upisa > 2 {
		t.Errorf("upisa %d (%v)", upisa, err)
	}
}

// Zbroj: upis pokreće samo prva veza, a nakon zadnjeg upisa opet prva iduća.
// Veza koja stigne za vrijeme upisa čeka idući.
func TestZbrojVrata(t *testing.T) {
	var z zbrojVrata
	a, b := odbijenoNaVratima{razlog: "a"}, odbijenoNaVratima{razlog: "b"}
	if !z.dodaj(a) || z.dodaj(a) || z.dodaj(b) {
		t.Error("upis ne pokreće samo prva veza")
	}
	if m := z.uzmi(); len(m) != 2 || m[a] != 2 || m[b] != 1 {
		t.Errorf("zbroj %v", m)
	}
	if z.dodaj(a) || z.gotovo() {
		t.Error("veza za vrijeme upisa nije ostavljena za idući")
	}
	if m := z.uzmi(); len(m) != 1 || m[a] != 1 || !z.gotovo() {
		t.Errorf("drugi zbroj %v", m)
	}
	if !z.dodaj(b) {
		t.Error("nakon zadnjeg upisa veza ne pokreće nov")
	}
}
