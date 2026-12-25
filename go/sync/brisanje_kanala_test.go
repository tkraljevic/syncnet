package sync

// Brisanje kanala na jednom čvoru, bez mreže: što odlazi s površine, iz
// knjige i iz spremišta, što ostaje jer je nastalo ovdje, i da pregled
// prije brisanja kaže isto što brisanje učini. Zapisi koji su „stigli s
// ureda” upisani su drugim autorom u istu bazu, kao da ih je razmjena
// donijela.

import (
	"context"
	"log"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go/blobs"
	"github.com/tkraljevic/syncnet/go/internal/ispitnepretplate"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// tudjaVerzija upisuje verziju zapisa kakvu je ovaj čvor primio s ureda
func tudjaVerzija(t *testing.T, s *Service, kanal, entitet, id string) {
	t.Helper()
	if _, err := ledger.New(s.db, "cvor-a-ured").RecordIn(ctxRub, s.db, kanal, entitet, id, map[string]string{"id": id}); err != nil {
		t.Fatal(err)
	}
}

// vlastitaVerzija upisuje verziju zapisa koju je napisao ovaj čvor
func vlastitaVerzija(t *testing.T, s *Service, kanal, entitet, id string) {
	t.Helper()
	if _, err := s.rec.RecordIn(ctxRub, s.db, kanal, entitet, id, map[string]string{"id": id}); err != nil {
		t.Fatal(err)
	}
}

// obrisiKanal briše kanal i provjerava da je pregled prije brisanja rekao
// isto
func obrisiKanal(t *testing.T, s *Service, kanal string) Brisanje {
	t.Helper()
	pregled, err := s.PregledBrisanja(ctxRub, kanal)
	if err != nil {
		t.Fatalf("pregled %s: %v", kanal, err)
	}
	b, err := s.PurgeChannel(ctxRub, kanal)
	if err != nil {
		t.Fatalf("brisanje %s: %v", kanal, err)
	}
	if b != pregled {
		t.Errorf("%s: pregled %+v, obrisano %+v", kanal, pregled, b)
	}
	return b
}

// Dokumenti kanala brišu se sa spremišta nakon knjige: odlaze oni s drugih
// čvorova, a ostaju oni nastali ovdje. Kad spremište ne radi, brisanje javi
// grešku i što je iz baze već obrisano.
func TestBrisanjeKanalaISadrzaja(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	probnoBrisanje(t, s)
	sp, err := blobs.Otvori("")
	if err != nil {
		t.Fatal(err)
	}
	s.SetSpremiste(sp)
	kanal := "prijave/16/2026"
	tudji := []byte("%PDF-1.4 prijava Imena Prezimena")
	otisak, err := sp.Upisi(ctxRub, "application/pdf", tudji, "cvor:ured", blobs.Veza{Entitet: "prijave", EntitetID: "p-16", Uloga: "izvornik", Kanal: kanal})
	if err != nil {
		t.Fatal(err)
	}
	nas, err := sp.Upisi(ctxRub, "image/jpeg", []byte("fotografija nasipa"), "", blobs.Veza{Entitet: "prijave", EntitetID: "p-ivo", Uloga: "slika:1", Kanal: kanal})
	if err != nil {
		t.Fatal(err)
	}
	drugi, _ := sp.Upisi(ctxRub, "application/pdf", []byte("%PDF-1.4 prijava BP 3"), "cvor:ured", blobs.Veza{Entitet: "prijave", EntitetID: "p-3", Uloga: "izvornik", Kanal: "prijave/3/2026"})
	for _, k := range []string{kanal, "prijave/17/2026"} {
		tudjaVerzija(t, s, k, "probni", "r-"+k)
	}
	want := Brisanje{Kanal: kanal, Verzija: 1, Dokumenata: 1, Bajtova: int64(len(tudji)), OstajeDokumenata: 1}
	if b := obrisiKanal(t, s, kanal); b != want {
		t.Fatalf("brisanje: %+v", b)
	}
	if sp.Ima(ctxRub, otisak) || !sp.Ima(ctxRub, nas) || !sp.Ima(ctxRub, drugi) {
		t.Errorf("sadržaj nakon brisanja kanala: s ureda %v, naš %v, BP 3 %v", sp.Ima(ctxRub, otisak), sp.Ima(ctxRub, nas), sp.Ima(ctxRub, drugi))
	}

	if err := sp.Zatvori(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PregledBrisanja(ctxRub, "prijave/17/2026"); err == nil {
		t.Error("pregled uz zatvoreno spremište")
	}
	b, err := s.PurgeChannel(ctxRub, "prijave/17/2026")
	if err == nil || b.Verzija != 1 || !strings.HasPrefix(err.Error(), "Obrisani su zapisi koji su stigli s drugih računala, ali njihovi dokumenti nisu.") {
		t.Errorf("zatvoreno spremište: %+v %v", b, err)
	}
	if _, err := s.Channels(ctxRub); err == nil {
		t.Error("popis kanala uz zatvoreno spremište")
	}
	if c, _ := s.rec.CountByChannel(ctxRub); c["prijave/17/2026"] != 0 {
		t.Errorf("knjiga kanala nije obrisana: %v", c)
	}
}

// Popis kanala kaže koje pretplata pokriva. Kanal pod pretplatom ne briše
// se, ostali da. Kad se pretplate ili knjiga ne mogu pročitati, ne briše se
// ništa.
func TestBrisanjeNezeljenihKanala(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	probnoBrisanje(t, s)
	for _, k := range []string{"ocitanja/16/2026", "ocitanja/3/2026", "ocitanja/16/2025"} {
		tudjaVerzija(t, s, k, "probni", "r-"+k)
	}
	if _, err := pretplateNa(s).AddSubscription(ctxRub, ispitnepretplate.Subscription{Kind: "ocitanja", AreaID: 16, YearFrom: 2026}); err != nil {
		t.Fatal(err)
	}
	za, err := s.ChannelsFor(ctxRub, "ocitanja", 16, 0)
	if err != nil || strings.Join(za, ",") != "ocitanja/16/2026,ocitanja/16/2025" {
		t.Errorf("kanali BP 16: %v %v", za, err)
	}
	if za, _ := s.ChannelsFor(ctxRub, "", 0, 2025); strings.Join(za, ",") != "ocitanja/16/2025" {
		t.Errorf("kanali 2025.: %v", za)
	}
	if za, _ := s.ChannelsFor(ctxRub, "dnevnici", 0, 0); len(za) != 0 {
		t.Errorf("kanali dnevnika: %v", za)
	}

	popis, err := s.Channels(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	obrisano := map[string]int{}
	for _, c := range popis {
		if c.Wanted {
			if _, err := s.PurgeChannel(ctxRub, c.Channel); err == nil || !strings.HasPrefix(err.Error(), "Ništa nije obrisano") {
				t.Errorf("kanal pod pretplatom %s: %v", c.Channel, err)
			}
			continue
		}
		obrisano[c.Channel] = obrisiKanal(t, s, c.Channel).Verzija
	}
	if len(obrisano) != 2 || obrisano["ocitanja/3/2026"] != 1 || obrisano["ocitanja/16/2025"] != 1 {
		t.Errorf("obrisano %v", obrisano)
	}
	if c, _ := s.rec.CountByChannel(ctxRub); c["ocitanja/16/2026"] != 1 || len(c) != 1 {
		t.Errorf("ostalo u knjizi: %v", c)
	}

	bezKnjige := rubniCvor(t, "laptop-drugi")
	probnoBrisanje(t, bezKnjige)
	pokvariTablicu(t, bezKnjige, "record_versions")
	if _, err := bezKnjige.PregledBrisanja(ctxRub, "prijave/5/2026"); err == nil {
		t.Error("pregled brisanja bez čitljive knjige")
	}

	pokvariTablicu(t, s, "subscriptions")
	if _, err := s.Channels(ctxRub); err == nil {
		t.Error("popis kanala bez čitljivih pretplata")
	}
	if _, err := s.ChannelsFor(ctxRub, "", 0, 0); err == nil {
		t.Error("kanali za izvoz bez čitljivih pretplata")
	}
	if _, err := s.PurgeChannel(ctxRub, "ocitanja/3/2026"); err == nil {
		t.Error("brisanje kanala bez čitljivih pretplata")
	}
}

// Dokument treba zapisu koji ostaje kad ga spominje vlastita verzija, a
// zapis nakon brisanja ostaje: zadnja vlastita verzija je živa, a zapis ne
// dobiva vlastiti spomenik.
func TestDokumentTrebaZapisuKojiOstaje(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	kanal := "prijave/16/2026"
	ured := ledger.New(s.db, "cvor-a-ured")
	upis := func(rec *ledger.Recorder, id string, obrisano bool, otisak string) {
		t.Helper()
		zapis := map[string]string{"id": id, "otisak": otisak}
		var err error
		if obrisano {
			_, err = rec.ArchiveIn(ctxRub, s.db, kanal, "prijave", id, zapis)
		} else {
			_, err = rec.RecordIn(ctxRub, s.db, kanal, "prijave", id, zapis)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	upis(s.rec, "p-ziva", false, "fotografija-1")
	upis(s.rec, "p-ured-obrisao", false, "fotografija-1")
	upis(ured, "p-ured-obrisao", true, "fotografija-1")
	upis(s.rec, "p-obrisana-ovdje", false, "fotografija-1")
	upis(s.rec, "p-obrisana-ovdje", true, "")
	upis(ured, "p-ureda", false, "fotografija-1")
	upis(s.rec, "p-ured-ispravio", false, "fotografija-1")
	upis(ured, "p-ured-ispravio", false, "fotografija-2")
	// uredovo brisanje brisanje kanala ponovi vlastitim spomenikom
	treba := s.trebaZapisuKojiOstaje(kanal, map[zapisKnjige]bool{{"prijave", "p-ured-obrisao"}: true})
	for _, c := range []struct {
		id, otisak string
		treba      bool
	}{
		{"p-ziva", "fotografija-1", true},
		{"p-ziva", "fotografija-2", false},
		{"p-ured-obrisao", "fotografija-1", false},
		{"p-obrisana-ovdje", "fotografija-1", false},
		{"p-ureda", "fotografija-1", false},
		{"p-ured-ispravio", "fotografija-1", true},
		{"p-ured-ispravio", "fotografija-2", false},
		{"p-nema", "fotografija-1", false},
	} {
		if treba, err := treba(ctxRub, c.otisak, "prijave", c.id); err != nil || treba != c.treba {
			t.Errorf("%s, %s: treba %v, %v", c.id, c.otisak, treba, err)
		}
	}
	pokvariTablicu(t, s, "record_versions")
	if _, err := treba(ctxRub, "fotografija-1", "prijave", "p-ziva"); err == nil {
		t.Error("provjera bez čitljive knjige")
	}
}

// Pregled brisanja kanala kaže koliko je među verzijama koje odlaze
// ispravaka koji se ne vide, a nitko ih nije pregledao
func TestBrisanjeKanalaBrojiNepregledane(t *testing.T) {
	s := rubniCvor(t, "cop-nepregledani")
	probnoBrisanje(t, s)
	kanal := "ocitanja/16/2020"
	tudjaVerzija(t, s, kanal, "probni", "r1")
	tudjaVerzija(t, s, kanal, "probni", "r1")
	if b, err := s.PregledBrisanja(ctxRub, kanal); err != nil || b.Nepregledanih != 0 {
		t.Fatalf("uredan kanal: %+v, %v", b, err)
	}
	// prva verzija piše da zamjenjuje drugu, kao kad je drugoj sat naprijed
	if _, err := s.db.Exec(`UPDATE record_versions SET supersedes = (SELECT MAX(version_id) FROM record_versions WHERE channel = ?1)
		WHERE channel = ?1 AND version_id = (SELECT MIN(version_id) FROM record_versions WHERE channel = ?1)`, kanal); err != nil {
		t.Fatal(err)
	}
	if b := obrisiKanal(t, s, kanal); b.Nepregledanih != 1 || b.Verzija != 2 {
		t.Errorf("brisanje: %+v, očekivano 2 verzije i 1 nepregledana", b)
	}
}

// Zapis koji u knjizi nema nijednu verziju koja se da pročitati ne
// zaustavlja vraćanje ostalih
func TestObnovaVlastitihPreskaceZapisBezVerzije(t *testing.T) {
	s := rubniCvor(t, "laptop-b")
	vlastitaVerzija(t, s, "", "prijave", "p-losa")
	necitljivoU(t, s, verzijeEntiteta(t, s, "prijave")[0].VersionID)
	vlastitaVerzija(t, s, "", "prijave", "p-dobra")
	var dnevnik strings.Builder
	stari := log.Writer()
	log.SetOutput(&dnevnik)
	t.Cleanup(func() { log.SetOutput(stari) })
	var vraceno []string
	s.OnApplied(func(_ context.Context, verzije []ledger.Version) error {
		for _, v := range verzije {
			vraceno = append(vraceno, v.EntityID)
		}
		return nil
	})
	if err := s.obnoviVlastite(ctxRub, []zapisKnjige{{"prijave", "p-losa"}, {"prijave", "p-dobra"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(vraceno, ",") != "p-dobra" {
		t.Errorf("vraćeno: %v", vraceno)
	}
	if d := dnevnik.String(); strings.Count(d, "\n") != 1 || !strings.Contains(d, "nisu vraćeni") || !strings.Contains(d, "map[prijave:1]") {
		t.Errorf("dnevnik: %q", d)
	}
}
