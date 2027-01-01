package sync

// Verzija s vremenom nastanka izvan godina od 1. do 9999. ponaša se kao
// odbijena, i kad stigne i kad je u knjizi od prije.

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// nakraj je vrijeme koje se da poslati (godina 9999 u svojoj zoni), a u UTC-u
// je u godini 10000
var nakraj = time.Date(9999, 12, 31, 23, 30, 0, 0, time.FixedZone("", -5*3600))

// necitljivoU upiše verziji u knjizi čvora vrijeme izvan godina, kao što ga
// je upisao program koji ga nije provjeravao
func necitljivoU(t *testing.T, s *Service, id string) {
	t.Helper()
	nastalaU(t, s, id, nakraj)
}

// nastalaU upiše verziji u knjizi čvora vrijeme nastanka kad
func nastalaU(t *testing.T, s *Service, id string, kad time.Time) {
	t.Helper()
	res, err := s.db.Exec(`UPDATE record_versions SET created_at = ? WHERE version_id = ?`, kad.UTC(), id)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("verzije %s nema u knjizi", id)
	}
}

// odbijenoVrijeme je koliko primljenih verzija nije upisano zbog vremena, a
// uKnjiziVrijeme koliko ih je u knjizi pa se ne šalju, oboje po popisu
// odbijenog za danas
func odbijenoVrijeme(t *testing.T, s *Service) int {
	t.Helper()
	return zbogRazloga(t, s, VrstaVerzija, RazlogVrijemeIzvan)
}
func uKnjiziVrijeme(t *testing.T, s *Service) int {
	t.Helper()
	return zbogRazloga(t, s, VrstaUKnjizi, RazlogVrijemeIzvan)
}

func zbogRazloga(t *testing.T, s *Service, vrsta, razlog string) (n int) {
	t.Helper()
	zapisi, err := s.Odbijeno(ctxRub, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range zapisi {
		if z.Vrsta == vrsta && z.Razlog == razlog {
			n += z.Broj
		}
	}
	return n
}

// Verzija s nemogućim vremenom u poruci: ostale iz iste poruke se upišu, ona
// ide na popis odbijenog i u rupe, a u sljedećem razgovoru druga strana sazna
// da je ne šalje opet. Za obje uloge.
func TestTijekNemogucegVremena(t *testing.T) {
	nemoguca := dolaznaD2
	nemoguca.CreatedAt = nakraj
	tijekNeprimljive(t, nemoguca, RazlogVrijemeIzvan)
}

// Isto za verziju s vremenom u sadržaju daleko ispred oznake, koju šalje
// računalo koje to ne gleda
func TestTijekZapisaIspredOznake(t *testing.T) {
	vrijemeZapisaU(t, dolaznaD2.Entity)
	ispred := dolaznaD2
	ispred.Payload = zapisKad(stalnoVrijeme.AddDate(1, 0, 0))
	tijekNeprimljive(t, ispred, RazlogZapisIspred)
}

// tijekNeprimljive je razgovor u kojem umjesto d2 stigne verzija koja ne
// ulazi nikad, s razlogom na popisu odbijenog
func tijekNeprimljive(t *testing.T, nemoguca ledger.Version, razlog string) {
	t.Helper()
	a, b := cistiPar(t)
	sNemogucom := salje(kindDelta, deltaMsg{Versions: []ledger.Version{dolaznaD1, nemoguca, dolaznaD3}})
	odbijena := fmt.Sprintf(`{"%s":"%s"}`, kljucDrugog, tijekD2)
	poslije := func() []string { return append(odbijenoOdDrugog(a, b)(), zapisRupa(b)()...) }
	ishod := []string{"ishod applied=2 sent=1 err=nil", sRupamaDo(tijekV1), obicno, "knjiga v1 d1 d3",
		"odbijeno od drugog " + odbijena, "rupe " + kljucDrugog + " odbijeno=(" + tijekD1 + "," + tijekD2 + "] trazi=(,]"}
	for _, pozivatelj := range []bool{true, false} {
		tok, _, _, _, _, njihova := indeksiRupa(pozivatelj)
		// indeks granice odbijenih koju čvor pošalje i kraja s brojem upisanih
		g, kraj := 3, len(tok)-1
		if pozivatelj {
			g, kraj = 2, len(tok)-2
		}
		tok = zamijeni(zamijeni(tok, njihova, sNemogucom), kraj, cita(krajCvora(2)))
		prije := zbogRazloga(t, b, VrstaVerzija, razlog)
		provjeriSlucajeve(t, a, b, pozivatelj, []slucaj{
			{ime: "odbije", pripremi: func() { b.zaboraviOdbijene(); bezRupa(t, b)() }, nakon: poslije, ishod: ishod, potezi: append(tok, cita(krajVeze))},
			// knjiga je opet samo v1, pa d1 stigne ispod javljene granice odbijenih
			{ime: "javi", nakon: odbijenoOdDrugog(a, b), ishod: ishod[:5], potezi: append(zamijeni(tok, g, cita(odbijeneCvora(odbijena))), cita(krajVeze))},
		})
		if n := zbogRazloga(t, b, VrstaVerzija, razlog) - prije; n != 2 {
			t.Errorf("%s: na popisu odbijenog %d, očekivano 2", uloga(pozivatelj), n)
		}
	}
}

// Verzija kojoj ne valja i oznaka ne ide u granicu odbijenih: na takvu se
// oznaku ne može osloniti
func TestNemoguceVrijemeUzKrivuOznaku(t *testing.T) {
	b := rubniCvor(t, "laptop-a")
	b.SetWantsAll(true)
	r := &razgovorSCvorom{s: b, myWants: Wants{All: true}}
	buduca, bezVrste, podMojim := dolaznaD1, dolaznaD2, dolaznaD3
	buduca.VersionID = "ffffffff-ffff-7fff-bfff-ffffffffffff"
	bezVrste.Entity = ""
	podMojim.NodeID, podMojim.VersionID = b.node.ID, "ffffffff-ffff-7fff-bfff-fffffffffffe"
	poruka := []ledger.Version{buduca, bezVrste, podMojim}
	for i := range poruka {
		poruka[i].CreatedAt = nakraj
	}
	ispravne, krive, _ := b.preskociNeispravne(ctxRub, prijem{put: "razmjena"}, poruka)
	if len(ispravne) != 0 || len(krive) != 0 {
		t.Errorf("ispravne %v, zauvijek odbijene %v", ispravne, krive)
	}
	r.odbaci(bezVrsteU(poruka))
	if len(r.odbijeno) != 0 || odbijenoVrijeme(t, b) != 0 {
		t.Errorf("odbijeno %v", r.odbijeno)
	}
	// dvije s ispravnom oznakom u istoj poruci: obje se broje
	prva, druga := dolaznaD1, dolaznaD2
	prva.CreatedAt, druga.CreatedAt = nakraj, nakraj
	if _, krive, _ := b.preskociNeispravne(ctxRub, prijem{put: "razmjena"}, []ledger.Version{prva, druga}); len(krive) != 2 || odbijenoVrijeme(t, b) != 2 {
		t.Errorf("zauvijek odbijene %v, na popisu %d", krive, odbijenoVrijeme(t, b))
	}
}

// bezVrsteU je verzija iz poruke bez vrste zapisa
func bezVrsteU(poruka []ledger.Version) ledger.Version {
	return poruka[slices.IndexFunc(poruka, func(v ledger.Version) bool { return v.Entity == "" })]
}

// Redak s nečitljivim vremenom koji je u knjizi od prije: pri pokretanju se
// prebroji i vidi na popisu odbijenog, a za tuđi se zapiše rupa od zadnje
// čitljive verzije ispod njega. Redak se ne mijenja. Ponovno pokretanje ne
// mijenja ništa.
func TestNecitljiveIzKnjigePriPokretanju(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	upisiStalno(t, s, vlastitaV1, vlastitaV2, dolaznaD1, dolaznaD2, dolaznaD3)
	for _, v := range []ledger.Version{vlastitaV2, dolaznaD2, dolaznaD3} {
		necitljivoU(t, s, v.VersionID)
	}
	prije := sadrzajKnjige(t, s)
	zelim := map[string]rupaKljuca{
		kljucDrugog:              {odbijeno: r(tijekD1, tijekD2)},
		"cvor-a|ocitanja/3/2026": {odbijeno: r("", tijekD3)},
	}
	for range 2 {
		s.PripremiRupe(ctxRub)
		if rupe := rupeCvora(t, s); fmt.Sprint(rupe) != fmt.Sprint(zelim) {
			t.Errorf("rupe %v", rupe)
		}
		if n := uKnjiziVrijeme(t, s); n != 3 {
			t.Errorf("na popisu odbijenog %d", n)
		}
		if u := s.upozorenjeNeispravnih(); len(u) != 1 || u[0].Broj != 3 {
			t.Errorf("upozorenje: %+v", u)
		}
	}
	if poslije := sadrzajKnjige(t, s); fmt.Sprint(poslije) != fmt.Sprint(prije) {
		t.Errorf("knjiga se promijenila: %v", poslije)
	}
	// verzija koja ni po oznaci ne ulazi u granicu ne pravi rupu, ali se broji
	upisiStalno(t, s, stalnaVerzija("ffffffff-ffff-7fff-bfff-ffffffffffff", "cvor-a", "ocitanja/5/2026", "z", `{}`))
	necitljivoU(t, s, "ffffffff-ffff-7fff-bfff-ffffffffffff")
	s.PripremiRupe(ctxRub)
	if len(rupeCvora(t, s)) != 2 || uKnjiziVrijeme(t, s) != 4 {
		t.Errorf("rupe %v, na popisu %d", rupeCvora(t, s), uKnjiziVrijeme(t, s))
	}
	// čitljiva verzija između dvije nečitljive ne skrati rupu na drugu
	upisiStalno(t, s, stalnaVerzija("0190a000-0000-7000-8000-000000000151", "cvor-a", "ocitanja/6/2026", "a", `{}`),
		stalnaVerzija("0190a000-0000-7000-8000-000000000152", "cvor-a", "ocitanja/6/2026", "b", `{}`),
		stalnaVerzija("0190a000-0000-7000-8000-000000000153", "cvor-a", "ocitanja/6/2026", "c", `{}`))
	necitljivoU(t, s, "0190a000-0000-7000-8000-000000000151")
	necitljivoU(t, s, "0190a000-0000-7000-8000-000000000153")
	s.PripremiRupe(ctxRub)
	if k := rupeCvora(t, s)["cvor-a|ocitanja/6/2026"]; k.odbijeno != r("", "0190a000-0000-7000-8000-000000000153") {
		t.Errorf("rupa preko dvije nečitljive: %v", k.odbijeno)
	}
	// greška baze ne zaustavi pokretanje
	pokvariTablicu(t, s, "record_versions")
	if err := s.pripremiNecitljive(ctxRub); err == nil {
		t.Error("nečitljiva knjiga ne javlja grešku")
	}
	s.PripremiRupe(ctxRub)
}

// Kad se iz knjige obrišu verzije koje se ne šalju, broj na ploči i u popisu
// odbijenog odmah je onaj koji vrijedi, bez ponovnog pokretanja
func TestPrebrojavanjeNakonCiscenja(t *testing.T) {
	s := rubniCvor(t, "laptop-b")
	upisiStalno(t, s, vlastitaV1, vlastitaV2, dolaznaD1, dolaznaD2)
	necitljivoU(t, s, vlastitaV2.VersionID)
	necitljivoU(t, s, dolaznaD2.VersionID)
	s.PripremiRupe(ctxRub)
	provjeri := func(kad string, zelim int) {
		t.Helper()
		naPloci := 0
		for _, u := range s.upozorenjeNeispravnih() {
			naPloci += u.Broj
		}
		if n := uKnjiziVrijeme(t, s); n != zelim || naPloci != zelim || odbijenoVrijeme(t, s) != 0 {
			t.Errorf("%s: na popisu %d, na ploči %d, očekivano %d", kad, n, naPloci, zelim)
		}
	}
	provjeri("prije", 2)
	for ostaje, id := range []string{dolaznaD2.VersionID, vlastitaV2.VersionID} {
		if _, err := s.db.Exec(`DELETE FROM record_versions WHERE version_id = ?`, id); err != nil {
			t.Fatal(err)
		}
		if err := s.PrebrojiNeispravne(ctxRub); err != nil {
			t.Fatal(err)
		}
		provjeri("nakon brisanja "+id, 1-ostaje)
	}
}

// Kad je nečitljivi redak najveći u svojem ključu, razmjena se smiri: ne
// šalje se, a druga strana ne dobije jamstvo za njega. Novija verzija istog
// autora i dalje prolazi, i preko tog računala.
func TestRazmjenaUzNecitljivNaVrhu(t *testing.T) {
	cv := clanovi(t, "cvor-a", "laptop-a", "laptop-c")
	a, b, c := cv[0], cv[1], cv[2]
	for _, s := range cv {
		s.SetWantsAll(true)
	}
	izjednaci(t, a, b)
	izjednaci(t, b, c)
	izjednaci(t, a, b)
	// ista verzija u knjizi oba računala, od prije provjere
	for _, s := range []*Service{a, b} {
		upisiStalno(t, s, dolaznaD1, dolaznaD2)
		necitljivoU(t, s, tijekD2)
		s.PripremiRupe(ctxRub)
	}
	for range 2 {
		if p, z := razgovaraj(t, a, b); p.sent != 0 || z.sent != 0 {
			t.Errorf("a i b i dalje šalju: %d, %d", p.sent, z.sent)
		}
	}
	razgovaraj(t, c, b)
	if !imaVerziju(t, c, tijekD1) || imaVerziju(t, c, tijekD2) {
		t.Error("c nema čitljivu verziju, ili ima nečitljivu")
	}
	if p, z := razgovaraj(t, c, b); p.sent != 0 || z.sent != 0 {
		t.Errorf("b i c i dalje šalju: %d, %d", p.sent, z.sent)
	}
	novija := stalnaVerzija("0190a000-0000-7000-8000-000000000109", "cvor-a", "ocitanja/16/2026", "r-19", `{"n":9}`)
	upisiStalno(t, a, novija)
	razgovaraj(t, b, a)
	razgovaraj(t, c, b)
	for _, s := range []*Service{b, c} {
		if !imaVerziju(t, s, novija.VersionID) {
			t.Errorf("%s nema noviju verziju", s.node.ID)
		}
	}
	// b ne jamči za nečitljivu, pa je c traži od drugih
	if k := rupeCvora(t, c)[kljucDrugog]; k.trazi != r(tijekD1, tijekD2) {
		t.Errorf("c traži %v", k.trazi)
	}
}

// Uvoz arhive i paketa: verzija koja ne ulazi nikad ide na popis odbijenog i
// u rupe, a ostale se upišu
func TestUvozVerzijeKojaNeUlazi(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c")
	b, c := cl[0], cl[1]
	prva := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "prva", `{"a":1}`)
	losa := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "losa", `{"a":1}`)
	treca := potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, "treca", `{"a":1}`)
	if n, err := osn.rec.Apply(ctxRub, []ledger.Version{prva, losa, treca}); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	provjeri := func(s *Service, ime string, razlog string) {
		t.Helper()
		if v := verzijeEntiteta(t, s, entitetProbe); len(v) != 2 || v[0].EntityID != "prva" || v[1].EntityID != "treca" {
			t.Errorf("%s: upisano %v", ime, v)
		}
		if k := rupeCvora(t, s)["ured-a"]; k.odbijeno != r(prva.VersionID, losa.VersionID) {
			t.Errorf("%s: rupa %v", ime, k)
		}
		zapisi, err := s.Odbijeno(ctxRub, 1)
		if err != nil || !slices.ContainsFunc(zapisi, func(z ZapisOdbijenog) bool { return z.Razlog == razlog && z.Broj == 1 }) {
			t.Errorf("%s: na popisu %v, %v", ime, zapisi, err)
		}
	}

	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := osn.ExportFile(ctxRub, put, []string{""}); err != nil {
		t.Fatal(err)
	}
	arhiva, err := sql.Open(upravljacArhive, put)
	if err != nil {
		t.Fatal(err)
	}
	defer arhiva.Close()
	if _, err := arhiva.Exec(`UPDATE record_versions SET created_at = ? WHERE entity_id = 'losa'`, nakraj.UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ImportFile(ctxRub, put); err != nil {
		t.Fatal(err)
	}
	provjeri(b, "arhiva", RazlogVrijemeIzvan)

	// u paketu: sadržaj koji ne odgovara potpisu
	if _, err := osn.db.Exec(`UPDATE record_versions SET payload = '{"a":2}' WHERE entity_id = 'losa'`); err != nil {
		t.Fatal(err)
	}
	_, paket := izvezi(t, osn, CopObuhvat{}, []string{""}, false)
	if _, err := c.UveziCop(ctxRub, paket); err != nil {
		t.Fatal(err)
	}
	provjeri(c, "paket", RazlogKrivPotpis)
}

// Verzija koju čvor ne uzima ni po kanalu ne pravi rupu uvozom
func TestUzKriveSamoPraceniKanali(t *testing.T) {
	o := odlukeUvoza{}.uzKrive([]ledger.Version{dolaznaD1, dolaznaD3}, func(kanal string) bool { return kanal == dolaznaD1.Channel })
	if len(o.bacio) != 1 || o.bacio[kljucDrugog].najveca != tijekD1 {
		t.Errorf("bacio %v", o.bacio)
	}
}

// Opoziv i članstvo koji su u knjizi samo u verziji s nečitljivim vremenom
// vrijede, ali drugima ne idu, pa ih računalo upiše kao svoju verziju
func TestPotvrdaSamoUNecitljivojVerziji(t *testing.T) {
	for _, kad := range []time.Time{nakraj, time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)} {
		osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-d")
		b, d := cl[0], cl[1]
		x := rubniCvor(t, "laptop-x")
		m, err := osn.network.Admit("laptop-x", x.javni(), "ured-a", MembershipValidity)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []struct {
			entitet string
			v       ledger.Version
		}{
			{EntityMemberships, clanstvoUVerziji(t, m)},
			{EntityOpozivi, opozivUVerziji(t, OpozivClanstva, d, osn, true)},
		} {
			upisiStalno(t, b, k.v)
			nastalaU(t, b, k.v.VersionID, kad)
			prije := len(verzijeEntiteta(t, b, k.entitet))
			for range 2 {
				if err := b.potvrdeZaTest(k.v); err != nil {
					t.Fatal(err)
				}
			}
			if n := len(verzijeEntiteta(t, b, k.entitet)) - prije; n != 1 {
				t.Errorf("%s: upisano %d", k.entitet, n)
			}
		}
		if pusta(t, b, d) || !pusta(t, b, x) {
			t.Error("opozvano računalo je član, ili primljeno nije")
		}
	}
}

// Zapisi mreže u verziji s nečitljivim vremenom ne odlučuju: zahtjev za
// obnovu, događaj s ključem, poslana obavijest i ranija ovlast
func TestZapisiMrezeUNecitljivojVerziji(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	zadnja := func(s *Service, entitet string) string {
		t.Helper()
		vv := verzijeEntiteta(t, s, entitet)
		if len(vv) == 0 {
			t.Fatalf("%s: nema verzija", entitet)
		}
		return vv[len(vv)-1].VersionID
	}
	mreza := b.NetworkInfo().PublicKey

	if _, err := b.ZatraziObnovu(ctxRub); err != nil {
		t.Fatal(err)
	}
	if da, err := b.zatrazenoOd(ctxRub, mreza, time.Now()); err != nil || !da {
		t.Fatal(da, err)
	}
	necitljivoU(t, b, zadnja(b, EntityZahtjeviObnove))
	if da, err := b.zatrazenoOd(ctxRub, mreza, time.Now()); err != nil || da {
		t.Errorf("zahtjev koji ne ide drugima zaustavlja novi: %v, %v", da, err)
	}
	if z, err := b.zahtjeviObnove(ctxRub, mreza); err != nil || len(z) != 0 {
		t.Errorf("zahtjevi: %v, %v", z, err)
	}

	if err := osn.ZabiljeziDogadjajKljuca(ctxRub, "administrator", "ovdje", "kopija"); err != nil {
		t.Fatal(err)
	}
	if n := len(osn.ObavijestiKljuca(ctxRub)); n != 1 {
		t.Fatalf("događaja %d", n)
	}
	necitljivoU(t, osn, zadnja(osn, EntityDogadjajiKljuca))
	if n := len(osn.ObavijestiKljuca(ctxRub)); n != 0 {
		t.Errorf("događaja iz nečitljive verzije %d", n)
	}

	osn.ZabiljeziObavijestiRoka(ctxRub, "primatelj", []ObavijestRoka{{Kljuc: "k"}})
	if !osn.poslana(ctxRub, "k", "primatelj") {
		t.Fatal("obavijest nije zapamćena")
	}
	necitljivoU(t, osn, zadnja(osn, EntityObavijestiRoka))
	if osn.poslana(ctxRub, "k", "primatelj") {
		t.Error("nečitljiva verzija zaustavlja obavijest")
	}

	for range 2 {
		if _, err := osn.IzdajOvlast(ctxRub, "laptop-b"); err != nil {
			t.Fatal(err)
		}
	}
	if !osn.imaRanijuOvlast(ctxRub, "laptop-b") {
		t.Fatal("ranija ovlast se ne vidi")
	}
	necitljivoU(t, osn, zadnja(osn, EntityOvlasti))
	if osn.imaRanijuOvlast(ctxRub, "laptop-b") {
		t.Error("nečitljiva verzija broji se kao ranija ovlast")
	}
}

// Brisanje kanala i rupe uz nečitljivu verziju na vrhu: zadnja je i dalje ona
// ispravna ispod nje
func TestBrisanjeIRupeUzNecitljivu(t *testing.T) {
	const kanal = "prijave/16/2026"
	s := rubniCvor(t, "laptop-a")
	ured := ledger.New(s.db, "cvor-a-ured")
	sadrzaj := map[string]string{"id": "p-1", "otisak": "fotografija-1"}
	losa := func(id, autor string, spomenik int) {
		t.Helper()
		v := potpisanaProbe(t, nil, autor, "prijave", id, `{}`)
		v.Channel = kanal
		upisiStalno(t, s, v)
		if _, err := s.db.Exec(`UPDATE record_versions SET archived = ?, created_at = ? WHERE version_id = ?`, spomenik, nakraj.UTC(), v.VersionID); err != nil {
			t.Fatal(err)
		}
	}
	upis := func(rec *ledger.Recorder, id string, spomenik bool) {
		t.Helper()
		f := rec.RecordIn
		if spomenik {
			f = rec.ArchiveIn
		}
		if _, err := f(ctxRub, s.db, kanal, "prijave", id, sadrzaj); err != nil {
			t.Fatal(err)
		}
	}
	// živa ovdje, a iza nje nečitljivo tuđe brisanje: dokument i dalje treba
	upis(s.rec, "p-ziva", false)
	losa("p-ziva", "cvor-a-ured", 1)
	// živa ovdje, a iza nje vlastita nečitljiva obrisana
	upis(s.rec, "p-ziva-2", false)
	losa("p-ziva-2", "laptop-a", 1)
	// ured je obrisao, a iza toga stoji nečitljiva živa: i dalje obrisano
	upis(s.rec, "p-obrisana", false)
	upis(ured, "p-obrisana", true)
	losa("p-obrisana", "cvor-a-ured", 0)
	// iza vlastite stoji nečitljiva iz kanala koji ostaje: spomenik ide odmah
	// iza vlastite, a ne iza nje
	upis(s.rec, "p-obrisana-2", false)
	time.Sleep(20 * time.Millisecond) // spomenik je milisekundu iza vlastite
	losa("p-obrisana-2", "cvor-a-ured", 0)
	if _, err := s.db.Exec(`UPDATE record_versions SET channel = '' WHERE entity_id = 'p-obrisana-2' AND node_id = 'cvor-a-ured'`); err != nil {
		t.Fatal(err)
	}
	upis(ured, "p-obrisana-2", true)
	probnoBrisanje(t, s)
	tx, err := s.db.BeginTx(ctxRub, nil)
	if err != nil {
		t.Fatal(err)
	}
	vlastito, err := s.vlastitoUKnjizi(ctxRub, tx, kanal, false, false)
	if err := errors.Join(err, tx.Rollback()); err != nil {
		t.Fatal(err)
	}
	for id, treba := range map[string]bool{"p-ziva": true, "p-ziva-2": true, "p-obrisana": false} {
		if got, err := s.trebaZapisuKojiOstaje(kanal, vlastito.spomenici)(ctxRub, "fotografija-1", "prijave", id); err != nil || got != treba {
			t.Errorf("%s: treba %v, %v", id, got, err)
		}
	}
	obrisiKanal(t, s, kanal)
	for id, spomenik := range map[string]bool{"p-ziva": false, "p-obrisana": true} {
		if v, err := s.rec.Latest(ctxRub, "prijave", id); err != nil || v == nil || v.Archived != spomenik || v.NodeID != "laptop-a" {
			t.Errorf("%s nakon brisanja: %+v, %v", id, v, err)
		}
	}
	var spomenik, necitljiva string
	if err := s.db.QueryRow(`SELECT (SELECT MAX(version_id) FROM record_versions WHERE entity_id = 'p-obrisana-2' AND node_id = 'laptop-a' AND archived = 1),
		(SELECT version_id FROM record_versions WHERE entity_id = 'p-obrisana-2' AND node_id = 'cvor-a-ured')`).Scan(&spomenik, &necitljiva); err != nil || spomenik >= necitljiva {
		t.Errorf("spomenik %s nije ispred nečitljive %s, %v", spomenik, necitljiva, err)
	}

	// rupe: verzija ispod nečitljive nije ispod granice, a ni početak čekanja
	// ne uzima nečitljivu
	c := rubniCvor(t, "laptop-c")
	upisiStalno(t, c, dolaznaD1, dolaznaD2)
	necitljivoU(t, c, tijekD2)
	izmedju := stalnaVerzija("0190a000-0000-7000-8000-000000000101", "cvor-a", "ocitanja/16/2026", "r", `{}`)
	izmedju.VersionID = "0190a000-0000-7000-8001-000000000000"
	necitljivaIznad := stalnaVerzija("0190a000-0000-7000-8002-000000000000", "cvor-a", "ocitanja/16/2026", "r-2", `{}`)
	upisiStalno(t, c, necitljivaIznad)
	necitljivoU(t, c, necitljivaIznad.VersionID)
	if c.popunjavaRupu(ctxRub, []ledger.Version{izmedju}) {
		t.Error("verzija iznad granice popunjava rupu")
	}
	if m := c.ispodUKnjizi(ctxRub, map[string]baceno{kljucDrugog: {najmanja: izmedju.VersionID, najveca: izmedju.VersionID}}); m[kljucDrugog] != tijekD1 {
		t.Errorf("ispod u knjizi: %v", m)
	}
}

// Isti zapis s nemogućim vremenom u knjizi dvaju računala, kao zadnja
// verzija: sva pokazuju istu, zadnju ispravnu, i ona ostaje i nakon
// sažimanja, pa je dobije i računalo koje dođe poslije.
func TestIstaZadnjaUzNemoguceVrijeme(t *testing.T) {
	for ime, kad := range map[string]time.Time{"godina 10000": nakraj, "godina 0": time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(ime, func(t *testing.T) {
			_, cl := mrezaPotvrda(t, "laptop-a", "laptop-b", "laptop-c", "laptop-d")
			a, b, c, d := cl[0], cl[1], cl[2], cl[3]
			prije := time.Now().Add(-60 * 24 * time.Hour)
			dobra := potpisanaProbe(t, a.node.key, "laptop-a", entitetProbe, "z-1", `{"a":"dobra"}`)
			dobra.CreatedAt = prije.UTC()
			var err error
			if dobra.Potpis, dobra.KljucAutora, err = syncnet.PotpisiVerziju(a.node.key, Protocol, PodaciVerzije(dobra)); err != nil {
				t.Fatal(err)
			}
			losa := potpisanaProbe(t, a.node.key, "laptop-a", entitetProbe, "z-1", `{"a":"losa"}`)
			iza := potpisanaProbe(t, a.node.key, "laptop-a", entitetProbe, "z-2", `{"a":"iza"}`)
			for _, s := range []*Service{a, b} {
				if n, err := s.rec.Apply(ctxRub, []ledger.Version{dobra, losa, iza}); n != 3 || err != nil {
					t.Fatal(n, err)
				}
				nastalaU(t, s, losa.VersionID, kad)
			}
			razgovaraj(t, c, a)
			for _, s := range []*Service{a, b} {
				if _, err := s.rec.Compact(ctxRub, time.Now().Add(-24*time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			razgovaraj(t, b, a)
			razgovaraj(t, d, a)
			for _, s := range []*Service{a, b, c, d} {
				if v, err := s.rec.Latest(ctxRub, entitetProbe, "z-1"); err != nil || v == nil || v.VersionID != dobra.VersionID {
					t.Errorf("%s: zadnja %+v, %v", s.node.ID, v, err)
				}
			}
		})
	}
}

// Uvoz pokvarene kopije verzije koju računalo već ima ispravnu ne upiše joj
// da je odbijena: za nju i dalje jamči drugima.
func TestUvozPokvareneKopijeKojuIma(t *testing.T) {
	osn, cl := mrezaPotvrda(t, "laptop-b")
	b := cl[0]
	var sve []ledger.Version
	for _, z := range []string{"prva", "losa", "treca"} {
		sve = append(sve, potpisanaProbe(t, osn.node.key, "ured-a", entitetProbe, z, `{"a":1}`))
	}
	for _, s := range []*Service{osn, b} {
		if n, err := s.rec.Apply(ctxRub, sve); n != 3 || err != nil {
			t.Fatal(n, err)
		}
	}
	if _, err := osn.db.Exec(`UPDATE record_versions SET payload = '{"a":2}' WHERE entity_id = 'losa'`); err != nil {
		t.Fatal(err)
	}
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := osn.ExportFile(ctxRub, put, []string{""}); err != nil {
		t.Fatal(err)
	}
	_, paket := izvezi(t, osn, CopObuhvat{}, []string{""}, false)
	for ime, uvezi := range map[string]func() error{
		"arhiva": func() error { _, err := b.ImportFile(ctxRub, put); return err },
		"paket":  func() error { _, err := b.UveziCop(ctxRub, paket); return err },
	} {
		if err := uvezi(); err != nil {
			t.Fatal(ime, err)
		}
		if k := rupeCvora(t, b)["ured-a"]; k.odbijeno != (raspon{}) {
			t.Errorf("%s: %v", ime, k)
		}
	}
	if v, err := b.rec.Latest(ctxRub, entitetProbe, "losa"); err != nil || string(v.Payload) != `{"a":1}` {
		t.Errorf("ispravna verzija: %+v, %v", v, err)
	}
	if _, err := b.db.Exec(`DROP TABLE record_versions`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.kojihNema(ctxRub, sve); err == nil {
		t.Error("greška čitanja knjige nije javljena")
	}
}
