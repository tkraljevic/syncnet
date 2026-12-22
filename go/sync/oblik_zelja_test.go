package sync

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnepretplate"
)

// Zaključava bajtove granice s pretplatama (wants) kakvi idu žicom: prati sve,
// ne prati ništa (prazna tablica pretplata, pa bez "rules") i pravila po
// sektoru, po području s razinom pregled i rokom 90 dana, za arhivu i s
// godinama. Pretplate se upišu u tablicu (AddSubscription), pročitaju kao za
// razgovor (CurrentWants) i omotaju kao u razgovoru (syncnet.NewEnvelope). Uz
// to dekodiranje tuđe granice: "rules":null je bez pravila, a nepoznato polje
// se zanemari. Pravila su neproziran JSON aplikacije, pa se tuđa granica
// uspoređuje ponovno zapisana (json.Marshal), a tip pravila znaju samo
// upisiProbnaPravila i pravilaTudeGranice.
func TestOblikZeljaUGranici(t *testing.T) {
	s := rubniCvor(t, "laptop-zelje")
	granica := func() string {
		t.Helper()
		w, err := s.CurrentWants(ctxRub)
		if err != nil {
			t.Fatal(err)
		}
		e, err := syncnet.NewEnvelope(kindFrontier, frontierMsg{
			Frontier: map[string]string{"ured-a": "0190a000-0000-7000-8000-000000000301"},
			Wants:    &w, Program: "0.0.75-alfa", Gradnja: "0.0.75-alfa (fa8d5139)",
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(e.Payload)
	}
	const pocetak = `{"frontier":{"ured-a":"0190a000-0000-7000-8000-000000000301"},"wants":`
	const kraj = `,"program":"0.0.75-alfa","gradnja":"0.0.75-alfa (fa8d5139)"}`

	s.SetWantsAll(true)
	if g := granica(); g != pocetak+`{"all":true}`+kraj {
		t.Errorf("prati sve:\n%s", g)
	}
	s.SetWantsAll(false)
	if g := granica(); g != pocetak+`{"all":false}`+kraj {
		t.Errorf("bez pretplata:\n%s", g)
	}
	upisiProbnaPravila(t, s)
	if g := granica(); g != pocetak+`{"all":false,"rules":[`+
		`{"id":1,"kind":"ocitanja","sector_id":"P","area_id":0,"year_from":0,"year_to":0,"razina":"sve"},`+
		`{"id":2,"kind":"dnevnici","sector_id":"","area_id":16,"year_from":0,"year_to":0,"razina":"pregled","drzi_dana":90},`+
		`{"id":3,"kind":"arhiva","sector_id":"","area_id":16,"year_from":0,"year_to":0,"razina":"sve"},`+
		`{"id":4,"kind":"","sector_id":"","area_id":3,"year_from":2025,"year_to":2026,"razina":"sve"}]}`+kraj {
		t.Errorf("s pravilima:\n%s", g)
	}

	// tuđa granica, ponovno zapisana: "rules":null mora dati granicu bez
	// rules (ne "rules":null), a nepoznato polje uz all nestane
	tuda := func(payload string) *Wants {
		t.Helper()
		var f frontierMsg
		if err := (syncnet.Envelope{Kind: kindFrontier, Payload: json.RawMessage(payload)}).Decode(&f); err != nil {
			t.Fatalf("%s: %v", payload, err)
		}
		return f.Wants
	}
	for _, d := range []struct{ ime, payload, treba string }{
		{"bez wants", `{"frontier":{}}`, `null`},
		{"rules null", `{"frontier":{},"wants":{"all":false,"rules":null}}`, `{"all":false}`},
		{"nepoznato polje uz all", `{"frontier":{},"wants":{"all":true,"novo":1}}`, `{"all":true}`},
	} {
		b, err := json.Marshal(tuda(d.payload))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != d.treba {
			t.Errorf("%s: wants %s, treba %s", d.ime, b, d.treba)
		}
	}
	// nepoznato polje u pravilu se zanemari: pravila kako ih čvor razumije
	w := tuda(`{"frontier":{},"wants":{"all":false,"novo":1,"rules":[{"id":7,"kind":"prijave","area_id":5,"novo":"x"}]}}`)
	if w == nil || w.All {
		t.Fatalf("nepoznato polje u pravilu: wants %+v", w)
	}
	b, err := json.Marshal(pravilaTudeGranice(t, *w))
	if err != nil {
		t.Fatal(err)
	}
	if g, treba := string(b), `[{"id":7,"kind":"prijave","sector_id":"","area_id":5,"year_from":0,"year_to":0}]`; g != treba {
		t.Errorf("nepoznato polje u pravilu:\n  %s\ntreba\n  %s", g, treba)
	}
}

// upisiProbnaPravila upiše pravila kao na stranici Pretplate: po sektoru
// (" p " postaje "P"), po području s razinom pregled i rokom 90 dana, za
// arhivu i s godinama. Jedino mjesto u testu koje zna tip pravila za upis.
func upisiProbnaPravila(t *testing.T, s *Service) {
	t.Helper()
	for _, p := range []ispitnepretplate.Subscription{
		{Kind: "ocitanja", SectorID: " p "},
		{Kind: "dnevnici", AreaID: 16, Razina: ispitnepretplate.RazinaPregled, DrziDana: 90},
		{Kind: "arhiva", AreaID: 16},
		{Kind: "", AreaID: 3, YearFrom: 2025, YearTo: 2026},
	} {
		if _, err := pretplateNa(s).AddSubscription(ctxRub, p); err != nil {
			t.Fatal(err)
		}
	}
}

// pravilaTudeGranice su pravila iz tuđe granice: rules je neproziran JSON, pa
// ga pročita tip probnih pretplata
func pravilaTudeGranice(t *testing.T, w Wants) []ispitnepretplate.Subscription {
	t.Helper()
	var rules []ispitnepretplate.Subscription
	if err := json.Unmarshal(w.Rules, &rules); err != nil {
		t.Fatal(err)
	}
	return rules
}

// pravilaIz su probna pravila kao JSON u omotnici pretplata, kako ih razmjena
// nosi
func pravilaIz(rules []ispitnepretplate.Subscription) json.RawMessage {
	b, err := json.Marshal(rules)
	if err != nil {
		panic(err)
	}
	return b
}

// Zaključava da tuđa granica s neispravnim pravilima ("rules":"x") sruši
// razgovor odmah, za obje uloge: čvor nakon nje ne pošalje ništa (ni svoju
// granicu kad je pozvani), ne upiše ništa u knjigu, a razgovor vrati grešku.
// Tekst greške, djelomično dekodirana granica i ono što se iz nje zapamti u
// peer_sync nisu zaključani.
func TestNeispravnaPravilaOdbijajuGranicu(t *testing.T) {
	a, b := cistiPar(t)
	losa := syncnet.Envelope{Kind: kindFrontier,
		Payload: json.RawMessage(`{"frontier":{},"wants":{"all":false,"rules":"x"},"program":"0.0.38-alfa"}`)}
	for _, pozivatelj := range []bool{true, false} {
		samoV1(t, b)
		b.SetSpremiste(nil)
		potezi := []potez{saljeSirovo("granica s rules x", losa), cita(krajVeze)}
		if pozivatelj {
			potezi = append([]potez{cita(granicaV1)}, potezi...)
		}
		dobiveno := snimiTijek(t, b, a, razgovor{pozivatelj: pozivatelj, potezi: potezi})
		var ocekivano []string
		for _, p := range potezi {
			ocekivano = append(ocekivano, p.ocekuje)
		}
		ocekivano = append(ocekivano, "ishod applied=0 sent=0 err=(greška)", "(granica)", obicno, "knjiga v1")
		if len(dobiveno) == len(ocekivano) {
			const ishod = "ishod applied=0 sent=0 err="
			i := len(potezi)
			if strings.HasPrefix(dobiveno[i], ishod) && dobiveno[i] != ishod+"nil" && !strings.HasPrefix(dobiveno[i], ishod+"kraj veze") {
				dobiveno[i] = ocekivano[i]
			}
			if strings.HasPrefix(dobiveno[i+1], "granica ") {
				dobiveno[i+1] = ocekivano[i+1]
			}
		}
		if !slices.Equal(dobiveno, ocekivano) {
			t.Errorf("%s: zapis razgovora se razlikuje (- očekivano, + dobiveno)\n%s", uloga(pozivatelj), razlikaZapisa(ocekivano, dobiveno))
		}
	}
}
