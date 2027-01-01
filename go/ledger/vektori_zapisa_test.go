package ledger

// Zajednički vektori za vrijeme u zapisu (vrijeme_zapisa.go): isti red mora dati
// isti ishod u Gou i u Rustu. Zapiši ih uz SYNCNET_VEKTORI_PISI=1.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

const datotekaVektoraZapisa = "../../vektori/vektori-vremena-zapisa.json"

type vektorVremenaZapisa struct {
	Opis     string `json:"opis"`
	Oznaka   string `json:"version_id"`
	Entity   string `json:"entity"`
	Archived bool   `json:"archived"`
	Sadrzaj  string `json:"payload"`
	Ishod    string `json:"ishod"` // prima ili zapis-ispred
}

type vektoriVremenaZapisa struct {
	Ulaz struct {
		Sada             string `json:"sada"`  // sat primatelja
		Vrsta            string `json:"vrsta"` // jedina vrsta kojoj je zadano vrijeme
		Polje            string `json:"polje"` // polje sadržaja s vremenom, RFC 3339
		NajviseUnaprijed int64  `json:"najviseUnaprijedMs"`
	} `json:"ulaz"`
	Primjeri []vektorVremenaZapisa `json:"primjeri"`
}

func izradiVektoreZapisa(t *testing.T) []byte {
	t.Helper()
	var v vektoriVremenaZapisa
	sada := time.Unix(1760000000, 0).UTC() // kao u ostalim vektorima
	napisana := sada.Add(-24 * time.Hour)
	v.Ulaz.Sada, v.Ulaz.Vrsta, v.Ulaz.Polje, v.Ulaz.NajviseUnaprijed = sada.Format(time.RFC3339), "proba", "kad", NajviseUnaprijed.Milliseconds()
	kad := func(pomak time.Duration, zona *time.Location) string {
		return `{"kad":"` + napisana.Add(pomak).In(zona).Format(time.RFC3339Nano) + `"}`
	}
	istok, zapad := time.FixedZone("", 5*3600+1800), time.FixedZone("", -5*3600)
	const prima, ispred = "prima", "zapis-ispred"
	for i, p := range []struct{ opis, vrsta, sadrzaj, ishod string }{
		{"vrijeme zapisa prije oznake", "proba", kad(-time.Minute, time.UTC), prima},
		{"isto vrijeme", "proba", kad(0, time.UTC), prima},
		{"točno pet minuta ispred oznake", "proba", kad(NajviseUnaprijed, time.UTC), prima},
		{"pet minuta i nanosekunda ispred oznake", "proba", kad(NajviseUnaprijed+time.Nanosecond, time.UTC), ispred},
		{"pet minuta i milisekunda ispred oznake", "proba", kad(NajviseUnaprijed+time.Millisecond, time.UTC), ispred},
		{"dva sata ispred oznake, a prije sata primatelja", "proba", kad(2*time.Hour, time.UTC), ispred},
		{"godinu ispred oznake", "proba", kad(365*24*time.Hour, time.UTC), ispred},
		{"točno pet minuta ispred, u drugoj zoni", "proba", kad(NajviseUnaprijed, istok), prima},
		{"pet minuta i sekunda ispred, u drugoj zoni", "proba", kad(NajviseUnaprijed+time.Second, zapad), ispred},
		{"godina 9999 u svojoj zoni, 10000 u UTC-u", "proba", `{"kad":"9999-12-31T23:30:00-05:00"}`, ispred},
		{"godina 0", "proba", `{"kad":"0000-06-01T00:00:00Z"}`, prima},
		{"bez vremena", "proba", `{"naziv":"a"}`, prima},
		{"vrijeme je null", "proba", `{"kad":null}`, prima},
		{"vrijeme je broj", "proba", `{"kad":4102444800}`, prima},
		{"tekst koji nije vrijeme", "proba", `{"kad":"2100-01-01"}`, prima},
		{"sadržaj nije objekt", "proba", `["2100-01-01T00:00:00Z"]`, prima},
		{"vrsta kojoj vrijeme nije zadano", "stavke", kad(365*24*time.Hour, time.UTC), prima},
		{"vrsta istog imena s velikim slovom", "Proba", kad(365*24*time.Hour, time.UTC), prima},
	} {
		v.Primjeri = append(v.Primjeri, vektorVremenaZapisa{Opis: p.opis, Entity: p.vrsta, Sadrzaj: p.sadrzaj, Ishod: p.ishod,
			Oznaka: oznakaU(napisana, fmt.Sprintf("%012x", i+1))})
	}
	v.Primjeri = append(v.Primjeri, vektorVremenaZapisa{Opis: "uklonjen zapis, sat ispred oznake", Entity: "proba", Archived: true,
		Sadrzaj: kad(time.Hour, time.UTC), Ishod: ispred, Oznaka: oznakaU(napisana, "0000000000ff")})
	for _, p := range v.Primjeri {
		// ishod ne ovisi o satu primatelja
		for _, sat := range []time.Time{sada, sada.AddDate(100, 0, 0)} {
			err := ProvjeriPrimljenu(Version{VersionID: p.Oznaka, Entity: p.Entity, EntityID: "z", NodeID: "racunalo-b",
				Archived: p.Archived, Payload: json.RawMessage(p.Sadrzaj)}, "racunalo-a", sat)
			if (p.Ishod == ispred) != errors.Is(err, ErrZapisIspredOznake) || (p.Ishod == prima) != (err == nil) {
				t.Errorf("%s, sat %s: %v, a ishod je %s", p.Opis, sat, err, p.Ishod)
			}
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestVektoriVremenaZapisa(t *testing.T) {
	vrijemeProbe(t)
	izradeni := izradiVektoreZapisa(t)
	if os.Getenv("SYNCNET_VEKTORI_PISI") == "1" {
		if err := os.WriteFile(datotekaVektoraZapisa, izradeni, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	zapisano, err := os.ReadFile(datotekaVektoraZapisa)
	if err != nil {
		t.Fatalf("zapisa vektora nema (%v); prvi put ga zapiši uz SYNCNET_VEKTORI_PISI=1", err)
	}
	if !bytes.Equal(izradeni, zapisano) {
		t.Fatalf("vektori više nisu isti kao u %s: promijenilo se koje se verzije primaju", datotekaVektoraZapisa)
	}
}
