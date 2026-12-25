package sync

import (
	"errors"
	"maps"
	"path/filepath"
	"testing"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// tragoviUvoza je broj redaka tablica u kojima uvoz ostavlja trag
func tragoviUvoza(t *testing.T, s *Service) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tablica := range []string{"record_versions", "rupe_knjige", "opozivi", "razmjena_odbijeno"} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + tablica).Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[tablica] = n
	}
	return out
}

// Arhiva jednog područja, u kojoj članstava nema: kad se ona ne daju pročitati
// ni iz baze, uvoz stane s greškom i ne upiše ništa, ni zapise koji potpis ne
// trebaju. Ponovljeni uvoz upiše sve.
func TestUvozArhiveBezClanstava(t *testing.T) {
	a := rubnaMreza(t, "ured-a")
	b := primateljOd(t, a)
	kanal := "ocitanja/16/2026"
	bezPotpisa := potpisanaProbe(t, nil, "staro-racunalo", entitetProbe, "bez-potpisa", `{"cm":1}`)
	bezPotpisa.Channel = kanal
	verzije := []ledger.Version{bezPotpisa, potpisanaU(t, a.node.key, a.node.ID, kanal, "potpisana")}
	if n, err := a.rec.Apply(ctxRub, verzije); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	put := filepath.Join(t.TempDir(), "arhiva.db")
	if _, err := a.ExportFile(ctxRub, put, []string{kanal}); err != nil {
		t.Fatal(err)
	}

	prije := tragoviUvoza(t, b)
	if _, err := b.db.Exec(`ALTER TABLE memberships RENAME TO sklonjena`); err != nil {
		t.Fatal(err)
	}
	if rep, err := b.ImportFile(ctxRub, put); !errors.Is(err, errPodaciMreze) || rep.Applied != 0 {
		t.Errorf("uvoz bez članstava: %d, %v", rep.Applied, err)
	}
	if poslije := tragoviUvoza(t, b); !maps.Equal(prije, poslije) {
		t.Errorf("uvoz koji je stao ostavio je trag: prije %v, poslije %v", prije, poslije)
	}

	if _, err := b.db.Exec(`ALTER TABLE sklonjena RENAME TO memberships`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ImportFile(ctxRub, put); err != nil {
		t.Fatal(err)
	}
	for _, v := range verzije {
		if procitaniRedak(t, b, v.VersionID) == nil {
			t.Errorf("%s nije u knjizi nakon ponovljenog uvoza", v.EntityID)
		}
	}
}
