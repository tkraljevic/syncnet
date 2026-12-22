package sync

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Dnevnik razmjene piše datum u zoni koju zada aplikacija, a bez nje u
// UTC-u. Zahtjev poslan pola sata prije ponoći po UTC-u u Zagrebu je već
// sljedeći dan.
func TestDnevnikPiseDatumUZadanojZoni(t *testing.T) {
	zagreb, err := time.LoadLocation("Europe/Zagreb")
	if err != nil {
		t.Fatal(err)
	}
	z := ZahtjevObnove{NodeID: "laptop-a", Kad: time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC), Potpis: "p1"}
	for _, p := range []struct {
		zona  *time.Location
		datum string
	}{
		{nil, "31. 12. 2026."},
		{zagreb, "1. 1. 2027."},
	} {
		s := &Service{}
		if p.zona != nil {
			s.PostaviZonuDnevnika(p.zona)
		}
		dnevnik := zapisDnevnika(t)
		s.javiObnovu(z, "članstva", errors.New("baza je zauzeta"))
		ocekivano := "obnova članstva računala laptop-a na zahtjev od " + p.datum + " nije uspjela: baza je zauzeta"
		if !strings.Contains(dnevnik.String(), ocekivano) {
			t.Errorf("zona %v: u dnevniku %q, očekivano %q", s.ZonaDnevnika(), dnevnik.String(), ocekivano)
		}
	}
}
