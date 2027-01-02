package sync

// Vremena u potvrdama (članstvo, ovlast, opoziv). Ovo računalo ne upisuje
// vremena koja se ne daju pročitati. Što je s retkom koji takvo ima, piše u
// necitljive_potvrde.go.

import (
	"fmt"
	"strings"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// necitljivoVrijeme je greška čitanja jednog retka tablice: u njemu je
// vrijeme koje je upisao program, ali se ne da pročitati (godina izvan
// ledger.IspravnoVrijeme, zona bez imena). Ostali stupci jesu pročitani.
type necitljivoVrijeme struct{ tablica, id, tekst string }

func (n *necitljivoVrijeme) Error() string {
	return fmt.Sprintf("%s: zapis %.80q ima vrijeme %.80q koje se ne da pročitati", n.tablica, n.id, n.tekst)
}

// citljivo je greška *necitljivoVrijeme kad se neko od vremena retka ne da
// pročitati, inače nil. Tekst koji uopće nije vrijeme je druga greška: takav
// redak nije mogao nastati upisom, pa je baza pokvarena.
func citljivo(tablica, id string, vremena ...ledger.VrijemeIzBaze) error {
	for _, v := range vremena {
		if v.Necitljivo == "" {
			continue
		}
		if !pocinjeGodinom(v.Necitljivo) {
			return fmt.Errorf("%s: zapis %.80q umjesto vremena ima %.80q", tablica, id, v.Necitljivo)
		}
		return &necitljivoVrijeme{tablica, id, v.Necitljivo}
	}
	return nil
}

// pocinjeGodinom: tekst počinje kao vrijeme koje upisuje program, godinom od
// najmanje četiri znamenke (prije nulte s minusom) i crticom iza nje
func pocinjeGodinom(tekst string) bool {
	godina, _, ima := strings.Cut(strings.TrimPrefix(tekst, "-"), "-")
	return ima && len(godina) >= 4 && strings.Trim(godina, "0123456789") == ""
}

// vremenaOvlasti, vremenaClanstva i vremenaOpoziva: sva se vremena potvrde
// mogu upisati u bazu i iz nje pročitati (ledger.IspravnoVrijeme)
func vremenaOvlasti(o syncnet.Ovlast) bool {
	return ledger.IspravnoVrijeme(o.IssuedAt) && ledger.IspravnoVrijeme(o.ExpiresAt)
}

func vremenaClanstva(m syncnet.Membership) bool {
	return ledger.IspravnoVrijeme(m.IssuedAt) && ledger.IspravnoVrijeme(m.ExpiresAt) && (m.Primatelj == nil || vremenaOvlasti(*m.Primatelj))
}

func vremenaOpoziva(op Opoziv) bool {
	return ledger.IspravnoVrijeme(op.IssuedAt) && ledger.IspravnoVrijeme(op.OpozvanoAt)
}
