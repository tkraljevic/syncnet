package syncnet

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
)

// ErrPreviseElemenata: poruka razmjene ima popis ili mapu s više elemenata
// nego što ih ispravan pošiljatelj šalje (ProvjeriElemente)
var ErrPreviseElemenata = errors.New("poruka razmjene ima previše elemenata")

// previseElemenata kaže i koliko je dopušteno; errors.Is je prepoznaje kao
// ErrPreviseElemenata
type previseElemenata struct{ ograda int }

func (e previseElemenata) Error() string {
	return fmt.Sprintf("poruka razmjene ima popis ili mapu s više od %d elemenata", e.ograda)
}

func (e previseElemenata) Is(cilj error) bool { return cilj == ErrPreviseElemenata }

// ProvjeriElemente javlja grešku kad neki popis ili mapa do dubine dubina
// (vanjski objekt poruke je dubina 1) ima više od najvise elemenata. Ograda
// bajtova poruke tu ne pomaže: json.Unmarshal složi cijeli popis u
// memoriji prije ikakve provjere, a element od dva-tri bajta (`{},`)
// postane struktura od stotinjak bajtova, pa poruka od 64 MiB zauzme više
// GB. Provjera samo čita tokene i ne zauzima memoriju po elementu.
//
// Dublje se ne broji: tamo je ono što se prima kao sirovi JSON
// (json.RawMessage, npr. sadržaj zapisa), a to se ne slaže u strukture,
// nego samo prepiše, i smije imati dugačke popise (geometrija).
//
// JSON koji se ne da pročitati ovdje prolazi: istu grešku javi dekodiranje,
// na istom mjestu i prije nego što išta složi. Ponovljena imena i
// neispravan UTF-8 provjera pušta jer ih pušta i json.Unmarshal; inače bi
// takav početak poruke prekinuo provjeru, a dekodiranje bi išlo dalje.
func ProvjeriElemente(sirovo []byte, najvise, dubina int) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(sirovo), // Buffer: čita se bez kopije
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	for {
		if sljedeci(dec, dubina) != nil {
			return nil // kraj ili pokvaren JSON (vidi gore)
		}
		if elemenata(dec) > int64(najvise) {
			return previseElemenata{najvise}
		}
	}
}

// sljedeci pročita sljedeći token, a popis ili mapu dublje od dubina
// preskoči cijelu, bez brojanja
func sljedeci(dec *jsontext.Decoder, dubina int) error {
	if k := dec.PeekKind(); (k == '[' || k == '{') && dec.StackDepth() >= dubina {
		return dec.SkipValue()
	}
	_, err := dec.ReadToken()
	return err
}

// elemenata je broj dosad pročitanih elemenata popisa ili mape u kojoj
// dekoder stoji; ime i vrijednost u mapi su jedan element
func elemenata(dec *jsontext.Decoder) int64 {
	vrsta, n := dec.StackIndex(dec.StackDepth())
	if vrsta == jsontext.KindBeginObject {
		return n / 2
	}
	return n
}
