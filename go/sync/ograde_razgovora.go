package sync

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Ograde onoga što razgovor prima od druge strane i pamti. Ispravne poruke
// svih izdanja od 0.0.25 su daleko ispod njih: granica mreže danas ima
// desetke ključeva, delta je kod pošiljatelja ograđena na 32 MiB
// (najviseBajtovaDelte), sadržaj na 48 MiB, a pojedini sadržaj na 64 MiB
// (najveciSadrzajUPoruci), što je kao base64 oko 86 MiB.

// ogradePoruka je najveća primljena poruka po vrsti (razmjena.Conn.PrimiDo).
// Odbijenica stiže umjesto poruke koju razgovor čeka, pa dobiva njezinu
// ogradu. Vrsta koje nema u popisu prima se do razmjena.NajvecaPoruka.
var ogradePoruka = map[string]int64{
	kindFrontier:         8 << 20,
	kindGranicaOdbijenih: 8 << 20,
	kindRupe:             8 << 20,
	kindDelta:            64 << 20, // dvostruka ograda pošiljatelja
	kindZelje:            1 << 20,
	kindSadrzaj:          128 << 20,
	kindDone:             64 << 10,
}

// ogradaPoruke je najveća poruka vrste kind koju razgovor prima
func ogradaPoruke(kind string) int64 {
	if n, ok := ogradePoruka[kind]; ok {
		return n
	}
	return syncnet.NajvecaPoruka
}

// Ograda broja elemenata: svaki popis i mapa u poruci, na bilo kojoj
// dubini (razmjena.ProvjeriElemente). Bez nje delta od 64 MiB s elementima
// {} postane 22 milijuna verzija, oko 9 GB memorije. Ograda je broj koji
// ispravan pošiljatelj ne može prijeći unutar ograde bajtova:
//   - sadržaj: pošiljatelj šalje najviše najviseSadrzajaPoRazmjeni stavki
//     (od uvođenja sadržaja, 20. 9. 2026.);
//   - delta: pošiljatelj reže po bajtovima, ne po broju verzija
//     (NajviseVerzijaPoRazmjeni je po ključu autor|kanal), pa je ograda
//     koliko najkraćih ispravnih verzija stane u ogradu bajtova;
//   - ostale vrste: jedan element na najkraciElement bajtova ograde.
//
// Uz ograde je najveći popis delte oko 400.000 verzija (oko 80 MB), a
// granice oko 260.000 unosa.
const najkraciElement = 32

// dubinaStruktura je najveća dubina na kojoj poruke razgovora imaju popise
// i mape koji se slažu u strukture: popis verzija u delti, pravila u
// pretplatama granice, stavke sadržaja. Dublje je samo sirovi JSON
// (sadržaj zapisa), koji se prepiše bez slaganja i smije biti dug.
const dubinaStruktura = 3

// najkracaVerzija je najkraća verzija kakvu šalje ispravan pošiljatelj:
// sva polja bez omitempty su uvijek tu, oznaka verzije ima 36 znakova, a
// entitet, zapis i autor nisu prazni (ledger.ProvjeriPrimljenu)
var najkracaVerzija = func() int {
	b, err := json.Marshal(ledger.Version{VersionID: strings.Repeat("0", 36), Entity: "a", EntityID: "a", NodeID: "a"})
	if err != nil {
		panic(err) // ledger.Version su nizovi, broj i vrijeme, pa Marshal ne pada
	}
	return len(b)
}()

// najviseElemenata je najviše elemenata u svakom popisu i mapi poruke
// vrste kind
func najviseElemenata(kind string) int {
	switch kind {
	case kindSadrzaj:
		return najviseSadrzajaPoRazmjeni
	case kindDelta:
		return int(ogradaPoruke(kind)) / najkracaVerzija
	}
	return int(ogradaPoruke(kind) / najkraciElement)
}

const (
	// najduljiRazlog je koliko se bajtova razloga odbijenice druge strane
	// pamti i prikazuje
	najduljiRazlog = 512
	// najduljiProgram je koliko se bajtova izdanja i oznake gradnje druge
	// strane pamti (npr. 0.0.47-alfa, 0.0.47-alfa+606a83d5)
	najduljiProgram = 128
	// najduljaGreska je koliko se bajtova greške razgovora pamti i
	// prikazuje
	najduljaGreska = 1024
	// najviseKljucevaGranice: granica druge strane s više ključeva ne
	// pamti se uz stanje razmjene
	najviseKljucevaGranice = 4096
	// najduljiKljucGranice i najduljaVrijednostGranice: najdulji ključ
	// granice (autor ili autor|kanal) i vrijednost koji se pamte; oznaka
	// verzije ima 36 znakova (UUIDv7)
	najduljiKljucGranice      = 256
	najduljaVrijednostGranice = 64
)

// skrati vraća najviše n bajtova teksta, rezano na granici znaka
func skrati(tekst string, n int) string {
	if len(tekst) <= n {
		return tekst
	}
	for n > 0 && !utf8.RuneStart(tekst[n]) {
		n--
	}
	return tekst[:n]
}

// skracenaGreska je greška razgovora čiji je tekst predug za stanje razmjene
// i dnevnik; errors.Is i errors.As i dalje vide izvornu grešku
type skracenaGreska struct{ err error }

func (e skracenaGreska) Error() string { return skrati(e.err.Error(), najduljaGreska) + "…" }

func (e skracenaGreska) Unwrap() error { return e.err }

// ograniciGresku ostavi grešku kakva jest kad joj je tekst kratak, a inače
// je omota da se tekst skrati
func ograniciGresku(err error) error {
	if err == nil || len(err.Error()) <= najduljaGreska {
		return err
	}
	return skracenaGreska{err}
}

// granicaZaPamcenje je granica druge strane kakva se pamti uz stanje
// razmjene (za „prima se još” i zaostatak na pločici): samo ključevi
// i vrijednosti ispravne duljine. Granica s više od najviseKljucevaGranice
// takvih ključeva ne pamti se (nil).
func granicaZaPamcenje(granica map[string]string) map[string]string {
	if granica == nil {
		return nil
	}
	out := make(map[string]string, min(len(granica), najviseKljucevaGranice))
	for k, v := range granica {
		if !kljucZaPamcenje(k, v) {
			continue
		}
		if len(out) == najviseKljucevaGranice {
			return nil
		}
		out[k] = v
	}
	return out
}

// kljucZaPamcenje: ni ključ (autor, ili autor|kanal) ni vrijednost nisu
// prazni ni predugi
func kljucZaPamcenje(k, v string) bool {
	return k != "" && v != "" && len(k) <= najduljiKljucGranice && len(v) <= najduljaVrijednostGranice
}

// najvecaVerzija je najveća verzija, zapisana kao JSON za slanje, koju ovaj
// čvor upisuje iz razmjene i šalje dalje: sama u delti, s omotnicom, stane
// u ogradu delte primatelja (ogradaPoruke). Pošiljatelj prvu verziju delte
// šalje uvijek, pa bi veća zaustavila svaku razmjenu s primateljem od
// 0.0.47. JSON za slanje zna biti i šest puta dulji od primljenog (znakovi
// <, > i & idu kao \u003c), pa se mjeri kako se šalje.
var najvecaVerzija = int(ogradePoruka[kindDelta]) - 1<<20

// prevelikaVerzija javlja da verzija zapisana za slanje prelazi
// najvecaVerzija. Verzija kojoj ni šest puta dulji tekst ne bi prešao
// ogradu ne zapisuje se.
func prevelikaVerzija(v ledger.Version) bool {
	sirovo := len(v.Payload) + len(v.Entity) + len(v.EntityID) + len(v.NodeID) + len(v.Channel) + len(v.Supersedes) + len(v.VersionID)
	if 6*sirovo+512 <= najvecaVerzija {
		return false
	}
	b, err := json.Marshal(v)
	return err == nil && len(b) > najvecaVerzija
}
