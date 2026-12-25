package syncnet

import "time"

// Rokovi poruke. Rok teče dok bajtovi stoje, a ne za cijelu poruku: velika
// poruka na sporoj vezi putuje minutama, pa bi inače bila prekinuta usred
// prijenosa i svaki idući razgovor počeo bi istom porukom. Cijeli razgovor
// ipak ima kraj, da strana koja šalje ili čita bajt po bajt ne drži mjesto
// razmjene bez kraja.
//
// Oba računala gledaju samo svoje rokove. Starije mjeri cijelu poruku (60 s
// slanje, 120 s primanje), pa velika poruka sporom vezom prolazi tek kad novo
// pravilo imaju obje strane.
const (
	// mirPisanja je koliko se najdulje čeka da druga strana uzme idući komad
	mirPisanja = 60 * time.Second
	// mirCitanja je koliko se najdulje čeka na iduće bajtove; dulji je jer
	// druga strana prije odgovora upisuje ono što je primila
	mirCitanja = 120 * time.Second
	// najduljiRazgovor pokriva najveći uobičajeni razgovor (verzije i sadržaj
	// u oba smjera, oko 200 MB) i na vezi od pola megabita u sekundi
	najduljiRazgovor = time.Hour
	// komadPisanja je koliko se piše odjednom, uz novi rok za svaki komad;
	// toliko najviše stane u jedan zapis TLS-a, pa se na žici ništa ne mijenja
	komadPisanja = 16 << 10
)

// rokPoruke je trenutak do kojeg se čeka idući bajt: mir od sada, a najdalje
// kraj razgovora
func (b *brojiloVeze) rokPoruke(mir time.Duration) time.Time {
	if rok := time.Now().Add(mir); rok.Before(b.kraj) {
		return rok
	}
	return b.kraj
}
