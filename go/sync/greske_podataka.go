package sync

import (
	"errors"
	"fmt"
	"time"
)

// Greške s datotekama i podacima koje korisnik donese ili zatraži. Rečenicu
// za korisnika piše aplikacija; ovdje je samo kratak opis za dnevnik.
var (
	// ErrNijeZahtjev: datoteka nije zahtjev za primanje u mrežu, ili je iz
	// drugog izdanja programa
	ErrNijeZahtjev = errors.New("datoteka nije zahtjev za primanje u mrežu")
	// ErrNijePotvrda: datoteka nije potvrda primanja u mrežu, ili je iz
	// drugog izdanja programa
	ErrNijePotvrda = errors.New("datoteka nije potvrda primanja u mrežu")
	// ErrNijeKopijaKljuca: datoteka nije kopija ključa mreže
	ErrNijeKopijaKljuca = errors.New("datoteka nije kopija ključa mreže")
	// ErrObnovaNakonRoka: članstvo ovog računala više ne vrijedi ni u pričuvi,
	// pa druga računala s njim ne razmjenjuju i zahtjev za obnovu ne može stići
	ErrObnovaNakonRoka = errors.New("članstvo ovog računala više ne vrijedi ni u pričuvi, pa ga treba ponovno upariti")
)

// NovijiPaketError: COP paket je izdao noviji program, s inačicom paketa
// koju ovaj program ne čita (čita do CitaDo)
type NovijiPaketError struct {
	Inacica, CitaDo int
}

func (e *NovijiPaketError) Error() string {
	return fmt.Sprintf("inačica paketa %d, čita se do %d", e.Inacica, e.CitaDo)
}

// NeProduzujeError: obnova ne bi produljila članstvo računala barem za dan;
// članstvo vrijedi do Do, a novo bi vrijedilo do NovoDo
type NeProduzujeError struct {
	Racunalo   string
	Do, NovoDo time.Time
}

func (e *NeProduzujeError) Error() string {
	return fmt.Sprintf("%v: %s do %s, novo do %s", errNeProduzuje, e.Racunalo,
		e.Do.UTC().Format(time.DateOnly), e.NovoDo.UTC().Format(time.DateOnly))
}

// Is: NeProduzujeError je i errNeProduzuje
func (e *NeProduzujeError) Is(cilj error) bool { return cilj == errNeProduzuje }
