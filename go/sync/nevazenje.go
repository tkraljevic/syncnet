package sync

import "time"

// ZastoNevazi kaže zašto članstvo ili ovlast za primanje ne vrijedi;
// prazno kad vrijedi. Rečenicu za korisnika piše aplikacija.
type ZastoNevazi string

const (
	// NevaziBezMreze: ovo računalo nije ni u jednoj mreži
	NevaziBezMreze ZastoNevazi = "bez_mreze"
	// NevaziNeispravanKljuc: ključ u članstvu se ne da pročitati
	NevaziNeispravanKljuc ZastoNevazi = "neispravan_kljuc"
	// NevaziProvjera: provjera članstva nije prošla; razlog je u Uzrok
	NevaziProvjera ZastoNevazi = "provjera"
	// NevaziIsteklo: članstvo je isteklo Do i pričuva je prošla;
	// računalo treba ponovno primiti u mrežu
	NevaziIsteklo ZastoNevazi = "isteklo"
	// NevaziIstekloKljucMreze: isto, ali za ovo računalo koje drži ključ
	// mreže, pa članstvo obnavlja samo
	NevaziIstekloKljucMreze ZastoNevazi = "isteklo_kljuc_mreze"
	// NevaziBezClanstva: računalo ima ovlast za primanje, a na ovom
	// računalu nema njegovog valjanog članstva
	NevaziBezClanstva ZastoNevazi = "bez_clanstva"
	// NevaziBezPotvrde: za računalo nema potvrde članstva
	NevaziBezPotvrde ZastoNevazi = "bez_potvrde"
	// NevaziClanstvoNecitljivo: popis članstava, ili baš članstvo tog
	// računala, nije se dalo pročitati, pa se ne zna ima li važeće članstvo
	NevaziClanstvoNecitljivo ZastoNevazi = "clanstvo_necitljivo"
	// NevaziOvlastPrije: ovlast vrijedi tek od Do
	NevaziOvlastPrije ZastoNevazi = "ovlast_prije"
	// NevaziOvlastIstekla: ovlast je istekla Do
	NevaziOvlastIstekla ZastoNevazi = "ovlast_istekla"
)

// Nevazenje je zašto članstvo ili ovlast ne vrijedi: vrsta, datum kad
// treba (Do) i greška provjere (Uzrok, uz NevaziProvjera). Ne ide u JSON;
// rečenicu u polje problem upisuje aplikacija.
type Nevazenje struct {
	ZastoNevazi ZastoNevazi
	Do          time.Time
	Uzrok       error
}
