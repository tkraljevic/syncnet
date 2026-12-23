package sync

import "time"

// VrstaUpozorenja kaže o čemu je upozorenje na ploči razmjene; rečenicu
// piše aplikacija
type VrstaUpozorenja string

// Vrste upozorenja na ploči razmjene, s poljima Upozorenja koja nose
const (
	UpozorenjeBezMreze          VrstaUpozorenja = "bez_mreze"           // ovo računalo nije ni u jednoj mreži
	UpozorenjeBezRacunala       VrstaUpozorenja = "bez_racunala"        // nema nijednog poznatog računala
	UpozorenjeRucnaRazmjena     VrstaUpozorenja = "rucna_razmjena"      // automatska razmjena je isključena
	UpozorenjeNijednaRazmjena   VrstaUpozorenja = "nijedna_razmjena"    // još nijedna razmjena nije uspjela
	UpozorenjeDugoBezRazmjene   VrstaUpozorenja = "dugo_bez_razmjene"   // Kad: zadnja uspješna razmjena
	UpozorenjeNijeClan          VrstaUpozorenja = "nije_clan"           // Racunalo, Clanstvo
	UpozorenjeNeOdgovara        VrstaUpozorenja = "ne_odgovara"         // Racunalo, Broj pokušaja, Kad zadnji odgovor (nula: nikad)
	UpozorenjeBezAdrese         VrstaUpozorenja = "bez_adrese"          // Racunalo
	UpozorenjeDrugiProgram      VrstaUpozorenja = "drugi_program"       // Racunalo, Program (njegov), Nas
	UpozorenjeProgramBezIzdanja VrstaUpozorenja = "program_bez_izdanja" // Racunalo, Nas
	UpozorenjeBezJavneAdrese    VrstaUpozorenja = "bez_javne_adrese"    // nijedno računalo nema javnu adresu
	UpozorenjeNeispravniZapisi  VrstaUpozorenja = "neispravni_zapisi"   // Broj zapisa koje razmjena ne šalje
	// rokovi članstva i ovlasti ovog računala, Do je rok
	UpozorenjeClanstvoIstjece        VrstaUpozorenja = "clanstvo_istjece"
	UpozorenjeClanstvoUPricuvi       VrstaUpozorenja = "clanstvo_u_pricuvi"
	UpozorenjeClanstvoIsteklo        VrstaUpozorenja = "clanstvo_isteklo"
	UpozorenjeClanstvoKljucaUPricuvi VrstaUpozorenja = "clanstvo_kljuca_u_pricuvi" // računalo drži ključ mreže
	UpozorenjeClanstvoKljucaIsteklo  VrstaUpozorenja = "clanstvo_kljuca_isteklo"   // računalo drži ključ mreže
	UpozorenjeOvlastIstjece          VrstaUpozorenja = "ovlast_istjece"
	UpozorenjeOvlastIstekla          VrstaUpozorenja = "ovlast_istekla"
	// drugi članovi: Racunala s rokom članstva
	UpozorenjeClanoviIstjecu  VrstaUpozorenja = "clanovi_istjecu"
	UpozorenjeClanoviUPricuvi VrstaUpozorenja = "clanovi_u_pricuvi"
	// obnovljene ovlasti za primanje: vlastita (Kad izdana, Do rok) i tuđa
	// (Racunalo, Do rok)
	UpozorenjeOvlastObnovljena         VrstaUpozorenja = "ovlast_obnovljena"
	UpozorenjeOvlastRacunalaObnovljena VrstaUpozorenja = "ovlast_racunala_obnovljena"
	// ključ mreže na računalu koje ga drži: kopija još nije spremljena, i
	// premalo drugih računala s ovlašću za primanje (Broj)
	UpozorenjeBezKopijeKljuca VrstaUpozorenja = "bez_kopije_kljuca"
	UpozorenjeMaloPrimatelja  VrstaUpozorenja = "malo_primatelja"
	// računala (Imena) kojima je članstvo opozvao primatelj, a ovlast za
	// primanje im još vrijedi
	UpozorenjeOpozvaniPrimateljem VrstaUpozorenja = "opozvani_primateljem"
	// sat računala (Racunalo) ili ovog računala odstupa više od
	// ledger.NajviseUnaprijed
	UpozorenjeSatOdstupa VrstaUpozorenja = "sat_odstupa"
	// satovi ovog računala i računala Racunalo razlikuju se za Razlika, više
	// od ledger.NajviseUnaprijed; ne zna se koji je točan
	UpozorenjeSatRazlika VrstaUpozorenja = "sat_razlika"
	// satovi se slažu, a program na računalu Racunalo (prazno: na ovom) još
	// piše po vremenu prije ispravka sata: treba ga ponovno pokrenuti
	UpozorenjeStariSat VrstaUpozorenja = "stari_sat"
	// kvarovi razmjene koji se sami ne poprave (KvaroviRazmjene): poznato
	// računalo (Racunalo) zove ovo, a ovdje nije član mreže; promjene s
	// krivim potpisom autora od računala (Racunalo; prazno: uvezena
	// datoteka)
	UpozorenjeZoveNijeClan VrstaUpozorenja = "zove_nije_clan"
	UpozorenjeKrivPotpis   VrstaUpozorenja = "kriv_potpis"
	// od računala (Racunalo) možda nedostaju zapisi ili čekaju provjeru
	// potpisa (NedostajeDulje)
	UpozorenjeNedostaju VrstaUpozorenja = "nedostaju"
)

// Upozorenje je jedno upozorenje na ploči razmjene, kao podatak. Polja koja
// vrsta ne koristi ostaju prazna.
type Upozorenje struct {
	Vrsta    VrstaUpozorenja
	Racunalo string   // ime drugog računala
	Imena    []string // imena više računala
	Broj     int
	Kad, Do  time.Time
	Program  string        // izdanje programa drugog računala
	Nas      string        // izdanje programa ovog računala
	Clanstvo Nevazenje     // zašto članstvo ne vrijedi, uz UpozorenjeNijeClan
	Racunala []RokRacunala // računala s rokom, uz upozorenja o članovima
	Razlika  time.Duration // koliko je sat ovog računala ispred sata računala Racunalo; manje od nule: iza
}

// RokRacunala je ime računala i rok njegova članstva
type RokRacunala struct {
	Ime string
	Do  time.Time
}
