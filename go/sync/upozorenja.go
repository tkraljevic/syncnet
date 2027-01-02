package sync

import "time"

// VrstaUpozorenja kaže o čemu je upozorenje na ploči razmjene; rečenicu
// piše aplikacija
type VrstaUpozorenja string

// Vrste upozorenja na ploči razmjene, s poljima Upozorenja koja nose
const (
	UpozorenjeBezMreze           VrstaUpozorenja = "bez_mreze"           // ovo računalo nije ni u jednoj mreži
	UpozorenjeBezRacunala        VrstaUpozorenja = "bez_racunala"        // nema nijednog poznatog računala
	UpozorenjeRucnaRazmjena      VrstaUpozorenja = "rucna_razmjena"      // automatska razmjena je isključena
	UpozorenjeNijednaRazmjena    VrstaUpozorenja = "nijedna_razmjena"    // još nijedna razmjena nije uspjela
	UpozorenjeDugoBezRazmjene    VrstaUpozorenja = "dugo_bez_razmjene"   // Kad: zadnja uspješna razmjena
	UpozorenjeNijeClan           VrstaUpozorenja = "nije_clan"           // Racunalo, Clanstvo
	UpozorenjeClanstvaNecitljiva VrstaUpozorenja = "clanstva_necitljiva" // popis članstava se nije dao pročitati
	UpozorenjeNeOdgovara         VrstaUpozorenja = "ne_odgovara"         // Racunalo, Broj pokušaja, Kad zadnji odgovor (nula: nikad)
	UpozorenjeBezAdrese          VrstaUpozorenja = "bez_adrese"          // Racunalo
	UpozorenjeDrugiProgram       VrstaUpozorenja = "drugi_program"       // Racunalo, Program (njegov), Nas
	UpozorenjeProgramBezIzdanja  VrstaUpozorenja = "program_bez_izdanja" // Racunalo, Nas
	UpozorenjeBezJavneAdrese     VrstaUpozorenja = "bez_javne_adrese"    // nijedno računalo nema javnu adresu
	UpozorenjeNeispravniZapisi   VrstaUpozorenja = "neispravni_zapisi"   // Broj zapisa koje razmjena ne šalje
	// potvrde koje se ne daju pročitati: najviše pet računala (Imena) od njih
	// Broj. Članstvo ili ovlast, iz knjige ili iz tablice, ne vrijedi; opoziv iz
	// knjige ne opoziva ništa; opoziv iz tablice ovdje zatvara pristup
	// (necitljive_potvrde.go)
	UpozorenjePotvrdaNecitljiva VrstaUpozorenja = "potvrda_necitljiva"
	UpozorenjeRedakNecitljiv    VrstaUpozorenja = "redak_necitljiv"
	UpozorenjeOpozivNeVrijedi   VrstaUpozorenja = "opoziv_ne_vrijedi"
	UpozorenjeOpozivZatvara     VrstaUpozorenja = "opoziv_zatvara"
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
	// računala kojima uz opoziv vrijedi i članstvo, ili samo ovlast za
	// primanje, izdana ključem mreže, a ovdje nije potvrđena: najviše pet
	// (Imena) od njih Broj (obnova_opozvanog.go)
	UpozorenjeClanNakonOpoziva   VrstaUpozorenja = "clan_nakon_opoziva"
	UpozorenjeOvlastNakonOpoziva VrstaUpozorenja = "ovlast_nakon_opoziva"
	// računala koja su ovdje ponovno primljena, ili su dobila ovlast za
	// primanje, a opoziv s drugog računala s ključem mreže pokrio je i to:
	// najviše pet (Imena) od njih Broj (upozorenja_opoziva.go)
	UpozorenjePrimanjeOpozvano   VrstaUpozorenja = "primanje_opozvano"
	UpozorenjeDanaOvlastOpozvana VrstaUpozorenja = "dana_ovlast_opozvana"
	// računala koja je ovo računalo, bez ključa mreže, opozvalo, a i dalje su
	// članovi ključem mreže: najviše pet (Imena) od njih Broj
	UpozorenjeOpozvaniOstao VrstaUpozorenja = "opozvani_ostao"
	// sat računala (Racunalo) ili ovog računala odstupa više od
	// ledger.NajviseUnaprijed
	UpozorenjeSatOdstupa VrstaUpozorenja = "sat_odstupa"
	// satovi ovog računala i računala Racunalo razlikuju se za Razlika, više
	// od ledger.NajviseUnaprijed; ne zna se koji je točan
	UpozorenjeSatRazlika VrstaUpozorenja = "sat_razlika"
	// satovi se slažu, a program na računalu Racunalo (prazno: na ovom) još
	// piše po vremenu prije ispravka sata: treba ga ponovno pokrenuti
	UpozorenjeStariSat VrstaUpozorenja = "stari_sat"
	// računala koja već imaju zapise ovog računala s vremenom do Do, znatno
	// ispred njegova sata, pa nove upise neće zatražiti: najviše pet (Imena)
	// od njih Broj (upisi_ispod_granice.go)
	UpozorenjeUpisiNeStizu VrstaUpozorenja = "upisi_ne_stizu"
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
