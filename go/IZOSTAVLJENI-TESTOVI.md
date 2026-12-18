# Testovi koji nisu preneseni

Go modul je složen iz goCOP-a na commitu `2808ad84`. Uz kod su preneseni
svi testovi koji ne trebaju ništa od goCOP-a izvan paketa koji su ovdje.
Ostali su ostali u goCOP-u i ovdje nisu prepravljani da bi prošli.

Svi izostavljeni testovi su iz paketa `sync` (u goCOP-u `internal/peers`).
Iz ostalih paketa (`syncnet`, `ledger`, `blobs`, `nettest`, `natsim`,
`internal/adresabaze`, `internal/tailscale`) preneseni su svi testovi.

| | Datoteke | Testovi |
|---|---|---|
| `sync` u goCOP-u | 156 | 747 |
| preneseno | 8 | 9 |
| izostavljeno | 148 | 738 |

## Zašto ih je toliko

57 datoteka izravno uvozi goCOP-ove pakete: shemu baze (`db`),
pretplate (`pretplate`), repozitorije i modele (`repository`, `models`),
kartu (`vektorskakarta`) i druge. Ostalih 91 ne uvoze ništa od goCOP-a, ali
trebaju pomoćnike iz tih 57: čvor za test (`rubniCvor`, `servisZaTest`,
pomoćnici u `peers_test.go` i `export_test.go`), mrežu od dva ili tri čvora
i razgovor korak po korak.

Uzrok je isti za gotovo sve: čvor u testu dobiva bazu iz goCOP-ova predloška.
Paket `sync` sam ne stvara tablice koje koristi (računala, članstva, ovlasti,
opozivi, stanje razmjene, rupe i druge), nego ih stvara goCOP-ova shema baze.
Dok `sync` nema svoju shemu, ti se testovi ne mogu prenijeti bez prepravljanja.
To je posao čišćenja koje dolazi poslije.

Uz `export_test.go` otišla je i njegova `init` funkcija, koja u testovima
gasi traženje Tailscale adresa na računalu. Preneseni testovi `sync` ne ovise
o tome.

## Što u syncnetu ostaje bez pokrića

Paket `sync` se gradi i prolazi `go vet`, ali je njegovo ponašanje ovdje
gotovo bez testova. Bez pokrića su:

- uparivanje, primanje u mrežu, članstva, ovlasti, opoziv, rokovi i obnova
  članstva, kopija ključa mreže;
- razgovor razmjene između dva čvora od kraja do kraja: znanje, delta,
  ograde, skraćena delta, odbijenice i kodovi odbijanja, stalni oblik
  poruka razgovora (vektori razgovora);
- rupe u nizu, popuna, granica odbijenih i čekanje na granici;
- potpis autora verzije pri pisanju i provjeri, i potpis starih zapisa;
- sadržaj po otisku u razmjeni i ograde sadržaja;
- brisanje kanala;
- prijenos datotekom: arhiva i paket (osim granice i potpisa paketa, koji
  su preneseni);
- putovi: Tailscale, pronalaženje u lokalnoj mreži, naučene adrese,
  WEB sync u servisu, signal, tunel, raspored razmjene i upis pod bravom;
- ploča stanja, dnevnik razmjene i zapis odbijenoga.

Testovi karte i uloga računala ostaju u goCOP-u i inače, jer su to stvari
aplikacije.

Paket `syncnet` (prijenos, ključevi, uparivanje, TLS, QUIC, signal, tunel,
probijanje) i knjiga (`ledger`) imaju svoje testove ovdje i ti prolaze.

## Vektori razgovora

`vektori_zice_test.go` iz `sync` čita `sync/testdata/vektori-razgovora.json`.
Ta datoteka nije ista kao `vektori/vektori-razgovora.json` u korijenu
repozitorija: u njoj su još tri zapisa s kartom (`frontierSKartom`,
`frontierPraznaKarta`, `znanjeSKartom`). Zato je kopija ostala uz paket.
Test sam je izostavljen, pa je kopija danas samo za njegov povratak.

## Popis po datoteci

Stupac „Zašto je vani” kaže koje goCOP-ove pakete datoteka uvozi ili iz
kojih izostavljenih datoteka su joj pomoćnici. Za pomoćnike su navedene
datoteke u kojima je prvi pomoćnik koji nedostaje; popis nije nužno potpun.

### Uparivanje, primanje u mrežu, članstva, ovlasti, opoziv i obnova

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `clanstvo_oznake_test.go` | uvozi goCOP: `repository` | `TestKrivotvorenoClanstvoNeMijenjaKljuc`, `TestPrimateljNeZauzimaTudjeIme`, `TestPrvoIzdanoClanstvoImaPrednost`, `TestOznakaKljucaOdNajnovijeg`, `TestClanstvaIzKnjigeRubovi`, `TestOznakaDokazanogPoPotvrdi`, `TestOpozivImenaOpozivaSvaValjanaClanstva`, `TestDolaznaPoPotvrdiIzCertifikataSeBiljezi` |
| `dvojnik_test.go` | uvozi goCOP: `db`, `razmjenarijecima`, `repository` | `TestDvojnikImenaSeOdbija`, `TestNazivanjeRadiUparivanja` |
| `istek_mreze_test.go` | treba pomoćnike iz `ceka_nadogradnju_razmjena_test.go`, `clanstvo_oznake_test.go`, `nakon_uparivanja_test.go`, `obnova_rubovi_test.go` i drugih | `TestClanUPricuviRazmjenjujeIObnoviSe`, `TestClanNakonPricuveSamoNovimPrimanjem`, `TestPrimateljBezObnoveUpozorava`, `TestPrimateljUPricuviClanoviIstjecuSvojimDanom`, `TestClanstvoPrimateljaNeTrajeDuljeOdOvlasti`, `TestRacunaloSKljucemNakonPricuve` |
| `izmjena_cvora_test.go` | uvozi goCOP: `repository` | `TestIzmjenaCvoraCekaUpisPrimljenog`, `TestIzmijeniCvorRubovi` |
| `kljuc_clana_test.go` | treba pomoćnike iz `karta_razgovor_mreza_test.go`, `peers_test.go`, `rubovi_test.go` | `TestKljucClana`, `TestDrugiKljucUZapisuIdeUDnevnikJednom` |
| `kljuc_cvora_test.go` | uvozi goCOP: `db` | `TestPostojeciCvorBezKljucaNeKrece`, `TestOdbijanjeKadNemaNiPostavki`, `TestNoviKljucSamoIzricito`, `TestSvjezCvorDobivaKljucSam`, `TestNecitljivaBazaBezKljuca`, `TestProvjeraKljucaSamoCita`, `TestPostojiDatoteka`, `TestImeIzBaze`, `TestImeIzBazeGreske` |
| `kljuc_dogadjaj_test.go` | treba pomoćnike iz `clanstvo_oznake_test.go`, `kljuc_kopija_test.go`, `korak_spojnica_test.go`, `petlja_test.go` i drugih | `TestDogadjajiKljuca`, `TestSkupineObavijesti`, `TestCekanjeObavijesti` |
| `kljuc_kopija_test.go` | treba pomoćnike iz `clanstvo_oznake_test.go`, `korak_spojnica_test.go`, `nalaz_mreze_test.go`, `obnova_test.go` i drugih | `TestKopijaKljucaMreze`, `TestKopijaKljucaKadDiskIBazaNeRade`, `TestImeDatotekeKopije`, `TestUpozorenjaKljucaMreze`, `TestIzdajVlastituOvlastRubovi` |
| `mreza_kljuc_test.go` | uvozi goCOP: `db` | `TestOsnivanjePreuzimaZateceniKljuc`, `TestOsvjeziSebeMijenjaSamoNaziv` |
| `mreza_rubovi_test.go` | treba pomoćnike iz `peers_test.go`, `petlja_test.go`, `prekidac_test.go`, `punjenje_razmjena_test.go` i drugih | `TestOsnivanjeMrezeOdbija`, `TestOsnivanjeMrezePreuzimaZateceniKljuc`, `TestOsnivanjeMrezeKadSeKljucNeMozeZapisati`, `TestPristupMreziOdbijaNeispravanPaket`, `TestDobrodoslicaKadSePotvrdaNeSprema`, `TestOpozivPrimateljaOpozivaINjegovePrimljene`, `TestZapisCvoraOdbija`, `TestOsvjezavanjeVlastitogZapisa`, `TestKljucCvora`, `TestBiljeskaORazmjeniKadZapisNeProde`, `TestJavljanjeNaLokalnojMrezi`, `TestGlasnikSlusaNaPortuPronalazenja`, `TestUparivanjeNaPortuKojiNePostoji`, `TestPutTunelaPrimaSamoWebSocket`, `TestPrimanjeKadSePopisCvorovaNeDaProcitati` |
| `mreza_ucitavanje_test.go` | treba pomoćnike iz `peers_test.go`, `razgovor_tijek_test.go`, `rubovi_test.go` | `TestUcitavanjeMrezeNositeljIClan`, `TestUcitavanjeMrezeOdbijaKvarove` |
| `nakon_uparivanja_test.go` | treba pomoćnike iz `ishod_razmjene_test.go`, `peers_test.go`, `petlja_test.go`, `prekidac_test.go` i drugih | `TestUparivanjePonistavaOdgodu`, `TestRazmjenaKreceOdmahNakonUparivanja`, `TestRazmjenuNakonUparivanjaPokrecePozivatelj`, `TestNakonUparivanjaRubovi`, `TestPotvrdaBezUparivanja`, `TestPotvrdaKadVezaPukne`, `TestPotvrdaKadUpisCvoraPadne`, `TestOdbijenoUparivanjeNePonistavaOdgodu` |
| `obnova_obavijest_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `granica_odbijenih_razmjena_test.go`, `nalaz_mreze_test.go`, `obnova_test.go` i drugih | `TestObavijestiRoka`, `TestVlastitaOvlastRacunalaSKljucem`, `TestObavijestiRokaKadBazaNeRadi` |
| `obnova_rubovi_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `clanstvo_oznake_test.go`, `nalaz_mreze_test.go`, `obnova_test.go` i drugih | `TestZahtjevPodTudjimImenom`, `TestObnovaKadBazaNeRadi`, `TestNeuspjelaObnovaNaZahtjev`, `TestOvlastKojaSeNeObnavlja`, `TestObnovaSamoUzUspjesnuRazmjenu`, `TestUpozorenjaRokova`, `TestTekstClanstvaSKljucem`, `TestZahtjevObnoveIzBuducnosti` |
| `obnova_test.go` | treba pomoćnike iz `ceka_nadogradnju_razmjena_test.go`, `granica_odbijenih_razmjena_test.go`, `korak_spojnica_test.go`, `obnova_rubovi_test.go` i drugih | `TestRokZa`, `TestPricuvaNakonIsteka`, `TestObnovaPrekoPosrednika`, `TestOpozvanClanNeDobivaObnovu`, `TestPrimateljUPricuviNePrima`, `TestOvlastSeObnavljaNaZahtjev`, `TestOsnivacObnavljaSebe`, `TestZahtjevObnoveRubovi` |
| `opoziv_obnova_test.go` | treba pomoćnike iz `clanstvo_oznake_test.go`, `istek_mreze_test.go`, `kljuc_kopija_test.go`, `obnova_test.go` i drugih | `TestOpozivIZahtjevPrije`, `TestOpozivIZahtjevPoslije`, `TestOpozivIGumbObnovi`, `TestOpozivINovoUparivanje`, `TestOpozivIKopijaKljuca`, `TestOpozivDrugogPrimatelja` |
| `opoziv_odluke_test.go` | treba pomoćnike iz `clanstvo_oznake_test.go`, `obnova_rubovi_test.go`, `opoziv_ovlasti_test.go`, `opoziv_rokovi_test.go` i drugih | `TestOpozivClanstvaKljucemMrezeDoSada`, `TestOpozivPrimateljaDoIzdavanjaClanstva`, `TestTrenuciOpozivaClanstva`, `TestOpozivKljucemMrezeBezValjanogClanstva`, `TestOpozivNeNosiDatumIzBuducnosti`, `TestPonovniPrijemIzaOpoziva`, `TestOvlastSeCitaIzTabliceIKnjige`, `TestVlastitaOvlastVrijediSada`, `TestZadnjaOvlast`, `TestClanSOvlascuBezRedaClanstva`, `TestOvlastPoImenuRacunala`, `TestPopisOvlastiUzOvlastUnaprijed`, `TestNovaOvlastIzaOpoziva`, `TestNovaOvlastRubovi`, `TestUpozorenjeOpozivaPrimatelja`, `TestUpozorenjeOpozivaPrimateljaKontrola`, `TestProblemRokaOvlasti`, `TestOpozivClanaGreskeBaze`, `TestObnovljenaOvlastSamoVazeca` |
| `opoziv_ovlasti_test.go` | uvozi goCOP: `repository` | `TestOpozivClanaOpozivaSveOvlastiZaPrimanje`, `TestOpozivClanaKontrola`, `TestOpozivOvlastiPokrivaSvakuIzdanu`, `TestPrimateljNeOpozivaClanaSOvlascuIzKnjige`, `TestRedakDrugogSadrzajaNeZaklanjaOpoziv`, `TestZapisaniOpozivZamijeniRedakIsteOznake`, `TestOpoziviIzTabliceIKnjigeRubovi`, `TestOpozivClanaKadUpisOvlastiPadne` |
| `opoziv_rokovi_test.go` | treba pomoćnike iz `mreza_rubovi_test.go`, `opoziv_ovlasti_test.go`, `ovlast_lanac_test.go`, `peers_test.go` | `TestOpozivClanaSIsteklimClanstvom`, `TestOpozivPokrivaOvlastIzdanuUnaprijed`, `TestOpozivSeCitaPodSvojomOznakom`, `TestOpozivClanaMiceSvakiRedOvlasti` |
| `otisak_mreze_test.go` | uvozi goCOP: `razmjenarijecima` | `TestOtisakKljucaMreze`, `TestUparivanjePokazujeOtisakMreze`, `TestUparivanjeBezClanstvaBezOtiska`, `TestUparivanjeBezMrezeBezOtiska` |
| `ovlast_lanac_test.go` | treba pomoćnike iz `dvojnik_test.go`, `peers_test.go`, `punjenje_razmjena_test.go` | `TestOvlasteniPrimateljILanacPovjerenja`, `TestOpozvanoClanstvoIzCertifikataSeOdbija`, `TestPrimanjeNaDaljinu`, `TestKrivotvorenaOvlastNePrima`, `TestKoSmijeOpozvatiClanstvo`, `TestKrivotvorenIArhiviranOpozivNemajuUcinka` |
| `podmetnuti_kljuc_rubovi_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `peers_test.go`, `petlja_test.go`, `rubovi_test.go` | `TestCvorPoKljucuIzClanstva`, `TestPodmetnutiKljucKrozTunel`, `TestDolaznaKrozTunelIdeOnomeKoJeDokazaoKljuc` |
| `podmetnuti_kljuc_test.go` | treba pomoćnike iz `peers_test.go`, `podmetnuto_clanstvo_test.go` | `TestPodmetnutiKljucUZapisuCvora`, `TestDolaznaRazmjenaIdeOnomeKoJeDokazaoKljuc`, `TestNoviKljucStizeTrecemCvoru` |
| `podmetnuto_clanstvo_test.go` | uvozi goCOP: `razmjenarijecima` | `TestPrimateljNePreuzimaTudjeIme`, `TestDvojnikKojegJePrimioPrimateljNeZauzimaIme`, `TestKrivotvorenoClanstvoNeIskljucujeClana`, `TestKrivotvorenoClanstvoNeOtvaraImeZaDvojnika` |
| `potvrda_prava_test.go` | uvozi goCOP: `models`, `repository` | `TestPotvrdaPravaKrozRazmjenu`, `TestPotvrdaPravaKrozStarijiProgram`, `TestPotvrdaPravaPotpisIKljuc` |
| `prava_na_potvrdi_test.go` | uvozi goCOP: `models`, `repository` | `TestUvozPromjenePravaCekaPotvrdu` |
| `pravilo_imena_test.go` | treba pomoćnike iz `korak_spojnica_test.go`, `rupe_baza_test.go` | `TestPraviloImenaZahtjeva` |
| `pri_primanju_test.go` | uvozi goCOP: `db` | `TestUpisMrezeBezSpojnice`, `TestNastavakPrimanjaTekNakonUpisa` |
| `primanje_test.go` | uvozi goCOP: `db` | `TestNeovlastenaPotvrdaNePrimaUMrezu` |
| `protokol_mreze_test.go` | uvozi goCOP: `db` | `TestKopiranaMapaSDrugimProtokolomNeKrene`, `TestImeProtokola`, `TestProvjeraProtokolaNaNecitljivojBazi`, `TestOznakeFormataStalne`, `TestSimulacijaNeVidiPravuMrezu`, `TestSimulacijaNeRazmjenjujeKrozTunel` |
| `punjenje_razmjena_test.go` | uvozi goCOP: `db`, `repository` | `TestPunjenjeStizeRacunaluBezImenika`, `TestPunjenjePrimljenogRacunalaNeVracaDatoteke`, `TestOsnivanjeSaZatecenimKljucemOdbacujePunjenje`, `TestPrimanjeBezOdbacivanjaPunjenjaNijeUpisano`, `TestUpisiMrezuGreske` |
| `rubovi_test.go` | uvozi goCOP: `db`, `pretplate` | `TestKodPrimanjaOblik`, `TestZahtjevOdbijaNeispravno`, `TestZahtjevNaCekanju`, `TestPrimanjeTraziMrezuIKod`, `TestPotvrdaRubovi`, `TestPotvrdaZaCvorKojiJeVecUMrezi`, `TestCvoroviZaPotvrdu`, `TestOvlastRubovi`, `TestPopisOvlastiOcjenjuje`, `TestPokazanaPotvrda`, `TestOpoziviNecitljiviZnaciNePovjerenje`, `TestGreskeBazeClanstvaIOvlasti`, `TestTransakcijaKojaNePocneNistaNeRadi`, `TestPrimanjeKadUpisPadne`, `TestUvozPotvrdeKadUpisPadne`, `TestPotvrdaUzPokvarenZahtjevNaCekanju`, `TestCvoroviZaPotvrduPreskacuKrivKljuc`, `TestCvoroviZaPotvrduNecitljivDrugiCvor`, `TestOvlastKadUpisIliCitanjePadne`, `TestNecitljivOpozivZnaciNeVrijedi`, `TestOpozivOvlastiKadUpisPadne`, `TestOpozivClanstvaRubovi`, `TestPopisClanovaRubovi`, `TestImeSeNeProvjeravaNaslijepo`, `TestNecitljivaOvlast` |
| `uparivanje_cekanje_test.go` | treba pomoćnike iz `peers_test.go`, `petlja_test.go` | `TestNovoCekanjeNakonPrekida`, `TestPozivPrekinutogCekanjaDobijeOdbijanje` |
| `uparivanje_nakon_kljuca_test.go` | treba pomoćnike iz `petlja_test.go`, `uparivanje_cekanje_test.go` | `TestOsnivanjeMrezePrekidaCekanjeUparivanja`, `TestPotvrdaPrimanjaPrekidaCekanjeUparivanja`, `TestOsnivanjeMrezeOdbijaPozivNaCekanju` |
| `zapis_pravila_cuvanja_test.go` | uvozi goCOP: `db`, `pravilocuvanja` | `TestZapisPravilaCuvanjaStalan` |

### Razgovor razmjene između dva čvora

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `ceka_nadogradnju_razmjena_test.go` | uvozi goCOP: `obracun`, `repository` | `TestZapisCekaNadogradnjuOdKrajaDoKraja`, `TestNepoznatZapisPrimijeniSeNakonNadogradnje` |
| `export_test.go` | treba pomoćnike iz `cop_rubovi_test.go`, `korak_razgovora_test.go`, `peers_test.go`, `petlja_test.go` i drugih | samo pomoćnici (čvorovi, mreža, razgovor) za druge testove |
| `greske_podataka_test.go` | treba pomoćnike iz više izostavljenih datoteka | `TestGreskePodataka` |
| `inacica_razmjena_test.go` | uvozi goCOP: `razmjenarijecima` | `TestRazmjenaNosiInacicuPrograma` |
| `inacica_test.go` | uvozi goCOP: `db` | `TestStanjeRazmjenePamtiProgram`, `TestUpozorenjaZaInacicuPrograma`, `TestCitajCopInacice` |
| `koraci_upiti_test.go` | uvozi goCOP: `db` | `TestIzvediSaljeUpiteKoraka` |
| `korak_razgovora_test.go` | treba pomoćnike iz `korak_spojnica_test.go`, `raspored_test.go`, `razgovor_tijek_test.go` | `TestPrijaviKorakImeProtokolaUTudjojOznaci`, `TestPrijaviKorakOdbija`, `TestPrijaviKorakImeProtokolaKaoDio`, `TestImenaBibliotekeUzNaseMogucnosti`, `TestPrijaviKorakMogucnosti`, `TestPrijaviKorakZnanjeDrugeStrane`, `TestPrijaviKorakRazdvajaPoVrsti`, `TestPrijaviKorakRazgovorOdvajaPoVrsti` |
| `korak_spojnica_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `ceka_granica_rupe_test.go`, `peers_test.go`, `punjenje_razmjena_test.go` i drugih | `TestKorakUZeljamaISadrzaju`, `TestKorakOstatakManjiOdNule`, `TestKorakVisakSeReze`, `TestKorakOstatakReze`, `TestKorakBajtovaPoPodacima`, `TestKorakStavkaNikadUSpremiste`, `TestKorakOgradaSadrzaja`, `TestKorakZavrsiNaSvakomIzlazu`, `TestKorakBezPrijaveKaoPrije`, `TestKorakImaJosSamoPozivatelj`, `TestKorakTraziSeReze` |
| `neispravne_kljuc_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `peers_test.go`, `prekidac_test.go`, `punjenje_razmjena_test.go` i drugih | `TestPrekoNeispravnihCitaZapeleKljuceve`, `TestPrekoNeispravnihOgradaIGreska`, `TestNeispravneVerzijeNeZaustavljajuKljuc` |
| `odbijenica_test.go` | treba pomoćnike iz više izostavljenih datoteka | `TestOdbijeniceCvora0038`, `TestOdbijenicaBezKodaOdStarijegCvora` |
| `ograde_razgovora_test.go` | treba pomoćnike iz `bez_tailscalea_test.go`, `brisanje_kanala_gocop_test.go`, `karta_razgovor_mreza_test.go`, `peers_test.go` i drugih | `TestOgradaPorukePoVrsti`, `TestRazgovorOgradaPoVrstiPoruke`, `TestGreskaRazgovoraSkracena`, `TestStanjeRazmjenePamtiOgradeno`, `TestDrugoIzdanjeSePamtiPoCvoru`, `TestNepoznateOznakeOgradjene`, `TestPrimaSeSamoTrazeniSadrzaj`, `TestTrazeniSadrzajSBajtovimaIzNajave`, `TestPrevelikaVerzijaSeNePrima`, `TestPrevelikaVerzijaSeNeSalje`, `TestBiljeskaDolazneRazmjeneCekaJednom`, `TestSadrzajBezZeljaOgradjen`, `TestRazgovorOgradaBrojaElemenata`, `TestOdbijenaPrevelikaPorukaUZapisu`, `TestOgradaBrojaElemenataPustaIspravno`, `TestPreskoceneOgradjene` |
| `ograde_test.go` | treba pomoćnike iz `prekidac_test.go`, `punjenje_razmjena_test.go` | `TestDeltaSeRezePoBajtovima`, `TestDeltaPreskaceNeispravnuVerziju`, `TestPrevelikSadrzajSeNeSalje`, `TestUpozorenjeONeispravnimVerzijama` |
| `oznake_poslova_test.go` | treba pomoćnike iz `peers_test.go` | `TestDolaznaRazmjenaIdePodOznakomPosla`, `TestRazmjenaBezOmotaPosla` |
| `peers_test.go` | uvozi goCOP: `brisanjekanala`, `db`, `models`, `pretplate`, `razmjenarijecima`, `repository` | `TestDvaCvoraSeUpareISinkroniziraju`, `TestNeupareniCvorNeDobivaRazmjenu`, `TestArhiviranjePutujeMedjuCvorovima`, `TestClanBezKljucaNeMozePrimitiOutsidera`, `TestDvijeMrezeNemajuNistaZajednicko`, `TestOpozivClanstvaPutuje` |
| `petlja_test.go` | treba pomoćnike iz `peers_test.go`, `tailscale_test.go` | samo pomoćnici (čvorovi, mreža, razgovor) za druge testove |
| `polje_znanja_test.go` | treba pomoćnike iz `karta_razgovor_mreza_test.go`, `korak_spojnica_test.go`, `uloge_karta_stalne_test.go` | `TestPrijaviPoljeZnanja`, `TestMojaPoljaZnanja`, `TestTudjaPoljaZnanja`, `TestGranicaSDodatnimPoljima` |
| `potpis_verzije_put_test.go` | treba pomoćnike iz `peers_test.go`, `sadrzaj_test.go` | `TestPotpisVerzijeKruzniPut` |
| `prijem_verzija_test.go` | treba pomoćnike iz `cop_rubovi_test.go`, `granica_odbijenih_razmjena_test.go`, `karta_razgovor_mreza_test.go`, `peers_test.go` i drugih | `TestRazmjenaNeUpisujeNeispravnuOznaku`, `TestOdbijenaIzBuducnostiNijeUGraniciOdbijenih`, `TestUvozArhiveNeUpisujeNeispravnuOznaku`, `TestUvozCopaNeUpisujeNeispravnuOznaku`, `TestRazmjenaNeSaljeNeispravnuOznaku`, `TestIzvozCopaBezNeispravneOznake` |
| `prijem_vrijeme_test.go` | treba pomoćnike iz `brisanje_prijava_test.go`, `brisanje_vlastitog_test.go`, `cop_rubovi_test.go`, `export_test.go` i drugih | `TestKasneVerzijeJednimRetkomPoAutoru`, `TestSatiDrugihOgradjeni`, `TestKasnaVlastitaVerzijaCeka`, `TestIzvozCopaBezKasneVerzije`, `TestKrugBezNapretkaStane`, `TestPomakloBezOtiska`, `TestIzvozArhiveBezNeispravneOznake`, `TestUvozCopaOdbijenoBezVerzijeIzBuducnosti`, `TestUvozCopaRupeBezVerzijeIzBuducnosti`, `TestBrisanjeKanalaPrekoNeispravnogSpomenika` |
| `razgovor_rubovi_test.go` | uvozi goCOP: `pretplate` | `TestRazgovorPozivateljaKadVezaPadne`, `TestRazgovorPozvanogKadVezaPadne`, `TestRazgovorKadBazaPadne`, `TestRazgovorPreskaceNeispravnuVerziju`, `TestRazgovorPozivateljaPrimaSamoZeljeno` |
| `razgovor_tijek_test.go` | uvozi goCOP: `pretplate` | `TestTijekRazgovoraPadVeze`, `TestTijekRazgovoraNeocekivanaPoruka`, `TestTijekRazgovoraOdbijenica`, `TestTijekRazgovoraPuni`, `TestTijekRazgovoraStarijiCvor`, `TestTijekRazgovoraSkracenaDelta`, `TestTijekRazgovoraNeispravnaVerzija`, `TestTijekRazgovoraFiltriraPrimljeno`, `TestTijekRazgovoraTailscale`, `TestTijekRazgovoraZauzetUpis`, `TestTijekRazgovoraGreskaUpisa`, `TestTijekRazgovoraNeispravnaPrimljena`, `TestTijekRazgovoraPokvarenPayload`, `TestTijekRazgovoraGreskaBaze` |
| `razlozi_odbijanja_stalni_test.go` | treba pomoćnike iz `peers_test.go` | `TestRazloziOdbijanjaNaZiciStalni` |
| `skracena_delta_test.go` | treba pomoćnike iz `export_test.go`, `peers_test.go`, `sadrzaj_test.go` | `TestSkracenaDeltaSNazvaneStraneNastavljaOdmah` |
| `vektori_zice_test.go` | treba pomoćnike iz `karta_prijava_test.go`, `ovlast_lanac_test.go`, `pravilo_imena_test.go`, `uloge_karta_stalne_test.go` | `TestVektoriRazgovora` |
| `znanje_razmjena_test.go` | treba pomoćnike iz `inacica_razmjena_test.go`, `karta_zakljucano_test.go`, `peers_test.go`, `sadrzaj_test.go` | `TestRazmjenaNosiZnanje`, `TestRazmjenaNosiZnanjeSKartom` |
| `znanje_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `karta_razgovor_mreza_test.go`, `kljuc_cvora_test.go`, `raspored_test.go` i drugih | `TestCvor0038ZanemarujeZnanje`, `TestGranicaCvora0038`, `TestZapamcenoZnanje`, `TestMojeZnanje`, `TestOznakeBezImenaProtokola`, `TestZapamcenoZnanjeDajeIstiDogovor`, `TestUStupac`, `TestTijekRazgovoraKatalogCvora`, `TestTijekRazgovoraZnanjeDrugeStrane` |

### Rupe u nizu i granica odbijenih

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `ceka_granica_grane_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `ceka_granica_rupe_test.go`, `cop_rubovi_test.go`, `ovlast_lanac_test.go` i drugih | `TestZaCekanjeKadSeKnjigaNeCita`, `TestOstajuIspod`, `TestUvozBezZapisaRupaNeUpisuje` |
| `ceka_granica_rupe_test.go` | uvozi goCOP: `pretplate` | `TestCekanjeTrazenaDokNeStigneOdAutora`, `TestCekanjeBezRupeIzvanPracenogIVlastito`, `TestCekanjeUDrugojProvjeri`, `TestCekanjeKadNistaNeProlazi`, `TestCekanjeUPopuniOstajeTrazena`, `TestCekanjeZauvijekNePrikujeTrazenje`, `TestCekanjeIspodOdbijenih`, `TestCekanjePopunaBezDogovora`, `TestCekanjeUvozUKljucSGranicom`, `TestCekanjeVecUKnjiziNeOstajeTrazena`, `TestCekanjeUvozArhive`, `TestCekanjeDvaRazgovoraIsteGranice`, `TestCekanjeIspodGraniceNeBriseOdbijene`, `TestCekanjeOdrezanaPopunaDrziTrazenje` |
| `ceka_granica_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `cop_rubovi_test.go`, `granica_odbijenih_razmjena_test.go`, `karta_razgovor_mreza_test.go` i drugih | `TestCekaGranicaNepotpisanaOdPotpisnika`, `TestCekaGranicaKljucNijeVezan` |
| `granica_nakon_uvoza_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `brisanje_prijava_test.go`, `granica_odbijenih_razmjena_test.go`, `granica_odbijenih_test.go` i drugih | `TestUvozIspodGraniceOdbijenihStigne`, `TestUvozUsredRazgovora`, `TestPonovnoPokretanjeZanemariGranicu`, `TestUvozBezNovihVerzija`, `TestZauzetUpisNakonUvoza`, `TestUvozIzaPunogKljuca`, `TestRupaUNizuIzRazmjeneStigne`, `TestPonovnoPracenjeNakonBrisanjaKanala`, `TestSatUnatragNakonUvoza`, `TestPopunjavaRupu`, `TestPamcenjeUvoza`, `TestObrisanoIzKnjigeBrojiKaoUvoz`, `TestPokrivenoDeltom`, `TestTijekGranicaOdbijenihNakonUvoza` |
| `granica_odbijenih_razmjena_test.go` | treba pomoćnike iz `peers_test.go`, `razgovor_rubovi_test.go`, `razgovor_tijek_test.go` | `TestOdbijenoSeNeSaljeIznova`, `TestIzaOdbijenihKljucNeZapne`, `TestKrugRazmjenaPrekoOdbijenihZavrsi`, `TestTreceRacunaloDobivaOdbijeno`, `TestOdbijenoNijePotvrdjenoKaoPrimljeno`, `TestPlocaPosiljateljaBezZaostatka` |
| `granica_odbijenih_test.go` | uvozi goCOP: `pretplate` | `TestZaboravVracaOdbijeno`, `TestGranicaOdbijenihOstaje`, `TestZaboravUsredRazgovora`, `TestZauzetUpisIGranicaOdbijenih`, `TestUGranicuIdeSamoOdbijenoOgradom`, `TestBrisanjeKanalaZaboraviOdbijene`, `TestBezOznakeZaboraviOdbijeneOdNje`, `TestMjesovitaMrezaBezOznake`, `TestPlocicaPrimaSeJos`, `TestZapisOdbijenihVrijedi`, `TestGraniceOdbijenihPoKljucu`, `TestRubUnatragUsredRazgovora`, `TestIstekUsredRazgovora`, `TestOgradaPopustiUsredRazgovora`, `TestBezPreskocenogNePamtiOdbijeno`, `TestZapisSPocetkaRazgovora`, `TestSatOdbijenihJeZidni` |
| `granica_odbijenih_tijek_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `granica_nakon_uvoza_test.go`, `peers_test.go`, `razgovor_tijek_test.go` | `TestTijekGranicaOdbijenihPrazna`, `TestTijekGranicaOdbijenihDrugeStrane`, `TestTijekGranicaOdbijenihCvora`, `TestTijekBezOznakeNemaGraniceOdbijenih`, `TestTijekGranicaOdbijenihRubovi` |
| `pravilo_aplikacije_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `razgovor_tijek_test.go`, `rupe_baza_test.go` | `TestPraviloAplikacije`, `TestBezPravilaNistaNeZapisuje` |
| `rupa_posrednika_test.go` | treba pomoćnike iz `granica_nakon_uvoza_test.go`, `granica_odbijenih_razmjena_test.go`, `peers_test.go`, `razgovor_rubovi_test.go` i drugih | `TestRupaPrekoPosrednika`, `TestRupaDrugiSkok`, `TestPrivremenaRupaPosrednika`, `TestRupaUvozOdPosrednika`, `TestRupaNoviCvorPrekoUskog`, `TestRupaJediniPut`, `TestNamjernoIzostavljenoNijeRupa`, `TestPretplataNijeIzvorRupe` |
| `rupe_baza_test.go` | uvozi goCOP: `db`, `pretplate` | `TestPraviloSada`, `TestCitajRupe`, `TestPocetakRupaIzBaze`, `TestSirenjem`, `TestPromijeniRupe`, `TestPodOgradom`, `TestRupeUTransakcijiGreske`, `TestProsiriOdbijeno`, `TestUpisiRupuINastalo`, `TestJaviNedostaje`, `TestPripremiRupeGreska`, `TestObrisiRupeKanala`, `TestNedostajeDulje` |
| `rupe_razgovor_test.go` | uvozi goCOP: `pretplate` | `TestValjanaTrazenja`, `TestPlanPopune`, `TestPopunaZa`, `TestGranicaPopune`, `TestJamstvoDelte`, `TestSkupKljucevaIBaceno`, `TestPromjenaRupaPrimatelja`, `TestNesigurnoIPokriveno`, `TestIspodOdbijenih`, `TestSuziNakonUpisaGreska` |
| `rupe_razmjena_test.go` | treba pomoćnike iz `brisanje_prijava_test.go`, `ceka_granica_rupe_test.go`, `export_test.go`, `granica_nakon_uvoza_test.go` i drugih | `TestRupaNakonSirenjaPravila`, `TestRupaSuzenjeNeTrazi`, `TestRupaRubUnatrag`, `TestRupaPrvoPokretanje`, `TestRupaMjesovitaMreza`, `TestPopunaOgradjena`, `TestPopunaNePotiskujeRedovnu`, `TestRupaPurgeChannel`, `TestRupeSeNeDajuZapisati`, `TestRupeSeNeDajuProcitati`, `TestRupaUMrezieBezRupaBezTransakcije`, `TestVlastitiKljucBezRupe`, `TestBrisanjeKanalaUsredPopune`, `TestOgradaPopustiPrijeZapisaRupa`, `TestOgradaPopustiUsredUvoza` |
| `rupe_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `ceka_granica_rupe_test.go`, `prijem_verzija_test.go`, `punjenje_razmjena_test.go` i drugih | `TestRaspon`, `TestRupaKljuca`, `TestPocetakRupaJamstvo`, `TestPocetakRupaTrazim`, `TestPocetakRupaZaIzvoz`, `TestPromjenaKljuca`, `TestRasponOdbijenog`, `TestPromjenaRupa`, `TestRasponCekanja`, `TestUzOgradu`, `TestUzBaceno` |
| `rupe_tijek_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `ceka_granica_rupe_test.go`, `granica_odbijenih_tijek_test.go`, `razgovor_tijek_test.go` i drugih | `TestTijekRupaPrazna`, `TestTijekRupaCvorTrazi`, `TestNeispravnaRupaIPopunaDruge`, `TestTijekRupaDrugaTrazi`, `TestTijekRupaRubovi` |
| `rupe_uvoz_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `cop_rubovi_test.go`, `granica_nakon_uvoza_test.go`, `granica_odbijenih_razmjena_test.go` i drugih | `TestZaUvoz`, `TestPromjenaUvoza`, `TestUveziSRupama`, `TestRupeIzArhiveIPaketa`, `TestCop4`, `TestRupe0038ZanemarujeNovaPolja`, `TestArhivaSeNeDaOtvoriti`, `TestUveziCopBezKataloga`, `TestRupeUvozBezZapisa` |

### Potpis autora verzije

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `potpis_pisanje_test.go` | uvozi goCOP: `db` | `TestPotpisPriUpisu`, `TestPotpisZicomSamoUzOznaku`, `TestPotpisUArhivi`, `TestPotpisUPaketu`, `TestPotpisnikIzDatoteke` |
| `potpis_provjera_test.go` | treba pomoćnike iz `cop_rubovi_test.go`, `granica_odbijenih_razmjena_test.go`, `karta_razgovor_mreza_test.go`, `ovlast_lanac_test.go` i drugih | `TestProvjeraPotpisaPriPrimanju`, `TestDopunaPotpisa`, `TestStrogoZaPravaIMrezu`, `TestKrivPotpisUGraniciOdbijenih`, `TestProvjeraPotpisaBezClanstava`, `TestDopunaKrozStarogPosrednika`, `TestClanstvaNaPocetak` |
| `potpis_starih_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `cop_rubovi_test.go`, `granica_odbijenih_razmjena_test.go`, `karta_razgovor_mreza_test.go` i drugih | `TestStariZapisPravaStizePotpisan`, `TestStariZapisUzDrugiKljucOstaje`, `TestDrugiKljucBezMreze`, `TestPotpisiVlastiteStareBezStrogih`, `TestPotpisiVlastiteStareBezClanstava`, `TestPotpisiVlastiteStareBezBrave`, `TestDrugiKljucGreskaCitanja` |
| `potpisnik_paketa_test.go` | treba pomoćnike iz `peers_test.go` | `TestPotpisnikPaketa` |

### Sadržaj (blobs) u razmjeni

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `prilozi_listova_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestFotografijaListaStizeNaDrugiCvor`, `TestFotografijaListaPrimljenogPrijePopravka`, `TestKazaloNeTraziFotografijuLista`, `TestDrugoPodrucjeNeTraziFotografijuLista`, `TestOtpustenaFotografijaListaSeVraca` |
| `sadrzaj_rubovi_test.go` | uvozi goCOP: `pretplate` | `TestOtpustanjeStarogSadrzaja`, `TestRokDrzanjaOtpustaPaketeArhive`, `TestSadrzajNaZeljeDrugeStrane`, `TestPrimljeniSadrzajProlaziOtisak`, `TestOtpustanjeKojeNeProdeOstavljaSadrzaj` |
| `sadrzaj_test.go` | uvozi goCOP: `db`, `models`, `pretplate`, `repository` | `TestSadrzajPutujePremaRaziniPretplate`, `TestNezeljeniSadrzajNeZadrzavaZeljeni`, `TestSlikaPrijaveGreskePutujeRazmjenom`, `TestIsteklaSlikaPrijaveNeKruziRazmjenom` |

### Brisanje kanala

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `brisanje_kanala_gocop_test.go` | uvozi goCOP: `brisanjekanala`, `db` | `TestBrisanjeKanalaSvakeVrste`, `TestBrisanjeKanalaOstavljaNastaloOvdje`, `TestBrisanjeKanalaKadUpisPadne`, `TestKanalSamoSDokumentimaSeDaObrisati`, `TestPaketArhiveNijeNaPopisuKanala` |
| `brisanje_kanala_test.go` | uvozi goCOP: `pretplate` | `TestBrisanjeKanalaISadrzaja`, `TestBrisanjeNezeljenihKanala`, `TestDokumentTrebaZapisuKojiOstaje` |
| `brisanje_nastalo_ovdje_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestBrisanjeKanalaNeGubiNastaloNaLaptopu` |
| `brisanje_prebrojavanje_test.go` | treba pomoćnike iz `punjenje_razmjena_test.go` | `TestPregledBrojiKaoDvaUpita` |
| `brisanje_prijava_test.go` | treba pomoćnike iz više izostavljenih datoteka | `TestPrijavaBrisanjaJednom`, `TestBrisanjePoPrijaviAplikacije` |
| `brisanje_tudjih_izmjena_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestBrisanjeKanalaNeVracaZapisKojiJeUredObrisao`, `TestBrisanjeKanalaOstavljaDvojnikNastaoNaLaptopu`, `TestBrisanjeKanalaVracaIzvornikNastaoNaLaptopu`, `TestBrisanjeKanalaNeBriseNoviListUreda`, `TestBrisanjeKanalaOdnosiOtvoreniZadatak`, `TestBrisanjeKanalaVracaPDFDvojnikaNastalogNaLaptopu`, `TestBrisanjeKanalaOstavljaFotografijuListaMijenjanogNaLaptopu` |
| `brisanje_vlastitog_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `brisanje_prijava_test.go`, `razgovor_tijek_test.go`, `rubovi_test.go` | `TestBrisanjeKanalaObnavljaVlastitoIzKnjige`, `TestBrisanjeKanalaKadObnovaPadne`, `TestCitajZapiseKadUpitPadne` |

### Prijenos datotekom: arhiva i paket

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `archive_test.go` | treba pomoćnike iz `peers_test.go` | `TestIzvozIUvozKanalaKrozDatoteku` |
| `arhiva_pretplata_test.go` | uvozi goCOP: `pretplate` | `TestPaketArhiveStizeUzPraviloSveVrste`, `TestCijelaArhivaUzSveVrsteZaSvaPodrucja` |
| `arhiva_rubovi_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `cop_rubovi_test.go`, `rubovi_test.go`, `web_sync_redoslijed_test.go` | `TestIzvozArhiveOdbija`, `TestUvozArhiveOdbija`, `TestUvozArhiveKadUpisPadne`, `TestIzvozArhivePrekoZaticeneDatotekeSamoZaCitanje` |
| `cop_dijelovi_test.go` | treba pomoćnike iz `cop_rubovi_test.go`, `peers_test.go` | `TestCopDioPrekoGranice`, `TestUvozCopaPotpisPrijeZapisa`, `TestCitanjeCopaDijelovi`, `TestUvozCopaSadrzajKojiSeNeDaProcitati`, `TestUvozCopaPotpisanSKrivimZapisima` |
| `cop_izdavac_test.go` | treba pomoćnike iz `cop_rubovi_test.go`, `peers_test.go` | `TestUvozCopaPodTudjimImenom` |
| `cop_karta_uvoz_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestPaketKarteIzmedjuCvorovaMreze`, `TestPaketKarteOdbija`, `TestPaketKarteRubovi`, `TestSpremiKartuRacunaDijelove`, `TestPaketKarteNeBrisePostojecuKartuKadOtisakNeOdgovara`, `TestPonovljeniUvozKarteNeOstavljaDuplikate` |
| `cop_mreza_test.go` | uvozi goCOP: `obracun`, `repository` | `TestUvozCopaBezMrezeSamoVlastiti`, `TestUvozCopaSamoIzSvojeMreze`, `TestVlastitiKljuc` |
| `cop_popis_test.go` | uvozi goCOP: `pretplate` | `TestNajkraciZapisCopa`, `TestUvozCopaZapisiIPopisDoBrojaIzManifesta`, `TestCitanjeCopaPopis`, `TestCitanjeCopaSadrzajBezZapisa`, `TestUvozCopaSadrzajPoZapisu`, `TestOtvaranjeCopaBrojStavki`, `TestPopisCopaPrekinutUsredNiza`, `TestCitanjeCopaZapisiSeNeDajuRaspakirati`, `TestUpisSadrzajaCopaBezZelje` |
| `cop_pregled_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `cop_dijelovi_test.go`, `cop_rubovi_test.go`, `peers_test.go` i drugih | `TestPregledCopaBezUpisa`, `TestPregledCopaOdbijenIPokvaren`, `TestPregledCopaKriviZapisi`, `TestPorukaIzdanja`, `TestPregledCopaKnjigaSeNeDaProcitati`, `TestKanaliPregleda` |
| `cop_rubovi_test.go` | uvozi goCOP: `pretplate` | `TestOznakaObuhvataCopa`, `TestCitanjeCopaPreskaceIzostavljeno`, `TestCitanjeCopaOdbija`, `TestUvozCopaOdIzdavacaIzvanMreze`, `TestUvozCopaOdbijaDrugiOtisakIstogIzdanja`, `TestUvozCopaPremaPretplatiIOgradi`, `TestUvozCopaSadrzaj`, `TestUvozCopaKadBazaPadne`, `TestIzvozCopaPreskaceNeispravnuVerziju`, `TestIzvozCopaKadNemaIliNeMozeCitati`, `TestIzvozCopaKadPisanjePadne`, `TestIzvozCopaPopisSadrzaja`, `TestIzvozCopaKadKatalogNePrimaUpis` |
| `cop_test.go` | uvozi goCOP: `models`, `repository` | `TestCopIzdanjeKanalaPutujeDatotekom` |

### Putovi i veze: Tailscale, lokalna mreža, WEB sync, raspored, upis

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `bez_tailscalea_test.go` | treba pomoćnike iz `peers_test.go`, `petlja_test.go`, `razgovor_tijek_test.go`, `tailscale_test.go` | `TestCvorBezTailscaleaNeDobivaTailscaleAdrese`, `TestCvorIzvanTailscaleMrezeNeDobivaAdrese`, `TestCvorBezTailscaleaNeSaljeNiNePrima`, `TestKnjigaNikadNemaTailscaleAdresa` |
| `cvorovi_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `karta_pomoc_test.go`, `naucene_adrese_test.go`, `peers_test.go` i drugih | `TestZaboravCvora`, `TestZaboravKadBazaNeSuradjuje`, `TestPortRazmjeneZaAdresuBezPorta`, `TestPronalazenjeOsvjezavaPoznateCvorove`, `TestPronalazenjeBezTvrdnjeOTailscaleAdresi`, `TestLokalnaMrezaBezTailscaleAdrese`, `TestCekanjeNaUparivanje`, `TestCvorNeZaboravljaSamSebe` |
| `nalaz_mreze_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `karta_razgovor_mreza_test.go`, `raspored_test.go`, `tailscale_test.go` | `TestGlasnikSePonovnoPokrene`, `TestRazmakGlasnika`, `TestGlasnikNaZauzetomPortuPokusavaOpet`, `TestKrugDijeliPronalazenje` |
| `naucene_adrese_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `kljuc_cvora_test.go`, `peers_test.go`, `petlja_test.go` i drugih | `TestPrivatnaIPIAdresaZaUcenje`, `TestNoteSyncBezNoveVerzije`, `TestNoteSyncNeVracaObrisanZapis`, `TestDolazniJavniICGNATSeNeUci`, `TestDolaznaAdresaUciTekNakonPoziva`, `TestRutaPodmrezeSeNeUci`, `TestNaucenaAdresaOstajeLokalno`, `TestTvrdnjaSKrivimKljucemSeNeUci`, `TestNajviseCetiriNaucene`, `TestNauceneAdreseRubovi`, `TestTvrdnjeRubovi` |
| `pokusaji_test.go` | treba pomoćnike iz `peers_test.go`, `petlja_test.go`, `raspored_test.go`, `tailscale_test.go` | `TestGreskaPoAdresi`, `TestPrekinutaRazmjenaNePamtiPokusaj`, `TestPokusajiNajviseSesnaestPoRacunalu` |
| `prekidac_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `karta_pomoc_test.go`, `karta_razgovor_mreza_test.go`, `peers_test.go` i drugih | `TestPrekidacTailscaleIskljucen`, `TestVezaNaVlastitiTailscale`, `TestIskljucenTailscaleOdbijaRazmjenuNaTailscaleAdresi`, `TestOdbijenaTailscaleRazmjenaNepoznatogCvora` |
| `priprema_weba_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `nakon_uparivanja_test.go`, `razgovor_tijek_test.go`, `rubovi_test.go` i drugih | `TestPauzaPoParu`, `TestRazlogPauze`, `TestNajviseCetiriPripreme`, `TestPozadinaNakonZaustavljanja`, `TestGreskaZaPauzu`, `TestIshodPripremeUBrojace`, `TestOznakaWeba`, `TestKadNemaPripreme` |
| `proba_quic_test.go` | treba pomoćnike iz `peers_test.go`, `razgovor_rubovi_test.go`, `razgovor_tijek_test.go`, `tailscale_test.go` i drugih | `TestProbaRazmjeneTCPUMjehuru`, `TestProbaRazmjeneQUICUMjehuru` |
| `provjera_racunala_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `karta_pomoc_test.go`, `peers_test.go`, `petlja_test.go` i drugih | `TestProvjeraVezeSRacunalom`, `TestIzvoriAdresa`, `TestProvjeraVezeBezRacunala`, `TestProvjeraNajviseAdresaPoPutu` |
| `put_razmjene_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `nakon_uparivanja_test.go`, `peers_test.go`, `petlja_test.go` i drugih | `TestPutRazmjeneObjeStrane`, `TestPutRazmjeneRazlogIZaborav`, `TestPutRazmjeneBrojaci`, `TestPutRazmjeneBezBaze`, `TestRazlogNakonIPrivatnaAdresa`, `TestSamoDolaziIRTT`, `TestSyncStatesPokvarenRedak` |
| `put_veze_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `peers_test.go`, `petlja_test.go`, `raspored_test.go` i drugih | `TestPutDolazneVeze`, `TestPutOdlazneVezePrekoRutePodmreze`, `TestPutZadnjeVeze` |
| `raspored_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `ishod_razmjene_test.go`, `nakon_uparivanja_test.go`, `rubovi_test.go` | `TestRedNaCvorPremaSutnji`, `TestRazmakSinkronizacije`, `TestKrugZoveSamoOneKojimaJeRed`, `TestKrugKadPopisNijeDostupan`, `TestAutomatskaSinkronizacija` |
| `signal_cvora_test.go` | treba pomoćnike iz `korak_spojnica_test.go`, `peers_test.go`, `petlja_test.go`, `rupa_posrednika_test.go` | `TestPrijavaKodStalnogCvora`, `TestNakonClanstva`, `TestCuvarMreze`, `TestClanstvoNakonPovrsine`, `TestKljucSastajalistaPrekinut` |
| `spajanje_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `karta_pomoc_test.go`, `karta_razgovor_mreza_test.go`, `peers_test.go` i drugih | `TestRazmjenaSamoSPoznatimClanom`, `TestRazmjenaKadNijednaAdresaNeOdgovara`, `TestTunelKojiPrestaneRaditiIdeUDnevnik`, `TestZauzetPortRazmjeneTunelPrima`, `TestTunelIPortDijeleMjestaRazmjena` |
| `tailscale_test.go` | treba pomoćnike iz `cvorovi_test.go`, `karta_pomoc_test.go`, `kljuc_cvora_test.go`, `peers_test.go` i drugih | `TestJeTailscaleAdresa`, `TestSamoTailscale`, `TestTailscaleAdreseNeIduUZapisCvora`, `TestRucnaTailscaleAdresaSeOdbija`, `TestTailscaleAdreseSamoPrekoTailscalea`, `TestPrekoTailscalea`, `TestUparivanjePrekoTailscalea`, `TestZapamtiUparivanje`, `TestZaboravljenCvorBezBiljeskeORazmjeni`, `TestVidjenaTailscaleAdresaNeIdeUKnjigu`, `TestRedoslijedAdresaZaSpajanje`, `TestTailscaleZaDrugoga`, `TestZapamceneTailscaleAdreseRubovi` |
| `upis_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `karta_razgovor_mreza_test.go`, `ograde_razgovora_test.go`, `peers_test.go` i drugih | `TestDvijeRazmjeneIstodobnoNaIstiCvor`, `TestZauzetUpisOdbijaOstatakRazgovora`, `TestZauzetUpisPozivatelja`, `TestZauzetUpisSadrzaja`, `TestUvozCekaBravuUpisa`, `TestUpisPrimljenogRubovi`, `TestUpisPreskaceNeispravnePrimljene` |
| `veza_koraka_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `korak_razgovora_test.go`, `peers_test.go`, `razgovor_tijek_test.go` i drugih | `TestIstaLokalnaMreza`, `TestMrezeSucelja`, `TestPonavljanjeZbogKarteImaGranicu` |
| `web_sync_pokretanje_test.go` | treba pomoćnike iz `ceka_granica_rupe_test.go`, `karta_razgovor_mreza_test.go`, `peers_test.go`, `petlja_test.go` i drugih | `TestWebSyncRadiCimSePokrene`, `TestWebSyncBezSlusalice`, `TestIskljucenWebSyncNeKreceDvaput` |
| `web_sync_razmjena_test.go` | treba pomoćnike iz `bez_tailscalea_test.go`, `nakon_uparivanja_test.go`, `peers_test.go`, `petlja_test.go` i drugih | `TestWebSyncTablicaKrozSyncWith`, `TestWebSyncPrviSusret`, TestWebSync između dva računala iza NAT-a |
| `web_sync_redoslijed_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `peers_test.go`, `petlja_test.go`, `razgovor_tijek_test.go` i drugih | `TestRazmjenaNeCekaPripremu`, `TestLANPobijediZivuSesiju`, `TestJavneAdreseZajedno`, `TestTunelOdmahBezPripreme`, `TestPauzaNakonIskljucenog`, `TestWebSyncBezTailscalea`, `TestWebSyncDijeliMjesta`, `TestOpozivZatvaraWebSesiju`, `TestUtrkaRubovi`, `TestKrugRazvrstava` |
| `web_sync_rubovi_test.go` | treba pomoćnike iz `nakon_uparivanja_test.go`, `peers_test.go`, `petlja_test.go`, `razgovor_tijek_test.go` i drugih | `TestMrtvaSesijaNeDrziKrug`, `TestPauzaUzStaruLANAdresu`, `TestPauzaIzaNATaBezCuvanjaPorta`, `TestPodmetnutKljucUZapisuZaWebSync`, `TestNajviseAdresaPoPutu`, `TestOgraniciPoPutu`, `TestSesijaWebaRubovi` |

### Ploča, dnevnik i zapis odbijenoga

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `ishod_razmjene_test.go` | treba pomoćnike iz više izostavljenih datoteka | `TestZapisIshodaRazmjene` |
| `odbijeno_test.go` | treba pomoćnike iz `ceka_nadogradnju_razmjena_test.go`, `karta_pomoc_test.go`, `karta_razgovor_mreza_test.go`, `karta_zakljucano_test.go` i drugih | `TestZapisOdbijenogZbrajaICisti`, `TestZapisOdbijenogKadBazaNeRadi`, `TestOdbijenoNaVratimaIOdbiliSmo`, `TestOdbijenoIzIshodaRazgovora`, `TestNovostiUZapisuOdbijenog`, `TestKvaroviRazmjene`, `TestKvaroviPotpisa` |
| `stanje_bez_baze_test.go` | treba pomoćnike iz `inacica_test.go`, `karta_razgovor_mreza_test.go` | `TestStanjeRazmjeneBezBaze` |
| `status_rubovi_test.go` | treba pomoćnike iz `karta_pomoc_test.go`, `karta_razgovor_mreza_test.go`, `mreza_rubovi_test.go`, `nakon_uparivanja_test.go` i drugih | `TestUpozorenjaPloce`, `TestPlocaZnaNauceneAdrese`, `TestPlocaRedoslijedIDostupnost`, `TestPlocaKadBazaNeRadi` |
| `zona_dnevnika_test.go` | treba pomoćnike iz `kljuc_cvora_test.go` | `TestDnevnikPiseDatumUZadanojZoni` |

### Pretplate i kanali

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `kanali_test.go` | uvozi goCOP: `pretplate` | `TestRedoslijedKanala`, `TestZeljeniSadrzajPremaPretplatiIOgradi`, `TestZeliSadrzajPoPretplati`, `TestNaziviDatotekaArhive` |
| `oblik_zelja_test.go` | uvozi goCOP: `pretplate` | `TestOblikZeljaUGranici`, `TestNeispravnaPravilaOdbijajuGranicu` |
| `pretplate_spojnica_test.go` | uvozi goCOP: `pretplate` | `TestPretplateAplikacije` |
| `propisi_pretplata_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestPropisStizePretplatnikuPodrucja` |
| `subscriptions_test.go` | uvozi goCOP: `pretplate` | `TestPretplataOgradjujeRazmjenu`, `TestBrisanjeKanalaBriseOdbaceneVrijednosti` |

### Karta i uloge računala (goCOP)

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `karta_dopuna_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestPoljeKarteDajePrijaviKarte`, `TestDopunaKarteIstodobno`, `TestZnanjeKarteVecOcisceno` |
| `karta_ime_protokola_tijek_test.go` | uvozi goCOP: `vektorskakarta` | `TestTijekKarteUzImeProtokolaIzOznake` |
| `karta_netrazeno_tijek_test.go` | uvozi goCOP: `vektorskakarta` | `TestTijekDioKarteSOtiskomPDFa` |
| `karta_ograda_test.go` | uvozi goCOP: `models` | `TestOgradaDijelovaPoPutu`, `TestDajKarteURazgovoruStajeUOstatak` |
| `karta_pomoc_test.go` | uvozi goCOP: `models`, `vektorskakarta` | samo pomoćnici (čvorovi, mreža, razgovor) za druge testove |
| `karta_prijava_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestPrijaviKorakKartuPrijaviPostaviKarte`, `TestPrijenosKarteNultaVrijednost`, `TestPostaviKarteIstodobno`, `TestPostaviKarteIzgubljeniPrviPoziv`, `TestPrijavaKarteUzImeProtokolaIzOznake` |
| `karta_razgovor_mreza_test.go` | uvozi goCOP: `vektorskakarta` | `TestKartaStizeUDijelovimaKrozViseRazgovora`, `TestKartaPrekoPosrednika`, `TestKartaMjesovitaMreza`, `TestDijeloviNeIduCvoruBezOznake`, `TestKrivDioKarteSeOdbacuje`, `TestDvaRazgovoraNeTraziIsteDijelove`, `TestDioSeUpisujeIUzZauzetuBravu`, `TestKartaNastavljaNakonPonovnogPokretanja`, `TestKartaUzPDFIOgradu`, `TestKartaUzGranicuStavki`, `TestKartaUObraniSamoULokalnojMrezi`, `TestKartaUObraniRazgovorom`, `TestKrugRazmjenaDovrsiKartu`, `TestKartaKrozSporiTunel` |
| `karta_tijek_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestTijekDijeloviKarte`, `TestTijekBezOznakeNemaDijelovaKarte` |
| `karta_vektori_test.go` | treba pomoćnike iz `uloge_karta_stalne_test.go`, `uloge_test.go`, `vektori_zice_test.go` | `TestKartaIzVektoraGranice` |
| `karta_zakljucano_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestKartaUStupcuRazmjene`, `TestOznakaKarteNijeDjelomicna`, `TestOznakaKarteOstajeUzMnogoOznaka`, `TestPozdravWebSyncaNosiOznakuIKartu` |
| `karta_znanje_test.go` | treba pomoćnike iz `karta_dopuna_test.go`, `karta_pomoc_test.go`, `korak_spojnica_test.go` | `TestRazmjenaJavljaKartu` |
| `uloge_karta_prijenosa_test.go` | uvozi goCOP: `models`, `ulogecvora` | `TestUlogeIKartaPrijenosaUZnanjuStalne` |
| `uloge_karta_stalne_test.go` | treba pomoćnike iz `brisanje_kanala_gocop_test.go`, `razgovor_tijek_test.go` | `TestUlogeIKartaUZnanjuStalne`, `TestUlogeCvoraURetcimaStalne`, `TestUlogeIKartaDrugogCvoraUStupcima`, `TestKrivTipUlogaRusiGranicu`, `TestKrivTipKarteNeRusiGranicu`, `TestKrivTipKarteRazgovorIdeDoKraja` |
| `uloge_razmjena_test.go` | uvozi goCOP: `ulogecvora` | `TestRazmjenaNosiUloge` |
| `uloge_test.go` | treba pomoćnike iz `razgovor_tijek_test.go`, `rubovi_test.go`, `web_sync_redoslijed_test.go` | `TestUlogeNoveBazeNisuPostavljene`, `TestPostavljeneUlogeVrijedeIOstaju`, `TestNepoznatKljucUlogaSePreskace`, `TestUcitavanjeUlogaKadBazaNeSuradjuje`, `TestPostavljanjeUlogaKojeSeNeZapisu`, `TestPrijavaUloga` |
| `uloge_znanje_test.go` | treba pomoćnike iz `razgovor_tijek_test.go`, `znanje_test.go` | `TestMojeZnanjeNosiUloge`, `TestZapamceneUlogeDrugogCvora` |
