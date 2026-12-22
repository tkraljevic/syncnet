# Testovi koji nisu preneseni

Go modul je složen iz goCOP-a na commitu `2808ad84`. Uz kod su preneseni
testovi koji ne trebaju ništa od goCOP-a izvan paketa koji su ovdje. Ostali
su ostali u goCOP-u.

Svi izostavljeni testovi su iz paketa `sync` (u goCOP-u `internal/peers`).
Iz ostalih paketa (`syncnet`, `ledger`, `blobs`, `nettest`, `natsim`,
`internal/adresabaze`, `internal/tailscale`) preneseni su svi testovi.

| | Datoteke | Testovi |
|---|---|---|
| `sync` u goCOP-u | 156 | 747 |
| preneseno | 101 | 545 |
| izostavljeno | 55 | 202 |

## Ispitna shema

Paket `sync` čita i piše tablice koje sam ne stvara: računala, članstva,
ovlasti, opozive, stanje razmjene, rupe i druge. Stvara ih aplikacija. Da se
testovi mogu pokrenuti ovdje, tablice im daje `internal/ispitnabaza`, a
pravila pretplate `internal/ispitnepretplate`. Oba paketa služe samo
testovima i izvan ovog modula ne mogu se uvesti.

Imena računala, mreža i zapisa u prenesenim testovima su izmišljena.

## Zašto ostali nisu ovdje

Dio testova izravno uvozi goCOP-ove pakete: repozitorije i modele
(`repository`, `models`), kartu (`vektorskakarta`) i druge, ili treba
pomoćnike iz takvih datoteka. Dio treba primjenu članstava i ovlasti iz
knjige verzija u tablice, što u goCOP-u radi `repository`, a ispitna shema
nema.

## Što u syncnetu ostaje bez pokrića

- opoziv, rokovi i obnova članstva, kopija ključa mreže i obavijesti o roku;
- lanac povjerenja preko ovlaštenog primatelja i podmetnuta članstva;
- uparivanje dvaju čvorova preko mreže od početka do kraja, s primjenom
  primljenog u tablice;
- dio testova sadržaja po otisku, skraćene delte i prijenosa datotekom koji
  trebaju goCOP-ove zapise.

Testovi karte bez interneta ostaju u goCOP-u i inače, jer je karta stvar
aplikacije.

## Vektori razgovora

`vektori_zice_test.go` iz `sync` čita `sync/testdata/vektori-razgovora.json`.
Ta datoteka nije ista kao `vektori/vektori-razgovora.json` u korijenu
repozitorija: u njoj su još tri zapisa s kartom (`frontierSKartom`,
`frontierPraznaKarta`, `znanjeSKartom`). Zato je kopija ostala uz paket.

## Popis po datoteci

Stupac „Zašto je vani” kaže koje goCOP-ove pakete datoteka uvozi, iz kojih
izostavljenih datoteka su joj pomoćnici ili što joj još nedostaje. Popis
razloga nije nužno potpun.

### Uparivanje, primanje u mrežu, članstva, ovlasti, opoziv i obnova

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `clanstvo_oznake_test.go` | uvozi goCOP: `repository` | `TestKrivotvorenoClanstvoNeMijenjaKljuc`, `TestPrimateljNeZauzimaTudjeIme`, `TestPrvoIzdanoClanstvoImaPrednost`, `TestOznakaKljucaOdNajnovijeg`, `TestClanstvaIzKnjigeRubovi`, `TestOznakaDokazanogPoPotvrdi`, `TestOpozivImenaOpozivaSvaValjanaClanstva`, `TestDolaznaPoPotvrdiIzCertifikataSeBiljezi` |
| `dvojnik_test.go` | uvozi goCOP: `db`, `razmjenarijecima`, `repository` | `TestDvojnikImenaSeOdbija`, `TestNazivanjeRadiUparivanja` |
| `istek_mreze_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestClanUPricuviRazmjenjujeIObnoviSe`, `TestClanNakonPricuveSamoNovimPrimanjem`, `TestPrimateljBezObnoveUpozorava`, `TestPrimateljUPricuviClanoviIstjecuSvojimDanom`, `TestClanstvoPrimateljaNeTrajeDuljeOdOvlasti`, `TestRacunaloSKljucemNakonPricuve` |
| `izmjena_cvora_test.go` | uvozi goCOP: `repository` | `TestIzmjenaCvoraCekaUpisPrimljenog`, `TestIzmijeniCvorRubovi` |
| `kljuc_dogadjaj_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestDogadjajiKljuca`, `TestSkupineObavijesti`, `TestCekanjeObavijesti` |
| `kljuc_kopija_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestKopijaKljucaMreze`, `TestKopijaKljucaKadDiskIBazaNeRade`, `TestImeDatotekeKopije`, `TestUpozorenjaKljucaMreze`, `TestIzdajVlastituOvlastRubovi` |
| `mreza_kljuc_test.go` | uvozi goCOP: `db` | `TestOsnivanjePreuzimaZateceniKljuc`, `TestOsvjeziSebeMijenjaSamoNaziv` |
| `obnova_obavijest_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestObavijestiRoka`, `TestVlastitaOvlastRacunalaSKljucem`, `TestObavijestiRokaKadBazaNeRadi` |
| `obnova_rubovi_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestZahtjevPodTudjimImenom`, `TestObnovaKadBazaNeRadi`, `TestNeuspjelaObnovaNaZahtjev`, `TestOvlastKojaSeNeObnavlja`, `TestObnovaSamoUzUspjesnuRazmjenu`, `TestUpozorenjaRokova`, `TestTekstClanstvaSKljucem`, `TestZahtjevObnoveIzBuducnosti` |
| `obnova_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestRokZa`, `TestPricuvaNakonIsteka`, `TestObnovaPrekoPosrednika`, `TestOpozvanClanNeDobivaObnovu`, `TestPrimateljUPricuviNePrima`, `TestOvlastSeObnavljaNaZahtjev`, `TestOsnivacObnavljaSebe`, `TestZahtjevObnoveRubovi` |
| `opoziv_obnova_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestOpozivIZahtjevPrije`, `TestOpozivIZahtjevPoslije`, `TestOpozivIGumbObnovi`, `TestOpozivINovoUparivanje`, `TestOpozivIKopijaKljuca`, `TestOpozivDrugogPrimatelja` |
| `opoziv_odluke_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestOpozivClanstvaKljucemMrezeDoSada`, `TestOpozivPrimateljaDoIzdavanjaClanstva`, `TestTrenuciOpozivaClanstva`, `TestOpozivKljucemMrezeBezValjanogClanstva`, `TestOpozivNeNosiDatumIzBuducnosti`, `TestPonovniPrijemIzaOpoziva`, `TestOvlastSeCitaIzTabliceIKnjige`, `TestVlastitaOvlastVrijediSada`, `TestZadnjaOvlast`, `TestClanSOvlascuBezRedaClanstva`, `TestOvlastPoImenuRacunala`, `TestPopisOvlastiUzOvlastUnaprijed`, `TestNovaOvlastIzaOpoziva`, `TestNovaOvlastRubovi`, `TestUpozorenjeOpozivaPrimatelja`, `TestUpozorenjeOpozivaPrimateljaKontrola`, `TestProblemRokaOvlasti`, `TestOpozivClanaGreskeBaze`, `TestObnovljenaOvlastSamoVazeca` |
| `opoziv_ovlasti_test.go` | uvozi goCOP: `repository` | `TestOpozivClanaOpozivaSveOvlastiZaPrimanje`, `TestOpozivClanaKontrola`, `TestOpozivOvlastiPokrivaSvakuIzdanu`, `TestPrimateljNeOpozivaClanaSOvlascuIzKnjige`, `TestRedakDrugogSadrzajaNeZaklanjaOpoziv`, `TestZapisaniOpozivZamijeniRedakIsteOznake`, `TestOpoziviIzTabliceIKnjigeRubovi`, `TestOpozivClanaKadUpisOvlastiPadne` |
| `opoziv_rokovi_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestOpozivClanaSIsteklimClanstvom`, `TestOpozivPokrivaOvlastIzdanuUnaprijed`, `TestOpozivSeCitaPodSvojomOznakom`, `TestOpozivClanaMiceSvakiRedOvlasti` |
| `otisak_mreze_test.go` | uvozi goCOP: `razmjenarijecima` | `TestOtisakKljucaMreze`, `TestUparivanjePokazujeOtisakMreze`, `TestUparivanjeBezClanstvaBezOtiska`, `TestUparivanjeBezMrezeBezOtiska` |
| `ovlast_lanac_test.go` | treba pomoćnike iz `dvojnik_test.go`, `peers_test.go`, `punjenje_razmjena_test.go` | `TestOvlasteniPrimateljILanacPovjerenja`, `TestOpozvanoClanstvoIzCertifikataSeOdbija`, `TestPrimanjeNaDaljinu`, `TestKrivotvorenaOvlastNePrima`, `TestKoSmijeOpozvatiClanstvo`, `TestKrivotvorenIArhiviranOpozivNemajuUcinka` |
| `podmetnuti_kljuc_test.go` | treba pomoćnike iz `peers_test.go`, `podmetnuto_clanstvo_test.go` | `TestPodmetnutiKljucUZapisuCvora`, `TestDolaznaRazmjenaIdeOnomeKoJeDokazaoKljuc`, `TestNoviKljucStizeTrecemCvoru` |
| `podmetnuto_clanstvo_test.go` | uvozi goCOP: `razmjenarijecima` | `TestPrimateljNePreuzimaTudjeIme`, `TestDvojnikKojegJePrimioPrimateljNeZauzimaIme`, `TestKrivotvorenoClanstvoNeIskljucujeClana`, `TestKrivotvorenoClanstvoNeOtvaraImeZaDvojnika` |
| `potvrda_prava_test.go` | uvozi goCOP: `models`, `repository` | `TestPotvrdaPravaKrozRazmjenu`, `TestPotvrdaPravaKrozStarijiProgram`, `TestPotvrdaPravaPotpisIKljuc` |
| `prava_na_potvrdi_test.go` | uvozi goCOP: `models`, `repository` | `TestUvozPromjenePravaCekaPotvrdu` |
| `pri_primanju_test.go` | treba primjenu članstava i ovlasti iz knjige u tablice | `TestUpisMrezeBezSpojnice`, `TestNastavakPrimanjaTekNakonUpisa` |
| `primanje_test.go` | uvozi goCOP: `db` | `TestNeovlastenaPotvrdaNePrimaUMrezu` |
| `punjenje_razmjena_test.go` | uvozi goCOP: `db`, `repository` | `TestPunjenjeStizeRacunaluBezImenika`, `TestPunjenjePrimljenogRacunalaNeVracaDatoteke`, `TestOsnivanjeSaZatecenimKljucemOdbacujePunjenje`, `TestPrimanjeBezOdbacivanjaPunjenjaNijeUpisano`, `TestUpisiMrezuGreske` |
| `zapis_pravila_cuvanja_test.go` | uvozi goCOP: `db`, `pravilocuvanja` | `TestZapisPravilaCuvanjaStalan` |

### Razgovor razmjene između dva čvora

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `ceka_nadogradnju_razmjena_test.go` | uvozi goCOP: `obracun`, `repository` | `TestZapisCekaNadogradnjuOdKrajaDoKraja`, `TestNepoznatZapisPrimijeniSeNakonNadogradnje` |
| `inacica_razmjena_test.go` | uvozi goCOP: `razmjenarijecima` | `TestRazmjenaNosiInacicuPrograma` |
| `oznake_poslova_test.go` | treba pomoćnike iz `peers_test.go` | `TestDolaznaRazmjenaIdePodOznakomPosla`, `TestRazmjenaBezOmotaPosla` |
| `peers_test.go` | uvozi goCOP: `brisanjekanala`, `db`, `models`, `pretplate`, `razmjenarijecima`, `repository` | `TestDvaCvoraSeUpareISinkroniziraju`, `TestNeupareniCvorNeDobivaRazmjenu`, `TestArhiviranjePutujeMedjuCvorovima`, `TestClanBezKljucaNeMozePrimitiOutsidera`, `TestDvijeMrezeNemajuNistaZajednicko`, `TestOpozivClanstvaPutuje` |
| `potpis_verzije_put_test.go` | treba pomoćnike iz `peers_test.go`, `sadrzaj_test.go` | `TestPotpisVerzijeKruzniPut` |
| `skracena_delta_test.go` | treba pomoćnike iz `peers_test.go`, `sadrzaj_test.go` | `TestSkracenaDeltaSNazvaneStraneNastavljaOdmah` |
| `znanje_razmjena_test.go` | treba pomoćnike iz `inacica_razmjena_test.go`, `karta_zakljucano_test.go`, `peers_test.go`, `sadrzaj_test.go` | `TestRazmjenaNosiZnanje`, `TestRazmjenaNosiZnanjeSKartom` |

### Rupe u nizu i granica odbijenih

| Datoteka | Zašto je vani | Testovi |
|---|---|---|

### Potpis autora verzije

| Datoteka | Zašto je vani | Testovi |
|---|---|---|

### Sadržaj (blobs) u razmjeni

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `prilozi_listova_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestFotografijaListaStizeNaDrugiCvor`, `TestFotografijaListaPrimljenogPrijePopravka`, `TestKazaloNeTraziFotografijuLista`, `TestDrugoPodrucjeNeTraziFotografijuLista`, `TestOtpustenaFotografijaListaSeVraca` |
| `sadrzaj_test.go` | uvozi goCOP: `db`, `models`, `pretplate`, `repository` | `TestSadrzajPutujePremaRaziniPretplate`, `TestNezeljeniSadrzajNeZadrzavaZeljeni`, `TestSlikaPrijaveGreskePutujeRazmjenom`, `TestIsteklaSlikaPrijaveNeKruziRazmjenom` |

### Brisanje kanala

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `brisanje_kanala_gocop_test.go` | uvozi goCOP: `brisanjekanala`, `db` | `TestBrisanjeKanalaSvakeVrste`, `TestBrisanjeKanalaOstavljaNastaloOvdje`, `TestBrisanjeKanalaKadUpisPadne`, `TestKanalSamoSDokumentimaSeDaObrisati`, `TestPaketArhiveNijeNaPopisuKanala` |
| `brisanje_nastalo_ovdje_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestBrisanjeKanalaNeGubiNastaloNaLaptopu` |
| `brisanje_tudjih_izmjena_test.go` | uvozi goCOP: `models`, `pretplate`, `repository` | `TestBrisanjeKanalaNeVracaZapisKojiJeUredObrisao`, `TestBrisanjeKanalaOstavljaDvojnikNastaoNaLaptopu`, `TestBrisanjeKanalaVracaIzvornikNastaoNaLaptopu`, `TestBrisanjeKanalaNeBriseNoviListUreda`, `TestBrisanjeKanalaOdnosiOtvoreniZadatak`, `TestBrisanjeKanalaVracaPDFDvojnikaNastalogNaLaptopu`, `TestBrisanjeKanalaOstavljaFotografijuListaMijenjanogNaLaptopu` |

### Prijenos datotekom: arhiva i paket

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
| `archive_test.go` | treba pomoćnike iz `peers_test.go` | `TestIzvozIUvozKanalaKrozDatoteku` |
| `arhiva_pretplata_test.go` | uvozi goCOP: `pretplate` | `TestPaketArhiveStizeUzPraviloSveVrste`, `TestCijelaArhivaUzSveVrsteZaSvaPodrucja` |
| `cop_karta_uvoz_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestPaketKarteIzmedjuCvorovaMreze`, `TestPaketKarteOdbija`, `TestPaketKarteRubovi`, `TestSpremiKartuRacunaDijelove`, `TestPaketKarteNeBrisePostojecuKartuKadOtisakNeOdgovara`, `TestPonovljeniUvozKarteNeOstavljaDuplikate` |
| `cop_mreza_test.go` | uvozi goCOP: `obracun`, `repository` | `TestUvozCopaBezMrezeSamoVlastiti`, `TestUvozCopaSamoIzSvojeMreze`, `TestVlastitiKljuc` |
| `cop_test.go` | uvozi goCOP: `models`, `repository` | `TestCopIzdanjeKanalaPutujeDatotekom` |

### Putovi i veze: Tailscale, lokalna mreža, WEB sync, raspored, upis

| Datoteka | Zašto je vani | Testovi |
|---|---|---|

### Ploča, dnevnik i zapis odbijenoga

| Datoteka | Zašto je vani | Testovi |
|---|---|---|

### Pretplate i kanali

| Datoteka | Zašto je vani | Testovi |
|---|---|---|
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
| `karta_zakljucano_test.go` | uvozi goCOP: `models`, `vektorskakarta` | `TestKartaUStupcuRazmjene`, `TestOznakaKarteNijeDjelomicna`, `TestOznakaKarteOstajeUzMnogoOznaka`, `TestPozdravWebSyncaNosiOznakuIKartu` |
| `karta_znanje_test.go` | treba pomoćnike iz `karta_dopuna_test.go`, `karta_pomoc_test.go` | `TestRazmjenaJavljaKartu` |
| `uloge_karta_prijenosa_test.go` | uvozi goCOP: `models`, `ulogecvora` | `TestUlogeIKartaPrijenosaUZnanjuStalne` |
| `uloge_razmjena_test.go` | uvozi goCOP: `ulogecvora` | `TestRazmjenaNosiUloge` |
