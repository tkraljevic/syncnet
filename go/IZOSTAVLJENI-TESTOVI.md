# Testovi koji nisu preneseni

Go modul je složen iz goCOP-a na commitu `2808ad84`. Uz kod su preneseni
testovi koji ne trebaju ništa od goCOP-a izvan paketa koji su ovdje. Ostali
su ostali u goCOP-u.

Svi izostavljeni testovi su iz paketa `sync` (u goCOP-u `internal/peers`).
Iz ostalih paketa (`syncnet`, `ledger`, `blobs`, `nettest`, `natsim`,
`internal/adresabaze`, `internal/tailscale`) preneseni su svi testovi.

Ove brojke i popis vrijede za taj commit. Izmjene do goCOP-a `v0.0.101-alfa`
prenesene su poslije, sa svojim testovima ili s testovima napisanim ovdje.
Od testova koji su u goCOP-u dodani do tog izdanja ovdje nema još 38 iz `internal/peers`,
6 iz `internal/ledger` i jednog iz `internal/razmjena`. Njih popis ne navodi.

| | Datoteke | Testovi |
|---|---|---|
| `sync` u goCOP-u | 156 | 747 |
| preneseno | 112 | 624 |
| izostavljeno | 44 | 123 |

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
pomoćnike iz takvih datoteka. Primjenu računala, članstava, ovlasti i opoziva
iz knjige u tablice, koju u goCOP-u radi `repository`, ovdje testovima daje
`internal/ispitnabaza`.

## Što u syncnetu ostaje bez pokrića

- lanac povjerenja preko ovlaštenog primatelja i podmetnuta članstva;
- uparivanje dvaju čvorova preko mreže od početka do kraja, s primjenom
  primljenog u tablice;
- dio testova sadržaja po otisku, skraćene delte i prijenosa datotekom koji
  trebaju goCOP-ove zapise;
- potpis potvrde prava (`PotpisiPotvrdu`, `DrziKljucMreze`,
  `NakonKljucaMreze`);
- radnja aplikacije pri primanju u mrežu (`PostaviPriPrimanjuUMrezu`).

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
| `dvojnik_test.go` | uvozi goCOP: `db`, `razmjenarijecima`, `repository` | `TestDvojnikImenaSeOdbija`, `TestNazivanjeRadiUparivanja` |
| `izmjena_cvora_test.go` | uvozi goCOP: `repository` | `TestIzmjenaCvoraCekaUpisPrimljenog`, `TestIzmijeniCvorRubovi` |
| `opoziv_obnova_test.go` | u goCOP-u ga više nema: pravilo je poslije promijenjeno, a novo čuva `obnova_opozvanog_test.go` | `TestOpozivIKopijaKljuca` |
| `otisak_mreze_test.go` | uvozi goCOP: `razmjenarijecima` | `TestOtisakKljucaMreze`, `TestUparivanjePokazujeOtisakMreze`, `TestUparivanjeBezClanstvaBezOtiska`, `TestUparivanjeBezMrezeBezOtiska` |
| `ovlast_lanac_test.go` | treba pomoćnike iz `dvojnik_test.go`, `peers_test.go`, `punjenje_razmjena_test.go` | `TestOvlasteniPrimateljILanacPovjerenja`, `TestOpozvanoClanstvoIzCertifikataSeOdbija`, `TestPrimanjeNaDaljinu`, `TestKrivotvorenaOvlastNePrima`, `TestKoSmijeOpozvatiClanstvo`, `TestKrivotvorenIArhiviranOpozivNemajuUcinka` |
| `podmetnuti_kljuc_test.go` | treba pomoćnike iz `peers_test.go`, `podmetnuto_clanstvo_test.go` | `TestPodmetnutiKljucUZapisuCvora`, `TestDolaznaRazmjenaIdeOnomeKoJeDokazaoKljuc`, `TestNoviKljucStizeTrecemCvoru` |
| `podmetnuto_clanstvo_test.go` | uvozi goCOP: `razmjenarijecima` | `TestPrimateljNePreuzimaTudjeIme`, `TestDvojnikKojegJePrimioPrimateljNeZauzimaIme`, `TestKrivotvorenoClanstvoNeIskljucujeClana`, `TestKrivotvorenoClanstvoNeOtvaraImeZaDvojnika` |
| `potvrda_prava_test.go` | uvozi goCOP: `models`, `repository` | `TestPotvrdaPravaKrozRazmjenu`, `TestPotvrdaPravaKrozStarijiProgram`, `TestPotvrdaPravaPotpisIKljuc` |
| `prava_na_potvrdi_test.go` | uvozi goCOP: `models`, `repository` | `TestUvozPromjenePravaCekaPotvrdu` |
| `pri_primanju_test.go` | uvozi goCOP: `db` (početni podaci) | `TestUpisMrezeBezSpojnice`, `TestNastavakPrimanjaTekNakonUpisa` |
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
