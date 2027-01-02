# syncnet: model prijetnji

English: [THREAT-MODEL.md](THREAT-MODEL.md)

Stanje 18. 12. 2026. Dokument kaže što syncnet štiti, od koga, čime i što
ne štiti. Odnosi se na inačicu 1 protokola iz [PROTOKOL.md](PROTOKOL.md) i
na izvedbu u Rustu u mapi `rust`. „Odjeljak N” u ovom dokumentu je odjeljak
opisa protokola. Uputa na dio ovog dokumenta piše se „točka 2.1” ili
„ograničenje 1”.

Gdje piše „Go”, misli se na kod iz kojeg syncnet nastaje (goCOP). Izvedba u
Rustu još nema logiku razgovora ni knjigu (`rust/README.md`). Pravila
primanja verzija, opoziva i pričuve isteklog članstva danas zato provodi
samo Go. U Rustu odluku tko smije na vrata donosi aplikacija, funkcijom koju
preda biblioteci (`KeyTrustChecker` u `tls.rs`).

Primjeri su izmišljeni. Aplikacija „bilješke” drži bilješke u SQLiteu i
dijeli ih među računalima jedne osobe ili male skupine.

## 1. Što štitimo

| Što | Čime |
|---|---|
| Sadržaj knjige: verzije i sadržaj po otisku | Na putu ga čita samo član: sve veze idu kroz TLS 1.3 s ključem računala (odjeljak 5), a WEB sync kroz QUIC sa svojim TLS-om (8.4). |
| Ključ računala | Ne putuje. Čuva se u datoteci uz bazu, nikad u bazi (odjeljak 4). |
| Ključ mreže | Privatni dio drže samo računala koja smiju primati članove (odjeljak 4). Kopija ključa ide samo u datoteku zaštićenu lozinkom (odjeljak 7, „Kopija ključa mreže”). |
| Članstvo: tko smije razmjenjivati | Članstvo potpisuje ključ mreže ili ovlašteni primatelj. Na vratima se gleda ključ dokazan u TLS-u (odjeljci 5 i 7). |
| Autorstvo verzije | Potpis autora: posrednik potpisanu verziju ne može promijeniti ni napisati pod tuđim imenom (odjeljak 11). |
| Cjelovitost sadržaja po otisku | Primatelj upisuje samo ono čemu otisak odgovara bajtovima i što je sam tražio (odjeljak 16). |
| Dostupnost | Samo djelomično: granice veličine, broja i roka (odjeljci 9 i 18). |

Što od ovoga ne vrijedi u nekim slučajevima, piše uz svakog napadača i u
točkama 3 i 4.

## 2. Tko napada

### 2.1 Netko u istoj lokalnoj mreži

**Što može:**

- poslati probu pronalaženja i dobiti odgovor: ime računala, ime za prikaz,
  port razmjene, port uparivanja dok računalo čeka uparivanje i `meta`
  (odjeljak 8.1). Odgovor nije šifriran ni potpisan;
- odgovoriti na tuđu probu lažnim odgovorom i tako poslati računalo na
  krivu adresu;
- spojiti se na port uparivanja dok računalo čeka uparivanje i dobiti
  njegov `Hello` bez koda (ograničenje 1);
- zauzeti čekanje uparivanja: računalo koje čeka obrađuje jednu po jednu
  vezu. Prva veza koja prođe TLS zauzme čekanje, a greška u `Hello` ili u
  dogovoru koda čekanje završi (Go `Listen` u `pair.go`, Rust
  `listen_pairing` u `pairing.rs`). Pravo računalo tada mora pokušati
  ponovno;
- stati u sredinu uparivanja. Kod od šest znamenki tada se na dva zaslona
  poklopi s vjerojatnošću jedan prema milijun po pokušaju;
- spojiti se na port razmjene, dovršiti TLS i dobiti vjerodajnice
  računala iz njegova certifikata (ograničenje 2);
- zauzimati mjesta za rukovanje (odjeljak 18).

**Što ga zaustavlja:**

- odgovor pronalaženja kaže samo gdje pokušati. Tko je na adresi, dokazuje
  TLS (odjeljak 8.1). Pozivatelj zna koji ključ druga strana mora dokazati
  i provjerava ga prije nego što pošalje svoj certifikat (odjeljak 5);
- uparivanje veže kod uz oba javna ključa i uz dva nasumična broja.
  Pozivatelj se obveže na svoj broj prije nego što vidi tuđi, pa napadač u
  sredini ne može birati kod (odjeljak 6). Ništa se ne sprema dok oba
  čovjeka ne potvrde;
- na vratima razmjene prolazi samo ključ s valjanim članstvom. Ostali se
  odbijaju bez poruke (odjeljak 5);
- granice rukovanja i rok prve poruke rukovanja (odjeljak 18; rok od 2 s
  je `EXCHANGE_CLIENT_HELLO_TIMEOUT` u `tls.rs`, prema Gou). Rust odgovara
  na probe pronalaženja samo s lokalnih adresa, najviše 20 odgovora u
  sekundi ukupno i 2 po adresi (`discovery.rs`). Go ima iste granice (`discovery.go`), ali
  odgovara samo petlji, link-localu i vlastitoj podmreži, a Rust svakoj
  privatnoj adresi.

**Što ne zaustavlja:** otkrivanje imena i portova kroz pronalaženje, `Hello`
na portu uparivanja, vjerodajnice s porta razmjene, ometanje uparivanja i
usporavanje razmjene zauzimanjem mjesta. Uparivanje štiti samo ako ljudi
stvarno usporede kod.

### 2.2 Netko na internetu bez članstva

**Što može:**

- isto što i napadač u lokalnoj mreži, na svakom portu koji je s interneta
  dostupan: portu razmjene, tunelu kroz web poslužitelj (odjeljak 8.3) i
  portu uparivanja ako je otvoren;
- slati pakete na UDP utičnicu WEB synca.

**Što ga zaustavlja:**

- vrata razmjene i tunela isto kao gore. U WEB syncu nečlan dobije kod
  `0x0104` i zatvara se cijela sesija (odjeljci 5 i 13);
- do TLS-a WEB synca dolazi samo adresa s koje je u zadnjih 30 sekundi
  stigao valjan udarac. Udarac nosi HMAC ključem izvedenim iz tajni iz
  potpisanog poziva i odziva (odjeljak 8.4). Bez tih tajni napadač udarac ne
  može napraviti;
- sastajalište provjerava članstvo računala koje se prijavljuje (Go,
  `sastajaliste.go`).

**Što ne zaustavlja:** vjerodajnice s porta razmjene i ometanje kao gore.
Vanjski HTTPS tunela štiti samo put do web poslužitelja (odjeljak 8.3).

### 2.3 Netko tko prisluškuje mrežu

**Što vidi:** tko s kim razgovara, kada i koliko. Vidi odgovore pronalaženja
u lokalnoj mreži, adrese i sesije u udarcima (odjeljak 8.4) te nešifrirani
početak TLS rukovanja. U njemu Rust šalje ime poslužitelja `<protokol>-sync`
i ALPN (`tls.rs`), pa se iz prometa vidi koja aplikacija razgovara.

**Što ga zaustavlja:** TLS 1.3 šifrira sadržaj i certifikate, pa
vjerodajnice i `Hello` u uparivanju ne vidi.

**Što ne zaustavlja:** metapodatke iz prve rečenice.

### 2.4 Bivši član s opozvanim ključem

**Što može:**

- zadržati sve što je primio. Opoziv ne briše ono što je već poslano;
- razmjenjivati s članom do kojeg opoziv još nije stigao. Opoziv putuje
  kao svaki drugi zapis (odjeljak 7);
- tom članu predati i nove verzije potpisane svojim ključem. Potpis autora
  ne gleda opoziv: ključ ostaje vezan uz ime (odjeljak 11). Kad ih taj član
  proslijedi, primaju ih i članovi koji opoziv imaju.

**Što ga zaustavlja:**

- opoziv: potpisan zapis koji poništava članstvo izdano do trenutka
  `issuedAt`. Ne da se povući, ni verzijom koja ga briše (odjeljak 7);
- vrata gledaju opoziv kod svake nove veze (odjeljak 5). Primatelj signala
  prima poruku samo od člana (odjeljak 8.4), a sastajalište provjerava
  članstvo pri prijavi (Go, `sastajaliste.go`);
- u Gou opoziv ovlasti poništava i članstva koja je taj primatelj izdao
  (`provjeriClanstvo` u `ovlast.go`). Opis protokola to ne kaže izrijekom.

**Što ne zaustavlja:** ono što je već primio i razmjenu s članovima koji
opoziv još nemaju.

### 2.5 Ukradeno računalo ili kopija baze

**Kopija same baze:**

- daje sve verzije i sadržaj, članstva, opozive, javni ključ mreže i adrese
  računala. Opis ne predviđa šifriranje baze, a Go koristi običan SQLite;
- ne daje ključ računala ni ključ mreže, jer su u datotekama uz bazu
  (odjeljak 4). S kopijom baze nitko se ne može spojiti kao član.

**Ukradeno računalo, ili kopija cijele mape s bazom:**

- ključ računala je u datoteci bez lozinke (PEM, prava 0600 na Unixu:
  `save_key_exclusive` u `identity.rs`, `zapisiKljuc` u Gou). Tko je ima,
  razmjenjuje kao to računalo dok ga mreža ne opozove;
- dok ključ nije opozvan, računalo može tražiti obnovu članstva (odjeljak
  7, „Obnova”). Isteklo članstvo vrijedi još 30 dana pričuve;
- ako računalo drži ključ mreže, napadač ima cijelu mrežu: izdaje članstva,
  ovlasti i opozive. Opis ne kaže kako se mreža oporavlja kad ključ mreže
  procuri ni kako se ključ mreže mijenja.

**Što ga zaustavlja:** opoziv tog ključa (odjeljak 7). Kopija ključa mreže
je šifrirana lozinkom od najmanje 12 znakova (scrypt i AES-256-GCM, odjeljak
7). Za ostalo zaštita mora doći od operacijskog sustava, npr. šifriranje
diska.

**Što ne zaustavlja:** čitanje podataka s ukradenog diska i razmjenu do
opoziva.

### 2.6 Zlonamjerno sastajalište

Ovdje su i STUN poslužitelj i web poslužitelj kroz koji ide tunel.

**Što može:**

- vidjeti tko koga zove, s kojih adresa, kakav mu je usmjerivač i kada
  (odjeljak 8.4). Vidi i vjerodajnice (`vj`) u pozivu i odzivu;
- pročitati tajne iz poziva i odziva. Poruke su potpisane, ali nisu
  šifrirane za primatelja (`SignalBody` u `signal.rs`). Iz tajni može
  izvesti ključeve udaraca i slati valjane udarce s bilo koje adrese. Time
  dolazi do TLS-a WEB synca, ali ne dalje;
- ne prenijeti poruke, zadržati ih ili slati `odbijeno`, `upozorenje` i
  `nema`. WEB sync tada ne radi;
- STUN poslužitelj može javiti krivu javnu adresu. Rust u odgovoru gleda
  samo oznaku transakcije, bez provjere cjelovitosti (`stun.rs`);
- web poslužitelj tunela vidi promet i može ga prekinuti.

**Što ga zaustavlja:**

- potpis poziva, odziva i sinkra. Primatelj gleda da je `za` njegov ključ,
  da je `sastajaliste` ključ njegova sastajališta, da `izdano` nije dalje od
  10 minuta od njegova sata i da poruku nije već vidio (odjeljak 8.4);
- QUIC ima svoj TLS: ključ klijenta mora biti ključ druge strane iz
  pripreme (odjeljak 8.4). Kroz tunel ide unutarnji TLS (odjeljak 8.3).

**Što ne zaustavlja:** metapodatke, ometanje WEB synca i udarce s tuđih
adresa.

### 2.7 Član koji laže

Član je računalo kojem mreža vjeruje. Protokol ga ne ograničava kao
nečlana.

**Što može:**

- dobiti sve kanale: član koji javi `{"all": true}` dobije sve (odjeljak
  15). Kanal nije granica prava;
- napisati bilo koji zapis, i verziju koja briše tuđi zapis. Što se vidi,
  odlučuje pravilo površine u aplikaciji (odjeljak 11, „Sukob dviju
  izmjena”);
- napisati nepotpisanu verziju pod tuđim imenom. Verzija bez potpisa za
  sada se prima. Strože pravilo za neke vrste zapisa ne štiti od člana koji
  ne javi oznaku `potpis-verzije/1` (odjeljak 11);
- pomaknuti sat do 5 minuta naprijed i pobijediti izmjene drugih (odjeljak
  11);
- upisati krive adrese drugih računala. Zato se jednim putem zove najviše 8
  adresa (odjeljak 8.5);
- slati poruke do granica iz odjeljka 9: delta do 64 MiB, sadržaj do 128
  MiB. Opis ne navodi ukupnu granicu za ono što primatelj sprema;
- ne prosljeđivati dio verzija. Rupe to ublažuju (odjeljak 14.3);
- lagati u poljima koja su samo za prikaz: `deviceId` u omotnici,
  `program`, `uloge`, `karta`, `meta`.

**Što ga zaustavlja:**

- ne može krivotvoriti tuđu potpisanu verziju, članstvo, ovlast, opoziv ni
  sadržaj po otisku (odjeljci 7, 11 i 16);
- identitet je ključ dokazan u TLS-u, ne ime u poruci (odjeljak 9);
- neispravne verzije primatelj preskače (odjeljak 11).

**Ovlašteni primatelj** može primiti bilo koji ključ u mrežu i opozvati
članstva koja je sam izdao (odjeljak 7). Sam bira `issuedAt` članstva, unutar
svoje ovlasti i najviše sat ispred sata onoga tko provjerava. Ime računala
koje je potvrdio ključ mreže time ne može dobiti drugi ključ (odjeljak 7).
Računalo koje je primio samo ovlašteni primatelj tu zaštitu nema dok ga ne
potvrdi i ključ mreže.

### 2.8 Računalo s dopuštenjem za dijeljenje (nacrt)

Nacrt iz odjeljka 7. Nijedna izvedba ga još nema. Prema nacrtu takvo
računalo prima samo doseg, samo za čitanje i do roka. Zadržava sve što je
primilo i može to poslati dalje. Dozna imena i javne ključeve autora čijih
verzija u dosegu ima te kad su im članstva izdana i kad ističu.

## 3. Što ne štitimo

- **Podatke na disku.** Baza, ključ računala i ključ mreže nisu šifrirani
  (točka 2.5). Paket za prijenos datotekom je potpisan, ali nije
  šifriran (odjeljak 17). Datoteke zahtjeva i potvrde primanja na daljinu
  nose dokaz, ali polja su čitljiv JSON (odjeljak 7). Potvrda nosi ključ
  mreže, članstvo i adrese računala.
- **Podatke među članovima.** Svaki član može čitati i pisati sve. Prava
  po kanalu ili po zapisu mora dati aplikacija.
- **Metapodatke.** Tko s kim razgovara, kada, koliko i s kojih adresa vide
  mreža, sastajalište i web poslužitelj tunela.
- **Dostupnost od upornog napadača.** Granice ublažuju preopterećenje, ali
  ga ne sprječavaju.
- **Ono što je jednom poslano.** Opoziv, istek i suženje dosega zaustavljaju
  buduću razmjenu, a primljeno ostaje.
- **Računalo na kojem radi zloćudan program.** On čita ključeve i bazu kao
  i aplikacija.
- **Nositelja ključa mreže i ovlaštene primatelje.** Njima mreža vjeruje
  sve što smiju po opisu.
- **Točnost sata.** Rokovi i poredak verzija ovise o satovima računala.
- **Tvrdnje koje aplikacija šalje.** `meta`, imena i polja za prikaz nisu
  dokaz.

## 4. Poznata ograničenja

1. **`Hello` prije koda.** Pri uparivanju obje strane pošalju `Hello` (ime
   računala, ime za prikaz, izdanje aplikacije i `meta`) prije dogovora
   koda (odjeljak 6). Dok računalo čeka uparivanje, te podatke dobije
   svatko tko se spoji na port uparivanja i dovrši TLS, a ključ za TLS može
   napraviti bilo tko. Odluke (18. 12. 2026.): u inačici 1 tako ostaje i
   ovdje je zapisano kao ograničenje. U inačici 2 `Hello` se šalje tek
   nakon dogovora koda. Opis inačice 2 ([PROTOKOL-V2.md](PROTOKOL-V2.md))
   to još ne sadrži, a uparivanje danas ima samo inačicu 1.
2. **Vjerodajnice na portu razmjene.** Pozvani certifikat s vjerodajnicama
   pošalje prije nego što vidi tuđi certifikat. Tko god dovrši TLS na portu
   razmjene, dobije članstvo tog računala i ovlast ako je ima: ime mreže i
   njezin javni ključ, ime i ključ računala, tko ga je primio i rokove. Tako
   radi Go (`tlsConfigS` u `keys.go`) i Rust (`DynamicCertResolver` u
   `tls.rs`). Opis protokola to ne kaže izrijekom. Sastajalište certifikat
   šalje bez vjerodajnica (Go, `signal_tls.go`).
3. **Jedno uparivanje odjednom.** Računalo koje čeka uparivanje obrađuje
   jednu po jednu vezu. Tko se prvi spoji i prođe TLS, zauzme čekanje, a
   greška ga završi (točka 2.1).
4. **Šest znamenki i ljudi.** Napadač u sredini pogodi kod s vjerojatnošću
   jedan prema milijun po pokušaju (odjeljak 6). To vrijedi samo kad ljudi
   kod stvarno usporede. Tko potvrdi bez usporedbe, vjeruje ključu pri prvom
   susretu (TOFU). Kod potvrđuje ključ druge strane, a ne ime iz `Hello`.
5. **Kod za primanje na daljinu.** Kod ima 8 znakova iz 31 znaka, oko
   8,5·10^11 mogućnosti. Tko presretne datoteku zahtjeva ili potvrde, može
   kod pogađati bez mreže. Svaki pokušaj traži scrypt s N = 65536 (odjeljak
   7). Koliko to stvarno košta napadača, nije provjereno. Isto vrijedi za
   lozinku kopije ključa mreže.
6. **Sat.** Članstvo koje je izdao ovlašteni primatelj smije imati `issuedAt`
   do sat vremena ispred sata onoga tko provjerava. Verzija smije biti do 5
   minuta ispred sata primatelja, a signal do 10 minuta u bilo kojem smjeru.
   Sat koji žuri do 5 minuta pobjeđuje u sukobu izmjena (odjeljci 7, 8.4 i
   11). Računalo s krivim satom krivo procjenjuje istek.
7. **Pričuva isteklog članstva.** Isteklo članstvo vrijedi za razmjenu još
   30 dana (odjeljak 7). Opoziv vrijedi odmah kad stigne.
8. **Opoziv putuje polako i ne poništava potpise.** Član do kojeg opoziv nije
   stigao pušta opozvani ključ. Verzije potpisane opozvanim ključem ostaju
   valjane, i one napisane poslije opoziva, kad do mreže stignu preko takvog
   člana (odjeljci 7 i 11).
9. **Verzije bez potpisa.** Primaju se kao i prije i mogu nositi bilo koje
   ime autora (odjeljak 11).
10. **Sastajalište zna tajne udaraca.** Može slati valjane udarce i vidi sve
    metapodatke WEB synca (točka 2.6).
11. **STUN bez provjere cjelovitosti.** Kriv odgovor kvari zaključak o
    usmjerivaču i javnu adresu, pa WEB sync ne uspije.
12. **Pronalaženje bez zaštite.** Odgovori na probe su otvoreni i
    nepotpisani (odjeljak 8.1).
13. **Ime aplikacije u prometu.** Rust u nešifriranom početku TLS-a šalje
    ime `<protokol>-sync` i ALPN.
14. **Ništa nije šifrirano u mirovanju**, osim kopije ključa mreže
    (točka 3).
15. **Granice protiv preopterećenja** (odjeljak 18): 32 rukovanja odjednom,
    4 s jedne adrese i 8 s jedne javne mreže; 4 dolazne i 4 automatske
    odlazne razmjene; rok 60 s za slanje i 120 s za primanje, dok podaci stoje, i
    najviše 1 h za cijeli razgovor; okvir signala 64 KiB. Napadač bez članstva može zauzeti mjesta za rukovanje, a član
    može poslati velike poruke do granica iz odjeljka 9. Rust u `lan.rs` ima
    32 rukovanja i 4 razmjene. Rust nema ogradu po adresi ni po mreži;
    Go je ima (`vrata_adrese.go`).
16. **Ključ mreže se ne mijenja.** Opis nema postupak za zamjenu ključa
    mreže ni za oporavak kad procuri.
17. **Ključevi malog reda.** Potpis se provjerava kao u Gou, bez kofaktora, i
    ključ malog reda se ne odbija (odjeljak 4). Za takav ključ potpis se može
    napraviti bez privatnog ključa. Može li takav ključ ikojim putem dobiti
    članstvo, nije provjereno.
18. **Rust ne provodi sva pravila sam.** Opoziv, pričuvu i pravilo prvog
    izdanog članstva na vratima u Rustu mora provjeriti aplikacija. Biblioteka
    daje provjeru zapisa (`trust.rs`), ali ne drži knjigu opoziva.
19. **Rust ima i drugi oblik paketa.** Šifrirani paket `bundle_v2` je samo
    u Rustu i Go ga ne čita. Paket `bundle_v2` šifrira sadržaj za jednog primatelja (X25519 i
    ChaCha20-Poly1305). Dio je skice inačice 2 i ovdje nije dalje pregledan.

## 5. Završno

syncnet je alfa i ostaje alfa dok ga netko izvana ne pregleda. Ovaj dokument
napisan je čitanjem opisa i koda. Ne zamjenjuje vanjski sigurnosni pregled.
