# Ispitni vektori

English: [README.en.md](README.en.md)

Vektor je par „ovaj ulaz daje točno ove bajtove”. Druga izvedba protokola
koja iz istog ulaza dobije iste bajtove govori istu žicu.

Vektore žice i razgovora izradio je kod programa iz kojeg syncnet nastaje,
18. 11. 2026. Dopunjeni su 26. 11. 2026. iz istog programa: potpis
verzije, paket za prijenos datotekom i primanje na daljinu. Stari vektori
pritom nisu promijenjeni. Isto vrijedi za dvije dopune od 28. 11. 2026.: dva koda
uparivanja za druge brojeve pozvanog (`uparivanje.kodSNulom` i
`uparivanje.kodSNajvisimBitom`) te rubovi potpisa verzije i još dvije
potpisane verzije (`potpisVerzije`).
Ed25519 potpis i zapis JSON-a za isti ulaz daju isti izlaz, pa se vektori
izrađuju ponovljivo: izrađeni su dvaput i oba puta su bili isti.

## Stalni ulaz

| Što | Vrijednost |
|---|---|
| Sjeme ključa A, B i mreže | 32 bajta `0x01`, `0x02`, `0x10` |
| Vrijeme | `1760000000` (9. 10. 2025. 08:53:20 UTC) |
| Sesija | `00112233445566778899aabbccddeeff` |
| Tajna poziva, tajna odziva | 32 bajta `0xAA`, 32 bajta `0xBB` |
| Broj pozivatelja, broj pozvanog | bajtovi `0x00…0x1f`, `0x80…0x9f` |
| Broj pozvanog za `kodSNulom` | bajt `0x80` pa 31 bajt `0x00` |
| Broj pozvanog za `kodSNajvisimBitom` | bajt `0x80`, 30 bajtova `0x00`, bajt `0x03` |
| Ime protokola | `gocop` |
| Oznaka vjerodajnica | `gocop:vjerodajnice:` |

Ime protokola i oznaku vjerodajnica daje aplikacija. Ovdje su vrijednosti
programa u kojem je protokol nastao. Druga aplikacija ima svoje, pa će
dobiti druge bajtove svuda gdje ime ili oznaka ulaze u izračun.

Imena računala (`admin-1`, `racunalo-b`), zapis (`biljeske`) i kanal
(`primjer/7/2026`) su izmišljeni. Izmišljena je i osoba u vektoru potpisa
verzije. Neka imena u vektorima potpisa verzije preuzeta su iz programa u
kojem je protokol nastao: vrste zapisa `users` i `readings`, zapis
`ocitanje-1`, kanal `ocitanja/16/2026` i polje `cm` u sadržaju. Druga
aplikacija ima svoja. Vektori dodani 28. 11. 2026. imaju neutralna imena
(`stavke`, `stavka-2`, `kanal` uz U+2028, polja `a` i `b`).

Primanje na daljinu ima još dva stalna ulaza: sol od 16 bajtova `0xCC` i
kod `7KQ4-M2XD`.

## vektori-zice.json

- ime certifikata (CN) i URI s vjerodajnicama;
- ALPN za signal, WEB sync i probu;
- tekst probe pronalaženja i odgovor na nju;
- uparivanje: `Hello`, obveza, poruke obveze i broja, kod od šest
  znamenki, `Confirm`. Uz to dva koda za druge brojeve pozvanog (vidi
  stalni ulaz, polje `brojSlusalice`). `kodSNulom` počinje nulom
  (`020062`): izvedba koja kod piše bez vodećih nula na njemu padne.
  `kodSNajvisimBitom` (`562166`) ima sažetak koji počinje bajtom `0xc5`:
  izvedba koja prva četiri bajta čita kao broj s predznakom na njemu
  padne;
- kanonski bajtovi, potpis i cijeli zapis za ovlast, članstvo potpisano
  ključem mreže, članstvo potpisano od ovlaštenog primatelja i opoziv;
  oznaka opoziva;
- omotnica poruke razgovora i odbijenica, s novim retkom na kraju;
- kodovi odbijanja, oznake mogućnosti i dogovor s računalom bez oznaka
  (popis oznaka nosi i jednu oznaku samog programa, `dijelovi-karte/1`;
  u syncnetu će takve oznake prijavljivati aplikacija). Među oznakama je
  od 26. 11. 2026. i `potpis-verzije/1`;
- signal: prefiks potpisa, tijelo poziva, potpis, poruka, okvir od 4
  bajta duljine, okvir pulsa;
- udarac od 60 bajtova za oba smjera: smjer, ključ slanja, udarac i
  odgovor s brojačem 7;
- `posebniZnakovi`: ovlast, članstvo i odbijenica s imenom `a<b>&c`, te
  odbijenica s razlogom koji nosi U+2028 i U+2029;
- `potpisVerzije`: verzija iz knjige koju potpiše njezin autor, računalo
  A. Za svaku verziju tu su podaci kako stoje u knjizi (`ulaz`), sadržaj
  kako ide žicom (`oblikSadrzaja`), njegov SHA-256 (`sadrzaj`), bajtovi
  koji se potpisuju, ključ autora i potpis. Verzije su:
  - `obicna`;
  - `posebniZnakovi`: sadržaj s razmacima, sa znakovima `<`, `>` i `&` i
    s U+2028, vrijeme s dijelovima sekunde i druge vrijednosti ostalih
    polja;
  - `sadrzajSBrojevimaIBijegovima`: sadržaj s razmacima, s brojevima
    `1.0` i `1e2` i s bijegovima `\u0041`, `\/` i `\u003C` (veliko C). U
    obliku sadržaja sve to ostaje kako je napisano. Izvedba koja broj
    zapiše drukčije ili bijeg razriješi dobije drugi sažetak i drugi
    potpis;
  - `razdjelnikUPoljima`: U+2028 u `entity_id` i u kanalu. U bajtovima
    koji se potpisuju piše se kao `\u2028`.

  Uz njih je `rubovi`: tablica nad verzijom `obicna`. Svaki redak ima
  `opis`, `potpis` i `kljuc_autora` kako stoje uz verziju i `ishod`:
  `nepotpisana` (oba polja prazna), `kriv` ili `vrijedi`. Ishod je izračunao
  program iz kojeg syncnet nastaje, svojom provjerom potpisa verzije.
  Redovi pokrivaju samo jedno od dvaju polja, prazno polje uz drugo s
  razmakom ili novim retkom, ključ i potpis s razmakom ili tabom ispred ili
  iza, s novim retkom (`\n` ili `\r\n`) iza, u sredini ili u dopuni, bez
  dopune i s viškom dopune, s viškom bitova u zadnjem znaku, u abecedi za
  URL, prekratke i predugačke. Uz to ključ potpisan nad drugim zapisom
  istih bajtova (redovi `_stari_potpis`), ključ od 32 bajta koji nije
  točka krivulje, točku identiteta u tri zapisa, točku reda 2 kao ključ,
  potpis s nesvedenim `s` (`s + L`), potpis čiji je `R` identitet zapisan
  nekanonski (kao y + p) i potpis s postavljenim najvišim bitom.

  Go provjerava Ed25519 bez kofaktora, traži `s < L` i `R` uspoređuje po
  bajtovima. Zato je nekanonski `R` kriv, a ključ reda 2 uz `R` =
  identitet i `s = 0` daje `kriv`. Provjera s kofaktorom za isti redak dala
  bi `vrijedi`. Ishod tog retka ovisi o poruci, pa uz drugo ime protokola
  može biti drukčiji.

## vektori-razgovora.json

Poruke razgovora kako idu žicom, svaka u omotnici i s novim retkom na
kraju: `frontier` (s oznakama mogućnosti i bez njih), `granica-odbijenih`,
`rupe`, `delta` (puna i prazna), `zelje`, `sadrzaj` i `done`. Uz njih jedna
verzija i vjerodajnice računala A, iste koje vektori žice stavljaju u
certifikat, delta s verzijom čiji sadržaj nosi `<`, `>` i `&`, te
`sadrzajBezKanala`: stavka sadržaja u zajedničkom kanalu, u kojoj polje
`kanal` izostaje.

Od 26. 11. 2026. tu su i:

- `deltaSPotpisom`: delta s verzijom koja nosi potpis autora (`potpis` i
  `kljuc_autora`), kako ide računalu s oznakom `potpis-verzije/1`. Potpis
  pokriva oblik iz vektora `potpisVerzije`;
- `cop`: dijelovi paketa za prijenos datotekom koji se potpisuju ili
  otiskuju: zapisi, popis sadržaja, otisak izdanja, kanonski zapis
  manifesta, potpis ključem A i manifest. Sve to dvaput: za paket bez rupa
  (inačica 3) i s rupama (inačica 4);
- `primanje`: primanje novog računala na daljinu: kod koji čovjek prepiše,
  ključ dokaza, zahtjev novog računala (bajtovi, dokaz i potpis ključem B)
  i potvrda primatelja. Ključ dokaza je scrypt (N = 2^16, r = 8, p = 1) nad
  kodom bez crtice i soli, s oznakom `gocop-primanje/1|`.

Od 23. 12. 2026. tu su i `frontierSaSatom` i `frontierNemoguciSat`: ista
poruka kao `frontier`, uz sat pošiljatelja u polju `sat`. U drugoj je sat
izvan mogućih godina, pa se čita isto kao `frontier`.

## vektori-knjige.json

Što knjiga verzija odgovori na zadane retke. Ove je vektore izradio Go
modul iz ovog repozitorija, zadnji put 25. 12. 2026. Vrijeme `ulaz.sada` je isto kao
u ostalim vektorima, a ovo računalo je `racunalo-a`. Imena i sadržaj su
izmišljeni. Verzije se u ishodima navode oznakom (`version_id`).

- `shema`: stupci tablice `record_versions` i indeksi iz naredbi `CREATE
  INDEX`. Obje izvedbe moraju moći otvoriti istu bazu, pa tablica mora
  biti ista. Tekst naredbe smije biti drukčiji, ali ime, stupci, uvjet i
  jedinstvenost svakog indeksa moraju biti isti. Aplikacija smije dodati
  svoje indekse, ali ne pod imenom s ovog popisa;
- `kljucGranice`: ključ granice za autora i kanal;
- `provjeraPrimljene`: tablica rubova provjere primljene verzije uz sat
  `ulaz.sada`. Ishod je `prima`, `bez-oznake` (nema oznake, vrste ili
  oznake zapisa), `oblik-oznake`, `oblik-autora` (znak `|` u autoru ili
  kanalu), `vlastita-unaprijed`, `iz-buducnosti`, `vrijeme-izvan` (vrijeme
  nastanka izvan godina od 1. do 9999. u UTC-u) ili `zapis-ispred` (vrijeme u
  zapisu daleko ispred oznake). Kad vrijedi više razloga, redoslijed provjere
  je baš ovaj: samo verzija kojoj je oznaka u redu, dakle uz zadnja dva
  razloga, smije ući u granicu odbijenih. Red bez `created_at` ima ispravno
  vrijeme nastanka. Vrijeme u zapisu nosi samo vrsta `ulaz.vrstaSVremenom`, u
  polju sadržaja `ulaz.poljeVremena`. Red bez `payload` nema sadržaja;
- `knjiga`: retci za sljedeća tri dijela. Vrijeme je RFC 3339, a u bazu se
  upisuje kako piše niže. Sadržaj (`payload`) je tekst. Neki su retci
  neispravni. Kriva oznaka, znak `|` ili prazna vrsta zapisa mogli su ući
  prije nego što je primanje to provjeravalo, a sadržaj koji nije JSON
  primanje ne gleda ni danas;
- `granica`: granica te knjige. Gleda samo oblik i vrijeme oznake te znak
  `|` u autoru i kanalu. Ključa bez ijedne takve verzije u njoj nema.
  Verzija bez vrste zapisa ili sa sadržajem koji nije JSON zato pomiče
  granicu, iako se ne šalje;
- `delte`: što se pošalje drugoj strani uz njezinu granicu (`granica`) i
  želje (`kanali`; `null` znači sve). Delta kreće od prvog ključa strogo
  iza `pocetak`, pa ukrug, a `null` znači od prvog ključa. Prazan niz nije
  isto što i `null`: to je ključ autora bez imena u praznom kanalu.
  `iduciPocetak` je `pocetak` sljedeće delte za istu stranu: ključ zadnje
  poslane verzije kad je delta skraćena, inače `null`. Popune rupa u ovim
  primjerima nema, ona je u `delteSPopunom`. Zadnji primjeri su
  jedan krug poruka kad druga strana ništa ne upiše. `najviseKljucu` je
  najviše verzija po ključu, a `ogradaBajtova` najveća delta. `procitano`
  je redom ono što knjiga da, `poslano` ono što ide žicom, a `neispravne`
  ono što se preskoči. Neispravna je verzija koja ne prolazi
  `provjeraPrimljene` ili joj sadržaj nije JSON. `skraceno` znači da je
  ograda bajtova presjekla deltu. Slaganje staje na prvoj ispravnoj verziji
  koja ne stane, pa neispravnih iza nje nema na popisu;
- `delteSPopunom`: isto, kad druga strana uz granicu traži i rupe (`trazi`,
  po ključu raspon iza `od` do uključivo `do`). Želi sve kanale, a po
  ključu ide najviše 5000 verzija. Ovo računalo jamči za sve što ima.
  Početak i idući početak imaju tri dijela (odjeljak 14.1): `redovni` i
  `popuna` su ključevi iza kojih kreće svaki dio, a `popunaPrva` znači da
  popuna ide ispred redovnog dijela. `procitano` je već tim redom. Popuna
  sa samo neispravnim verzijama ne šalje ništa, ali se računa kao da je
  ima, pa se nakon skraćene delte izmjenjuje kao i druga popuna. Zadnji
  primjeri su poruke jedna za drugom, dok se počeci ne ponove, kad druga
  strana ništa ne upiše;
- `oblikZaSlanje`: verzija kako ide žicom. Prazno znači da se ne šalje;
- `primanje`: paket koji stigne u knjigu s jednim retkom, broj upisanih
  verzija i stanje baze poslije. `vrsta_created_at` je
  `typeof(created_at)`. Isti paket drugi put ne upiše ništa. Stupca
  `primljeno` u ishodu nema, jer u njega ide pravi sat primatelja, u istom
  obliku kao `created_at`. Potpisana vlastita verzija pri upisu u oba
  stupca dobije isto vrijeme. `NULL` imaju vlastita verzija upisana bez
  potpisa i verzije starije od tog stupca;
- `vrijeme`: `vlastita` je što u bazi piše uz potpisanu vlastitu verziju
  nastalu kad je sat pokazivao `sat`. `citanje` je kako se čita tekst zatečen u
  `created_at`; `greska` znači da se verzija ne da pročitati;
- `sazimanje`: što sažimanje obriše iz zadane knjige. Pravila su niže.

Sažimanje obriše verziju kojoj je `created_at` strogo prije `starijeOd`,
osim ako je:

- zadnja verzija svog zapisa (`entity` i `entity_id`), ili zadnja među
  onima koje ulaze u granicu;
- najveća verzija svog autora i kanala, ili najveća među onima koje ulaze u
  granicu;
- verzija zapisa čiji je `entity_id` u `cuvajZapise`, bez obzira na vrstu;
- nestao ispravak čije oznake nema u `pregledano`. To je verzija kojoj je
  `supersedes` veći od njezina `version_id` i jednak zadnjoj verziji
  zapisa: napisana je kao zamjena za verziju s računala kojem je sat bio
  naprijed, pa je u poretku ostala ispred nje. Kad zapis dobije noviju
  verziju, ispravak više nije nestao;
- zadnja u skupini koju čuva pravilo iz `zadrziPo`. Skupinu čine verzije
  istog zapisa vrste `entity` u istom kanalu, s istom vrijednošću na JSON
  putu `put`, odvojeno žive i arhivirane. Verzije bez te vrijednosti zajedno
  su jedna skupina. Uz put `$` uspoređuje se zapisani tekst sadržaja, pa
  objekt i niz znakova s istim tekstom nisu ista skupina. Verzija kojoj
  SQLite sadržaj ne čita kao JSON (i preduboko ugniježđen) u skupini je
  samo s onima istog sadržaja. I u skupini uz zadnju ostaje zadnja među
  onima koje ulaze u granicu;
- vrste `entity` iz pravila u `zadrziPo` kojem je `put` prazan. Ta se vrsta
  uopće ne sažima.

Kad je zadnja verzija iz budućnosti, druga računala je danas ne bi primila.
Zato uz nju ostaje i zadnja koju primaju, pa računalo koje tek dolazi dobije
zapis odmah, a brisanje neispravnih verzija ima na što vratiti zapis. Kad
zadnja dođe na red, sljedeće sažimanje ostavi samo nju.

Još četiri stvari na koje treba paziti:

- **Poredak delte.** Ključevi granice idu redom bajtova, pa `racunalo-a1`
  dolazi prije `racunalo-a|primjer/7/2026`. Verzije istog ključa idu redom
  oznaka. Kad ključ dosegne `najviseKljucu`, a nijedna od tih verzija nije
  ispravna, čita se dalje po `najviseKljucu` verzija, dok se ne nađe
  ispravna ili ključu ne dođe kraj, najviše 20 puta. Tako pročitano ide na
  kraj delte.
- **Mjera ograde bajtova.** Zbrajaju se duljine verzija u obliku za
  slanje i po jedan bajt za zarez. Prva ispravna verzija ide uvijek.
- **Vrijeme u bazi.** `created_at` je tekst `2025-10-09 08:53:21.12 +0000
  UTC`: uvijek UTC, dijelovi sekunde bez nula na kraju, a bez njih kad su
  nula. Verzija bez vremena nastanka ima `0001-01-01 00:00:00 +0000 UTC`.
  Sažimanje uspoređuje vremena kao tekst, pa bi drugi oblik u istoj bazi dao
  kriv ishod.
- **Sadržaj u bazi** ostaje kakav je stigao, s razmacima. Zbija se tek pri
  slanju.

Granica i oblik za slanje gledaju pravi sat računala. Zato oznake iz
budućnosti u knjizi nose 2100. godinu, a rub od pet minuta provjerava samo
`provjeraPrimljene`.

## vektori-vremena-zapisa.json

Koje se verzije primaju kad zapis u sadržaju nosi svoje vrijeme (`PROTOKOL.md`,
odjeljak 11, „Vrijeme u zapisu”). Izradio ih je Go modul iz ovog repozitorija
25. 12. 2026. Istu datoteku čitaju Go i Rust.

U `ulaz` piše jedina vrsta zapisa kojoj je vrijeme zadano (`vrsta`), polje
sadržaja u kojem stoji (`polje`, RFC 3339) i koliko smije biti ispred oznake
(`najviseUnaprijedMs`). Ishod je `prima` ili `zapis-ispred`. Isti je i kad je
sat primatelja sto godina kasnije. Vrijeme koje nije tekst u obliku RFC 3339
ne čita se, pa takva verzija prolazi.

## vektori-imena.json

Kojem ključu pripada ime računala kad ga po članstvima nosi više ključeva
(`PROTOKOL.md`, odjeljci 7 i 11). Izradio ih je Go modul iz ovog repozitorija
2. 1. 2027. Istu datoteku čitaju Go i Rust.

Ovdje nema bajtova: ključevi su slova, a vremena cijeli dani od sadašnjeg
trenutka. Svaka izvedba članstva i opozive potpiše sama, svojim ključevima.
Sva su članstva pod istim imenom. Red na popisu je red oznaka verzija.

- `ulaz`: od kojeg do kojeg dana vrijede ovlasti primatelja `primatelj` i
  `drugi-primatelj`;
- `clanstva`: ključ, tko je izdao (`mreza` ili primatelj), `od` je
  `issuedAt`, `do` je `expiresAt`, a `null` znači bez roka;
- `opozivi`: `do` je `issuedAt` opoziva, `kad` je `opozvanoAt`, `izdao` je
  potpisnik. Uz vrstu `ovlast` je `kljuc` ime primatelja kojem se ovlast
  opoziva. Neki su potpisani ključem koji ne smije opozivati;
- `ime`: ključ kojem ime pripada, ili `null` kad nijedno članstvo ne vrijedi;
- `potpis`: ključevi čiji potpis na verziji pod tim imenom vrijedi;
- `pokazano`: prima li se računalo koje dokaže taj ključ i pokaže to članstvo,
  kojeg u knjizi nema. Druga poznata računala ne postoje.

Prvi primjeri imaju ishod upisan rukom. Oni s opisom `slučajni` nastali su
slučajnim odabirom iz stalnog sjemena, a ishod je izračunao Go.

## Izvedba u Rustu

Rust provjerava sve vektore iz datoteka `vektori-zice.json` i
`vektori-razgovora.json`. Knjigu još nema, pa iz `vektori-knjige.json` čita
samo `provjeraPrimljene`, u `rust/src/wire/received.rs`.
`vektori-vremena-zapisa.json` provjerava u `rust/src/wire/record_time.rs`, a
`vektori-imena.json` u `rust/src/names.rs`. U `rust/src/wire/vectors.rs` za svaki vektor piše koji ga test
provjerava. Ondje je i popis onoga što Rust ne može dobiti, poimence i s
razlogom, a danas je prazan. Test pada ako se u `vektori-zice.json`
ili `vektori-razgovora.json` pojavi vektor kojeg nema ni na jednom popisu.

Svi redovi tablice rubova potpisa verzije u Rustu daju ishod iz Goa.

## Znakovi <, > i &

U JSON-u se znakovi `<`, `>` i `&` u tekstu pišu kao `\u003c`, `\u003e` i
`\u0026`. Vektori to pokazuju na tri mjesta:

- u kanonskim bajtovima koji se potpisuju: ime `a<b>&c` potpisuje se kao
  `a\u003cb\u003e\u0026c`;
- u omotnici poruke (razlog odbijenice);
- u sadržaju verzije: `sadrzajSPosebnimZnakovima` je sadržaj kako ga je
  zadao autor, a `deltaSPosebnimZnakovima` ista verzija kako ide žicom.

Izvedba koja te znakove piše doslovno dobije druge bajtove, pa joj potpis
ne vrijedi za ime koje ih sadrži.

Isto vrijedi za U+2028 i U+2029, koji se pišu kao `\u2028` i `\u2029`.

## Što vektori ne pokrivaju

STUN, QUIC sesiju i njezin kontrolni kanal, poruke `odziv` i `sinkro`,
prijavu kod sastajališta i kopiju ključa mreže. Cijeli certifikat nije
vektor, jer mu serijski broj i rok ovise o satu.

Kod potpisa verzije vektori pokazuju bajtove i ishod same provjere
potpisa. Ne pokrivaju potpisan redak paketa ni odluke primatelja koje
ovise o knjizi: članstvo koje stiže u istoj delti, strože pravilo za nepotpisanu verziju od
računala s oznakom `potpis-verzije/1` i dopunu. Nema ni vektora za
sadržaj s ponovljenim ključem.
