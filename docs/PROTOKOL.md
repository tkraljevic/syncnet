# syncnet: opis protokola (nacrt)

Nacrt od 18. 11. 2026. Opisuje žicu kakvu danas govori kod iz kojeg
syncnet nastaje. Nije dovršen i smije se promijeniti.

English: [PROTOCOL.md](PROTOCOL.md)

Ovaj opis je za onoga tko piše drugu izvedbu ili aplikaciju nad
bibliotekom. Kaže što putuje među računalima, kojim redom i u kojem
obliku. Kako biblioteka to iznutra radi, ovdje ne piše.

Gdje se opis i kod ne slažu, vrijedi kod. Stalni ulazi i točni bajtovi
za provjeru druge izvedbe su u ispitnim vektorima (mapa `vektori`).

## 1. Slika

Svako računalo ima svoju bazu i svoj ključ. Nijedno nije izvor istine.
Računala iste mreže povremeno razgovaraju u parovima i jedno drugome daju
ono što ono još nema.

Sve što se dijeli zapisano je kao niz **verzija**. Svaka izmjena zapisa je
nova verzija, a brisanje je verzija s oznakom da je zapis uklonjen. Verzije
se ne mijenjaju i ne brišu u prijenosu.

Povjerenje ima tri sloja:

1. **Uparivanje.** Dva čovjeka na dva zaslona vide isti kod od šest
   znamenki i oba potvrde.
2. **Članstvo.** Računalo je član mreže kad ima potvrdu potpisanu ključem
   mreže, ili ključem računala koje je mreža ovlastila da prima članove.
3. **Opoziv.** Potpisan zapis koji članstvo ili ovlast poništava.

Razmjena ide samo među članovima iste mreže. Nacrt u odjeljku 7 dodaje
jednu iznimku: računalo s dopuštenjem za dijeljenje, koje smije samo
primati dio kanala.

## 2. Pojmovi

| Pojam | Značenje |
|---|---|
| računalo (čvor) | jedna instalacija aplikacije: svoja baza, svoj ključ i ime |
| ime računala | tekst po kojem se računalo zove u mreži; ne smije sadržavati `\|` |
| verzija | jedan nepromjenjiv zapis o stanju jednog zapisa aplikacije |
| oznaka verzije | UUIDv7; poredak oznaka je poredak nastanka po satu autora |
| autor | ime računala na kojem je verzija nastala |
| knjiga | sve verzije koje računalo drži |
| površina | stanje zapisa koje aplikacija pokazuje; slaže ga iz verzija u knjizi (odjeljak 11, „Sukob dviju izmjena”) |
| kanal | tekst koji verzije dijeli u skupine; prazan kanal drže svi članovi |
| ključ granice | `autor` za prazan kanal, inače `autor\|kanal` |
| granica | za svaki ključ granice najveća oznaka verzije koju računalo ima |
| delta | verzije iznad tuđe granice, u kanalima koje druga strana želi |
| otisak | SHA-256 bajtova, 64 mala heksadecimalna znaka |
| pozivatelj, pozvani | tko je otvorio vezu i tko ju je primio |

## 3. Što daje aplikacija

Biblioteka nema svoje zadane vrijednosti. Aplikacija zadaje:

| Što | Gdje se koristi |
|---|---|
| ime protokola | ime certifikata, pronalaženje, uparivanje, potpisi signala, potpis verzije, ključevi udaraca, ALPN |
| oznake formata | vjerodajnice u certifikatu, zahtjev i potvrda primanja na daljinu, kopija ključa mreže |
| portove | razmjena, uparivanje, pronalaženje, WEB sync |
| vrste zapisa i njihove sheme | polje `vrste` u granici |
| značenje kanala | biblioteci je kanal samo tekst |
| pravilo „želim li ovaj kanal” | što se šalje i što se prima |
| dodatne oznake mogućnosti i korake | proširenja razgovora |
| vrstu zapisa koja nosi članstva | potpis autora: koji ključ smije pisati pod kojim imenom (odjeljak 11) |
| vrste zapisa koje u sadržaju nose vrijeme i kako se ono čita | koje se verzije ne primaju (odjeljak 11, „Vrijeme u zapisu”) |
| pravilo površine | što se od više verzija istog zapisa vidi (odjeljak 11, „Sukob dviju izmjena”) |

**Ime protokola** ima najviše 32 znaka: mala slova i brojke, a crtica samo
između njih. Računala s različitim imenom protokola ne mogu se upariti ni
razmjenjivati: ime ulazi u certifikat, u kod uparivanja, u potpise signala
i u potpis verzije.

Ostali potpisi ne nose ime protokola. Članstvo, ovlast, opoziv, zahtjev za
obnovu i zahtjev za primanje na daljinu potpisuju točno one bajtove koje
daje odjeljak 7, a paket bajtove iz odjeljka 17. Izvedba koja u te bajtove
doda ime protokola dobije potpis koji druga strana ne prima.

Dvije aplikacije ne smiju dijeliti ime protokola. Testna mreža iste
aplikacije uzima drugo ime, npr. s nastavkom `-sim`.

## 4. Ključevi i zapis ključa

- Ključ računala je Ed25519. Čuva se u datoteci uz bazu, nikad u bazi, pa
  kopija baze ne nosi identitet računala.
- Ključ mreže je Ed25519. Privatni dio drže samo računala koja smiju
  primati članove. Javni dio drži svaki član.
- Javni ključ se svuda piše kao standardni base64 s dopunom (44 znaka za 32
  bajta). To je kanonski tekst ključa: bez novih redova, a bitovi zadnjeg
  znaka koji ne nose podatak su nule.
- Potpis Ed25519 provjerava se svuda kao u standardnoj biblioteci Goa
  (`crypto/ed25519`), bez kofaktora. Potpis čiji `s` nije manji od reda
  grupe L je kriv. `R` iz potpisa uspoređuje se bajt po bajt s
  izračunatim, pa je `R` kriv i kad je ista točka zapisana drugim
  bajtovima. Ključ se ne odbija ni kad je točka malog reda ni kad njegova
  32 bajta nisu svedena (y nije manji od p). To su bajtovi točke, a ne
  tekst ključa iz natuknice iznad. Izvedba koja provjerava s kofaktorom
  ili odbija takve ključeve može za iste bajtove dati drugi ishod.

## 5. TLS

Sve veze razmjene i uparivanja idu kroz TLS 1.3.

- Obje strane pokazuju certifikat. Certifikat je samopotpisan ključem
  računala. Nema izdavatelja kojem se vjeruje: vjeruje se ključu.
- Ime certifikata (CN) je `<protokol>-sync`.
- U razmjeni, u signalu i u WEB syncu strana koja primi certifikat
  provjerava redom: da je ključ Ed25519, pa da je CN točan. Certifikat s
  drugim CN-om znači drugu mrežu ili drugu aplikaciju i veza se prekida bez
  poruke.
- U uparivanju se iz certifikata čita samo ključ, i on mora biti Ed25519.
  CN se tamo ne provjerava. Drugu aplikaciju otkriva polje `protocol` u
  `Hello` (odjeljak 6). Svaka strana tada je već poslala svoj `Hello`.
- U razmjeni certifikat nosi **vjerodajnice**: JSON
  `{"clanstvo": …, "ovlast": …}` računala, u polju SAN kao URI
  `urn:<oznaka vjerodajnica><base64url bez dopune>`. Čita se najviše
  16 KiB. Uparivanje ide bez vjerodajnica. Računalo koje nije član, a ima
  dopuštenje za dijeljenje, nosi ga pod ključem `dijeljenje` (odjeljak 7,
  nacrt).
- Na TCP vezama razmjene i uparivanja ALPN se ne postavlja. Signal ima
  ALPN `<protokol>-signal/1`, a WEB sync `<protokol>-web/1`.

**Pozivatelj** zna koji ključ druga strana mora dokazati: uzima ga iz
njezina članstva, ne iz zapisa koji o njoj kruži mrežom. Drugu stranu
provjerava usred rukovanja, prije nego što pošalje svoj certifikat. Tako
računalo koje se lažno javi na poznatoj adresi ne dobije tuđe članstvo.

**Pozvani** nakon rukovanja provjeri da ključ pripada članu: ili ima
valjano, neopozvano članstvo te mreže pod tim imenom, ili vjerodajnice iz
certifikata vode do ključa mreže. Tko ne prođe, veza mu se zatvara bez
poruke. Iznimka je WEB sync: tamo nečlan dobije kod `0x0104` i zatvara se
cijela sesija.

## 6. Uparivanje

Uparivanje je zasebna TLS veza, bez vjerodajnica. Poruke su JSON objekti,
jedan za drugim.

1. Obje strane pošalju `Hello`:

   | Polje | Tip | Značenje |
   |---|---|---|
   | `protocol` | tekst | ime protokola; mora biti isto |
   | `deviceId` | tekst | ime računala |
   | `name` | tekst | ime za prikaz čovjeku |
   | `version` | tekst | izdanje aplikacije |
   | `meta` | mapa tekst → tekst, izostaje kad je prazna | što aplikacija želi javiti prije odluke; tvrdnja, ne dokaz |
   | `sas` | cijeli broj | inačica dogovora koda; mora biti najmanje 2 |

2. Dogovor koda s obvezom. Svaka strana izabere nasumičan broj od 32
   bajta.
   - pozivatelj pošalje `{"obveza": …}`, gdje je obveza
     SHA-256(`<protokol>-pair-commit-v2|` ‖ broj pozivatelja);
   - pozvani pošalje `{"broj": …}`, svoj broj;
   - pozivatelj pošalje `{"broj": …}`, svoj broj;
   - pozvani provjeri da broj odgovara obvezi.

   Bajtovi su u JSON-u standardni base64 s dopunom (32 bajta su 44
   znaka). Zapis bez dopune ili abecedom za URL druga strana ne pročita i
   uparivanje pada.
3. Kod od šest znamenki. Računa se SHA-256 nad, redom:
   `<protokol>-pair-v2|`, manji javni ključ, veći javni ključ, broj
   pozivatelja, broj pozvanog. Ključevi su sirova 32 bajta: svoj ključ i
   ključ iz certifikata druge strane, a ne tekst iz odjeljka 4. Uspoređuju
   se i lijepe kao bajtovi. Brojevi su također sirova 32 bajta, a ne
   njihov base64. Isto vrijedi za broj u obvezi iz koraka 2. Prva četiri
   bajta sažetka čitaju se kao broj bez predznaka (big-endian), uzima se ostatak pri
   dijeljenju s 1 000 000 i piše sa šest znamenki, s vodećim nulama.
   Ispitni vektor `uparivanje.kodSNulom` daje kod koji počinje nulom
   (`020062`). Izvedba koja kod piše bez vodećih nula na njemu padne.
   Vektor `uparivanje.kodSNajvisimBitom` ima sažetak koji počinje bajtom
   `0xc5`, pa na njemu padne izvedba koja broj čita s predznakom.
4. Oba čovjeka usporede kod i potvrde. Svaka strana pošalje
   `Confirm`: `{"approved": true|false, "payload": …}`. Ništa se ne sprema
   dok obje strane ne potvrde.

   Strana koja drugu prima u mrežu svoj `Confirm` šalje tek kad stigne
   `Confirm` druge strane s `approved` true. Tek tada izda članstvo,
   zapiše ga i pošalje. Ako je druga strana već članica ili je u drugoj
   mreži, članstvo se ne izdaje. Članica je kad u polju `mine` pokaže
   članstvo koje vrijedi i nije opozvano, za svoje ime i za ključ koji je
   dokazala u rukovanju. Računalo koje je pravo primanja u
   međuvremenu izgubilo potvrdi bez `for_you`. Kad druga strana odbije,
   ili zapis ne uspije, odgovor je `approved` false. Zapisano članstvo
   ostaje i kad se veza nakon toga prekine, a ponovno uparivanje preda
   isto dok mu rok nije blizu.

   Rok potvrde je 120 s od odluke čovjeka na toj strani. Strana koja ne
   čeka u njemu pošalje svoj `Confirm` i primi tuđi. Strana koja prima u
   njemu primi tuđi, a za slanje svojeg ima novih 120 s. Strana koja ne
   čeka nakon svog `Confirm` ne šalje više ništa, a vezu zatvori čim pročita tuđi.
   Strana koja prima zato prije izdavanja pogleda je li veza još otvorena.
   Ako nije, ništa ne izda. Nakon slanja čeka najviše 5 s da se veza
   uredno zatvori, a ako se to ne dogodi, ne zna je li članstvo stiglo.

   Računalo koje je već u toj mreži, a `for_you` mu donese novije
   članstvo, zapiše ga kad vrijedi za njegovo ime i ključ.

   Da obje strane ne bi čekale jedna drugu, pozivatelj koji smije primati
   članove to najavi u svom `Hello`: `meta` ima ključ `prima` s
   vrijednošću `1`. Najavom se smatra svaka neprazna vrijednost. To ime u
   `meta` pripada protokolu, pa ga aplikacija ne smije koristiti za svoje
   podatke. Pozivatelj čeka samo ako je to najavio. Pozvana strana čeka samo ako pozivatelj to nije najavio. Tko
   ne čeka, šalje `Confirm` čim njegov čovjek odluči, i bez `for_you`.
   Pozvana strana ne najavljuje ništa, jer njezin `Hello` dobije svatko
   tko se spoji. Najava je tvrdnja i ne daje nikakvo pravo. Program koji
   je ne zna uvijek šalje prvi.

`payload` u `Confirm` nosi ono što uparivanje predaje. To je JSON objekt,
a prazna polja izostaju:

| Polje | Tip | Značenje |
|---|---|---|
| `network_name` | tekst | ime mreže |
| `network_key` | tekst | javni ključ mreže (odjeljak 4) |
| `mine` | članstvo (odjeljak 7) | članstvo pošiljatelja |
| `for_you` | članstvo (odjeljak 7) | članstvo za drugu stranu; samo kad pošiljatelj smije primati članove, aplikacija to dopusti i druga je strana već potvrdila |

Kad je `approved` false, `payload` izostaje. Kad je pošiljatelj potvrdio,
a nije ni u jednoj mreži, goCOP šalje `"payload":null`. Primatelj mora
`null` pročitati kao prazan objekt.

Granice: `Hello` 64 KiB, korak koda 4 KiB, `Confirm` 1 MiB.

Napomena: obje strane pošalju `Hello` (ime računala, ime za prikaz,
izdanje i `meta`) prije dogovora koda. Dok računalo čeka uparivanje, te
podatke dobije svatko tko se spoji na port uparivanja, i bez koda. U
inačici 1 to ostaje kao poznato ograničenje
([MODEL-PRIJETNJI.md](MODEL-PRIJETNJI.md), točka 4, ograničenje 1).

## 7. Članstvo, ovlast i opoziv

Sva tri zapisa potpisana su Ed25519. Potpis je nad **kanonskim bajtovima**:
zbijenim JSON-om s poljima točno ovim redom, a vremena su cijele sekunde
Unix vremena. Potpis se piše kao standardni base64.

Kanonski JSON je onakav kakav piše Go (`encoding/json`): bez razmaka, a
znakovi `<`, `>` i `&` u tekstu pišu se kao `\u003c`, `\u003e` i
`\u0026`. Isto tako se kao bijeg pišu znakovi U+2028 i U+2029 (odjeljak
9). Druga izvedba mora pisati isto, inače potpis ne vrijedi za ime koje
sadrži takav znak.

### Ovlast

Ovlast daje računalu pravo da prima članove. Potpisuje je samo ključ
mreže.

Polja zapisa: `network`, `deviceId`, `deviceKey`, `issuedBy`, `issuedAt`,
`expiresAt`, `signature`.

Kanonski bajtovi:

```json
{"v":"ovlast/1","network":"…","deviceId":"…","deviceKey":"…","issuedBy":"…","issuedAt":1760000000,"expiresAt":1760003600}
```

### Članstvo

Polja zapisa: `network`, `deviceId`, `deviceKey`, `issuedBy`, `issuedAt`,
`expiresAt`, `signature` i, samo kad ga je potpisao ovlašteni primatelj,
`primatelj` (njegova cijela ovlast).

Kanonski bajtovi kad potpisuje ključ mreže:

```json
{"v":1,"network":"…","deviceId":"…","deviceKey":"…","issuedBy":"…","issuedAt":1760000000,"expiresAt":1760003600}
```

Kanonski bajtovi kad potpisuje ovlašteni primatelj (polje `ovlast` je
potpis njegove ovlasti):

```json
{"v":2,"network":"…","deviceId":"…","deviceKey":"…","issuedBy":"…","issuedAt":1760000000,"expiresAt":1760002800,"ovlast":"…"}
```

U zapisu su vremena u obliku RFC 3339, a u kanonskim bajtovima cijele
sekunde. Zato se vrijeme pri izdavanju reže na sekundu.

Za članstvo koje je potpisao ovlašteni primatelj vrijedi još:

- njegova ovlast mora vrijediti u trenutku `issuedAt` članstva;
- članstvo ne smije trajati dulje od ovlasti;
- `issuedAt` ne smije biti više od jednog sata ispred sata onoga tko
  provjerava;
- `issuedBy` članstva mora biti `deviceId` ovlasti.

Ovlast nema pričuve: ne vrijedi prije `issuedAt` ni nakon `expiresAt`.

`expiresAt` s nultim vremenom `0001-01-01T00:00:00Z` (u kanonskim
bajtovima -62135596800) znači da zapis ne ističe. Samo to vrijeme znači
„bez isteka”: `1970-01-01` i ranija vremena znače da je zapis davno
istekao. Članstvo bez isteka koje je izdao ovlašteni primatelj traje dulje
od svake ovlasti koja ističe. Da je `expiresAt` prije `issuedAt`, ne
provjerava se: i takav zapis vrijedi do svog `expiresAt`, kao svaki drugi.
U trenutku `issuedAt` takvo je članstvo već isteklo, pa ne veže ključ uz
potpis autora verzije (odjeljak 11, „Potpis autora”).

Članstvo vrijedi kad: potpis vrijedi, mreža je prava, ključ računala je
onaj koji je dokazan u TLS-u, `network` i `deviceKey` pisani su kanonskim
tekstom ključa (odjeljak 4), nije opozvano i nije isteklo. Isteklo
članstvo za razmjenu vrijedi još 30 dana pričuve, da istek sam ne raspadne
mrežu.

Članstvo koje je izdao ovlašteni primatelj ne vrijedi ni kad je opozvana
ovlast u njegovu polju `primatelj`. To je opoziv vrste `ovlast` za
`deviceKey` te ovlasti, potpisan ključem mreže, s `issuedAt` jednakim ili
kasnijim od `issuedAt` ovlasti. Tako opoziv ovlasti poništava i sva
članstva koja je primatelj s njom izdao, i ona koja još nisu istekla.

Kad za isto ime računala vrijede članstva s različitim ključevima, ime
pripada jednom ključu, ovim redom:

1. ključu koji ima valjano članstvo potpisano ključem mreže;
2. ključu kojem je ključ mreže ikad izdao članstvo uz to ime, dok ima
   bilo koje valjano članstvo. Ono ključem mreže smije biti isteklo, ali
   ne i opozvano;
3. ključu iz članstva koje je prvo izdano (najraniji `issuedAt`).

Kad su u prvom ili drugom redu dva ključa, ime pripada onom kojem je prije
izdano neopozvano članstvo ključem mreže. Kad su članstva izdana u istom
trenutku, prije je ono čija verzija ima manju oznaku verzije. Od
valjanih članstava s ključem kojem ime pripada koristi se zadnje izdano.
Ishod ne ovisi o redu kojim su zapisi stigli.

Trenutak izdavanja upisuje primatelj sam, a za računalo tog imena možda ne
zna. Zato on ne odlučuje dok jedan od ključeva ima potvrdu ključa mreže.
Računala koja su primili samo ovlašteni primatelji i dalje dijeli treći
red.

Isto pravilo vrijedi za članstvo koje računalo pokaže u certifikatu, a u
knjizi ga još nema:

- članstvo potpisano ključem mreže gleda se kao da je već u knjizi;
- članstvo koje je izdao ovlašteni primatelj ne daje ime koje po knjizi
  pripada drugom ključu, ni ime koje ima drugo poznato računalo.

Računalo u certifikatu pokazuje svoje zadnje članstvo potpisano ključem
mreže dok mu rok ne istekne, i kad ima novije od ovlaštenog primatelja. Kad
takvog nema, pokazuje zadnje koje vrijedi.

Ispitni vektori ovog pravila su u `vektori-imena.json`.

Potpis se provjerava kad se članstvo koristi, ne kad zapis stigne.
Računalo gleda sva članstva koja zna, i ona iz obrisanih verzija. Verzija
koja briše zapis članstva zato ga ne ukida. Članstvo ukidaju samo potpisan
opoziv i istek.

### Opoziv

Polja zapisa: `id`, `vrsta` (`clanstvo` ili `ovlast`), `nodeId`,
`publicKey`, `issuedAt`, `opozvanoAt`, `opozvao`, `potpisnik`, `potpis`.

Kanonski bajtovi:

```json
{"v":"opoziv/1","vrsta":"clanstvo","nodeId":"…","publicKey":"…","issuedAt":1760000000,"opozvanoAt":1760000060,"opozvao":"…","potpisnik":"…"}
```

Opoziv poništava potvrdu tog ključa izdanu u trenutku `issuedAt` i sve
starije. Iznimka je članstvo koje je izdao ovlašteni primatelj. Njega
poništava svaki opoziv članstva tog ključa koji je potpisao ključ mreže
ili taj primatelj, bez obzira na `issuedAt`. Inače bi primatelj do kojeg
opoziv još nije stigao opozvanom računalu izdao novo članstvo s kasnijim
`issuedAt`.

Članstvo smije opozvati ključ mreže i, kad ga je izdao ovlašteni
primatelj, taj primatelj. Ovlast smije opozvati samo ključ mreže.

Oznaka opoziva (`id`) piše se kao
`<vrsta>:<publicKey>:<issuedAt>:<prvih 8 bajtova SHA-256 potpisa, heks>`.
Sažetak se računa nad bajtovima potpisa, a ne nad njegovim base64
tekstom.

Opoziv putuje i prima se kao svaki drugi zapis i ne da se povući: verzija
koja ga briše ne poništava ga. Pri upotrebi se gledaju svi opozivi iz
knjige kojima oznaka zapisa počinje s `<vrsta>:<publicKey>:` i kojima
sadržaj nosi istu vrstu i isti ključ. Ostatak oznake i polje `id` tada se
ne gledaju. Opoziv pod oznakom koja tako ne počinje ne opoziva ništa.
Opoziv vrijedi kad je `potpisnik` ključ koji smije opozivati i kad potpis
vrijedi za taj ključ.

Opoziv i članstvo vrijede po svojem potpisu, a ne po autoru verzije koja
ih nosi. Kad ta verzija ne uđe u knjigu, računalo valjan opoziv ili
članstvo iz nje upiše kao svoju verziju, pa vrijedi odmah i ide dalje.
Članstvo se tako upisuje samo ako knjiga nema isto, ni jednako ili kasnije
izdano za isto ime i ključ koje još vrijedi. Isto je i ono koje se
razlikuje samo po zapisu: vremena se uspoređuju na sekundu, a potpis po
bajtovima. Članstvo kojem je rok prije trenutka izdavanja ne upisuje se,
kao ni članstvo ni opoziv s vremenom izvan godina od 1. do 9999. u UTC-u.
Zapis koji je već u knjizi ne mijenja se.

Opoziv, članstvo i ovlast za primanje računalo upisuje i kad je zapis pod
istom oznakom u knjizi novije sheme. Zapis novije sheme ostaje u knjizi, a
što vrijedi, kaže potpis. Svaki drugi zapis novije sheme stariji program ne
mijenja.

Isto vrijedi za zapise aplikacije koje je ona prijavila kao samostalne
(`PrijaviSamostalne`), npr. odluku potpisanu ključem mreže. Vrijedi li takav
zapis, kaže aplikacija. Računalo ga upiše kao svoju verziju u zajednički
kanal samo ako knjiga nema isti takav, i kad je pod istom oznakom zapis
novije sheme. Sažimanje knjige kod takvih zapisa mora gledati cijeli
sadržaj, a ne samo potpis u njemu.

### Obnova

Računalo kojem članstvu ostane manje od 30 dana upiše zahtjev za obnovu,
potpisan svojim ključem. Zahtjev putuje kao običan zapis, pa stiže i preko
posrednika. Računalo koje smije primati izda novo članstvo za isti ključ.

Kanonski bajtovi zahtjeva:

```json
{"v":"obnova/1","nodeId":"…","publicKey":"…","network":"…","kad":1760000000,"ovlast":false}
```

Polja zapisa: `nodeId`, `publicKey`, `network`, `kad` (RFC 3339),
`ovlast` (izostaje kad je `false`) i `potpis` (standardni base64). Oznaka
zapisa je ime računala.

`ovlast` je `true` kad računalo zna svoju ovlast za primanje koju je
potpisao ključ mreže i koja nije opozvana, pa i kad je istekla. Tada
računalo s ključem mreže uz članstvo obnovi i ovlast. Računalo bez ključa
mreže traži obnovu i kad mu je članstvo u pričuvi, i kad mu ovlast ističe
za manje od 30 dana ili je istekla. Traži nakon uspješne razmjene,
najviše jednom na dan.

Zahtjev se uzima u obzir samo kad nije obrisan, kad je za tu mrežu i kad
ga je potpisao ključ iz `publicKey`. Od više zahtjeva istog računala
gleda se zadnji. Novo članstvo izdaje se samo kad članstvo koje vrijedi za
to ime ima isti ključ.

**Obnova i opoziv koji stigne poslije nje.** Obnova nosi kasniji `issuedAt`
od opoziva za koji računalo još nije znalo, pa je taj opoziv ne pokriva.
Računalo s ključem mreže zato pamti, samo za sebe, koje je članstvo ili
ovlast obnovilo i na što se obnova nastavila. Kad sazna da je to opozvano,
opozove i svoju obnovu:

- opoziv nosi `issuedAt` obnove, a `opozvanoAt` kad je potpisan, barem
  sekundu kasnije. Zato ne dira članstvo izdano poslije obnove;
- uz članstvo opozove i ovlasti tog ključa. Kad je opozvana samo ovlast,
  opozove samo obnovu ovlasti;
- ne piše ga kad za taj ključ vrijedi i potvrda koju ovo računalo nije
  obnovilo, ni kad je takva vrijedila u trenutku obnove. Računalo je tada
  možda ponovno primljeno, pa odlučuje čovjek;
- ne piše ga ni kad je čovjek na ovom računalu obnovio članstvo unatoč
  opozivima koji su mu prikazani. Opoziv koji mu nije prikazan i dalje
  djeluje.

To su obični opozivi i na žici nema ništa novo. Računalo koje ovo pravilo
ne provodi primi ih kao i svaki drugi opoziv.

### Primanje na daljinu

Kad se dva čovjeka ne mogu naći pred zaslonima, novo računalo izradi
datoteku zahtjeva, a računalo koje prima vrati datoteku potvrde. Umjesto
koda od šest znamenki veže ih **kod za primanje**: 8 znakova iz
`ABCDEFGHJKMNPQRSTUVWXYZ23456789`, koji ljudi prenesu drugim putem.

Zahtjev: `v`, `cvor`, `naziv`, `kljuc`, `izdanje`, `vrijeme`, `sol`,
`dokaz`, `potpis`. Potpis (ključ novog računala) i dokaz pokrivaju zbijeni
JSON zahtjeva s poljima točno tim redom. `potpis` i `dokaz` su u njemu
prazan tekst `""`, a `naziv` i `izdanje` izostaju kad su prazni. `vrijeme`
je RFC 3339 u UTC-u, sa `Z` i u cijelim sekundama. Primatelj te bajtove
slaže iznova iz pročitanih polja i ne uzima ih iz datoteke. Kod ulazi u
scrypt kao 8 znakova velikim slovima, bez crtice i razmaka.

- Ključ dokaza: scrypt(kod, `<oznaka primanja>` ‖ sol, N = 65536, r = 8,
  p = 1, 32 bajta). Sol je 16 nasumičnih bajtova.
- Dokaz: base64(HMAC-SHA256(ključ dokaza, `<oznaka zahtjeva>|` ‖ bajtovi)).

Potvrda: `v`, `mreza`, `kljuc_mreze`, `clanstvo`, `ovlast`, `izdao`,
`izdano`, `cvorovi`, `sol`, `dokaz`. Dokaz se računa isto, s oznakom
potvrde. Bajtovi su zbijeni JSON potvrde bez polja `dokaz`. Po abecedi su
poredani samo ključevi na vrhu. Vrijednosti ostaju kako su u datoteci,
samo bez razmaka i sa znakovima `<`, `>`, `&`, U+2028 i U+2029 pisanim kao
bijeg (odjeljak 9). `ovlast` izostaje kad je nema. `sol` je sol zahtjeva
na koji potvrda odgovara, a novo računalo prima samo potvrdu za svoj
zadnji zahtjev. Svaki element `cvorovi` ima `node_id`, `name`,
`public_key`, `addresses`, `is_bootstrap`, `created_at` i `clanstvo`
(članstvo tog računala). Računalo bez valjanog članstva iz potvrde se ne
upisuje.

Tri oznake (zahtjeva, potvrde i primanja) daje aplikacija. Granice:
zahtjev 64 KiB, potvrda 1 MiB.

### Kopija ključa mreže

Privatni ključ mreže može se spremiti u datoteku zaštićenu lozinkom.
Datoteka ne putuje mrežom.

Polja: `v` (oznaka kopije, daje je aplikacija), `mreza`, `javni`, `n`,
`sol`, `nonce`, `sifrirano`.

- Ključ: scrypt(lozinka, sol od 16 bajtova, N = `n`, r = 8, p = 1, 32
  bajta). Piše se `n` = 65536, a čita 2 do 1 048 576.
- Šifra: AES-256-GCM, nonce 12 bajtova. Otvoreni tekst je sjeme ključa (32
  bajta). Uz šifru su vezani `v`, `mreza`, `javni` i `n`, svaki u svom
  retku.
- Lozinka ima najmanje 12 znakova, a datoteka najviše 16 KiB.

### Dopuštenje za dijeljenje (nacrt)

Nacrt od 18. 12. 2026. Nijedna izvedba ga još nema. Pitanja o obliku
odgovorena su isti dan; odgovori su u odjeljku 21.

Članstvo daje sve: član koji u želji javi sve kanale dobije sve kanale
(odjeljak 15). Dopuštenje za dijeljenje je uža vjerodajnica za računalo
koje nije član mreže. Kaže: „ovaj ključ smije primati samo doseg X, samo
za čitanje, do datuma Y”. Primjeri: aplikacija za bilješke dijeli jedan
projekt s drugom osobom; računalo druge službe prima samo kanale jedne
rijeke, samo za čitanje i s rokom.

Dopuštenje je zaseban zapis, a ne članstvo s ograničenjem. Računalo koje
dopuštenje ne poznaje zato takvo računalo ne pusti na vrata, jer ono nije
član, pa mu ne može poslati previše. Nova oznaka mogućnosti zato ne treba.

**Tko ga potpisuje.** Samo ključ mreže. Mreža je vlasnik dosega koji se
dijeli. Ovlašteni primatelj dopuštenje ne potpisuje.

**Polja zapisa:** `network`, `deviceId` (ime računala koje prima),
`deviceKey`, `doseg`, `nacin`, `issuedBy`, `issuedAt`, `expiresAt`,
`signature`.

- `doseg` ima dva popisa, `kanali` i `prefiksi`. Kanal je u dosegu kad je
  jednak nekom kanalu s popisa ili kad počinje nekim prefiksom. Prefiks
  završava znakom `/`: prefiks `rijeka/a/` pokriva kanal `rijeka/a/2026`,
  a ne `rijeka/ab/2026`. Oba popisa su poredana i bez dvojnika, a
  zajedno imaju barem jednu stavku. Doseg se tumači samo po tekstu
  kanala, bez pravila aplikacije, pa ga svako računalo tumači isto.
- Prazan kanal nikad nije u dosegu. Zapis koji na popisu `kanali` ima
  `""`, ili na popisu `prefiksi` prazan prefiks ili samo `/`, ne vrijedi.
  Prazan kanal drže svi članovi i nosi ono što je zajedničko cijeloj
  mreži: popise ljudi, članstva i opozive. Ako dijeljenje praznog kanala
  ikad zatreba, dolazi kao nova inačica zapisa.
- `nacin` je zasad samo `citanje`. Zapis s drugim načinom ne vrijedi.
- `expiresAt` je obavezan. Nulto vrijeme „bez isteka” ovdje ne vrijedi,
  a nema ni pričuve od 30 dana kakvu ima članstvo.

Kanonski bajtovi:

```json
{"v":"dijeljenje/1","network":"…","deviceId":"…","deviceKey":"…","doseg":{"kanali":["…"],"prefiksi":["…"]},"nacin":"citanje","issuedBy":"…","issuedAt":1760000000,"expiresAt":1762592000}
```

Prazan popis piše se `[]` i ne izostaje.

Dopuštenje putuje kao članstvo: zapis u praznom kanalu, pa ga zna svaki
član i svaki ga može poslužiti. Računalu koje prima predaje se izvan
razgovora, datotekom kao potvrda primanja na daljinu: datoteka je vezana
kodom za primanje, koji ljudi prenesu drugim putem. Uz dopuštenje nosi:

- u polju `cvorovi`, kao potvrda primanja, samo članove koje računalo
  smije zvati: za svakoga ime, javni ključ, adrese i članstvo. Ništa
  drugo o mreži ne ide;
- članstva autora čijih verzija u dosegu ima, za provjeru potpisa.

**Gdje se provjerava.** Na istim vratima kao članstvo, prije prve poruke
(odjeljak 5). Certifikat računala koje prima nosi dopuštenje u
vjerodajnicama: `{"dijeljenje": …}`. Pozvani pušta ključ koji ima valjano
članstvo ili valjano dopuštenje. Dopuštenje vrijedi kad:

- potpis ključa mreže vrijedi i mreža je prava;
- ključ je onaj koji je dokazan u TLS-u;
- `nacin` je `citanje`;
- sada je između `issuedAt` i `expiresAt`;
- nije opozvano;
- pozvani ne zna novije valjano dopuštenje za isti ključ. Ako ga zna,
  vrijedi novije, bez obzira na to što nosi certifikat.

Računalo koje ima i valjano članstvo vrijedi kao član, a dopuštenje se ne
gleda.

**Zove samo računalo s dopuštenjem.** Članovi ga ne zovu sami. Mreža zato
ne mora znati njegove adrese, a opoziv se gleda na vratima člana. Koga
smije zvati i na kojoj adresi, zna samo iz polja `cvorovi` datoteke s
dopuštenjem, jer mu u razgovoru adrese drugih računala ne idu. Ključ koji
član mora dokazati uzima iz njegova članstva u tom polju.

**Pošiljatelj ograđuje dosegom.** Članu pošiljatelj šalje ono što traži
njegova želja. Računalu s dopuštenjem šalje samo ono što je i u želji i u
dosegu. Ako ono javi `{"all": true}`, dobije doseg, ne sve. Ograda vrijedi
za svaku poruku razgovora, ne samo za deltu:

- granica nosi samo ključeve granice čiji je kanal u dosegu;
- delta nosi samo verzije u dosegu, svoje i tuđe;
- granica odbijenih i rupe nose samo ključeve u dosegu;
- sadržaj nosi samo otiske koje spominje verzija u dosegu;
- ne idu adrese drugih računala ni polja koja opisuju mrežu (npr.
  `tailscale` u delti);
- iz praznog kanala idu samo članstva autora čijih verzija u dosegu ima,
  jer bez njih se potpis autora ne da provjeriti (odjeljak 11). Opozivi
  ne idu: provjera potpisa autora opoziv ne gleda, a ovlast koja je
  potpisala članstvo već je u članstvu (polje `primatelj`). Opozivi bi
  samo otkrili koga je mreža opozvala. Ništa drugo iz praznog kanala ne
  ide. Računalo s dopuštenjem tako dozna imena i javne ključeve tih
  autora te kad su im članstva izdana i kad ističu.

Primatelj filtrira i svojim željama, kao i inače. Na to se pošiljatelj ne
oslanja.

**Samo čitanje.** Računalo s dopuštenjem šalje praznu deltu i ne nudi
sadržaj. Pošiljatelj verzije iz njegove delte zanemaruje i ne traži mu
sadržaj.

**Opoziv i obnova idu istim zapisima kao za članstvo.**

- Opoziv dobiva vrstu `dijeljenje`. Potpisuje ga ključ mreže, a oznaka
  ima isti oblik kao za članstvo:
  `dijeljenje:<publicKey>:<issuedAt>:<prvih 8 bajtova SHA-256 potpisa, heks>`.
  Kao i ostali opozivi, poništava dopuštenje izdano u trenutku `issuedAt`
  i sva starija za taj ključ.
- Obnova je novo dopuštenje za isti ključ, s kasnijim `issuedAt`. Izdaje
  ga samo vlasnik: računalo s dopuštenjem ne piše u knjigu mreže, pa ga
  ne može zatražiti. Aplikacija vlasnika upozori prije isteka. Tako se
  doseg i sužava: kad novo dopuštenje stigne do člana, staro na njegovim
  vratima više ne vrijedi. Dok ne stigne, staro vrijedi do opoziva ili
  isteka.
- Opoziv i istek gledaju se na vratima svakog novog razgovora. Razgovor
  koji je već počeo završi. Član do kojeg opoziv još nije stigao pušta
  računalo dok opoziv ne stigne do njega.

**Opoziv zaustavlja buduću razmjenu, ali ne može poništiti već poslano.**
Što je računalo s dopuštenjem primilo, ostaje mu. Isto vrijedi za istek i
za suženje dosega. Obećanje je „prestaje primati”, nikad „gubi ono što
ima”. Verzije koje je primilo nose autora i potpis (odjeljak 11), pa se
i u njegovoj knjizi zna čije su.

Primljeno je kopija. Protokol ne može spriječiti da je računalo pošalje
dalje. Aplikacija primljene verzije ne smije spojiti sa svojima kao
vlastite: moraju zadržati autora i potpis.

**Pisanje** dolazi tek kad čitanje radi u obje izvedbe, kao novi `nacin`
i nova inačica zapisa.

## 8. Putovi

Isti razgovor ide svakim putem. Put ne ide na žicu: svaka strana ga zna
sama.

### 8.1 Pronalaženje u lokalnoj mreži

UDP. Tko traži, pošalje tekst `<protokol>-discover-v1`. Tko čuje probu
svog protokola, odgovori JSON-om:

| Polje | Značenje |
|---|---|
| `protocol` | ime protokola |
| `deviceId` | ime računala |
| `name` | ime za prikaz |
| `exchangePort` | port razmjene |
| `pairPort` | port uparivanja; samo dok računalo čeka uparivanje |
| `meta` | po želji aplikacije |

Proba se šalje tri puta, u 0, 150 i 400 ms.

Sve u odgovoru je tvrdnja. Odgovor kaže samo gdje pokušati; tko je na toj
adresi, dokazuje tek TLS.

### 8.2 Izravna veza

TCP na port razmjene, TLS iz odjeljka 5, zatim razgovor iz odjeljka 10.

### 8.3 Tunel kroz web poslužitelj

Za računalo do kojeg se izvana može samo HTTPS-om. Klijent otvori
WebSocket na putu `/razmjena/tunel`, s binarnim okvirima. Unutar
WebSocketa ide isti TLS i isti razgovor kao na portu. Vanjski HTTPS štiti
samo put do poslužitelja; povjerenje i dalje daje unutarnji TLS.

### 8.4 WEB sync: izravno preko interneta

Dva računala iza usmjerivača spajaju se izravno, uz pomoć trećeg koje
samo prenosi poruke dogovora (sastajalište).

1. **STUN.** Računalo s jedne UDP utičnice pita dva STUN poslužitelja za
   svoju javnu adresu i po tome zaključi kakav je usmjerivač.
2. **Signal.** Računalo drži vezu sa sastajalištem: WebSocket na putu
   `/razmjena/signal`, unutra TLS 1.3 s ALPN-om `<protokol>-signal/1`.
3. **Poziv, odziv, sinkro.** Preko sastajališta računala razmijene
   potpisane poruke s adresama na kojima ih se može pokušati dobiti.
4. **Udarci.** Oba računala šalju jedno drugome male UDP pakete da otvore
   put kroz usmjerivače.
5. **QUIC.** Kad udarac prođe, računalo s manjim ključem otvori QUIC vezu
   na istoj utičnici. ALPN je `<protokol>-web/1`.

Sastajalište vidi tko koga zove i s kojih adresa, ali ne vidi podatke i ne
može se predstaviti kao član: poruke su potpisane, a QUIC ima svoj TLS.

#### Okvir signala

Svaka poruka signala je okvir: 4 bajta duljine (big-endian), pa toliko
bajtova, najviše 64 KiB. Sadržaj je JSON `{"vrsta": …, "tijelo": …}`.

| `vrsta` | Smjer | `tijelo` |
|---|---|---|
| `prijava` | računalo → sastajalište | `ver` (1), `proces` (nasumična oznaka ovog pokretanja, ne smije biti prazna), `program` (izdanje, izostaje kad je prazno) |
| `prijavljen` | sastajalište → računalo | `ver` (1), `oznaka` (uvijek `sastajaliste/1`), `vrijeme` (sat sastajališta u milisekundama), `pulsSek` (razmak pulsa u sekundama) |
| `odbijeno` | sastajalište → računalo | `kod`, `razlog`, `ponovnoZaSek` |
| `upozorenje` | sastajalište → računalo | `kod` |
| `puls` | oba smjera | `odgovori` |
| `poziv`, `odziv`, `sinkro` | računalo → sastajalište → računalo | potpisana poruka, niže |
| `nema` | sastajalište → računalo | `sesija`, `razlog` |

Nepoznata vrsta se zanemaruje.

Prva poruka računala nakon TLS-a mora biti `prijava`, i to u 3 s. Inače
sastajalište zatvori vezu. Računalo prihvaća samo `prijavljen` s oznakom
`sastajaliste/1`.

`kod` u `odbijeno` je `nije-clan` (računalo nije član mreže), `kopija`
(isti ključ je već prijavljen iz drugog pokretanja) ili `nedostupno`
(sastajalište je puno ili zauzeto). Uz `kopija` dolazi `ponovnoZaSek` 600:
računalo se ne javlja ranije. Bez `ponovnoZaSek` vrijedi uobičajena
odgoda. `razlog` je tekst za ljude. `upozorenje` s kodom `kopija` dobije
računalo koje ostaje prijavljeno, kad se isti ključ pokuša prijaviti iz
drugog pokretanja.

`razlog` u `nema` je `nije-prijavljen` (primatelj nije na vezi),
`previse-poziva` (više od 6 poziva u minuti od istog pošiljatelja) ili
`previse-sesija` (već 2 sesije u tijeku od istog pošiljatelja prema istom
primatelju, ili 8 ukupno prema istom primatelju). Sesija je u tijeku do
odziva primatelja, a najdulje 30 s.

#### Potpisana poruka

`poziv`, `odziv` i `sinkro` imaju tijelo `{"tijelo": …, "potpis": …}`, oba
base64. Potpis je Ed25519 nad `<protokol>-<vrsta>-v1|` ‖ bajtovi tijela.
Potpisuju se bajtovi kako su stigli, ne ponovno složen JSON.

Tijelo je JSON:

| Polje | Značenje |
|---|---|
| `ver` | inačica tijela: šalje se 1, prima se 1 ili veća |
| `sesija` | 16 nasumičnih bajtova kao 32 heksadecimalna znaka |
| `od`, `za` | javni ključ pošiljatelja i primatelja |
| `sastajaliste` | javni ključ sastajališta preko kojeg poruka ide |
| `izdano` | Unix vrijeme u sekundama |
| `tajna` | nasumični bajtovi; u pozivu i u odzivu |
| `kandidati` | popis `{vrsta, adresa}`: adrese na kojima se pošiljatelj može dobiti; `vrsta` je `javna` ili `lokalna`, `adresa` je IPv4 adresa s portom, npr. `203.0.113.5:41641` |
| `nat` | `{vrsta, udpBlokiran}`: što pošiljatelj zna o svom usmjerivaču; `vrsta` je `lak`, `ovisan`, `nepoznato` ili `blokiran`; polje smije izostati |
| `odluka`, `razlog` | u odzivu: `probaj`, `odbij` ili `iskljuceno`; razlog izostaje kad ga nema |
| `obradaMs` | u odzivu: koliko je primatelj radio |
| `pokusaj`, `rttMs` | u sinkru: redni broj pokušaja (1–3) i izmjereno kašnjenje |
| `vj` | vjerodajnice pošiljatelja; u pozivu i odzivu |

Prazna polja izostaju. Primatelj prihvaća poruku kad: potpis vrijedi,
pošiljatelj je član, `za` je njegov ključ, `sastajaliste` je ključ
njegova sastajališta, `izdano` nije dalje od 10 minuta od njegova sata i
nije već primio poruku iste vrste od istog pošiljatelja, s istom sesijom i
istim `pokusaj`. Bajtovi se ne uspoređuju: poziv ponovljen u istoj sesiji
odbija se i kad ima novo `izdano`. Novi poziv zato dobiva novu sesiju.
Tijelo mora imati i ispravan oblik: `ver` je
najmanje 1 (veće inačice se primaju), sesija je 16 bajtova u heksu, a
`pokusaj` je od 1 do 3 samo uz sinkro, dok izvan sinkra nije veći od 0.

Primatelj preskače adresu kandidata koja nije IPv4 s portom, port 0,
petlju, link-local, višeodredišnu adresu, broadcast i nultu adresu, a i
svoje vlastite adrese. Od ostalih udara prvih 8, redom iz poruke.

Broj pokušaja ovisi o `nat` obiju strana. Kad je kod jedne `blokiran` ili
`udpBlokiran`, pokušaja nema. Kad su obje `ovisan`, pokušaj je jedan.
Inače su tri. Kad druga strana nudi `lokalna` kandidata, a prvi valjan
paket stigne s druge adrese, čeka se do 500 ms paket s lokalne.

Valjan paket smije stići i s adrese koja nije među kandidatima. Računalo
tada proba QUIC na nju, ali kandidat ima prednost: ako se javi dok ta veza
još nije uspostavljena, dolazi na red u istom pokušaju, čim ona ne uspije,
a najkasnije 2 s od njezina početka. Pamti se najviše 16 adresa druge
strane, a među njima ostaje mjesto za svakog kandidata.

Sastajalište poruku prosljeđuje netaknutu i odbaci je kad `od` nije ključ
veze s koje je stigla. Kad je `za` ključ samog sastajališta, poruka se ne
prosljeđuje: sastajalište je prima kao primatelj.

#### Udarac

Paket od točno 60 bajtova:

| Bajtovi | Sadržaj |
|---|---|
| 0 | vrsta: `0x10` udarac, `0x11` odgovor |
| 1 | smjer pošiljatelja: 0 ili 1 |
| 2 | inačica: 1 |
| 3 | 0 |
| 4–19 | sesija |
| 20–27 | brojač, big-endian |
| 28–59 | HMAC-SHA256 nad bajtovima 0–27 |

Smjer 0 šalje računalo s manjim javnim ključem. Ključ HMAC-a za jedan
smjer je HKDF-SHA256, bez soli, 32 bajta:

- ulazna tajna: tajna iz poziva ‖ tajna iz odziva (svaka barem 16 bajtova);
- `info`: `<protokol>-udarac-v1` ‖ sesija (16 bajtova) ‖ smjer (1 bajt).

Udarac zato vrijedi samo u toj sesiji i samo u jednom smjeru.

Udarci i odgovori jednog smjera dijele isti brojač. Pošiljatelj ga poveća
za svaki paket, bio to udarac ili odgovor, a prvi paket nosi 1. Primatelj
za obje vrste ima jedan prozor od zadnja 64 brojača. Odbacuje brojač koji
je već vidio i brojač stariji od tih 64. Brojač 0 ne vrijedi. Odgovor se
prima samo s adrese na koju je ovo računalo poslalo udarac.

Odgovara se samo na adresu s koje je stigao valjan udarac, i jednom po
udarcu. Udara se najviše 8 adresa druge strane.

Prvi bajt je odabran da paket na istoj utičnici ne nalikuje ni QUIC-u
(gornja dva bita su 0) ni STUN-u (koji počinje s `0x00` ili `0x01`).

#### QUIC sesija

Do TLS-a dolazi samo adresa s koje je u zadnjih 30 sekundi stigao valjan
udarac ili odgovor. Ključ klijenta mora biti ključ druge strane iz te
pripreme.

Prvi bajt svakog toka kaže čemu tok služi:

| Bajt | Tok |
|---|---|
| `0x00` | kontrolni: pozdrav sa sesijom, ping, najava zatvaranja |
| `0x01` | razgovor iz odjeljka 10 |

Tok s drugim prvim bajtom zatvara se kodom `0x0101`.

Kontrolni tok otvori računalo s manjim ključem (A), odmah nakon rukovanja,
kao prvi tok. Poruke na njemu su okviri kao u signalu (4 bajta duljine,
najviše 64 KiB), a sadržaj je JSON:

| `vrsta` | Polja |
|---|---|
| `pozdrav` | `ver` (1), `sesija` (iz poziva), `znanje` (polja znanja kao u `frontier`: `mogucnosti`, `vrste`, `cekaNadogradnju`, `uloge` i polja aplikacije) |
| `ping` | `odgovori` (true traži odgovor), `br` (redni broj; odgovor vraća isti) |
| `zatvaram` | `kod` (kod iz odjeljka 13; 0 je uredan kraj) |

Prazna polja izostaju. A prvo pošalje `pozdrav`. B ga čeka najviše 5 s i
provjeri da sesija pripada njegovoj pripremi s ključem iz TLS-a. Tek tada
B odgovori svojim `pozdravom` s istom sesijom. Kad nešto od toga ne valja,
veza se zatvara kodom `0x0103`. Kontrolni tok je samo jedan: kasniji tok s
bajtom `0x00` zatvara se kodom `0x0101`. Na `zatvaram` druga strana
zatvara vezu istim kodom.

Certifikat B-a (poslužitelja) ne nosi vjerodajnice. Certifikat A-a ih nosi
kao na portu, ali ih B ne čita. Članstvo druge strane obje strane uzimaju
iz potpisanog poziva ili odziva i provjeravaju na početku svakog toka
razgovora.

### 8.5 Redoslijed putova

Pozivatelj proba putove ovim redom i staje na prvoj vezi koja se
uspostavi:

1. adrese u lokalnoj mreži, usporedno: svaka iduća kreće 250 ms kasnije,
   3 s po adresi;
2. živa WEB sync sesija, ako odgovori na ping;
3. sve ostalo zajedno: javne adrese, privatna VPN mreža i tunel, 20 s po
   adresi.

Cijelo spajanje ima rok 45 s. Jednim putem zove se najviše 8 adresa, jer
zapis o adresama računala može pisati bilo koji član.

WEB sync se priprema u pozadini kad lokalna mreža ne odgovori i nema žive
WEB sync sesije s tim računalom. Ovo računalo mora imati uključen WEB sync
i oznaku `web/1`. Drugo računalo mora javiti `web/1` u zadnjem razgovoru,
ili s njim još nije bilo izravnog razgovora. Kad drugo računalo nema javnu adresu u
zapisu, priprema kreće zajedno s korakom 3, pa i kad korak 3 uspije. Kad
je ima, priprema kreće ako korak 3 nije uspio preko te javne adrese, na
primjer kad je uspio preko privatne VPN mreže. Prema računalu s tunelom u
zapisu priprema ne kreće. Ne kreće ni dok je par u pauzi nakon neuspjelih
priprema. Razmjena ne čeka na pripremu.

## 9. Omotnica poruke razgovora

Razgovor je niz JSON objekata, jedan po retku. Svaki je omotnica:

| Polje | Tip | Značenje |
|---|---|---|
| `kind` | tekst | vrsta poruke |
| `reason` | tekst, izostaje kad je prazan | razlog odbijanja, za čovjeka |
| `kod` | cijeli broj, izostaje kad je 0 | kod odbijanja (odjeljak 13) |
| `deviceId` | tekst, izostaje kad je prazan | ime pošiljatelja |
| `payload` | JSON, izostaje kad je prazan | sadržaj poruke |

`deviceId` je obavijest. Identitet je ključ dokazan u TLS-u.

**Nepoznata polja se zanemaruju.** Na tome stoji spojivost starijih i
novijih izdanja. Jedino `payload` verzije putuje dalje i kad ga primatelj
ne razumije, i to u obliku opisanom niže.

**Znakovi `<`, `>` i `&` u tekstu pišu se kao `\u003c`, `\u003e` i
`\u0026`,** kako JSON piše Go. To vrijedi za omotnicu, za kanonske
bajtove potpisa (odjeljak 7) i za sadržaj verzije: računalo koje verziju
šalje ili prosljeđuje zapiše `payload` u tom obliku i kad ga je autor
zadao drukčije. Isto vrijedi za znakove U+2028 i U+2029, koji se pišu kao
`\u2028` i `\u2029`.

Sadržaj verzije računalo pri slanju i prosljeđivanju i zbije: između
dijelova JSON-a izbaci razmake, tabulatore i nove retke. Ostalo ostaje
bajt po bajt: postojeći bijegovi, zapis brojeva, redoslijed ključeva i
ponovljeni ključevi. Izvedba zato sadržaj verzije od početka piše tako,
zbijeno i s bijegom za te znakove, inače isti zapis na dva računala nema
iste bajtove.

Rok je 60 s za slanje i 120 s za primanje. Teče samo dok podaci stoje:
svaki poslani ili primljeni komad pokreće ga iznova, pa velika poruka
sporom vezom smije putovati i dulje. Cijeli razgovor traje najviše 1 h.

Rok svako računalo mjeri samo i ne javlja ga drugom. Izvedbe do prosinca
2026. mjerile su cijelu poruku, 60 s slanje i 120 s primanje. Poruka koja
putuje dulje zato prolazi tek kad rok ovako mjere obje strane. Kad ga
ovako mjeri samo pošiljatelj, starijem primatelju prolazi poruka do 120 s.

Rok primanja teče i dok zadnji bajtovi vlastite poruke još izlaze iz
međuspremnika operacijskog sustava. Na vrlo sporoj vezi zato dio od 120 s
otpadne na vlastito slanje.

Najveća primljena poruka ovisi o vrsti koju razgovor čeka:

| Vrsta | Najviše |
|---|---|
| `frontier`, `granica-odbijenih`, `rupe` | 8 MiB |
| `delta` | 64 MiB |
| `zelje` | 1 MiB |
| `sadrzaj` | 128 MiB; 64 KiB kad razgovor ništa nije tražio |
| `done` | 64 KiB |

Veća poruka prekida razgovor.

Primatelj broji i elemente. Nijedan popis ni mapa u sadržaju poruke, do
dubine 3, ne smije imati više elemenata od ovoga: `sadrzaj` 200; `delta`
koliko najkraćih ispravnih verzija (199 bajtova) stane u 64 MiB, dakle
337 230; ostale vrste jedan element na 32 bajta granice iz tablice (npr.
262 144 u `frontier`). Vanjski objekt sadržaja poruke je dubina 1. Dublje
se ne broji, jer je tamo sadržaj zapisa. U mapi su ime i vrijednost jedan
element. Za poruku s previše elemenata primatelj pošalje odbijenicu s
kodom `0x0108` i prekine razgovor. Iznimka su `zelje`: one se tada uzmu
kao prazne i razgovor ide dalje. Poruka veća od granice u bajtovima nema
odbijenicu: veza se samo prekida.

Odbijenica je poruka vrste `odbijeno` s razlogom (odjeljak 13). Smije
stići umjesto bilo koje poruke. Primatelj je prepoznaje po nepraznom
`reason` u poruci koju nije čekao.

## 10. Razgovor

U svakom koraku pozivatelj prvi šalje, a pozvani prvo prima.

```text
pozivatelj                              pozvani
frontier            ─────────────▶
                    ◀───────────── frontier
granica-odbijenih   ─────────────▶      samo uz oznaku granica-odbijenih/1 na obje strane
                    ◀───────────── granica-odbijenih
rupe                ─────────────▶      samo uz oznaku rupe/1 na obje strane
                    ◀───────────── rupe
delta               ─────────────▶
                    ◀───────────── delta
        (obje strane upišu primljeno)
zelje               ─────────────▶
                    ◀───────────── zelje
sadrzaj             ─────────────▶
                    ◀───────────── sadrzaj
done                ─────────────▶
                    ◀───────────── done
```

1. **Granice.** Svaka strana kaže dokle zna, što želi i što razumije.
2. **Granica odbijenih.** Svaka strana kaže dokle je odbila ono što joj je
   druga strana ranije poslala (odjeljak 14.2).
3. **Rupe.** Svaka strana kaže koje raspone verzija traži (odjeljak 14.3).
4. **Delte.** Obje strane slože deltu prije nego što stigne tuđa. Za svaki
   svoj ključ granice pošiljatelj šalje neprekinut niz verzija iznad tuđe
   granice, najviše 5000 po ključu, samo u kanalima koje druga strana
   želi. Poruka delte ima najviše 32 MiB; kad je veća, reže se s kraja i
   nosi `skraceno`. Prva verzija ide uvijek.
5. **Upis.** Bez poruke. Primatelj odbaci neispravne verzije (odjeljak 11),
   zatim ono što ne želi, i ostalo upiše. Ista verzija primljena dvaput
   upiše se jednom. Verziju veću od najveće dopuštene (odjeljak 18)
   primatelj odbije i zapamti kao odbijenu, a pošiljatelj je ne šalje.
6. **Želje.** Svaka strana pošalje otiske sadržaja koje traži.
7. **Sadržaj.** Svaka strana pošalje od traženoga ono što ima i što druga
   strana smije dobiti. Primatelj upisuje samo ono što je u ovom razgovoru
   sam tražio i čemu otisak odgovara bajtovima.
8. **Kraj.** `done` u oba smjera.

Kad umjesto `zelje` stigne `done`, primatelj odgovori svojim `done` i
razgovor je uspješno gotov. Tako završava izvedba bez sadržaja i
pozivatelj koji nije stigao upisati primljeno. Tko je poslao `done`
umjesto `zelje`, pročita taj odgovor prije nego što zatvori vezu.
Razgovor je uspješan i kad odgovor ne stigne.

Poruka koja nije ona koju razgovor čeka je greška razgovora.

Razgovor s istim računalom ponavlja se odmah dok je delta puna ili
skraćena. Na početku svakog razgovora uspoređuje se stanje obiju strana:
granice, granice odbijenih i tražene rupe. Od traženih rupa svaka strana
uspoređuje sve svoje, a ne samo one u poruci `rupe`. Tuđe uspoređuje samo
kad ih je u poruci manje od 4096, jer puna poruka svaki put može nositi
druge ključeve (odjeljak 14.3). Kad tri razgovora zaredom krenu iz istog
stanja, krug staje nakon trećeg. Dva nisu dovoljna: poruka je mogla nositi
samo verzije koje čekaju, a sljedeća kreće iza njih (odjeljak 14.1).

## 11. Poruke i polja

### `frontier`

| Polje | Tip | Značenje |
|---|---|---|
| `frontier` | mapa ključ granice → oznaka verzije | dokle pošiljatelj zna |
| `wants` | `{all, rules}` | što pošiljatelj želi; bez polja znači sve |
| `program` | tekst | izdanje aplikacije |
| `gradnja` | tekst | puna oznaka gradnje |
| `sat` | cijeli broj | sat pošiljatelja u trenutku slanja, u Unix milisekundama; samo za prikaz |
| `mogucnosti` | popis teksta | oznake `ime/N` (odjeljak 12) |
| `vrste` | mapa tekst → cijeli broj | vrsta zapisa → najviša shema koju pošiljatelj razumije |
| `cekaNadogradnju` | cijeli broj | koliko zapisa kod pošiljatelja čeka noviju aplikaciju |
| `uloge` | popis teksta | oznake koje aplikacija javlja o računalu; samo za prikaz |
| `karta` | `{otisak, slozena, dijelova, svih}` | što aplikacija javlja o karti koju računalo drži bez mreže; samo za prikaz |

Sva polja osim `frontier` izostaju kad su prazna. Tipovi polja
`mogucnosti`, `vrste` i `cekaNadogradnju` ne smiju se nikad promijeniti:
drugi tip srušio bi čitanje cijele poruke kod starijeg izdanja.

`sat` služi samo tome da oba računala mogu upozoriti na razliku satova.
Kad se satovi slažu, a verzije drugog računala i dalje stižu s vremenom iz
budućnosti, vjerojatno mu je sat ispravljen, a program nije ponovno
pokrenut, pa upozorenje kaže to.
Vrijednost je od 1 do 253402300799999 (kraj godine 9999). Svaka druga,
i ona drugog tipa, vrijedi kao da polja nema i ne prekida razgovor. O tom
polju ne smije ovisiti što se prima, šalje ili odbija ni kojim redom.

### `granica-odbijenih`

| Polje | Tip | Značenje |
|---|---|---|
| `granica` | mapa ključ granice → oznaka verzije | najveća verzija koju je pošiljatelj poruke odbio od primatelja |

Šalje se i prazna.

### `rupe`

| Polje | Tip | Značenje |
|---|---|---|
| `trazim` | mapa ključ granice → `{od, do}` | raspon oznaka (od, do] koji pošiljatelj traži |

Prazan `od` znači od početka niza. `~` kao `do` znači bez kraja. Šalje se
i prazna. Najviše 4096 ključeva; ključ do 256 znakova, oznaka do 64.

### `delta`

| Polje | Tip | Značenje |
|---|---|---|
| `versions` | popis verzija | verzije za primatelja |
| `skraceno` | bool, izostaje kad je `false` | delta je skraćena, ima još |
| `tailscale` | popis teksta, izostaje kad je prazan | adrese pošiljatelja u privatnoj VPN mreži, s portom; samo kad razgovor ide tom mrežom |
| `rupe` | mapa ključ → raspon | dio poslanoga za koji pošiljatelj ne jamči da ga ima cijelog; samo uz `rupe/1` |
| `popuna` | mapa ključ → raspon | dio tražene rupe koji je pošiljatelj pokrio; samo uz `rupe/1` |

### `zelje` i `sadrzaj`

| Poruka | Polje | Tip | Značenje |
|---|---|---|---|
| `zelje` | `otisci` | popis teksta | otisci sadržaja koje pošiljatelj traži |
| `sadrzaj` | `stavke` | popis `{otisak, vrsta, kanal, bajtova, podaci}` | sadržaj; `podaci` su base64, `kanal` izostaje kad je prazan |

Prazan popis ili mapa može stići kao `null`. goCOP prazne `versions`,
`otisci` i `stavke` obično šalje kao `null`. Isto može stići u mapama
`frontier`, `granica` i `trazim`. Primatelj `null` čita kao prazan popis
ili praznu mapu, a `[]` i `{}` jednako.

### `done`

| Polje | Tip | Značenje |
|---|---|---|
| `applied` | cijeli broj | koliko je pošiljatelj upisao; samo obavijest |

### `odbijeno`

Bez `payload`. `reason` i `kod` su u omotnici.

### Verzija

| Polje | Tip | Značenje |
|---|---|---|
| `version_id` | tekst | oznaka verzije, UUIDv7 |
| `entity` | tekst | vrsta zapisa |
| `entity_id` | tekst | oznaka zapisa; ne mijenja se (niže, „Oznaka zapisa”) |
| `node_id` | tekst | autor |
| `supersedes` | tekst | verzija koju je ova zamijenila: zadnja prije nje, ili ona koju izabere pravilo aplikacije |
| `archived` | bool | zapis je uklonjen |
| `payload` | JSON | cijeli zapis kako ga vidi aplikacija |
| `created_at` | vrijeme, RFC 3339 | sat autora; samo obavijest, ne za poredak |
| `schema_version` | cijeli broj | shema zapisa |
| `channel` | tekst, izostaje kad je prazan | kanal |
| `potpis` | tekst, izostaje kad je prazan | potpis autora, base64; samo uz `potpis-verzije/1` |
| `kljuc_autora` | tekst, izostaje kad je prazan | javni ključ kojim je autor potpisao, base64; samo uz `potpis-verzije/1` |

Primatelj ne prima verziju:

- bez `version_id`, `entity` ili `entity_id`;
- čija oznaka nije UUIDv7 u kanonskom obliku: 36 znakova, mala slova,
  crtice na mjestu, inačica 7 i varijanta RFC 9562 (prvi znak četvrte
  skupine je 8, 9, a ili b);
- sa znakom `|` u `node_id` ili `channel`;
- kojoj je `created_at`, preračunat u UTC, izvan godina od 1. do 9999., osim
  kad se on popravlja (niže, „Popravak vremena nastanka”);
- čije je vrijeme u oznaci više od 5 minuta ispred sata primatelja;
- kojoj je vrijeme u sadržaju više od 5 minuta ispred vremena u oznaci, kad
  je vrsti zapisa zadano takvo vrijeme (niže, „Vrijeme u zapisu”);
- koja nosi ime primatelja kao autora, a vrijeme joj je ispred njegova
  sata.

Neispravna verzija se preskoči, a razgovor ide dalje. Pošiljatelj istim
pravilima ne šalje ono što primatelj ne bi primio.

Verzija kojoj ne valja samo `created_at` ili vrijeme u sadržaju ima oznaku
na koju se primatelj može osloniti. Zato je odbija kao i verziju s krivim
potpisom: ide u granicu odbijenih (odjeljak 14.2) i u ono što je računalo
samo odbilo (odjeljak 14.3), i kad je u kanalu koji računalo ne prati.

Knjiga može imati verziju s neispravnim `created_at` od prije ove provjere.
Računalo se prema njoj ponaša kao da ju je odbilo: ne šalje je, ne broji je
u granicu knjige i ne uzima je kao zadnju verziju zapisa, a za nju ne jamči.
Redak ne briše i ne mijenja mu vrijeme, jer ga potpis autora pokriva; iznimka
su vrste koje aplikacija zada (niže, „Popravak vremena nastanka”).
Opoziv, članstvo i ovlast iz takvog retka i dalje vrijede na tom računalu po
svojem potpisu. Opoziv ili članstvo koji stignu ponovno računalo tada upiše
kao svoju verziju (odjeljak 7), da idu dalje.

Verzija je zatvorena: polje koje starije izdanje ne poznaje ono odbaci i
verziju dalje šalje bez njega. Novi podatak o zapisu zato ide u `payload`.
Iznimka su polja potpisa autora, opisana niže.

### Vrijeme u zapisu

Neki zapisi u sadržaju nose svoje vrijeme, a o njemu ovisi poredak: od više
odluka o istoj stvari vrijedi ona s najkasnijim vremenom. Isti sadržaj
svako računalo može staviti u svoju verziju s ispravnom oznakom, pa
provjera oznake nije dovoljna.

Zato aplikacija kaže koja vrsta zapisa nosi vrijeme i kako se ono čita.
Verzija takve vrste ne vrijedi kad je to vrijeme više od 5 minuta ispred
vremena u njezinoj vlastitoj oznaci. Točno 5 minuta još vrijedi. Pravilo
vrijedi i za verziju koja briše zapis.

- Uspoređuju se dva vremena iz same verzije, a ne sat primatelja. Ishod je
  zato isti na svakom računalu i ne mijenja se kad to vrijeme dođe.
- Vrijeme se uspoređuje kao trenutak, bez obzira na vremensku zonu u kojoj
  je zapisano, i s dijelovima sekunde koje nosi.
- Verzija bez tog vremena, ili s vremenom koje aplikacija ne zna pročitati,
  po ovom pravilu prolazi. Što s njom, odlučuje aplikacija.
- Čitanje smije ovisiti samo o verziji, ne o satu ni o bazi.
- Svako izdanje aplikacije koje vrstu poznaje mora joj zadati isto vrijeme.
  Inače dva računala ne odluče isto.

Računalo ni samo ne upiše takvu verziju. Kad mu sat za vremenom u sadržaju
kasni više od 5 minuta, upis ne uspije.

Takva verzija može biti u knjizi od prije pravila. Računalo je ne šalje, ali
je ne briše samo. Granicu knjige i dalje pomiče, kao i druge verzije koje se
zbog sadržaja ne šalju (odjeljak 14.1). Čišćenje povijesti uz nju ostavi i
zadnju verziju zapisa koju bi druga računala primila.

Računalo koje pravilo nema takvu verziju primi i šalje dalje. Tko pravilo
ima, preskoči samo nju, a ostalo iz iste poruke upiše. Razgovor se zbog
pravila ne mijenja, pa oznaka mogućnosti ne treba. Uz
`granica-odbijenih/1` druga strana sazna da je verzija odbijena i ne šalje
je ponovno.

Vektori su u `vektori-vremena-zapisa.json`.

### Popravak vremena nastanka

Verzija kojoj je `created_at` izvan godina od 1. do 9999. ne prima se, pa
zapis ostane kakav je bio prije nje. Kad je ona brisanje ili oduzimanje
prava, vrati se ono što je autor maknuo. Aplikacija zato smije zadati vrste
zapisa kojima se to vrijeme popravlja. Bez toga se svaka takva verzija
odbija.

Popravak zamijeni `created_at` vremenom iz oznake verzije i ukloni `potpis`
i `kljuc_autora`. Sve ostalo ostaje isto, i nova verzija ne nastaje. Verzija
iz čije se oznake vrijeme ne da uzeti ne popravlja se.

- Novo vrijeme ovisi samo o oznaci, ne o satu. Verzija je zato ista na
  svakom računalu i svakim putem: razmjenom, arhivom i paketom, i kad stigne
  drugi put.
- Popravlja se i redak koji je u knjizi od prije. Redak se inače
  ne mijenja, osim što mu se dopiše potpis koji nedostaje. Ovdje se mijenja
  jer bi računalo koje ga već ima inače imalo drukčiju verziju od onoga koje
  je tek primi. Radi se pri pokretanju, prije čitanja knjige.
- Potpis autora pokriva staro vrijeme, pa nad popravljenom verzijom ne
  vrijedi. Potpis se najprije provjeri nad verzijom kakva je stigla: s krivim
  se odbija. Popravljena je zatim verzija bez potpisa i mora proći kao svaka
  takva. Kad se od autora koji potpisuje ta vrsta bez potpisa ne prima, ona
  čeka.
- Autor svoju verziju u knjizi popravi i ponovno potpiše. Taj potpis vrijedi i
  nad verzijom popravljenom drugdje, pa se ondje samo dopiše, a verzija koja
  čeka tada uđe. Dok je autor ne popravi, ima je samo računalo koje ju je
  držalo od prije ili dobilo putem na kojem se potpis ne traži.
- Svako izdanje aplikacije koje vrstu poznaje mora je zadati, i za primanje i
  za knjigu. Kad je doda poslije, računalo mora ponovno tražiti ono što je
  dotad samo odbilo (odjeljak 14.3).

Računalo koje vrstu nema zadanu izvornu verziju odbije, a popravljenu primi
kao svaku drugu. Razgovor se ne mijenja, pa oznaka mogućnosti ne treba.
Izvedba u Rustu popravka još nema.

### Oznaka zapisa

`entity_id` se daje jednom, kad zapis nastane, i više se ne mijenja ni na
jednom računalu. Kad zapis ima prirodni ključ, na primjer šifru, oznaka se
izvodi iz tog ključa u trenutku nastanka. Dva računala koja svako za sebe
otvore istu stvar tako dobiju istu oznaku, a ne dva zapisa koja se sudare
na istoj šifri. Kad se ključ poslije promijeni, oznaka ostaje ista.

Verzija se nikad ne prepisuje, ni na računalu koje ju je napisalo, osim
vremena nastanka kad se popravlja (gore).
Promijenjena oznaka u knjizi jednog računala ne stiže na ostala, a potpis
autora takvu izmjenu ionako ne dopušta. Zapis bi tada na dva računala
imao dvije oznake.

goCOP od toga zasad odstupa. Pri pokretanju neke letve i veze prebacuje
na stalnu oznaku. Za letve pritom u knjizi prepiše sve nepotpisane
verzije koje nose staru oznaku, i svoje i tuđe. Veze prebacuje samo na
površini. Pri pokretanju prepisuje nepotpisane verzije i na druge načine:
starima dodaje kanal i mijenja im sadržaj, a bajtove PDF-a u sadržaju
zamijeni otiskom. To zadnje radi i na potpisanoj verziji, kojoj tada skine
potpis. Ono što je već otišlo drugim računalima kod njih ostaje kakvo
jest. To odstupanje uklanja se zasebnim zadatkom.

> **Record identifier.** `entity_id` is created once, together with the
> record, and never changes on any computer. When a record has a natural
> key, such as a code, the identifier is derived from that key when the
> record is created. Two computers that create the same thing on their own
> then get the same identifier instead of two records that clash on the
> same code. If the key changes later, the identifier stays the same.
>
> A version is never rewritten, not even on the computer that wrote it. A
> changed identifier in one computer's ledger does not reach the others,
> and the author's signature does not allow it anyway. The record would
> then have two identifiers on two computers.
>
> goCOP does not follow this yet. At startup it moves some gauges and
> links to a stable identifier. For gauges it rewrites every unsigned
> version in the ledger that carries the old identifier, its own and
> other computers' alike. Links are moved only on the surface. At startup
> it also rewrites unsigned versions in other ways: it adds a channel to
> old ones and changes their content, and it replaces PDF bytes in the
> content with a fingerprint. It does the last one to signed versions as
> well, and removes their signature. Anything already sent to other
> computers stays as it is there. A separate task removes this exception.

### Potpis autora

Računalo ključem računala (odjeljak 4) potpisuje svaku svoju novu
verziju. Potpis kaže da je verziju potpisao baš taj ključ i da joj usput
nitko nije promijenio nijedan potpisani podatak. Smije li taj ključ
pisati pod imenom iz `node_id`, odlučuje primatelj.

Potpis je Ed25519 nad oznakom `<protokol>-verzija-v1|`, iza koje odmah
ide kanonski JSON verzije. Potpis se piše kao standardni base64. Kanonski
JSON piše se kao u odjeljku 7: zbijen i s poljima točno ovim redom. U
svim tekstnim poljima znakovi `<`, `>`, `&`, U+2028 i U+2029 pišu se kao
bijeg, kao u odjeljku 9.

```json
{"version_id":"…","entity":"…","entity_id":"…","node_id":"…","supersedes":"…","archived":false,"channel":"","schema_version":1,"created_at":1760000000,"kljuc_autora":"…","sadrzaj":"…"}
```

- Sva polja su uvijek tu. Prazan kanal i prazan `supersedes` pišu se kao
  `""`.
- `created_at` su cijele sekunde Unix vremena iz polja `created_at`
  verzije. Vrijeme se zaokružuje nadolje na cijelu sekundu, jer dio ispod
  sekunde ne preživi svaki put. Prije 1970. to nije isto što i rezanje
  dijela sekunde: `1969-12-31T23:59:59.5Z` daje -1, a ne 0. Verzija bez
  `created_at` potpisuje se s -62135596800, nultim vremenom u Gou.
- `kljuc_autora` je tekst ključa autora točno kakav putuje uz verziju,
  znak po znak. Pisac ga piše kanonskim tekstom iz odjeljka 4. O drugom
  zapisu istog ključa vidi niže.
- `sadrzaj` je SHA-256 bajtova polja `payload` u obliku u kojem ide
  žicom, kao 64 mala heksadecimalna znaka. To nije otisak sadržaja iz
  odjeljka 16. Oblik sa žice nastaje ovako: između dijelova JSON-a
  izbace se sve JSON bjeline, dakle razmak, tabulator, CR i LF. Znakovi
  `<`, `>`, `&`, U+2028 i U+2029 u tekstu pišu se kao u odjeljku 9. Sve ostalo ostaje bajt po bajt:
  postojeći bijegovi, zapis brojeva (`1.0`, `1e2`), redoslijed ključeva i
  ponovljeni ključevi. Sadržaj se zato ne smije pročitati u strukturu pa
  ponovno zapisati. Isti zapis tako daje isti otisak i kad ga je računalo
  spremilo s razmacima. Sadržaj koji nije jedna JSON vrijednost ne da se
  potpisati.
- Polje `payload` je obavezno. Sadržaj `null` smije se poslati samo
  izričito, kao `"payload":null`. Verziju bez polja `payload` Go pri
  prvom primanju potpis provjerava kao da je `payload` `null`, ali je
  sprema s praznim sadržajem i više je ne šalje dalje. Druga izvedba je
  zato ne smije pisati.

Go polje `potpis` čita blago: preskače znakove CR i LF bilo gdje u
tekstu, i na kraju i unutar dopune `=`, i ne gleda bitove zadnjeg znaka
koji ne nose podatak. Isti potpis zato može stići zapisan na više
načina, i Go svaki takav prima, sprema i šalje dalje kakav je stigao.
Izvedba koja potpis čita strože takav bi proglasila krivim, pa ga mora
čitati jednako blago.

`kljuc_autora` se čita jednako blago kao `potpis`. U potpisane bajtove
ulazi kakav je napisan, pa potpis vrijedi samo nad tim tekstom. S
`deviceKey` članstva uspoređuje se znak po znak, a članstvo vrijedi samo
s kanonskim tekstom ključa (odjeljak 4). Verzija čiji ključ nije pisan
kanonskim tekstom zato može imati ispravan potpis, ali ključ nikad nije
vezan i ona čeka.

Sam potpis provjerava se kao svaki potpis Ed25519 u protokolu (odjeljak
4).

Promjena bilo kojeg od ovih podataka kvari potpis. Ime protokola u oznaci
znači da potpis iz mreže s drugim imenom protokola ovdje ne vrijedi.

Potpis pokriva sadržaj, pa ne može stajati u njemu. Zato su `potpis` i
`kljuc_autora` polja verzije, a ne dio `payload`. U razgovoru idu samo uz
oznaku mogućnosti (odjeljak 19, pravilo 7), a u paketu kao neobavezna
polja (odjeljak 17).

Ispitni vektori potpisa verzije su `potpisVerzije` u `vektori-zice.json`
i `deltaSPotpisom` u `vektori-razgovora.json`. Što sadrže, piše u
`vektori/README.md`. Koji je ključ vezan uz ime, pokazuje
`vektori-imena.json`. Vektori ne pokrivaju potpisan redak paketa, sadržaj s
ponovljenim ključevima, članstvo u istoj delti, strože pravilo ni dopunu.

**Slanje.** `potpis` i `kljuc_autora` idu uz verziju samo kad obje strane
imaju oznaku `potpis-verzije/1`. Računalu bez oznake pošiljatelj šalje
verziju bez ta dva polja, pa ono dobije deltu bajt po bajt kakvu je
dobivalo i prije. Računalo s oznakom primljeni potpis provjeri, spremi uz
verziju i šalje ga dalje računalima s oznakom. Računalo bez oznake polja
ne poznaje i verziju šalje dalje bez njih. Verzija bez potpisa zato nije
nužno krivotvorina: možda je nastala prije potpisivanja ili je prošla
kroz takvo računalo.

**Primanje.** Potpis se gleda odmah iza pravila iz popisa iznad, i kad
pošiljatelj nema oznaku. To je prije želja, prihvata aplikacije i
najveće verzije (odjeljak 10, korak 5).

- Polje s praznim tekstom ili `null` vrijedi kao da ga nema.
- Verzija koja nosi `potpis` ili `kljuc_autora` prolazi samo kad potpis
  vrijedi pod ključem iz `kljuc_autora`. Kriv potpis, ili samo jedno od
  dvaju polja, ne vrijedi nikad. Takva verzija se preskoči. U razgovoru
  ide u granicu odbijenih (odjeljak 14.2) i u ono što je računalo samo
  odbilo (odjeljak 14.3), i kad je u kanalu koji računalo ne prati.
  Pošiljatelj je zato uz oznaku `granica-odbijenih/1` ne šalje ponovno.
- Ispravan potpis vrijedi tek kad je taj ključ vezan uz ime iz
  `node_id`. Ključ je vezan kad pod tim imenom postoji članstvo čiji je
  `deviceKey` znak po znak jednak `kljuc_autora` i koje vrijedi kao u
  trenutku svog `issuedAt`: vrijede potpis i mreža, a kad ga je izdao
  ovlašteni primatelj, i njegova ovlast u tom trenutku i rok koji nije
  dulji od ovlasti. Istek se gleda samo u trenutku `issuedAt`: članstvo
  kojem je `expiresAt` prije `issuedAt` u tom je trenutku već isteklo i ne
  veže ključ. Pod imenom primatelja vrijedi i njegov vlastiti ključ.
- Ključ kojem je takvo članstvo pod tim imenom izdao ključ mreže uvijek je
  vezan. Opoziv i istek ne poništavaju verzije potpisane tim ključem.
- Ključ kojem su ga izdali samo ovlašteni primatelji vezan je dok ključ
  mreže pod tim imenom nije potvrdio drugi ključ. Kad jest, vezan je samo
  kad ime po pravilu iz odjeljka 7 pripada njemu ili ga je imao u drugo
  vrijeme. Ime je imao u drugo vrijeme kad jedno njegovo članstvo, kojem
  `issuedAt` nije poslije sata primatelja, prema svakom članstvu potvrđenih
  ključeva ispunjava jedno od ovoga:
  - izdano je kad je ono već prestalo: nakon isteka s pričuvom od 30 dana
    ili nakon ranijeg opoziva ključem mreže;
  - ključ mreže opozvao ga je prije nego što je ono izdano, ili u istom
    trenutku.

  Potvrđeni su ključevi kojima je ključ mreže izdao članstvo pod tim
  imenom, a broje se i njihova članstva od ovlaštenih primatelja. Trenutak
  opoziva ovdje je `opozvanoAt`.
- Članstvo putuje kao verzija vrste zapisa koju zadaje aplikacija
  (odjeljak 3), a `payload` takve verzije je zapis članstva iz odjeljka
  7. Računaju se članstva koja primatelj već zna i članstva iz živih
  (neobrisanih) verzija iste delte ili istog paketa. Primatelj potpise
  provjeri dvaput: prvi put nad svim primljenim verzijama, drugi put nad
  verzijama koje su prošle prvu provjeru i koje želi upisati. Članstvo
  koje primatelj ne prihvati, koje je u kanalu koji ne prati ili čija
  verzija ne prođe prvu provjeru ne ide u drugu provjeru, pa tu ne veže
  ključ. Verzija čiji ključ tada nije vezan čeka. Članstvo iz verzija
  koje idu u drugu provjeru veže ključ i kad njegova verzija tu i sama
  čeka, pa se ne upiše. Go paket upisuje u serijama od najviše 2000
  verzija, poredane po `version_id`, i drugu provjeru radi za svaku seriju
  zasebno. Članstvo iz bilo koje serije pritom veže ključ u svima. Kad
  upis stane između serija, ono što nije upisano ostaje iznad granice
  primatelja, pa ga donese sljedeća razmjena.
- Kad ključ još nije vezan uz ime, verzija čeka. Ne upisuje se i ne ide u
  granicu odbijenih, pa je pošiljatelj šalje ponovno sve dok je granica
  primatelja za taj ključ granice ispod nje. Zato primatelj za taj ključ
  ne javlja ni granicu odbijenih koja je na verziji koja čeka ili iznad
  nje (odjeljak 14.2). Kad članstvo u međuvremenu stigne, verzija prođe.
  Ako primatelj u istom primanju upiše noviju verziju istog ključa,
  granica prijeđe preko verzije koja čeka. Zato je primatelj zapiše kao
  rupu koju traži (odjeljak 14.3), a ne kao odbijenu.
- Verzija bez potpisa za sada se prima kao i prije. Aplikacija smije za
  svoje vrste zapisa tražiti strože. Tada verzija takve vrste bez potpisa
  čeka kad obje strane imaju `potpis-verzije/1`, a primatelj u knjizi
  prije ovog primanja ima potpisanu verziju tog autora. Potpisana verzija
  istog autora iz iste delte se ne računa. Isto vrijedi i kad je autor
  sam primatelj, osim za verziju koju već ima u knjizi pod istom oznakom
  i s istim sadržajem: ona prolazi i ništa ne mijenja.
  Takav pošiljatelj potpis ne skida. Verzija bez potpisa od njega zato je
  nastala prije potpisivanja, prošla je kroz računalo bez oznake ili ju
  je netko napisao bez ključa autora.
- Od pošiljatelja bez oznake nepotpisana verzija stroge vrste prolazi,
  jer on potpis ne prenosi. Strože pravilo zato ne štiti od člana koji
  oznaku ne javi.

**Dopuna.** Kad verzija u knjizi stoji bez potpisa, a verzija s istom
oznakom stigne potpisana i prođe provjeru, primatelj upiše potpis uz
spremljenu verziju, ako potpis vrijedi i nad njom. Potpis koji već stoji
ne zamjenjuje se. Tako potpis može stići i naknadno, na primjer paketom
(odjeljak 17), do računala do kojeg je verzija prvo došla kroz računalo
bez oznake.

Autor smije naknadno potpisati i svoje verzije napisane prije nego što je
počeo potpisivati, istim bajtovima i svojim ključem, ali samo one koje je
sam napisao, ne one koje je pod svojim imenom primio. Tada ih šalje
potpisane, a primatelj koji traži potpis za tu vrstu zapisa prima ih.
Go uz svaku primljenu verziju pamti vrijeme primanja, a uz vlastitu
upisanu bez potpisa ne upiše ga. Naknadno potpisuje samo verzije pod
svojim imenom koje to vrijeme nemaju, i to onih vrsta zapisa za koje traži
potpis. Vrijeme primanja nemaju ni verzije upisane prije nego što ga je
Go počeo pamtiti, pa se za njih ne vidi tko ih je napisao. Zato Go
naknadno ne potpisuje ništa kad pod tim imenom postoji članstvo s drugim
ključem ili se članstva ne daju pročitati.

### Sukob dviju izmjena

Kad dva računala izmijene isti zapis prije nego što se usklade, nastanu
dvije verzije istog zapisa. Obje putuju i obje ostaju u knjizi svakog
računala. Biblioteka nijednu ne odbacuje i ne spaja.

Poredak verzija je poredak oznaka. Oznaka je UUIDv7 u kanonskom obliku, pa
se dvije oznake uspoređuju kao tekst. Prvih 48 bita je vrijeme sata autora
u milisekundama. Kad je milisekunda ista, odlučuje ostatak oznake. Poredak
je zato isti na svakom računalu. `created_at` i `supersedes` u poretku ne
sudjeluju.

Kad aplikacija ne kaže drukčije, vidi se zadnja verzija zapisa po tom
poretku. Starija verzija koja stigne poslije ne vraća zapis unatrag.
Brisanje je verzija kao i svaka druga: kad je zadnje, zapisa nema, a
novija živa verzija ga vraća.

Autor novoj verziji daje oznaku po svom satu. Ako ta oznaka nije veća od
sljedećih dviju, uzima oznaku iza veće od njih:

- najveće među verzijama istog zapisa kojima je vrijeme najviše 24 sata
  ispred autorova sata;
- najveće među svojim verzijama u istom kanalu kojima je vrijeme najviše
  10 minuta ispred autorova sata.

Tako izmjena ili brisanje vrijedi i kad je prethodnu verziju napisalo
računalo kojem sat žuri, a idući zapis istog autora ne ostane ispod granice
koju druga strana već ima. Prva iza svoje oznake ima isto vrijeme i za jedan
veći broj u 12 bita iza inačice. Kad je taj broj najveći, vrijeme je
milisekundu veće, a broj je nula. Oznaka iza verzije istog zapisa ima
vrijeme dvije milisekunde veće: tako stoji i iza brisanja koje drugo
računalo ponovi milisekundu iza izvornog. Ostatak oznake je slučajan.
Pomaknuta oznaka ne pomiče sat po kojem autor provjerava primljene verzije.

Popis koji nosi sam program upiše svako novo računalo, i kad je mreža te
zapise već promijenila ili obrisala. Da ih ne vrati na zadano, takva verzija
ne dobiva oznaku po satu, nego iz davnine. Aplikacija zada dan raniji od
svega što je u njoj ikad upisano, isti u svim svojim izdanjima. Vrijeme u
oznaci je onoliko prije tog dana koliko je upis poslije njega. Zato je
zadani zapis ispod svake izmjene i svakog brisanja, a od dva zadana vrijedi
onaj koji je upisan prije. Računalo ih upiše dok od njega još ništa nije
otišlo: poslije bi bili ispod njegove granice i druga ih računala ne bi
tražila. Zapis koji knjiga već ima ne upisuje se kao zadani.

Pobjeđuje, dakle, izmjena čiji sat kaže da je kasnija, a ne ona koja je
stvarno nastala kasnije:

- Sat koji žuri do 5 minuta pobjeđuje izmjene koje su u tom razmaku
  stvarno nastale poslije, ako njihov autor tu verziju još nije imao.
- Verziju s vremenom više od 5 minuta ispred svog sata primatelj ne
  upisuje i ne pamti kao odbijenu. Granica mu se ne pomakne. Pošiljatelj
  takvu verziju po svom satu ne šalje i za nju ne jamči dok joj vrijeme
  ne dođe. Šalje je ranije samo pošiljatelj kojem i sat žuri, a primatelj
  je tada opet preskoči. Kad joj vrijeme dođe, upiše se i pobijedi sve što
  je u međuvremenu napisano s manjim vremenom.
- Izmjena koja izgubi ne vidi se. Ostaje u knjizi i putuje dalje, dok je
  čišćenje povijesti ne makne. Iznimka je izmjena koja je u poretku ispod
  verzije koju je zamijenila, jer je onoj sat žurio. Nju čišćenje ne miče
  dok na tom računalu nije označena pregledanom, dok zapis nije ponovno
  izmijenjen ili dok ta druga verzija ne ode iz knjige. Biblioteka daje
  popis takvih izmjena, a aplikacija ih pokazuje čovjeku. Izmjenu koja nosi
  isto što i verzija koja se vidi aplikacija smije označiti sama.
- Verzija nosi cijeli zapis. Dvije izmjene različitih polja istog zapisa
  se ne spajaju: vidi se jedna.
- Potpis autora poredak ne mijenja. Kaže samo tko je verziju napisao, pa
  posrednik potpisanu verziju ne može pomaknuti naprijed ni napisati je
  pod tuđim imenom. Za nepotpisanu verziju to ne vrijedi. Autor i dalje
  svojim satom stavlja svoju izmjenu ispred tuđe.
- Potpis autora ne dokazuje ni da je autor znao za ranije odluke o zapisu:
  možda do njega još nisu stigle. Zato kasnija potpisana verzija ne znači
  da je autor raniju odluku vidio i promijenio. Tko odluku mora sačuvati,
  upiše svoju verziju u kojoj ona piše. Ne potvrđuje svojim potpisom
  zadnju tuđu verziju, jer u njoj te odluke možda nema.

Pravilo ne provodi knjiga. Knjiga drži i šalje sve verzije, a površinu
slaže aplikacija iz verzija koje joj biblioteka preda nakon upisa. Zato
aplikacija smije za neke vrste zapisa imati svoje pravilo, npr.:

- složiti zapis iz cijele povijesti, tako da ostanu bilješke iz obje
  izmjene;
- pokazati zadnju verziju s nekim svojstvom, npr. ovjerenu, a ne zadnju
  po poretku;
- dati prednost brisanju nadređenog zapisa, pa se podređeni zapis ne vidi
  dok se nadređeni ne vrati;
- pokazati obje izmjene kao dva zapisa;
- zadržati verziju u knjizi bez prikaza dok je ne potvrdi netko tko na to
  ima pravo.

Svako takvo pravilo mora iz istog skupa verzija dati istu površinu na
svakom računalu, bez obzira na to kojim su redom i u kojim paketima
verzije stigle. Smije gledati samo verzije u knjizi, a ne sat, redoslijed
primanja ni podatke koje drži samo jedno računalo. Isto vrijedi za
vlastitu izmjenu: aplikacija koja je stavi na površinu mimo pravila
pokazat će je na računalu autora i kad je u poretku ispod tuđe.

Kad po takvom pravilu ne vrijedi zadnja verzija, nova se nastavlja na onu
koja vrijedi. Nju upisuje u `supersedes`, iz nje prenosi polja koja program
ne poznaje i njezinu shemu gleda prije izmjene. Oznaka nove i dalje mora
doći iza svih verzija zapisa.

Pravilo ne stvara nove verzije: svako računalo napisalo bi svoju, i one
bi se opet sukobile. Aplikacija koja površinu slaže iz povijesti mora reći
koje verzije čišćenje povijesti ne smije maknuti.

Računala koja ne drže iste kanale ili ne primaju iste verzije nemaju isti
skup, pa smiju imati drukčiju površinu.

## 12. Oznake mogućnosti

Oznaka je `ime/N`. Ime su mala slova, znamenke i `-`, najviše 32 znaka.
`N` je cijeli broj od 1 naviše, bez vodećih nula.

- Nepoznata ili neispravna oznaka se zanemaruje.
- Računalo bez popisa, ili bez ijedne ispravne oznake na njemu, vrijedi
  kao da je javilo `razmjena/1`.
- Za isto ime vrijedi najviši zajednički `N`. Svaka strana zato navodi
  svaki `N` koji još govori.
- Novo neobavezno polje ne treba oznaku. Iznimka je novo polje verzije u
  razgovoru (odjeljak 19, pravilo 7). Nova vrsta poruke ili novo
  značenje smiju se koristiti samo kad obje strane imaju oznaku.
- Oznaka smije sadržavati ime protokola i zbog toga nije neispravna. Na
  žici to ne smeta: ime protokola u potpisima i sažecima uvijek stoji uz
  nastavak koji završava znakom `|`, npr. `<protokol>-<vrsta>-v1|`, a
  oznaka tako ne može izgledati.

| Oznaka | Što uključuje |
|---|---|
| `razmjena/1` | osnovni razgovor: `frontier`, `delta`, `zelje`, `sadrzaj`, `done` |
| `granica-odbijenih/1` | poruka `granica-odbijenih` iza granica |
| `rupe/1` | poruka `rupe`; polja `rupe` i `popuna` u delti |
| `web/1` | računalo prima WEB sync; javlja je samo dok mu je WEB sync uključen |
| `potpis-verzije/1` | polja `potpis` i `kljuc_autora` u verziji (odjeljak 11); računalo s oznakom primljeni potpis provjerava, sprema i šalje dalje |

Aplikacija smije prijaviti i svoje oznake uz svoje dodatne korake.

Imena `razmjena`, `granica-odbijenih`, `rupe`, `potpis-verzije`, `web` i
`sadrzaj` pripadaju protokolu. Aplikacija ih ne smije uzeti za svoje
oznake. `sadrzaj` je zasad samo rezerviran. Mogućnost oznake `ime/N` radi
samo kad je dogovoreni `N` baš taj `N`, a ne veći.

Dodatni korak nema svoju poruku. Radi samo kad je najviši zajednički `N`
za ime njegove oznake baš `N` iz te oznake. Njegovi otisci idu u `zelje`
iza otisaka iz spremišta, a njegove stavke u `sadrzaj` iza stavki iz
spremišta. Stavka koraka nosi vrstu koju je aplikacija prijavila uz
korak. Nema kanala, a `bajtova` je broj bajtova podataka. Korak dobije
samo ono što od ograde od 200 stavki i 48 MiB ostane iza spremišta. Za
njega nema iznimke za jednu veću stavku. Primljena stavka te vrste nikad
ne ide u spremište sadržaja, nego koraku, i on sam provjeri otisak i
duljinu.

Od druge strane pamti se najviše 32 oznake i 1024 vrste zapisa.

## 13. Kodovi odbijanja

Odbijenica je omotnica `{"kind":"odbijeno","reason":…,"kod":…}`. Isti broj
znači isto na svakom putu.

| Kod | Na žici | Kad |
|---|---|---|
| `0x0100` | 256 | greška bez posebnog razloga |
| `0x0101` | 257 | tok na kanalu koji računalo ne poznaje |
| `0x0102` | 258 | sva mjesta za dolazne razmjene su zauzeta |
| `0x0103` | 259 | odbijanje bez točnijeg koda |
| `0x0104` | 260 | druga strana nije član ili je opozvana |
| `0x0105` | 261 | zauzet; ne koristi se i ne daje se drugom razlogu |
| `0x0106` | 262 | pozvani nije stigao upisati primljeno; ostatak razgovora otpada |
| `0x0107` | 263 | veza je stigla putem koji je računalu isključen |
| `0x0108` | 264 | poruka razgovora ima popis ili mapu s više elemenata nego što ih ispravan pošiljatelj šalje (odjeljak 9); razgovor se prekida |

- Popis je stalan. Kod se ne mijenja i ne daje drugom razlogu.
- 0 znači da koda nema.
- Uz kod uvijek ide i razlog.

U razgovoru iz odjeljka 10 kod uvijek ide u odbijenici, na svakom putu,
pa i u toku WEB synca. WEB sync sesija kod šalje još i kao kod greške
QUIC toka ili veze. Tok s nepoznatim prvim bajtom zatvara se kodom
`0x0101`, a tok na kojem razgovor pukne zbog unutarnje greške kodom
`0x0100`. Kad se zatvara cijela sesija, kod ide prvo u poruci `zatvaram`
na kontrolnom toku, u polju `kod`, a zatim kao kod zatvaranja QUIC veze.
Nečlan dobije `0x0104` samo tako, zatvaranjem sesije. Na portu i kroz
tunel veza s nečlanom zatvara se bez poruke.

Certifikat s drugim imenom protokola nema kod: veza se zatvara bez poruke.

## 14. Granice

### 14.1 Granica knjige

Granica je, za svaki par autora i kanala, najveća oznaka verzije koju
računalo ima. U nju ulaze samo verzije s oznakom ispravnog oblika i
vremenom najviše pet minuta ispred sata, bez znaka `|` u autoru i kanalu i
s vremenom nastanka u godinama od 1. do 9999. (odjeljak 11).
Vrsta zapisa i sadržaj se ne gledaju: i verzija koja se zbog njih ne šalje
pomiče granicu.

Granica ne gleda vrstu zapisa. Zato verzija zapisa koji ovo računalo ne
razumije putuje dalje i čeka noviju aplikaciju.

Pošiljatelj za svaki ključ šalje neprekinut niz iznad granice primatelja, a
rez delte reže samo kraj niza. Granica primatelja tako ne preskače ništa.
Ključevi u delti idu redom bajtova.

Kad je delta skraćena, sljedeća za isto računalo kreće od prvog ključa
strogo iza ključa zadnje poslane verzije, pa ukrug. Kad nije, sljedeća
kreće od prvog ključa. Bez toga razmjena može zapeti: verzije koje čekaju
provjeru potpisa (odjeljak 11) ne pomiču granicu primatelja, pa bi svaki
put same popunile poruku, a ključ s članstvom koje čekaju ne bi došao na
red. Odakle kreće, pošiljatelj pamti po javnom ključu druge strane. Dovoljna
je memorija, a na žici se to ne vidi. „Kreće od prvog ključa” treba pamtiti
zasebno, a ne kao prazan niz: prazan niz je ključ autora bez imena u praznom
kanalu. Zadnja poslana verzija može biti i iz ključa pročitanog preko
neispravnih, koji ide iza ostalih redovnih. Sljedeća delta tada kreće iza
njega, a ne iza zadnjeg od ostalih.

Popuna rupa (odjeljak 14.3) ima svoj početak, po istom pravilu. Inače ide
iza redovnih ključeva. Kad je delta skraćena, a popune ima, u sljedećoj
delti popuna i redovni ključevi zamijene mjesta. Dio u kojem je rez
nastavlja iza svojeg zadnjeg poslanog ključa, a dio do kojeg rez nije pustio
zadrži svoj početak. Dio iza kojeg je poslano i nešto iz drugog dijela kreće
opet od prvog ključa. Kad je rez točno na granici dijelova, iza prvog dijela
nije poslano ništa, pa i on nastavlja iza svojeg zadnjeg ključa. Popuna u
kojoj su samo neispravne verzije računa se kao da je ima, iako ne pošalje
ništa. Tako ni članstvo koje je drugoj strani u rupi ne zapne iza verzija
koje čekaju.

To ne pomaže unutar jednog ključa. Verzije koje čekaju zaustave ono iza
sebe, dok se ne upišu, u dva slučaja: kad ih je, zajedno s neispravnima među
njima, 5000 ili više, i kad uz njih sljedeća verzija ne stane u poruku
(32 MiB). Zato članstvo mora ostati u knjizi i u ključu računala koje ga je
izdalo. Čišćenje povijesti ondje ga ne smije obrisati.

Ne pomaže ni ključu kojem je prvih 5000 verzija neispravno, pa se čita
dalje. On ide iza ostalih redovnih ključeva i ne dođe na red dok verzije
koje čekaju same pune poruku.

Pošiljatelj početak pamti prije nego što zna je li primatelj poslano upisao,
pa ono što primatelj ne upiše dođe na red tek kad se redoslijed opet okrene,
a ne stigne dok god upis pada baš tada.

Najveća verzija po ključu ostaje u knjizi i nakon čišćenja povijesti. Bez
nje bi je druga strana slala natrag svakim razgovorom.

### 14.2 Granica odbijenih

Računalo smije odbiti verziju koju ne želi držati. Tada mu se granica
knjige ne pomakne, pa bi mu je pošiljatelj slao svaki put.

Zato računalo za svakog pošiljatelja, po njegovu ključu, pamti najveću
oznaku koju je od njega odbilo. Uz oznaku `granica-odbijenih/1` to mu
javi.

Pošiljatelj tu granicu poštuje samo do onoga što je tom računalu sam
poslao, a ono mu porukom `zelje` potvrdilo da je primljeno upisalo.
Računa se samo ono poslano otkad je pošiljatelj zadnji put pokrenut,
nešto uvezao, upisao verziju koja popunjava rupu u nizu, obrisao kanal ili
na drugi način obrisao verzije iz knjige. Ključ u kojem mu otada nije
poslao ništa šalje od granice knjige. Inače bi preskočio verziju koju je
dobio poslije, a primatelj je nikad nije ni vidio ni odbio.

Granica odbijenih je samo između dva računala. Ne ide u knjigu ni
trećima. Pamti se u memoriji, najdulje 24 sata, i zaboravlja se kad se
promijeni ono što računalo želi.

Verzija koja čeka provjeru potpisa (odjeljak 11) nije ni upisana ni
odbijena. Kad takva verzija stigne iznad granice knjige s početka
razgovora, a granica odbijenih za njezin ključ, nova ili zapamćena, je na
njoj ili iznad nje, računalo granicu odbijenih za taj ključ ne javlja i
briše je iz zapisa. Inače bi pošiljatelj verziju koja čeka preskočio, a
granica knjige poslije bi prešla preko nje bez rupe. Ovako pošiljatelj
šalje opet i ono odbijeno iznad nje.

### 14.3 Rupe u nizu

Računalo koje nešto odbije drži niz s rupom. Kad taj niz proslijedi
trećem, granica trećeg prijeđe preko rupe i odbijeno do njega više ne
stigne.

Zato svako računalo, po tuđem ključu, trajno vodi dva raspona: što je
samo odbilo (za to drugima ne jamči) i što možda nema, a treba.

Uz oznaku `rupe/1`:

- svaka strana u poruci `rupe` javi što traži. Kad traži više od 4096
  ključeva, sljedeća poruka istom računalu kreće iza zadnjeg traženog
  ključa, pa ukrug. Bez toga ključevi iza prvih 4096 koje druga strana ne
  može popuniti ne bi bili zatraženi nikad. Odakle kreće, pamti se kao i za
  deltu (odjeljak 14.1), ali tek kad je primljeno upisano. Na žici se ne
  vidi. Iznimka je nakon pune ili skraćene delte. Puna je ona iz koje je
  upisano 5000 ili više verzija, a skraćena ona s poljem `skraceno`. Nakon
  takve delte sljedeća poruka opet kreće od istog početka, sve dok razgovor
  suzi ijednu traženu rupu ili donese popunu (`popuna`) ključa za koji otkad
  se kreće od tog početka još nije stigla. Nakon toga od istog početka kreće
  još jednom, jer pošiljatelj popunu stavi ispred redovnih ključeva tek u
  sljedećoj delti, a tek onda ide dalje. Tako popuna druge strane obiđe sve
  zatražene ključeve koje ona može popuniti prije nego što traženje ode s
  njih. Bez toga bi verzije koje čekaju, a rupu ne suze, mogle zauvijek
  zadržati ključ iza svojih. Istu poruku to ne znači: kad se neka rupa
  popuni, u poruku stane i ključ iza dotadašnjeg zadnjeg;
- pošiljatelj koji jamči za verzije tik iza početka tuđe rupe pošalje
  ključ od početka rupe, iza redovnih ključeva ili ispred njih (odjeljak
  14.1). Šalje samo kanal koji druga
  strana želi, najviše 5000 verzija, i samo do manjeg od tri: kraja rupe,
  granice druge strane po kojoj slaže deltu i svoje granice. U `popuna`
  javi raspon kojem je `od` točno traženi `od`, a `do` dokle je ključ
  stvarno pročitao. Primatelj popunu kojoj `od` nije traženi `od` ili joj
  je `do` iza traženog `do` zanemari;
- uz deltu javi u `rupe` dio poslanoga za koji ne jamči.

Vlastiti ključ nikad nema rupu.

Verzija koja čeka provjeru potpisa (odjeljak 11) ide među ono što
računalo traži, nikad među odbijeno. Iznad granice zapiše se samo kad isto
primanje upisuje noviju verziju istog ključa. Ispod granice zapiše se samo
kad stigne u popuni za koju druga strana jamči, a nema je u knjizi.
Traženje počinje od najveće verzije istog ključa ispod nje koju računalo
ima u knjizi ili u istom primanju upisuje, pa popuna poslije šalje
uglavnom samo nju. Dok čeka, takva verzija stiže svakom razmjenom s
računalom koje za nju jamči, a kad se traži više od 4096 ključeva, kad joj
ključ dođe na red.

Ostaju dva ograničenja. Uz 4096 ili više traženih ključeva popuna sama ne
produžuje krug razgovora koji je počeo pošiljatelj popune (odjeljak 10).
Ostatak tada stiže krugom koji počne druga strana ili sljedećim razmjenama.
Uz više od 4096 traženih ključeva, rupa koja se stalno iznova otvara i
popunjava zadrži traženje na ključevima iz iste poruke `rupe` dok je god svaka
delta puna ili skraćena. Ostali ključevi za to vrijeme nisu traženi.

Verzija koja čeka, a ne zapiše se kao tražena, skraćuje jamstvo druge
strane za svoj ključ. Jamstvo tada vrijedi samo do najveće verzije
istog ključa primljene u istom primanju ispod nje. Računalo tu verziju
nije ni upisalo ni odbilo, pa preko nje ne smije suziti ono što traži.

## 15. Kanali i želje

Kanal je tekst bez znaka `|`. Prazan kanal drže svi članovi. Što kanal
znači, zna aplikacija.

Što računalo želi, javlja u `wants` svake granice:

- `{"all": true}`: sve kanale;
- inače `rules`: pravila koja tumači aplikacija.

Računalo koje u tuđoj granici dobije pravila koja aplikacija ne zna
pročitati prekine razgovor odmah, bez odbijenice. Kad je to pozvani, svoju
granicu ni ne pošalje. Kad je to pozivatelj, obje granice su već poslane i
razgovor stane prije idućeg koraka. Računalo kojem aplikacija nije dala tumač
pravila tuđa pravila uzima kao da traže samo prazan kanal.

Filtrira se na obje strane. Pošiljatelj ne šalje kanal koji druga strana
ne želi, a primatelj ne upisuje kanal koji sam ne želi. Kanal koji
računalo ne drži inače bi mu se vraćao svakim razgovorom.

Želje su lokalne. Ne idu u knjigu, nego u svaku granicu.

Želja nije dopuštenje. Članu pošiljatelj danas šalje sve što želja traži,
pa član koji javi `{"all": true}` dobije sve kanale. Računalu s
dopuštenjem za dijeljenje (odjeljak 7, nacrt) pošiljatelj šalje samo ono
što je i u želji i u dosegu dopuštenja.

## 16. Sadržaj po otisku

Veće datoteke ne putuju u verziji. Verzija nosi otisak, a bajtovi idu
zasebno, u koraku sadržaja.

- Ime sadržaja je njegov otisak.
- Što se traži, odlučuje primatelj, ne pošiljatelj.
- Po razgovoru se traži i šalje najviše 200 stavki i 48 MiB. Jedna stavka
  veća od toga smije sama. Stavka veća od 64 MiB ne šalje se.
- Primatelj upisuje samo ono što je u tom razgovoru sam tražio, čemu
  otisak odgovara bajtovima i kojem je `bajtova` točno broj bajtova
  podataka nakon base64. Ostalo odbaci bez greške razgovora. Isti otisak
  upiše jednom. Vrstu sadržaja uzima iz vlastite želje, a od pošiljatelja
  samo kad je želja nema. Kanal uvijek uzima iz vlastite želje.

## 17. Paket za prijenos datotekom

Zapisi se mogu prenijeti i datotekom, bez mreže. Paket je ZIP s četiri
vrste stavki:

| Stavka | Sadržaj |
|---|---|
| `manifest.json` | što je u paketu, tko ga je izdao, potpis |
| `zapisi.jsonl` | verzije, jedna po retku |
| `sadrzaji.json` | popis sadržaja: otisak, vrsta, veličina, kanal, je li uključen |
| `sadrzaj/<otisak>` | bajtovi uključenog sadržaja |

Paket potpisuje ključ računala koje ga je izdalo. Uvoz odbija paket bez
potpisa, paket novije inačice, s krivim otiskom ili potpisom, starije
izdanje istog izdavača i isto izdanje s drugim otiskom. Ključ iz potpisa
mora biti ključ iz članstva računala čije je ime u `izdao`. Paket koji je
član mreže potpisao pod tuđim imenom se odbija, jer bi inače višim
izdanjem zauzeo mjesto tog računala. Računalo koje još nije u mreži uvozi
samo paket potpisan vlastitim ključem. Zapise uvoz uzima kao razmjena:
samo ono što računalo želi.

Redak u `zapisi.jsonl` nosi `potpis` i `kljuc_autora` kad ih verzija
ima, bez obzira na oznake mogućnosti. Polja su neobavezna i stariji
program ih zanemari, pa paket zbog njih nema novu inačicu. Uvoz potpis
provjerava po pravilima iz odjeljka 11. Verzija s krivim potpisom se
preskoči, a strože pravilo za verzije bez potpisa pri uvozu ne vrijedi.

Nepoznata stavka u paketu je greška. Poznate su samo `manifest.json`,
`zapisi.jsonl`, `sadrzaji.json` i `sadrzaj/<otisak>`, gdje je otisak 64
mala heks znaka. Novi dio paketa zato uvijek traži novu inačicu.

Uvoz odbija i paket:

- u kojem se ime stavke ponavlja;
- u kojem `zapisa` nije broj nepraznih redaka u `zapisi.jsonl`;
- u kojem `sadrzaja` nije broj stavki popisa ili je veći od `zapisa`;
- s retkom zapisa kraćim od 120 bajtova (prazan redak se preskoči);
- sa stavkom `sadrzaj/<otisak>` koja nije na popisu s `ukljucen` `true`;
- u kojem stavka popisa s `ukljucen` `true` nema svoj `sadrzaj/<otisak>`
  ili mu bajtovi ne daju taj otisak.

`ukljuceno` u manifestu se pri uvozu ne provjerava.

`sadrzaji.json` je JSON niz. Stavka ima polja `otisak` (64 mala heks
znaka), `vrsta`, `bajtova` (cijeli broj), `kanal` (izostaje kad je prazan)
i `ukljucen` (bool). Paket bez sadržaja ima `null`, a prima se i prazan
niz. Iza niza ne smije biti ništa. Isti otisak smije biti na popisu samo
jednom.

Na popisu smije biti samo sadržaj koji navodi neka verzija iz paketa.
Danas je to verzija vrste koja završava na `_izvornici`, s `archived`
`false`, koja u `payload` ima `otisak`. `bajtova` i `vrsta` u `payload`
smiju izostati. Bez `vrsta` vrijedi `application/pdf`. Paket s drugim
sadržajem na popisu uvoz odbija. Vrstu, veličinu i kanal za upis uvoz
uzima iz te verzije, a ne s popisa, i to samo za verzije koje računalo
prima.

### Manifest i potpis

Polja manifesta: `inacica`, `obuhvat`, `kanali`, `izdanje`, `prethodno`,
`izdao`, `nastalo`, `otisak`, `zapisa`, `sadrzaja`, `ukljuceno`, `potpis`,
`rupe`. `potpis` je `{"kljuc": …, "potpis": …}`, oba base64.

Paket bez rupa ima `inacica` 3, a paket s rupama 4. Uvoz čita pakete do
inačice 4, a noviji odbija. `rupe` je mapa ključ granice →
`{"od": …, "do": …}`: raspon oznaka (od, do] tog ključa za koji izdavač
ne jamči da ga ima cijelog, istog oblika kao `rupe` u delti (odjeljak
11). Prazan `od` znači od početka niza. Bez rupa polje izostaje.

Potpisuje se tekst, jedan redak po podatku: ime, tabulator, vrijednost,
novi red. Redom:

```text
inacica     <broj>
obuhvat     <tekst obuhvata>
kanali      <kanali poredani po bajtovima, odvojeni zarezom>
izdanje     <broj>
prethodno   <otisak prethodnog izdanja; redak postoji i kad je prazan>
izdao       <ime računala>
otisak      <otisak izdanja>
zapisa      <broj>
sadrzaja    <broj>
rupe        <samo kad paket nosi rupe>
```

Kanali se slažu po bajtovima UTF-8 zapisa, ne po abecedi. Prazan kanal
ostaje u popisu kao prazan tekst, pa redak tada počinje zarezom, na
primjer `kanali\t,primjer/7/2026`.

Redak `rupe` za svaki ključ, poredano po bajtovima, nosi
`"ključ"="od","do";`. Ključ, `od` i `do` pišu se pod navodnicima kao u Go
`strconv.Quote` (`%q`). `"` i `\` dobivaju kosu crtu ispred. Znak koji se
ne ispisuje (po Go `unicode.IsPrint`) piše se kao `\a`, `\b`, `\f`, `\n`,
`\r`, `\t`, `\v`, `\xNN`, `\uNNNN` ili `\UNNNNNNNN`. Bajt koji nije
ispravan UTF-8 piše se kao `\xNN`. Ostali znakovi, i č, ć, đ, š, ž, ostaju
kakvi jesu. Paket bez rupa tog retka nema, pa mu je potpis isti kao u
starijoj inačici.

`nastalo`, `ukljuceno` i sam potpis nisu potpisani.

**Obuhvat** je u manifestu objekt s poljima `vrsta`, `sektor`, `area_id`,
`od` i `do`. Prazno polje i nula izostaju. U potpis ide kao tekst
`<vrsta>/<gdje>/<kad>`:

- vrsta je `vrsta`, a kad je prazna, `sve`;
- gdje je `bp<area_id>` kad je `area_id` veći od 0, inače
  `sektor-<sektor malim slovima>` kad sektor nije prazan, inače `sva`;
- kad je `<od>-<do>` kad su oba veća od 0 i različita, inače `<od>` kad je
  `od` veći od 0, inače `do<do>` kad je `do` veći od 0, inače `sve`.

Primjer: `{"vrsta":"primjer","area_id":7,"od":2026}` daje
`primjer/bp7/2026`. Po tom tekstu i po izdavaču uvoz prepoznaje novije i
starije izdanje istog paketa.

**Otisak izdanja** je SHA-256 nad bajtovima `zapisi.jsonl`, iza kojih za
svaki sadržaj, poredano po otisku, ide redak
`<otisak> <vrsta> <bajtova>` s novim redom. Bajtovi sadržaja ne ulaze u
otisak, pa su paket samo s popisom i paket sa svim sadržajem isto izdanje.

Granice pri čitanju: manifest 1 MiB, zapisi 512 MiB, jedan redak zapisa
64 MiB, popis sadržaja 64 MiB, jedan sadržaj 256 MiB, svi dijelovi
zajedno 2 GiB kad se raspakiraju, najviše 262 144 stavke ZIP-a.

## 18. Ograničenja

| Što | Koliko |
|---|---|
| verzija po ključu granice u jednoj delti | 5000 |
| poruka delte pri slanju | 32 MiB; prva verzija ide uvijek |
| najveća verzija | granica delte manje 1 MiB |
| sadržaj po razgovoru | 200 stavki, 48 MiB; pojedini do 64 MiB |
| traženih rupa po poruci | 4096 ključeva |
| vrijeme u oznaci primljene verzije | najviše 5 min ispred sata |
| vrijeme u sadržaju, kad ga aplikacija zada | najviše 5 min ispred vremena u oznaci |
| vjerodajnice u certifikatu | 16 KiB |
| okvir signala | 64 KiB |
| ime protokola | 32 znaka |
| dolazne razmjene odjednom | 4 |
| odlazne razmjene odjednom | 4 za sve automatske krugove zajedno, 4 za svaku razmjenu sa svima koju pokrene čovjek |
| rukovanja odjednom | 32; 4 s jedne adrese, 8 s jedne javne mreže |
| rok poruke, dok podaci stoje | slanje 60 s, primanje 120 s |
| cijeli razgovor | 1 h |
| pričuva isteklog članstva | 30 dana |
| granica odbijenih | 24 h, samo u memoriji |
| razmak automatske razmjene | prvi put nakon 30 s, zatim svakih 5 min |

Brojevi su iz koda. Izvedba ne smije slati više od ovoga, a primati mora
barem onoliko koliko druga strana smije poslati: granice primanja po vrsti
poruke su u odjeljku 9. Izvedba s manjim granicama primanja odbit će
ispravne poruke.

## 19. Kako se protokol mijenja

Starije izdanje ne smije zapeti ni pasti.

1. Novo neobavezno polje poruke ne treba oznaku. Izostaje kad je prazno,
   da poruka bez njega ostane bajt po bajt ista.
2. Postojeće polje se ne mijenja: ni ime, ni tip, ni značenje. Novi oblik
   ide pod novo ime.
3. Nova vrsta poruke ili novo značenje traži novu oznaku mogućnosti i
   koristi se samo kad je obje strane imaju.
4. Prva poruka razgovora ostaje `frontier`.
5. Novi kod odbijanja dobiva novi broj. Stari se ne mijenjaju.
6. Kanonski bajtovi potpisa se ne mijenjaju. Novi oblik dobiva novu
   oznaku inačice, a stari se i dalje čita.
7. Novi podatak o zapisu ide u `payload` verzije, ne u novu kolonu
   verzije. Novo polje verzije u razgovoru smije doći samo uz oznaku
   mogućnosti. U paketu ide kao neobavezno polje (odjeljak 17). Izvedba
   mora podnijeti verziju koja ga je izgubila kroz starije računalo.
   Takva su polja potpisa autora (odjeljak 11).

## 20. Što u ovom opisu još nije opće

Kod iz kojeg syncnet nastaje danas služi jednoj aplikaciji. Ovo su mjesta
gdje se to vidi na žici. Rješavaju se prije objave:

- Oznake formata nose ime te aplikacije i stalne su u kodu. U syncnetu ih
  daje aplikacija.
- Pravila u `wants.rules` imaju oblik koji razumije samo ta aplikacija, a
  tumači ih pošiljatelj. U syncnetu pravilo daje aplikacija.
- Rust čita `wants.rules` i `karta` u obliku te aplikacije, da odbije istu
  granicu koju ona odbija. Pravilo druge aplikacije u kojem isto ime polja
  ima drugi tip (npr. tekst umjesto broja) zato se odbija.
  U syncnetu provjeru oblika treba dati aplikacija.
- `uloge` u granici danas imaju dvije stalne vrijednosti.
- Vrsta zapisa koja nosi članstva stalna je u kodu. U syncnetu je daje
  aplikacija.
- Polje `tailscale` u delti nosi ime jednog proizvoda. Podrška za privatnu
  VPN mrežu u syncnetu je dodatak koji aplikacija može, ali ne mora dati.
- Jedna oznaka mogućnosti i jedna vrsta stavke u `sadrzaj` služe samo toj
  aplikaciji. U syncnetu ih prijavljuje aplikacija.
- Obuhvat paketa (odjeljak 17) ima polja te aplikacije, a tekst za potpis
  slaže se po njezinu pravilu. U syncnetu obuhvat daje aplikacija.
- Koja vrsta zapisa u paketu navodi sadržaj i u kojim poljima `payload`,
  stalno je u kodu. U syncnetu to daje aplikacija.
- Putovi `/razmjena/tunel` i `/razmjena/signal`, imena polja i vrste
  poruka su na hrvatskom. Dio su žice i ne mijenjaju se bez nove oznake.

## 21. Pitanja o dopuštenju za dijeljenje

Uz nacrt u odjeljku 7. Pitanja su odgovorena 18. 12. 2026., sva po
preporuci. Odgovori su upisani i u nacrt.

1. **Smije li dopuštenje potpisati i ovlašteni primatelj?** Ne, samo ključ
   mreže. Dijeljenje izvan mreže je odluka vlasnika mreže. Ako zatreba,
   potpis primatelja dolazi kao nova inačica zapisa, kao što članstvo ima
   inačicu 2.
2. **Kako računalo s dopuštenjem provjerava potpis autora?** Za to treba
   članstva autora (odjeljak 11), a ona su u praznom kanalu, koji nikad
   nije u dosegu. Pošiljatelj sam, mimo dosega, šalje samo ono što
   provjera potpisa traži: članstva autora čijih verzija u dosegu ima.
   Opozivi ne idu, jer ih provjera potpisa autora ne gleda (odjeljak 11),
   a otkrili bi koga je mreža opozvala. Ništa drugo iz praznog kanala ne
   ide, ni adrese ni zapisi o računalima.

   Posljedica: računalo izvan mreže tako dozna imena i javne ključeve
   računala koja su pisala u dosegu, te kad su im članstva izdana i kad
   ističu. Za računala koja u dosegu nisu pisala ne dozna ništa. Vlasnik
   to treba znati prije nego što dijeli: aplikacija mu prije izdavanja
   dopuštenja pokaže imena računala koja će druga strana doznati.
3. **Tko koga zove?** Zove samo računalo s dopuštenjem, a članovi ga ne
   zovu sami. Mreža zato ne mora znati njegove adrese, a opoziv se
   provjerava na vratima člana. Adrese članova koje smije zvati zna samo
   iz datoteke s dopuštenjem (pitanje 4), jer mu ih razgovor ne daje.
4. **Kako dopuštenje stiže do računala koje prima?** Datotekom, kao
   potvrda primanja na daljinu (odjeljak 7), vezanom kodom za primanje.
   U polju `cvorovi` nosi samo članove koje računalo smije zvati (ime,
   javni ključ, adrese i članstvo), i ništa drugo o mreži. Nosi još
   članstva autora iz pitanja 2.
5. **Tko traži obnovu?** Računalo s dopuštenjem ne piše u knjigu mreže,
   pa ne može upisati zahtjev za obnovu kao član. Novo dopuštenje izdaje
   samo vlasnik, a aplikacija ga upozori prije isteka. Pričuve nema.
6. **Smije li računalo s dopuštenjem primljeno slati dalje?** Spriječiti
   se ne može. Opis izrijekom kaže da je primljeno kopija i da verzije
   zadržavaju autora i potpis. Aplikacija ih ne smije spojiti sa svojima
   kao vlastite, jer se poslije ne bi znalo čije su.
7. **Kada pisanje?** Pisanje znači sukobe među vlasnicima, a ne među
   računalima jednog vlasnika (odjeljak 11, „Sukob dviju izmjena”). Dolazi
   tek kad čitanje radi u obje izvedbe, kao novi `nacin` i nova inačica
   zapisa.
