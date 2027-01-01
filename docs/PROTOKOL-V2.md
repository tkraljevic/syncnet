# Razgovor, inačica 2 (`<protokol>-razmjena/2`)

> **Status: SKICA.** Inačica 2 još nije dio ugovora. goCOP i postojeća
> mreža govore samo inačicu 1 iz [PROTOKOL.md](PROTOKOL.md).
>
> Ovaj opis je napisan iz Rust koda u `rust/src`. Opisuje izbor inačice
> ALPN-om, okvir, omotnicu, poruke `hello`, `zelje`, `sadrzaj`, `done` i
> `odbijeno`, kodove odbijanja, granice i rokove. Za `request` i `page`
> Rust ima samo ime vrste i najveću veličinu. Njihov sadržaj i redoslijed
> koraka kod još ne određuje (odjeljak 10). Dok to nije opisano, inačica 2
> ne može postati dio ugovora.

Izvor u kodu:

| Datoteka | Što daje |
|---|---|
| `src/tls.rs` | ALPN, izbor inačice, rokovi rukovanja |
| `src/wire/frame.rs` | okvir |
| `src/wire/conversation.rs` | omotnica, poruke, kodovi, granice, koraci po ulogama |
| `src/transport/lan.rs` | konstante za istodobne veze |
| `src/pairing.rs` | ALPN, granice i rokovi uparivanja |

Riječi pozivatelj i pozvani znače isto kao u [PROTOKOL.md](PROTOKOL.md).

## 1. Izbor inačice

Inačica se bira ALPN-om u TLS 1.3 rukovanju. Ime je
`<protokol>-razmjena/2`, na primjer `biljeske-razmjena/2` za aplikaciju s imenom protokola `biljeske`.

To vrijedi samo za TLS preko toka bajtova: preko TCP-a, a može i preko
tunela. Tako rade `dial_exchange_on`, `accept_exchange_on` i
`probe_peer_key_on` u `src/tls.rs`. Za QUIC vidi niže.

- Pozivatelj nudi točno jedno ime: `<protokol>-razmjena/2`.
- Pozvani oglašava točno jedno ime: `<protokol>-razmjena/2`.
- Kad ALPN nije dogovoren, veza je **inačica 1**: JSON po retku iz
  [PROTOKOL.md](PROTOKOL.md).
- Kad je dogovoren `<protokol>-razmjena/2`, veza je **inačica 2**.

| Pozivatelj nudi | Pozvani oglašava | Ishod |
|---|---|---|
| `<protokol>-razmjena/2` | `<protokol>-razmjena/2` | inačica 2 |
| ništa | `<protokol>-razmjena/2` | inačica 1 |
| `<protokol>-razmjena/2` | ništa | inačica 1 |
| neko drugo ime, npr. `<protokol>-pair/1` | `<protokol>-razmjena/2` | rukovanje ne uspije |

Treći redak je današnja mreža: goCOP na TCP vezama razmjene ne postavlja
ALPN (odjeljak 5 u [PROTOKOL.md](PROTOKOL.md)). Rust pozivatelj tada javi
inačicu 1.

Kad bi dogovoreni ALPN bio bilo što drugo, Rust vezu odbije kao vezu koja
nije od člana (`NotAPeer`, „unexpected ALPN”).

Biblioteka samo javi koja je inačica dogovorena (`ConversationVersion`).
Koji kod razgovora će se onda pokrenuti, odlučuje aplikacija.

Rokovi rukovanja razmjene, isti za obje inačice:

- Pozvani čeka prvu poruku rukovanja (ClientHello) najviše 2 s.
- Cijelo rukovanje traje najviše 15 s, računajući od početka. To vrijedi
  za pozvanog, za pozivatelja i za provjeru ključa.

Kod pozivatelja i provjere ključa Rust broji 15 s od početka TLS-a, nad
tokom koji je već spojen. goCOP (`DialExchange`) daje 15 s za TCP
spajanje i rukovanje zajedno.

Za tunel goCOP pozvanom daje 3 s za ClientHello. Rust nema poseban rok za
tunel. Ima samo 2 s.

Provjera ključa (`probe_peer_key_on`) također nudi
`<protokol>-razmjena/2`, ali ne šalje certifikat. Pozvani je zato odbije i
razgovor se ne otvara.

### Preko QUIC-a

Preko QUIC-a ALPN je obavezan i uvijek isti. Za WEB sync to je
`<protokol>-web/1` (odjeljak 8.4 u [PROTOKOL.md](PROTOKOL.md); u Rustu
`alpn_web`). Zato se `<protokol>-razmjena/2` preko QUIC-a ne može
dogovoriti. Razgovor preko QUIC-a je inačica 1.

Tablica gore za QUIC ne vrijedi. QUIC bez dogovorenog ALPN-a ne uspostavi
vezu, pa retci u kojima jedna strana ne nudi ništa, a ishod je inačica 1,
tamo ne postoje.

Rust ima samo funkciju `alpn_web` koja daje to ime. Vezu razmjene preko
QUIC-a još ne gradi.
Kako bi inačica 2 išla preko QUIC-a, kod ne određuje (odjeljak 10).

### Uparivanje

Uparivanje nije razgovor razmjene. Rust na vezi uparivanja nudi i
oglašava ALPN `<protokol>-pair/1`.

- Kad je `<protokol>-pair/1` dogovoren, poruke uparivanja idu u okvirima
  istog oblika kao u odjeljku 2. Tijelo okvira je poruka uparivanja, ne
  omotnica iz odjeljka 3.
- Kad ALPN nije dogovoren, poruke idu kao JSON po retku, kao u
  [PROTOKOL.md](PROTOKOL.md).
- Pozvani razmjene s ALPN-om `<protokol>-razmjena/2` odbije pozivatelja
  koji nudi samo `<protokol>-pair/1`.

Granice i rokovi uparivanja su iz `src/pairing.rs`, ne iz odjeljka 7:

| Što | Najviše |
|---|---|
| pozdrav uparivanja (`MAX_HELLO_LEN`) | 64 KiB |
| poruka dogovora SAS koda (`MAX_SAS_MSG_LEN`) | 4 KiB |
| potvrda (`MAX_CONFIRM_LEN`) | 1 MiB |
| TLS rukovanje (`HANDSHAKE_TIMEOUT`) | 30 s |
| pozdrav i dogovor SAS koda zajedno (`HANDSHAKE_TIMEOUT`) | 30 s |
| slanje svoje i primanje tuđe potvrde zajedno (`CONFIRM_TIMEOUT`) | 120 s |
| strana koja prima člana (`finish_after_peer`): primanje tuđe potvrde i slanje svoje, svako (`CONFIRM_TIMEOUT`) | 120 s |
| čekanje da druga strana nakon odgovora zatvori vezu (`CLOSE_TIMEOUT`) | 5 s |

U načinu JSON po retku granica uključuje i znak novog retka.

## 2. Okvir

Svaka poruka inačice 2 je jedan okvir:

| Bajtovi | Sadržaj |
|---|---|
| 4 | duljina tijela, big-endian `u32` |
| duljina | tijelo: JSON omotnica u UTF-8 |

To je isti okvir kao okvir signala (odjeljak 8.4 u
[PROTOKOL.md](PROTOKOL.md)).

- Primatelj prvo pročita 4 bajta duljine. Ako je duljina veća od granice za
  poruku koju čeka, prekida prije nego što pročita tijelo. Za tijelo tada
  ne zauzima memoriju.
- Pošiljatelj provjeri veličinu prije slanja. Prevelika poruka se ne
  pošalje, ni jedan bajt.
- Nakon svakog okvira pošiljatelj isprazni međuspremnik (flush).
- Okvir duljine 0 prolazi provjeru veličine, ali prazno tijelo nije JSON,
  pa je to greška čitanja.

Primjer. Tijelo
`{"kind":"done","deviceId":"a","payload":{"applied":3,"has_more":false}}`
ima 71 bajt, pa okvir počinje bajtovima `00 00 00 47`, a iza njih slijedi
tijelo.

## 3. Omotnica

Tijelo okvira je omotnica. Polja se pišu ovim redom:

| Polje | Tip | Kad se piše |
|---|---|---|
| `kind` | tekst | uvijek |
| `reason` | tekst | samo kad nije prazan |
| `kod` | cijeli broj bez predznaka, 64 bita | samo kad nije 0 |
| `deviceId` | tekst | samo kad nije prazan |
| `payload` | JSON | samo kad postoji |

- Obična poruka ima `kind`, `deviceId` i `payload`. `reason` i `kod` su
  prazni pa izostaju.
- Odbijenica uvijek ima `kind`. `reason` i `kod` ima samo kad nisu prazni.
  Nema `deviceId` ni `payload`.
- Odbijenica s kodom `None` i praznim razlogom izlazi samo kao
  `{"kind":"odbijeno"}`. Rust ne traži da uz kod ide i razlog, iako to
  traži odjeljak 13 u [PROTOKOL.md](PROTOKOL.md).
- `deviceId` je ime pošiljatelja. Kao i u inačici 1, identitet je ključ
  dokazan u TLS-u. Rust `deviceId` ne provjerava.
- Pri čitanju sva polja osim `kind` smiju izostati.

Primjer obične poruke:

```json
{"kind":"zelje","deviceId":"racunalo-a","payload":{"otisci":["…"]}}
```

Primjer odbijenice:

```json
{"kind":"odbijeno","reason":"čvor je zauzet, pokušajte kasnije","kod":258}
```

Rust piše JSON s `serde_json`. Polja omotnice idu redom iz strukture,
kako stoji u tablici gore. `payload` Rust najprije pretvori u opću JSON
vrijednost (`serde_json::to_value`). `serde_json` je bez značajke
`preserve_order`, pa su ključevi u `payload` složeni abecedno, na svim
razinama. Zato redoslijed polja u tablicama odjeljka 5 nije redoslijed na
žici. Primatelju redoslijed nije važan.

Znakove `<`, `>` i `&` piše kako jesu, a ne
kao `\u003c`, `\u003e` i `\u0026` kao inačica 1. Omotnica inačice 2 nije
potpisana, pa to na potpise ne utječe. Kako se u `page` piše sadržaj
verzije, kod još ne određuje (odjeljak 10).

## 4. Koraci razgovora

Razgovor ide u koracima. U svakom koraku obje strane pošalju po jednu
poruku iste vrste.

- Pozivatelj prvo pošalje svoju poruku, pa primi poruku pozvanog.
- Pozvani prvo primi poruku pozivatelja, pa pošalje svoju.

Tako uvijek jedna strana čita dok druga piše. Dvije velike poruke ne mogu
zapeti jedna o drugu ni kad je međuspremnik mali.

```text
pozivatelj                    pozvani
<vrsta> ──────────────────▶
        ◀────────────────── <vrsta>
```

Vrste poruka su `hello`, `request`, `page`, `zelje`, `sadrzaj`, `done` i
`odbijeno`. Kojim redom koraci idu, koliko puta se ponavljaju i kada
razgovor završava, Rust kod ne određuje (odjeljak 10).

## 5. Poruke i polja

Za svaku poruku navodi se sadržaj polja `payload`.

### `hello`

| Polje | Tip | Kad se piše | Značenje |
|---|---|---|---|
| `protocol` | tekst | uvijek | ime protokola |
| `program` | tekst | kad nije prazan | izdanje aplikacije |
| `gradnja` | tekst | kad nije prazan | puna oznaka gradnje |
| `mogucnosti` | popis teksta | kad nije prazan | oznake mogućnosti |
| `vrste` | mapa tekst → cijeli broj (`u32`) | kad nije prazna | vrsta zapisa → najviša shema koju pošiljatelj razumije |

`protocol` je obavezan. Poruka bez njega ne može se pročitati.

Rust ima funkciju `ConversationHello::sanitize_received` koja primljeni
`hello` skrati:

- `program` i `gradnja` na 128 bajtova,
- `mogucnosti` na prve 32 oznake, a svaku oznaku na 64 bajta,
- `vrste` na 1024 vrste, prve po redu ključeva.

Skraćuje se uvijek na granici znaka UTF-8.

Biblioteka tu funkciju sama ne zove. Ne zovu je ni `expect_envelope` ni
`exchange_step_by_role`. Ove granice vrijede samo ako je aplikacija
pozove. Bez toga `hello` ograničava samo granica okvira od 64 KiB
(odjeljak 7).

Duljina ključa u `vrste` nije ograničena nigdje. Ograničen je samo broj
vrsta. Granica od 64 bajta za oznaku je u kodu upisana kao broj, nema
svoju konstantu.

Primjer:

```json
{"kind":"hello","deviceId":"racunalo-a","payload":{"mogucnosti":["rupe/1"],"program":"1.0.0","protocol":"<protokol>","vrste":{"zapis":1}}}
```

Rust ne uspoređuje `protocol` s vlastitim i ne računa zajedničke
mogućnosti. To je otvoreno (odjeljak 10).

### `request`

Rust zna samo ime vrste i najveću veličinu (128 KiB). Sadržaj nije
određen. Vidi odjeljak 10.

### `page`

Rust zna samo ime vrste i najveću veličinu (2 MiB). Sadržaj nije
određen. Vidi odjeljak 10.

### `zelje`

| Polje | Tip | Kad se piše | Značenje |
|---|---|---|---|
| `otisci` | popis teksta | uvijek, i prazan | otisci sadržaja koje pošiljatelj traži |

Pri čitanju `otisci` smije izostati i tada je prazan popis.

### `sadrzaj`

| Polje | Tip | Kad se piše | Značenje |
|---|---|---|---|
| `stavke` | popis stavki | uvijek, i prazan | sadržaj koji pošiljatelj šalje |

Pri čitanju `stavke` smije izostati i tada je prazan popis.

Stavka:

| Polje | Tip | Značenje |
|---|---|---|
| `otisak` | tekst | otisak sadržaja |
| `mime` | tekst | vrsta sadržaja |
| `data_b64` | tekst | bajtovi sadržaja; ime kaže base64 |

Sva tri polja stavke su obavezna. Rust ne provjerava oblik otiska, ne
dekodira `data_b64` i ne uspoređuje otisak s bajtovima.

Primjer:

```json
{"kind":"sadrzaj","deviceId":"racunalo-a","payload":{"stavke":[{"data_b64":"iVBORw0K…","mime":"image/png","otisak":"…"}]}}
```

Stavka je drukčija od stavke inačice 1. Inačica 1 ima
`{otisak, vrsta, kanal, bajtova, podaci}`.

### `done`

| Polje | Tip | Kad se piše | Značenje |
|---|---|---|---|
| `applied` | cijeli broj, nije negativan | uvijek | koliko je pošiljatelj upisao |
| `has_more` | bool | uvijek | ima li još |

`applied` je obavezan. `has_more` smije izostati i tada je `false`.

Primjer:

```json
{"kind":"done","deviceId":"racunalo-a","payload":{"applied":3,"has_more":false}}
```

Što primatelj radi s `has_more`, kod ne određuje.

### `odbijeno`

Bez `payload`. `reason` i `kod` su u omotnici. Kodovi su u odjeljku 6.

- Odbijenica smije stići umjesto bilo koje poruke.
- Primatelj je prepoznaje po `kind` jednakom `odbijeno`. U inačici 1
  prepoznaje se po nepraznom `reason`.
- Pri primanju se razlog uvijek skrati na 512 bajtova, na granici znaka
  UTF-8.
- Pri slanju razlog skrati samo `ConversationEnvelope::refusal`.
  `send_envelope` ne skraćuje, a polja omotnice su javna. Odbijenica
  složena bez `refusal` može imati i dulji razlog.
- Odbijenica se čita s granicom poruke koju je primatelj čekao
  (odjeljak 7). Ako je veća od te granice, greška je `MessageTooLarge`,
  ne `RefusedByPeer`.
- Primljena odbijenica završava razgovor greškom `RefusedByPeer` s kodom
  i razlogom.

## 6. Kodovi odbijanja

Brojevi su isti kao u odjeljku 13 [PROTOKOL.md](PROTOKOL.md).

| Kod | Na žici | Ime u Rustu |
|---|---|---|
| `0x0100` | 256 | `General` |
| `0x0101` | 257 | `UnknownChannel` |
| `0x0102` | 258 | `Busy` |
| `0x0103` | 259 | `Refused` |
| `0x0104` | 260 | `NotAMember` |
| `0x0106` | 262 | `WriteBusy` |
| `0x0107` | 263 | `NoTailscale` |

Kako primatelj čita `kod`:

- Poznat kod iz tablice znači to što piše u tablici.
- Svaki drugi kod koji nije 0 čita se kao `0x0103`. To vrijedi i za
  `0x0105`, kojeg Rust nema.
- Kod 0 znači da koda nema. Tada Rust gleda razlog. Starija izdanja
  slala su tri stalna teksta bez koda (`REASON_*_0038` u
  `conversation.rs`). Takav tekst čita se kao `0x0102`, `0x0106` ili
  `0x0107`. Svaki drugi razlog uz kod 0 ostaje bez koda.

Kad koju odbijenicu poslati, kod inačice 2 ne određuje.

## 7. Granice

Najveća veličina okvira ovisi o vrsti poruke koju razgovor u tom koraku
čeka. Ista granica vrijedi pri slanju te vrste.

| Vrsta | Najviše |
|---|---|
| `hello` | 64 KiB |
| `request` | 128 KiB |
| `page` | 2 MiB |
| `zelje` | 64 KiB |
| `sadrzaj` | 2 MiB |
| `done` | 16 KiB |
| svaka druga, i `odbijeno` pri slanju | 4 MiB |

Ništa se ne čita veće od 4 MiB.

Ostale granice:

| Što | Najviše | Kad vrijedi |
|---|---|---|
| `reason` u odbijenici | 512 bajtova | uvijek pri primanju; pri slanju samo kroz `refusal` |
| `program`, `gradnja` u `hello` | 128 bajtova | samo kad aplikacija pozove `sanitize_received` |
| broj oznaka u `mogucnosti` | 32 | isto |
| jedna oznaka mogućnosti | 64 bajta | isto |
| broj vrsta u `vrste` | 1024 | isto |

Granice za `hello` nisu pravila razgovora. Razgovor ih sam ne
primjenjuje (odjeljak 5).

Rokovi:

- Zadani rok je 60 s (`DEFAULT_STEP_TIMEOUT`). Aplikacija može zadati
  drugi.
- Rok vrijedi posebno za slanje i posebno za primanje svake poruke, i to
  samo dok podaci stoje. Svaki poslani ili primljeni komad pokreće ga
  iznova.
- Jedna poruka ukupno putuje najviše 10 minuta (`MAX_MESSAGE_DURATION`), a
  uz dulji zadani rok najviše toliko. Trajanje cijelog razgovora ograničava
  aplikacija.
- Istekao rok je greška `Timeout` i razgovor staje.

U inačici 1 rok je 60 s za slanje i 120 s za primanje, isto tako dok podaci
stoje, a cijeli razgovor traje najviše 1 h.

Rust u `src/transport/lan.rs` nudi i konstante za istodobne veze:
`DEFAULT_MAX_CONCURRENT_HANDSHAKES` = 32 i
`DEFAULT_MAX_CONCURRENT_CONVERSATIONS` = 4. Biblioteka ih sama nigdje ne
koristi. Aplikacija ih može predati, na primjer `serve_tcp_listener`.
`serve_tcp_listener` drži mjesto za cijeli rad s vezom, ne samo za
rukovanje koje još nije provjereno.

`ActivePeers` je pomoćni tip za najviše jedan razgovor s istim ključem.
Aplikacija ga mora sama zvati.

Ovo su konstante i pomoćni tipovi koje biblioteka nudi, ne pravila žice.
Što druga strana dobije kad je mjesto zauzeto, kod ne određuje.

## 8. Nepoznato i neispravno

- **Nepoznato polje** u omotnici ili u `payload` se zanemaruje.
- **Poruka druge vrste** od one koju korak čeka je greška
  `UnexpectedKind`, kad okvir stane u granicu. To vrijedi i za vrstu koju
  Rust ne poznaje. Iznimka je `odbijeno` (odjeljak 5).
- **Prevelik okvir** je greška `MessageTooLarge`. Svaka poruka se čita s
  granicom vrste koju korak čeka (`expect_envelope`). To vrijedi i za
  poruku druge ili nepoznate vrste i za odbijenicu. Ako je takva poruka
  veća od te granice, greška je `MessageTooLarge`, a ne `UnexpectedKind`
  ni `RefusedByPeer`.
- **Tijelo koje nije JSON omotnica** je greška čitanja.
- **Payload koji ne odgovara poruci** je greška čitanja: krivi tip polja,
  izostalo obavezno polje ili poruka bez `payload`.
- **Prekinuta veza** je mrežna greška.

U svim ovim slučajevima Rust ne šalje odbijenicu. Vrati grešku i
razgovor staje. Hoće li aplikacija drugoj strani prije zatvaranja poslati
`odbijeno`, kod ne određuje.

`ConversationError` ima i ove greške:

- `WrongProtocol`: druga strana govori drugi protokol. Rust ipak ne
  uspoređuje `protocol` iz `hello` i tu grešku sam ne vraća. Može je
  vratiti aplikacija (odjeljak 10, točka 4).
- `Cancelled`: razgovor je otkazan.
- `Application`: greška same aplikacije.

Tekst grešaka čitanja, pisanja i mreže skraćuje se na 1024 bajta
(`MAX_ERROR_BYTES`, `bound_error_message`). To vrijedi samo lokalno. Ništa
od toga ne ide drugoj strani.

## 9. Razlike od ranije skice

Ranija skica ovog dokumenta tvrdila je i ovo. Kod to ne potvrđuje:

- Da je `request` potpisani zahtjev s `frontier`, traženim kanalima i
  rupama, i da `page` nosi `ProtectedBundleV2`. Rust to ne određuje.
  `ProtectedBundleV2` (`src/wire/bundle_v2.rs`) postoji, ali ga razgovor
  ne koristi.
- Da `done` nosi samo `applied`. Rust šalje i `has_more`.
- Da `zelje` i `sadrzaj` dolaze iza `page` kad zatrebaju. Redoslijed nije
  u kodu.
- Da uparivanje ima samo inačicu 1. Rust na uparivanju nudi
  `<protokol>-pair/1` i tada koristi okvire (odjeljak 1).

## 10. Otvoreno

Ovo kod još ne određuje. Mora biti riješeno prije nego što inačica 2
postane dio ugovora.

1. **Sadržaj poruke `request`.** Polja, tipovi i pravila.
2. **Sadržaj poruke `page`.** Polja, tipovi, kako se nose verzije i kako
   se piše njihov `payload`, da bajtovi potpisa ostanu isti kao u
   inačici 1.
3. **Redoslijed koraka.** Koja vrsta ide kojim redom, koliko `page`
   stranica smije doći i kako se zna da je stranica zadnja.
4. **`hello`.** Što ide u `protocol` i što se radi kad se razlikuje. Kako
   se iz `mogucnosti` dobiju zajedničke oznake.
5. **Granica odbijenih i rupe** iz inačice 1 (odjeljci 14.2 i 14.3 u
   [PROTOKOL.md](PROTOKOL.md)). Imaju li mjesto u inačici 2 i gdje.
6. **`sadrzaj`.** Oblik otiska, provjera otiska prema bajtovima, smije li
   se primiti sadržaj koji nije tražen i treba li `kanal` kao u inačici 1.
7. **`done.has_more`.** Što primatelj radi kad je `true`.
8. **Odbijenice.** Kad se šalje koji kod. Treba li `0x0105`.
9. **Greške.** Šalje li se `odbijeno` pri poruci krive vrste ili
   prevelikoj poruci.
10. **Rokovi.** Treba li primanju dati dulji rok, kao u inačici 1.
11. **QUIC.** Kako bi se inačica 2 dogovorila preko QUIC-a, gdje je ALPN
    uvijek `<protokol>-web/1` (odjeljak 1).
