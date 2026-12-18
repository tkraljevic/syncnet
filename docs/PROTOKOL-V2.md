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
| `src/transport/lan.rs` | zadane granice za istodobne veze |
| `src/pairing.rs` | ALPN uparivanja |

Riječi pozivatelj i pozvani znače isto kao u [PROTOKOL.md](PROTOKOL.md).

## 1. Izbor inačice

Inačica se bira ALPN-om u TLS 1.3 rukovanju. Ime je
`<protokol>-razmjena/2`, na primjer `gocop-razmjena/2`.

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

Provjera ključa (`probe_peer_key_on`) također nudi
`<protokol>-razmjena/2`, ali ne šalje certifikat. Pozvani je zato odbije i
razgovor se ne otvara.

### Uparivanje

Uparivanje nije razgovor razmjene. Rust na vezi uparivanja nudi i
oglašava ALPN `<protokol>-pair/1`.

- Kad je `<protokol>-pair/1` dogovoren, poruke uparivanja idu u okvirima
  iz odjeljka 2.
- Kad ALPN nije dogovoren, poruke idu kao JSON po retku, kao u
  [PROTOKOL.md](PROTOKOL.md).
- Pozvani razmjene s ALPN-om `<protokol>-razmjena/2` odbije pozivatelja
  koji nudi samo `<protokol>-pair/1`.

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
- Odbijenica ima `kind`, `reason` i `kod`. Nema `deviceId` ni `payload`.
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

Rust piše JSON s `serde_json`. Znakove `<`, `>` i `&` piše kako jesu, a ne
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

Kad primatelj očisti primljeni `hello` (`sanitize_received`):

- `program` i `gradnja` skrati na 128 bajtova,
- `mogucnosti` skrati na prve 32 oznake, a svaku oznaku na 64 bajta,
- `vrste` skrati na 1024 vrste, prve po redu ključeva.

Skraćuje se uvijek na granici znaka UTF-8.

Primjer:

```json
{"kind":"hello","deviceId":"racunalo-a","payload":{"protocol":"<protokol>","program":"1.0.0","mogucnosti":["rupe/1"],"vrste":{"zapis":1}}}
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
{"kind":"sadrzaj","deviceId":"racunalo-a","payload":{"stavke":[{"otisak":"…","mime":"image/png","data_b64":"iVBORw0K…"}]}}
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
- Razlog se pri slanju i pri primanju skrati na 512 bajtova, na granici
  znaka UTF-8.
- Odbijenica se čita s granicom poruke koju je primatelj čekao
  (odjeljak 7).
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

| Što | Najviše |
|---|---|
| `reason` u odbijenici | 512 bajtova |
| `program`, `gradnja` u `hello` | 128 bajtova |
| broj oznaka u `mogucnosti` | 32 |
| jedna oznaka mogućnosti | 64 bajta |
| broj vrsta u `vrste` | 1024 |

Rokovi:

- Zadani rok je 60 s (`DEFAULT_STEP_TIMEOUT`). Aplikacija može zadati
  drugi.
- Rok vrijedi posebno za slanje i posebno za primanje svake poruke.
- Istekao rok je greška `Timeout` i razgovor staje.

U inačici 1 rok je 60 s za slanje i 120 s za primanje.

Rust u `src/transport/lan.rs` ima i zadane granice za istodobne veze:
najviše 32 rukovanja koja još nisu provjerena i najviše 4 razgovora
odjednom. S istim ključem ide najviše jedan razgovor odjednom. To su
zadane vrijednosti biblioteke, ne pravila žice. Što druga strana dobije
kad je mjesto zauzeto, kod ne određuje.

## 8. Nepoznato i neispravno

- **Nepoznato polje** u omotnici ili u `payload` se zanemaruje.
- **Poruka druge vrste** od one koju korak čeka je greška
  `UnexpectedKind`. To vrijedi i za vrstu koju Rust ne poznaje. Iznimka je
  `odbijeno` (odjeljak 5).
- **Prevelik okvir** je greška `MessageTooLarge`.
- **Tijelo koje nije JSON omotnica** je greška čitanja.
- **Payload koji ne odgovara poruci** je greška čitanja: krivi tip polja,
  izostalo obavezno polje ili poruka bez `payload`.
- **Prekinuta veza** je mrežna greška.

U svim ovim slučajevima Rust ne šalje odbijenicu. Vrati grešku i
razgovor staje. Hoće li aplikacija drugoj strani prije zatvaranja poslati
`odbijeno`, kod ne određuje.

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
