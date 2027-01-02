# Popis izmjena

English: [CHANGELOG.en.md](CHANGELOG.en.md)

## Neizdano

**Go i Rust**

- Kad pod istim imenom računala članstvo imaju dva ključa, ime ima onaj koji
  je potvrdio ključ mreže. Isto vrijedi i za potpis autora. Dosad je
  vrijedilo prvo izdano članstvo. U Rustu je pravilo u modulu `names`.

**Go**

- Opoziv vrijedi i kad stigne nakon što je drugo računalo s ključem mreže
  članstvo već obnovilo. To računalo tada opozove i svoju obnovu. Računalo
  koje je nakon opoziva ponovno primljeno ostaje u mreži.
- `ObnoviClana` na računalu s ključem mreže prima i oznake opoziva koje je
  aplikacija prikazala (`NepotvrdjeniOpozivi`, `OznakeOpoziva`). Kad postoji
  opoziv koji nije prikazan, vraća `ErrNeprikazanOpoziv` i ne izdaje ništa.
- Nečitljiv zapis članstva ili ovlasti više ne zaustavlja čitanje ostalih.
  Ne vrijedi, a stanje razmjene ga prijavi.
- Brisanje kanala više ne vraća stari sadržaj zapisa koji je drugo računalo
  obrisalo pa ponovno upisalo. Zapis ostaje obrisan, a pregled prije brisanja
  broji ga među one koji nestaju.
- Sažimanje knjige više ne zaustavlja druge upise dok traje. Verzije se brišu
  u kratkim paketima, a što se u međuvremenu promijenilo gleda se ponovno.
  Aplikacija koja uz sažimanje i sama nešto čita može popis složiti u svojoj
  transakciji (`PopisSazimljivih`, `ObrisiVerzijeUPaketima`).
- **Aplikacija mora dodati rečenice za 11 novih vrsta upozorenja** u stanju
  razmjene. Sva osim `clanstva_necitljiva` nose broj računala i do pet imena.

  Najvažnije je `clan_nakon_opoziva`: računalo je opozvano, a još ulazi u
  mrežu, jer mu vrijedi članstvo izdano ključem mreže. Bez te rečenice
  administrator to ne vidi. Ako računalo ne smije ostati, treba ga ponovno
  opozvati, a ako smije, potvrditi obnovom članstva.

  Ostala:

  - `ovlast_nakon_opoziva`: računalu uz opoziv još vrijedi ovlast za primanje.
  - `primanje_opozvano`: računalo je ovdje ponovno primljeno, ali je opoziv s
    drugog računala s ključem mreže pokrio i to. Treba ga primiti još jednom.
  - `dana_ovlast_opozvana`: isto, za ovlast za primanje danu ovdje.
  - `opozvani_ostao`: računalo koje je opozvano ovdje, bez ključa mreže, i
    dalje je član. Može ga opozvati samo računalo s ključem mreže.
  - `clanstva_necitljiva`: popis članstava ne da se pročitati, pa se ne zna
    tko je član.
  - `potvrda_necitljiva`: članstvo ili ovlast iz knjige ne da se pročitati i
    ne vrijedi.
  - `redak_necitljiv`: isto, za članstvo ili ovlast iz tablice na ovom
    računalu.
  - `opoziv_ne_vrijedi`: opoziv iz knjige ne da se pročitati, pa ne opoziva
    nikoga.
  - `opoziv_zatvara`: opoziv iz tablice na ovom računalu ne da se pročitati,
    pa računalo na koje se odnosi ovdje nema pristup.
  - `upisi_ne_stizu`: druga računala već imaju zapise ovog računala s vremenom
    znatno ispred njegova sata, pa nove upise neće zatražiti dok sat to vrijeme
    ne sustigne. Pravilo razmjene ostaje isto.
- Novi razlog zašto članstvo ne vrijedi, `clanstvo_necitljivo`: članstvo se ne
  da pročitati, pa se ne zna je li računalo član. I za njega rečenicu piše
  aplikacija.
- Uparivanje i kasno učitana potvrda primanja više ne vraćaju svima staru
  adresu ili naziv računala. Što se iz njih zna ostaje na ovom računalu, za
  prvo spajanje, a u knjigu ide tek nakon razmjene, kao dopuna onoga što
  ostali već imaju. Računalo koje nije bilo ni u jednoj mreži upisuje se
  odmah, kao i dosad.
- **Aplikacija mora dodati dvije lokalne tablice** prije nadogradnje, inače
  obnova članstva ne uspije. Ne idu u knjigu ni u razmjenu:

  ```sql
  CREATE TABLE IF NOT EXISTS obnove_kljucem (
      potpis TEXT PRIMARY KEY,
      vrsta  TEXT NOT NULL,
      obnova TEXT NOT NULL,
      osnova TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS svjesne_potvrde (oznaka TEXT PRIMARY KEY);
  ```

## v0.1.0-alfa

Prvo izdanje. Izvedbe u Gou i Rustu, opis protokola i zajednički ispitni
vektori.

**Go** (`github.com/tkraljevic/syncnet/go`)

- Uparivanje uz kod koji potvrde dva čovjeka, članstvo u mreži, ovlast za
  primanje i opoziv.
- Knjiga izmjena u SQLiteu s potpisom autora uz svaku verziju.
- Razmjena u lokalnoj mreži, preko poznate adrese, kroz tunel i izravno
  preko interneta uz sastajalište.
- Sadržaj po otisku i paket za prijenos datotekom.

**Rust**

- Isti temelji: ključevi, uparivanje, članstvo, signal, probijanje, potpis
  verzije, paket za prijenos datotekom i provjera primljene verzije.
- Razgovor među računalima i knjigu Rust još ne vodi.

**Poznata ograničenja**

- Imena u javnom sučelju Goa su hrvatska i još se mogu promijeniti.
- Tablice za Go paket `sync` mora stvoriti aplikacija.
- Dok računalo čeka uparivanje, njegovo ime i izdanje programa vide se i
  prije koda. Ostala ograničenja su u [modelu prijetnji](docs/MODEL-PRIJETNJI.md).
- Vanjski sigurnosni pregled nije napravljen.
