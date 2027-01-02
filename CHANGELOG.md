# Popis izmjena

English: [CHANGELOG.en.md](CHANGELOG.en.md)

## Neizdano

**Go i Rust**

- Kad pod istim imenom računala članstvo imaju dva ključa, ime ima onaj koji
  je potvrdio ključ mreže. Isto vrijedi i za potpis autora. Dosad je
  vrijedilo prvo izdano članstvo. U Rustu je pravilo u modulu `names`.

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
