# syncnet

> **Alfa.** Prvo izdanje je `v0.1.0-alfa`. Sučelja i protokol još se mogu
> promijeniti između izdanja. Vanjski sigurnosni pregled nije napravljen.
> Namijenjeno je malim skupinama računala čiji si vlasnici vjeruju. Što
> biblioteka ne štiti, piše u [SECURITY.md](SECURITY.md).
>
> **Alpha.** The first release is `v0.1.0-alfa`. Interfaces and the protocol
> may still change between releases. No external security review has been done.

English: [README.en.md](README.en.md)

syncnet je biblioteka za razmjenu podataka među računalima bez
središnjeg poslužitelja. Računala se uparuju uz kod koji potvrde dva
čovjeka, drže istu knjigu izmjena i u razgovoru jedno drugome daju ono što
ono još nema. Namijenjena je aplikacijama koje podatke drže u SQLiteu.

## Stanje

Što treba znati prije nego što išta odavde uzmete:

- sučelje nije stabilno: imena u Gou su hrvatska i još se mogu
  promijeniti, a promjene pišu u [CHANGELOG.md](CHANGELOG.md);
- vanjski sigurnosni pregled nije napravljen, pa se na ovaj kod ne
  oslanjajte za ništa što mora biti sigurno;
- cijeli razgovor među računalima vodi samo Go;
- Go paket `sync` čita tablice koje mora stvoriti aplikacija, a gotove
  sheme za njih u izdanju još nema. Paketi `syncnet` i `ledger` rade bez
  toga.

## Kako početi

```sh
go get github.com/tkraljevic/syncnet/go@v0.1.0-alfa
```

Najkraći primjer je knjiga izmjena dvaju računala:
[go/ledger/example_test.go](go/ledger/example_test.go). Rust se uzima s
iste oznake:

```toml
syncnet = { git = "https://github.com/tkraljevic/syncnet", tag = "v0.1.0-alfa" }
```

Kako prijaviti ranjivost i što biblioteka štiti: [SECURITY.md](SECURITY.md).

## Što je ovdje

| Mapa | Što je u njoj |
|---|---|
| [docs](docs/PROTOKOL.md) | Nacrt opisa protokola: što putuje među računalima, kojim redom i u kojem obliku. |
| [vektori](vektori/README.md) | Ispitni vektori. Izvedba koja iz istog ulaza dobije iste bajtove govori istu žicu. |
| [rust](rust/README.md) | Izvedba u Rustu. |
| [go](go/README.md) | Izvedba u Gou, izvučena iz goCOP-a. Alfa je, a imena javnog sučelja još nisu konačna. |

Izvedbe su odvojene: svaka je u svojoj mapi i gradi se zasebno. Opis
protokola i vektori su zajednički.

Dvije izvedbe danas ne govore isti razgovor. Temelji su im isti (ključevi,
uparivanje, članstvo, signal i puls, probijanje, oznake mogućnosti, potpis
verzije, paket za prijenos datotekom i primanje na daljinu). Poruke razgovora
iz opisa protokola izvedba u Rustu zna pročitati i napisati, ali sam razgovor
još ne vodi. Uz to ima i vlastite poruke razgovora (npr. `hello`, `request` i
`page`), drukčije od onih u opisu protokola. Što se od toga ujednačuje, još
nije odlučeno.

## Odakle

Protokol je nastao u programu
[goCOP](https://github.com/tkraljevic/goCOP), gdje i danas radi. syncnet
ga izdvaja u biblioteku koju može koristiti bilo koja aplikacija. Opis i
vektori ovdje pokazuju žicu kakva je danas u tom programu. Izvedba u Rustu
nastala je u programu
[List2Cart](https://github.com/tkraljevic/List2Cart).

## Licenca

MIT. Tekst je u datoteci [LICENSE](LICENSE).

Dijelovi ovog projekta razvijeni su uz pomoć alata umjetne inteligencije.
