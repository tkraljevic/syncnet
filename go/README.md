# syncnet za Go

English: [README.en.md](README.en.md)

Izvedba syncneta u Gou. Modul je `github.com/tkraljevic/syncnet/go`.

> **Alfa.** Imena javnog sučelja još nisu konačna i mijenjat će se.
> Oznake izdanja modula imaju oblik `go/v0.1.0-alfa`.

## Odakle

Kod je izvučen iz programa [goCOP](https://github.com/tkraljevic/goCOP) na
commitu `2808ad84`, bez preimenovanja. Imena funkcija i tipova ostala su
kakva su bila u goCOP-u (npr. `PostaviProtokol`, `Ograda`), da se u istom
koraku ne mijenjaju i ponašanje i imena. Promijenjeni su samo putanje
uvoza, imena paketa i ono što je trebalo da modul stoji sam. Poslije toga su
prenesene izmjene do goCOP-a `v0.0.101-alfa`.

| Paket | Što je u njemu | U goCOP-u |
|---|---|---|
| `.` (`syncnet`) | prijenos: ključevi, uparivanje, TLS, QUIC, signal, tunel | `internal/razmjena` |
| `ledger` | knjiga verzija | `internal/ledger` |
| `sync` | servis: razgovor, pretplate, rupe, članstvo | `internal/peers` |
| `blobs` | sadržaj po otisku | `internal/sadrzaj` |
| `nettest` | veze u memoriji za testove | `internal/mrezatest` |
| `nettest/natsim` | oponašanje NAT-a za testove | `internal/natsim` |
| `internal/adresabaze`, `internal/tailscale` | pomoćni paketi | isto ime |

Paket `sync` ne stvara tablice koje koristi, nego ih mora stvoriti
aplikacija. Kad neko izdanje traži novu tablicu, piše u
[CHANGELOG.md](../CHANGELOG.md). Testovima ih daje `internal/ispitnabaza`.
S `-race` ti testovi na opterećenom računalu traju i oko 20 minuta, pa je u
naredbi niže rok 45 minuta. Dio testova ostao je u goCOP-u; popis i ono što
time ostaje bez pokrića su u
[IZOSTAVLJENI-TESTOVI.md](IZOSTAVLJENI-TESTOVI.md).

## Testovi

```sh
cd go
go build ./...
go vet ./...
go test -race -timeout 45m ./...
```

Testovi vektora čitaju `vektori-zice.json`, `vektori-knjige.json`,
`vektori-vremena-zapisa.json` i `vektori-imena.json` iz mape `vektori` u
korijenu repozitorija.

Vektore knjige piše `TestVektoriKnjige`, a vektore vremena u zapisu
`TestVektoriVremenaZapisa`:

```sh
SYNCNET_VEKTORI_PISI=1 go test ./sync -run TestVektoriKnjige
SYNCNET_VEKTORI_PISI=1 go test ./ledger -run TestVektoriVremenaZapisa
```

Bez `-run` ista varijabla iznova zapiše i vektore žice.
