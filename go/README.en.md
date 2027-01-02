# syncnet for Go

Hrvatski: [README.md](README.md)

The Go implementation of syncnet. The module is
`github.com/tkraljevic/syncnet/go`.

> **Alpha.** The names in the public interface are not final and will
> change. Module release tags look like `go/v0.1.0-alfa`.

## Origin

The code was extracted from the program
[goCOP](https://github.com/tkraljevic/goCOP) at commit `2808ad84`, without
renaming. Function and type names are the same as in goCOP (for example
`PostaviProtokol`, `Ograda`), so that behaviour and names do not change in
the same step. Only import paths, package names and what the module needed
to stand on its own were changed. Names and comments are in Croatian. Later
changes, up to goCOP `v0.0.101-alfa`, were carried over afterwards.

| Package | What it holds | In goCOP |
|---|---|---|
| `.` (`syncnet`) | transport: keys, pairing, TLS, QUIC, signal, tunnel | `internal/razmjena` |
| `ledger` | ledger of versions | `internal/ledger` |
| `sync` | service: conversation, subscriptions, gaps, membership | `internal/peers` |
| `blobs` | content by hash | `internal/sadrzaj` |
| `nettest` | in-memory connections for tests | `internal/mrezatest` |
| `nettest/natsim` | NAT simulation for tests | `internal/natsim` |
| `internal/adresabaze`, `internal/tailscale` | helper packages | same name |

The `sync` package does not create the tables it uses; the application has
to create them. When a release needs a new table, it says so in
[CHANGELOG.en.md](../CHANGELOG.en.md). The tests get them from
`internal/ispitnabaza`. With `-race` they can take about 20 minutes on a busy
computer, so the command below sets a timeout of 45 minutes. Some of the tests
stayed in goCOP. The list, and what is left without coverage, is in
[IZOSTAVLJENI-TESTOVI.md](IZOSTAVLJENI-TESTOVI.md) (in Croatian).

## Tests

```sh
cd go
go build ./...
go vet ./...
go test -race -timeout 45m ./...
```

The vector tests read `vektori-zice.json`, `vektori-knjige.json`,
`vektori-vremena-zapisa.json` and `vektori-imena.json` from the directory `vektori` in the repository root.

`TestVektoriKnjige` writes the ledger vectors, and `TestVektoriVremenaZapisa`
the vectors for the time in the record:

```sh
SYNCNET_VEKTORI_PISI=1 go test ./sync -run TestVektoriKnjige
SYNCNET_VEKTORI_PISI=1 go test ./ledger -run TestVektoriVremenaZapisa
```

Without `-run` the same variable also rewrites the wire vectors.
