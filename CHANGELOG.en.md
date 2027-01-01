# Changelog

Hrvatski: [CHANGELOG.md](CHANGELOG.md)

## v0.1.0-alfa

First release. Implementations in Go and Rust, a protocol description and
shared test vectors.

**Go** (`github.com/tkraljevic/syncnet/go`)

- Pairing with a code that two people confirm, network membership,
  permission to admit members, and revocation.
- A ledger of edits in SQLite, with the author's signature on each version.
- Exchange in the local network, through a known address, through a tunnel,
  and directly over the internet with a rendezvous.
- Content by fingerprint and a file transfer bundle.

**Rust**

- The same foundations: keys, pairing, membership, signal, hole punching,
  version signature, file transfer bundle and the check of a received
  version.
- Rust does not run the conversation between computers or the ledger yet.

**Known limitations**

- The names in the public Go interface are Croatian and may still change.
- The application must create the tables for the Go package `sync`.
- While a computer waits for pairing, its name and application release are
  visible even before the code. Other limitations are in the
  [threat model](docs/THREAT-MODEL.md).
- No external security review has been done.
