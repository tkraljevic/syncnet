# Changelog

Hrvatski: [CHANGELOG.md](CHANGELOG.md)

## Unreleased

**Go and Rust**

- When two keys have a membership under the same computer name, the name belongs
  to the one the network key confirmed. The same holds for the author's
  signature. Until now the membership issued first applied. In Rust the rule is
  in the module `names`.

**Go**

- A revocation also takes effect when it arrives after another computer with
  the network key has already renewed the membership. That computer then
  revokes its own renewal too. A computer admitted again after the revocation
  stays in the network.
- On a computer with the network key, `ObnoviClana` also takes the identifiers
  of the revocations the application has shown (`NepotvrdjeniOpozivi`,
  `OznakeOpoziva`). When there is a revocation that was not shown, it returns
  `ErrNeprikazanOpoziv` and issues nothing.
- An unreadable membership or authorization record no longer stops the others
  from being read. It is not valid, and the exchange status reports it.
- Deleting a channel no longer brings back the old content of a record that
  another computer deleted and then wrote again. The record stays deleted, and
  the preview counts it among those that disappear.
- Compacting the ledger no longer blocks other writes while it runs. Versions
  are deleted in short batches, and whatever changed in the meantime is checked
  again. An application that also reads something for compaction can build the
  list in its own transaction (`PopisSazimljivih`, `ObrisiVerzijeUPaketima`).
- **The application must add sentences for 11 new kinds of warnings** in the
  exchange status. All except `clanstva_necitljiva` carry the number of
  computers and up to five names.

  The most important one is `clan_nakon_opoziva`: the computer was revoked but
  still gets into the network, because a membership issued by the network key
  is valid for it. Without that sentence the administrator does not see this.
  If the computer must not stay, revoke it again; if it may, confirm it by
  renewing the membership.

  The others:

  - `ovlast_nakon_opoziva`: despite a revocation, the computer's permission to
    admit members is still valid.
  - `primanje_opozvano`: the computer was admitted again here, but a revocation
    from another computer with the network key covered that too. It has to be
    admitted once more.
  - `dana_ovlast_opozvana`: the same, for a permission to admit members given
    here.
  - `opozvani_ostao`: a computer revoked here, without the network key, is
    still a member. Only a computer with the network key can revoke it.
  - `clanstva_necitljiva`: the list of memberships cannot be read, so it is not
    known who is a member.
  - `potvrda_necitljiva`: a membership or permission from the ledger cannot be
    read and is not valid.
  - `redak_necitljiv`: the same, for a membership or permission from a table on
    this computer.
  - `opoziv_ne_vrijedi`: a revocation from the ledger cannot be read, so it
    revokes nobody.
  - `opoziv_zatvara`: a revocation from a table on this computer cannot be read,
    so the computer it refers to has no access here.
  - `upisi_ne_stizu`: other computers already hold records of this computer
    dated well ahead of its clock, so they will not request new writes until the
    clock catches up. The exchange rule stays the same.
- A new reason why a membership is not valid, `clanstvo_necitljivo`: the
  membership cannot be read, so it is not known whether the computer is a
  member. The application writes the sentence for it too.
- Pairing, or loading an admission confirmation late, no longer gives everyone
  back a computer's old address or name. What is learned that way stays on this
  computer for the first connection, and enters the ledger only after an
  exchange, as an addition to what the others already have. A computer that was
  in no network is still recorded right away.
- **The application must add two local tables** before upgrading, otherwise
  membership renewal fails. They go neither into the ledger nor into the
  exchange:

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
