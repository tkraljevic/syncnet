# Test vectors

A vector is a pair "this input gives exactly these bytes". Another
implementation of the protocol that gets the same bytes from the same input
speaks the same wire.

Code from the program that syncnet grows out of produced the wire and
conversation vectors on 18 Nov 2026. They were extended on 26 Nov 2026 from the same program:
version signature, file transfer bundle and remote admission. The old
vectors did not change. The same holds for the two additions of
28 Nov 2026: two pairing codes for other callee random numbers
(`uparivanje.kodSNulom` and `uparivanje.kodSNajvisimBitom`), and the
version signature edge cases plus two more signed versions
(`potpisVerzije`).
An Ed25519 signature and the JSON encoding give the same output for the
same input, so the vectors can be reproduced: they were produced twice and
were the same both times.

## Fixed input

| What | Value |
|---|---|
| Key seed of A, B and the network | 32 bytes `0x01`, `0x02`, `0x10` |
| Time | `1760000000` (9 Oct 2025 08:53:20 UTC) |
| Session | `00112233445566778899aabbccddeeff` |
| Call secret, answer secret | 32 bytes `0xAA`, 32 bytes `0xBB` |
| Caller's random number, callee's random number | bytes `0x00…0x1f`, `0x80…0x9f` |
| Callee's random number for `kodSNulom` | byte `0x80`, then 31 bytes `0x00` |
| Callee's random number for `kodSNajvisimBitom` | byte `0x80`, 30 bytes `0x00`, byte `0x03` |
| Protocol name | `gocop` |
| Credentials tag | `gocop:vjerodajnice:` |

The application supplies the protocol name and the credentials tag. The
values here are those of the program the protocol started in. Another
application has its own, so it gets different bytes wherever the name or
the tag goes into the computation.

The computer names (`admin-1`, `racunalo-b`), the record (`biljeske`) and
the channel (`primjer/7/2026`) are made up. The person in the version
signature vector is made up too. Some names in the version signature
vectors come from the program the protocol started in: the record types
`users` and `readings`, the record `ocitanje-1`, the channel
`ocitanja/16/2026` and the field `cm` in the payload. Another application
has its own. The vectors added on 28 Nov 2026 have neutral names
(`stavke`, `stavka-2`, `kanal` with U+2028, fields `a` and `b`).

Remote admission has two more fixed inputs: a salt of 16 bytes `0xCC` and
the code `7KQ4-M2XD`.

## vektori-zice.json

- the certificate name (CN) and the URI with credentials;
- ALPN for signal, WEB sync and the probe;
- the discovery probe text and the reply to it;
- pairing: `Hello`, the commitment, the commitment and random number
  messages, the six-digit code, `Confirm`. Also two codes for other callee
  random numbers (see fixed input, field `brojSlusalice`). `kodSNulom`
  starts with a zero (`020062`): an implementation that writes the code
  without leading zeros fails on it. `kodSNajvisimBitom` (`562166`) has a
  digest that starts with the byte `0xc5`: an implementation that reads
  the first four bytes as a signed number fails on it;
- canonical bytes, signature and full record for an authorization, a
  membership signed with the network key, a membership signed by an
  authorized admitter, and a revocation; the revocation identifier;
- the conversation message envelope and the rejection message, with a
  newline at the end;
- rejection codes, capability tags and the negotiation with a computer
  without tags (the tag list also carries one tag of the program itself,
  `dijelovi-karte/1`; in syncnet the application will register such tags).
  Since 26 Nov 2026 the tags also include `potpis-verzije/1`;
- signal: signature prefix, call body, signature, message, frame with a
  4-byte length, heartbeat frame;
- a 60-byte punch for both directions: direction, send key, punch and
  reply with counter 7;
- `posebniZnakovi` (special characters): authorization, membership and
  rejection message with the name `a<b>&c`, and a rejection message with a
  reason that carries U+2028 and U+2029;
- `potpisVerzije`: a version from the ledger that its author, computer A,
  signs. For each version there are the data as they stand in the ledger
  (`ulaz`), the payload as it goes on the wire (`oblikSadrzaja`), its
  SHA-256 (`sadrzaj`), the bytes that are signed, the author key and the
  signature. The versions are:
  - `obicna`;
  - `posebniZnakovi`: payload with spaces, with the characters `<`, `>`
    and `&` and with U+2028, a time with fractions of a second, and other
    values for the remaining fields;
  - `sadrzajSBrojevimaIBijegovima`: payload with spaces, with the numbers
    `1.0` and `1e2` and with the escapes `\u0041`, `\/` and `\u003C`
    (capital C). In the payload form all of this stays as written. An
    implementation that writes a number differently or resolves an escape
    gets a different digest and a different signature;
  - `razdjelnikUPoljima`: U+2028 in `entity_id` and in the channel. In the
    bytes that are signed it is written as `\u2028`.

  Next to them is `rubovi` (edge cases): a table over the version
  `obicna`. Each row has `opis`, `potpis` and `kljuc_autora` as they stand
  with the version, and `ishod` (outcome): `nepotpisana` (unsigned; both
  fields empty), `kriv` (invalid) or `vrijedi` (valid). The program that
  syncnet grows out of computed the outcome with its own version signature
  check. The rows cover these cases: only one of the two fields, an empty
  field next to the other one with a space or a newline, key and
  signature with a space or tab before or after, with a newline (`\n` or
  `\r\n`) after, in the middle or in the padding, without padding and with extra padding, with
  extra bits in the last character, in the URL alphabet, too short and
  too long. They also cover a key signed over another encoding of the same
  bytes (rows `_stari_potpis`), a 32-byte key that is not a point on the
  curve, the identity point in three encodings, a point of order 2 as the
  key, a signature with a non-reduced `s` (`s + L`), a signature whose `R`
  identity is encoded non-canonically (as y + p) and a signature with the
  highest bit set.

  Go checks Ed25519 without the cofactor, requires `s < L` and compares
  `R` byte by byte. So a non-canonical `R` is invalid, and the order 2 key
  with `R` = identity and `s = 0` gives `kriv`. A check with the cofactor
  would give `vrijedi` for the same row. The outcome of that row depends on
  the message, so with another protocol name it can be different.

## vektori-razgovora.json

Conversation messages as they go on the wire, each one in an envelope and
with a newline at the end: `frontier` (with and without capability tags),
`granica-odbijenih` (rejected frontier), `rupe` (gaps), `delta` (full and
empty), `zelje` (wants), `sadrzaj` (content) and `done`. Next to them: one
version and the credentials of computer A, the same ones that the wire
vectors put into the certificate; a delta with a version whose payload
carries `<`, `>` and `&`; and `sadrzajBezKanala`: a content item in the
common channel, in which the field `kanal` is omitted.

Since 26 Nov 2026 the file also holds:

- `deltaSPotpisom`: a delta with a version that carries the author
  signature (`potpis` and `kljuc_autora`), as it goes to a computer with
  the tag `potpis-verzije/1`. The signature covers the form from the
  vector `potpisVerzije`;
- `cop`: the parts of the file transfer bundle that are signed or
  fingerprinted: records, the content list, the release fingerprint, the
  canonical encoding of the manifest, the signature with key A, and the
  manifest. All of this twice: for a bundle without gaps (revision 3) and
  for one with gaps (revision 4);
- `primanje`: remote admission of a new computer: the code that a person
  copies, the proof key, the new computer's request (bytes, proof and
  signature with key B) and the admitter's confirmation. The proof key is
  scrypt (N = 2^16, r = 8, p = 1) over the code (without the hyphen) and the
  salt, with the prefix `gocop-primanje/1|`.

Since 23 Dec 2026 the file also holds `frontierSaSatom` and
`frontierNemoguciSat`: the same message as `frontier`, with the sender's
clock in the field `sat`. In the second one the clock is outside the possible
years, so it reads the same as `frontier`.

## vektori-knjige.json

What the version ledger answers for given rows. The Go module in this
repository produced these vectors, last on 25 Dec 2026. The time `ulaz.sada` is
the same as in the other vectors, and this computer is `racunalo-a`. The
names and payloads are made up. Results refer to versions by their id
(`version_id`).

- `shema`: columns of the table `record_versions` and the indexes made with
  `CREATE INDEX`. Both implementations must be able to open the same
  database, so the table must be the same. The text of the SQL statement
  may differ, but the name, columns, condition and uniqueness of every index
  must be the same. An application may add its own indexes, but not under a
  name from this list;
- `kljucGranice`: the frontier key for an author and a channel;
- `provjeraPrimljene`: edge cases of the check of a received version, with
  the clock at `ulaz.sada`. The outcome is `prima` (accepted),
  `bez-oznake` (version id, entity or entity id is missing),
  `oblik-oznake` (malformed id), `oblik-autora` (the character `|` in the
  author or the channel), `vlastita-unaprijed` (own version ahead of the
  clock), `iz-buducnosti` (from the future), `vrijeme-izvan` (created at a
  time outside the years 1 to 9999 in UTC) or `zapis-ispred` (the time in the
  record is far ahead of the id). When more than one reason applies, they are
  checked in exactly this order: only a version whose id is in order, so one
  with either of the last two reasons, may enter the rejected frontier. A row
  without `created_at` has a valid time. Only the type `ulaz.vrstaSVremenom`
  carries a time in the record, in the payload field `ulaz.poljeVremena`. A
  row without `payload` has no payload;
- `knjiga`: the rows for the next three parts. The time is RFC 3339, and it
  is written to the database as described below. The payload is text. Some
  rows are invalid. A malformed id, the character `|` or an empty entity
  could have been stored before receiving checked for it, and receiving
  still does not look at a payload that is not JSON;
- `granica`: the frontier of that ledger. It looks only at the form and the
  time of the id and at the character `|` in the author and the channel. A
  key without any such version is not in it. So a version without an
  entity, or with a payload that is not JSON, moves the frontier although it
  is not sent;
- `delte`: what is sent to the other side for its frontier (`granica`) and
  its wants (`kanali`; `null` means everything). The delta starts from the
  first key strictly after `pocetak` and wraps around; `null` means
  from the first key. The empty string is not the same as `null`: it is the
  key of an author without a name in the empty channel. `iduciPocetak` is the
  `pocetak` of the next delta for the same side: the key of the last version
  sent when the delta was cut, otherwise `null`. These examples have no gap
  filling; it is in `delteSPopunom`. The last examples are one full
  circle of messages when the other side stores nothing. `najviseKljucu` is the
  most versions per key and `ogradaBajtova` is the largest delta.
  `procitano` is what the ledger returns, in order, `poslano` is what goes
  on the wire and `neispravne` is what is skipped. A version is invalid when
  it does not pass `provjeraPrimljene` or its payload is not JSON.
  `skraceno` means that the byte limit cut the delta. Processing stops at
  the first valid version that does not fit, so invalid versions after it
  are not listed;
- `delteSPopunom`: the same, when the other side also asks for gaps (`trazi`,
  per key the range after `od` up to and including `do`). It wants all
  channels, and at most 5000 versions go per key. This computer vouches for
  everything it has. The start and the next start have three parts (section
  14.1): `redovni` and `popuna` are the keys after which each part starts, and
  `popunaPrva` means that gap filling goes before the regular part. `procitano`
  is already in that order. Gap filling with only invalid versions sends
  nothing, but it counts as present, so after a cut delta it swaps places like
  any other gap filling. The last examples are messages one after another,
  until the starts repeat, when the other side stores nothing;
- `oblikZaSlanje`: a version as it goes on the wire. Empty means that it is
  not sent;
- `primanje`: a batch that arrives at a ledger with one row, the number of
  versions stored and the database afterwards. `vrsta_created_at` is
  `typeof(created_at)`. The same batch a second time stores nothing. The
  column `primljeno` is not in the result, because it holds the receiver's
  real clock, in the same form as `created_at`. A computer's own
  signed version gets the same time in both columns when it is written.
  `NULL` is in a computer's own version written without a signature and in
  versions older than that column;
- `vrijeme`: `vlastita` is what the database holds for a computer's own
  signed version made when the clock showed `sat`. `citanje` is how a text
  already in `created_at` is read; `greska` means that the version cannot be
  read;
- `sazimanje`: what compaction deletes from the given ledger. The rules are
  below.

Compaction deletes a version whose `created_at` is strictly before
`starijeOd`, unless it is:

- the last version of its record (`entity` and `entity_id`), or the last
  among those that count for the frontier;
- the highest version of its author and channel, or the highest among those
  that count for the frontier;
- a version of a record whose `entity_id` is in `cuvajZapise`, whatever its
  entity;
- a lost correction whose id is not in `pregledano`. That is a version whose
  `supersedes` is greater than its own `version_id` and equal to the last
  version of the record: it was written to replace a version from a computer
  whose clock was ahead, so it stayed before that version in the order. Once
  the record gets a newer version, the correction is no longer lost;
- the last one in a group that a rule in `zadrziPo` keeps. A group is the
  versions of the same record of type `entity` in the same channel, with the
  same value at the JSON path `put`, live and archived separately. Versions
  without that value form one group together. With the path `$` the payload
  is compared as written, so an object and a string holding the same text
  are not one group. A version whose payload SQLite cannot read
  as JSON (also one nested too deeply) is grouped only with those that have
  the same payload. In a group too, the last among those that count for the
  frontier is kept besides the last one;
- of type `entity` from a rule in `zadrziPo` whose `put` is empty. That type
  is not compacted at all.

When the last version is from the future, other computers would not accept it
today. The last one they do accept is therefore kept besides it, so a
computer that has just joined gets the record at once, and deleting invalid
versions leaves something to restore the record from. Once the time of the
last version comes, the next compaction keeps only that one.

Four more things to watch:

- **Delta order.** Frontier keys go in byte order, so `racunalo-a1` comes
  before `racunalo-a|primjer/7/2026`. Versions with the same key go in id
  order. When a key reaches `najviseKljucu` without a single valid version,
  reading continues, `najviseKljucu` versions at a time, until a valid one
  is found or the key ends, at most 20 times. The versions read that way
  are added at the end of the delta.
- **How the byte limit is measured.** Add up the lengths of the versions in the
  form in which they are sent, plus one byte each for the comma. The first
  valid version always goes.
- **Time in the database.** `created_at` is the text `2025-10-09
  08:53:21.12 +0000 UTC`: always UTC, fractions of a second without
  trailing zeros, and no fraction when it is zero. A version without a
  creation time has `0001-01-01 00:00:00 +0000 UTC`. Compaction compares
  times as text, so another form in the same database would give a wrong
  result.
- **The payload in the database** stays as it arrived, with its spaces. It
  is compacted only when it is sent.

The frontier and the form for sending use the computer's real clock. That
is why ids from the future in the ledger carry the year 2100, and only
`provjeraPrimljene` checks the five-minute edge.

## vektori-vremena-zapisa.json

Which versions are accepted when a record carries its own time in the payload
(`PROTOCOL.md`, section 11, "Time in the record"). The Go module in this
repository produced them on 25 Dec 2026. Go and Rust read the same file.

`ulaz` gives the only record type for which a time is set (`vrsta`), the payload
field that holds it (`polje`, RFC 3339) and how far ahead of the identifier it
may be (`najviseUnaprijedMs`). The outcome is `prima` (accepted) or
`zapis-ispred` (record ahead of its identifier). It is the same when the
receiver's clock is a hundred years later. A time that is not RFC 3339 text is
not read, so such a version passes.

## vektori-imena.json

Which key a computer name belongs to when memberships give it to several keys
(`PROTOCOL.md`, sections 7 and 11). The Go module in this repository produced
them on 2 Jan 2027. Go and Rust read the same file.

There are no bytes here: keys are letters, and times are whole days from the
present moment. Each implementation signs the memberships and revocations
itself, with its own keys. All memberships are under the same name. The order
in the list is the order of the version identifiers.

- `ulaz`: from which day to which day the authorizations of the admitters
  `primatelj` and `drugi-primatelj` hold;
- `clanstva` (memberships): the key, who issued it (`mreza`, the network key,
  or an admitter), `od` is `issuedAt`, `do` is `expiresAt`, and `null` means no
  expiry;
- `opozivi` (revocations): `do` is the revocation's `issuedAt`, `kad` is
  `opozvanoAt`, `izdao` is the signer. With the kind `ovlast`, `kljuc` is the
  name of the admitter whose authorization is revoked. Some are signed by a key
  that may not revoke;
- `ime`: the key the name belongs to, or `null` when no membership is valid;
- `potpis`: the keys whose signature on a version under that name counts;
- `pokazano` (shown): whether a computer that proves that key and shows that
  membership, which is not in the ledger, is let in. There are no other known
  computers.

The first examples have their outcome written by hand. Those described as
`slučajni` (random) come from a random choice with a fixed seed, and Go
computed their outcome.

## The Rust implementation

Rust checks all the vectors from `vektori-zice.json` and
`vektori-razgovora.json`. It has no ledger yet, so from `vektori-knjige.json`
it reads only `provjeraPrimljene`, in `rust/src/wire/received.rs`. It checks
`vektori-vremena-zapisa.json` in `rust/src/wire/record_time.rs` and
`vektori-imena.json` in `rust/src/names.rs`. `rust/src/wire/vectors.rs` says for each
vector which test checks it. The same file holds the list of what Rust
cannot produce, by name and with a reason, and today that list is empty.
The test fails if `vektori-zice.json` or `vektori-razgovora.json` holds a
vector that is on neither list.

All rows of the version signature edge case table give the Go outcome in
Rust.

## Characters <, > and &

In JSON the characters `<`, `>` and `&` in text are written as `\u003c`,
`\u003e` and `\u0026`. The vectors show this in three places:

- in the canonical bytes that are signed: the name `a<b>&c` is signed as
  `a\u003cb\u003e\u0026c`;
- in the message envelope (the reason in the rejection message);
- in the version payload: `sadrzajSPosebnimZnakovima` is the payload as
  the author gave it, and `deltaSPosebnimZnakovima` is the same version as
  it goes on the wire.

An implementation that writes these characters literally gets different
bytes, so its signature is not valid for a name that contains them.

The same holds for U+2028 and U+2029, which are written as `\u2028` and
`\u2029`.

## What the vectors do not cover

STUN, the QUIC session and its control stream, the messages `odziv` and
`sinkro`, registration at the rendezvous server, and the network key
backup. The full certificate is not a vector, because its serial number
and expiry depend on the clock.

For the version signature the vectors show the bytes and the outcome of
the signature check alone. They do not cover a signed bundle line, or the
receiver's decisions that depend on the ledger: a membership that arrives in the same
delta, the stricter rule for an unsigned version from a computer with the
tag `potpis-verzije/1`, and signature backfill. There is also no vector
for a payload with a repeated key.
