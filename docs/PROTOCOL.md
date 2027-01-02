# syncnet: protocol description (draft)

This is the English translation of [PROTOKOL.md](PROTOKOL.md). Where the two differ, the Croatian text is the reference.

Draft of 18 Nov 2026. It describes the wire as spoken today by the code
that syncnet grows out of. It is not finished and may change.

This description is for anyone who writes another implementation, or an
application on top of the library. It says what travels between
computers, in what order and in what form. It does not say how the
library does this internally.

Where the description and the code disagree, the code wins. Fixed inputs
and exact bytes for checking another implementation are in the test
vectors (folder `vektori`).

## 1. Overview

Each computer has its own database and its own key. None of them is the
source of truth. Computers of the same network talk in pairs from time to
time and give each other what the other does not have yet.

Everything that is shared is written as a sequence of **versions**. Each
edit of a record is a new version, and a deletion is a version marked to
say that the record was removed. Versions are not changed or deleted in
transit.

Trust has three layers:

1. **Pairing.** Two people on two screens see the same six-digit code and
   both confirm.
2. **Membership.** A computer is a member of the network when it has an
   attestation signed by the network key, or by the computer key of a
   computer that the network authorized to admit members.
3. **Revocation.** A signed record that cancels a membership or an
   authorization.

Exchange happens only between members of the same network. The draft in
section 7 adds one exception: a grant holder, which may only receive part
of the channels.

## 2. Terms

| Term | Meaning |
|---|---|
| computer (node) | one installation of the application: its own database, its own key and name |
| computer name | the text by which the computer is called in the network; must not contain `\|` |
| version | one immutable record of the state of one application record |
| version identifier | UUIDv7; the order of identifiers is the order of creation by the author's clock |
| author | the name of the computer where the version was created |
| ledger | all versions that a computer holds |
| surface | the state of records that the application shows; it builds it from the versions in the ledger (section 11, "Conflict between two edits") |
| channel | text that splits versions into groups; all members hold the empty channel |
| frontier key | `autor` for the empty channel, otherwise `autor\|kanal` |
| frontier | for each frontier key, the highest version identifier the computer has |
| delta | versions above the other side's frontier, in the channels the other side wants |
| fingerprint | SHA-256 of bytes, 64 lowercase hex characters |
| caller, callee | who opened the connection and who accepted it |

## 3. What the application provides

The library has no defaults of its own. The application sets:

| What | Where it is used |
|---|---|
| protocol name | certificate name, discovery, pairing, signal signatures, version signature, punch keys, ALPN |
| format tags | credentials in the certificate, remote admission request and confirmation, network key backup |
| ports | exchange, pairing, discovery, WEB sync |
| record types and their schemas | the `vrste` field in the frontier |
| meaning of channels | to the library a channel is only text |
| the channel wants rule | what is sent and what is received |
| extra capability tags and steps | extensions of the conversation |
| the record type that carries memberships | author signature: which key may write under which name (section 11) |
| record types that carry a time in the payload, and how it is read | which versions are not accepted (section 11, "Time in the record") |
| surface rule | which of several versions of the same record is visible (section 11, "Conflict between two edits") |

The **protocol name** has at most 32 characters: lowercase letters and
digits, with a hyphen only between them. Computers with different
protocol names cannot pair or exchange: the name goes into the
certificate, the pairing code, the signal signatures and the version
signature.

Other signatures do not carry the protocol name. Membership,
authorization, revocation, renewal request and remote admission request
sign exactly the bytes that section 7 gives, and the bundle signs the
bytes from section 17. An implementation that adds the protocol name to
these bytes gets a signature that the other side does not accept.

Two applications must not share a protocol name. A test network of the
same application takes a different name, e.g. with the suffix `-sim`.

## 4. Keys and how a key is written

- The computer key is Ed25519. It is kept in a file next to the database,
  never in the database, so a copy of the database does not carry the
  computer's identity.
- The network key is Ed25519. Only the computers that may admit members
  hold the private part. Every member holds the public part.
- A public key is written everywhere as standard base64 with padding (44
  characters for 32 bytes). This is the canonical key text: no newlines,
  and the bits of the last character that carry no data are zero.
- An Ed25519 signature is verified everywhere as in the Go standard
  library (`crypto/ed25519`), without the cofactor. A signature whose `s`
  is not less than the group order L is invalid. `R` from the signature
  is compared byte by byte with the computed one, so `R` is invalid even
  when the same point is written with other bytes. A key is not rejected
  when its point has small order, nor when its 32 bytes are not reduced
  (y is not less than p). These are the bytes of the point, not the key
  text from the item above. An implementation that verifies with the
  cofactor or rejects such keys may give a different outcome for the same
  bytes.

## 5. TLS

All exchange and pairing connections go over TLS 1.3.

- Both sides present a certificate. The certificate is self-signed with
  the computer key. There is no trusted issuer: the key is what is
  trusted.
- The certificate name (CN) is `<protokol>-sync`.
- In exchange, in signal and in WEB sync, the side that receives a
  certificate checks, in order: that the key is Ed25519, then that the CN
  is correct. A certificate with a different CN means a different network
  or a different application, and the connection is closed without a
  message.
- In pairing, only the key is read from the certificate, and it must be
  Ed25519. The CN is not checked there. A different application shows up
  in the `protocol` field of `Hello` (section 6). By then each side has
  already sent its own `Hello`.
- In exchange, the certificate carries **credentials**: the computer's
  JSON `{"clanstvo": …, "ovlast": …}` (membership, authorization), in the
  SAN field as the URI `urn:<oznaka vjerodajnica><base64url bez dopune>`
  (credentials tag, then base64url without padding). At most 16 KiB is
  read. Pairing goes without credentials. A computer that is not a member
  but has a sharing grant carries it under the key `dijeljenje`
  (section 7, draft).
- On the TCP connections of exchange and pairing, ALPN is not set. Signal
  has ALPN `<protokol>-signal/1`, and WEB sync `<protokol>-web/1`.

The **caller** knows which key the other side must prove: it takes it
from the other side's membership, not from a record about it that
circulates in the network. It checks the other side in the middle of the
handshake, before it sends its own certificate. This way a computer that
falsely answers at a known address does not get someone else's
membership.

After the handshake, the **callee** checks that the key belongs to a
member: either it has a valid, unrevoked membership of that network under
that name, or the credentials from the certificate lead to the network
key. A computer that fails this check gets its connection closed without
a message. The exception is WEB sync: there a non-member gets code
`0x0104` and the whole session is closed.

## 6. Pairing

Pairing is a separate TLS connection, without credentials. Messages are
JSON objects, one after another.

1. Both sides send `Hello`:

   | Field | Type | Meaning |
   |---|---|---|
   | `protocol` | text | protocol name; must be the same |
   | `deviceId` | text | computer name |
   | `name` | text | display name for people |
   | `version` | text | application release |
   | `meta` | map text → text, omitted when empty | what the application wants to report before the decision; claim, not proof |
   | `sas` | integer | code agreement revision; must be at least 2 |

2. Code agreement with commitment. Each side picks a random 32-byte
   number.
   - the caller sends `{"obveza": …}`, where the commitment is
     SHA-256(`<protokol>-pair-commit-v2|` ‖ caller's random number);
   - the callee sends `{"broj": …}`, its own random number;
   - the caller sends `{"broj": …}`, its own random number;
   - the callee checks that the random number matches the commitment.

   In JSON the bytes are standard base64 with padding (32 bytes are 44
   characters). The other side cannot read text without padding or in the
   URL alphabet, and pairing fails.
3. Six-digit code. Compute SHA-256 over, in order:
   `<protokol>-pair-v2|`, the smaller public key, the larger public key,
   the caller's random number, the callee's random number. The keys are
   the raw 32 bytes: the computer's own key and the key from the other
   side's certificate, not the text from section 4. They are compared and
   concatenated as bytes. The random numbers are also the raw 32 bytes,
   not their base64. The same holds for the random number in the
   commitment from step 2. The first four bytes of the digest are read as
   an unsigned number (big-endian), the remainder of division by
   1 000 000 is taken, and it is written with six digits, with leading
   zeros. Test vector `uparivanje.kodSNulom` gives a code that starts with
   zero (`020062`). An implementation that writes the code without leading
   zeros fails on it. Vector `uparivanje.kodSNajvisimBitom` has a digest
   that starts with byte `0xc5`, so an implementation that reads the
   number as signed fails on it.
4. Both people compare the code and confirm. Each side sends
   `Confirm`: `{"approved": true|false, "payload": …}`. Nothing is stored
   until both sides confirm.

   The side that admits the other one to the network sends its `Confirm`
   only after the other side's `Confirm` with `approved` true has arrived.
   Only then does it issue the membership, record it and send it. If the
   other side is already a member or is in another network, no membership
   is issued. It is a member when its `mine` field shows a membership
   that is valid and not revoked, for its name and for the key it proved
   in the handshake. If the computer has lost the right to admit in the
   meantime, it confirms without `for_you`. When the other side refuses, or
   recording fails, the answer is `approved` false. A recorded membership
   stays even if the connection breaks after that, and pairing again hands
   over the same one as long as its expiry is not near.

   The time limit for confirming is 120 s from the decision of the person
   on that side. Within it, the side that does not wait sends its
   `Confirm` and receives the other's. The side that admits receives the
   other's within it, and has a new 120 s to send its own. The side that
   does not wait sends nothing more after its `Confirm`, and closes the
   connection as soon as it has read the other's. The side that admits
   therefore checks, before issuing, whether the connection is still open.
   If it is not, nothing is issued. After sending, it waits at most 5 s for
   the connection to be closed properly; if that does not happen, it does
   not know whether the membership arrived.

   A computer that is already in that network and gets a newer membership
   in `for_you` records it when it is valid for its name and key.

   So that the two sides do not wait for each other, a caller that may
   admit members announces this in its `Hello`: `meta` has the key `prima`
   with the value `1`. Any non-empty value counts as the announcement.
   That name in `meta` belongs to the protocol, so the
   application must not use it for its own data. The caller waits only if
   it announced this. The callee waits only if the caller did not announce
   it. The side that does not wait sends `Confirm` as soon as its person
   decides, and without `for_you`. The callee announces nothing, because
   anyone who connects gets its `Hello`. The announcement is a claim and
   grants no right. A program that does not know it always sends first.

`payload` in `Confirm` carries what pairing hands over. It is a JSON
object, and empty fields are omitted:

| Field | Type | Meaning |
|---|---|---|
| `network_name` | text | network name |
| `network_key` | text | network public key (section 4) |
| `mine` | membership (section 7) | the sender's membership |
| `for_you` | membership (section 7) | membership for the other side; only when the sender may admit members, the application allows it and the other side has already confirmed |

When `approved` is false, `payload` is omitted. When the sender has
confirmed but is not in any network, goCOP sends `"payload":null`. The
receiver must read `null` as an empty object.

Limits: `Hello` 64 KiB, code step 4 KiB, `Confirm` 1 MiB.

Note: both sides send `Hello` (computer name, display name, release and
`meta`) before the code agreement. While a computer waits for pairing,
anyone who connects to the pairing port gets this data, even without the
code. In version 1 this stays as a known limitation
([THREAT-MODEL.md](THREAT-MODEL.md), section 4, limitation 1).

## 7. Membership, authorization and revocation

All three records are signed with Ed25519. The signature covers the
**canonical bytes**: compact JSON with the fields in exactly this order,
with times as whole seconds of Unix time. The signature is written as
standard base64.

Canonical JSON is what Go (`encoding/json`) writes: no whitespace, and the
characters `<`, `>` and `&` in text are written as `\u003c`, `\u003e` and
`\u0026`. The characters U+2028 and U+2029 are also written as escapes
(section 9). Another implementation must write the same, or the signature
is invalid for a name that contains such a character.

### Authorization

An authorization gives a computer the right to admit members. Only the
network key signs it.

Record fields: `network`, `deviceId`, `deviceKey`, `issuedBy`, `issuedAt`,
`expiresAt`, `signature`.

Canonical bytes:

```json
{"v":"ovlast/1","network":"…","deviceId":"…","deviceKey":"…","issuedBy":"…","issuedAt":1760000000,"expiresAt":1760003600}
```

### Membership

Record fields: `network`, `deviceId`, `deviceKey`, `issuedBy`, `issuedAt`,
`expiresAt`, `signature` and, only when an authorized admitter signed it,
`primatelj` (its full authorization).

Canonical bytes when the network key signs:

```json
{"v":1,"network":"…","deviceId":"…","deviceKey":"…","issuedBy":"…","issuedAt":1760000000,"expiresAt":1760003600}
```

Canonical bytes when an authorized admitter signs (the `ovlast` field is
the signature of its authorization):

```json
{"v":2,"network":"…","deviceId":"…","deviceKey":"…","issuedBy":"…","issuedAt":1760000000,"expiresAt":1760002800,"ovlast":"…"}
```

In the record, times are in RFC 3339 form. In the canonical bytes they are
whole seconds. So the time is truncated to the second when the record is
issued.

For a membership signed by an authorized admitter, these rules also hold:

- its authorization must be valid at the membership's `issuedAt`;
- the membership must not last longer than the authorization;
- `issuedAt` must not be more than one hour ahead of the clock of whoever
  checks it;
- the membership's `issuedBy` must be the authorization's `deviceId`.

An authorization has no grace period: it is not valid before `issuedAt` or
after `expiresAt`.

`expiresAt` with the zero time `0001-01-01T00:00:00Z` (-62135596800 in the
canonical bytes) means that the record does not expire. Only this time
means "no expiry": `1970-01-01` and earlier times mean that the record
expired long ago. A membership with no expiry issued by an authorized
admitter lasts longer than any authorization that expires. Whether
`expiresAt` is before `issuedAt` is not checked: such a record is also
valid until its `expiresAt`, like any other. At its `issuedAt` such a
membership has already expired, so it does not bind the key to the
version's author signature (section 11, "Author signature").

A membership is valid when: the signature is valid, the network is the
right one, the computer key is the one proven in TLS, `network` and
`deviceKey` are written as canonical key text (section 4), it is not
revoked and it has not expired. An expired membership stays valid for
exchange for another 30 days of grace period, so that expiry alone does
not break up the network.

A membership issued by an authorized admitter is also invalid when the
authorization in its `primatelj` field is revoked. That is a revocation of
kind `ovlast` for that authorization's `deviceKey`, signed by the network
key, with an `issuedAt` equal to or later than the authorization's
`issuedAt`. So revoking an authorization also cancels all memberships that
the admitter issued with it, including those that have not yet expired.

When valid memberships with different keys exist for the same computer
name, the name belongs to one key, in this order:

1. the key that has a valid membership signed by the network key;
2. the key to which the network key ever issued a membership under that
   name, as long as it has any valid membership. The one signed by the
   network key may have expired, but must not be revoked;
3. the key from the membership issued first (earliest `issuedAt`).

When two keys are in the first or the second row, the name belongs to the
one that was issued a membership by the network key, not revoked, earlier.
When memberships were issued at the same moment, the earlier one is the one
whose version has the smaller version identifier. Of the valid memberships
with the key the name belongs to, the one issued last is used. The outcome
does not depend on the order in which the records arrived.

The admitter writes the time of issue itself and may not know of the
computer with that name. So that time does not decide while one of the keys
is confirmed by the network key. Computers that only authorized admitters
let in are still told apart by the third row.

The same rule holds for a membership that a computer shows in its
certificate and that is not in the ledger yet:

- a membership signed by the network key is judged as if it already were in
  the ledger;
- a membership issued by an authorized admitter does not give a name that by
  the ledger belongs to another key, nor a name that another known computer
  has.

In its certificate a computer shows its last membership signed by the
network key until that one expires, also when it has a newer one from an
authorized admitter. When there is none, it shows the last one that is
valid.

The test vectors for this rule are in `vektori-imena.json`.

The signature is checked when the membership is used, not when the record
arrives. The computer looks at all memberships it knows, including those
from deleted versions. So a version that deletes a membership record does
not end the membership. Only a signed revocation and expiry end a
membership.

### Revocation

Record fields: `id`, `vrsta` (kind: `clanstvo` or `ovlast`), `nodeId`,
`publicKey`, `issuedAt`, `opozvanoAt`, `opozvao`, `potpisnik`, `potpis`.

Canonical bytes:

```json
{"v":"opoziv/1","vrsta":"clanstvo","nodeId":"…","publicKey":"…","issuedAt":1760000000,"opozvanoAt":1760000060,"opozvao":"…","potpisnik":"…"}
```

A revocation cancels the attestation of that key issued at the time
`issuedAt` and all older ones. The exception is a membership issued by an
authorized admitter. Any revocation of membership for that key signed by
the network key or by that admitter cancels it, regardless of `issuedAt`.
Otherwise an admitter that the revocation has not yet reached would issue
the revoked computer a new membership with a later `issuedAt`.

The network key may revoke a membership. When an authorized admitter
issued the membership, that admitter may also revoke it. Only the network
key may revoke an authorization.

The revocation identifier (`id`) is written as
`<vrsta>:<publicKey>:<issuedAt>:<prvih 8 bajtova SHA-256 potpisa, heks>`.
The digest is computed over the signature bytes, not over their base64
text.

A revocation travels and is received like any other record, and it cannot
be withdrawn: a version that deletes it does not cancel it. On use, the
computer looks at all revocations in the ledger whose record identifier
starts with `<vrsta>:<publicKey>:` and whose payload carries the same kind
and the same key. The rest of the identifier and the `id` field are then
ignored. A revocation under an identifier that does not start this way
revokes nothing. A revocation is valid when `potpisnik` is a key that may
revoke and the signature is valid for that key.

A revocation and a membership are valid by their own signature, not by the
author of the version that carries them. When that version does not enter
the ledger, the computer writes a valid revocation or membership from it
as its own version, so it takes effect at once and travels on. A
membership is written this way only if the ledger has neither the same one
nor one for the same name and key that was issued at the same time or
later and is still valid. Memberships that differ only in how they are
written are the same one: times are compared to the second and the
signature by its bytes. A membership whose expiry is before its issue time
is not written, and neither is a membership or a revocation with a time
outside the years 1 to 9999 in UTC. A record already in the ledger does
not change.

The computer writes a revocation, a membership or a grant to admit members
even when the ledger record under the same id has a newer schema. The
record with the newer schema stays in the ledger, and the signature decides
what is valid. An older program does not change any other record with a
newer schema.

The same holds for application records that the application has registered
as standing on their own (`PrijaviSamostalne`), for example a decision signed
with the network key. The application says whether such a record is valid.
The computer writes it as its own version in the shared channel only if the
ledger does not have the same one, and also when the record under the same
id has a newer schema. For such records, compaction must compare the whole
payload, not only the signature in it.

### Renewal

A computer whose membership has less than 30 days left writes a renewal
request, signed with its own key. The request travels as an ordinary
record, so it also arrives through intermediaries. A computer that may
admit members issues a new membership for the same key.

Canonical bytes of the request:

```json
{"v":"obnova/1","nodeId":"…","publicKey":"…","network":"…","kad":1760000000,"ovlast":false}
```

Record fields: `nodeId`, `publicKey`, `network`, `kad` (RFC 3339),
`ovlast` (omitted when `false`) and `potpis` (standard base64). The record
identifier is the computer name.

`ovlast` is `true` when the computer knows its own authorization to admit
members that the network key signed and that is not revoked, even when it
has expired. The computer with the network key then renews the
authorization along with the membership. A computer without the network
key also requests renewal when its membership is in the grace period, and
when its authorization expires in less than 30 days or has expired. It
requests after a successful exchange, at most once a day.

A request is taken into account only when it is not deleted, when it is
for this network and when the key in `publicKey` signed it. Of several
requests from the same computer, the last one counts. A new membership is
issued only when the membership that is valid for that name has the same
key.

**Renewal and a revocation that arrives after it.** A renewal carries a
later `issuedAt` than a revocation the computer did not know about yet, so
that revocation does not cover it. A computer with the network key
therefore remembers, only for itself, which membership or authorization it
renewed and what the renewal continued. When it learns that this was
revoked, it also revokes its own renewal:

- the revocation carries the `issuedAt` of the renewal, and in `opozvanoAt`
  the time it was signed, at least one second later. It therefore does not
  touch a membership issued after the renewal;
- along with the membership it revokes the authorizations of that key. When
  only the authorization was revoked, it revokes only the renewal of the
  authorization;
- it does not write one when the key also has a valid credential that this
  computer did not renew, or had one when the renewal was issued. The
  computer may have been admitted again, so a person decides;
- it does not write one either when a person on this computer renewed the
  membership despite the revocations shown to them. A revocation that was
  not shown still takes effect.

These are ordinary revocations and nothing on the wire is new. A computer
that does not apply this rule receives them like any other revocation.

### Remote admission

When two people cannot meet in front of their screens, the new computer
creates a request file and the admitting computer returns a confirmation
file. Instead of the six-digit code, an **admission code** binds them: 8
characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789`, which people pass on by
other means.

Request: `v`, `cvor`, `naziv`, `kljuc`, `izdanje`, `vrijeme`, `sol`,
`dokaz`, `potpis`. The signature (by the new computer's key) and the proof
cover the compact JSON of the request with the fields in exactly this
order. In it, `potpis` and `dokaz` are the empty string `""`, and `naziv`
and `izdanje` are omitted when empty. `vrijeme` is RFC 3339 in UTC, with
`Z` and in whole seconds. The receiver rebuilds these bytes from the
parsed fields and does not take them from the file. The code goes into
scrypt as 8 uppercase characters, without a hyphen or spaces.

- Proof key: scrypt(code, `<oznaka primanja>` ‖ salt, N = 65536, r = 8,
  p = 1, 32 bytes). The salt is 16 random bytes.
- Proof: base64(HMAC-SHA256(proof key, `<oznaka zahtjeva>|` ‖ bytes)).

Confirmation: `v`, `mreza`, `kljuc_mreze`, `clanstvo`, `ovlast`, `izdao`,
`izdano`, `cvorovi`, `sol`, `dokaz`. The proof is computed the same way,
with the confirmation tag. The bytes are the compact JSON of the
confirmation without the `dokaz` field. Only the top-level keys are sorted
alphabetically. Values stay as they are in the file, only without
whitespace and with the characters `<`, `>`, `&`, U+2028 and U+2029
written as escapes (section 9). `ovlast` is omitted when there is none.
`sol` is the salt of the request that the confirmation answers, and the
new computer accepts only a confirmation for its last request. Each
element of `cvorovi` has `node_id`, `name`, `public_key`, `addresses`,
`is_bootstrap`, `created_at` and `clanstvo` (the membership of that
computer). A computer without a valid membership is not applied from the
confirmation.

The application provides the three tags (request, confirmation and
admission). Limits: request 64 KiB, confirmation 1 MiB.

### Network key backup

The private network key can be stored in a file protected by a password.
The file does not travel over the network.

Fields: `v` (backup tag, provided by the application), `mreza`, `javni`,
`n`, `sol`, `nonce`, `sifrirano`.

- Key: scrypt(password, 16-byte salt, N = `n`, r = 8, p = 1, 32 bytes).
  Writers use `n` = 65536; readers accept 2 to 1 048 576.
- Cipher: AES-256-GCM, 12-byte nonce. The plaintext is the key seed (32
  bytes). `v`, `mreza`, `javni` and `n` are bound to the cipher, each on
  its own line.
- The password has at least 12 characters, and the file is at most 16 KiB.

### Sharing grant (draft)

Draft of 18 Dec 2026. No implementation has it yet. Questions about the
format were answered the same day; the answers are in section 21.

Membership gives everything: a member whose want names all channels gets
all channels (section 15). A sharing grant is a narrower credential for a
computer that is not a member of the network. It says: "this key may
receive only scope X, read-only, until date Y". Examples: a notes
application shares one project with another person; a computer of another
agency receives only the channels of one river, read-only and with an end
date.

The grant is a separate record, not a membership with a restriction. A
computer that does not know grants therefore does not let such a computer
through the door, because it is not a member, and so it cannot send it
too much. That is why no new capability tag is needed.

**Who signs it.** Only the network key. The network is the owner of the
scope being shared. An authorized admitter does not sign grants.

**Record fields:** `network`, `deviceId` (computer name of the receiving
computer), `deviceKey`, `doseg`, `nacin`, `issuedBy`, `issuedAt`,
`expiresAt`, `signature`.

- `doseg` (scope) has two lists, `kanali` and `prefiksi`. A channel is in
  scope when it equals a channel on the list or when it starts with a
  prefix. A prefix ends with the character `/`: the prefix `rijeka/a/`
  covers the channel `rijeka/a/2026`, but not `rijeka/ab/2026`. Both lists
  are sorted and without duplicates, and together they have at least one
  item. The scope is interpreted only by the channel text, without
  application rules, so every computer interprets it the same way.
- The empty channel is never in scope. A record that has `""` in the
  `kanali` list, or an empty prefix or just `/` in the `prefiksi` list, is
  invalid. All members hold the empty channel, and it carries what is
  common to the whole network: lists of people, memberships and
  revocations. If sharing the empty channel is ever needed, it comes as a
  new record format revision.
- For now `nacin` (mode) is only `citanje`. A record with another mode is
  invalid.
- `expiresAt` is required. The zero time "no expiry" is not valid here,
  and there is no 30-day grace period like the one membership has.

Canonical bytes:

```json
{"v":"dijeljenje/1","network":"…","deviceId":"…","deviceKey":"…","doseg":{"kanali":["…"],"prefiksi":["…"]},"nacin":"citanje","issuedBy":"…","issuedAt":1760000000,"expiresAt":1762592000}
```

An empty list is written as `[]` and is not omitted.

The grant travels like a membership: as a record in the empty channel, so
every member knows it and any member can serve it. It is handed to the
receiving computer outside the conversation, by file, like the remote
admission confirmation: the file is bound by an admission code that people
pass on by other means. Along with the grant, the file carries:

- in the `cvorovi` field, as in the admission confirmation, only the
  members that the computer may call: for each one the name, public key,
  addresses and membership. Nothing else about the network goes in;
- the memberships of authors who have versions in the scope, for checking
  signatures.

**Where it is checked.** At the same door as membership, before the first
message (section 5). The certificate of the receiving computer carries the
grant in its credentials: `{"dijeljenje": …}`. The callee lets in a key
that has a valid membership or a valid grant. A grant is valid when:

- the network key signature is valid and the network is the right one;
- the key is the one proven in TLS;
- `nacin` is `citanje`;
- the current time is between `issuedAt` and `expiresAt`;
- it is not revoked;
- the callee does not know a newer valid grant for the same key. If it
  knows one, the newer one applies, whatever the certificate carries.

A computer that also has a valid membership counts as a member, and the
grant is not considered.

**Only the grant holder calls.** Members do not call it on their own. So
the network does not need to know its addresses, and revocation is checked
at the member's door. The grant holder learns whom it may call and at
which address only from the `cvorovi` field of the grant file, because the
addresses of other computers are not sent to it in the conversation. It
takes the key that a member must prove from that member's membership in
that field.

**The sender restricts to the scope.** To a member, the sender sends what
its want asks for. To a grant holder, it sends only what is both in the
want and in the scope. If the grant holder sends `{"all": true}`, it gets
the scope, not everything. The restriction applies to every message of the
conversation, not only to the delta:

- the frontier carries only frontier keys whose channel is in scope;
- the delta carries only versions in scope, the sender's own and those of
  others;
- the rejected frontier and the gaps carry only keys in scope;
- content carries only fingerprints that a version in scope mentions;
- no addresses of other computers are sent, and no fields that describe
  the network (e.g. `tailscale` in the delta);
- from the empty channel, only the memberships of authors who have
  versions in scope are sent, because without them the author signature
  cannot be checked (section 11). Revocations are not sent: the author
  signature check does not look at revocations, and the authorization that
  signed a membership is already in the membership (the `primatelj`
  field). Revocations would only reveal whom the network has revoked.
  Nothing else from the empty channel is sent. So the grant holder learns
  the names and public keys of those authors, and when their memberships
  were issued and when they expire.

The receiver also filters by its own wants, as usual. The sender does not
rely on this.

**Read-only.** The grant holder sends an empty delta and does not offer
content. The sender ignores versions from its delta and does not request
content from it.

**Revocation and renewal use the same records as for membership.**

- The revocation gets the kind `dijeljenje`. The network key signs it, and
  the identifier has the same form as for membership:
  `dijeljenje:<publicKey>:<issuedAt>:<prvih 8 bajtova SHA-256 potpisa, heks>`.
  Like other revocations, it cancels the grant issued at the time
  `issuedAt` and all older ones for that key.
- Renewal is a new grant for the same key, with a later `issuedAt`. Only
  the owner issues it: the grant holder does not write to the network's
  ledger, so it cannot request one. The application warns the owner before
  expiry. This is also how the scope is narrowed: when the new grant
  reaches a member, the old one is no longer valid at that member's door.
  Until it arrives, the old one is valid until revocation or expiry.
- Revocation and expiry are checked at the door of every new conversation.
  A conversation that has already started runs to its end. A member that
  the revocation has not yet reached lets the computer in until the
  revocation reaches it.

**Revocation stops future exchange, but it cannot undo what was already
sent.** What the grant holder has received, it keeps. The same holds for
expiry and for narrowing the scope. The promise is "stops receiving",
never "loses what it has". The versions it received carry the author and
the signature (section 11), so its ledger also shows whose they are.

What was received is a copy. The protocol cannot stop the computer from
sending it on. The application must not merge received versions with its
own as if they were its own: they must keep the author and the signature.

**Writing** comes only when reading works in both implementations, as a
new `nacin` and a new record format revision.

## 8. Routes

The same conversation runs over every route. The route does not go on the
wire: each side knows it on its own.

### 8.1 Discovery in the local network

UDP. The computer that searches sends the text `<protokol>-discover-v1`. A
computer that hears a probe for its own protocol answers with JSON:

| Field | Meaning |
|---|---|
| `protocol` | protocol name |
| `deviceId` | computer name |
| `name` | display name |
| `exchangePort` | exchange port |
| `pairPort` | pairing port; only while the computer waits for pairing |
| `meta` | as the application chooses |

The probe is sent three times, at 0, 150 and 400 ms.

Everything in the response is a claim. The response only says where to
try; only TLS proves who is at that address.

### 8.2 Direct connection

TCP to the exchange port, TLS from section 5, then the conversation from
section 10.

### 8.3 Tunnel through a web server

For a computer that can be reached from outside only over HTTPS. The client
opens a WebSocket at the path `/razmjena/tunel`, with binary frames. Inside
the WebSocket run the same TLS and the same conversation as on the port.
The outer HTTPS only protects the way to the server; trust still comes from
the inner TLS.

### 8.4 WEB sync: direct over the internet

Two computers behind routers connect directly, with help from a third one
that only relays negotiation messages (the rendezvous server).

1. **STUN.** From one UDP socket, the computer asks two STUN servers for
   its public address and from that infers what kind of router it has.
2. **Signal.** The computer keeps a connection to the rendezvous server: a
   WebSocket at the path `/razmjena/signal`, with TLS 1.3 inside and the
   ALPN `<protokol>-signal/1`.
3. **Call, answer, sync.** Through the rendezvous server, the computers
   exchange signed messages with addresses at which they can be tried.
4. **Punches.** Both computers send each other small UDP packets to open a
   path through the routers.
5. **QUIC.** When a punch gets through, the computer with the smaller key
   opens a QUIC connection on the same socket. The ALPN is
   `<protokol>-web/1`.

The rendezvous server sees who calls whom and from which addresses, but it
does not see the data and cannot pose as a member: the messages are
signed, and QUIC has its own TLS.

#### Signal frame

Every signal message is a frame: 4 bytes of length (big-endian), then that
many bytes, at most 64 KiB. The content is JSON
`{"vrsta": …, "tijelo": …}`.

| `vrsta` | Direction | `tijelo` |
|---|---|---|
| `prijava` | computer → rendezvous | `ver` (1), `proces` (random tag for this run, must not be empty), `program` (release, omitted when empty) |
| `prijavljen` | rendezvous → computer | `ver` (1), `oznaka` (always `sastajaliste/1`), `vrijeme` (rendezvous clock in milliseconds), `pulsSek` (heartbeat interval in seconds) |
| `odbijeno` | rendezvous → computer | `kod`, `razlog`, `ponovnoZaSek` |
| `upozorenje` | rendezvous → computer | `kod` |
| `puls` | both directions | `odgovori` |
| `poziv`, `odziv`, `sinkro` | computer → rendezvous → computer | signed message, below |
| `nema` | rendezvous → computer | `sesija`, `razlog` |

An unknown kind is ignored.

The computer's first message after TLS must be `prijava` (registration),
and it must come within 3 s. Otherwise the rendezvous server closes the
connection. The computer accepts only `prijavljen` with the tag
`sastajaliste/1`.

`kod` in `odbijeno` is `nije-clan` (the computer is not a member of the
network), `kopija` (the same key is already registered from another run) or
`nedostupno` (the rendezvous server is full or busy). With `kopija` comes
`ponovnoZaSek` 600: the computer does not try again earlier. Without
`ponovnoZaSek` the usual delay applies. `razlog` is text for people. A
computer that stays registered gets `upozorenje` with the code `kopija`
when the same key tries to register from another run.

`razlog` in `nema` is `nije-prijavljen` (the receiver is not connected),
`previse-poziva` (more than 6 calls per minute from the same sender) or
`previse-sesija` (already 2 sessions in progress from the same sender to
the same receiver, or 8 in total to the same receiver). A session is in
progress until the receiver's answer, and for at most 30 s.

#### Signed message

`poziv`, `odziv` and `sinkro` have the body `{"tijelo": …, "potpis": …}`,
both base64. The signature is Ed25519 over `<protokol>-<vrsta>-v1|` ‖ the
body bytes. The bytes are signed as they arrived, not a rebuilt JSON.

The body is JSON:

| Field | Meaning |
|---|---|
| `ver` | body revision: 1 is sent, 1 or higher is accepted |
| `sesija` | 16 random bytes as 32 hexadecimal characters |
| `od`, `za` | public key of the sender and of the receiver |
| `sastajaliste` | public key of the rendezvous server the message goes through |
| `izdano` | Unix time in seconds |
| `tajna` | random bytes; in the call and in the answer |
| `kandidati` | list of `{vrsta, adresa}`: addresses at which the sender can be reached; `vrsta` is `javna` or `lokalna`, `adresa` is an IPv4 address with a port, e.g. `203.0.113.5:41641` |
| `nat` | `{vrsta, udpBlokiran}`: what the sender knows about its router; `vrsta` is `lak`, `ovisan`, `nepoznato` or `blokiran`; the field may be absent |
| `odluka`, `razlog` | in the answer: `probaj`, `odbij` or `iskljuceno`; the reason is omitted when there is none |
| `obradaMs` | in the answer: how long the receiver worked |
| `pokusaj`, `rttMs` | in the sync: attempt number (1–3) and measured latency |
| `vj` | the sender's credentials; in the call and the answer |

Empty fields are omitted. The receiver accepts a message when: the
signature is valid, the sender is a member, `za` is its key,
`sastajaliste` is the key of its rendezvous server, `izdano` is no more
than 10 minutes from its clock, and it has not already received a message
of the same kind from the same sender, with the same session and the same
`pokusaj`. Bytes are not compared: a call repeated in the same session is
rejected even when it has a new `izdano`. So a new call gets a new
session. The body must also have a valid form: `ver` is at least 1 (higher
revisions are accepted), the session is 16 bytes in hex, and `pokusaj` is
1 to 3 only with a sync, while outside a sync it is not greater than 0.

The receiver skips a candidate address that is not IPv4 with a port. It
also skips port 0, loopback, link-local, multicast, broadcast and zero
addresses, and its own addresses. Of the rest it punches the first 8, in
the order of the message.

The number of attempts depends on the `nat` of both sides. When one side
has `blokiran` or `udpBlokiran`, there are no attempts. When both have
`ovisan`, there is one attempt. Otherwise there are three. When the other
side offers a `lokalna` candidate and the first valid packet arrives from
another address, the computer waits up to 500 ms for a packet from the
local one.

A valid packet may also arrive from an address that is not among the
candidates. The computer then tries QUIC to it, but a candidate takes
precedence: if it is heard from before that connection is established, it
gets its turn in the same attempt, as soon as the connection fails and no
later than 2 s after it started. At most 16 addresses of the other side are
remembered, and among them there is room for every candidate.

The rendezvous server forwards the message untouched and drops it when
`od` is not the key of the connection it arrived on. When `za` is the key
of the rendezvous server itself, the message is not forwarded: the
rendezvous server receives it as the receiver.

#### Punch

A packet of exactly 60 bytes:

| Bytes | Content |
|---|---|
| 0 | kind: `0x10` punch, `0x11` reply |
| 1 | the sender's direction: 0 or 1 |
| 2 | revision: 1 |
| 3 | 0 |
| 4–19 | session |
| 20–27 | counter, big-endian |
| 28–59 | HMAC-SHA256 over bytes 0–27 |

Direction 0 is sent by the computer with the smaller public key. The HMAC
key for one direction is HKDF-SHA256, with no salt, 32 bytes:

- input secret: the secret from the call ‖ the secret from the answer
  (each at least 16 bytes);
- `info`: `<protokol>-udarac-v1` ‖ session (16 bytes) ‖ direction (1 byte).

So a punch is valid only in that session and only in one direction.

Punches and replies of one direction share the same counter. The sender
increments it for every packet, punch or reply, and the first packet
carries 1. For both kinds the receiver has one window of the last 64
counters. It drops a counter it has already seen and a counter older than
those 64. Counter 0 is not valid. A reply is accepted only from an address
to which this computer sent a punch.

A reply goes only to the address a valid punch came from, and once per
punch. At most 8 addresses of the other side are punched.

The first byte is chosen so that a packet on the same socket looks like
neither QUIC (the top two bits are 0) nor STUN (which starts with `0x00`
or `0x01`).

#### QUIC session

Only an address from which a valid punch or reply arrived in the last 30
seconds gets to TLS. The client's key must be the other side's key from
that setup.

The first byte of every stream says what the stream is for:

| Byte | Stream |
|---|---|
| `0x00` | control: greeting with the session, ping, close notice |
| `0x01` | conversation from section 10 |

A stream with any other first byte is closed with the code `0x0101`.

The computer with the smaller key (A) opens the control stream right after
the handshake, as the first stream. Messages on it are frames as in the
signal (4 bytes of length, at most 64 KiB), and the content is JSON:

| `vrsta` | Fields |
|---|---|
| `pozdrav` | `ver` (1), `sesija` (from the call), `znanje` (knowledge fields as in `frontier`: `mogucnosti`, `vrste`, `cekaNadogradnju`, `uloge` and application fields) |
| `ping` | `odgovori` (true asks for a reply), `br` (sequence number; the reply returns the same one) |
| `zatvaram` | `kod` (code from section 13; 0 is a clean end) |

Empty fields are omitted. A sends `pozdrav` (greeting) first. B waits for
it at most 5 s and checks that the session belongs to its setup with the
key from TLS. Only then does B answer with its own `pozdrav` with the same
session. When any of this fails, the connection is closed with the code
`0x0103`. There is only one control stream: a later stream with the byte
`0x00` is closed with the code `0x0101`. On `zatvaram` the other side
closes the connection with the same code.

The certificate of B (the server) does not carry credentials. The
certificate of A carries them as on the port, but B does not read them.
Both sides take the other side's membership from the signed call or answer
and check it at the start of every conversation stream.

### 8.5 Order of routes

The caller tries the routes in this order and stops at the first
connection that is established:

1. addresses in the local network, in parallel: each next one starts 250 ms
   later, 3 s per address;
2. a live WEB sync session, if it answers a ping;
3. everything else together: public addresses, private VPN and tunnel,
   20 s per address.

The whole connection attempt has a deadline of 45 s. At most 8 addresses
are called over one route, because any member can write the record of a
computer's addresses.

WEB sync setup starts in the background when the local network does not
answer and there is no live WEB sync session with that computer. This
computer must have WEB sync turned on and the tag `web/1`. The other
computer must have reported `web/1` in the last conversation, or there
has been no direct conversation with it yet. When the other computer has
no public address in the record, setup starts together with step 3, even
when step 3 succeeds. When it has one, setup starts if step 3 did not
succeed over that public address, for example when it succeeded over the
private VPN. Setup does not start toward a computer with a tunnel in its
record. It also does not start while the pair is in backoff after failed
setups. The exchange does not wait for the setup.

## 9. Conversation message envelope

A conversation is a sequence of JSON objects, one per line. Each one is an
envelope:

| Field | Type | Meaning |
|---|---|---|
| `kind` | text | message kind |
| `reason` | text, omitted when empty | rejection reason, for a human |
| `kod` | integer, omitted when 0 | rejection code (section 13) |
| `deviceId` | text, omitted when empty | sender's name |
| `payload` | JSON, omitted when empty | message payload |

`deviceId` is informational only. Identity is the key proven in TLS.

**Unknown fields are ignored.** Compatibility between older and newer
releases rests on this. Only the `payload` of a version travels on even
when the receiver does not understand it, and it does so in the form
described below.

**The characters `<`, `>` and `&` in text are written as `\u003c`, `\u003e`
and `\u0026`,** the way Go writes JSON. This applies to the envelope, to
the canonical bytes of the signature (section 7) and to the version
payload: a computer that sends or forwards a version writes `payload` in
this form even when the author gave it differently. The same applies to
the characters U+2028 and U+2029, which are written as `\u2028` and
`\u2029`.

When it sends or forwards a version, the computer also compacts the
version payload: it removes spaces, tabs and newlines between the parts
of the JSON. Everything else stays byte for byte: existing escapes, how
numbers are written, key order and repeated keys. An implementation
therefore writes the version payload this way from the start, compact and
with these characters escaped. Otherwise the same record does not have the
same bytes on two computers.

The deadline is 60 s for sending and 120 s for receiving. It runs only
while no data moves: every chunk sent or received restarts it, so a large
message may take longer over a slow link. A whole conversation takes at
most 1 h.

Each computer measures the deadline on its own and does not announce it.
Implementations up to December 2026 measured the whole message, 60 s for
sending and 120 s for receiving. A message that takes longer therefore gets
through only when both sides measure the deadline this way. When only the
sender does, a message of up to 120 s gets through to an older receiver.

The receiving deadline also runs while the last bytes of a computer's own
message are still leaving the buffer of the operating system. On a very
slow link, part of the 120 s is therefore spent on its own sending.

The largest received message depends on the message kind the
conversation is waiting for:

| Kind | Maximum |
|---|---|
| `frontier`, `granica-odbijenih`, `rupe` | 8 MiB |
| `delta` | 64 MiB |
| `zelje` | 1 MiB |
| `sadrzaj` | 128 MiB; 64 KiB when the conversation has not asked for anything |
| `done` | 64 KiB |

A larger message ends the conversation.

The receiver also counts elements. No list or map in the message payload,
down to depth 3, may have more elements than this: `sadrzaj` 200; `delta`
as many of the shortest valid versions (199 bytes) as fit in 64 MiB, that
is 337 230; other kinds one element per 32 bytes of the limit in the table
(e.g. 262 144 in `frontier`). The outer object of the message payload is
depth 1. Deeper levels are not counted, because the record payload is
there. In a map, a name and its value are one element. For a message with
too many elements the receiver sends a rejection message with code
`0x0108` and ends the conversation. The exception is `zelje` (wants): it
is then taken as empty and the conversation continues. A message larger
than the byte limit gets no rejection message: the connection is just
closed.

A rejection message is a message of kind `odbijeno` with a reason
(section 13). It may arrive in place of any message. The receiver
recognizes it by a non-empty `reason` in a message it was not waiting for.

## 10. Conversation

In each step the caller sends first and the callee receives first.

```text
pozivatelj                              pozvani
frontier            ─────────────▶
                    ◀───────────── frontier
granica-odbijenih   ─────────────▶      samo uz oznaku granica-odbijenih/1 na obje strane
                    ◀───────────── granica-odbijenih
rupe                ─────────────▶      samo uz oznaku rupe/1 na obje strane
                    ◀───────────── rupe
delta               ─────────────▶
                    ◀───────────── delta
        (obje strane upišu primljeno)
zelje               ─────────────▶
                    ◀───────────── zelje
sadrzaj             ─────────────▶
                    ◀───────────── sadrzaj
done                ─────────────▶
                    ◀───────────── done
```

1. **Frontiers.** Each side says how far it knows, what it wants and what
   it understands.
2. **Rejected frontier.** Each side says up to where it has rejected what
   the other side sent it earlier (section 14.2).
3. **Gaps.** Each side says which version ranges it asks for
   (section 14.3).
4. **Deltas.** Both sides build their delta before the other side's delta
   arrives. For each of its frontier keys the sender sends a contiguous
   sequence of versions above the other side's frontier, at most 5000 per
   key, and only in channels the other side wants. A delta message is at
   most 32 MiB; when it is larger, it is cut from the end and carries
   `skraceno`. The first version always goes.
5. **Applying.** No message. The receiver discards invalid versions
   (section 11), then what it does not want, and applies the rest. The
   same version received twice is applied once. The receiver rejects a
   version larger than the largest allowed (section 18) and remembers it
   as rejected, and the sender does not send it.
6. **Wants.** Each side sends the content fingerprints it asks for.
7. **Content.** Each side sends, of what was asked for, what it has and
   what the other side may receive. The receiver applies only what it
   asked for itself in this conversation and whose fingerprint matches the
   bytes.
8. **End.** `done` in both directions.

When `done` arrives instead of `zelje`, the receiver answers with its own
`done` and the conversation has ended successfully. This is how an
implementation without content ends, and also a caller that did not get
to apply what it received. Whoever sent `done` instead of `zelje` reads
that answer before it closes the connection. The conversation is
successful even when the answer does not arrive.

A message other than the one the conversation is waiting for is a
conversation error.

A conversation with the same computer is repeated at once while the delta
is full or truncated. At the start of every conversation the state of both sides
is compared: the frontiers, the frontiers of rejected versions and the requested
gaps. Of the requested gaps, each side compares all of its own, not only those in
the `rupe` message. It compares those of the other side only when the message has
fewer than 4096 of them, because a full message can carry different keys every
time (section 14.3). When three conversations in a row start from the same state,
the run stops after the third. Two are not enough: the message may have carried
only versions that wait, and the next one starts after them (section 14.1).

## 11. Messages and fields

### `frontier`

| Field | Type | Meaning |
|---|---|---|
| `frontier` | map frontier key → version identifier | how far the sender knows |
| `wants` | `{all, rules}` | what the sender wants; no field means everything |
| `program` | text | application release |
| `gradnja` | text | full build tag |
| `sat` | integer | the sender's clock at the time of sending, in Unix milliseconds; for display only |
| `mogucnosti` | list of text | `ime/N` tags (section 12) |
| `vrste` | map text → integer | record type → highest schema the sender understands |
| `cekaNadogradnju` | integer | how many records at the sender are waiting for a newer application |
| `uloge` | list of text | tags the application reports about the computer; for display only |
| `karta` | `{otisak, slozena, dijelova, svih}` | what the application reports about the map the computer holds for offline use; for display only |

All fields except `frontier` are omitted when empty. The types of the
fields `mogucnosti`, `vrste` and `cekaNadogradnju` must never change: a
different type would break reading of the whole message in an older
release.

`sat` only lets both computers warn that their clocks differ. When the
clocks agree but versions from the other computer still arrive with a time
in the future, its clock has probably been corrected without restarting the
program, and the warning says so. The value is
from 1 to 253402300799999 (the end of the year 9999). Any other value, also
one of another type, counts as a missing field and does not end the
conversation. What is received, sent or rejected, and in what order, must not
depend on this field.

### `granica-odbijenih`

| Field | Type | Meaning |
|---|---|---|
| `granica` | map frontier key → version identifier | the highest version that the sender of the message rejected from the receiver |

It is sent even when empty.

### `rupe`

| Field | Type | Meaning |
|---|---|---|
| `trazim` | map frontier key → `{od, do}` | range of identifiers (od, do] that the sender asks for |

An empty `od` means from the start of the sequence. `~` as `do` means no
end. It is sent even when empty. At most 4096 keys; a key is up to 256
characters, an identifier up to 64.

### `delta`

| Field | Type | Meaning |
|---|---|---|
| `versions` | list of versions | versions for the receiver |
| `skraceno` | bool, omitted when `false` | the delta is truncated; there is more |
| `tailscale` | list of text, omitted when empty | the sender's addresses in the private VPN, with port; only when the conversation runs over that network |
| `rupe` | map key → range | part of what was sent that the sender does not vouch it has in full; only with `rupe/1` |
| `popuna` | map key → range | part of the requested gap that the sender covered; only with `rupe/1` |

### `zelje` and `sadrzaj`

| Message | Field | Type | Meaning |
|---|---|---|---|
| `zelje` | `otisci` | list of text | content fingerprints the sender asks for |
| `sadrzaj` | `stavke` | list of `{otisak, vrsta, kanal, bajtova, podaci}` | content; `podaci` is base64, `kanal` is omitted when empty |

An empty list or map may arrive as `null`. goCOP usually sends empty
`versions`, `otisci` and `stavke` as `null`. The same may arrive in the
maps `frontier`, `granica` and `trazim`. The receiver reads `null` as an
empty list or an empty map, and treats `[]` and `{}` the same way.

### `done`

| Field | Type | Meaning |
|---|---|---|
| `applied` | integer | how many the sender applied; informational only |

### `odbijeno`

No `payload`. `reason` and `kod` are in the envelope.

### Version

| Field | Type | Meaning |
|---|---|---|
| `version_id` | text | version identifier, UUIDv7 |
| `entity` | text | record type |
| `entity_id` | text | record identifier; it does not change (below, "Record identifier") |
| `node_id` | text | author |
| `supersedes` | text | the version this one replaced: the last one before it, or the one the application's rule picks |
| `archived` | bool | the record is removed |
| `payload` | JSON | the whole record as the application sees it |
| `created_at` | time, RFC 3339 | the author's clock; informational only, not for order |
| `schema_version` | integer | record schema |
| `channel` | text, omitted when empty | channel |
| `potpis` | text, omitted when empty | author signature, base64; only with `potpis-verzije/1` |
| `kljuc_autora` | text, omitted when empty | public key the author signed with, base64; only with `potpis-verzije/1` |

The receiver does not accept a version:

- without `version_id`, `entity` or `entity_id`;
- whose identifier is not a UUIDv7 in canonical form: 36 characters,
  lowercase, hyphens in place, UUID version 7 and the RFC 9562 variant (the
  first character of the fourth group is 8, 9, a or b);
- with the character `|` in `node_id` or `channel`;
- whose `created_at`, converted to UTC, is outside the years 1 to 9999, unless
  it is repaired (below, "Repairing the creation time");
- whose time in the identifier is more than 5 minutes ahead of the
  receiver's clock;
- whose time in the payload is more than 5 minutes ahead of the time in the
  identifier, when such a time is set for the record type (below, "Time in
  the record");
- that carries the receiver's name as author while its time is ahead of
  the receiver's clock.

An invalid version is skipped, and the conversation continues. By the
same rules, the sender does not send what the receiver would not accept.

A version in which only `created_at` or the time in the payload is wrong has
an identifier that the receiver can rely on. So the receiver rejects it like a version with an
invalid signature: it goes into the rejected frontier (section 14.2) and into
what the computer rejected itself (section 14.3), also when it is in a channel
that the computer does not follow.

The ledger may hold a version with an invalid `created_at` from before this
check. The computer treats it as if it had rejected it: it does not send it,
does not count it in the ledger frontier, does not take it as the last
version of a record, and does not vouch for it. It does not delete the row
or change its time, because the author's signature covers it; the exception is
the record types that the application sets (below, "Repairing the creation
time"). A revocation,
a membership and an authorization from such a row still hold on that
computer by their own signature. When a revocation or a membership arrives
again, the computer then writes it as its own version (section 7), so that
it travels on.

A version is closed: an older release drops a field it does not know and
forwards the version without it. New data about a record therefore goes
into `payload`. The exception is the author signature fields, described
below.

### Time in the record

Some records carry their own time in the payload, and an order depends on
it: of several decisions about the same thing, the one with the latest time
holds. Any computer can put the same payload into a version of its own with a
valid identifier, so checking the identifier is not enough.

So the application says which record type carries a time and how it is read.
A version of such a type is invalid when that time is more than 5 minutes
ahead of the time in its own identifier. Exactly 5 minutes is still valid. The
rule also holds for a version that deletes the record.

- The two times compared both come from the version itself, not from the
  receiver's clock. So the outcome is the same on every computer and does not
  change when that time comes.
- The time is compared as a moment, whatever time zone it is written in, and
  with the fraction of a second that it carries.
- A version without that time, or with a time that the application cannot
  read, passes this rule. The application decides what to do with it.
- Reading may depend only on the version, not on a clock or a database.
- Every release of the application that knows the type must set the same time
  for it. Otherwise two computers do not decide the same.

A computer does not write such a version itself either. When its clock is
more than 5 minutes behind the time in the payload, the write fails.

The ledger may hold such a version from before the rule. The computer does not
send it, but does not delete it on its own either. It still moves the ledger
frontier, like other versions that are not sent because of their payload
(section 14.1). History pruning also keeps the last version of the record that
other computers would accept.

A computer without the rule accepts such a version and sends it on. One that
has the rule skips only that version and applies the rest of the same message.
The rule does not change the conversation, so it needs no capability tag. With
`granica-odbijenih/1` the other side learns that the version was rejected and
does not send it again.

The vectors are in `vektori-vremena-zapisa.json`.

### Repairing the creation time

A version whose `created_at` is outside the years 1 to 9999 is not accepted, so
the record stays as it was before it. When that version is a deletion or takes
a right away, what the author removed comes back. So the application may set
the record types for which that time is repaired. Without this, every such
version is rejected.

The repair replaces `created_at` with the time from the version identifier and
removes `potpis` and `kljuc_autora`. Everything else stays the same, and no new
version is made. A version whose identifier gives no usable time is not
repaired.

- The new time depends only on the identifier, not on a clock. So the version
  is the same on every computer and by every path: an exchange, an archive and
  a package, and also when it arrives a second time.
- A row already in the ledger is repaired too. A row does not change otherwise,
  except that a missing signature is added to it. It changes here because a
  computer that already holds it would else have a different version than one
  that receives it now. It is done at startup, before the ledger is read.
- The author's signature covers the old time, so it does not hold over the
  repaired version. The signature is first checked over the version as it
  arrived: with an invalid one it is rejected. The repaired version is then a
  version without a signature and must pass as any such version does. When that
  type is not accepted without a signature from an author who signs, it waits.
- The author repairs its own version in the ledger and signs it again. That
  signature also holds over the version repaired elsewhere, so there it is only
  added, and a version that waits is then accepted. Until the author repairs
  it, only a computer that held it from before, or got it by a path that does
  not require a signature, has it.
- Every release of the application that knows the type must set it, both for
  receiving and for the ledger. When it adds the type later, the computer
  must ask again for what it rejected itself until then (section 14.3).

A computer on which the type is not set rejects the original version and
accepts the repaired one like any other. The conversation does not change, so
it needs no capability tag. The Rust implementation does not have the repair
yet.

### Record identifier

`entity_id` is given once, when the record is created, and never changes
on any computer. When a record has a natural key, such as a code, the
identifier is derived from that key when the record is created. Two
computers that each create the same thing on their own then get the same
identifier instead of two records that clash on the same code. If the key
changes later, the identifier stays the same.

A version is never rewritten, not even on the computer that wrote it, except
for a creation time that is repaired (above). A
changed identifier in one computer's ledger does not reach the others,
and the author signature does not allow such an edit anyway. The record
would then have two identifiers on two computers.

goCOP does not follow this yet. At startup it moves some gauges and links
to a stable identifier. For gauges it rewrites every unsigned version in
the ledger that carries the old identifier, its own and other computers'
alike. Links are moved only on the surface. At startup it also rewrites
unsigned versions in other ways: it adds a channel to old ones and
changes their payload, and it replaces PDF bytes in the payload with a
fingerprint. It does the last one to signed versions as well, and removes
their signature. Anything already sent to other computers stays as it is
there. A separate task removes this exception.

### Author signature

A computer signs each of its new versions with its computer key (section
4). The signature says that exactly this key signed the version and that
nobody changed any signed data on the way. The receiver decides whether
that key may write under the name in `node_id`.

The signature is Ed25519 over the prefix `<protokol>-verzija-v1|`,
followed directly by the canonical JSON of the version. The signature is
written as standard base64. The canonical JSON is written as in section
7: compact, with the fields in exactly this order. In all text fields the
characters `<`, `>`, `&`, U+2028 and U+2029 are written as escapes, as in
section 9.

```json
{"version_id":"…","entity":"…","entity_id":"…","node_id":"…","supersedes":"…","archived":false,"channel":"","schema_version":1,"created_at":1760000000,"kljuc_autora":"…","sadrzaj":"…"}
```

- All fields are always present. The empty channel and an empty
  `supersedes` are written as `""`.
- `created_at` is the Unix time in whole seconds from the version's
  `created_at` field. The time is rounded down to a whole second, because
  the part below a second does not always survive. Before 1970 this
  is not the same as cutting off the fraction:
  `1969-12-31T23:59:59.5Z` gives -1, not 0. A version without
  `created_at` is signed with -62135596800, the zero time in Go.
- `kljuc_autora` (author key) is the author key text exactly as it
  travels with the version, character by character. The writer writes it
  as the canonical key text from section 4. For another written form of
  the same key, see below.
- `sadrzaj` is the SHA-256 of the bytes of the `payload` field in the
  form in which it goes on the wire, as 64 lowercase hex characters. This
  is not the content fingerprint from section 16. The wire form is made
  like this: all JSON whitespace between the parts of the JSON is
  removed, that is space, tab, CR and LF. The characters `<`, `>`, `&`,
  U+2028 and U+2029 in text are written as in section 9. Everything else
  stays byte for byte: existing escapes, the way numbers are written
  (`1.0`, `1e2`), the order of keys and repeated keys. So the payload
  must not be read into a structure and written again. This way the same
  record gives the same fingerprint even when the computer stored it with
  spaces. A payload that is not a single JSON value cannot be signed.
- The `payload` field is required. A `null` payload may only be sent
  explicitly, as `"payload":null`. For a version without the `payload`
  field, Go checks the signature on first receipt as if `payload` were
  `null`, but stores the version with an empty payload and no longer
  sends it on. Another implementation therefore must not write such a
  version.

Go reads the `potpis` (signature) field leniently: it skips CR and LF
characters anywhere in the text, both at the end and inside the `=`
padding, and it ignores the bits of the last character that carry no
data. The same signature can therefore arrive written in more than one
way, and Go receives, stores and sends on each such form as it arrived.
An implementation that reads the signature more strictly would declare
such a signature invalid, so it must read it just as leniently.

`kljuc_autora` is read as leniently as `potpis`. It goes into the signed
bytes as written, so the signature is valid only over that text. It is
compared with the membership's `deviceKey` character by character, and a
membership is valid only with the canonical key text (section 4). A
version whose key is not written as canonical key text can therefore
have a valid signature, but the key is never bound and the version is
pending.

The signature itself is checked like every Ed25519 signature in the
protocol (section 4).

A change to any of this data breaks the signature. The protocol name in
the prefix means that a signature from a network with a different
protocol name is not valid here.

The signature covers the payload, so it cannot be inside it. That is why
`potpis` and `kljuc_autora` are fields of the version and not part of
`payload`. In a conversation they are sent only with the capability tag
(section 19, rule 7), and in a bundle as optional fields (section 17).

The test vectors for the version signature are `potpisVerzije` in
`vektori-zice.json` and `deltaSPotpisom` in `vektori-razgovora.json`.
`vektori/README.md` describes what they contain. Which key is bound to a
name is shown by `vektori-imena.json`. The vectors do not cover a signed
bundle line, a payload with repeated keys, a membership in the same delta,
the stricter rule or signature backfill.

**Sending.** `potpis` and `kljuc_autora` go with the version only when
both sides have the tag `potpis-verzije/1`. To a computer without the
tag, the sender sends the version without these two fields, so that
computer gets the delta byte for byte as it got it before. A computer
with the tag checks a received signature, stores it with the version and
sends it on to computers with the tag. A computer without the tag does
not know the fields and sends the version on without them. A version
without a signature is therefore not necessarily a forgery: it may have
been created before signing started, or it may have passed through such
a computer.

**Receiving.** The signature is checked right after the rules in the
list above, also when the sender does not have the tag. This is before
wants, application acceptance and the largest allowed version (section
10, step 5).

- A field with empty text or `null` counts as absent.
- A version that carries `potpis` or `kljuc_autora` passes only when the
  signature is valid under the key in `kljuc_autora`. An invalid
  signature, or only one of the two fields, is never valid. Such a
  version is skipped. In a conversation it goes into the rejected
  frontier (section 14.2) and into what the computer itself rejected
  (section 14.3), also when it is in a channel the computer does not
  follow. With `granica-odbijenih/1` the sender therefore does not send
  it again.
- A valid signature counts only when that key is bound to the name in
  `node_id`. The key is bound when under that name there is a membership
  whose `deviceKey` is equal to `kljuc_autora` character by character
  and which is valid as at the moment of its `issuedAt`: the signature
  and the network are valid, and when an authorized admitter issued it,
  so are that admitter's authorization at that moment and a term that is
  not longer than the authorization. Expiry is checked only at the moment
  of `issuedAt`: a membership whose `expiresAt` is before `issuedAt` had
  already expired at that moment and does not bind the key. Under the
  receiver's name, its own key also counts.
- A key to which the network key issued such a membership under that name is
  always bound. Revocation and expiry do not invalidate versions signed
  with it.
- A key that got one only from authorized admitters is bound while the
  network key has confirmed no other key under that name. When it has, the
  key is bound only when by the rule in section 7 the name belongs to it, or
  when it had the name at another time. It had the name at another time when
  one of its memberships, with an `issuedAt` not after the receiver's clock,
  meets one of these against every membership of the confirmed keys:
  - it was issued when that one had already ended: after its expiry with the
    30-day grace period, or after an earlier revocation by the network key;
  - the network key revoked it before that one was issued, or at the same
    moment.

  Confirmed keys are those to which the network key issued a membership
  under that name, and their memberships from authorized admitters count
  too. Here the moment of a revocation is `opozvanoAt`.
- A membership travels as a version of a record type that the
  application sets (section 3), and the `payload` of such a version is
  the membership record from section 7. The memberships counted are
  those the receiver already knows and those from live (not deleted)
  versions of the same delta or the same bundle. The receiver checks
  signatures twice: first over all received versions, then over the
  versions that passed the first check and that it wants to apply. A
  membership that the receiver does not accept, that is in a channel it
  does not follow, or whose version does not pass the first check does
  not go into the second check, so it does not bind a key there. A
  version whose key is not bound at that point is pending. A membership
  from versions that go into the second check binds the key even when
  its own version is pending there and is not applied. Go applies a
  bundle in batches of at most 2000 versions, ordered by `version_id`,
  and does the second check for each batch separately. A membership from
  any batch binds the key in all of them. When applying stops between
  batches, what was not applied stays above the receiver's frontier, so
  the next exchange brings it.
- When the key is not yet bound to the name, the version is pending. It
  is not applied and does not go into the rejected frontier, so the
  sender sends it again as long as the receiver's frontier for that
  frontier key is below it. For the same reason the receiver does not
  report a rejected frontier for that key that is at or above the
  pending version (section 14.2). When the membership arrives in the
  meantime, the version passes. If in the same receive pass the receiver
  applies a newer version of the same key, the frontier moves past the
  pending version. The receiver therefore records it as a gap it asks
  for (section 14.3), not as rejected.
- A version without a signature is received as before, for now. An
  application may require something stricter for its own record types.
  Then an unsigned version of such a type is pending when both sides have
  `potpis-verzije/1` and the receiver already had a signed version from
  that author in its ledger before this receive pass. A signed version
  from the same author in the same delta does not count. The same holds
  when the author is the receiver itself, except for a version that is
  already in its ledger with the same version identifier and the same
  content: that one passes and changes nothing. Such a sender does not strip signatures. An
  unsigned version from it was therefore created before signing started,
  passed through a computer without the tag, or was written by someone
  without the author key.
- From a sender without the tag, an unsigned version of a strict record
  type passes, because that sender does not carry signatures. The
  stricter rule therefore does not protect against a member that does
  not announce the tag.

**Signature backfill.** When a version in the ledger has no signature,
and a version with the same version identifier arrives signed and passes
the check, the receiver writes the signature to the stored version, if
the signature is also valid over it. A signature that is already there
is not replaced. This way a signature can also arrive later, for example
in a bundle (section 17), at a computer that first got the version
through a computer without the tag.

An author may also sign afterwards its own versions written before it
started signing, with the same bytes and its own key, but only those it
wrote itself, not those it received under its own name. It then sends
them signed, and a receiver that requires a signature for that record
type accepts them. Go stores the receive time with every version it
receives, and leaves it empty for its own version written without a
signature. It signs afterwards only versions under its own name that have
no receive time, and only of the record types for which it requires a
signature. Versions written before Go started storing the receive time do
not have it either, so for them the ledger does not show who wrote them.
Go therefore signs nothing afterwards when under that name there is a
membership with a different key or the memberships cannot be read.

### Conflict between two edits

When two computers edit the same record before they sync, there are two
versions of the same record. Both travel and both stay in the ledger of
every computer. The library does not discard either of them and does not
merge them.

The order of versions is the order of their version identifiers. The
identifier is a UUIDv7 in canonical form, so two identifiers are compared
as text. The first 48 bits are the time of the author's clock in
milliseconds. When the millisecond is the same, the rest of the
identifier decides. The order is therefore the same on every computer.
`created_at` and `supersedes` take no part in the order.

Unless the application says otherwise, the last version of a record in
this order is shown. An older version that arrives later does not move
the record back. A deletion is a version like any other: when it is the
last one, the record is gone, and a newer live version brings it back.

The author gives a new version an identifier by its own clock. If that
identifier is not greater than the following two, the author takes one
after the greater of them:

- the greatest among the versions of the same record whose time is at most
  24 hours ahead of the author's clock;
- the greatest among the author's own versions in the same channel whose
  time is at most 10 minutes ahead of the author's clock.

This way an edit or a deletion holds even when the previous version was
written by a computer whose clock is fast, and the author's next record
does not end up below the frontier that the other side already has. The
first identifier after the author's own one has the same time and a number
greater by one in the 12 bits after the version. When that number is at its
maximum, the time is one millisecond greater and the number is zero. An
identifier after a version of the same record has a time two milliseconds
greater: this way it also comes after a deletion that another computer
repeats one millisecond after the original one. The rest of the identifier
is random. A moved identifier does not move the clock by which the author
checks received versions.

A list that comes with the program itself is written by every new computer,
even when the network has already changed or deleted those records. So that
they do not go back to the default, such a version does not get an identifier
by the clock but one from long ago. The application sets a day earlier than
anything ever written in it, the same in all its releases. The time in the
identifier is as far before that day as the write is after it. So a default
record is below every edit and every deletion, and of two default records the
one written earlier wins. A computer writes them before anything has left it:
later they would be below its frontier and other computers would not ask for
them. A record that the ledger already has is not written as a default.

So the edit whose clock says it is later wins, not the edit that was
actually made later:

- A clock that runs up to 5 minutes fast beats edits that were actually
  made later within that interval, if their author did not have that
  version yet.
- The receiver does not apply a version whose time is more than 5
  minutes ahead of its own clock, and does not remember it as rejected.
  Its frontier does not move. Going by its own clock, the sender does not
  send such a version and does not vouch for it until its time comes. Only a
  sender whose clock is also fast sends it earlier, and the receiver then
  skips it again. When its time comes, it is applied and wins over
  everything written in the meantime with a lower time.
- The edit that loses is not shown. It stays in the ledger and travels
  on until history pruning removes it. The exception is an edit that is
  below the version it replaced in the order, because that version was
  written with a fast clock. Pruning does not remove it until it is marked
  as reviewed on that computer, the record is edited again, or that other
  version leaves the ledger. The library lists such edits, and the
  application shows them to a person. The application may itself mark an
  edit that carries the same content as the version that is shown.
- A version carries the whole record. Two edits to different fields of
  the same record are not merged: one of them is shown.
- The author signature does not change the order. It only says who wrote
  the version, so an intermediary cannot move a signed version forward
  or write it under someone else's name. This does not hold for an
  unsigned version. The author can still use its own clock to put its
  edit ahead of someone else's.
- The author signature does not prove either that the author knew of earlier
  decisions about the record: they may not have reached it yet. So a later
  signed version does not mean that the author saw the earlier decision and
  changed it. Whoever must keep a decision writes its own version that states
  it. It does not confirm someone else's last version with its signature,
  because that version may not contain the decision.

The ledger does not enforce the rule. The ledger keeps and sends all
versions, and the application builds the surface from the versions that
the library hands to it after applying. So the application may have its
own rule for some record types, for example:

- build the record from the whole history, so that notes from both
  edits remain;
- show the last version with some property, for example the approved
  one, rather than the last one in the order;
- give priority to the deletion of a parent record, so that the child
  record is not shown until the parent comes back;
- show both edits as two records;
- keep a version in the ledger without showing it until someone with the
  right to do so confirms it.

Every such rule must give the same surface from the same set of versions
on every computer, no matter in which order and in which bundles the
versions arrived. It may look only at the versions in the ledger, not at
the clock, the order of receiving or data that only one computer holds.
The same goes for one's own edit: an application that puts it on the
surface outside the rule will show it on the author's computer even when
it is below someone else's edit in the order.

When under such a rule the last version does not count, a new version
continues from the one that does. It names that one in `supersedes`, carries
over from it the fields the program does not know, and checks its schema
before the edit. The identifier of the new version must still come after all
versions of the record.

A rule does not create new versions: every computer would write its own,
and they would conflict again. An application that builds the surface
from history must say which versions history pruning must not remove.

Computers that do not hold the same channels or do not receive the same
versions do not have the same set, so they may have a different surface.

## 12. Capability tags

A tag is `ime/N`. The name uses lowercase letters, digits and `-`, at most 32 characters.
`N` is an integer from 1 up, with no leading zeros.

- An unknown or invalid tag is ignored.
- A computer with no list, or with no valid tag on it, counts as if it
  reported `razmjena/1`.
- For the same name, the highest common `N` applies. So each side lists
  every `N` that it still speaks.
- A new optional field needs no tag. The exception is a new version field
  in the conversation (section 19, rule 7). A new message kind or a new
  meaning may be used only when both sides have the tag.
- A tag may contain the protocol name, and that does not make it invalid.
  On the wire this causes no problem: in signatures and digests the protocol
  name always comes with a suffix that ends in `|`, e.g.
  `<protokol>-<vrsta>-v1|`, and a tag cannot look like that.

| Tag | What it includes |
|---|---|
| `razmjena/1` | the basic conversation: `frontier`, `delta`, `zelje`, `sadrzaj`, `done` |
| `granica-odbijenih/1` | the `granica-odbijenih` message after the frontier messages |
| `rupe/1` | the `rupe` message; the `rupe` and `popuna` fields in the delta |
| `web/1` | the computer accepts WEB sync; it reports the tag only while WEB sync is on for it |
| `potpis-verzije/1` | the `potpis` and `kljuc_autora` fields in the version (section 11); a computer with the tag checks, stores and forwards a received signature |

An application may also register its own tags with its own extra steps.

The names `razmjena`, `granica-odbijenih`, `rupe`, `potpis-verzije`, `web` and
`sadrzaj` belong to the protocol. An application must not take them for its own
tags. `sadrzaj` is only reserved for now. The capability of a tag `ime/N` works
only when the negotiated `N` is exactly that `N`, not a higher one.

An extra step has no message of its own. It works only when the highest common
`N` for the name of its tag is exactly the `N` from that tag. Its fingerprints
go in `zelje` (wants) after the fingerprints from the store, and its items go in
`sadrzaj` after the items from the store. A step item carries the type that the
application registered with the step. It has no channel, and `bajtova` is the
number of data bytes. The step gets only what is left of the 200-item, 48 MiB
cap after the store. The exception for one larger item does not apply to it. A received item
of that type never goes to the content store. It goes to the step, and the step
checks the fingerprint and the length itself.

A computer keeps at most 32 tags and 1024 record types from the other side.

## 13. Rejection codes

A rejection message is the envelope `{"kind":"odbijeno","reason":…,"kod":…}`.
The same number means the same thing on every route.

| Code | On the wire | When |
|---|---|---|
| `0x0100` | 256 | error with no specific reason |
| `0x0101` | 257 | stream on a channel that the computer does not know |
| `0x0102` | 258 | all slots for incoming exchanges are taken |
| `0x0103` | 259 | rejection with no more specific code |
| `0x0104` | 260 | the other side is not a member or is revoked |
| `0x0105` | 261 | busy; not used, and not given to another reason |
| `0x0106` | 262 | the callee did not get to apply what it received; the rest of the conversation is dropped |
| `0x0107` | 263 | the connection came by a route that is turned off on the computer |
| `0x0108` | 264 | a conversation message has a list or map with more elements than a correct sender sends (section 9); the conversation is aborted |

- The list is fixed. A code does not change and is not given to another reason.
- 0 means there is no code.
- A reason always comes with the code.

In the conversation from section 10, the code always goes in the rejection
message, on every route, including a WEB sync stream. A WEB sync session also
sends the code as the QUIC stream or connection error code. A stream with an
unknown first byte is closed with code `0x0101`, and a stream on which the
conversation fails because of an internal error is closed with code `0x0100`.
When the whole session closes, the code goes first in the `zatvaram` message
on the control stream, in the `kod` field, and then as the QUIC connection
close code. A non-member gets `0x0104` only this way, by the session closing.
On the port and through the tunnel, a connection with a non-member is closed
without a message.

A certificate with a different protocol name has no code: the connection
closes without a message.

## 14. Frontiers

### 14.1 Ledger frontier

For each pair of author and channel, the frontier is the highest version
identifier that the computer has. It includes only versions whose identifier
is well formed and at most five minutes ahead of the clock, without the
character `|` in the author or the channel, and whose creation time is within
the years 1 to 9999 (section 11). It does not look at the record
type or the payload: a version that is not sent because of them still moves the
frontier.

The frontier does not look at the record type. So a version of a record that
this computer does not understand travels on and waits for a newer
application.

For each key, the sender sends a contiguous sequence above the receiver's
frontier, and the delta cut cuts only the end of the sequence. So the
receiver's frontier does not skip anything. Keys in the delta go in byte order.

When a delta is cut, the next one for the same computer starts from the first
key strictly after the key of the last version sent, and wraps around. When it is
not cut, the next one starts from the first key. Without this the exchange can
stall: versions that wait for signature verification (section 11) do not move the
receiver's frontier, so they could fill the message every time, and the key with
the membership they wait for would never get its turn. The sender remembers where
to start by the public key of the other side. Memory is enough, and nothing of
this is visible on the wire. "Start from the first key" must be remembered
separately, not as an empty string: the empty string is the key of an author
without a name in the empty channel. The last version sent can also come from a
key that was read past invalid versions, which goes after the other regular
keys. The next delta then starts after that key, not after the last of the
others.

Gap filling (section 14.3) has its own start, by the same rule. It normally goes
after the regular keys. When a delta is cut and there is something to fill, gap
filling and the regular keys swap places in the next delta. The part with the
cut continues after its own last key sent, and a part that the cut did not reach
keeps its start. A part after which something from the other part was also sent
starts again from the first key. When the cut is exactly on the border between
the parts, nothing was sent after the first part, so it also continues after its
own last key. Gap filling with only invalid versions counts as present, although
it sends nothing. So a membership that is in a gap of the other side does not
get stuck behind waiting versions either.

This does not help within one key. Waiting versions hold back what comes after
them, until they are applied, in two cases: when there are 5000 or more of them,
counted together with the invalid ones among them, and when the next version no
longer fits in the message with them (32 MiB). So a membership must also stay in
the ledger under the key of the computer that issued it. History pruning must
not delete it there.

Nor does it help a key whose first 5000 versions are invalid, so it is read
further. It goes after the other regular keys and does not get its turn while
waiting versions fill the message by themselves.

The sender remembers the start before it knows whether the receiver applied what
was sent, so what the receiver does not apply gets its turn only when the order
comes around again, and it does not arrive as long as applying fails exactly
then.

The highest version per key stays in the ledger even after history pruning.
Without it, the other side would send that version back in every conversation.

### 14.2 Rejected frontier

A computer may reject a version that it does not want to keep. Then its ledger
frontier does not move, so the sender would send it that version every time.

So the computer remembers, for each sender, by its key, the highest identifier it
rejected from that sender. With the tag `granica-odbijenih/1` it reports this to
the sender.

The sender respects that frontier only up to what it sent to that computer
itself, and only where that computer confirmed with a `zelje` message that it
applied what it received. Only what was sent since the sender last did one of these things
counts: started, imported something, applied a version that fills a gap in the
sequence, deleted a channel, or deleted versions from the ledger in another
way. For a key in which it has sent nothing since then, it sends from the
ledger frontier. Otherwise it would skip a version that it got later, which the
receiver never saw or rejected.

The rejected frontier exists only between two computers. It does not go into
the ledger or to third parties. It is kept in memory, for at most 24 hours, and
is forgotten when what the computer wants changes.

A version that is pending a signature check (section 11) is neither applied
nor rejected. When such a version arrives above the ledger frontier as it was
at the start of the conversation, and the rejected frontier for its key, new or
remembered, is at that version or above it, the computer does not report the
rejected frontier for that key and deletes it from its records. Otherwise the
sender would skip the pending version, and the ledger frontier would later pass
over it with no gap. This way the sender also sends again what was rejected
above it.

### 14.3 Gaps in the sequence

A computer that rejects something holds a sequence with a gap. When it forwards
that sequence to a third computer, the third computer's frontier passes over
the gap, and what was rejected no longer reaches it.

So every computer keeps two ranges permanently, per key of others: what it
rejected itself (it does not vouch for that to others) and what it may be
missing but needs.

With the tag `rupe/1`:

- each side reports in the `rupe` message what it asks for. When it asks for
  more than 4096 keys, the next message to the same computer starts after the
  last requested key and wraps around. Without this, keys after the first 4096
  that the other side cannot fill would never be requested. Where to start is
  remembered as for the delta (section 14.1), but only once what was received is
  applied. It is not visible on the wire. The exception is after a full or cut
  delta. A delta is full when 5000 or more versions from it were applied, and
  cut when it has the field `skraceno`. After such a delta the next message
  starts from the same place again, as long as the conversation narrows any
  requested gap or brings a fill (`popuna`) of a key for which none has arrived
  since messages started from that place. Then it starts from the same place
  once more, because the sender puts gap filling before the regular keys only in
  the next delta, and only then moves on. So the gap filling of the other side
  goes around all requested keys that it can fill before the requests leave
  them. Without this, waiting versions, which do not narrow a gap, could hold
  back a key behind them forever. This does not mean the same message: when a
  gap is filled, the key after the previous last one fits in the message too;
- a sender that vouches for the versions right after the start of the other
  side's gap sends the key from the start of the gap, after the regular keys or
  before them (section 14.1).
  It sends only a channel that the other side wants, at most 5000 versions, and
  only up to the smallest of three: the end of the gap, the other side's
  frontier by which it builds the delta, and its own frontier. In `popuna`
  (fill) it reports a range whose `od` is exactly the requested `od`, and whose
  `do` is how far it actually read the key. The receiver ignores a fill whose
  `od` is not the requested `od` or whose `do` is past the requested `do`;
- with the delta it reports in `rupe` the part of what it sent that it does not
  vouch for.

A computer's own key never has a gap.

A version that is pending a signature check (section 11) goes among what the
computer asks for, never among what it rejected. Above the frontier it is
recorded only when the same receive pass applies a newer version of the same
key. Below the frontier it is recorded only when it arrives in a fill that the
other side vouches for, and it is not in the ledger. The request starts from
the highest version of the same key below it that the computer has in the
ledger or applies in the same receive pass, so the fill later sends mostly
only that version. While it is pending, such a version arrives with every
exchange with a computer that vouches for it or, when more than 4096 keys are
requested, when its key gets its turn.

Two limits remain. With 4096 or more requested keys, gap filling alone does not
prolong a run of conversations started by the side that fills (section 10). The
rest then arrives with a run started by the other side, or with the next
exchanges. With more than 4096 requested keys, a gap that keeps opening and
being filled again holds the requests on the keys of the same `rupe` message as
long as every delta is full or cut. The other keys are not requested in the
meantime.

A pending version that is not recorded as asked for shortens the other side's
guarantee for its key. The guarantee then holds only up to the highest version
of the same key received in the same receive pass below it. The computer
neither applied nor rejected that version, so it must not narrow what it asks
for past it.

## 15. Channels and wants

A channel is text without the `|` character. All members hold the empty
channel. The application knows what a channel means.

A computer reports what it wants in `wants` of every frontier:

- `{"all": true}`: all channels;
- otherwise `rules`: rules that the application interprets.

A computer that gets, in the other side's frontier, rules that the application
cannot read ends the conversation at once, without a rejection message. If that
computer is the callee, it does not even send its own frontier. If it is the
caller, both frontiers are already sent, and the conversation stops before the
next step. A computer whose application gave it no rules interpreter treats the
other side's rules as asking only for the empty channel.

Filtering happens on both sides. The sender does not send a channel that the
other side does not want, and the receiver does not apply a channel that it
does not want itself. Otherwise a channel that the computer does not hold would
come back to it in every conversation.

Wants are local. They do not go into the ledger. They go into every frontier.

A want is not a grant. Today the sender sends a member everything the want
asks for, so a member that reports `{"all": true}` gets all channels. To a
computer with a sharing grant (section 7, draft) the sender sends only what is
both in the want and in the scope of the grant.

## 16. Content by fingerprint

Larger files do not travel in the version. The version carries a fingerprint,
and the bytes go separately, in the content step.

- The name of a piece of content is its fingerprint.
- The receiver decides what to ask for, not the sender.
- Per conversation, at most 200 items and 48 MiB are requested and sent. One
  item larger than that may go alone. An item larger than 64 MiB is not sent.
- The receiver applies only what it asked for itself in that conversation,
  whose fingerprint matches the bytes, and whose `bajtova` is exactly the
  number of data bytes after base64 decoding. It discards the rest without a
  conversation error. It applies the same fingerprint once. It takes the
  content type from its own want, and from the sender only when the want has
  none. It always takes the channel from its own want.

## 17. File transfer bundle

Records can also be moved by file, without a network. A bundle is a ZIP
with four kinds of items:

| Item | Contents |
|---|---|
| `manifest.json` | what is in the bundle, who issued it, signature |
| `zapisi.jsonl` | versions, one per line |
| `sadrzaji.json` | content list: fingerprint, type, size, channel, whether it is included |
| `sadrzaj/<otisak>` | bytes of the included content |

The bundle is signed with the computer key of the computer that issued
it. Import rejects a bundle with no signature, a bundle of a newer format
revision, a bundle with an invalid fingerprint or signature, an older
release from the same issuer, and the same release with a different
fingerprint. The key in the signature must be the key from the membership
of the computer whose name is in `izdao` (issued by). A bundle that a
network member signed under another computer's name is rejected, because
otherwise its higher release would take that computer's place. A computer
that is not yet in the network imports only a bundle signed with its own
key. Import takes records the same way exchange does: only what the
computer wants.

A line in `zapisi.jsonl` carries `potpis` and `kljuc_autora` when the
version has them, regardless of capability tags. The fields are optional
and an older program ignores them, so they do not give the bundle a new
format revision. Import checks the signature by the rules in section 11.
A version with an invalid signature is skipped, and the stricter rule for
versions without a signature does not apply on import.

An unknown item in the bundle is an error. The only known items are
`manifest.json`, `zapisi.jsonl`, `sadrzaji.json` and `sadrzaj/<otisak>`,
where the fingerprint is 64 lowercase hex characters. So a new part of
the bundle always needs a new format revision.

Import also rejects a bundle:

- in which an item name repeats;
- in which `zapisa` is not the number of non-empty lines in `zapisi.jsonl`;
- in which `sadrzaja` is not the number of items in the list, or is greater than `zapisa`;
- with a record line shorter than 120 bytes (an empty line is skipped);
- with a `sadrzaj/<otisak>` item that is not in the list with `ukljucen` `true`;
- in which a list item with `ukljucen` `true` has no `sadrzaj/<otisak>` of
  its own, or its bytes do not give that fingerprint.

Import does not check `ukljuceno` in the manifest.

`sadrzaji.json` is a JSON array. An item has the fields `otisak` (64
lowercase hex characters), `vrsta`, `bajtova` (integer), `kanal` (omitted
when empty) and `ukljucen` (bool). A bundle with no content has `null`,
and an empty array is also accepted. There must not be anything after the
array. The same fingerprint may be in the list only once.

The list may hold only content that some version in the bundle names.
Today that is a version of a record type ending in `_izvornici`, with
`archived` `false`, that has `otisak` in its `payload`. `bajtova` and
`vrsta` may be missing from `payload`. Without `vrsta`, `application/pdf`
applies. Import rejects a bundle with other content in the list. For
applying, import takes the content type, size and channel from that
version, not from the list, and only for versions the computer receives.

### Manifest and signature

Manifest fields: `inacica`, `obuhvat`, `kanali`, `izdanje`, `prethodno`,
`izdao`, `nastalo`, `otisak`, `zapisa`, `sadrzaja`, `ukljuceno`, `potpis`,
`rupe`. `potpis` is `{"kljuc": …, "potpis": …}`, both base64.

A bundle without gaps has `inacica` (format revision) 3, and a bundle
with gaps has 4. Import reads bundles up to revision 4 and rejects newer
ones. `rupe` (gaps) is a map from frontier key to `{"od": …, "do": …}`:
the range of version identifiers (od, do] of that key for which the issuer
does not vouch that it has the whole range. It has the same form as `rupe` in the
delta (section 11). An empty `od` means from the start of the sequence.
Without gaps the field is omitted.

The signed input is text, one line per field: name, tab, value, newline.
In this order:

```text
inacica     <broj>
obuhvat     <tekst obuhvata>
kanali      <kanali poredani po bajtovima, odvojeni zarezom>
izdanje     <broj>
prethodno   <otisak prethodnog izdanja; redak postoji i kad je prazan>
izdao       <ime računala>
otisak      <otisak izdanja>
zapisa      <broj>
sadrzaja    <broj>
rupe        <samo kad paket nosi rupe>
```

Channels are sorted by the bytes of their UTF-8 encoding, not
alphabetically. The empty channel stays in the list as empty text, so the
line then starts with a comma, for example `kanali\t,primjer/7/2026`.

The `rupe` line carries `"ključ"="od","do";` for each key, sorted by
bytes. The key, `od` and `do` are written in quotes, as Go
`strconv.Quote` (`%q`) writes them. `"` and `\` get a backslash in front.
A character that does not print (by Go `unicode.IsPrint`) is written as
`\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\xNN`, `\uNNNN` or
`\UNNNNNNNN`. A byte that is not valid UTF-8 is written as `\xNN`. Other
characters, including č, ć, đ, š, ž, stay as they are. A bundle without
gaps has no such line, so its signature is the same as in the older
revision.

`nastalo`, `ukljuceno` and the signature itself are not signed.

**Coverage** (`obuhvat`) is an object in the manifest with the fields
`vrsta`, `sektor`, `area_id`, `od` and `do`. Empty fields and zeros are
omitted. It goes into the signature as the text `<vrsta>/<gdje>/<kad>`:

- vrsta is `vrsta`, or `sve` when it is empty;
- gdje is `bp<area_id>` when `area_id` is greater than 0, otherwise
  `sektor-<sektor malim slovima>` (the sector in lowercase) when the
  sector is not empty, otherwise `sva`;
- kad is `<od>-<do>` when both are greater than 0 and different, otherwise
  `<od>` when `od` is greater than 0, otherwise `do<do>` when `do` is
  greater than 0, otherwise `sve`.

Example: `{"vrsta":"primjer","area_id":7,"od":2026}` gives
`primjer/bp7/2026`. Import uses this text and the issuer to tell a newer
release of the same bundle from an older one.

The **release fingerprint** is the SHA-256 of the bytes of `zapisi.jsonl`,
followed, for each content item sorted by fingerprint, by the line
`<otisak> <vrsta> <bajtova>` and a newline. Content bytes are not part of the
fingerprint, so a bundle with only the list and a bundle with all the
content are the same release.

Read limits: manifest 1 MiB, records 512 MiB, one record line 64 MiB,
content list 64 MiB, one content item 256 MiB, all parts together 2 GiB
when unpacked, at most 262 144 ZIP items.

## 18. Limits

| What | How much |
|---|---|
| versions per frontier key in one delta | 5000 |
| delta message when sending | 32 MiB; the first version always goes |
| largest version | delta limit minus 1 MiB |
| content per conversation | 200 items, 48 MiB; each up to 64 MiB |
| requested gaps per message | 4096 keys |
| time in the version identifier of a received version | at most 5 min ahead of the clock |
| time in the payload, when the application sets one | at most 5 min ahead of the time in the identifier |
| credentials in the certificate | 16 KiB |
| signal frame | 64 KiB |
| protocol name | 32 characters |
| incoming exchanges at once | 4 |
| outgoing exchanges at once | 4 for all automatic rounds together, 4 for each exchange with everyone started by a person |
| handshakes at once | 32; 4 from one address, 8 from one public network |
| message deadline, while no data moves | sending 60 s, receiving 120 s |
| whole conversation | 1 h |
| grace period for an expired membership | 30 days |
| rejected frontier | 24 h, in memory only |
| automatic exchange interval | first after 30 s, then every 5 min |

The numbers come from the code. An implementation must not send more than
this, and it must receive at least as much as the other side may send:
the receive limits per message kind are in section 9. An implementation
with lower receive limits will reject valid messages.

## 19. How the protocol changes

An older release must not get stuck or crash.

1. A new optional message field needs no tag. It is omitted when empty,
   so a message without it stays the same byte for byte.
2. An existing field does not change: not its name, its type or its
   meaning. A new form goes under a new name.
3. A new message kind or a new meaning needs a new capability tag and is
   used only when both sides have it.
4. The first message of a conversation stays `frontier`.
5. A new rejection code gets a new number. The old ones do not change.
6. The canonical bytes of a signature do not change. A new form gets a new
   revision tag, and the old one is still read.
7. New data about a record goes into the version's `payload`, not into a
   new version column. A new version field may appear in a conversation
   only with a capability tag. In a bundle it goes as an optional field
   (section 17). An implementation must handle a version that lost the
   field on its way through an older computer. The author signature fields
   are such fields (section 11).

## 20. What in this description is not yet general

The code that syncnet grows out of serves one application today. These
are the places where this shows on the wire. They are resolved before
publication:

- Format tags carry the name of that application and are fixed in the
  code. In syncnet the application provides them.
- The rules in `wants.rules` have a form that only that application
  understands, and the sender interprets them. In syncnet the application
  provides the rule.
- Rust reads `wants.rules` and `karta` in that application's form, so
  that it rejects the same frontier the application rejects. So a rule
  from another application in which the same field name has a different
  type (e.g. text instead of a number) is rejected.
  In syncnet the application should provide the form check.
- `uloge` (roles) in the frontier have two fixed values today.
- The record type that carries memberships is fixed in the code. In
  syncnet the application provides it.
- The `tailscale` field in the delta carries the name of one product.
  Private VPN support in syncnet is an add-on that the application may
  provide or leave out.
- One capability tag and one item type in `sadrzaj` serve only that
  application. In syncnet the application registers them.
- Bundle coverage (section 17) has that application's fields, and the
  text for the signature is built by its rule. In syncnet the application
  provides the coverage.
- Which record type in a bundle names content, and in which `payload`
  fields, is fixed in the code. In syncnet the application provides this.
- The paths `/razmjena/tunel` and `/razmjena/signal`, the field names and
  the message kinds are in Croatian. They are part of the wire and do not
  change without a new tag.

## 21. Questions about the sharing grant

These go with the draft in section 7. The questions were answered on
18 Dec 2026, all as recommended. The answers are also written into the
draft.

1. **May the authorized admitter also sign the grant?** No, only the
   network key. Sharing outside the network is the network owner's
   decision. If it is ever needed, the admitter's signature comes as a
   new format revision of the record, as membership has revision 2.
2. **How does the grant holder check the author signature?** That needs
   the author's memberships (section 11), and they are in the empty
   channel, which is never in scope. The sender itself, outside the scope,
   sends only what the signature check needs: the memberships of authors
   who have versions in the scope. Revocations are not sent, because the
   author signature check does not look at them (section 11), and they
   would reveal whom the network has revoked. Nothing else from the empty
   channel is sent, neither addresses nor records about computers.

   Consequence: in this way a computer outside the network learns the
   names and public keys of the computers that wrote in the scope, and
   when their memberships were issued and when they expire. It learns
   nothing about computers that did not write in the scope. The owner
   needs to know this before sharing: before issuing the grant, the
   application shows the owner the names of the computers the other side
   will learn.
3. **Who calls whom?** Only the grant holder calls. Members do not call it
   on their own. So the network does not need to know its addresses, and
   revocation is checked at the member's door. The grant holder knows the
   addresses of the members it may call only from the grant file
   (question 4), because the conversation does not give them to it.
4. **How does the grant reach the receiving computer?** By file, like the
   confirmation in remote admission (section 7), bound by the admission
   code. In the `cvorovi` field it carries only the members the computer
   may call (name, public key, addresses and membership), and nothing else
   about the network. It also carries the author memberships from
   question 2.
5. **Who asks for renewal?** The grant holder does not write to the
   network's ledger, so it cannot write a renewal request as a member
   does. Only the owner issues a new grant, and the application warns the
   owner before expiry. There is no grace period.
6. **May the grant holder pass on what it received?** This cannot be
   prevented. The description says explicitly that what is received is a
   copy and that versions keep their author and signature. The application
   must not merge them with its own as if they were its own, because later
   no one would know whose they are.
7. **When does writing come?** Writing means conflicts between owners, not
   between computers of one owner (section 11, "Conflict between two
   edits"). It comes only when reading works in both implementations, as a
   new `nacin` (mode) and a new format revision of the record.
