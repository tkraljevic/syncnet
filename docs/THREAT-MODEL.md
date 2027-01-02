# syncnet: threat model

Croatian original: [MODEL-PRIJETNJI.md](MODEL-PRIJETNJI.md); where the two
differ, the Croatian text is the reference.

State as of 18 December 2026. This document says what syncnet protects,
from whom, by what means, and what it does not protect. It covers version 1
of the protocol in [PROTOKOL.md](PROTOKOL.md) and the Rust implementation
in the `rust` folder. "Section N" in this document is a section of the
protocol description. A part of this document is referred to as "point 2.1"
or "limitation 1".

Where the text says "Go", it means the code syncnet comes from (goCOP). The
Rust implementation has no conversation logic and no ledger yet
(`rust/README.md`). The rules for accepting versions, for revocation and for
the grace period of an expired membership are therefore enforced only by Go
today. In Rust the decision who may pass the door is made by the
application, through a function it hands to the library (`KeyTrustChecker`
in `tls.rs`).

The examples are made up. The application "notes" keeps notes in SQLite and
shares them among the computers of one person or of a small group.

## 1. What we protect

| What | By what |
|---|---|
| Ledger content: versions and content by digest | On the way only a member reads it: every connection goes through TLS 1.3 with the computer's key (section 5), and WEB sync through QUIC with its own TLS (8.4). |
| Computer key | It does not travel. It is kept in a file next to the database, never in the database (section 4). |
| Network key | Only computers that may admit members hold the private part (section 4). A copy of the key goes only into a password-protected file (section 7, "Kopija ključa mreže"). |
| Membership: who may exchange | A membership is signed by the network key or by an authorised admitter. At the door the key proven in TLS is what counts (sections 5 and 7). |
| Authorship of a version | Author's signature: a relay cannot change a signed version or write it under another name (section 11). |
| Integrity of content by digest | The receiver stores only what matches its digest and what it asked for itself (section 16). |
| Availability | Only in part: limits on size, count and time (sections 9 and 18). |

Where any of this does not hold, it is said with each attacker and in
points 3 and 4.

## 2. Who attacks

### 2.1 Someone in the same local network

**What they can do:**

- send a discovery probe and get an answer: computer name, display name,
  exchange port, pairing port while the computer waits to pair, and `meta`
  (section 8.1). The answer is neither encrypted nor signed;
- answer someone else's probe with a false answer and so send a computer
  to a wrong address;
- connect to the pairing port while the computer waits to pair and get its
  `Hello` without the code (limitation 1);
- take the pairing wait: a computer that waits handles one connection at a
  time. The first connection that gets through TLS takes the wait, and an
  error in `Hello` or in the code agreement ends the wait (Go `Listen` in
  `pair.go`, Rust `listen_pairing` in `pairing.rs`). The real computer then
  has to try again;
- stand in the middle of a pairing. The six-digit code then matches on the
  two screens with a chance of one in a million per attempt;
- connect to the exchange port, finish TLS and get the computer's
  credentials from its certificate (limitation 2);
- hold handshake slots (section 18).

**What stops them:**

- a discovery answer only says where to try. Who is at the address is
  proven by TLS (section 8.1). The caller knows which key the other side
  must prove and checks it before it sends its own certificate (section 5);
- pairing binds the code to both public keys and to two random numbers.
  The caller commits to its number before it sees the other one, so an
  attacker in the middle cannot choose the code (section 6). Nothing is
  stored until both people confirm;
- at the exchange door only a key with a valid membership gets through.
  Others are dropped without a message (section 5);
- handshake limits and the deadline for the first handshake message
  (section 18; the 2 s deadline is `EXCHANGE_CLIENT_HELLO_TIMEOUT` in
  `tls.rs`, after Go). Rust answers discovery probes only from local
  addresses, at most 20 answers per second in total and 2 per address
  (`discovery.rs`). Go has the same limits (`discovery.go`), but it
  answers only loopback, link-local and its own subnet, while Rust answers
  any private address.

**What does not stop them:** learning names and ports through discovery,
`Hello` on the pairing port, credentials from the exchange port, disturbing
a pairing, and slowing exchange down by holding slots. Pairing protects only
if people really compare the code.

### 2.2 Someone on the internet without a membership

**What they can do:**

- the same as the attacker in the local network, on every port that can be
  reached from the internet: the exchange port, the tunnel through a web
  server (section 8.3), and the pairing port if it is open;
- send packets to the WEB sync UDP socket.

**What stops them:**

- the exchange and tunnel doors as above. In WEB sync a non-member gets code
  `0x0104` and the whole session is closed (sections 5 and 13);
- only an address from which a valid punch arrived in the last 30 seconds
  gets to the WEB sync TLS. A punch carries an HMAC under a key derived from
  the secrets in the signed call and response (section 8.4). Without those
  secrets the attacker cannot make a punch;
- the rendezvous checks the membership of a computer that signs in (Go,
  `sastajaliste.go`).

**What does not stop them:** credentials from the exchange port and
disturbance as above. The outer HTTPS of the tunnel protects only the way to
the web server (section 8.3).

### 2.3 Someone who listens on the network

**What they see:** who talks to whom, when and how much. They see discovery
answers in the local network, addresses and sessions in punches (section
8.4), and the unencrypted start of the TLS handshake. In it Rust sends the
server name `<protokol>-sync` and ALPN (`tls.rs`), so the traffic shows which
application is talking.

**What stops them:** TLS 1.3 encrypts content and certificates, so they do
not see credentials or the pairing `Hello`.

**What does not stop them:** the metadata in the first sentence.

### 2.4 A former member with a revoked key

**What they can do:**

- keep everything they received. A revocation does not delete what was
  already sent;
- exchange with a member the revocation has not reached yet. A revocation
  travels like any other record (section 7);
- hand that member new versions signed with their key as well. The author's
  signature does not look at revocation: the key stays bound to the name
  (section 11). When that member passes them on, members that do have the
  revocation accept them too.

**What stops them:**

- revocation: a signed record that cancels memberships issued up to its
  `issuedAt`. It cannot be withdrawn, not even by a version that deletes it
  (section 7);
- the door checks revocation on every new connection (section 5). The
  receiver of a signal accepts a message only from a member (section 8.4),
  and the rendezvous checks membership at sign-in (Go, `sastajaliste.go`);
- in Go, revoking an admitter's authority also cancels the memberships that
  admitter issued (`provjeriClanstvo` in `ovlast.go`). The protocol
  description does not say this in so many words.

**What does not stop them:** what they already received, and exchange with
members that do not have the revocation yet.

### 2.5 A stolen computer or a copy of the database

**A copy of the database alone:**

- gives all versions and content, memberships, revocations, the network
  public key and the addresses of computers. The description does not
  provide for encrypting the database, and Go uses plain SQLite;
- does not give the computer key or the network key, because they are in
  files next to the database (section 4). Nobody can connect as a member
  with a copy of the database.

**A stolen computer, or a copy of the whole folder with the database:**

- the computer key is in a file without a password (PEM, mode 0600 on Unix:
  `save_key_exclusive` in `identity.rs`, `zapisiKljuc` in Go). Whoever has
  it exchanges as that computer until the network revokes it;
- while the key is not revoked, the computer can ask for its membership to
  be renewed (section 7, "Obnova"). An expired membership still holds for 30
  days of grace;
- if the computer holds the network key, the attacker has the whole
  network: they issue memberships, authorities and revocations. The
  description does not say how a network recovers when the network key
  leaks, nor how the network key is replaced.

**What stops them:** revocation of that key (section 7). The copy of the
network key is encrypted with a password of at least 12 characters (scrypt
and AES-256-GCM, section 7). For the rest, protection has to come from the
operating system, for example disk encryption.

**What does not stop them:** reading data from a stolen disk, and exchange
until revocation.

### 2.6 A malicious rendezvous

This also covers the STUN server and the web server the tunnel goes
through.

**What it can do:**

- see who calls whom, from which addresses, what kind of router they have
  and when (section 8.4). It also sees the credentials (`vj`) in the call and
  the response;
- read the secrets in the call and the response. The messages are signed,
  but not encrypted for the receiver (`SignalBody` in `signal.rs`). From the
  secrets it can derive the punch keys and send valid punches from any
  address. With that it reaches the WEB sync TLS, but no further;
- not pass messages on, hold them back, or send `odbijeno`, `upozorenje`
  and `nema`. WEB sync then does not work;
- a STUN server can report a wrong public address. In the answer Rust looks
  only at the transaction id, with no integrity check (`stun.rs`);
- the web server of a tunnel sees the traffic and can cut it.

**What stops it:**

- the signature of call, response and sync. The receiver checks that `za` is
  its key, that `sastajaliste` is the key of its rendezvous, that `izdano`
  is no more than 10 minutes from its clock, and that it has not seen the
  message before (section 8.4);
- QUIC has its own TLS: the client's key must be the other side's key from
  the preparation (section 8.4). Through the tunnel goes the inner TLS
  (section 8.3).

**What does not stop it:** metadata, disturbing WEB sync, and punches from
other addresses.

### 2.7 A member who lies

A member is a computer the network trusts. The protocol does not limit it
the way it limits a non-member.

**What it can do:**

- get all channels: a member that sends `{"all": true}` gets everything
  (section 15). A channel is not a boundary of rights;
- write any record, including a version that deletes someone else's record.
  What is shown is decided by the surface rule in the application (section
  11, "Sukob dviju izmjena");
- write an unsigned version under another name. A version without a
  signature is accepted for now. The stricter rule for some kinds of record
  does not protect against a member that does not announce the
  `potpis-verzije/1` tag (section 11);
- move its clock up to 5 minutes ahead and win over the edits of others
  (section 11);
- write wrong addresses of other computers. That is why at most 8 addresses
  are called on one path (section 8.5);
- send messages up to the limits in section 9: a delta up to 64 MiB, content
  up to 128 MiB. The description gives no overall limit for what the
  receiver stores;
- not pass on part of the versions. Holes soften this (section 14.3);
- lie in fields that are only for display: `deviceId` in the envelope,
  `program`, `uloge`, `karta`, `meta`.

**What stops it:**

- it cannot forge someone else's signed version, membership, authority,
  revocation or content by digest (sections 7, 11 and 16);
- identity is the key proven in TLS, not the name in a message (section 9);
- the receiver skips invalid versions (section 11).

**An authorised admitter** can admit any key into the network and revoke the
memberships it issued itself (section 7). It chooses the `issuedAt` of a
membership itself, within its authority and at most one hour ahead of the
checker's clock. The name of a computer confirmed by the network key cannot
go to another key that way (section 7). A computer that only an authorised
admitter let in does not have this protection until the network key confirms
it too.

### 2.8 A computer with a sharing permission (draft)

The draft in section 7. No implementation has it yet. According to the
draft such a computer receives only the scope, only for reading and only
until the deadline. It keeps everything it received and can send it on. It
learns the names and public keys of the authors whose versions are in the
scope, and when their memberships were issued and when they expire.

## 3. What we do not protect

- **Data on disk.** The database, the computer key and the network key are
  not encrypted (point 2.5). The bundle for transfer by file is signed but
  not encrypted (section 17). The request and confirmation files of remote
  admission carry a proof, but their fields are readable JSON (section 7).
  The confirmation carries the network key, the membership and the
  addresses of computers.
- **Data among members.** Every member can read and write everything.
  Rights per channel or per record must come from the application.
- **Metadata.** Who talks to whom, when, how much and from which addresses
  is visible to the network, the rendezvous and the tunnel's web server.
- **Availability against a persistent attacker.** Limits soften overload
  but do not prevent it.
- **What has been sent once.** Revocation, expiry and a narrower scope stop
  future exchange, and what was received stays.
- **A computer running malicious software.** It reads the keys and the
  database just as the application does.
- **The holder of the network key and the authorised admitters.** The
  network trusts them with everything the description allows them.
- **Correct clocks.** Deadlines and the order of versions depend on the
  computers' clocks.
- **Claims the application sends.** `meta`, names and display fields are
  not proof.

## 4. Known limitations

1. **`Hello` before the code.** When pairing, both sides send `Hello`
   (computer name, display name, application release and `meta`) before the
   code agreement (section 6). While a computer waits to pair, anyone who
   connects to the pairing port and finishes TLS gets this data, and anyone
   can make a key for TLS. Decisions (18 December 2026): in version 1 it
   stays this way and is recorded here as a limitation. In version 2 `Hello`
   is sent only after the code agreement. The description of version 2
   ([PROTOKOL-V2.md](PROTOKOL-V2.md)) does not contain this yet, and pairing
   today has only version 1.
2. **Credentials on the exchange port.** The callee sends its certificate
   with credentials before it sees the other certificate. Anyone who
   finishes TLS on the exchange port gets that computer's membership, and
   its authority if it has one: the network name and its public key, the
   computer's name and key, who admitted it, and the dates. Go works this
   way (`tlsConfigS` in `keys.go`) and so does Rust (`DynamicCertResolver`
   in `tls.rs`). The protocol description does not say this in so many
   words. The rendezvous sends its certificate without credentials (Go,
   `signal_tls.go`).
3. **One pairing at a time.** A computer waiting to pair handles one
   connection at a time. Whoever connects first and gets through TLS takes
   the wait, and an error ends it (point 2.1).
4. **Six digits and people.** An attacker in the middle guesses the code
   with a chance of one in a million per attempt (section 6). That holds
   only when people really compare the code. Whoever confirms without
   comparing trusts the key on first use (TOFU). The code confirms the
   other side's key, not the name in `Hello`.
5. **The remote admission code.** The code has 8 characters out of 31,
   about 8.5·10^11 possibilities. Whoever intercepts the request or
   confirmation file can guess the code offline. Each guess needs scrypt with
   N = 65536 (section 7). How much that really costs an attacker is not
   checked. The same holds for the password of the network key copy.
6. **Clock.** A membership issued by an authorised admitter may have an
   `issuedAt` up to one hour ahead of the checker's clock. A version may be
   up to 5 minutes ahead of the receiver's clock, and a signal up to 10
   minutes either way. A clock up to 5 minutes fast wins in a conflict of
   edits (sections 7, 8.4 and 11). A computer with a wrong clock judges
   expiry wrongly.
7. **Grace for an expired membership.** An expired membership still holds
   for exchange for 30 days (section 7). A revocation holds as soon as it
   arrives.
8. **Revocation travels slowly and does not cancel signatures.** A member
   the revocation has not reached lets the revoked key in. Versions signed
   with a revoked key stay valid, including those written after the
   revocation, when they reach the network through such a member (sections
   7 and 11).
9. **Versions without a signature.** They are accepted as before and can
   carry any author name (section 11).
10. **The rendezvous knows the punch secrets.** It can send valid punches
    and sees all WEB sync metadata (point 2.6).
11. **STUN without an integrity check.** A wrong answer spoils the
    conclusion about the router and the public address, so WEB sync fails.
12. **Discovery without protection.** Answers to probes are open and
    unsigned (section 8.1).
13. **Application name in the traffic.** In the unencrypted start of TLS,
    Rust sends the name `<protokol>-sync` and ALPN.
14. **Nothing is encrypted at rest**, except the copy of the network key
    (point 3).
15. **Limits against overload** (section 18): 32 handshakes at once, 4 from
    one address and 8 from one public network; 4 incoming and 4 automatic
    outgoing exchanges; deadline 60 s for sending and 120 s for receiving while no
    data moves, and at most 1 h for a whole conversation; signal frame
    64 KiB. An attacker without a membership can hold handshake
    slots, and a member can send large messages up to the limits in section
    9. Rust has 32 handshakes and 4 exchanges in `lan.rs`. Rust has no limit
    per address or per network; Go has one (4 per address, 8 per network,
    `vrata_adrese.go`).
16. **The network key is not replaced.** The description has no procedure
    to replace the network key or to recover when it leaks.
17. **Small-order keys.** Signatures are checked as in Go, without the
    cofactor, and a small-order key is not refused (section 4). For such a
    key a signature can be made without the private key. Whether such a key
    can get a membership by any path is not checked.
18. **Rust does not enforce all rules itself.** In Rust, revocation, grace
    and the first-issued-membership rule at the door must be checked by the
    application. The library checks records (`trust.rs`), but keeps no
    ledger of revocations.
19. **Rust also has another shape of bundle.** The encrypted bundle
    `bundle_v2` exists only in Rust, and Go does not read it. The
    `bundle_v2` bundle encrypts content for one receiver (X25519 and
    ChaCha20-Poly1305). It is part of the version 2 sketch and is not
    reviewed further here.

## 5. Closing

syncnet is alpha and stays alpha until someone from outside reviews it. This
document was written by reading the description and the code. It does not
replace an external security review.
