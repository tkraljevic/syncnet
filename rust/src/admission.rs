//! Admission at a distance (`docs/PROTOKOL.md`, section 7, "Primanje na daljinu").
//!
//! When the new computer and the one that admits it cannot meet on one local network, two
//! files travel instead of a pairing, by e-mail for example:
//!
//! 1. a request from the new computer: its name and public key, signed with that key;
//! 2. a confirmation from the admitter: the network, a membership for that key and the
//!    nodes the new computer can sync with.
//!
//! Files can be caught and swapped on the way, so a secret admission code binds them: 8
//! characters from [`CODE_ALPHABET`] that the new computer shows and a person reads to the
//! admitter on another channel (the phone, never the same e-mail). The request and the
//! confirmation carry a proof (HMAC-SHA256) under a key derived from that code with scrypt
//! ([`ProofKey`]). The admitter takes only a request whose proof matches the code it was
//! told, and the new computer only a confirmation whose proof matches its own code.
//!
//! The application gives the three labels ([`AdmissionLabels`]): of the request, of the
//! confirmation and of admission (the prefix of the scrypt salt). The labels of the request
//! and of the confirmation are the files' `v` and the start of what their proofs cover.
//!
//! This module makes and checks the two files, byte for byte as the Go implementation does.
//! What the application keeps does not belong here: the request waiting for its
//! confirmation and its code (Go keeps both next to the node key, not in the database),
//! the refusal to make a request when the node is already in a network, the check of the
//! node name in a request (given to [`Request::read`] as a rule), the membership and ovlast
//! the admitter issues and stores, which nodes go into the confirmation (Go: each known
//! node with an address and a valid membership, those always exposed first), the refusal
//! of a confirmation from another network than the one the node is already in, and which
//! of the confirmation's nodes the new computer takes in.
//!
//! The files are read as Go's `encoding/json` reads them ([`crate::wire::go_object`]):
//! field names in any ASCII case, the last of a repeated field, a missing one as Go's empty
//! value. They are written as Go's `json.MarshalIndent` with two spaces writes them.

use crate::identity::{parse_public_key_bytes, public_key_to_base64};
use crate::trust::{Membership, NetworkKey, Ovlast, TrustError};
use crate::wire::conversation_v1::{go_time_text, go_time_write, go_zero_time_text};
use crate::wire::go_base64::decode_std;
use crate::wire::go_json::to_go_json_vec;
use crate::wire::go_object::{self, Field, Kind, Schema, go_struct, name_matches};
use crate::wire::go_raw::RawJson;
use crate::wire::{go_text, go_time};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;

/// The characters of an admission code: capital letters and digits without the ones that
/// look alike (`0`/`O`, `1`/`I`/`L`).
pub const CODE_ALPHABET: &str = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
/// How many characters an admission code has, without the `-` in the middle.
pub const CODE_LEN: usize = 8;
/// How many random bytes of salt a request carries. A request with fewer is refused; Go
/// takes one with more.
pub const SALT_LEN: usize = 16;
/// The largest request file read, in bytes (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 64 << 10;
/// The largest confirmation file read, in bytes (1 MiB).
pub const MAX_CONFIRMATION_BYTES: usize = 1 << 20;
/// scrypt cost of the proof key: N = 2^16 (64 MiB, tenths of a second), r = 8, p = 1.
pub const SCRYPT_LOG_N: u8 = 16;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;
/// Length of the proof key in bytes.
pub const PROOF_KEY_LEN: usize = 32;

/// The three labels the application gives. In the Go implementation they are
/// `gocop-zahtjev/1`, `gocop-potvrda/1` and `gocop-primanje/1|`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionLabels {
    /// The request's `v`, and what its proof starts with (followed by `|`).
    pub request: String,
    /// The confirmation's `v`, and what its proof starts with (followed by `|`).
    pub confirmation: String,
    /// What the scrypt salt starts with, as it is: the request's salt follows it directly.
    pub admission: String,
}

/// Why a request or a confirmation was not made or not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// The file is larger than [`MAX_REQUEST_BYTES`].
    RequestTooLarge,
    /// The file is larger than [`MAX_CONFIRMATION_BYTES`].
    ConfirmationTooLarge,
    /// The file is not JSON of a request, or its `v` is not the request label.
    NotARequest,
    /// The file is not JSON of a confirmation, or its `v` is not the confirmation label.
    NotAConfirmation,
    /// The application's rule refused the node name in the request.
    NodeName(String),
    /// The key in the request is not 32 bytes of base64.
    RequestKey(String),
    /// The request's signature does not hold under the key it carries.
    RequestSignature,
    /// The request has no proof of the admission code, or a salt shorter than
    /// [`SALT_LEN`].
    MissingProof,
    /// The admission code has a character that is not in [`CODE_ALPHABET`] (spaces and `-`
    /// aside, small letters taken as capitals).
    CodeCharacter,
    /// The admission code does not have [`CODE_LEN`] characters.
    CodeLength,
    /// The admission code does not match the request's proof.
    RequestCode,
    /// The confirmation answers another request of this node than the one waiting.
    OtherRequest,
    /// The confirmation's proof does not match the admission code of the waiting request:
    /// it was changed or swapped.
    ConfirmationProof,
    /// The waiting request does not read as a request.
    PendingRequest(String),
    /// The network key in the confirmation is not 32 bytes of base64.
    NetworkKey(String),
    /// The confirmation's membership is for another node.
    OtherNode { device_id: String },
    /// The confirmation's membership does not hold.
    Membership(TrustError),
    /// The file cannot be written (a time Go cannot write either).
    Write(String),
}

impl AdmissionError {
    /// Whether this is Go's `ErrKodPrimanja`: the admission code is not well formed or does
    /// not match the request.
    pub fn is_code_error(&self) -> bool {
        matches!(
            self,
            Self::CodeCharacter | Self::CodeLength | Self::RequestCode
        )
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestTooLarge => write!(f, "file is too large for a request"),
            Self::ConfirmationTooLarge => write!(f, "file is too large for a confirmation"),
            Self::NotARequest => write!(f, "file is not an admission request"),
            Self::NotAConfirmation => write!(f, "file is not an admission confirmation"),
            Self::NodeName(e) => write!(f, "node name in the request: {e}"),
            Self::RequestKey(e) => write!(f, "key in the request: {e}"),
            Self::RequestSignature => {
                write!(f, "request signature does not hold: the file was changed")
            }
            Self::MissingProof => write!(f, "request has no proof of the admission code"),
            Self::CodeCharacter => write!(
                f,
                "admission code does not match: it has only the letters and digits shown on the new computer"
            ),
            Self::CodeLength => write!(
                f,
                "admission code does not match: it has {CODE_LEN} characters"
            ),
            Self::RequestCode => write!(
                f,
                "admission code does not match the request: check it with the person at that computer; if it still does not match, the request may have been swapped"
            ),
            Self::OtherRequest => {
                write!(f, "confirmation answers an older request of this computer")
            }
            Self::ConfirmationProof => write!(
                f,
                "confirmation does not match this computer's admission code: it was changed or swapped"
            ),
            Self::PendingRequest(e) => write!(f, "waiting request: {e}"),
            Self::NetworkKey(e) => write!(f, "network key in the confirmation: {e}"),
            Self::OtherNode { device_id } => {
                write!(
                    f,
                    "confirmation was issued to node {device_id}, not this one"
                )
            }
            Self::Membership(e) => write!(f, "membership in the confirmation: {e}"),
            Self::Write(e) => write!(f, "file cannot be written: {e}"),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// A new admission code to show on the new computer, written `XXXX-XXXX`. Each character
/// is a random byte modulo the alphabet's length, as in Go.
pub fn new_code() -> String {
    let mut b = [0u8; CODE_LEN];
    OsRng.fill_bytes(&mut b);
    let alphabet = CODE_ALPHABET.as_bytes();
    let chars: String = b
        .iter()
        .map(|&x| char::from(alphabet[usize::from(x) % alphabet.len()]))
        .collect();
    format!("{}-{}", &chars[..CODE_LEN / 2], &chars[CODE_LEN / 2..])
}

/// A new random salt for a request.
pub fn new_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// A character as Go's `unicode.ToUpper` gives it: Rust's mapping where it is one
/// character, and the character itself where Rust's is longer (`ß` is `SS` in Rust and
/// stays `ß` in Go). The two differ nowhere else that could give a character of the code.
fn go_to_upper(c: char) -> char {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// The admission code as a person types it, made into the 8 characters that go into the
/// proof key: small letters as capitals, spaces and `-` left out. As Go, `ſ` reads as `S`.
pub fn normalize_code(code: &str) -> Result<String, AdmissionError> {
    let mut out = String::with_capacity(CODE_LEN);
    for c in code.chars().map(go_to_upper) {
        match c {
            ' ' | '-' => {}
            c if CODE_ALPHABET.contains(c) => out.push(c),
            _ => return Err(AdmissionError::CodeCharacter),
        }
    }
    if out.len() != CODE_LEN {
        return Err(AdmissionError::CodeLength);
    }
    Ok(out)
}

/// The key of the proofs, derived from the admission code and the request's salt:
/// scrypt(code, admission label ‖ salt, N = 2^16, r = 8, p = 1, 32 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct ProofKey([u8; PROOF_KEY_LEN]);

impl fmt::Debug for ProofKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofKey(..)")
    }
}

impl ProofKey {
    /// Derives the key; the code is normalized first ([`normalize_code`]).
    pub fn derive(
        code: &str,
        salt: &[u8],
        labels: &AdmissionLabels,
    ) -> Result<Self, AdmissionError> {
        let code = normalize_code(code)?;
        let mut full_salt = Vec::with_capacity(labels.admission.len() + salt.len());
        full_salt.extend_from_slice(labels.admission.as_bytes());
        full_salt.extend_from_slice(salt);
        let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, PROOF_KEY_LEN)
            .expect("fixed scrypt parameters are valid");
        let mut key = [0u8; PROOF_KEY_LEN];
        scrypt::scrypt(code.as_bytes(), &full_salt, &params, &mut key)
            .expect("the output length is the one the parameters give");
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; PROOF_KEY_LEN] {
        &self.0
    }

    /// For the fuzz targets only (`fuzz/`): the key from its bytes, without scrypt, which
    /// takes tenths of a second for each input.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_from_bytes(bytes: [u8; PROOF_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// base64(HMAC-SHA256(key, label ‖ `|` ‖ bytes)).
    pub fn proof(&self, label: &str, bytes: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key");
        mac.update(label.as_bytes());
        mac.update(b"|");
        mac.update(bytes);
        STANDARD.encode(mac.finalize().into_bytes())
    }

    /// Whether `written` is the proof of `bytes`, compared as Go's `hmac.Equal` compares
    /// the two texts: in constant time, and only the exact base64 text matches.
    pub fn proof_matches(&self, label: &str, bytes: &[u8], written: &str) -> bool {
        let want = self.proof(label, bytes);
        want.len() == written.len()
            && want
                .bytes()
                .zip(written.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

/// JSON as Go's `json.MarshalIndent(v, "", "  ")` writes it, from the compact text
/// `json.Marshal` gives: each element and member on its own line, `": "` after a key, and
/// an empty object or array as `{}` or `[]`.
fn go_indent(compact: &[u8]) -> Vec<u8> {
    fn newline(out: &mut Vec<u8>, depth: usize) {
        out.push(b'\n');
        for _ in 0..depth {
            out.extend_from_slice(b"  ");
        }
    }
    let mut out = Vec::with_capacity(compact.len() * 2);
    let (mut depth, mut need_indent, mut in_string, mut escaped) = (0usize, false, false, false);
    for &c in compact {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        if need_indent && c != b'}' && c != b']' {
            need_indent = false;
            depth += 1;
            newline(&mut out, depth);
        }
        match c {
            b'"' => {
                in_string = true;
                out.push(c);
            }
            b'{' | b'[' => {
                need_indent = true;
                out.push(c);
            }
            b',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            b':' => out.extend_from_slice(b": "),
            b'}' | b']' => {
                if need_indent {
                    need_indent = false;
                } else {
                    depth -= 1;
                    newline(&mut out, depth);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn indented<T: Serialize>(value: &T) -> Result<Vec<u8>, AdmissionError> {
    to_go_json_vec(value)
        .map(|compact| go_indent(&compact))
        .map_err(|e| AdmissionError::Write(e.to_string()))
}

/// A request of a new computer to be admitted into a network (Go's `Zahtjev`).
///
/// `time` is the time as it came, read as Go reads a `time.Time`, and written as Go writes
/// it ([`go_time::to_go_text`]); a missing or `null` one is Go's zero time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct Request {
    /// The request label.
    #[serde(rename = "v", default)]
    pub version: String,
    #[serde(rename = "cvor", default)]
    pub node_id: String,
    /// Not written when it is empty.
    #[serde(rename = "naziv", default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// The new computer's public key, base64.
    #[serde(rename = "kljuc", default)]
    pub public_key: String,
    /// The program's release on the new computer. Not written when it is empty.
    #[serde(rename = "izdanje", default, skip_serializing_if = "String::is_empty")]
    pub release: String,
    #[serde(
        rename = "vrijeme",
        default = "go_zero_time_text",
        deserialize_with = "go_time_text",
        serialize_with = "go_time_write"
    )]
    pub time: String,
    /// Random salt for the proof key, base64.
    #[serde(rename = "sol", default)]
    pub salt: String,
    /// HMAC under the key from the admission code, base64.
    #[serde(rename = "dokaz", default)]
    pub proof: String,
    /// Signature of the new computer's key, base64.
    #[serde(rename = "potpis", default)]
    pub signature: String,
}

const REQUEST_SCHEMA: Schema = Schema {
    fields: &[
        Field::value("v"),
        Field::value("cvor"),
        Field::value("naziv"),
        Field::value("kljuc"),
        Field::value("izdanje"),
        Field::time("vrijeme"),
        Field::value("sol"),
        Field::value("dokaz"),
        Field::value("potpis"),
    ],
    baseline: &[],
};
go_struct!(Request, REQUEST_SCHEMA);

impl Request {
    /// A request without proof and signature (see [`Request::seal`]); its time is
    /// `time_unix`, a whole second in UTC, as Go makes it.
    pub fn new(
        labels: &AdmissionLabels,
        node_id: &str,
        name: &str,
        public_key: &VerifyingKey,
        release: &str,
        time_unix: i64,
        salt: &[u8],
    ) -> Self {
        Self {
            version: labels.request.clone(),
            node_id: node_id.to_owned(),
            name: name.to_owned(),
            public_key: public_key_to_base64(public_key.as_bytes()),
            release: release.to_owned(),
            time: crate::trust::rfc3339_unix::format_utc(time_unix),
            salt: STANDARD.encode(salt),
            proof: String::new(),
            signature: String::new(),
        }
    }

    /// What both the signature and the proof cover: the request as compact JSON with
    /// `dokaz` and `potpis` empty. Empty when Go cannot write the request (a time it has no
    /// text for), as Go then signs and checks nothing but empty bytes.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let bare = Self {
            proof: String::new(),
            signature: String::new(),
            ..self.clone()
        };
        to_go_json_vec(&bare).unwrap_or_default()
    }

    /// The file of the request: the proof under `key` with the label in `version`, then the
    /// signature of `node_key`, written as Go writes the file.
    pub fn seal(
        mut self,
        key: &ProofKey,
        node_key: &SigningKey,
    ) -> Result<Vec<u8>, AdmissionError> {
        self.proof = String::new();
        self.signature = String::new();
        let bytes = to_go_json_vec(&self).map_err(|e| AdmissionError::Write(e.to_string()))?;
        self.proof = key.proof(&self.version, &bytes);
        self.signature = STANDARD.encode(node_key.sign(&bytes).to_bytes());
        self.to_file()
    }

    /// The request as Go writes its file (`json.MarshalIndent`, two spaces).
    pub fn to_file(&self) -> Result<Vec<u8>, AdmissionError> {
        indented(self)
    }

    /// Reads a request file as the admitter does (Go's `ProcitajZahtjev`): its size, its
    /// form and label, the node name by `name_rule` (an error there is
    /// [`AdmissionError::NodeName`]), the signature, and that it carries a proof. Whether
    /// the proof matches the admission code is [`Request::key_if_code_matches`].
    pub fn read(
        raw: &[u8],
        labels: &AdmissionLabels,
        name_rule: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<Self, AdmissionError> {
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(AdmissionError::RequestTooLarge);
        }
        let request: Self = go_text::from_slice(raw).map_err(|_| AdmissionError::NotARequest)?;
        if request.version != labels.request {
            return Err(AdmissionError::NotARequest);
        }
        name_rule(&request.node_id).map_err(AdmissionError::NodeName)?;
        request.check_signature()?;
        Ok(request)
    }

    /// The request was signed by the key it carries and carries a proof (Go's
    /// `provjeriPotpis`). A key of 32 bytes that is not a point of the curve gives a bad
    /// signature, as in Go.
    fn check_signature(&self) -> Result<(), AdmissionError> {
        let key = parse_public_key_bytes(&self.public_key)
            .map_err(|e| AdmissionError::RequestKey(e.to_string()))?;
        let holds = VerifyingKey::from_bytes(&key).is_ok_and(|key| {
            decode_std(&self.signature)
                .ok()
                .and_then(|raw| Signature::from_slice(&raw).ok())
                .is_some_and(|sig| key.verify(&self.signed_bytes(), &sig).is_ok())
        });
        if !holds {
            return Err(AdmissionError::RequestSignature);
        }
        match decode_std(&self.salt) {
            Ok(salt) if salt.len() >= SALT_LEN && !self.proof.is_empty() => Ok(()),
            _ => Err(AdmissionError::MissingProof),
        }
    }

    /// The proof key from the admission code a person read to the admitter, when the code
    /// matches the request's proof (Go's `kljucAkoKodOdgovara`). The request must have been
    /// read with [`Request::read`].
    pub fn key_if_code_matches(
        &self,
        code: &str,
        labels: &AdmissionLabels,
    ) -> Result<ProofKey, AdmissionError> {
        let salt = decode_std(&self.salt).unwrap_or_default();
        let key = ProofKey::derive(code, &salt, labels)?;
        if !key.proof_matches(&labels.request, &self.signed_bytes(), &self.proof) {
            return Err(AdmissionError::RequestCode);
        }
        Ok(key)
    }
}

/// A new request of this node, with a new admission code and salt (Go's
/// `NapraviZahtjev`): the request file and the code to show, written `XXXX-XXXX`. The
/// application keeps both until the confirmation comes; a new request replaces the one
/// before.
pub fn create_request(
    labels: &AdmissionLabels,
    node_key: &SigningKey,
    node_id: &str,
    name: &str,
    release: &str,
    now_unix: i64,
) -> Result<(Vec<u8>, String), AdmissionError> {
    let code = new_code();
    let salt = new_salt();
    let key = ProofKey::derive(&code, &salt, labels)?;
    let request = Request::new(
        labels,
        node_id,
        name,
        &node_key.verifying_key(),
        release,
        now_unix,
        &salt,
    );
    Ok((request.seal(&key, node_key)?, code))
}

/// A node the new computer can sync with, with its membership so the new computer trusts
/// it before the first exchange (Go's `CvorPotvrde`, a `Peer` with `clanstvo`).
///
/// Go's `last_seen`, `last_sync` and `last_sync_note` are read as Go's types and not kept:
/// Go clears them in a confirmation it writes and in one it takes in. `addresses` is
/// written as `null` when it is empty, as Go writes a list it never filled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct ConfirmationNode {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(
        default,
        deserialize_with = "go_object::vec",
        serialize_with = "null_if_empty"
    )]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub is_bootstrap: bool,
    #[serde(
        default = "go_zero_time_text",
        deserialize_with = "go_time_text",
        serialize_with = "go_time_write"
    )]
    pub created_at: String,
    #[serde(rename = "clanstvo", default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<Membership>,
}

impl Default for ConfirmationNode {
    fn default() -> Self {
        Self {
            node_id: String::new(),
            name: String::new(),
            public_key: String::new(),
            addresses: Vec::new(),
            is_bootstrap: false,
            created_at: go_zero_time_text(),
            membership: None,
        }
    }
}

const CONFIRMATION_NODE_SCHEMA: Schema = Schema {
    fields: &[
        Field::value("node_id"),
        Field::value("name"),
        Field::value("public_key"),
        Field::new("addresses", Kind::Slice),
        Field::value("is_bootstrap"),
        Field::new("last_seen", Kind::Check(go_time_value)),
        Field::new("last_sync", Kind::Check(go_time_value)),
        Field::new("last_sync_note", Kind::Check(go_string_value)),
        Field::time("created_at"),
        Field::new("clanstvo", Kind::Struct),
    ],
    baseline: &[],
};
go_struct!(ConfirmationNode, CONFIRMATION_NODE_SCHEMA);

/// A value Go reads into a `*time.Time` (`null` never gets here).
fn go_time_value(raw: &str) -> Result<(), String> {
    go_time::from_json(raw).map(drop)
}

/// A value Go reads into a `string` (`null` never gets here).
fn go_string_value(raw: &str) -> Result<(), String> {
    serde_json::from_str::<String>(&go_text::as_text(raw))
        .map(drop)
        .map_err(|e| e.to_string())
}

/// A list Go never filled is written as `null`.
fn null_if_empty<S: Serializer, T: Serialize>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() {
        s.serialize_none()
    } else {
        v.serialize(s)
    }
}

/// The admitter's answer to a request (Go's `Potvrda`): the membership and the nodes the
/// new computer syncs with.
///
/// `nodes` is written as `null` when it is empty, as Go writes it when no node goes in.
/// `issued_at` is a time kept and written as [`Request::time`] is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct Confirmation {
    /// The confirmation label.
    #[serde(rename = "v", default)]
    pub version: String,
    /// The network's name.
    #[serde(rename = "mreza", default)]
    pub network: String,
    /// The network's public key, base64.
    #[serde(rename = "kljuc_mreze", default)]
    pub network_key: String,
    #[serde(rename = "clanstvo", default = "empty_membership")]
    pub membership: Membership,
    /// The ovlast to admit others, when the admitter gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovlast: Option<Ovlast>,
    /// The admitter's node id.
    #[serde(rename = "izdao", default)]
    pub issued_by: String,
    #[serde(
        rename = "izdano",
        default = "go_zero_time_text",
        deserialize_with = "go_time_text",
        serialize_with = "go_time_write"
    )]
    pub issued_at: String,
    #[serde(
        rename = "cvorovi",
        default,
        deserialize_with = "go_object::vec",
        serialize_with = "null_if_empty"
    )]
    pub nodes: Vec<ConfirmationNode>,
    /// The salt of the request it answers, as the request wrote it.
    #[serde(rename = "sol", default)]
    pub salt: String,
    /// HMAC under the key from the admission code, base64. Not written when it is empty.
    #[serde(rename = "dokaz", default, skip_serializing_if = "String::is_empty")]
    pub proof: String,
}

const CONFIRMATION_SCHEMA: Schema = Schema {
    fields: &[
        Field::value("v"),
        Field::value("mreza"),
        Field::value("kljuc_mreze"),
        Field::new("clanstvo", Kind::Struct),
        Field::new("ovlast", Kind::Struct),
        Field::value("izdao"),
        Field::time("izdano"),
        Field::new("cvorovi", Kind::StructSlice),
        Field::value("sol"),
        Field::value("dokaz"),
    ],
    baseline: &[],
};
go_struct!(Confirmation, CONFIRMATION_SCHEMA);

/// The membership Go has before it reads one: every field empty.
fn empty_membership() -> Membership {
    serde_json::from_str("{}").expect("an empty object reads as a membership")
}

/// The confirmation's `clanstvo` as Go reads it. In Go it is a struct, not a pointer: each
/// object given for it adds its fields to the same struct, and `null` changes nothing, also
/// after an object. ([`Kind::Struct`] is a pointer's rule, where `null` clears it.)
struct MembershipAsValue(Option<Membership>);

impl go_text::GoRead for MembershipAsValue {}

impl<'de> Deserialize<'de> for MembershipAsValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(MembershipAsValueVisitor)
    }
}

struct MembershipAsValueVisitor;

impl<'de> Visitor<'de> for MembershipAsValueVisitor {
    type Value = MembershipAsValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON objekt")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(MembershipAsValue(None))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members: Vec<String> = Vec::new();
        while let Some(key) = map.next_key::<Box<RawValue>>()? {
            let key: String =
                serde_json::from_str(&go_text::as_text(key.get())).map_err(de::Error::custom)?;
            let value: Box<RawValue> = map.next_value()?;
            let text = value.get().trim();
            if !name_matches(&key, "clanstvo") || text == "null" {
                continue;
            }
            // An object, as the confirmation's own reader has checked.
            let inner = text
                .strip_prefix('{')
                .and_then(|t| t.strip_suffix('}'))
                .ok_or_else(|| de::Error::custom("clanstvo nije objekt"))?
                .trim();
            if !inner.is_empty() {
                members.push(inner.to_owned());
            }
        }
        if members.is_empty() {
            return Ok(MembershipAsValue(None));
        }
        serde_json::from_str::<Membership>(&format!("{{{}}}", members.join(",")))
            .map(|m| MembershipAsValue(Some(m)))
            .map_err(de::Error::custom)
    }
}

/// The confirmation without its proof in a form that does not depend on spacing or on the
/// order of its top-level fields (Go's `kanonPotvrde`): its members read into a map of raw
/// values, `dokaz` taken out (that exact key), and written as Go writes the map, keys in
/// byte order and each value compact.
fn canonical(raw: &[u8]) -> Result<Vec<u8>, String> {
    let CanonicalMap(map) = go_text::from_slice(raw).map_err(|e| e.to_string())?;
    match map {
        Some(mut map) => {
            map.remove("dokaz");
            to_go_json_vec(&map).map_err(|e| e.to_string())
        }
        None => Ok(b"null".to_vec()),
    }
}

/// Go's `map[string]json.RawMessage`: keys read as Go reads text, the last of a repeated
/// key, values kept as they came (written compact by [`crate::wire::go_json::go_raw_json_vec`]).
struct CanonicalMap(Option<BTreeMap<String, RawJson>>);

impl go_text::GoRead for CanonicalMap {}

impl<'de> Deserialize<'de> for CanonicalMap {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(CanonicalMapVisitor)
    }
}

struct CanonicalMapVisitor;

impl<'de> Visitor<'de> for CanonicalMapVisitor {
    type Value = CanonicalMap;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON objekt")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(CanonicalMap(None))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        while let Some(key) = map.next_key::<Box<RawValue>>()? {
            let key: String =
                serde_json::from_str(&go_text::as_text(key.get())).map_err(de::Error::custom)?;
            out.insert(key, map.next_value::<RawJson>()?);
        }
        Ok(CanonicalMap(Some(out)))
    }
}

impl Confirmation {
    /// A confirmation answering `request`, issued now (`issued_at_unix`, a whole second in
    /// UTC) by `issued_by` in `network`, with no ovlast and no nodes yet.
    pub fn answering(
        labels: &AdmissionLabels,
        request: &Request,
        network: &NetworkKey,
        membership: Membership,
        issued_by: &str,
        issued_at_unix: i64,
    ) -> Self {
        Self {
            version: labels.confirmation.clone(),
            network: network.name.clone(),
            network_key: network.public_b64(),
            membership,
            ovlast: None,
            issued_by: issued_by.to_owned(),
            issued_at: crate::trust::rfc3339_unix::format_utc(issued_at_unix),
            nodes: Vec::new(),
            salt: request.salt.clone(),
            proof: String::new(),
        }
    }

    /// What the proof covers: the confirmation without `dokaz`, its keys in order.
    pub fn proof_bytes(&self) -> Result<Vec<u8>, AdmissionError> {
        let bare = Self {
            proof: String::new(),
            ..self.clone()
        };
        let compact = to_go_json_vec(&bare).map_err(|e| AdmissionError::Write(e.to_string()))?;
        canonical(&compact).map_err(AdmissionError::Write)
    }

    /// The file of the confirmation, with the proof under `key` (from
    /// [`Request::key_if_code_matches`]) and the label in `version`, written as Go writes
    /// it (Go's `potpisanKodom`).
    pub fn to_file(&self, key: &ProofKey) -> Result<Vec<u8>, AdmissionError> {
        let sealed = Self {
            proof: key.proof(&self.version, &self.proof_bytes()?),
            ..self.clone()
        };
        indented(&sealed)
    }

    /// Reads a confirmation file as the new computer does (the first part of Go's
    /// `procitajPotvrdu`): its size, its form and label, and that it answers the waiting
    /// request (`pending_request`, the file as it was made) with a proof under the key from
    /// that request's admission `code`. Whether it is for this node is
    /// [`Confirmation::check_for`].
    pub fn read(
        raw: &[u8],
        labels: &AdmissionLabels,
        pending_request: &[u8],
        code: &str,
    ) -> Result<Self, AdmissionError> {
        Self::read_with(raw, labels, pending_request, |salt| {
            ProofKey::derive(code, salt, labels)
        })
    }

    /// For the fuzz targets only (`fuzz/`): [`Confirmation::read`] with the proof key given,
    /// so that no input waits for scrypt.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_read_with_key(
        raw: &[u8],
        labels: &AdmissionLabels,
        pending_request: &[u8],
        key: &ProofKey,
    ) -> Result<Self, AdmissionError> {
        Self::read_with(raw, labels, pending_request, |_| Ok(key.clone()))
    }

    /// [`Confirmation::read`] with the proof key from the request's salt by `key_for`.
    fn read_with(
        raw: &[u8],
        labels: &AdmissionLabels,
        pending_request: &[u8],
        key_for: impl FnOnce(&[u8]) -> Result<ProofKey, AdmissionError>,
    ) -> Result<Self, AdmissionError> {
        if raw.len() > MAX_CONFIRMATION_BYTES {
            return Err(AdmissionError::ConfirmationTooLarge);
        }
        let mut confirmation: Self =
            go_text::from_slice(raw).map_err(|_| AdmissionError::NotAConfirmation)?;
        if confirmation.version != labels.confirmation {
            return Err(AdmissionError::NotAConfirmation);
        }
        let MembershipAsValue(membership) =
            go_text::from_slice(raw).map_err(|_| AdmissionError::NotAConfirmation)?;
        confirmation.membership = membership.unwrap_or_else(empty_membership);

        let request: Request = go_text::from_slice(pending_request)
            .map_err(|e| AdmissionError::PendingRequest(e.to_string()))?;
        if confirmation.salt != request.salt {
            return Err(AdmissionError::OtherRequest);
        }
        let salt = decode_std(&request.salt).unwrap_or_default();
        let key = key_for(&salt)?;
        let holds = canonical(raw).is_ok_and(|bytes| {
            key.proof_matches(&labels.confirmation, &bytes, &confirmation.proof)
        });
        if !holds {
            return Err(AdmissionError::ConfirmationProof);
        }
        Ok(confirmation)
    }

    /// The membership is for this node and holds in the confirmation's network at
    /// `now_unix` (Go's `provjeriSadrzajPotvrde`, without the check that the node is not
    /// already in another network, which the application makes). Gives the network key.
    pub fn check_for(
        &self,
        device_id: &str,
        device_key: &VerifyingKey,
        now_unix: i64,
    ) -> Result<VerifyingKey, AdmissionError> {
        let network = parse_public_key_bytes(&self.network_key)
            .map_err(|e| AdmissionError::NetworkKey(e.to_string()))?;
        if self.membership.device_id != device_id
            || self.membership.device_key != public_key_to_base64(device_key.as_bytes())
        {
            return Err(AdmissionError::OtherNode {
                device_id: self.membership.device_id.clone(),
            });
        }
        // Go takes any 32 bytes as the key; no signature holds under one that is not a
        // point of the curve, so the membership does not hold.
        let Ok(network) = VerifyingKey::from_bytes(&network) else {
            return Err(AdmissionError::Membership(
                self.membership_error_under_non_point(&network),
            ));
        };
        self.membership
            .verify(&network, device_key, now_unix)
            .map_err(AdmissionError::Membership)?;
        Ok(network)
    }

    /// The reason Go's `Membership.Verify` gives under a network key of 32 bytes that is
    /// not a point of the curve, its checks in its order: the network named in the
    /// membership first, then the admitter's ovlast (its network, then its signature,
    /// which cannot hold), then the membership's own signature, which cannot hold either.
    /// Go's check of the device key comes between the first two; `check_for` has already
    /// made it, as Go's caller has.
    fn membership_error_under_non_point(&self, network: &[u8; 32]) -> TrustError {
        let network = public_key_to_base64(network);
        if self.membership.network != network {
            return TrustError::OtherNetwork;
        }
        match &self.membership.admitter {
            None => TrustError::BadSignature,
            Some(ovlast) if ovlast.network != network => {
                TrustError::AdmitterOvlast(Box::new(TrustError::OtherNetwork))
            }
            Some(_) => TrustError::AdmitterOvlast(Box::new(TrustError::BadSignature)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::Validity;
    use crate::wire::go_json::go_raw_json_vec;
    use serde_json::Value;

    fn labels() -> AdmissionLabels {
        AdmissionLabels {
            request: "gocop-zahtjev/1".into(),
            confirmation: "gocop-potvrda/1".into(),
            admission: "gocop-primanje/1|".into(),
        }
    }

    fn wire_vectors() -> Value {
        serde_json::from_str(include_str!("../../vektori/vektori-zice.json")).unwrap()
    }

    fn conversation_vectors() -> Value {
        serde_json::from_str(include_str!("../../vektori/vektori-razgovora.json")).unwrap()
    }

    fn seed(v: &Value, name: &str) -> SigningKey {
        let seed: [u8; 32] = hex::decode(v["ulaz"][name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        SigningKey::from_bytes(&seed)
    }

    fn text<'a>(v: &'a Value, name: &str) -> &'a str {
        v["primanje"][name].as_str().unwrap()
    }

    #[test]
    fn admission_vectors_match_byte_for_byte() {
        let (w, c) = (wire_vectors(), conversation_vectors());
        let labels = labels();
        let now = w["ulaz"]["vrijeme"].as_i64().unwrap();
        let (a, b, network) = (
            seed(&w, "sjemeA"),
            seed(&w, "sjemeB"),
            seed(&w, "sjemeMreze"),
        );
        let code = text(&c, "kod");
        let salt = decode_std(text(&c, "sol")).unwrap();
        assert_eq!(salt, [0xCC; SALT_LEN]);

        let key = ProofKey::derive(code, &salt, &labels).unwrap();
        assert_eq!(hex::encode(key.as_bytes()), text(&c, "kljucDokaza"));

        // The request of computer B.
        let request = Request::new(
            &labels,
            "racunalo-b",
            "Računalo B",
            &b.verifying_key(),
            "1.0.0",
            now,
            &salt,
        );
        assert_eq!(
            request.signed_bytes(),
            text(&c, "zahtjevBajtovi").as_bytes()
        );
        let file = request.seal(&key, &b).unwrap();
        assert_eq!(
            String::from_utf8(file.clone()).unwrap(),
            text(&c, "zahtjev")
        );

        let read = Request::read(&file, &labels, |_| Ok(())).unwrap();
        assert_eq!(read.proof, text(&c, "zahtjevDokaz"));
        assert_eq!(read.signature, text(&c, "zahtjevPotpis"));
        assert_eq!(read.to_file().unwrap(), file);
        let admitter_key = read.key_if_code_matches("7kq4 m2xd", &labels).unwrap();
        assert_eq!(admitter_key, key);

        // The admitter's confirmation.
        let network = NetworkKey::from_signing_key("Obitelj", network);
        let membership = network
            .admit_member(
                "racunalo-b",
                &b.verifying_key(),
                "admin-1",
                Validity {
                    issued_at: now,
                    valid_for_secs: 3600,
                },
            )
            .unwrap();
        let mut confirmation =
            Confirmation::answering(&labels, &read, &network, membership, "admin-1", now);
        confirmation.nodes.push(ConfirmationNode {
            node_id: "admin-1".into(),
            name: "Admin 1".into(),
            public_key: public_key_to_base64(a.verifying_key().as_bytes()),
            addresses: vec!["192.0.2.1:4710".into()],
            is_bootstrap: false,
            created_at: crate::trust::rfc3339_unix::format_utc(now),
            membership: None,
        });
        assert_eq!(
            confirmation.proof_bytes().unwrap(),
            text(&c, "potvrdaKanon").as_bytes()
        );
        let confirmation_file = confirmation.to_file(&admitter_key).unwrap();
        assert_eq!(
            String::from_utf8(confirmation_file.clone()).unwrap(),
            text(&c, "potvrda")
        );

        // The new computer takes it in.
        let taken = Confirmation::read(&confirmation_file, &labels, &file, code).unwrap();
        assert_eq!(taken.proof, text(&c, "potvrdaDokaz"));
        assert_eq!(
            taken,
            Confirmation {
                proof: text(&c, "potvrdaDokaz").into(),
                ..confirmation
            }
        );
        assert_eq!(
            canonical(&confirmation_file).unwrap(),
            text(&c, "potvrdaKanon").as_bytes()
        );
        let network_key = taken
            .check_for("racunalo-b", &b.verifying_key(), now)
            .unwrap();
        assert_eq!(network_key, network.public);
        assert!(matches!(
            taken.check_for("admin-1", &a.verifying_key(), now),
            Err(AdmissionError::OtherNode { .. })
        ));
        assert!(matches!(
            taken.check_for("racunalo-b", &b.verifying_key(), now + 3601),
            Err(AdmissionError::Membership(TrustError::Expired))
        ));
    }

    /// Wrong and changed files, with the key of the vectors' code (scrypt is slow, so one
    /// test derives what the others would).
    #[test]
    fn wrong_code_and_changed_files_are_refused() {
        let c = conversation_vectors();
        let labels = labels();
        let request = text(&c, "zahtjev").as_bytes();
        let confirmation = text(&c, "potvrda");

        // A code that reads but does not match.
        let read = Request::read(request, &labels, |_| Ok(())).unwrap();
        assert_eq!(
            read.key_if_code_matches("7KQ4-M2XE", &labels),
            Err(AdmissionError::RequestCode)
        );
        assert!(AdmissionError::RequestCode.is_code_error());

        // A confirmation changed after the proof.
        let changed = confirmation.replace("\"Obitelj\"", "\"Obitelj2\"");
        assert_eq!(
            Confirmation::read(changed.as_bytes(), &labels, request, "7KQ4-M2XD"),
            Err(AdmissionError::ConfirmationProof)
        );
        // The same confirmation with the right code but spaced and ordered otherwise
        // still holds: the proof covers the canonical form.
        let compact = String::from_utf8(go_raw_json_vec(confirmation.as_bytes()).unwrap()).unwrap();
        let version = r#""v":"gocop-potvrda/1""#;
        let mut reordered = compact.replacen(&format!("{{{version},"), "{", 1);
        reordered.pop();
        reordered.push_str(&format!(",{version}}}"));
        assert_ne!(reordered, compact);
        let reordered = reordered.into_bytes();
        assert!(Confirmation::read(&reordered, &labels, request, "7KQ4-M2XD").is_ok());

        // A confirmation for another request of this computer.
        let other_salt =
            text(&c, "zahtjev").replace("zMzMzMzMzMzMzMzMzMzMzA==", "AAAAAAAAAAAAAAAAAAAAAA==");
        assert_eq!(
            Confirmation::read(
                confirmation.as_bytes(),
                &labels,
                other_salt.as_bytes(),
                "7KQ4-M2XD"
            ),
            Err(AdmissionError::OtherRequest)
        );
    }

    #[test]
    fn request_checks_go_in_gos_order() {
        let c = conversation_vectors();
        let labels = labels();
        let request = text(&c, "zahtjev");

        let big = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert_eq!(
            Request::read(&big, &labels, |_| Ok(())),
            Err(AdmissionError::RequestTooLarge)
        );
        assert_eq!(
            Request::read(br#"{"v":"nesto-drugo"}"#, &labels, |_| Ok(())),
            Err(AdmissionError::NotARequest)
        );
        assert_eq!(
            Request::read(b"[]", &labels, |_| Ok(())),
            Err(AdmissionError::NotARequest)
        );
        // The name rule comes before the signature.
        assert_eq!(
            Request::read(request.as_bytes(), &labels, |name| Err(format!(
                "{name} je zauzeto"
            ))),
            Err(AdmissionError::NodeName("racunalo-b je zauzeto".into()))
        );
        let changed = request.replace("1.0.0", "1.0.1");
        assert_eq!(
            Request::read(changed.as_bytes(), &labels, |_| Ok(())),
            Err(AdmissionError::RequestSignature)
        );
        let bad_key = request.replace("gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=", "AAAA");
        assert!(matches!(
            Request::read(bad_key.as_bytes(), &labels, |_| Ok(())),
            Err(AdmissionError::RequestKey(_))
        ));
        // Field names in any ASCII case and a repeated field are read as Go reads them;
        // what is signed is the request Go reads, so the signature still holds.
        let cased = request.replacen("\"cvor\"", "\"CVOR\"", 1).replacen(
            "{",
            "{\"izdanje\": \"9.9.9\",",
            1,
        );
        let read = Request::read(cased.as_bytes(), &labels, |_| Ok(())).unwrap();
        assert_eq!(read.node_id, "racunalo-b");
        assert_eq!(read.release, "1.0.0");
    }

    #[test]
    fn request_without_proof_is_refused_after_its_signature() {
        let w = wire_vectors();
        let labels = labels();
        let b = seed(&w, "sjemeB");
        // A salt one byte short with a proof, and a full salt without one.
        for (salt, proof) in [
            (&[0xCC; SALT_LEN - 1][..], "x"),
            (&[0xCC; SALT_LEN][..], ""),
        ] {
            let mut request =
                Request::new(&labels, "racunalo-b", "", &b.verifying_key(), "", 1, salt);
            request.proof = proof.into();
            let bytes = request.signed_bytes();
            request.signature = STANDARD.encode(b.sign(&bytes).to_bytes());
            let file = request.to_file().unwrap();
            assert_eq!(
                Request::read(&file, &labels, |_| Ok(())),
                Err(AdmissionError::MissingProof)
            );
        }
    }

    #[test]
    fn a_new_request_reads_back_with_its_code() {
        let w = wire_vectors();
        let labels = labels();
        let b = seed(&w, "sjemeB");
        let (file, code) = create_request(&labels, &b, "racunalo-b", "", "", 1_760_000_000)
            .expect("request is made");
        let read = Request::read(&file, &labels, |_| Ok(())).unwrap();
        assert_eq!(
            read.public_key,
            public_key_to_base64(b.verifying_key().as_bytes())
        );
        assert_eq!(decode_std(&read.salt).unwrap().len(), SALT_LEN);
        assert!(!String::from_utf8(file).unwrap().contains("naziv"));
        read.key_if_code_matches(&code, &labels).unwrap();
    }

    #[test]
    fn codes_are_read_as_go_reads_them() {
        for (typed, want) in [
            ("7KQ4-M2XD", Ok("7KQ4M2XD")),
            ("7kq4 m2xd", Ok("7KQ4M2XD")),
            (" 7-K-Q-4 M2XD ", Ok("7KQ4M2XD")),
            // Go's unicode.ToUpper takes ſ to S; ß has no single capital in Go.
            ("ſ7KQ4M2X", Ok("S7KQ4M2X")),
            ("ß7KQ4M2X", Err(AdmissionError::CodeCharacter)),
            ("ﬅ7KQ4M2", Err(AdmissionError::CodeCharacter)),
            ("7KQ4-M2X0", Err(AdmissionError::CodeCharacter)),
            ("7KQ4-M2XI", Err(AdmissionError::CodeCharacter)),
            ("7KQ4-M2X", Err(AdmissionError::CodeLength)),
            ("7KQ4-M2XDD", Err(AdmissionError::CodeLength)),
            ("", Err(AdmissionError::CodeLength)),
        ] {
            assert_eq!(
                normalize_code(typed).as_deref(),
                want.as_ref().copied(),
                "{typed}"
            );
        }
        for _ in 0..100 {
            let code = new_code();
            assert_eq!(code.len(), CODE_LEN + 1);
            assert_eq!(&code[4..5], "-");
            assert_eq!(normalize_code(&code).unwrap(), code.replace('-', ""));
        }
    }

    #[test]
    fn go_indent_matches_marshal_indent() {
        for (compact, want) in [
            ("{}", "{}"),
            ("[]", "[]"),
            (r#"{"a":[],"b":{}}"#, "{\n  \"a\": [],\n  \"b\": {}\n}"),
            (
                r#"{"a":[1,{"b":"x,:{[\"y"}],"c":null}"#,
                "{\n  \"a\": [\n    1,\n    {\n      \"b\": \"x,:{[\\\"y\"\n    }\n  ],\n  \"c\": null\n}",
            ),
        ] {
            assert_eq!(
                String::from_utf8(go_indent(compact.as_bytes())).unwrap(),
                want
            );
        }
    }

    #[test]
    fn canonical_form_is_gos() {
        // Keys in byte order, values compact with Go's escapes, `dokaz` (exactly) out, the
        // last of a repeated key.
        let raw = "{ \"b\" : [ 1 , 2 ],\n \"a\": \"<x>\", \"dokaz\": \"p\", \"DOKAZ\": 1, \"a\": \"&\", \"\\u00e9\": {} }";
        assert_eq!(
            String::from_utf8(canonical(raw.as_bytes()).unwrap()).unwrap(),
            r#"{"DOKAZ":1,"a":"\u0026","b":[1,2],"é":{}}"#
        );
    }

    #[test]
    fn membership_is_read_as_a_go_struct_value() {
        let w = wire_vectors();
        let clanstvo = w["clanstvoKljucemMreze"]["zapis"].as_str().unwrap();
        // null after the object changes nothing (a pointer would be cleared), and a
        // second object adds its fields to the first.
        let raw = format!(r#"{{"clanstvo":{clanstvo},"clanstvo":null}}"#);
        let MembershipAsValue(m) = go_text::from_slice(raw.as_bytes()).unwrap();
        assert_eq!(m.unwrap().device_id, "admin-1");
        let raw = format!(r#"{{"clanstvo":{clanstvo},"Clanstvo":{{"deviceId":"x"}}}}"#);
        let MembershipAsValue(m) = go_text::from_slice(raw.as_bytes()).unwrap();
        let m = m.unwrap();
        assert_eq!((m.device_id.as_str(), m.issued_by.as_str()), ("x", "root"));
    }

    /// The vectors' confirmation, read as [`Confirmation::read`] reads it but without its
    /// proof (scrypt is slow).
    fn vector_confirmation(raw: &[u8]) -> Confirmation {
        let mut confirmation: Confirmation = go_text::from_slice(raw).unwrap();
        let MembershipAsValue(membership) = go_text::from_slice(raw).unwrap();
        confirmation.membership = membership.unwrap();
        confirmation
    }

    /// The vectors' confirmation has neither an ovlast nor a node's membership; both are
    /// Go's own records of the wire vectors, so with them in, the confirmation must be
    /// the vectors' one with those records put where Go puts them.
    #[test]
    fn ovlast_and_node_membership_are_written_as_go_writes_them() {
        let (w, c) = (wire_vectors(), conversation_vectors());
        let file = text(&c, "potvrda");
        let compact_file = String::from_utf8(go_raw_json_vec(file.as_bytes()).unwrap()).unwrap();
        let node_end = r#""created_at":"2025-10-09T08:53:20Z"}]"#;
        for (ovlast, membership) in [
            (&w["ovlast"], &w["clanstvoOdPrimatelja"]),
            (
                &w["posebniZnakovi"]["ovlast"],
                &w["posebniZnakovi"]["clanstvo"],
            ),
        ] {
            let ovlast = ovlast["zapis"].as_str().unwrap();
            let membership = membership["zapis"].as_str().unwrap();
            let mut confirmation = vector_confirmation(file.as_bytes());
            confirmation.ovlast = Some(serde_json::from_str(ovlast).unwrap());
            confirmation.nodes[0].membership = Some(serde_json::from_str(membership).unwrap());

            // In a node, `clanstvo` follows the fields of Go's embedded `Peer`.
            let with_node_membership = |s: &str| {
                s.replacen(
                    node_end,
                    &format!(r#""created_at":"2025-10-09T08:53:20Z","clanstvo":{membership}}}]"#),
                    1,
                )
            };

            // The canonical form has its keys in byte order: `ovlast` before `sol`.
            let want = with_node_membership(text(&c, "potvrdaKanon")).replacen(
                r#","sol":"#,
                &format!(r#","ovlast":{ovlast},"sol":"#),
                1,
            );
            assert_eq!(
                String::from_utf8(confirmation.proof_bytes().unwrap()).unwrap(),
                want
            );

            // The file has Go's field order: `ovlast` right after `clanstvo`.
            let want = with_node_membership(&compact_file).replacen(
                r#","izdao":"#,
                &format!(r#","ovlast":{ovlast},"izdao":"#),
                1,
            );
            assert_ne!(want, compact_file);
            assert_eq!(
                String::from_utf8(to_go_json_vec(&confirmation).unwrap()).unwrap(),
                want
            );
            let written = indented(&confirmation).unwrap();
            assert_eq!(written, go_indent(want.as_bytes()));
            assert_eq!(vector_confirmation(&written), confirmation);
        }
    }

    /// Go's `Membership.Verify` takes any 32 bytes as the network key. Under bytes that
    /// are not a point no signature holds, but the checks before a signature come first,
    /// in Go's order.
    #[test]
    fn network_key_that_is_not_a_point_fails_in_gos_order() {
        let (w, c) = (wire_vectors(), conversation_vectors());
        let b = seed(&w, "sjemeB").verifying_key();
        let now = w["ulaz"]["vrijeme"].as_i64().unwrap();
        // y = 2 is not a point of the curve.
        let mut not_a_point = [0u8; 32];
        not_a_point[0] = 2;
        assert!(VerifyingKey::from_bytes(&not_a_point).is_err());
        let not_a_point = public_key_to_base64(&not_a_point);
        let ovlast: Ovlast = serde_json::from_str(w["ovlast"]["zapis"].as_str().unwrap()).unwrap();

        let confirmation = vector_confirmation(text(&c, "potvrda").as_bytes());
        confirmation.check_for("racunalo-b", &b, now).unwrap();
        let check = |membership_network: &str, admitter: Option<&str>| {
            let mut confirmation = confirmation.clone();
            confirmation.network_key = not_a_point.clone();
            confirmation.membership.network = membership_network.into();
            confirmation.membership.admitter = admitter.map(|network| Ovlast {
                network: network.into(),
                ..ovlast.clone()
            });
            confirmation.check_for("racunalo-b", &b, now)
        };
        let real = confirmation.network_key.as_str();
        for (membership_network, admitter, want) in [
            // The membership names another network: Go says so before any signature.
            (real, None, TrustError::OtherNetwork),
            (real, Some(&*not_a_point), TrustError::OtherNetwork),
            (&*not_a_point, None, TrustError::BadSignature),
            (
                &*not_a_point,
                Some(real),
                TrustError::AdmitterOvlast(Box::new(TrustError::OtherNetwork)),
            ),
            (
                &*not_a_point,
                Some(&*not_a_point),
                TrustError::AdmitterOvlast(Box::new(TrustError::BadSignature)),
            ),
        ] {
            assert_eq!(
                check(membership_network, admitter),
                Err(AdmissionError::Membership(want)),
                "{membership_network} {admitter:?}"
            );
        }
        // Whose membership it is comes first, as in Go.
        let mut other = confirmation.clone();
        other.network_key = not_a_point.clone();
        assert!(matches!(
            other.check_for("admin-1", &seed(&w, "sjemeA").verifying_key(), now),
            Err(AdmissionError::OtherNode { .. })
        ));
    }
}
