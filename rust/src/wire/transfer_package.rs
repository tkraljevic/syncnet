//! The package for transfer by file (`docs/PROTOKOL.md`, section 17): a signed issue of the
//! versions of one or more channels, with the content they name, in a ZIP file. It is the
//! same thing the conversation carries between computers, for a USB stick, mail or a
//! computer with no steady connection.
//!
//! The ZIP holds four kinds of entries and nothing else:
//!
//! - `manifest.json`: what is inside, who issued it, the issue digest and the signature;
//! - `zapisi.jsonl`: the versions, one per line, ordered by `version_id`;
//! - `sadrzaji.json`: the content the versions name (digest, kind, size, channel, whether
//!   its bytes are included);
//! - `sadrzaj/<digest>`: the bytes of included content.
//!
//! The issue digest covers the versions and the content list, not the content bytes: a
//! package with the list only and one with all the bytes are the same issue. The issuer
//! signs a canonical text of the manifest ([`PackageManifest::signed_text`]) with the
//! computer's key.
//!
//! What the library does not decide, because it depends on the application or the network,
//! comes from the application or goes back to it as data:
//!
//! - the scope (`obuhvat`) is the application's: its JSON in the manifest and its text in
//!   the signature;
//! - which content a version names ([`ContentOf`]);
//! - the issue number, the previous issue and the holes, from the application's catalog
//!   and ledger;
//! - whether the issuer is a member of the network, and whether an issue is older than one
//!   already taken from the same issuer: the reader gives back the manifest and the
//!   issuer's key ([`PackageManifest::verify_signature`]), the application decides;
//! - which versions to take: the reader gives them all back, the application takes what it
//!   wants, as from the conversation.
//!
//! Everything else is as the Go implementation does it: the same bytes for the same input
//! (checked against the shared vectors, `cop` in `vektori/vektori-razgovora.json`), the same
//! limits when reading, and the same packages refused.

use crate::identity::public_key_to_base64;
use crate::trust::{GO_ZERO_TIME_UNIX, rfc3339_unix};
use crate::wire::conversation_v1::{HoleRange, MAX_V1_DELTA_LINE_BYTES, VersionV1};
use crate::wire::go_base64::decode_std;
use crate::wire::go_json::to_go_json_vec;
use crate::wire::go_object::{self, Field, Kind, Schema, go_struct};
use crate::wire::go_quote::quote;
use crate::wire::go_raw::RawJson;
use crate::wire::go_text;
use crate::wire::go_time::GoTime;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// The newest package version this side reads. A package without holes is written as
/// [`PACKAGE_VERSION_WITHOUT_HOLES`], one with holes as this one.
pub const PACKAGE_VERSION: i64 = 4;
/// The version of a package without holes: a program that does not know holes reads it.
pub const PACKAGE_VERSION_WITHOUT_HOLES: i64 = 3;

/// The manifest entry.
pub const MANIFEST_ENTRY: &str = "manifest.json";
/// The versions entry.
pub const RECORDS_ENTRY: &str = "zapisi.jsonl";
/// The content list entry.
pub const CONTENT_LIST_ENTRY: &str = "sadrzaji.json";
/// The start of the name of an included content entry; the digest follows.
pub const CONTENT_PREFIX: &str = "sadrzaj/";

/// Most bytes of the manifest, unpacked.
pub const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// Most bytes of the versions, unpacked.
pub const MAX_RECORDS_BYTES: u64 = 512 << 20;
/// Most bytes of the content list, unpacked.
pub const MAX_CONTENT_LIST_BYTES: u64 = 64 << 20;
/// Most bytes of one content entry, unpacked.
pub const MAX_CONTENT_BYTES: u64 = 256 << 20;
/// Most entries in the ZIP: the three parts and the included content.
pub const MAX_ENTRIES: usize = 1 << 18;
/// Most bytes one reading of a package unpacks, all parts together.
pub const MAX_UNPACKED_BYTES: u64 = 2 << 30;
/// A line of `zapisi.jsonl` shorter than this is not a version: a version in a package
/// always carries all its fields, and even an empty one has 160 bytes.
pub const MIN_RECORD_LINE_BYTES: usize = 120;
/// Most bytes of one version as written, as for the conversation: a version over this is
/// left out of a package.
pub const MAX_RECORD_BYTES: usize = MAX_V1_DELTA_LINE_BYTES - (1 << 20);
/// Most bytes of one line of `zapisi.jsonl` the reader holds (Go's `bufio.Scanner` buffer).
const MAX_RECORD_LINE_BYTES: usize = 64 << 20;

/// The ZIP central directory header signature, counted before the ZIP is read.
const CENTRAL_HEADER: &[u8] = b"PK\x01\x02";

/// Why a package was not written or not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// The file is not a ZIP this side reads.
    NotAPackage(String),
    /// The ZIP may have more entries than [`MAX_ENTRIES`].
    TooManyEntries(usize),
    /// An entry name comes more than once.
    DuplicateEntry,
    /// An entry a package does not have.
    UnknownEntry(String),
    /// An entry the package must have is missing.
    MissingEntry(String),
    /// An entry is larger than its limit (in bytes).
    EntryTooLarge { entry: String, max: u64 },
    /// The parts read so far unpack to more than [`MAX_UNPACKED_BYTES`].
    UnpackedTooLarge(u64),
    /// An entry does not unpack.
    Unpack { entry: String, reason: String },
    /// The manifest does not read.
    BadManifest(String),
    /// A newer program issued the package; this side reads up to `reads_up_to`.
    Newer { version: i64, reads_up_to: i64 },
    /// A version line does not read, or is too short to be one.
    BadRecord(String),
    /// The content list does not read, or an item on it is wrong.
    BadContentList(String),
    /// The numbers in the manifest do not match the package.
    CountMismatch(String),
    /// The issue digest does not match the manifest: the package was changed or damaged.
    DigestMismatch,
    /// Content on the list that no version of the package names.
    ContentNotNamed(String),
    /// A content entry that is not on the list of included content.
    ContentNotListed(String),
    /// Content whose bytes do not match its digest.
    ContentMismatch(String),
    /// The package is not signed.
    Unsigned,
    /// The issuer's key in the manifest cannot be used.
    BadKey,
    /// The signature in the manifest cannot be read.
    BadSignature,
    /// The signature does not match the manifest.
    SignatureMismatch,
    /// No version could be written into the package.
    NoRecords,
    /// The manifest, a version or the list cannot be written as JSON.
    Json(String),
    /// Reading or writing the file failed.
    Io(String),
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAPackage(e) => write!(f, "datoteka nije paket: {e}"),
            Self::TooManyEntries(max) => {
                write!(
                    f,
                    "u arhivi je previše datoteka: smije ih imati najviše {max}"
                )
            }
            Self::DuplicateEntry => f.write_str("isti dio je u paketu dvaput"),
            Self::UnknownEntry(e) => write!(f, "u paketu je dio {e:?} kojeg paket nema"),
            Self::MissingEntry(e) => write!(f, "u paketu nema {e}"),
            Self::EntryTooLarge { entry, max } => write!(
                f,
                "dio {entry} paketa je prevelik: smije imati najviše {} MB",
                max >> 20
            ),
            Self::UnpackedTooLarge(max) => write!(
                f,
                "datoteke uvoza zajedno su veće od {} MB kad se raspakiraju",
                max >> 20
            ),
            Self::Unpack { entry, reason } => {
                write!(f, "dio {entry} se ne da raspakirati: {reason}")
            }
            Self::BadManifest(e) => write!(f, "manifest nije čitljiv: {e}"),
            Self::Newer {
                version,
                reads_up_to,
            } => write!(f, "inačica paketa {version}, čita se do {reads_up_to}"),
            Self::BadRecord(e) => write!(f, "zapis nije čitljiv: {e}"),
            Self::BadContentList(e) => write!(f, "popis sadržaja nije čitljiv: {e}"),
            Self::CountMismatch(e) => f.write_str(e),
            Self::DigestMismatch => f.write_str(
                "otisak paketa se ne slaže s manifestom: sadržaj je mijenjan ili oštećen",
            ),
            Self::ContentNotNamed(d) => {
                write!(f, "sadržaj {d} s popisa ne navodi nijedan zapis paketa")
            }
            Self::ContentNotListed(e) => {
                write!(f, "dio {e} nije na popisu uključenih sadržaja")
            }
            Self::ContentMismatch(d) => write!(f, "sadržaj {d} ne odgovara svom otisku"),
            Self::Unsigned => f.write_str("paket nije potpisan"),
            Self::BadKey => f.write_str("ključ izdavača nije upotrebljiv"),
            Self::BadSignature => f.write_str("potpis nije upotrebljiv"),
            Self::SignatureMismatch => f.write_str("potpis ne odgovara sadržaju paketa"),
            Self::NoRecords => f.write_str("nijedan zapis ne može ići u paket"),
            Self::Json(e) => write!(f, "JSON paketa se ne da zapisati: {e}"),
            Self::Io(e) => write!(f, "paket se ne da pročitati ni zapisati: {e}"),
        }
    }
}

impl std::error::Error for PackageError {}

impl From<io::Error> for PackageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Why [`PackageReader::open`] refused a package, with the manifest when it was read
/// before the refusal (a package newer than this side reads, an entry a package does not
/// have), so the application can still say what the package is, as Go's import puts the
/// manifest into its report. A manifest that was not read, or did not read, is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError {
    pub error: PackageError,
    pub manifest: Option<Box<PackageManifest>>,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for OpenError {}

impl From<OpenError> for PackageError {
    fn from(e: OpenError) -> Self {
        e.error
    }
}

/// One content item the versions of a package name. `bajtova` is Go's `int`; `kanal` is
/// not written when it is empty. `ukljucen` says whether the bytes are in the package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(remote = "Self")]
pub struct PackageContent {
    #[serde(default)]
    pub otisak: String,
    #[serde(default)]
    pub vrsta: String,
    #[serde(default)]
    pub bajtova: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kanal: String,
    #[serde(default)]
    pub ukljucen: bool,
}

const CONTENT_SCHEMA: Schema = Schema {
    fields: &[
        Field::value("otisak"),
        Field::value("vrsta"),
        Field::int("bajtova"),
        Field::value("kanal"),
        Field::value("ukljucen"),
    ],
    baseline: &[],
};
go_struct!(PackageContent, CONTENT_SCHEMA);

/// The issuer's signature over [`PackageManifest::signed_text`]: the public key and the
/// signature, both base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(remote = "Self")]
pub struct PackageSignature {
    #[serde(default)]
    pub kljuc: String,
    #[serde(default)]
    pub potpis: String,
}

const SIGNATURE_SCHEMA: Schema = Schema {
    fields: &[Field::value("kljuc"), Field::value("potpis")],
    baseline: &[],
};
go_struct!(PackageSignature, SIGNATURE_SCHEMA);

/// What is known of a package before it is unpacked, read as Go reads it
/// ([`crate::wire::go_object`]).
///
/// `obuhvat` is the application's scope, kept as it came; the signature covers only its
/// text, which the application gives ([`PackageManifest::signed_text`]). `rupe` are, per
/// key, the part of the sequence the issuer does not vouch it has whole; only a package of
/// version 4 has them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct PackageManifest {
    #[serde(default)]
    pub inacica: i64,
    #[serde(default = "RawJson::null")]
    pub obuhvat: RawJson,
    /// The channels, as Go keeps its `[]string`: `None` is Go's nil slice, written as
    /// `null` (no field, or `null`, read as it), `Some` an array, written as one even when
    /// it is empty, so a manifest read and written again keeps its bytes. The writer gives
    /// `None` for no channels, as Go does.
    #[serde(default, deserialize_with = "nil_or_vec")]
    pub kanali: Option<Vec<String>>,
    #[serde(default)]
    pub izdanje: i64,
    /// The digest of the previous issue of the same scope; not written when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prethodno: String,
    #[serde(default)]
    pub izdao: String,
    /// When the package was made; not signed.
    #[serde(default = "go_zero_time", with = "rfc3339_unix::time")]
    pub nastalo: GoTime,
    #[serde(default)]
    pub otisak: String,
    #[serde(default)]
    pub zapisa: i64,
    #[serde(default)]
    pub sadrzaja: i64,
    /// How many content items carry their bytes; not signed.
    #[serde(default)]
    pub ukljuceno: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub potpis: Option<PackageSignature>,
    #[serde(
        default,
        deserialize_with = "go_object::map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub rupe: BTreeMap<String, HoleRange>,
}

const MANIFEST_SCHEMA: Schema = Schema {
    fields: &[
        Field::int("inacica"),
        Field::new("obuhvat", Kind::Raw),
        Field::new("kanali", Kind::Slice),
        Field::int("izdanje"),
        Field::value("prethodno"),
        Field::value("izdao"),
        Field::time("nastalo"),
        Field::value("otisak"),
        Field::int("zapisa"),
        Field::int("sadrzaja"),
        Field::int("ukljuceno"),
        Field::new("potpis", Kind::Struct),
        Field::new("rupe", Kind::StructMap),
    ],
    baseline: &[],
};
go_struct!(PackageManifest, MANIFEST_SCHEMA);

fn go_zero_time() -> GoTime {
    GoTime {
        unix: GO_ZERO_TIME_UNIX,
        nanos: 0,
    }
}

/// Reads a `[]string` as Go fills it ([`go_object`] has settled repeats): `null` is nil,
/// an array a slice, also an empty one, and a `null` element the empty text.
fn nil_or_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    let list = Option::<Vec<Option<String>>>::deserialize(d)?;
    Ok(list.map(|l| l.into_iter().map(Option::unwrap_or_default).collect()))
}

impl PackageManifest {
    /// The text the issuer signs: one line per value, `name`, a tab, the value and a new
    /// line, always in the same order, so that writing the JSON again does not change the
    /// signature. `scope` is the text of `obuhvat`, which the application makes. Channels
    /// are sorted and joined with commas. The line `rupe` is there only when the package has
    /// holes, so a package without them signs as an older version did.
    pub fn signed_text(&self, scope: &str) -> Vec<u8> {
        let mut out = String::new();
        let mut line = |name: &str, value: &str| {
            out.push_str(name);
            out.push('\t');
            out.push_str(value);
            out.push('\n');
        };
        let mut channels = self.kanali.clone().unwrap_or_default();
        channels.sort();
        line("inacica", &self.inacica.to_string());
        line("obuhvat", scope);
        line("kanali", &channels.join(","));
        line("izdanje", &self.izdanje.to_string());
        line("prethodno", &self.prethodno);
        line("izdao", &self.izdao);
        line("otisak", &self.otisak);
        line("zapisa", &self.zapisa.to_string());
        line("sadrzaja", &self.sadrzaja.to_string());
        out.push_str(&holes_line(&self.rupe));
        out.into_bytes()
    }

    /// Checks the issuer's signature over [`PackageManifest::signed_text`] and gives back
    /// the issuer's key. Whether that key may issue packages (a member of the network, under
    /// the name in `izdao`) is for the application to decide.
    pub fn verify_signature(&self, scope: &str) -> Result<VerifyingKey, PackageError> {
        let signature = match &self.potpis {
            Some(s) if !s.potpis.is_empty() => s,
            _ => return Err(PackageError::Unsigned),
        };
        let key: [u8; 32] = decode_std(&signature.kljuc)
            .ok()
            .and_then(|k| k.try_into().ok())
            .ok_or(PackageError::BadKey)?;
        let sig = decode_std(&signature.potpis).map_err(|_| PackageError::BadSignature)?;
        // Go's ed25519.Verify: a signature of another length, or a key that is no point,
        // just does not verify.
        let sig: [u8; 64] = sig
            .try_into()
            .map_err(|_| PackageError::SignatureMismatch)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| PackageError::SignatureMismatch)?;
        key.verify(&self.signed_text(scope), &Signature::from_bytes(&sig))
            .map_err(|_| PackageError::SignatureMismatch)?;
        Ok(key)
    }

    /// The manifest as Go's `json.MarshalIndent(m, "", " ")` writes it.
    pub fn to_json(&self) -> Result<Vec<u8>, PackageError> {
        to_indented_json(self)
    }
}

/// The `rupe` line of [`PackageManifest::signed_text`]: `rupe`, a tab, and for each key in
/// order `"key"="from","to";`, each quoted as Go's `%q` quotes it, then a new line. Empty
/// when there are no holes.
fn holes_line(holes: &BTreeMap<String, HoleRange>) -> String {
    if holes.is_empty() {
        return String::new();
    }
    let mut out = String::from("rupe\t");
    for (key, range) in holes {
        out.push_str(&format!(
            "{}={},{};",
            quote(key),
            quote(&range.od),
            quote(&range.do_)
        ));
    }
    out.push('\n');
    out
}

/// The version of a package with these holes: [`PACKAGE_VERSION`] when it has any, as a
/// program that does not know holes must not take it, else
/// [`PACKAGE_VERSION_WITHOUT_HOLES`].
pub fn package_version(holes: &BTreeMap<String, HoleRange>) -> i64 {
    if holes.is_empty() {
        PACKAGE_VERSION_WITHOUT_HOLES
    } else {
        PACKAGE_VERSION
    }
}

/// The issue digest: SHA-256, in lowercase hex, over the bytes of `zapisi.jsonl` followed by
/// a line `<digest> <kind> <bytes>` for each content item, sorted by digest. The content
/// bytes and the time are not in it.
pub fn issue_digest(records: &[u8], contents: &[PackageContent]) -> String {
    let mut h = Sha256::new();
    h.update(records);
    hex::encode(finish_issue_digest(h, contents))
}

fn finish_issue_digest(mut h: Sha256, contents: &[PackageContent]) -> [u8; 32] {
    let mut sorted: Vec<&PackageContent> = contents.iter().collect();
    sorted.sort_by(|a, b| a.otisak.cmp(&b.otisak));
    for c in sorted {
        h.update(format!("{} {} {}\n", c.otisak, c.vrsta, c.bajtova).as_bytes());
    }
    h.finalize().into()
}

/// Whether `text` is a content digest: SHA-256 as 64 lowercase hex characters.
pub fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Which content a version names, if any: its digest, kind, size and channel (`ukljucen`
/// is not read). The application knows its records, the library does not. A digest that is
/// not one ([`is_digest`]) names nothing.
pub trait ContentOf: Fn(&VersionV1) -> Option<PackageContent> {}

impl<F: Fn(&VersionV1) -> Option<PackageContent>> ContentOf for F {}

/// The content the versions name, each once, in the order of the versions, with
/// `ukljucen` false.
fn contents_named(versions: &[VersionV1], content_of: &impl ContentOf) -> Vec<PackageContent> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in versions {
        let Some(mut c) = content_of(v) else {
            continue;
        };
        if !is_digest(&c.otisak) || !seen.insert(c.otisak.clone()) {
            continue;
        }
        c.ukljucen = false;
        out.push(c);
    }
    out
}

/// A value as Go's `json.MarshalIndent(v, "", " ")` writes it: Go's compact JSON
/// ([`to_go_json_vec`]), then indented.
fn to_indented_json<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, PackageError> {
    let compact = to_go_json_vec(value).map_err(|e| PackageError::Json(e.to_string()))?;
    Ok(go_indent(&compact, b" "))
}

/// Go's `json.Indent` with no prefix over compact JSON: a new line and the indent after
/// `{`, `[` and `,`, a space after `:`, and an empty object or array left as `{}` or `[]`.
/// Text inside strings is copied as it is.
fn go_indent(compact: &[u8], indent: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(compact.len() * 2);
    let newline = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        for _ in 0..depth {
            out.extend_from_slice(indent);
        }
    };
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
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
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
                    depth = depth.saturating_sub(1);
                    newline(&mut out, depth);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// What the issuer of a package decides; the library does not know it. `scope` is the
/// application's scope as JSON (`obuhvat`) and `scope_text` its text in the signature.
/// `edition` and `previous` come from the application's catalog: the same digest keeps its
/// issue number, a new one gets the next number with the old digest as `previous`.
/// `holes` are the holes of the ledger for the versions of the package.
#[derive(Debug, Clone)]
pub struct PackageIssue {
    pub scope: RawJson,
    pub scope_text: String,
    pub channels: Vec<String>,
    pub edition: i64,
    pub previous: String,
    pub issuer: String,
    pub created: GoTime,
    pub holes: BTreeMap<String, HoleRange>,
}

/// The versions and content list of a package, ready to be written. Its digest
/// ([`PackageDraft::digest`]) is known before the issue number is chosen.
#[derive(Debug, Clone)]
pub struct PackageDraft {
    records: Vec<u8>,
    record_count: usize,
    contents: Vec<PackageContent>,
    skipped: Vec<String>,
    digest: String,
}

impl PackageDraft {
    /// Puts the versions in order of `version_id` and writes each as a line, as Go writes
    /// a version. A version that cannot be written, or is longer than [`MAX_RECORD_BYTES`],
    /// is left out and named in [`PackageDraft::skipped`]; whether a version is fit to send
    /// at all (its own checks, a time in the future) is the application's to check first.
    /// The content list is what `content_of` says the versions name, each digest once.
    pub fn new(versions: &[VersionV1], content_of: impl ContentOf) -> Result<Self, PackageError> {
        let mut sorted: Vec<&VersionV1> = versions.iter().collect();
        sorted.sort_by(|a, b| a.version_id.cmp(&b.version_id));
        let mut records = Vec::new();
        let mut kept = Vec::new();
        let mut skipped = Vec::new();
        for v in sorted {
            match to_go_json_vec(v) {
                Ok(line) if line.len() <= MAX_RECORD_BYTES => {
                    records.extend_from_slice(&line);
                    records.push(b'\n');
                    kept.push(v.clone());
                }
                _ => skipped.push(v.version_id.clone()),
            }
        }
        if kept.is_empty() {
            return Err(PackageError::NoRecords);
        }
        let contents = contents_named(&kept, &content_of);
        let digest = issue_digest(&records, &contents);
        Ok(Self {
            records,
            record_count: kept.len(),
            contents,
            skipped,
            digest,
        })
    }

    /// The issue digest of these versions and this content list.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The bytes of `zapisi.jsonl`.
    pub fn records(&self) -> &[u8] {
        &self.records
    }

    /// The content list, before the bytes are included.
    pub fn contents(&self) -> &[PackageContent] {
        &self.contents
    }

    /// The `version_id` of each version left out.
    pub fn skipped(&self) -> &[String] {
        &self.skipped
    }

    /// Writes the package to `out` and gives back its manifest. `content_bytes` gives the
    /// bytes of a content item to include, or `None` to list it only; bytes that do not
    /// match their digest are an error, as no reader would take the package. With a key
    /// the manifest is signed; without one it is not, and a reader refuses it.
    pub fn write<W: Write>(
        self,
        out: W,
        issue: &PackageIssue,
        key: Option<&SigningKey>,
        mut content_bytes: impl FnMut(&PackageContent) -> Option<Vec<u8>>,
    ) -> Result<PackageManifest, PackageError> {
        let mut zip = ZipWriter::new_stream(out);
        let mut contents = self.contents;
        let mut included = 0;
        for c in &mut contents {
            let Some(bytes) = content_bytes(c) else {
                continue;
            };
            if sha256_hex(&bytes) != c.otisak {
                return Err(PackageError::ContentMismatch(c.otisak.clone()));
            }
            add_entry(&mut zip, &format!("{CONTENT_PREFIX}{}", c.otisak), &bytes)?;
            c.ukljucen = true;
            included += 1;
        }
        add_entry(&mut zip, RECORDS_ENTRY, &self.records)?;
        let list = if contents.is_empty() {
            b"null".to_vec()
        } else {
            to_indented_json(&contents)?
        };
        add_entry(&mut zip, CONTENT_LIST_ENTRY, &list)?;
        let mut manifest = PackageManifest {
            inacica: package_version(&issue.holes),
            obuhvat: issue.scope.clone(),
            // Go's `append([]string(nil), channels...)`: nil when there are none.
            kanali: (!issue.channels.is_empty()).then(|| issue.channels.clone()),
            izdanje: issue.edition,
            prethodno: issue.previous.clone(),
            izdao: issue.issuer.clone(),
            nastalo: issue.created,
            otisak: self.digest,
            zapisa: self.record_count as i64,
            sadrzaja: contents.len() as i64,
            ukljuceno: included,
            potpis: None,
            rupe: issue.holes.clone(),
        };
        if let Some(key) = key {
            let sig = key.sign(&manifest.signed_text(&issue.scope_text));
            manifest.potpis = Some(PackageSignature {
                kljuc: public_key_to_base64(key.verifying_key().as_bytes()),
                potpis: STANDARD.encode(sig.to_bytes()),
            });
        }
        add_entry(&mut zip, MANIFEST_ENTRY, &manifest.to_json()?)?;
        zip.finish().map_err(zip_error)?;
        Ok(manifest)
    }
}

fn zip_error(e: zip::result::ZipError) -> PackageError {
    PackageError::Io(e.to_string())
}

/// Adds one entry, compressed as Go's `zip.Writer.Create` compresses it (Deflate).
fn add_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    name: &str,
    bytes: &[u8],
) -> Result<(), PackageError> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zip.start_file(name, options).map_err(zip_error)?;
    zip.write_all(bytes).map_err(PackageError::from)
}

/// The versions and the content list of a package, checked against the manifest's digest.
#[derive(Debug, Clone)]
pub struct PackageRecords {
    pub versions: Vec<VersionV1>,
    pub contents: Vec<PackageContent>,
}

/// An open package. [`PackageReader::open`] reads only the manifest, so the application
/// can check the signature and the issuer before anything else is unpacked. All parts one
/// reader unpacks count against [`MAX_UNPACKED_BYTES`]; [`PackageReader::read_content`]
/// has a limit of its own, as the content was checked already.
pub struct PackageReader<R: Read + Seek> {
    zip: ZipArchive<R>,
    names: Vec<Vec<u8>>,
    remaining: u64,
    manifest: PackageManifest,
}

impl<R: Read + Seek> fmt::Debug for PackageReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageReader")
            .field("manifest", &self.manifest)
            .finish_non_exhaustive()
    }
}

impl<R: Read + Seek> PackageReader<R> {
    /// Opens a package and reads its manifest. Refused: a ZIP that may have more than
    /// [`MAX_ENTRIES`] entries (counted before the ZIP is read), a name that comes twice, a
    /// manifest that does not read, a package newer than [`PACKAGE_VERSION`] and, after
    /// that, any entry a package does not have. The last two give back the manifest with
    /// the error ([`OpenError`]).
    pub fn open(reader: R) -> Result<Self, OpenError> {
        Self::open_with(reader, MAX_ENTRIES)
    }

    fn open_with(reader: R, max_entries: usize) -> Result<Self, OpenError> {
        let p = Self::read_manifest(reader, max_entries).map_err(|error| OpenError {
            error,
            manifest: None,
        })?;
        let refused = |error, p: Self| {
            Err(OpenError {
                error,
                manifest: Some(Box::new(p.manifest)),
            })
        };
        // An older package reads (a new program knows the old ones), a newer one does not:
        // this side does not know what was added to it.
        if p.manifest.inacica > PACKAGE_VERSION {
            let error = PackageError::Newer {
                version: p.manifest.inacica,
                reads_up_to: PACKAGE_VERSION,
            };
            return refused(error, p);
        }
        if let Some(name) = p.names.iter().find(|n| !known_entry(n)) {
            let error = PackageError::UnknownEntry(String::from_utf8_lossy(name).into_owned());
            return refused(error, p);
        }
        Ok(p)
    }

    /// Opens the ZIP and reads the manifest, nothing more.
    fn read_manifest(mut reader: R, max_entries: usize) -> Result<Self, PackageError> {
        count_entries(&mut reader, max_entries)?;
        let zip = ZipArchive::new(reader).map_err(|e| PackageError::NotAPackage(e.to_string()))?;
        // The name is not known which of the two is the right one.
        if zip.has_duplicate_names() {
            return Err(PackageError::DuplicateEntry);
        }
        let names = zip.file_names_raw().map(<[u8]>::to_vec).collect();
        let mut p = Self {
            zip,
            names,
            remaining: MAX_UNPACKED_BYTES,
            manifest: PackageManifest::empty(),
        };
        let bytes = p.read_part(MANIFEST_ENTRY, MAX_MANIFEST_BYTES)?;
        p.manifest = go_text::from_slice::<PackageManifest>(&bytes)
            .map_err(|e| PackageError::BadManifest(e.to_string()))?;
        Ok(p)
    }

    /// The manifest, as read.
    pub fn manifest(&self) -> &PackageManifest {
        &self.manifest
    }

    /// Reads the versions and the content list and checks them against the manifest: as
    /// many as it says, and the digest it has. Each content item on the list must be named
    /// by a version of the package (`content_of`, as when the package is written). The
    /// versions come back all of them; which ones to take is the application's choice.
    pub fn read_records(
        &mut self,
        content_of: impl ContentOf,
    ) -> Result<PackageRecords, PackageError> {
        let mut h = Sha256::new();
        let versions = self.read_versions(&mut h)?;
        let contents = self.read_list(versions.len())?;
        if hex::encode(finish_issue_digest(h, &contents)) != self.manifest.otisak {
            return Err(PackageError::DigestMismatch);
        }
        if !contents.is_empty() {
            let named: HashSet<String> = contents_named(&versions, &content_of)
                .into_iter()
                .map(|c| c.otisak)
                .collect();
            if let Some(c) = contents.iter().find(|c| !named.contains(&c.otisak)) {
                return Err(PackageError::ContentNotNamed(c.otisak.clone()));
            }
        }
        Ok(PackageRecords { versions, contents })
    }

    /// Checks the digest of each included content item, reading it through without
    /// keeping it, and that the package has no content entry that is not on the list of
    /// included content.
    pub fn check_contents(&mut self, contents: &[PackageContent]) -> Result<(), PackageError> {
        let mut included = HashSet::new();
        for c in contents.iter().filter(|c| c.ukljucen) {
            let name = format!("{CONTENT_PREFIX}{}", c.otisak);
            included.insert(name.clone().into_bytes());
            let mut h = Sha256::new();
            let mut part = open_part(&mut self.zip, &name, MAX_CONTENT_BYTES, &mut self.remaining)?;
            io::copy(&mut part, &mut h).map_err(|e| part_error(&name, MAX_CONTENT_BYTES, e))?;
            if hex::encode(h.finalize()) != c.otisak {
                return Err(PackageError::ContentMismatch(c.otisak.clone()));
            }
        }
        if let Some(name) = self
            .names
            .iter()
            .find(|n| n.starts_with(CONTENT_PREFIX.as_bytes()) && !included.contains(*n))
        {
            return Err(PackageError::ContentNotListed(
                String::from_utf8_lossy(name).into_owned(),
            ));
        }
        Ok(())
    }

    /// The bytes of one included content item, after [`PackageReader::check_contents`].
    /// It does not count against the limit of the whole package again, only against
    /// [`MAX_CONTENT_BYTES`].
    pub fn read_content(&mut self, digest: &str) -> Result<Vec<u8>, PackageError> {
        let name = format!("{CONTENT_PREFIX}{digest}");
        let mut budget = MAX_CONTENT_BYTES;
        let mut part = open_part(&mut self.zip, &name, MAX_CONTENT_BYTES, &mut budget)?;
        let mut out = Vec::new();
        part.read_to_end(&mut out)
            .map_err(|e| part_error(&name, MAX_CONTENT_BYTES, e))?;
        Ok(out)
    }

    fn read_part(&mut self, name: &str, max: u64) -> Result<Vec<u8>, PackageError> {
        let mut part = open_part(&mut self.zip, name, max, &mut self.remaining)?;
        let mut out = Vec::new();
        part.read_to_end(&mut out)
            .map_err(|e| part_error(name, max, e))?;
        Ok(out)
    }

    /// Reads `zapisi.jsonl` line by line and adds its bytes to `h`. A line ends at `\n`,
    /// one `\r` before it is dropped, and a blank line is skipped (Go's `bufio.Scanner`
    /// and `bytes.TrimSpace`). It stops as soon as there are more versions than the
    /// manifest says.
    fn read_versions(&mut self, h: &mut Sha256) -> Result<Vec<VersionV1>, PackageError> {
        let expected = self.manifest.zapisa;
        let part = open_part(
            &mut self.zip,
            RECORDS_ENTRY,
            MAX_RECORDS_BYTES,
            &mut self.remaining,
        )?;
        let mut reader = BufReader::new(part);
        let mut versions = Vec::new();
        let mut line = Vec::new();
        let read_err = |e| part_error(RECORDS_ENTRY, MAX_RECORDS_BYTES, e);
        loop {
            let buf = reader.fill_buf().map_err(read_err)?;
            if buf.is_empty() {
                if !line.is_empty() {
                    take_record(&line, expected, &mut versions)?;
                }
                break;
            }
            let (used, ends) = match buf.iter().position(|&b| b == b'\n') {
                Some(i) => (i + 1, true),
                None => (buf.len(), false),
            };
            h.update(&buf[..used]);
            line.extend_from_slice(&buf[..used - usize::from(ends)]);
            reader.consume(used);
            // Go's scanner holds a line and its new line in its buffer.
            if line.len() >= MAX_RECORD_LINE_BYTES {
                return Err(PackageError::BadRecord(
                    "zapisi se ne daju pročitati: redak je predug".into(),
                ));
            }
            if ends {
                take_record(&line, expected, &mut versions)?;
                line.clear();
            }
        }
        if versions.len() as i64 != expected {
            return Err(PackageError::CountMismatch(format!(
                "manifest kaže {expected} zapisa, u paketu ih je {}",
                versions.len()
            )));
        }
        Ok(versions)
    }

    /// Reads the content list: exactly as many items as the manifest says, and never more
    /// than there are versions, as each content item is named by at least one version.
    /// The list is read item by item, as Go's `json.Decoder` reads it ([`read_list_items`]),
    /// so a list longer than the manifest says stops at the first item too many.
    fn read_list(&mut self, records: usize) -> Result<Vec<PackageContent>, PackageError> {
        let expected = self.manifest.sadrzaja;
        if expected < 0 || expected > records as i64 {
            return Err(PackageError::CountMismatch(format!(
                "manifest kaže {expected} sadržaja uz {records} zapisa"
            )));
        }
        let part = open_part(
            &mut self.zip,
            CONTENT_LIST_ENTRY,
            MAX_CONTENT_LIST_BYTES,
            &mut self.remaining,
        )?;
        let list = read_list_items(BufReader::new(part), expected).map_err(|e| match e {
            ListError::Read(e) => part_error(CONTENT_LIST_ENTRY, MAX_CONTENT_LIST_BYTES, e),
            ListError::Bad(e) => PackageError::BadContentList(e),
        })?;
        if list.len() as i64 != expected {
            return Err(PackageError::CountMismatch(format!(
                "manifest kaže {expected} sadržaja, na popisu ih je {}",
                list.len()
            )));
        }
        Ok(list)
    }
}

/// Why the content list did not read: the entry did not unpack, or its text is wrong.
enum ListError {
    Read(io::Error),
    Bad(String),
}

impl From<io::Error> for ListError {
    fn from(e: io::Error) -> Self {
        Self::Read(e)
    }
}

/// Reads the content list as Go's import reads it with a `json.Decoder`: `null` is no list
/// (a package without content), otherwise an array, and nothing after it but white
/// space. Each item is read and checked before the next one: first that there are no more
/// than `expected`, then the item, that its digest is one ([`is_digest`]) and that it has
/// not come before. Only one item is held as text at a time.
fn read_list_items<R: BufRead>(r: R, expected: i64) -> Result<Vec<PackageContent>, ListError> {
    let mut s = ListText(r);
    match s.skip_space()? {
        None => return Err(ListError::Bad("EOF".into())),
        Some(b'[') => s.bump(),
        // Go reads the first token whole: `null` is no list, any other value is not an
        // array, and text that is no value is its own error.
        Some(b'{') => return Err(not_an_array()),
        Some(_) => {
            let mut value = Vec::new();
            s.value(&mut value)?;
            // Go reads `null` and stops there, so whatever comes after it, even with no
            // space between, is more text after the list.
            if value == b"null" {
                s.end()?;
                return Ok(Vec::new());
            }
            if value.starts_with(b"null") {
                return Err(more_after_list());
            }
            return Err(
                match serde_json::from_slice::<serde::de::IgnoredAny>(&value) {
                    Ok(_) => not_an_array(),
                    Err(e) => ListError::Bad(e.to_string()),
                },
            );
        }
    }
    let mut out: Vec<PackageContent> = Vec::new();
    let mut seen = HashSet::new();
    let mut item = Vec::new();
    loop {
        // Go's `Decoder.More`: the array goes on until `]` or `}` (or the end of the text).
        let c = match s.skip_space()? {
            None | Some(b']' | b'}') => break,
            Some(c) => c,
        };
        if out.len() as i64 >= expected {
            return Err(ListError::Bad(format!(
                "manifest kaže {expected} sadržaja, a na popisu ih je više"
            )));
        }
        if !out.is_empty() {
            if c != b',' {
                return Err(ListError::Bad(format!(
                    "invalid character {} after array element",
                    quote_byte(c)
                )));
            }
            s.bump();
            s.skip_space()?;
        }
        item.clear();
        s.value(&mut item)?;
        let c = go_text::from_slice::<PackageContent>(&item)
            .map_err(|e| ListError::Bad(e.to_string()))?;
        if !is_digest(&c.otisak) {
            return Err(ListError::Bad(format!(
                "{:?} nije otisak sadržaja",
                c.otisak.chars().take(20).collect::<String>()
            )));
        }
        if !seen.insert(c.otisak.clone()) {
            return Err(ListError::Bad(format!(
                "sadržaj {} je na popisu dvaput",
                &c.otisak[..12]
            )));
        }
        out.push(c);
    }
    match s.skip_space()? {
        Some(b']') => s.bump(),
        None => return Err(ListError::Bad("unexpected end of JSON input".into())),
        Some(c) => {
            let after = if out.is_empty() {
                "looking for beginning of value"
            } else {
                "after array element"
            };
            return Err(ListError::Bad(format!(
                "invalid character {} {after}",
                quote_byte(c)
            )));
        }
    }
    s.end()?;
    Ok(out)
}

fn not_an_array() -> ListError {
    ListError::Bad("popis nije niz".into())
}

fn more_after_list() -> ListError {
    ListError::Bad("iza popisa ima još nešto".into())
}

/// A byte of JSON text as Go's `encoding/json` names it in an error (`quoteChar`).
fn quote_byte(c: u8) -> String {
    match c {
        b'\'' => r"'\''".into(),
        b'"' => "'\"'".into(),
        _ => {
            let q = quote(&char::from(c).to_string());
            format!("'{}'", &q[1..q.len() - 1])
        }
    }
}

/// The text of the content list, read a byte at a time from its buffer.
struct ListText<R>(R);

impl<R: BufRead> ListText<R> {
    fn peek(&mut self) -> io::Result<Option<u8>> {
        Ok(self.0.fill_buf()?.first().copied())
    }

    fn bump(&mut self) {
        self.0.consume(1);
    }

    /// Skips JSON white space and gives the next byte, without taking it.
    fn skip_space(&mut self) -> io::Result<Option<u8>> {
        loop {
            match self.peek()? {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.bump(),
                c => return Ok(c),
            }
        }
    }

    /// Nothing but white space may follow the list (Go reads one more token and wants the
    /// end of the text).
    fn end(&mut self) -> Result<(), ListError> {
        match self.skip_space()? {
            None => Ok(()),
            Some(_) => Err(more_after_list()),
        }
    }

    /// Takes the bytes of one value into `out`: a string to its closing quote, an object
    /// or array to its closing bracket, anything else up to white space, `,`, `]` or `}`.
    /// The value is not checked here; whoever reads `out` does, so text that is no value
    /// is an error there.
    fn value(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
        while let Some(c) = self.peek()? {
            if in_string {
                out.push(c);
                self.bump();
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    in_string = false;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                continue;
            }
            match c {
                b'"' => in_string = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' if depth == 0 => return Ok(()),
                b'}' | b']' => {
                    depth -= 1;
                    out.push(c);
                    self.bump();
                    if depth == 0 {
                        return Ok(());
                    }
                    continue;
                }
                b',' | b' ' | b'\t' | b'\r' | b'\n' if depth == 0 => return Ok(()),
                _ => {}
            }
            out.push(c);
            self.bump();
        }
        Ok(())
    }
}

impl PackageManifest {
    fn empty() -> Self {
        Self {
            inacica: 0,
            obuhvat: RawJson::null(),
            kanali: None,
            izdanje: 0,
            prethodno: String::new(),
            izdao: String::new(),
            nastalo: go_zero_time(),
            otisak: String::new(),
            zapisa: 0,
            sadrzaja: 0,
            ukljuceno: 0,
            potpis: None,
            rupe: BTreeMap::new(),
        }
    }
}

/// One line of `zapisi.jsonl` (without its `\n`): one `\r` at its end is dropped, a blank
/// line is skipped, a short one is an error.
fn take_record(
    line: &[u8],
    expected: i64,
    versions: &mut Vec<VersionV1>,
) -> Result<(), PackageError> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if is_blank(line) {
        return Ok(());
    }
    if line.len() < MIN_RECORD_LINE_BYTES {
        return Err(PackageError::BadRecord(format!(
            "zapis od {} bajtova je prekratak da bi bio zapis paketa",
            line.len()
        )));
    }
    let v = go_text::from_slice::<VersionV1>(line)
        .map_err(|e| PackageError::BadRecord(e.to_string()))?;
    if versions.len() as i64 >= expected {
        return Err(PackageError::CountMismatch(format!(
            "manifest kaže {expected} zapisa, a u paketu ih je više"
        )));
    }
    versions.push(v);
    Ok(())
}

/// Whether a line is only white space as Go's `bytes.TrimSpace` sees it (Unicode white
/// space; a byte that is not UTF-8 is not space).
fn is_blank(line: &[u8]) -> bool {
    std::str::from_utf8(line).is_ok_and(|s| s.chars().all(char::is_whitespace))
}

/// Whether an entry is one a package has: the three parts and content by digest.
fn known_entry(name: &[u8]) -> bool {
    match name {
        b"manifest.json" | b"zapisi.jsonl" | b"sadrzaji.json" => true,
        _ => name
            .strip_prefix(CONTENT_PREFIX.as_bytes())
            .and_then(|d| std::str::from_utf8(d).ok())
            .is_some_and(is_digest),
    }
}

/// Counts the places in the file that start a central directory header: an upper bound on
/// the number of entries, known before the ZIP reader keeps a record for each.
fn count_entries<R: Read + Seek>(reader: &mut R, max: usize) -> Result<(), PackageError> {
    reader.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 1 << 20];
    let (mut kept, mut count) = (0usize, 0usize);
    loop {
        let n = read_full(reader, &mut buf[kept..])?;
        let chunk = &buf[..kept + n];
        count += chunk
            .windows(CENTRAL_HEADER.len())
            .filter(|w| *w == CENTRAL_HEADER)
            .count();
        if count > max {
            return Err(PackageError::TooManyEntries(max));
        }
        if kept + n < buf.len() {
            break;
        }
        // The last three bytes may start a signature that goes on in the next chunk; they
        // cannot hold a whole one, so nothing is counted twice.
        let tail = chunk.len() - (CENTRAL_HEADER.len() - 1);
        buf.copy_within(tail.., 0);
        kept = CENTRAL_HEADER.len() - 1;
    }
    reader.seek(SeekFrom::Start(0))?;
    Ok(())
}

fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match reader.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Opens an entry for reading within its own limit `max` and what is left of `budget`.
/// The sizes in the entry header are checked first; the bytes actually unpacked are
/// counted as they are read.
fn open_part<'a, R: Read + Seek>(
    zip: &'a mut ZipArchive<R>,
    name: &str,
    max: u64,
    budget: &'a mut u64,
) -> Result<Limited<'a, zip::read::ZipFile<'a, R>>, PackageError> {
    let file = zip.get_by_raw_name(name.as_bytes()).map_err(|e| match e {
        zip::result::ZipError::FileNotFound => PackageError::MissingEntry(name.to_owned()),
        e => PackageError::Unpack {
            entry: name.to_owned(),
            reason: e.to_string(),
        },
    })?;
    if file.size() > max {
        return Err(PackageError::EntryTooLarge {
            entry: name.to_owned(),
            max,
        });
    }
    if file.size() > *budget {
        return Err(PackageError::UnpackedTooLarge(MAX_UNPACKED_BYTES));
    }
    Ok(Limited {
        inner: file,
        part_left: max,
        budget,
    })
}

/// A reader that fails as soon as its entry gives more than its limit, or more than is
/// left of the budget of the whole reading, so a cut entry is never read as a whole one.
struct Limited<'a, T> {
    inner: T,
    part_left: u64,
    budget: &'a mut u64,
}

/// Marks the error of a part over its own limit.
#[derive(Debug)]
struct PartTooLarge;

impl fmt::Display for PartTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dio je prevelik")
    }
}

impl std::error::Error for PartTooLarge {}

/// Marks the error of a reading over [`MAX_UNPACKED_BYTES`].
#[derive(Debug)]
struct BudgetSpent;

impl fmt::Display for BudgetSpent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("paket je prevelik kad se raspakira")
    }
}

impl std::error::Error for BudgetSpent {}

impl<T: Read> Read for Limited<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Never ask for more than one byte past what is left: that byte says it is too
        // large.
        let left = self.part_left.min(*self.budget);
        let want = usize::try_from(left.saturating_add(1)).map_or(buf.len(), |l| l.min(buf.len()));
        let n = self.inner.read(&mut buf[..want])?;
        let got = n as u64;
        if got > *self.budget {
            *self.budget = 0;
            return Err(io::Error::other(BudgetSpent));
        }
        if got > self.part_left {
            return Err(io::Error::other(PartTooLarge));
        }
        *self.budget -= got;
        self.part_left -= got;
        Ok(n)
    }
}

/// The error of reading an entry, with the limit it went over.
fn part_error(name: &str, max: u64, e: io::Error) -> PackageError {
    match e.get_ref() {
        Some(inner) if inner.is::<BudgetSpent>() => {
            PackageError::UnpackedTooLarge(MAX_UNPACKED_BYTES)
        }
        Some(inner) if inner.is::<PartTooLarge>() => PackageError::EntryTooLarge {
            entry: name.to_owned(),
            max,
        },
        _ => PackageError::Unpack {
            entry: name.to_owned(),
            reason: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::go_text::GoRead;
    use serde_json::Value;
    use std::io::Cursor;

    /// The content list read whole, for the tests: `null` is no list.
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct ContentList(Option<Vec<PackageContent>>);

    impl GoRead for ContentList {}

    /// The scope text of the vectors' application for their scope ([`SCOPE`]).
    const SCOPE_TEXT: &str = "primjer/bp7/2026";
    /// The vectors' scope as their application writes it.
    const SCOPE: &str = r#"{"vrsta":"primjer","area_id":7,"od":2026}"#;
    const HELLO: &[u8] = b"hello";
    const FIRST: &str = "0199c82c-0000-7000-8000-000000000001";
    const SECOND: &str = "0199c82c-0000-7000-8000-000000000002";

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../vektori/vektori-razgovora.json"))
            .expect("vektori-razgovora.json")
    }

    fn cop<'a>(v: &'a Value, key: &str) -> &'a str {
        v["cop"][key]
            .as_str()
            .unwrap_or_else(|| panic!("cop.{key} is not text"))
    }

    fn key_a() -> SigningKey {
        let v: Value = serde_json::from_str(include_str!("../../../vektori/vektori-zice.json"))
            .expect("vektori-zice.json");
        let seed = hex::decode(v["ulaz"]["sjemeA"].as_str().expect("sjemeA")).expect("hex");
        SigningKey::from_bytes(&seed.try_into().expect("32 bytes"))
    }

    fn versions(v: &Value) -> Vec<VersionV1> {
        cop(v, "zapisi")
            .lines()
            .map(|l| go_text::from_slice(l.as_bytes()).expect("version"))
            .collect()
    }

    fn hello_digest() -> String {
        sha256_hex(HELLO)
    }

    fn pdf_digest() -> String {
        format!("{:064x}", 1)
    }

    /// The vectors' content list names text in the channel, included, and a PDF that is
    /// not; here the first version names the text and the second the PDF.
    fn content_of(v: &VersionV1) -> Option<PackageContent> {
        let (otisak, vrsta, bajtova, kanal) = match v.version_id.as_str() {
            FIRST => (hello_digest(), "text/plain", 5, "primjer/7/2026"),
            SECOND => (pdf_digest(), "application/pdf", 12, ""),
            _ => return None,
        };
        Some(PackageContent {
            otisak,
            vrsta: vrsta.into(),
            bajtova,
            kanal: kanal.into(),
            ukljucen: false,
        })
    }

    fn include_hello(c: &PackageContent) -> Option<Vec<u8>> {
        (c.otisak == hello_digest()).then(|| HELLO.to_vec())
    }

    fn holes() -> BTreeMap<String, HoleRange> {
        BTreeMap::from([(
            "racunalo-b".to_owned(),
            HoleRange {
                od: String::new(),
                do_: "0199c82c-0000-7000-8000-000000000009".into(),
            },
        )])
    }

    fn issue(holes: BTreeMap<String, HoleRange>) -> PackageIssue {
        PackageIssue {
            scope: RawJson::from_bytes(SCOPE),
            scope_text: SCOPE_TEXT.into(),
            channels: vec!["primjer/7/2026".into(), String::new()],
            edition: 2,
            previous: "aa".into(),
            issuer: "admin-1".into(),
            created: GoTime {
                unix: 1_760_000_000,
                nanos: 0,
            },
            holes,
        }
    }

    /// The package of the vectors, written here.
    fn package(holes: BTreeMap<String, HoleRange>) -> (Vec<u8>, PackageManifest) {
        let draft = PackageDraft::new(&versions(&vectors()), content_of).expect("draft");
        let mut out = Vec::new();
        let m = draft
            .write(&mut out, &issue(holes), Some(&key_a()), include_hello)
            .expect("write");
        (out, m)
    }

    fn entries(zip: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut z = ZipArchive::new(Cursor::new(zip)).expect("zip");
        (0..z.len())
            .map(|i| {
                let mut f = z.by_index(i).expect("entry");
                let mut b = Vec::new();
                f.read_to_end(&mut b).expect("read");
                (f.name().expect("name").into_owned(), b)
            })
            .collect()
    }

    fn zip_of(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let mut z = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in entries {
            add_entry(&mut z, name, bytes).expect("entry");
        }
        z.finish().expect("finish").into_inner()
    }

    fn open(zip: Vec<u8>) -> Result<PackageReader<Cursor<Vec<u8>>>, PackageError> {
        Ok(PackageReader::open(Cursor::new(zip))?)
    }

    /// Opens the package and reads all of it, as an import does before it takes anything.
    fn read_all(zip: Vec<u8>) -> Result<PackageRecords, PackageError> {
        let mut p = open(zip)?;
        p.manifest().verify_signature(SCOPE_TEXT)?;
        let r = p.read_records(content_of)?;
        p.check_contents(&r.contents)?;
        Ok(r)
    }

    fn replace(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
        let text = String::from_utf8(bytes.to_vec()).expect("text");
        assert!(text.contains(from), "{from:?} is not in the text");
        text.replacen(from, to, 1).into_bytes()
    }

    #[test]
    fn transfer_package_vectors_match_byte_for_byte() {
        let v = vectors();
        let cases = [
            (BTreeMap::new(), "kanonski", "potpis", "manifest"),
            (holes(), "kanonskiRupe", "potpisRupe", "manifestRupe"),
        ];
        for (holes, signed, signature, manifest) in cases {
            let draft = PackageDraft::new(&versions(&v), content_of).expect("draft");
            assert_eq!(draft.records(), cop(&v, "zapisi").as_bytes());
            assert_eq!(draft.digest(), cop(&v, "otisak"));
            assert!(draft.skipped().is_empty());

            let (zip, m) = package(holes);
            assert_eq!(m.signed_text(SCOPE_TEXT), cop(&v, signed).as_bytes());
            assert_eq!(
                m.potpis.as_ref().map(|p| p.potpis.as_str()),
                Some(cop(&v, signature))
            );
            let e = entries(&zip);
            assert_eq!(e.len(), 4);
            assert_eq!(e[MANIFEST_ENTRY], cop(&v, manifest).as_bytes());
            assert_eq!(e[RECORDS_ENTRY], cop(&v, "zapisi").as_bytes());
            assert_eq!(e[CONTENT_LIST_ENTRY], cop(&v, "sadrzaji").as_bytes());
            assert_eq!(e[&format!("{CONTENT_PREFIX}{}", hello_digest())], HELLO);

            // The vector's manifest reads back, writes the same bytes again and verifies.
            let read: PackageManifest =
                go_text::from_slice(cop(&v, manifest).as_bytes()).expect("manifest");
            assert_eq!(read.to_json().expect("json"), cop(&v, manifest).as_bytes());
            assert_eq!(read.signed_text(SCOPE_TEXT), cop(&v, signed).as_bytes());
            assert_eq!(
                read.verify_signature(SCOPE_TEXT).expect("signature"),
                key_a().verifying_key()
            );

            // And the whole package reads back.
            let mut p = open(zip).expect("open");
            assert_eq!(p.manifest().to_json(), m.to_json());
            let r = p.read_records(content_of).expect("records");
            let lines: Vec<u8> = r
                .versions
                .iter()
                .flat_map(|v| [to_go_json_vec(v).expect("version"), b"\n".to_vec()].concat())
                .collect();
            assert_eq!(lines, cop(&v, "zapisi").as_bytes());
            assert_eq!(
                to_indented_json(&r.contents).expect("list"),
                cop(&v, "sadrzaji").as_bytes()
            );
            p.check_contents(&r.contents).expect("contents");
            assert_eq!(p.read_content(&hello_digest()).expect("hello"), HELLO);
        }
        let ContentList(list) = go_text::from_slice(cop(&v, "sadrzaji").as_bytes()).expect("list");
        assert_eq!(
            issue_digest(
                cop(&v, "zapisi").as_bytes(),
                &list.expect("a list, not null")
            ),
            cop(&v, "otisak")
        );
    }

    #[test]
    fn holes_decide_the_version() {
        assert_eq!(package(BTreeMap::new()).1.inacica, 3);
        assert_eq!(package(holes()).1.inacica, 4);
    }

    #[test]
    fn holes_line_quotes_as_go() {
        let holes = BTreeMap::from([
            (
                "b\u{2028}\"x\"".to_owned(),
                HoleRange {
                    od: "1".into(),
                    do_: "\t".into(),
                },
            ),
            ("a".to_owned(), HoleRange::default()),
        ]);
        assert_eq!(
            holes_line(&holes),
            "rupe\t\"a\"=\"\",\"\";\"b\\u2028\\\"x\\\"\"=\"1\",\"\\t\";\n"
        );
    }

    #[test]
    fn indents_as_go() {
        let cases: &[(&str, &str)] = &[
            ("{}", "{}"),
            ("[]", "[]"),
            ("null", "null"),
            (r#"{"a":[]}"#, "{\n \"a\": []\n}"),
            (
                r#"{"a":{"b":[1,{}]},"c":"{[,:]}\"\\"}"#,
                "{\n \"a\": {\n  \"b\": [\n   1,\n   {}\n  ]\n },\n \"c\": \"{[,:]}\\\"\\\\\"\n}",
            ),
        ];
        for (compact, indented) in cases {
            assert_eq!(go_indent(compact.as_bytes(), b" "), indented.as_bytes());
        }
    }

    #[test]
    fn package_without_content_writes_null_list() {
        let mut out = Vec::new();
        let m = PackageDraft::new(&versions(&vectors()), |_: &VersionV1| None)
            .expect("draft")
            .write(&mut out, &issue(BTreeMap::new()), Some(&key_a()), |_| None)
            .expect("write");
        assert_eq!((m.sadrzaja, m.ukljuceno), (0, 0));
        assert_eq!(entries(&out)[CONTENT_LIST_ENTRY], b"null");
        let r = read_all(out).expect("read");
        assert!(r.contents.is_empty());
    }

    #[test]
    fn index_and_full_package_are_one_issue() {
        let (full, m) = package(BTreeMap::new());
        let mut index = Vec::new();
        let n = PackageDraft::new(&versions(&vectors()), content_of)
            .expect("draft")
            .write(&mut index, &issue(BTreeMap::new()), Some(&key_a()), |_| {
                None
            })
            .expect("write");
        assert_eq!(n.otisak, m.otisak);
        assert_eq!((m.ukljuceno, n.ukljuceno), (1, 0));
        assert_eq!(n.potpis, m.potpis);
        read_all(full).expect("full");
        read_all(index).expect("index");
    }

    #[test]
    fn writer_sorts_versions_and_refuses_wrong_content() {
        let mut reversed = versions(&vectors());
        reversed.reverse();
        let draft = PackageDraft::new(&reversed, content_of).expect("draft");
        assert_eq!(draft.records(), cop(&vectors(), "zapisi").as_bytes());

        let wrong = draft.write(Vec::new(), &issue(BTreeMap::new()), None, |c| {
            (c.otisak == hello_digest()).then(|| b"hellO".to_vec())
        });
        assert_eq!(
            wrong.err(),
            Some(PackageError::ContentMismatch(hello_digest()))
        );
        assert_eq!(
            PackageDraft::new(&[], content_of).err(),
            Some(PackageError::NoRecords)
        );
    }

    #[test]
    fn writer_leaves_out_a_version_it_cannot_write() {
        let mut vs = versions(&vectors());
        vs[0].created_at = "10000-01-01T00:00:00Z".into();
        let draft = PackageDraft::new(&vs, content_of).expect("draft");
        assert_eq!(draft.skipped(), [FIRST]);
        assert_eq!(draft.contents().len(), 1);
        vs.truncate(1);
        assert_eq!(
            PackageDraft::new(&vs, content_of).err(),
            Some(PackageError::NoRecords)
        );
    }

    #[test]
    fn unsigned_and_changed_manifests_do_not_verify() {
        let mut out = Vec::new();
        let m = PackageDraft::new(&versions(&vectors()), content_of)
            .expect("draft")
            .write(&mut out, &issue(BTreeMap::new()), None, include_hello)
            .expect("write");
        assert_eq!(m.potpis, None);
        assert_eq!(read_all(out).err(), Some(PackageError::Unsigned));

        let (_, signed) = package(BTreeMap::new());
        let mut changed = signed.clone();
        changed.izdanje = 3;
        assert_eq!(
            changed.verify_signature(SCOPE_TEXT).err(),
            Some(PackageError::SignatureMismatch)
        );
        // The scope text is signed; nastalo and ukljuceno are not.
        assert_eq!(
            signed.verify_signature("primjer/bp8/2026").err(),
            Some(PackageError::SignatureMismatch)
        );
        let mut unsigned_parts = signed.clone();
        unsigned_parts.nastalo.unix += 1;
        unsigned_parts.ukljuceno = 0;
        assert!(unsigned_parts.verify_signature(SCOPE_TEXT).is_ok());

        let mut bad = signed.clone();
        bad.potpis.as_mut().expect("signature").kljuc = "!".into();
        assert_eq!(
            bad.verify_signature(SCOPE_TEXT).err(),
            Some(PackageError::BadKey)
        );
        let mut bad = signed.clone();
        bad.potpis.as_mut().expect("signature").potpis = "!".into();
        assert_eq!(
            bad.verify_signature(SCOPE_TEXT).err(),
            Some(PackageError::BadSignature)
        );
        let mut bad = signed;
        bad.potpis.as_mut().expect("signature").potpis = "AAAA".into();
        assert_eq!(
            bad.verify_signature(SCOPE_TEXT).err(),
            Some(PackageError::SignatureMismatch)
        );
    }

    #[test]
    fn unknown_missing_and_duplicate_entries_are_refused() {
        let good = entries(&package(BTreeMap::new()).0);

        let mut e = good.clone();
        e.insert("dodatak.txt".into(), b"x".to_vec());
        assert_eq!(
            open(zip_of(&e)).err(),
            Some(PackageError::UnknownEntry("dodatak.txt".into()))
        );

        let mut e = good.clone();
        e.insert(format!("{CONTENT_PREFIX}ABC"), b"x".to_vec());
        assert!(matches!(
            open(zip_of(&e)).err(),
            Some(PackageError::UnknownEntry(_))
        ));

        let mut e = good.clone();
        e.remove(MANIFEST_ENTRY);
        assert_eq!(
            open(zip_of(&e)).err(),
            Some(PackageError::MissingEntry(MANIFEST_ENTRY.into()))
        );

        let mut e = good.clone();
        e.remove(RECORDS_ENTRY);
        assert_eq!(
            read_all(zip_of(&e)).err(),
            Some(PackageError::MissingEntry(RECORDS_ENTRY.into()))
        );

        // Two entries of one name: the second name is changed in the bytes of the ZIP.
        let mut e = good;
        let list = e.remove(CONTENT_LIST_ENTRY).expect("list");
        e.insert("zapisi.jsonX".into(), list);
        let zip = zip_of(&e);
        let mut twice = zip.clone();
        let (from, to) = (b"zapisi.jsonX", b"zapisi.jsonl");
        let mut i = 0;
        while let Some(at) = twice[i..].windows(from.len()).position(|w| w == from) {
            twice[i + at..i + at + to.len()].copy_from_slice(to);
            i += at + 1;
        }
        assert_ne!(twice, zip);
        assert_eq!(open(twice).err(), Some(PackageError::DuplicateEntry));
    }

    #[test]
    fn newer_package_is_refused_before_its_entries() {
        let mut e = entries(&package(BTreeMap::new()).0);
        let m = replace(&e[MANIFEST_ENTRY], "\"inacica\": 3", "\"inacica\": 5");
        e.insert(MANIFEST_ENTRY.into(), m);
        e.insert("novo.json".into(), b"{}".to_vec());
        assert_eq!(
            open(zip_of(&e)).err(),
            Some(PackageError::Newer {
                version: 5,
                reads_up_to: 4
            })
        );
    }

    #[test]
    fn manifest_reads_as_go_reads_it() {
        let mut e = entries(&package(BTreeMap::new()).0);
        // Go matches field names without regard to case and the last repeat counts.
        let m = replace(
            &e[MANIFEST_ENTRY],
            "\"izdanje\": 2",
            "\"izdanje\": 7, \"IZDANJE\": 2",
        );
        e.insert(MANIFEST_ENTRY.into(), m);
        read_all(zip_of(&e)).expect("read");

        let mut e = entries(&package(BTreeMap::new()).0);
        e.insert(MANIFEST_ENTRY.into(), b"[]".to_vec());
        assert!(matches!(
            open(zip_of(&e)).err(),
            Some(PackageError::BadManifest(_))
        ));
    }

    #[test]
    fn changed_versions_or_list_do_not_match_the_digest() {
        let good = entries(&package(BTreeMap::new()).0);

        let mut e = good.clone();
        let r = replace(&e[RECORDS_ENTRY], "Subota", "Nedjelja");
        e.insert(RECORDS_ENTRY.into(), r);
        assert_eq!(
            read_all(zip_of(&e)).err(),
            Some(PackageError::DigestMismatch)
        );

        let mut e = good;
        let l = replace(&e[CONTENT_LIST_ENTRY], "\"bajtova\": 12", "\"bajtova\": 13");
        e.insert(CONTENT_LIST_ENTRY.into(), l);
        assert_eq!(
            read_all(zip_of(&e)).err(),
            Some(PackageError::DigestMismatch)
        );
    }

    /// A package whose versions are `records`, with the manifest's digest and count set
    /// to match, so only the reading of the lines is tested.
    fn with_records(records: &[u8], count: i64) -> Vec<u8> {
        let mut e = entries(&package(BTreeMap::new()).0);
        let list: ContentList = go_text::from_slice(&e[CONTENT_LIST_ENTRY]).expect("list");
        let digest = issue_digest(records, &list.0.expect("list"));
        let m = replace(
            &e[MANIFEST_ENTRY],
            &format!("\"otisak\": \"{}\"", cop(&vectors(), "otisak")),
            &format!("\"otisak\": \"{digest}\""),
        );
        let m = replace(&m, "\"zapisa\": 2", &format!("\"zapisa\": {count}"));
        e.insert(MANIFEST_ENTRY.into(), m);
        e.insert(RECORDS_ENTRY.into(), records.to_vec());
        zip_of(&e)
    }

    fn read_records_of(zip: Vec<u8>) -> Result<PackageRecords, PackageError> {
        open(zip)?.read_records(content_of)
    }

    #[test]
    fn lines_are_read_as_go_scans_them() {
        let v = vectors();
        let lines: Vec<&str> = cop(&v, "zapisi").lines().collect();
        // \r\n, blank lines (Unicode space too) and no new line at the end.
        let records = format!("\n{}\r\n \u{a0}\t\r\n\n{}", lines[0], lines[1]);
        let r = read_records_of(with_records(records.as_bytes(), 2)).expect("read");
        assert_eq!(r.versions.len(), 2);

        let short = format!("{}\n{{}}\n{}\n", lines[0], lines[1]);
        assert!(matches!(
            read_records_of(with_records(short.as_bytes(), 3)).err(),
            Some(PackageError::BadRecord(_))
        ));

        let records = cop(&v, "zapisi").as_bytes();
        assert!(matches!(
            read_records_of(with_records(records, 1)).err(),
            Some(PackageError::CountMismatch(_))
        ));
        assert!(matches!(
            read_records_of(with_records(records, 3)).err(),
            Some(PackageError::CountMismatch(_))
        ));
        // Two contents on the list, so the list does not fit one version.
        let one = format!("{}\n", lines[0]);
        assert!(matches!(
            read_records_of(with_records(one.as_bytes(), 1)).err(),
            Some(PackageError::CountMismatch(_))
        ));
    }

    #[test]
    fn content_must_be_named_listed_and_match() {
        let (zip, _) = package(BTreeMap::new());
        let mut p = open(zip.clone()).expect("open");
        assert_eq!(
            p.read_records(|v: &VersionV1| content_of(v).filter(|_| v.version_id == FIRST))
                .err(),
            Some(PackageError::ContentNotNamed(pdf_digest()))
        );

        let mut e = entries(&zip);
        let extra = sha256_hex(b"x");
        e.insert(format!("{CONTENT_PREFIX}{extra}"), b"x".to_vec());
        assert_eq!(
            read_all(zip_of(&e)).err(),
            Some(PackageError::ContentNotListed(format!(
                "{CONTENT_PREFIX}{extra}"
            )))
        );

        let mut e = entries(&zip);
        e.insert(
            format!("{CONTENT_PREFIX}{}", hello_digest()),
            b"hellO".to_vec(),
        );
        assert_eq!(
            read_all(zip_of(&e)).err(),
            Some(PackageError::ContentMismatch(hello_digest()))
        );

        let mut e = entries(&zip);
        e.remove(&format!("{CONTENT_PREFIX}{}", hello_digest()));
        assert_eq!(
            read_all(zip_of(&e)).err(),
            Some(PackageError::MissingEntry(format!(
                "{CONTENT_PREFIX}{}",
                hello_digest()
            )))
        );
    }

    #[test]
    fn list_items_are_digests_and_come_once() {
        let mut e = entries(&package(BTreeMap::new()).0);
        let l = replace(&e[CONTENT_LIST_ENTRY], &pdf_digest(), &hello_digest());
        e.insert(CONTENT_LIST_ENTRY.into(), l);
        assert!(matches!(
            read_records_of(zip_of(&e)).err(),
            Some(PackageError::BadContentList(_))
        ));

        let mut e = entries(&package(BTreeMap::new()).0);
        let l = replace(&e[CONTENT_LIST_ENTRY], &pdf_digest(), "nije-otisak");
        e.insert(CONTENT_LIST_ENTRY.into(), l);
        assert!(matches!(
            read_records_of(zip_of(&e)).err(),
            Some(PackageError::BadContentList(_))
        ));

        let mut e = entries(&package(BTreeMap::new()).0);
        let l = [e[CONTENT_LIST_ENTRY].as_slice(), b" []"].concat();
        e.insert(CONTENT_LIST_ENTRY.into(), l);
        assert!(matches!(
            read_records_of(zip_of(&e)).err(),
            Some(PackageError::BadContentList(_))
        ));
    }

    /// The error of reading the vectors' package with `list` as its content list (the
    /// manifest says two items, with two versions).
    fn list_error(list: &[u8]) -> Option<PackageError> {
        let mut e = entries(&package(BTreeMap::new()).0);
        e.insert(CONTENT_LIST_ENTRY.into(), list.to_vec());
        read_records_of(zip_of(&e)).err()
    }

    /// The results of Go's import (`razloziPopisCopa`, go1.27.1) for these lists, with
    /// the manifest saying two items.
    #[test]
    fn list_is_read_item_by_item_as_go_reads_it() {
        let item = |d: &str| format!(r#"{{"otisak":"{d}"}}"#);
        let (a, b) = (hello_digest(), pdf_digest());
        let c = sha256_hex(b"c");
        let bad = |e: &str| Some(PackageError::BadContentList(e.into()));
        let more = bad("manifest kaže 2 sadržaja, a na popisu ih je više");
        let cases: Vec<(String, Option<PackageError>)> = vec![
            // Each item is checked before the next is read: the first item too many stops
            // the list, whatever follows it, and a wrong item stops it before the count
            // is known.
            (format!("[{},{},x", item(&a), item(&b)), more.clone()),
            (format!("[{},{},{}]", item(&a), item(&b), item(&c)), more),
            (
                format!("[{},{},{}]", item("x"), item(&b), item(&c)),
                bad(r#""x" nije otisak sadržaja"#),
            ),
            (
                format!("[{},{},{}]", item(&a), item(&a), item(&c)),
                bad(&format!("sadržaj {} je na popisu dvaput", &a[..12])),
            ),
            (
                format!("[{} {}]", item(&a), item(&b)),
                bad("invalid character '{' after array element"),
            ),
            (
                format!("[{}}}", item(&a)),
                bad("invalid character '}' after array element"),
            ),
            (
                format!("[{}", item(&a)),
                bad("unexpected end of JSON input"),
            ),
            ("[null]".into(), bad(r#""" nije otisak sadržaja"#)),
            (String::new(), bad("EOF")),
            (" ".into(), bad("EOF")),
            ("{}".into(), bad("popis nije niz")),
            ("5".into(), bad("popis nije niz")),
            ("\"x\"".into(), bad("popis nije niz")),
            ("null x".into(), bad("iza popisa ima još nešto")),
            ("nullx".into(), bad("iza popisa ima još nešto")),
            ("[] []".into(), bad("iza popisa ima još nešto")),
            ("[]x".into(), bad("iza popisa ima još nešto")),
        ];
        for (list, want) in cases {
            assert_eq!(list_error(list.as_bytes()), want, "{list}");
        }
        // Text that is no JSON value is an error of its own.
        for list in ["nul", "]", "[}", "[", "[,{}]", "[5]"] {
            assert!(
                matches!(
                    list_error(list.as_bytes()),
                    Some(PackageError::BadContentList(_))
                ),
                "{list}"
            );
        }
        // Two items too few and a list with white space around it.
        let (a_item, b_item) = (item(&a), item(&b));
        for (list, want) in [
            (
                format!("[{a_item}]"),
                "manifest kaže 2 sadržaja, na popisu ih je 1",
            ),
            (
                " null ".into(),
                "manifest kaže 2 sadržaja, na popisu ih je 0",
            ),
        ] {
            assert_eq!(
                list_error(list.as_bytes()),
                Some(PackageError::CountMismatch(want.into())),
                "{list}"
            );
        }
        let spaced = [b" \n\t", cop(&vectors(), "sadrzaji").as_bytes(), b"\r\n "].concat();
        assert_eq!(list_error(&spaced), None);
        // The digest covers the items, not how the list is written; an item with a byte
        // that is not UTF-8 in its text still reads, as in Go.
        assert_eq!(
            list_error(format!("[{a_item},{b_item}]").as_bytes()),
            Some(PackageError::DigestMismatch)
        );
        let odd = [
            format!(r#"[{{"otisak":"{a}","vrsta":""#).as_bytes(),
            b"\xff",
            format!(r#""}},{b_item}]"#).as_bytes(),
        ]
        .concat();
        assert_eq!(list_error(&odd), Some(PackageError::DigestMismatch));

        // A package without content may have `[]` for `null`.
        let mut out = Vec::new();
        PackageDraft::new(&versions(&vectors()), |_: &VersionV1| None)
            .expect("draft")
            .write(&mut out, &issue(BTreeMap::new()), Some(&key_a()), |_| None)
            .expect("write");
        let mut e = entries(&out);
        e.insert(CONTENT_LIST_ENTRY.into(), b" [ ] ".to_vec());
        assert!(read_all(zip_of(&e)).expect("read").contents.is_empty());
    }

    #[test]
    fn refused_package_keeps_its_manifest() {
        let good = entries(&package(BTreeMap::new()).0);

        // A newer package: the manifest comes back with the error, as Go's report has it.
        let mut e = good.clone();
        let m = replace(&e[MANIFEST_ENTRY], "\"inacica\": 3", "\"inacica\": 5");
        e.insert(MANIFEST_ENTRY.into(), m);
        let err = PackageReader::open(Cursor::new(zip_of(&e))).expect_err("newer");
        let m = err.manifest.expect("manifest");
        assert_eq!((m.inacica, m.izdao.as_str(), m.izdanje), (5, "admin-1", 2));
        assert_eq!(
            PackageError::from(PackageReader::open(Cursor::new(zip_of(&e))).expect_err("newer")),
            PackageError::Newer {
                version: 5,
                reads_up_to: 4
            }
        );

        // An entry a package does not have.
        let mut e = good.clone();
        e.insert("dodatak.txt".into(), b"x".to_vec());
        let err = PackageReader::open(Cursor::new(zip_of(&e))).expect_err("unknown");
        assert_eq!(err.error, PackageError::UnknownEntry("dodatak.txt".into()));
        assert_eq!(
            err.manifest.map(|m| m.otisak),
            Some(cop(&vectors(), "otisak").to_owned())
        );

        // No manifest, or one that does not read: nothing to give back.
        let mut e = good.clone();
        e.remove(MANIFEST_ENTRY);
        let err = PackageReader::open(Cursor::new(zip_of(&e))).expect_err("missing");
        assert_eq!(err.manifest, None);
        let mut e = good;
        e.insert(MANIFEST_ENTRY.into(), b"[]".to_vec());
        let err = PackageReader::open(Cursor::new(zip_of(&e))).expect_err("bad");
        assert!(matches!(err.error, PackageError::BadManifest(_)));
        assert_eq!(err.manifest, None);
    }

    /// Go's `json.Unmarshal` and `json.MarshalIndent` of `[]string` (go1.27.1): `null` or
    /// no field is nil and writes `null`; an array, even an empty one, writes an array.
    #[test]
    fn channels_keep_nil_and_empty_as_go() {
        let cases: &[(&str, Option<&[&str]>)] = &[
            ("{}", None),
            (r#"{"kanali":null}"#, None),
            (r#"{"kanali":[]}"#, Some(&[])),
            (r#"{"kanali":["a"],"kanali":[]}"#, Some(&[])),
            (r#"{"kanali":[],"kanali":null}"#, None),
            (r#"{"kanali":null,"KANALI":[]}"#, Some(&[])),
            (r#"{"kanali":[null]}"#, Some(&[""])),
        ];
        for (text, want) in cases {
            let m: PackageManifest = go_text::from_slice(text.as_bytes()).expect("manifest");
            let want = want.map(|w| w.iter().map(|c| c.to_string()).collect::<Vec<_>>());
            assert_eq!(m.kanali, want, "{text}");
            let json = String::from_utf8(m.to_json().expect("json")).expect("text");
            let written = match &m.kanali {
                None => "\"kanali\": null,".to_owned(),
                Some(c) if c.is_empty() => "\"kanali\": [],".to_owned(),
                Some(_) => "\"kanali\": [\n  \"\"\n ],".to_owned(),
            };
            assert!(json.contains(&written), "{text}: {json}");
            assert!(String::from_utf8_lossy(&m.signed_text(SCOPE_TEXT)).contains("\nkanali\t\n"));
        }

        // The writer gives nil for no channels, as Go's `append([]string(nil), ...)`.
        let mut no_channels = issue(BTreeMap::new());
        no_channels.channels.clear();
        let m = PackageDraft::new(&versions(&vectors()), content_of)
            .expect("draft")
            .write(Vec::new(), &no_channels, Some(&key_a()), include_hello)
            .expect("write");
        assert_eq!(m.kanali, None);
        assert!(
            String::from_utf8(m.to_json().expect("json"))
                .expect("text")
                .contains("\"kanali\": null,")
        );
    }

    #[test]
    fn limits_hold() {
        let (zip, _) = package(BTreeMap::new());
        assert_eq!(
            PackageReader::open_with(Cursor::new(zip.clone()), 3).err(),
            Some(OpenError {
                error: PackageError::TooManyEntries(3),
                manifest: None
            })
        );
        assert!(PackageReader::open_with(Cursor::new(zip.clone()), 4).is_ok());

        let mut e = entries(&zip);
        let big = [
            e[MANIFEST_ENTRY].as_slice(),
            &vec![b' '; MAX_MANIFEST_BYTES as usize],
        ]
        .concat();
        e.insert(MANIFEST_ENTRY.into(), big);
        assert_eq!(
            open(zip_of(&e)).err(),
            Some(PackageError::EntryTooLarge {
                entry: MANIFEST_ENTRY.into(),
                max: MAX_MANIFEST_BYTES
            })
        );

        let mut p = open(zip).expect("open");
        p.remaining = 10;
        assert_eq!(
            p.read_records(content_of).err(),
            Some(PackageError::UnpackedTooLarge(MAX_UNPACKED_BYTES))
        );
    }

    #[test]
    fn signature_count_does_not_double_at_chunk_edges() {
        let mut data = vec![0u8; (1 << 20) - 2];
        data.extend_from_slice(CENTRAL_HEADER);
        data.extend_from_slice(CENTRAL_HEADER);
        assert!(count_entries(&mut Cursor::new(&data), 2).is_ok());
        assert_eq!(
            count_entries(&mut Cursor::new(&data), 1).err(),
            Some(PackageError::TooManyEntries(1))
        );
    }
}
