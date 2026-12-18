//! The package for transfer by file (`wire::transfer_package`): a ZIP read as the importing
//! side reads it (`PackageReader::open`, the manifest, `verify_signature`, `read_records`,
//! `check_contents`, `read_content`). The first byte chooses where the ZIP comes from:
//!
//! - 0: the bytes as they came;
//! - 1: written here (`PackageDraft`) from the versions in the input, one per line, signed
//!   with a key of the vectors, with holes and content from the input; it must read back
//!   as it was written;
//! - 2: the package of the vectors written here, then bytes changed at places the input
//!   gives; whatever still reads and holds its signature must be what was written;
//! - 3: a ZIP whose parts (`zapisi.jsonl`, `sadrzaji.json`, content) the input gives, with
//!   a manifest made for them (counts, digest, signature), so the reading gets past the
//!   digest.
//!
//! A ZIP can unpack to much more than it is, so inputs over `MAX_INPUT` are skipped: a
//! part unpacks to at most about a thousand times its size, and the reader's own limits
//! (hundreds of MB) are far above what the fuzzer can hold.
#![no_main]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, VerifyingKey};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::OnceLock;
use syncnet::wire::conversation_v1::{HoleRange, VersionV1};
use syncnet::wire::go_json::to_go_json_vec;
use syncnet::wire::go_text::{self, GoRead};
use syncnet::wire::transfer_package::{
    CONTENT_LIST_ENTRY, CONTENT_PREFIX, MANIFEST_ENTRY, PackageContent, PackageDraft, PackageIssue,
    PackageManifest, PackageReader, PackageRecords, PackageSignature, RECORDS_ENTRY, issue_digest,
};
use syncnet_fuzz::{choice, conversation, key, written_reads_the_same};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Larger inputs are skipped (see above).
const MAX_INPUT: usize = 32 << 10;

/// The versions of the vectors that name content, as in the library's tests.
const FIRST: &str = "0199c82c-0000-7000-8000-000000000001";
const SECOND: &str = "0199c82c-0000-7000-8000-000000000002";
/// The included content of the vectors.
const HELLO: &[u8] = b"hello";

/// The content list read whole, as in the library's tests: `null` is no list.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct ContentList(Option<Vec<PackageContent>>);

impl GoRead for ContentList {}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Which content a version names: the two versions of the vectors as in the library's
/// tests, any other its `entity_id` when that is a digest (kind `entity`, size
/// `schema_version`, its channel).
fn content_of(v: &VersionV1) -> Option<PackageContent> {
    let (otisak, vrsta, bajtova, kanal) = match v.version_id.as_str() {
        FIRST => (
            sha256_hex(HELLO),
            "text/plain".to_owned(),
            5,
            "primjer/7/2026".to_owned(),
        ),
        SECOND => (
            format!("{:064x}", 1),
            "application/pdf".to_owned(),
            12,
            String::new(),
        ),
        _ => (
            v.entity_id.clone(),
            v.entity.clone(),
            v.schema_version,
            v.channel.clone().unwrap_or_default(),
        ),
    };
    Some(PackageContent {
        otisak,
        vrsta,
        bajtova,
        kanal,
        ukljucen: false,
    })
}

/// The scope text of the vectors, from their canonical text.
fn scope_text() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| {
        conversation("cop", "kanonski")
            .lines()
            .find_map(|l| l.strip_prefix("obuhvat\t"))
            .expect("obuhvat")
            .to_owned()
    })
}

/// The manifest of the vectors.
fn vector_manifest() -> &'static PackageManifest {
    static M: OnceLock<PackageManifest> = OnceLock::new();
    M.get_or_init(|| {
        go_text::from_slice(conversation("cop", "manifest").as_bytes()).expect("manifest")
    })
}

/// The issue of the vectors' package, with these holes.
fn issue(holes: BTreeMap<String, HoleRange>) -> PackageIssue {
    let m = vector_manifest();
    PackageIssue {
        scope: m.obuhvat.clone(),
        scope_text: scope_text().to_owned(),
        channels: m.kanali.clone().unwrap_or_default(),
        edition: m.izdanje,
        previous: m.prethodno.clone(),
        issuer: m.izdao.clone(),
        created: m.nastalo,
        holes,
    }
}

/// The versions of the vectors.
fn vector_versions() -> Vec<VersionV1> {
    conversation("cop", "zapisi")
        .lines()
        .map(|l| go_text::from_slice(l.as_bytes()).expect("zapis"))
        .collect()
}

/// A manifest written as the issuer writes it reads again, is written the same, and
/// signs the same text, so its signature holds as before.
fn check_manifest(m: &PackageManifest) {
    let Ok(w1) = m.to_json() else {
        return;
    };
    let again: PackageManifest = go_text::from_slice(&w1).unwrap_or_else(|e| {
        panic!(
            "napisani manifest se ne čita: {e}\n{}",
            String::from_utf8_lossy(&w1)
        )
    });
    assert_eq!(
        String::from_utf8_lossy(&again.to_json().expect("manifest se piše")),
        String::from_utf8_lossy(&w1),
        "manifest napisan, pročitan pa napisan nije isti"
    );
    assert_eq!(again.signed_text(scope_text()), m.signed_text(scope_text()));
    assert_eq!(
        again.verify_signature(scope_text()).map(|k| k.to_bytes()),
        m.verify_signature(scope_text()).map(|k| k.to_bytes())
    );
}

/// What a whole reading gave.
struct Read {
    manifest: PackageManifest,
    signer: Option<VerifyingKey>,
    records: PackageRecords,
    contents_hold: bool,
}

/// Reads a package as the importing side does, all steps it gets through.
fn read_all(zip: &[u8]) -> Option<Read> {
    let mut p = match PackageReader::open(Cursor::new(zip)) {
        Ok(p) => p,
        Err(e) => {
            if let Some(m) = &e.manifest {
                check_manifest(m);
            }
            return None;
        }
    };
    let manifest = p.manifest().clone();
    check_manifest(&manifest);
    let signer = manifest.verify_signature(scope_text()).ok();
    let records = p.read_records(content_of).ok()?;
    assert_eq!(records.versions.len() as i64, manifest.zapisa);
    assert_eq!(records.contents.len() as i64, manifest.sadrzaja);
    for v in &records.versions {
        written_reads_the_same(v);
    }
    for c in &records.contents {
        written_reads_the_same(c);
    }
    let contents_hold = p.check_contents(&records.contents).is_ok();
    if contents_hold {
        for c in records.contents.iter().filter(|c| c.ukljucen) {
            let bytes = p
                .read_content(&c.otisak)
                .expect("provjereni sadržaj se mora moći pročitati");
            assert_eq!(sha256_hex(&bytes), c.otisak);
        }
    }
    Some(Read {
        manifest,
        signer,
        records,
        contents_hold,
    })
}

/// The versions as the package writes them, a line each.
fn lines_of(versions: &[VersionV1]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in versions {
        out.extend_from_slice(&to_go_json_vec(v).expect("pročitani zapis se piše"));
        out.push(b'\n');
    }
    out
}

/// (digest, kind, size) of each content item: what the issue digest covers.
fn digested(contents: &[PackageContent]) -> Vec<(String, String, i64)> {
    contents
        .iter()
        .map(|c| (c.otisak.clone(), c.vrsta.clone(), c.bajtova))
        .collect()
}

/// Choice 1. The first byte: bit 0 versions name the other lines' content, bit 1 holes
/// from those lines, bit 2 content bytes included. Then versions, a line each; a line that
/// is no version is a piece of content.
fn round_trip(data: &[u8]) {
    let Some((flags, rest)) = choice(data) else {
        return;
    };
    let mut versions = Vec::new();
    let mut blobs: Vec<Vec<u8>> = vec![HELLO.to_vec()];
    for line in rest.split(|&b| b == b'\n') {
        match go_text::from_slice::<VersionV1>(line) {
            Ok(v) => versions.push(v),
            Err(_) => blobs.push(line.to_vec()),
        }
    }
    if flags & 1 != 0 {
        for (i, v) in versions.iter_mut().enumerate() {
            v.entity_id = sha256_hex(&blobs[i % blobs.len()]);
        }
    }
    let holes: BTreeMap<String, HoleRange> = if flags & 2 != 0 {
        blobs
            .iter()
            .skip(1)
            .take(3)
            .map(|b| {
                let text = String::from_utf8_lossy(b).into_owned();
                let range = HoleRange {
                    od: String::new(),
                    do_: text.clone(),
                };
                (text, range)
            })
            .collect()
    } else {
        BTreeMap::new()
    };
    let include = flags & 4 != 0;

    let draft = match PackageDraft::new(&versions, content_of) {
        Ok(d) => d,
        Err(e) => {
            assert!(
                versions.iter().all(|v| to_go_json_vec(v).is_err()),
                "paket bez zapisa: {e}"
            );
            return;
        }
    };
    let records = draft.records().to_vec();
    let digest = draft.digest().to_owned();
    let listed = draft.contents().to_vec();
    let mut zip = Vec::new();
    let a = key("sjemeA");
    let content_bytes = |c: &PackageContent| {
        include
            .then(|| blobs.iter().find(|b| sha256_hex(b) == c.otisak).cloned())
            .flatten()
    };
    let written = draft
        .write(&mut zip, &issue(holes), Some(&a), content_bytes)
        .expect("paket se piše");
    assert_eq!(written.otisak, digest);
    assert_eq!(written.otisak, issue_digest(&records, &listed));

    let read = read_all(&zip).expect("napisani paket se mora pročitati");
    assert_eq!(
        read.manifest.to_json().unwrap(),
        written.to_json().unwrap(),
        "pročitani manifest nije napisani"
    );
    assert_eq!(
        read.signer.map(|k| k.to_bytes()),
        Some(a.verifying_key().to_bytes()),
        "potpis napisanog paketa ne vrijedi"
    );
    assert!(read.contents_hold, "sadržaj napisanog paketa ne valja");
    assert_eq!(lines_of(&read.records.versions), records);
    assert_eq!(digested(&read.records.contents), digested(&listed));
    let included: Vec<bool> = listed.iter().map(|c| content_bytes(c).is_some()).collect();
    let read_included: Vec<bool> = read.records.contents.iter().map(|c| c.ukljucen).collect();
    assert_eq!(read_included, included);
    assert_eq!(
        read.manifest.ukljuceno,
        included.iter().filter(|i| **i).count() as i64
    );
}

/// A package written here: the ZIP, its `zapisi.jsonl` and its content list as read.
struct Written {
    zip: Vec<u8>,
    records: Vec<u8>,
    contents: Vec<PackageContent>,
}

/// The package of the vectors, written here and signed with key A, with or without holes.
fn vector_package(holes: bool) -> &'static Written {
    static P: [OnceLock<Written>; 2] = [OnceLock::new(), OnceLock::new()];
    P[usize::from(holes)].get_or_init(|| {
        let draft = PackageDraft::new(&vector_versions(), content_of).expect("nacrt");
        let records = draft.records().to_vec();
        let holes = if holes {
            vector_manifest_holes()
        } else {
            BTreeMap::new()
        };
        let mut zip = Vec::new();
        draft
            .write(&mut zip, &issue(holes), Some(&key("sjemeA")), |c| {
                (c.otisak == sha256_hex(HELLO)).then(|| HELLO.to_vec())
            })
            .expect("paket");
        let read = read_all(&zip).expect("paket vektora se čita");
        Written {
            records,
            contents: read.records.contents,
            zip,
        }
    })
}

/// The holes of the vectors' package with holes.
fn vector_manifest_holes() -> BTreeMap<String, HoleRange> {
    let m: PackageManifest =
        go_text::from_slice(conversation("cop", "manifestRupe").as_bytes()).expect("manifest");
    m.rupe
}

/// Choice 2. The first byte: bit 0 the package with holes. Then changes, 3 bytes each:
/// the place (2 bytes, big-endian, modulo the size) and a byte to XOR there.
fn changed(data: &[u8]) {
    let Some((flags, rest)) = choice(data) else {
        return;
    };
    let package = vector_package(flags & 1 != 0);
    let mut bytes = package.zip.clone();
    for [hi, lo, x] in rest.as_chunks::<3>().0 {
        let at = usize::from(u16::from_be_bytes([*hi, *lo])) % bytes.len();
        bytes[at] ^= x;
    }
    let Some(read) = read_all(&bytes) else {
        return;
    };
    // The signature covers the digest, and the digest the versions and the content list
    // (but not each item's channel and whether its bytes are in).
    if read.signer.map(|k| k.to_bytes()) == Some(key("sjemeA").verifying_key().to_bytes()) {
        assert_eq!(
            lines_of(&read.records.versions),
            package.records,
            "promijenjeni paket s valjanim potpisom ima druge zapise"
        );
        assert_eq!(
            digested(&read.records.contents),
            digested(&package.contents)
        );
    }
}

/// Two bytes of length (big-endian), then that many bytes.
fn take_part(data: &[u8]) -> (&[u8], &[u8]) {
    if data.len() < 2 {
        return (data, &[]);
    }
    let n = usize::from(u16::from_be_bytes([data[0], data[1]])).min(data.len() - 2);
    (&data[2..2 + n], &data[2 + n..])
}

/// Whether a line is blank as the reader takes it (Go's `bytes.TrimSpace`).
fn is_blank(line: &[u8]) -> bool {
    std::str::from_utf8(line).is_ok_and(|s| s.chars().all(char::is_whitespace))
}

/// How many versions the reader would count in `zapisi.jsonl`.
fn record_lines(records: &[u8]) -> i64 {
    let mut parts: Vec<&[u8]> = records.split(|&b| b == b'\n').collect();
    if parts.last().is_some_and(|l| l.is_empty()) {
        parts.pop();
    }
    parts
        .into_iter()
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !is_blank(l))
        .count() as i64
}

/// Choice 3. The first byte: bit 0 parts deflated, bit 1 signed, bit 2 version 4 with the
/// vectors' holes, bit 3 version 5 (newer than read), bit 4 one more entry with an unknown
/// name, bit 5 counts off by one. Then `zapisi.jsonl` and `sadrzaji.json`, each with two
/// bytes of length, and the rest is the bytes of each included content item.
fn hand_made(data: &[u8]) {
    let Some((flags, rest)) = choice(data) else {
        return;
    };
    let (records, rest) = take_part(rest);
    let (list, blob) = take_part(rest);
    let parsed = go_text::from_slice::<ContentList>(list)
        .ok()
        .and_then(|l| l.0)
        .unwrap_or_default();

    let mut m = vector_manifest().clone();
    m.potpis = None;
    m.rupe = BTreeMap::new();
    m.inacica = 3;
    if flags & 4 != 0 {
        m.inacica = 4;
        m.rupe = vector_manifest_holes();
    }
    if flags & 8 != 0 {
        m.inacica = 5;
    }
    let off = i64::from(flags & 32 != 0);
    m.otisak = issue_digest(records, &parsed);
    m.zapisa = record_lines(records) + off;
    m.sadrzaja = parsed.len() as i64 - off;
    m.ukljuceno = parsed.iter().filter(|c| c.ukljucen).count() as i64;
    if flags & 2 != 0 {
        let a = key("sjemeA");
        m.potpis = Some(PackageSignature {
            kljuc: syncnet_fuzz::b64(&a),
            potpis: STANDARD.encode(a.sign(&m.signed_text(scope_text())).to_bytes()),
        });
    }
    let Ok(manifest) = m.to_json() else {
        return;
    };

    let method = if flags & 1 != 0 {
        CompressionMethod::Deflated
    } else {
        CompressionMethod::Stored
    };
    let options = SimpleFileOptions::default().compression_method(method);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut add = |name: &str, bytes: &[u8]| {
        // A name that comes twice (two items with one digest) is not written again.
        if zip.start_file(name, options).is_ok() {
            zip.write_all(bytes).expect("zip");
        }
    };
    add(MANIFEST_ENTRY, &manifest);
    add(RECORDS_ENTRY, records);
    add(CONTENT_LIST_ENTRY, list);
    for c in parsed.iter().filter(|c| c.ukljucen) {
        add(&format!("{CONTENT_PREFIX}{}", c.otisak), blob);
    }
    if flags & 16 != 0 {
        add("drugo.txt", blob);
    }
    let zip = zip.finish().expect("zip").into_inner();

    let Some(read) = read_all(&zip) else {
        return;
    };
    // The list read item by item is the list read whole.
    assert_eq!(
        read.records.contents, parsed,
        "popis po stavkama nije popis u cjelini"
    );
    assert_eq!(off, 0);
    assert!(m.inacica <= 4);
    if flags & 2 != 0 {
        assert!(read.signer.is_some(), "potpis napravljen ovdje ne vrijedi");
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Some((c, rest)) = choice(data) else {
        return;
    };
    match c % 4 {
        0 => {
            read_all(rest);
        }
        1 => round_trip(rest),
        2 => changed(rest),
        _ => hand_made(rest),
    }
});
