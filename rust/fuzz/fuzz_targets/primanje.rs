//! Admission at a distance (`admission`): a request file and a confirmation file from
//! another computer. The first byte chooses:
//!
//! - 0: a request as it came (`Request::read`): what reads is written again the same and
//!   reads again; a rule that refuses the node name refuses it only after the form;
//! - 1: a confirmation as it came, answering the vectors' request, with the vectors' proof
//!   key (`Confirmation::fuzz_read_with_key`, as `Confirmation::read` without scrypt):
//!   what reads is sealed again, reads again and checks the same (`check_for`);
//! - 2: a request from the input sealed here with the vectors' keys: it must read, and
//!   its proof must hold; a confirmation for it issued here must read and check;
//! - 3: an admission code as a person types it (`normalize_code`).
//!
//! The proof key of the vectors is given as bytes: scrypt takes tenths of a second.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use syncnet::admission::{
    AdmissionError, AdmissionLabels, CODE_ALPHABET, CODE_LEN, Confirmation, ProofKey, Request,
    normalize_code,
};
use syncnet::trust::{NetworkKey, Validity};
use syncnet::wire::go_text;
use syncnet_fuzz::{b64, choice, conversation, key, time};

/// The labels of the vectors' application.
fn labels() -> &'static AdmissionLabels {
    static L: OnceLock<AdmissionLabels> = OnceLock::new();
    L.get_or_init(|| {
        let label = |name: &str| {
            let v: serde_json::Value =
                serde_json::from_str(conversation("primanje", name)).expect(name);
            v["v"].as_str().expect("v").to_owned()
        };
        AdmissionLabels {
            request: label("zahtjev"),
            confirmation: label("potvrda"),
            // Only scrypt uses it, and the key is given here.
            admission: String::new(),
        }
    })
}

/// The proof key of the vectors (from their code and salt).
fn proof_key() -> ProofKey {
    let bytes: [u8; 32] = hex::decode(conversation("primanje", "kljucDokaza"))
        .expect("hex")
        .try_into()
        .expect("32 B");
    ProofKey::fuzz_from_bytes(bytes)
}

/// The vectors' request file, which the new computer keeps until the confirmation comes.
fn pending() -> &'static [u8] {
    conversation("primanje", "zahtjev").as_bytes()
}

fn read_request(raw: &[u8]) {
    let labels = labels();
    let read = Request::read(raw, labels, |_| Ok(()));
    let refused = Request::read(raw, labels, |_| Err("ne".into()));
    match &refused {
        Err(AdmissionError::NodeName(_)) => assert!(!matches!(
            read,
            Err(AdmissionError::NotARequest | AdmissionError::RequestTooLarge)
        )),
        _ => {
            assert_eq!(read, refused);
            assert!(matches!(
                read,
                Err(AdmissionError::NotARequest | AdmissionError::RequestTooLarge)
            ));
        }
    }
    let Ok(request) = read else {
        return;
    };
    let Ok(file) = request.to_file() else {
        // Go cannot write its time either, and then signs and checks no bytes.
        assert!(request.signed_bytes().is_empty());
        return;
    };
    let again = Request::read(&file, labels, |_| Ok(())).unwrap_or_else(|e| {
        panic!(
            "napisani zahtjev se ne čita: {e}\n{}",
            String::from_utf8_lossy(&file)
        )
    });
    assert_eq!(
        again.to_file().unwrap(),
        file,
        "zahtjev napisan dvaput nije isti"
    );
    assert_eq!(again.signed_bytes(), request.signed_bytes());
    let key = proof_key();
    assert_eq!(
        key.proof_matches(&labels.request, &again.signed_bytes(), &again.proof),
        key.proof_matches(&labels.request, &request.signed_bytes(), &request.proof)
    );
}

/// The node and key of the vectors' request.
fn pending_node() -> String {
    let r: Request = go_text::from_slice(pending()).expect("zahtjev vektora");
    r.node_id
}

fn read_confirmation(raw: &[u8], pending: &[u8], node: &str) {
    let labels = labels();
    let key = proof_key();
    let Ok(confirmation) = Confirmation::fuzz_read_with_key(raw, labels, pending, &key) else {
        return;
    };
    let b = key_b();
    let checked = confirmation.check_for(node, &b, time());
    let Ok(file) = confirmation.to_file(&key) else {
        return;
    };
    let again =
        Confirmation::fuzz_read_with_key(&file, labels, pending, &key).unwrap_or_else(|e| {
            panic!(
                "napisana potvrda se ne čita: {e}\n{}",
                String::from_utf8_lossy(&file)
            )
        });
    assert_eq!(
        again.to_file(&key).unwrap(),
        file,
        "potvrda napisana dvaput nije ista"
    );
    assert_eq!(
        again.check_for(node, &b, time()).map(|k| k.to_bytes()),
        checked.map(|k| k.to_bytes())
    );
}

fn key_b() -> ed25519_dalek::VerifyingKey {
    key("sjemeB").verifying_key()
}

fn seal_request(raw: &[u8]) {
    let labels = labels();
    let Ok(mut request) = go_text::from_slice::<Request>(raw) else {
        return;
    };
    let b = key("sjemeB");
    request.version = labels.request.clone();
    request.public_key = b64(&b);
    let vector: Request = go_text::from_slice(pending()).expect("zahtjev vektora");
    request.salt = vector.salt;
    let proof = proof_key();
    let Ok(file) = request.seal(&proof, &b) else {
        return;
    };
    let read = Request::read(&file, labels, |_| Ok(())).unwrap_or_else(|e| {
        panic!(
            "zapečaćeni zahtjev se ne čita: {e}\n{}",
            String::from_utf8_lossy(&file)
        )
    });
    assert_eq!(read.to_file().unwrap(), file);
    assert!(proof.proof_matches(&labels.request, &read.signed_bytes(), &read.proof));

    // The admitter's answer.
    let network = NetworkKey::from_signing_key("mreza", key("sjemeMreze"));
    let Ok(membership) = network.admit_member(
        &read.node_id,
        &b.verifying_key(),
        "primatelj",
        Validity {
            issued_at: time(),
            valid_for_secs: 3600,
        },
    ) else {
        return;
    };
    let confirmation =
        Confirmation::answering(labels, &read, &network, membership, "primatelj", time());
    let answer = confirmation.to_file(&proof).expect("potvrda se piše");
    let taken = Confirmation::fuzz_read_with_key(&answer, labels, &file, &proof)
        .expect("potvrda izdana ovdje se mora pročitati");
    assert_eq!(
        taken
            .check_for(&read.node_id, &b.verifying_key(), time())
            .expect("potvrda izdana ovdje mora vrijediti")
            .to_bytes(),
        network.public.to_bytes()
    );
    read_confirmation(&answer, &file, &read.node_id);
}

fn code(raw: &[u8]) {
    let text = String::from_utf8_lossy(raw);
    match normalize_code(&text) {
        Ok(code) => {
            assert_eq!(code.chars().count(), CODE_LEN);
            assert!(code.chars().all(|c| CODE_ALPHABET.contains(c)));
            assert_eq!(normalize_code(&code), Ok(code.clone()));
            assert_eq!(normalize_code(&code.to_lowercase()), Ok(code.clone()));
            let (a, b) = code.split_at(CODE_LEN / 2);
            assert_eq!(normalize_code(&format!(" {a}-{b} ")), Ok(code.clone()));
        }
        Err(e) => assert!(matches!(
            e,
            AdmissionError::CodeCharacter | AdmissionError::CodeLength
        )),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    match c % 4 {
        0 => read_request(rest),
        1 => read_confirmation(rest, pending(), &pending_node()),
        2 => seal_request(rest),
        _ => code(rest),
    }
});
