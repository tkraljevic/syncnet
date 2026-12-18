//! The certificate of the other side (`identity::verify_peer_cert_der`), which the TLS
//! check of every connection calls, and a public key from the wire
//! (`identity::parse_public_key_bytes`, `parse_public_key`). A certificate comes from the
//! fuzzer whole (choice 0), or is a good one made here with a few bytes changed (choice 1),
//! so that the reading gets past the DER.
#![no_main]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use syncnet::identity::{
    IdentityError, MAX_CREDENTIAL_BYTES, build_self_signed_cert_der, parse_public_key,
    parse_public_key_bytes, verify_peer_cert_der,
};
use syncnet_fuzz::{choice, key, protocol, vectors};

fn credentials() -> &'static [u8] {
    vectors()["vjerodajnice"]
        .as_str()
        .expect("vjerodajnice")
        .as_bytes()
}

fn good_cert() -> &'static [u8] {
    static C: OnceLock<Vec<u8>> = OnceLock::new();
    C.get_or_init(|| {
        build_self_signed_cert_der(&key("sjemeA"), protocol(), Some(credentials()))
            .expect("certifikat")
    })
}

fn check(der: &[u8]) {
    let Ok(v) = verify_peer_cert_der(der, protocol()) else {
        return;
    };
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&v.public_key).is_ok());
    if let Some(c) = &v.credentials {
        assert!(c.len() <= MAX_CREDENTIAL_BYTES);
    }
    // The same certificate under another protocol name is someone else's.
    assert!(matches!(
        verify_peer_cert_der(der, "drugi-protokol"),
        Err(IdentityError::WrongProtocol { .. })
    ));
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    match c % 3 {
        0 => check(rest),
        1 => {
            let mut der = good_cert().to_vec();
            if rest.is_empty() {
                let v = verify_peer_cert_der(&der, protocol()).expect("dobar certifikat");
                assert_eq!(v.public_key, key("sjemeA").verifying_key().to_bytes());
                assert_eq!(v.credentials.as_deref(), Some(credentials()));
            }
            for &[hi, lo, byte] in rest.as_chunks::<3>().0 {
                let at = usize::from(u16::from_be_bytes([hi, lo])) % der.len();
                der[at] = byte;
            }
            if rest.len() % 3 == 1 {
                der.truncate(der.len() - usize::from(rest[rest.len() - 1]).min(der.len()));
            }
            check(&der);
        }
        _ => {
            let text = String::from_utf8_lossy(rest);
            if let Ok(bytes) = parse_public_key_bytes(&text) {
                // The canonical text of the key reads to the same bytes.
                assert_eq!(parse_public_key_bytes(&STANDARD.encode(bytes)), Ok(bytes));
                assert_eq!(
                    parse_public_key(&text).is_ok(),
                    ed25519_dalek::VerifyingKey::from_bytes(&bytes).is_ok()
                );
            } else {
                assert!(parse_public_key(&text).is_err());
            }
        }
    }
});
