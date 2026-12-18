//! A message of the signal (`wire::signal`): `SignedSignalMessage` and its body read as the
//! wire reads them, and `verify_signed_signal`. Besides bytes from the wire as they come
//! (choice 0, the next byte the kind of the outer message), the body may be signed here with a key of the vectors, so that the checks
//! after the signature are reached: the body read and written again (choice 1) or the bytes
//! as they came (choice 2).
#![no_main]

use ed25519_dalek::Signer;
use libfuzzer_sys::fuzz_target;
use syncnet::wire::go_text;
use syncnet::wire::signal::{
    ReplayCache, SIGNAL_KIND_ODZIV, SIGNAL_KIND_POZIV, SIGNAL_KIND_SINKRO, SignalBody, SignalError,
    SignedSignalMessage, signal_signing_prefix, verify_signed_signal,
};
use syncnet_fuzz::{b64, choice, key, protocol, read_and_check, time};

const KINDS: [&str; 4] = [
    SIGNAL_KIND_POZIV,
    SIGNAL_KIND_ODZIV,
    SIGNAL_KIND_SINKRO,
    "puls",
];

/// Checks the message twice with one replay cache: the second time it is a replay.
fn verify(msg: &SignedSignalMessage, now: i64) {
    let me = key("sjemeB").verifying_key();
    let rendezvous = key("sjemeMreze").verifying_key();
    let mut cache = ReplayCache::default();
    let first = verify_signed_signal(
        protocol(),
        msg,
        &me,
        &rendezvous,
        now,
        &mut cache,
        |_, _| true,
    );
    let Ok(body) = first else {
        assert!(cache.is_empty());
        return;
    };
    assert_eq!(Ok(&body), msg.parse_unverified_header().as_ref());
    assert!(KINDS[..3].contains(&msg.kind.as_str()));
    assert_eq!(cache.len(), 1);
    let again = verify_signed_signal(
        protocol(),
        msg,
        &me,
        &rendezvous,
        now,
        &mut cache,
        |_, _| true,
    );
    assert_eq!(again, Err(SignalError::Replayed));
    // A sender that is not trusted is turned away.
    let mut fresh = ReplayCache::default();
    let untrusted = verify_signed_signal(
        protocol(),
        msg,
        &me,
        &rendezvous,
        now,
        &mut fresh,
        |_, _| false,
    );
    assert_eq!(untrusted, Err(SignalError::UnknownSender));
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    match c % 3 {
        0 => {
            // The kind comes from the outer message, not from the signed one.
            let Some((k, rest)) = choice(rest) else {
                return;
            };
            let Some(mut msg) = read_and_check::<SignedSignalMessage>(rest) else {
                return;
            };
            msg.kind = KINDS[usize::from(k) % KINDS.len()].to_owned();
            if let Ok(body) = msg.parse_unverified_header() {
                syncnet_fuzz::written_reads_the_same(&body);
            }
            verify(&msg, time());
        }
        _ => {
            let Some((k, body_bytes)) = choice(rest) else {
                return;
            };
            let kind = KINDS[usize::from(k) % KINDS.len()];
            let a = key("sjemeA");
            let msg = if c % 3 == 1 {
                let Some(mut body) = read_and_check::<SignalBody>(body_bytes) else {
                    return;
                };
                body.za = b64(&key("sjemeB"));
                body.sastajaliste = b64(&key("sjemeMreze"));
                SignedSignalMessage::sign(&a, protocol(), kind, body)
            } else {
                let mut signed = signal_signing_prefix(protocol(), kind);
                signed.extend_from_slice(body_bytes);
                SignedSignalMessage {
                    kind: kind.to_owned(),
                    tijelo: body_bytes.to_vec(),
                    potpis: a.sign(&signed).to_bytes().to_vec(),
                }
            };
            let now = go_text::from_slice::<SignalBody>(&msg.tijelo).map_or(time(), |b| b.izdano);
            verify(&msg, now);
            syncnet_fuzz::written_reads_the_same(&msg);
        }
    }
});
