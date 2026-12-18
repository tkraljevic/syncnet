//! A conversation of version 2 (`wire::conversation`): an envelope in a frame
//! (`receive_envelope_up_to`, `expect_envelope`) and its payload by kind.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::time::Duration;
use syncnet::wire::conversation::{
    ContentMessage, ConversationEnvelope, ConversationError, ConversationHello, DoneMessage,
    KIND_CONTENT, KIND_DONE, KIND_HELLO, KIND_PAGE, KIND_REFUSED, KIND_REQUEST, KIND_WANTS,
    MAX_CAPABILITIES_COUNT, MAX_ENVELOPE_BYTES, MAX_PROGRAM_BYTES, MAX_REASON_BYTES,
    MAX_SCHEMA_KINDS_COUNT, WantsMessage, expect_envelope, max_frame_bytes_for_kind,
    receive_envelope_up_to, truncate_utf8,
};
use syncnet_fuzz::{Stream, block_on, choice};

const KINDS: [&str; 7] = [
    KIND_HELLO,
    KIND_REQUEST,
    KIND_PAGE,
    KIND_WANTS,
    KIND_CONTENT,
    KIND_DONE,
    KIND_REFUSED,
];
const STEP: Duration = Duration::from_secs(5);

fn hello(env: &ConversationEnvelope) {
    let Ok(h) = env.decode_payload::<ConversationHello>() else {
        return;
    };
    let s = h.clone().sanitize_received();
    assert!(s.program.len() <= MAX_PROGRAM_BYTES && h.program.starts_with(&s.program));
    assert!(s.gradnja.len() <= MAX_PROGRAM_BYTES && h.gradnja.starts_with(&s.gradnja));
    assert!(s.mogucnosti.len() <= MAX_CAPABILITIES_COUNT);
    for (cap, orig) in s.mogucnosti.iter().zip(&h.mogucnosti) {
        assert!(cap.len() <= 64 && orig.starts_with(cap.as_str()));
    }
    assert!(s.vrste.len() <= MAX_SCHEMA_KINDS_COUNT);
    assert!(s.vrste.iter().all(|(k, v)| h.vrste.get(k) == Some(v)));
    assert_eq!(s.protocol, h.protocol);
}

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    let kind = KINDS[usize::from(c) % KINDS.len()];
    let max = max_frame_bytes_for_kind(kind);

    let got = block_on(receive_envelope_up_to(
        &mut Stream::new(bytes),
        kind,
        max,
        STEP,
    ));
    let expected = block_on(expect_envelope::<_, serde_json::Value>(
        &mut Stream::new(bytes),
        kind,
        STEP,
    ));

    let env = match got {
        Ok(env) => env,
        Err(ConversationError::RefusedByPeer { reason, .. }) => {
            assert!(reason.len() <= MAX_REASON_BYTES);
            assert!(matches!(
                expected,
                Err(ConversationError::RefusedByPeer { .. })
            ));
            return;
        }
        Err(ConversationError::MessageTooLarge { len, max: m, .. }) => {
            assert!(len > m && m <= max.min(MAX_ENVELOPE_BYTES));
            assert!(expected.is_err());
            return;
        }
        Err(_) => {
            assert!(expected.is_err());
            return;
        }
    };
    assert_ne!(env.kind, KIND_REFUSED);
    assert_eq!(
        expected.is_ok(),
        env.kind == kind && env.decode_payload::<serde_json::Value>().is_ok()
    );

    // The envelope written and read again keeps what the conversation looks at.
    let w = serde_json::to_vec(&env).expect("omotnica se piše");
    let again: ConversationEnvelope =
        serde_json::from_slice(&w).expect("napisana omotnica se čita");
    assert_eq!(
        (&again.kind, &again.reason, again.kod, &again.device_id),
        (&env.kind, &env.reason, env.kod, &env.device_id)
    );
    let short = truncate_utf8(&env.reason, MAX_REASON_BYTES);
    assert!(short.len() <= MAX_REASON_BYTES && env.reason.starts_with(short));

    match env.kind.as_str() {
        KIND_HELLO => hello(&env),
        KIND_WANTS => drop(env.decode_payload::<WantsMessage>()),
        KIND_CONTENT => drop(env.decode_payload::<ContentMessage>()),
        KIND_DONE => drop(env.decode_payload::<DoneMessage>()),
        _ => {}
    }
});
