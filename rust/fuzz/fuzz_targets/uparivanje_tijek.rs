//! Pairing after TLS (`pairing`): hello, the SAS steps and the confirmation, in frames or
//! in lines, as the caller or the listener. The stream gives the fuzzer's bytes; the entry
//! `fuzz_pairing_after_tls` is there only with the `fuzzing` feature and runs the same
//! steps as `dial_pairing_on` and `accept_pairing_on`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use syncnet::pairing::{PairIdentity, SAS_VERSION, fuzz_pairing_after_tls};
use syncnet_fuzz::{Stream, block_on, choice, key, protocol};

fuzz_target!(|data: &[u8]| {
    let Some((flags, rest)) = choice(data) else {
        return;
    };
    let is_caller = flags & 1 != 0;
    let line_json = flags & 2 != 0;
    let approve = flags & 4 != 0;
    let identity = PairIdentity {
        protocol: protocol().to_owned(),
        device_id: "uredaj-a".to_owned(),
        name: "Bilješke A".to_owned(),
        version: "1.0.0".to_owned(),
        meta: BTreeMap::new(),
    };
    let ours = key("sjemeA").verifying_key().to_bytes();
    let theirs = key("sjemeB").verifying_key().to_bytes();

    block_on(async {
        let Ok(pending) = fuzz_pairing_after_tls(
            Stream::new(rest),
            ours,
            theirs,
            &identity,
            is_caller,
            line_json,
        )
        .await
        else {
            return;
        };
        assert_eq!(pending.peer_hello().protocol, identity.protocol);
        assert!(pending.peer_hello().sas >= SAS_VERSION);
        assert_eq!(pending.is_caller(), is_caller);
        assert_eq!(pending.peer_key(), &theirs);
        let sas = pending.sas().to_owned();
        assert!(
            sas.len() == 6 && sas.bytes().all(|b| b.is_ascii_digit()),
            "{sas}"
        );
        let payload = serde_json::json!({ "primjer": 1 });
        if let Ok(done) = pending.finish(approve, Some(&payload)).await {
            if done.approved {
                assert!(approve);
            } else {
                assert!(done.payload.is_none());
            }
        }
    });
});
