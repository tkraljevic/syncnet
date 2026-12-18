//! The author's signature over a version (`wire::version_signature`): a version read as
//! the wire reads it (`VersionV1`) and checked (`verify_version_v1`), as it came (choice
//! 0) or signed here with a key of the vectors (choice 1); and the digest of a payload
//! (`payload_digest`, choice 2). A version written and read again, as a peer forwards it,
//! checks out the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::conversation_v1::VersionV1;
use syncnet::wire::go_json::go_raw_json_vec;
use syncnet::wire::go_time;
use syncnet::wire::version_signature::{
    VersionData, payload_digest, sign_version, verify_version_v1,
};
use syncnet_fuzz::{choice, key, protocol, read_and_check, written_reads_the_same};

fn same_after_forwarding(v: &VersionV1) {
    let verdict = verify_version_v1(protocol(), v);
    if let Some(again) = written_reads_the_same(v) {
        assert_eq!(verify_version_v1(protocol(), &again), verdict);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    match c % 3 {
        0 => {
            if let Some(v) = read_and_check::<VersionV1>(bytes) {
                same_after_forwarding(&v);
            }
        }
        1 => {
            let Some(mut v) = read_and_check::<VersionV1>(bytes) else {
                return;
            };
            let Some(t) = go_time::parse(v.created_at.as_bytes()) else {
                return;
            };
            let channel = v.channel.clone().unwrap_or_default();
            let d = VersionData {
                version_id: &v.version_id,
                entity: &v.entity,
                entity_id: &v.entity_id,
                node_id: &v.node_id,
                supersedes: &v.supersedes,
                archived: v.archived,
                channel: &channel,
                schema_version: v.schema_version,
                created_at_unix: t.unix,
                payload: v.payload.as_bytes(),
            };
            let Ok((sig, author)) = sign_version(&key("sjemeA"), protocol(), &d) else {
                assert!(go_raw_json_vec(v.payload.as_bytes()).is_none());
                return;
            };
            v.potpis = sig;
            v.kljuc_autora = author;
            assert_eq!(verify_version_v1(protocol(), &v), Ok(()));
            same_after_forwarding(&v);
        }
        _ => {
            if let Ok(d) = payload_digest(bytes) {
                let w = go_raw_json_vec(bytes).expect("sadržaj se piše");
                assert_eq!(payload_digest(&w).as_ref(), Ok(&d));
                assert_eq!(d.len(), 64);
            }
        }
    }
});
