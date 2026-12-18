//! Records of trust read from JSON (`trust`): `Membership` (with the admitter's `Ovlast`),
//! `Ovlast`, `Revocation` as the wire reads them, and the older `SignedVersionEnvelope`;
//! each checked under the network key of the vectors. A record written and read again is
//! the same record, signs the same bytes and checks out the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::identity::parse_public_key;
use syncnet::trust::{
    Membership, Ovlast, Revocation, SignedVersionEnvelope, verify_admitter_chain,
};
use syncnet::wire::go_text;
use syncnet_fuzz::{b64, choice, key, protocol, time, written_reads_the_same};

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    let network = key("sjemeMreze").verifying_key();
    let now = time();
    match c % 4 {
        0 => {
            let Ok(m) = go_text::from_slice::<Membership>(bytes) else {
                return;
            };
            let device =
                parse_public_key(&m.device_key).unwrap_or_else(|_| key("sjemeB").verifying_key());
            let verdict = m.verify(&network, &device, now);
            if let Some(again) = written_reads_the_same(&m) {
                assert_eq!(again, m);
                assert_eq!(again.signed_bytes(), m.signed_bytes());
                assert_eq!(again.verify(&network, &device, now), verdict);
            }
            let chain = verify_admitter_chain(
                &network,
                m.admitter.as_ref(),
                &m.issued_by,
                m.issued_at,
                m.expires_at,
                now,
            );
            if verdict.is_ok() && m.issued_at_nanos == 0 {
                assert!(chain.is_ok(), "{chain:?}");
            }
        }
        1 => {
            let Ok(o) = go_text::from_slice::<Ovlast>(bytes) else {
                return;
            };
            let verdict = o.verify(&network, now);
            if let Some(again) = written_reads_the_same(&o) {
                assert_eq!(again, o);
                assert_eq!(again.signed_bytes(), o.signed_bytes());
                assert_eq!(again.verify(&network, now), verdict);
            }
        }
        2 => {
            let Ok(r) = go_text::from_slice::<Revocation>(bytes) else {
                return;
            };
            let verdict = r.verify_self();
            if verdict.is_ok() {
                assert_eq!(r.compute_id().as_ref(), Ok(&r.id));
            }
            let subject = b64(&key("sjemeB"));
            let revokes = r.revokes(&subject, now);
            if let Some(again) = written_reads_the_same(&r) {
                assert_eq!(again, r);
                assert_eq!(again.signed_bytes(), r.signed_bytes());
                assert_eq!(again.verify_self(), verdict);
                assert_eq!(again.revokes(&subject, now), revokes);
            }
        }
        _ => {
            let Ok(v) = serde_json::from_slice::<SignedVersionEnvelope>(bytes) else {
                return;
            };
            let verdict = v.verify_signature(protocol());
            let w = serde_json::to_vec(&v).expect("omotnica verzije se piše");
            let again: SignedVersionEnvelope =
                serde_json::from_slice(&w).expect("napisana omotnica verzije se čita");
            assert_eq!(again, v);
            assert_eq!(again.verify_signature(protocol()), verdict);
        }
    }
});
