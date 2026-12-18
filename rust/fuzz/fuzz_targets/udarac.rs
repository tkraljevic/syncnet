//! A packet of hole punching (`transport::punch`): `verify_packet`, `is_punch_packet`,
//! `punch_session_id`, the replay window `PunchWindow::accept` and the keys from the
//! session the signal carried (`PunchKeys::derive`). The keys of both sides are those of
//! the vectors, so their packets (seeds) verify.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use syncnet::transport::punch::{
    KIND_PUNCH, KIND_REPLY, PUNCH_PACKET_LEN, PunchKeys, PunchWindow, is_punch_packet,
    punch_session_id,
};
use syncnet_fuzz::{choice, input, input_hex, key, protocol};

fn keys() -> &'static (PunchKeys, PunchKeys) {
    static K: OnceLock<(PunchKeys, PunchKeys)> = OnceLock::new();
    K.get_or_init(|| {
        let a = key("sjemeA").verifying_key().to_bytes();
        let b = key("sjemeB").verifying_key().to_bytes();
        let (call, answer) = (input_hex("tajnaPoziva"), input_hex("tajnaOdziva"));
        let derive = |me: &[u8; 32], peer: &[u8; 32]| {
            PunchKeys::derive(protocol(), input("sesija"), &call, &answer, me, peer)
                .expect("ključevi iz vektora")
        };
        (derive(&a, &b), derive(&b, &a))
    })
}

fn u64_at(b: &[u8]) -> u64 {
    let mut n = [0u8; 8];
    let len = b.len().min(8);
    n[..len].copy_from_slice(&b[..len]);
    u64::from_be_bytes(n)
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    let (a, b) = keys();
    match c % 4 {
        // A packet from the wire: what one side takes, the other side built.
        0 => {
            assert_eq!(is_punch_packet(rest), punch_session_id(rest).is_some());
            for (me, peer) in [(a, b), (b, a)] {
                if let Ok((kind, counter)) = me.verify_packet(rest) {
                    assert!(is_punch_packet(rest));
                    assert_eq!(punch_session_id(rest), Some(me.session));
                    assert_eq!(peer.build_packet(kind, counter)[..], rest[..]);
                }
            }
        }
        // A packet built by the other side holds only whole: any one byte changed fails.
        1 => {
            let Some((&kind, rest)) = rest.split_first() else {
                return;
            };
            let counter = u64_at(rest);
            let packet = b.build_packet(kind, counter);
            let ok = a.verify_packet(&packet);
            if kind == KIND_PUNCH || kind == KIND_REPLY {
                assert_eq!(ok, Ok((kind, counter)));
            } else {
                assert!(ok.is_err());
            }
            // Its own packet coming back is refused.
            assert!(b.verify_packet(&packet).is_err());
            if rest.len() >= 10 && rest[9] != 0 {
                let mut changed = packet;
                changed[usize::from(rest[8]) % PUNCH_PACKET_LEN] ^= rest[9];
                assert!(a.verify_packet(&changed).is_err());
            }
        }
        // The replay window: a counter is taken once, never 0, and a new highest always.
        2 => {
            let mut window = PunchWindow::default();
            let mut taken = BTreeSet::new();
            let mut highest = 0u64;
            for chunk in rest.chunks(3) {
                let n = match chunk {
                    [0xFF, x, y] => u64::from(*x) << 56 | u64::from(*y),
                    _ => u64_at(chunk) >> (64 - 8 * chunk.len() as u32),
                };
                let ok = window.accept(n);
                if ok {
                    assert_ne!(n, 0);
                    assert!(taken.insert(n), "brojač {n} primljen dvaput");
                }
                if n > highest {
                    assert!(ok, "novi najveći brojač {n} odbijen");
                    highest = n;
                }
            }
        }
        // Keys from what the signal carried.
        _ => {
            let Some((&split, rest)) = rest.split_first() else {
                return;
            };
            let (session, secrets) = rest.split_at(usize::from(split).min(rest.len()));
            let (call, answer) = secrets.split_at(secrets.len() / 2);
            let session = String::from_utf8_lossy(session);
            let me = key("sjemeA").verifying_key().to_bytes();
            let peer = key("sjemeB").verifying_key().to_bytes();
            if let Ok(k) = PunchKeys::derive(protocol(), &session, call, answer, &me, &peer) {
                assert_eq!(
                    hex::decode(session.as_bytes()).ok(),
                    Some(k.session.to_vec())
                );
                assert_ne!(k.send_key, k.recv_key);
            }
        }
    }
});
