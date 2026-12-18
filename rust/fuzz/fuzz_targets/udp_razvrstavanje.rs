//! How the shared UDP socket sorts what comes in (`transport::udp_mux`, `poll_recv`): first
//! hole punching (`is_punch_packet`, `punch_session_id`), then STUN (`is_stun`,
//! `transaction_id`), then QUIC by its first byte, the rest dropped. The order is the
//! socket's; the checks it uses are public, so the target follows it with them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::transport::punch::{is_punch_packet, punch_session_id};
use syncnet::transport::stun::{is_stun, transaction_id};

fuzz_target!(|pkt: &[u8]| {
    let punch = is_punch_packet(pkt);
    let stun = is_stun(pkt);
    assert_eq!(punch, punch_session_id(pkt).is_some());
    assert_eq!(stun, transaction_id(pkt).is_some());
    if punch {
        assert_eq!(punch_session_id(pkt).unwrap()[..], pkt[4..20]);
    }
    if stun {
        assert_eq!(transaction_id(pkt).unwrap()[..], pkt[8..20]);
    }
    // A punch or STUN packet never looks like QUIC, so the order does not decide it.
    if punch || stun {
        assert_eq!(pkt[0] & 0xC0, 0);
    }
});
