//! The answer of a STUN server (`transport::stun`): `parse_binding_response`, `is_stun`,
//! `transaction_id`. The transaction expected is the one in the packet, so the attributes
//! are read.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::transport::stun::{
    STUN_HEADER_LEN, StunError, build_binding_response, is_stun, parse_binding_response,
    transaction_id,
};

fuzz_target!(|data: &[u8]| {
    assert_eq!(is_stun(data), transaction_id(data).is_some());
    let mut tx = [0u8; 12];
    if data.len() >= STUN_HEADER_LEN {
        tx.copy_from_slice(&data[8..20]);
    }
    let got = parse_binding_response(data, &tx);

    // Another transaction never reads.
    let mut other = tx;
    other[0] ^= 1;
    assert_eq!(
        parse_binding_response(data, &other),
        Err(StunError::NotStunResponse)
    );

    let Ok(addr) = got else {
        return;
    };
    assert!(is_stun(data));
    assert_eq!(transaction_id(data), Some(tx));
    // The address read is the address a server would write.
    for xor in [true, false] {
        let answer = build_binding_response(&tx, addr, xor);
        assert!(is_stun(&answer));
        assert_eq!(parse_binding_response(&answer, &tx), Ok(addr));
    }
});
