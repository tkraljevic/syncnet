//! The messages of pairing (`pairing`): `PairHello`, `SasWireMessage` and `PairConfirm`
//! read as the wire reads them, and written, read and written again the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::pairing::{PairConfirm, PairHello, SAS_NONCE_LEN, SasWireMessage, verify_sas_commit};
use syncnet_fuzz::{choice, protocol, read_and_check};

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    match c % 3 {
        0 => drop(read_and_check::<PairHello>(bytes)),
        1 => {
            if let Some(SasWireMessage {
                obveza: Some(commit),
                broj: Some(nonce),
            }) = read_and_check::<SasWireMessage>(bytes)
            {
                let ok = verify_sas_commit(protocol(), &nonce, &commit);
                if ok {
                    assert_eq!(nonce.len(), SAS_NONCE_LEN);
                }
            }
        }
        _ => drop(read_and_check::<PairConfirm>(bytes)),
    }
});
