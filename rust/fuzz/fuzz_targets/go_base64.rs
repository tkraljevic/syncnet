//! Base64 read as Go's `base64.StdEncoding.DecodeString` reads it (`wire::go_base64`).
#![no_main]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use syncnet::wire::go_base64::decode_std;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let got = decode_std(&text);
    let stripped: String = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    // `\r` and `\n` count for nothing.
    assert_eq!(got.as_ref().ok(), decode_std(&stripped).as_ref().ok());
    if let Ok(bytes) = got {
        // Only the bits left over in the last character may differ from the canonical text.
        let canonical = STANDARD.encode(&bytes);
        assert_eq!(canonical.len(), stripped.len());
        assert_eq!(decode_std(&canonical).as_ref(), Ok(&bytes));
        let n = canonical.trim_end_matches('=').len();
        if n > 0 {
            assert_eq!(canonical[..n - 1], stripped[..n - 1]);
            assert_eq!(canonical[n..], stripped[n..]);
        }
    } else if let Ok(strict) = STANDARD.decode(stripped.as_bytes()) {
        panic!("strogi čitač čita {strict:?}, a Go ne");
    }
});
