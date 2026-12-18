//! Go's JSON on the wire (`wire::go_json`, `wire::go_text`, `wire::go_raw`): a raw value
//! as Go writes it (`go_raw_json_vec`), text read as Go reads it (`go_text::utf8`,
//! `go_text::depth`) and a raw value read from bytes (`go_text::from_slice::<RawJson>`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::borrow::Cow;
use syncnet::wire::go_json::{go_raw_json_vec, to_go_json_vec};
use syncnet::wire::go_raw::RawJson;
use syncnet::wire::go_text::{self, MAX_DEPTH};

fuzz_target!(|data: &[u8]| {
    // Written as Go writes it, it stays so.
    if let Some(w) = go_raw_json_vec(data) {
        assert_eq!(
            go_raw_json_vec(&w).as_deref(),
            Some(&w[..]),
            "pisanje nije stalno"
        );
        assert!(w.len() <= data.len() * 6);
        assert!(go_text::depth(&String::from_utf8_lossy(&w)) <= MAX_DEPTH);
    }

    // Text: UTF-8 stays as it is, and each other byte becomes one U+FFFD.
    let text = go_text::utf8(data);
    match std::str::from_utf8(data) {
        Ok(s) => assert!(matches!(text, Cow::Borrowed(t) if t == s)),
        Err(_) => assert!(text.contains('\u{FFFD}')),
    }

    // A raw value read is the bytes as they came, and writes as Go writes those bytes.
    if let Ok(raw) = go_text::from_slice::<RawJson>(data) {
        let trimmed = data.trim_ascii();
        assert_eq!(raw.as_bytes(), trimmed);
        let written = go_raw_json_vec(raw.as_bytes());
        assert!(written.is_some(), "pročitani sirovi JSON Go ne bi napisao");
        assert_eq!(to_go_json_vec(&raw).ok(), written);
        assert_eq!(raw.is_null(), trimmed == b"null");
    }
});
