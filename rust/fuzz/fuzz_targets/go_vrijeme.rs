//! A time as Go reads it (`wire::go_time`: `parse`, `from_json`, `to_go_text`) and the
//! seconds of a record's time (`trust::rfc3339_unix::parse_utc`). A time written as Go
//! writes it reads to the same instant, and writing it again changes nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::trust::rfc3339_unix::{format_utc_nanos, parse_utc};
use syncnet::wire::go_time;

fuzz_target!(|data: &[u8]| {
    let t = go_time::parse(data);
    let _ = go_time::from_json(&String::from_utf8_lossy(data));
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    assert_eq!(parse_utc(s).ok(), t.map(|t| t.unix));
    let as_json = serde_json::to_string(s).expect("tekst se piše");
    assert_eq!(go_time::from_json(&as_json).ok().flatten(), t);
    let Some(t) = t else {
        assert!(go_time::to_go_text(s).is_err());
        return;
    };
    assert!(t.nanos < 1_000_000_000);
    if let Ok(w) = go_time::to_go_text(s) {
        assert_eq!(go_time::parse(w.as_bytes()), Some(t), "{s} -> {w}");
        assert_eq!(go_time::to_go_text(&w).as_ref(), Ok(&w));
    }
    // In UTC, within the years Go writes.
    if (-62_167_219_200..=253_402_300_799).contains(&t.unix) {
        let utc = format_utc_nanos(t.unix, t.nanos);
        assert_eq!(go_time::parse(utc.as_bytes()), Some(t), "{s} -> {utc}");
    }
});
