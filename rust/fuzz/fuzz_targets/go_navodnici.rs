//! Text quoted as Go's `strconv.Quote` (`wire::go_quote`), which quotes the keys and ranges
//! of holes from another computer's package into the text its signature covers. The input
//! is text: bytes that are not UTF-8 are replaced with U+FFFD first, as JSON reading in Go
//! already does for these keys (Go's `%q` itself would write such a byte as `\xNN`).
//!
//! The quoted text must read back as the text, by Go's rules: only printable characters
//! as they are, `"` and `\` with a backslash, the named escapes, `\xNN` only for ASCII
//! control characters and DEL, `\u`/`\U` only for what is not printable, and lowercase hex.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::go_quote::{is_print, quote};

/// Reads `n` lowercase hex digits.
fn hex(chars: &mut std::str::Chars<'_>, n: usize) -> u32 {
    let mut v = 0;
    for _ in 0..n {
        let c = chars.next().expect("prekratak \\x, \\u ili \\U");
        assert!(
            matches!(c, '0'..='9' | 'a'..='f'),
            "heksadekadska znamenka nije mala: {c:?}"
        );
        v = v * 16 + c.to_digit(16).unwrap();
    }
    v
}

/// The text Go's `strconv.Unquote` reads from `q`, with the checks above.
fn unquote(q: &str) -> String {
    let inner = q
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .expect("navodnici na početku i kraju");
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            assert!(c != '"', "navodnik bez kose crte");
            assert!(
                is_print(c),
                "znak koji se ne ispisuje nije zamijenjen: {c:?}"
            );
            out.push(c);
            continue;
        }
        let e = chars.next().expect("kosa crta na kraju");
        let c = match e {
            'a' => '\u{7}',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{b}',
            '"' | '\\' => e,
            'x' => {
                let v = hex(&mut chars, 2);
                assert!(
                    v < 0x20 || v == 0x7f,
                    "\\x za znak koji nije kontrolni: {v:#x}"
                );
                char::from_u32(v).unwrap()
            }
            'u' | 'U' => {
                let v = hex(&mut chars, if e == 'u' { 4 } else { 8 });
                assert_eq!(e == 'u', v < 0x10000, "\\u i \\U: {v:#x}");
                assert!(v >= 0x80, "\\u za ASCII: {v:#x}");
                let c = char::from_u32(v).expect("\\u bez znaka");
                assert!(!is_print(c), "znak koji se ispisuje je zamijenjen: {c:?}");
                c
            }
            _ => panic!("nepoznata zamjena \\{e}"),
        };
        if matches!(e, 'a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v') {
            assert!(!is_print(c));
        }
        out.push(c);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let q = quote(&text);
    assert_eq!(unquote(&q), *text, "{q}");
    for c in text.chars() {
        // ASCII is printable exactly from space to `~`.
        if c.is_ascii() {
            assert_eq!(is_print(c), (' '..='~').contains(&c), "{c:?}");
        }
        // The line and paragraph separators, the byte order mark and the non-characters
        // U+FFFE and U+FFFF are not printable in Go.
        if matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{FEFF}' | '\u{FFFE}' | '\u{FFFF}'
        ) {
            assert!(!is_print(c), "{c:?}");
        }
    }
});
