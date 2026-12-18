//! A JSON object read into a struct as Go reads it (`wire::go_object`): field names
//! (`name_matches`) against a model of Go's matching, and messages with every kind of
//! field read, written and read again the same. Also: an object whose fields all come
//! twice, in the same order, reads as the object itself (the last one counts, and repeats
//! add up to the same).
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde::Serialize;
use syncnet::pairing::PairHello;
use syncnet::wire::conversation_v1::{DeltaPayload, FrontierPayload, SadrzajPayload, WantsSpec};
use syncnet::wire::go_json::to_go_json_vec;
use syncnet::wire::go_object::name_matches;
use syncnet::wire::go_text::{self, GoRead};
use syncnet::wire::signal::SignalBody;
use syncnet_fuzz::{choice, read_and_check};

/// Go matches a key to a field name without regard to ASCII case, with K (U+212A) for k
/// and ſ (U+017F) for s.
fn model(key: &str, name: &str) -> bool {
    let folded: Option<String> = key
        .chars()
        .map(|c| match c {
            '\u{212A}' => Some('k'),
            '\u{17F}' => Some('s'),
            c if c.is_ascii() => Some(c.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    folded.is_some_and(|k| k == name.to_ascii_lowercase())
}

fn doubled<T: GoRead + Serialize>(bytes: &[u8]) {
    let Some(m) = read_and_check::<T>(bytes) else {
        return;
    };
    let t = bytes.trim_ascii();
    let Some(inner) = t.strip_prefix(b"{").and_then(|t| t.strip_suffix(b"}")) else {
        return;
    };
    if inner.trim_ascii().is_empty() {
        return;
    }
    let mut twice = b"{".to_vec();
    twice.extend_from_slice(inner);
    twice.push(b',');
    twice.extend_from_slice(inner);
    twice.push(b'}');
    let again: T = go_text::from_slice(&twice).unwrap_or_else(|e| {
        panic!(
            "dvaput dano polje se ne čita: {e}\n{}",
            String::from_utf8_lossy(&twice)
        )
    });
    assert_eq!(
        to_go_json_vec(&again).ok(),
        to_go_json_vec(&m).ok(),
        "dvaput dana polja ne čitaju se kao jednom"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    match c % 7 {
        0 => {
            // A field name of ASCII letters, then the key as text.
            let Some((&len, rest)) = bytes.split_first() else {
                return;
            };
            let (name, key) = rest.split_at(usize::from(len % 16).min(rest.len()));
            let name: String = name.iter().map(|b| char::from(b'a' + b % 26)).collect();
            let key = String::from_utf8_lossy(key);
            assert_eq!(
                name_matches(&key, &name),
                model(&key, &name),
                "{key:?} / {name}"
            );
        }
        1 => doubled::<SignalBody>(bytes),
        2 => doubled::<FrontierPayload>(bytes),
        3 => doubled::<DeltaPayload>(bytes),
        4 => doubled::<SadrzajPayload>(bytes),
        5 => doubled::<WantsSpec>(bytes),
        _ => doubled::<PairHello>(bytes),
    }
});
