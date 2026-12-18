//! Capability tags (`wire::capabilities`) on lists from another computer: `parse_tag`,
//! `negotiate`, `Knowledge::cleaned_with` (the tags, kinds, waiting count and roles kept
//! from a peer), `unknown_tags_with` and `our_capabilities`.
//!
//! The input is parts split by a zero byte, each part lines split by `\n`. The first byte
//! chooses where the peer's knowledge comes from:
//!
//! - 0: our tags, the peer's tags, known roles, the peer's roles, the peer's kinds
//!   (`name=N`), the waiting count;
//! - 1: our tags (the library's when there are none), a frontier as JSON (read as the wire
//!   reads it, `Knowledge::from_frontier`), known roles;
//! - 2: the tags of the vectors as ours, the peer's tags.
//!
//! Properties: a tag that reads is written back the same; the negotiation is what both
//! sides have, the highest `N` per name, the same both ways; cleaned knowledge is within
//! its limits, comes from what the peer sent, gives the same negotiation and does not
//! change when cleaned again; unknown tags are the stored ones whose name we do not know.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::{BTreeMap, BTreeSet};
use syncnet::wire::capabilities::{
    ApplicationTagError, Knowledge, LIBRARY_TAG_NAMES, MAX_KIND_NAME_LEN, MAX_PEER_KINDS,
    MAX_PEER_TAGS, MAX_TAG_NAME_LEN, NAME_WEB, TAG_EXCHANGE, library_capabilities, negotiate,
    our_capabilities, parse_tag, unknown_tags_with,
};
use syncnet::wire::conversation_v1::FrontierPayload;
use syncnet::wire::go_text;
use syncnet_fuzz::{choice, vectors};

fn lines(part: &[u8]) -> Vec<String> {
    if part.is_empty() {
        return Vec::new();
    }
    part.split(|&b| b == b'\n')
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect()
}

fn name_of(tag: &str) -> Option<&str> {
    parse_tag(tag).ok().map(|(name, _)| name)
}

fn valid(tags: &[String]) -> BTreeSet<&str> {
    tags.iter()
        .map(String::as_str)
        .filter(|t| parse_tag(t).is_ok())
        .collect()
}

fn check_tag(tag: &str) {
    match parse_tag(tag) {
        Ok((name, n)) => {
            assert_eq!(format!("{name}/{n}"), tag);
            assert!(n >= 1);
            assert!(!name.is_empty() && name.len() <= MAX_TAG_NAME_LEN);
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
        }
        Err(e) => assert_eq!(e.tag, tag),
    }
}

/// The negotiation worked out from its rule.
fn expected_deal(ours: &[String], theirs: &[String]) -> BTreeMap<String, i64> {
    let mut they = valid(theirs);
    if they.is_empty() {
        they.insert(TAG_EXCHANGE);
    }
    let mut out = BTreeMap::new();
    for tag in they.intersection(&valid(ours)) {
        let (name, n) = parse_tag(tag).unwrap();
        let best = out.entry(name.to_owned()).or_insert(n);
        *best = (*best).max(n);
    }
    out
}

fn check(ours: &[String], peer: &Knowledge, known_roles: &[String]) {
    for tag in ours.iter().chain(&peer.capabilities).chain(&peer.roles) {
        check_tag(tag);
    }
    let theirs = &peer.capabilities;

    let deal = negotiate(ours, theirs);
    assert_eq!(deal, expected_deal(ours, theirs));
    if !valid(ours).is_empty() && !valid(theirs).is_empty() {
        assert_eq!(deal, negotiate(theirs, ours), "dogovor ovisi o strani");
    }

    let cleaned = peer.cleaned_with(ours, known_roles);
    let caps = &cleaned.capabilities;
    assert!(caps.len() <= MAX_PEER_TAGS);
    assert!(caps.windows(2).all(|w| w[0] < w[1]), "oznake nisu poredane");
    assert!(
        caps.iter()
            .all(|t| parse_tag(t).is_ok() && theirs.contains(t))
    );
    let all = valid(theirs);
    if all.len() <= MAX_PEER_TAGS {
        assert_eq!(
            caps.iter().map(String::as_str).collect::<BTreeSet<_>>(),
            all
        );
    } else {
        assert_eq!(caps.len(), MAX_PEER_TAGS);
    }
    // Stored, the peer's tags give the same negotiation, while what we announce fits and
    // has no `web` (which gets no priority).
    let our_valid = valid(ours);
    if our_valid.len() <= MAX_PEER_TAGS && our_valid.iter().all(|t| name_of(t) != Some(NAME_WEB)) {
        assert_eq!(
            negotiate(ours, caps),
            deal,
            "spremljene oznake mijenjaju dogovor"
        );
    }

    assert!(cleaned.kinds.len() <= MAX_PEER_KINDS);
    for (kind, schema) in &cleaned.kinds {
        assert!(*schema >= 1);
        assert!(!kind.is_empty() && kind.len() <= MAX_KIND_NAME_LEN);
        assert!(
            kind.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        );
        assert_eq!(peer.kinds.get(kind), Some(schema));
    }
    assert_eq!(cleaned.awaiting_upgrade, peer.awaiting_upgrade.max(0));
    let mut last = None;
    for role in &cleaned.roles {
        assert!(peer.roles.contains(role));
        let at = known_roles
            .iter()
            .position(|r| r == role)
            .expect("poznata uloga");
        assert!(last.is_none_or(|l| l < at), "uloge nisu redom poznatih");
        last = Some(at);
    }
    assert_eq!(
        cleaned.cleaned_with(ours, known_roles),
        cleaned,
        "očišćeno znanje se ponovnim čišćenjem mijenja"
    );

    let unknown = unknown_tags_with(theirs, ours);
    let mut known_names: BTreeSet<&str> = our_valid.iter().filter_map(|t| name_of(t)).collect();
    known_names.insert(NAME_WEB);
    let expected: Vec<String> = caps
        .iter()
        .filter(|t| !known_names.contains(name_of(t).unwrap()))
        .cloned()
        .collect();
    assert_eq!(unknown, expected);

    // The peer's list as an application's own tags.
    match our_capabilities(theirs) {
        Ok(list) => {
            assert!(list.windows(2).all(|w| w[0] < w[1]));
            for tag in library_capabilities() {
                assert!(list.contains(&tag));
            }
            for tag in theirs {
                let name = name_of(tag).expect("prihvaćena oznaka aplikacije");
                assert!(!LIBRARY_TAG_NAMES.contains(&name));
                assert!(list.contains(tag));
            }
        }
        Err(e) => {
            let first = theirs
                .iter()
                .find(|t| name_of(t).is_none_or(|n| LIBRARY_TAG_NAMES.contains(&n)))
                .expect("odbijena oznaka");
            match e {
                ApplicationTagError::Invalid(e) => {
                    assert_eq!(&e.tag, first);
                    assert!(parse_tag(first).is_err());
                }
                ApplicationTagError::LibraryName { tag } => {
                    assert_eq!(&tag, first);
                    assert!(parse_tag(first).is_ok());
                }
            }
        }
    }
}

fn vector_tags() -> Vec<String> {
    vectors()["mogucnosti"]
        .as_array()
        .expect("mogucnosti")
        .iter()
        .map(|t| t.as_str().expect("oznaka").to_owned())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    let mut parts = rest.split(|&b| b == 0);
    let mut part = || parts.next().unwrap_or_default();
    match c % 3 {
        0 => {
            let ours = lines(part());
            let theirs = lines(part());
            let known_roles = lines(part());
            let roles = lines(part());
            let kinds = lines(part())
                .into_iter()
                .filter_map(|l| {
                    let (k, n) = l.rsplit_once('=')?;
                    Some((k.to_owned(), n.parse().ok()?))
                })
                .collect();
            let awaiting = String::from_utf8_lossy(part()).parse().unwrap_or(0);
            let peer = Knowledge {
                capabilities: theirs,
                kinds,
                awaiting_upgrade: awaiting,
                roles,
            };
            check(&ours, &peer, &known_roles);
        }
        1 => {
            let mut ours = lines(part());
            if ours.is_empty() {
                ours = library_capabilities();
            }
            let Ok(frontier) = go_text::from_slice::<FrontierPayload>(part()) else {
                return;
            };
            let known_roles = lines(part());
            check(&ours, &Knowledge::from_frontier(&frontier), &known_roles);
        }
        _ => {
            let ours = vector_tags();
            let none: [&str; 0] = [];
            let deal: BTreeMap<String, i64> =
                serde_json::from_value(vectors()["dogovorSCvoromBezOznaka"].clone()).unwrap();
            assert_eq!(negotiate(&ours, &none), deal);
            let peer = Knowledge {
                capabilities: lines(rest),
                ..Knowledge::default()
            };
            check(&ours, &peer, &[]);
        }
    }
});
