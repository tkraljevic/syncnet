//! Capability tags and their negotiation (`docs/PROTOKOL.md`, section 12), as in Go's
//! `internal/razmjena/mogucnosti.go`.
//!
//! - A tag is `name/N`. The name is lowercase ASCII letters, digits and `-`, at most 32
//!   bytes; `N` is a whole number from 1 up, written without leading zeros or a sign. The
//!   name is split off at the last `/`.
//! - An unknown or invalid tag is ignored; it is never an error of the conversation.
//! - A peer with no list, or with no valid tag on it, counts as if it sent `razmjena/1`.
//!   A list with at least one valid tag is taken literally.
//! - For the same name the highest `N` both sides have holds ([`negotiate`]), so each side
//!   lists every `N` it still speaks.
//! - A new optional field needs no tag. A new kind of message or a changed meaning may be
//!   used only when [`negotiate`] says both sides have the tag.
//!
//! Library tags never carry the protocol name. The application adds its own tags (for its
//! own conversation steps) through [`our_capabilities`], and passes the same list when it
//! cleans what a peer sent ([`Knowledge::cleaned_with`], [`unknown_tags_with`]).

use crate::wire::conversation_v1::FrontierPayload;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// Name of the base conversation tag: frontiers, deltas, wants, content and done.
pub const NAME_EXCHANGE: &str = "razmjena";
/// The base conversation, version 1.
pub const TAG_EXCHANGE: &str = "razmjena/1";
/// Name of the tag for the `granica-odbijenih` message sent right after the frontiers.
pub const NAME_REFUSED_FRONTIER: &str = "granica-odbijenih";
/// The refused frontier message, version 1.
pub const TAG_REFUSED_FRONTIER: &str = "granica-odbijenih/1";
/// Name of the tag for the `rupe` message and the `rupe` and `popuna` fields of a delta.
pub const NAME_GAPS: &str = "rupe";
/// Gaps in the sequence, version 1.
pub const TAG_GAPS: &str = "rupe/1";
/// Name of the tag for the author signature fields of a version (`potpis`,
/// `kljuc_autora`). A peer with the tag verifies, stores and forwards a received signature.
pub const NAME_VERSION_SIGNATURE: &str = "potpis-verzije";
/// The author signature of a version, version 1.
pub const TAG_VERSION_SIGNATURE: &str = "potpis-verzije/1";
/// Name of the WEB sync tag. Only a device that has WEB sync turned on sends it, so it is
/// not in [`library_capabilities`], and it never gets priority when a peer's list is
/// cleaned. The name is still known ([`unknown_tags_with`]).
pub const NAME_WEB: &str = "web";
/// WEB sync, version 1.
pub const TAG_WEB: &str = "web/1";

/// Longest tag name, in bytes.
pub const MAX_TAG_NAME_LEN: usize = 32;
/// Most tags kept from a peer.
pub const MAX_PEER_TAGS: usize = 32;
/// Longest record kind name, in bytes.
pub const MAX_KIND_NAME_LEN: usize = 64;
/// Most record kinds kept from a peer.
pub const MAX_PEER_KINDS: usize = 1024;

/// Name reserved for content sync; the library may use it later, so an application tag
/// may not take it.
pub const NAME_CONTENT: &str = "sadrzaj";

/// Names of the tags the library gives or keeps: the names in [`library_capabilities`],
/// `web` and `sadrzaj`. An application tag with one of these names is refused by
/// [`our_capabilities`]. Go: `imenaBiblioteke` in `peers/korak_razgovora.go`.
pub const LIBRARY_TAG_NAMES: [&str; 6] = [
    NAME_EXCHANGE,
    NAME_REFUSED_FRONTIER,
    NAME_GAPS,
    NAME_VERSION_SIGNATURE,
    NAME_WEB,
    NAME_CONTENT,
];

/// The tags the library itself announces, sorted and without repeats, as Go announces
/// them. Tags the application adds are not here; see [`our_capabilities`]. Each call
/// gives a new list.
///
/// This crate does not yet carry out the steps behind `granica-odbijenih/1`, `rupe/1`
/// and `potpis-verzije/1`; it only reads and writes their messages and fields. A device
/// that announces this list promises those steps, so the application must carry them out
/// itself before it puts the list in its frontier.
pub fn library_capabilities() -> Vec<String> {
    [
        TAG_REFUSED_FRONTIER,
        TAG_VERSION_SIGNATURE,
        TAG_EXCHANGE,
        TAG_GAPS,
    ]
    .map(String::from)
    .to_vec()
}

/// The tags this device announces: the library's tags and the ones the application adds,
/// sorted and without repeats. An application tag that is not of the form `name/N`, or
/// whose name is in [`LIBRARY_TAG_NAMES`], is refused, so a bad tag is caught before any
/// conversation. Go: the tag checks of `Service.provjeriPrijavu`.
///
/// What [`library_capabilities`] says about the steps the list promises holds here too.
pub fn our_capabilities<I>(app_tags: I) -> Result<Vec<String>, ApplicationTagError>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut out: BTreeSet<String> = library_capabilities().into_iter().collect();
    for tag in app_tags {
        let tag = tag.as_ref();
        let (name, _) = parse_tag(tag)?;
        if LIBRARY_TAG_NAMES.contains(&name) {
            return Err(ApplicationTagError::LibraryName {
                tag: tag.to_owned(),
            });
        }
        out.insert(tag.to_owned());
    }
    Ok(out.into_iter().collect())
}

/// Why [`our_capabilities`] refused an application tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationTagError {
    /// The tag is not of the form `name/N`.
    Invalid(InvalidCapabilityTag),
    /// The tag's name belongs to the library ([`LIBRARY_TAG_NAMES`]). Go:
    /// `ErrOznakaBiblioteke`.
    LibraryName { tag: String },
}

impl From<InvalidCapabilityTag> for ApplicationTagError {
    fn from(err: InvalidCapabilityTag) -> Self {
        Self::Invalid(err)
    }
}

impl fmt::Display for ApplicationTagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(err) => err.fmt(f),
            Self::LibraryName { tag } => {
                write!(f, "application tag has the name of a library tag: {tag:?}")
            }
        }
    }
}

impl std::error::Error for ApplicationTagError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(err) => Some(err),
            Self::LibraryName { .. } => None,
        }
    }
}

/// A capability tag that is not of the form `name/N`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidCapabilityTag {
    pub tag: String,
}

impl fmt::Display for InvalidCapabilityTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "capability tag is not of the form name/N: {:?}",
            self.tag
        )
    }
}

impl std::error::Error for InvalidCapabilityTag {}

/// Splits a tag into its name and `N` by the rule of section 12, and refuses anything
/// else. Go: `ProvjeriOznaku`.
pub fn parse_tag(tag: &str) -> Result<(&str, i64), InvalidCapabilityTag> {
    read_tag(tag).ok_or_else(|| InvalidCapabilityTag {
        tag: tag.to_owned(),
    })
}

fn read_tag(tag: &str) -> Option<(&str, i64)> {
    let (name, number) = tag.rsplit_once('/')?;
    let n = tag_number(number)?;
    only_chars(name, is_name_byte, MAX_TAG_NAME_LEN).then_some((name, n))
}

/// `N` of `name/N`: from 1 up, written the way Go's `strconv.Itoa` writes it (no leading
/// zeros, sign or decimals), and within Go's 64-bit `int`.
fn tag_number(text: &str) -> Option<i64> {
    let n: i64 = text.parse().ok()?;
    (n >= 1 && n.to_string() == text).then_some(n)
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

fn is_kind_byte(b: u8) -> bool {
    is_name_byte(b) || b == b'_'
}

/// Whether `text` is not empty, at most `max_len` bytes and made only of allowed bytes.
fn only_chars(text: &str, allowed: fn(u8) -> bool, max_len: usize) -> bool {
    !text.is_empty() && text.len() <= max_len && text.bytes().all(allowed)
}

/// The valid tags of a list, without repeats.
fn valid<S: AsRef<str>>(tags: &[S]) -> BTreeSet<&str> {
    tags.iter()
        .map(AsRef::as_ref)
        .filter(|tag| read_tag(tag).is_some())
        .collect()
}

/// For every name both sides have, the highest `N` both sides have. With no valid tag
/// from the peer, the peer counts as `razmjena/1`. Both sides have `name/N` when
/// `negotiate(..)[name] == N`, not `>=`: a higher version need not include a lower one.
/// Go: `Dogovor`.
pub fn negotiate<A, B>(ours: &[A], theirs: &[B]) -> BTreeMap<String, i64>
where
    A: AsRef<str>,
    B: AsRef<str>,
{
    let mut they_have = valid(theirs);
    if they_have.is_empty() {
        they_have.insert(TAG_EXCHANGE);
    }
    let we_have = valid(ours);
    let mut out = BTreeMap::new();
    for tag in they_have.intersection(&we_have) {
        if let Some((name, n)) = read_tag(tag) {
            let best = out.entry(name.to_owned()).or_insert(n);
            *best = (*best).max(n);
        }
    }
    out
}

/// What a device reports about itself in its frontier: `mogucnosti`, `vrste`,
/// `cekaNadogradnju` and `uloge`. Go: `Znanje` (without the application's extra fields).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Knowledge {
    /// Tags `name/N` (`mogucnosti`); with none, `razmjena/1` holds.
    pub capabilities: Vec<String>,
    /// Record kind → the highest schema the sender understands (`vrste`).
    pub kinds: BTreeMap<String, i64>,
    /// How many records (not versions) wait for a newer application at the sender
    /// (`cekaNadogradnju`).
    pub awaiting_upgrade: i64,
    /// What the sender does for the whole network, in labels the application knows
    /// (`uloge`); for display only.
    pub roles: Vec<String>,
}

impl Knowledge {
    /// The knowledge a received frontier carries, as it came.
    pub fn from_frontier(frontier: &FrontierPayload) -> Self {
        Self {
            capabilities: frontier.mogucnosti.clone(),
            kinds: frontier.vrste.clone(),
            awaiting_upgrade: frontier.ceka_nadogradnju.unwrap_or(0),
            roles: frontier.uloge.clone(),
        }
    }

    /// A peer's knowledge as it may be stored: valid tags without repeats, sorted and at
    /// most [`MAX_PEER_TAGS`]; kinds with a valid name and a schema from 1 up, at most
    /// [`MAX_PEER_KINDS`], the first by name; the waiting count not below zero; and only
    /// the roles the application knows (`known_roles`), in that order.
    ///
    /// Within the tag limit, tags in `priority` (the ones this device announces) that the
    /// peer also has are kept first, so the stored list gives the same [`negotiate`] as
    /// the list that came. Tags named `web` get no priority. Unknown tags stay, as they
    /// show what the peer knows and this device does not. Go: `Znanje.OciscenoUz`.
    pub fn cleaned_with<P, R>(&self, priority: &[P], known_roles: &[R]) -> Knowledge
    where
        P: AsRef<str>,
        R: AsRef<str>,
    {
        Knowledge {
            capabilities: cleaned_tags(&self.capabilities, priority),
            kinds: cleaned_kinds(&self.kinds),
            awaiting_upgrade: self.awaiting_upgrade.max(0),
            roles: cleaned_roles(&self.roles, known_roles),
        }
    }
}

/// Valid tags, sorted, without repeats and at most [`MAX_PEER_TAGS`]. Tags from
/// `priority` that the peer has (except those named `web`) are kept first, in the order
/// of `priority`; then the first by name.
fn cleaned_tags<S: AsRef<str>, P: AsRef<str>>(tags: &[S], priority: &[P]) -> Vec<String> {
    let all = valid(tags);
    let mut out: Vec<&str> = Vec::new();
    for tag in priority.iter().map(AsRef::as_ref) {
        if read_tag(tag).is_some_and(|(name, _)| name == NAME_WEB) {
            continue;
        }
        if out.len() < MAX_PEER_TAGS && all.contains(tag) && !out.contains(&tag) {
            out.push(tag);
        }
    }
    for tag in &all {
        if out.len() < MAX_PEER_TAGS && !out.contains(tag) {
            out.push(*tag);
        }
    }
    out.sort_unstable();
    out.into_iter().map(String::from).collect()
}

/// The valid tags of the peer whose name this device does not know, sorted: tags it
/// announces but this device cannot read. `known` are the tags this device announces (the
/// same list as the priority of [`Knowledge::cleaned_with`]), with or without `web/1`; the
/// name `web` is always known. Only the tags that are stored are looked at (cleaned with
/// `known` as the priority, as stored knowledge is), so there are never more than
/// [`MAX_PEER_TAGS`]. Go: `NepoznateOznakeUz`.
pub fn unknown_tags_with<S, K>(theirs: &[S], known: &[K]) -> Vec<String>
where
    S: AsRef<str>,
    K: AsRef<str>,
{
    let mut names: BTreeSet<&str> = known
        .iter()
        .filter_map(|tag| read_tag(tag.as_ref()).map(|(name, _)| name))
        .collect();
    names.insert(NAME_WEB);
    cleaned_tags(theirs, known)
        .into_iter()
        .filter(|tag| read_tag(tag).is_some_and(|(name, _)| !names.contains(name)))
        .collect()
}

/// Kinds with a valid name and a schema from 1 up, at most [`MAX_PEER_KINDS`], the first
/// by name.
fn cleaned_kinds(kinds: &BTreeMap<String, i64>) -> BTreeMap<String, i64> {
    kinds
        .iter()
        .filter(|(kind, schema)| **schema >= 1 && only_chars(kind, is_kind_byte, MAX_KIND_NAME_LEN))
        .take(MAX_PEER_KINDS)
        .map(|(kind, schema)| (kind.clone(), *schema))
        .collect()
}

/// The peer's roles the application knows, in the order of `known`, without repeats.
fn cleaned_roles<S: AsRef<str>, K: AsRef<str>>(roles: &[S], known: &[K]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for role in known.iter().map(AsRef::as_ref) {
        if roles.iter().any(|r| r.as_ref() == role) && !out.iter().any(|o| o == role) {
            out.push(role.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: &[&str] = &[];

    fn strings(tags: &[&str]) -> Vec<String> {
        tags.iter().map(|t| t.to_string()).collect()
    }

    fn agreed(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    fn numbered(prefix: &str, count: usize, width: usize) -> Vec<String> {
        (0..count)
            .map(|i| format!("{prefix}{i:0width$}/1"))
            .collect()
    }

    #[test]
    fn tags_are_name_slash_number() {
        let a32 = "a".repeat(32);
        let a32_tag = format!("{a32}/1");
        let good = [
            ("razmjena/1", "razmjena", 1),
            ("razmjena/2", "razmjena", 2),
            ("web/1", "web", 1),
            ("granica-odbijenih/10", "granica-odbijenih", 10),
            // a foreign tag with an application name is unknown, not invalid
            ("gocop-veza/1", "gocop-veza", 1),
            ("probni-korak/12", "probni-korak", 12),
            (a32_tag.as_str(), a32.as_str(), 1),
        ];
        for (tag, name, n) in good {
            assert_eq!(parse_tag(tag), Ok((name, n)), "{tag:?}");
        }
        let a33 = format!("{}/1", "a".repeat(33));
        let bad = [
            "",
            "razmjena",
            "razmjena/",
            "/1",
            "razmjena/0",
            "razmjena/-1",
            "razmjena/01",
            "razmjena/+1",
            "razmjena/1.0",
            "razmjena/1 ",
            " razmjena/1",
            "razmjena/x",
            "Razmjena/1",
            "raz mjena/1",
            "razmjena_1/1",
            "a/b/1",
            "čvor/1",
            a33.as_str(),
            "razmjena/99999999999999999999",
            "razmjena/9223372036854775808",
        ];
        for tag in bad {
            let err = parse_tag(tag).expect_err(tag);
            assert_eq!(err.tag, tag);
        }
        assert_eq!(
            parse_tag("razmjena/9223372036854775807"),
            Ok(("razmjena", i64::MAX))
        );
    }

    #[test]
    fn library_list_is_sorted_and_valid() {
        let ours = library_capabilities();
        assert_eq!(
            ours,
            strings(&[
                "granica-odbijenih/1",
                "potpis-verzije/1",
                "razmjena/1",
                "rupe/1"
            ])
        );
        assert!(ours.windows(2).all(|w| w[0] < w[1]));
        assert!(ours.len() <= MAX_PEER_TAGS);
        for tag in &ours {
            assert!(parse_tag(tag).is_ok(), "{tag}");
            for forbidden in [
                "gocop",
                "sadrzaj/",
                "web/",
                "sastajaliste/",
                "signal/",
                "posrednik/",
                "veza/",
            ] {
                assert!(!tag.contains(forbidden), "{tag} has {forbidden}");
            }
        }
        for (name, tag) in [
            (NAME_EXCHANGE, TAG_EXCHANGE),
            (NAME_REFUSED_FRONTIER, TAG_REFUSED_FRONTIER),
            (NAME_GAPS, TAG_GAPS),
            (NAME_VERSION_SIGNATURE, TAG_VERSION_SIGNATURE),
            (NAME_WEB, TAG_WEB),
        ] {
            assert_eq!(parse_tag(tag), Ok((name, 1)));
        }
        let mut changed = library_capabilities();
        changed[0] = "promijenjeno/1".into();
        assert_eq!(library_capabilities(), ours);
    }

    #[test]
    fn application_tags_join_the_library_list() {
        assert_eq!(our_capabilities(NONE), Ok(library_capabilities()));
        assert_eq!(
            our_capabilities(["probni-korak/1", "a-korak/2", "probni-korak/1"]),
            Ok(strings(&[
                "a-korak/2",
                "granica-odbijenih/1",
                "potpis-verzije/1",
                "probni-korak/1",
                "razmjena/1",
                "rupe/1"
            ]))
        );
        // the name of the protocol in a tag is not an error, as in Go
        assert!(our_capabilities(["gocop-veza/1", "proba-n04-korak/1"]).is_ok());
        assert_eq!(
            our_capabilities(vec!["probni-korak/1".to_string(), "Losa/1".to_string()]),
            Err(ApplicationTagError::Invalid(InvalidCapabilityTag {
                tag: "Losa/1".into()
            }))
        );
        for bad in ["probni-korak", "probni-korak/0", "Probni/1", ""] {
            assert!(
                matches!(
                    our_capabilities([bad]),
                    Err(ApplicationTagError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            InvalidCapabilityTag { tag: "x".into() }.to_string(),
            "capability tag is not of the form name/N: \"x\""
        );
        assert_eq!(
            ApplicationTagError::from(InvalidCapabilityTag { tag: "x".into() }).to_string(),
            "capability tag is not of the form name/N: \"x\""
        );
    }

    #[test]
    fn application_tags_may_not_take_library_names() {
        // the cases of Go's TestPrijaviKorakOdbija
        for tag in [
            "razmjena/2",
            TAG_REFUSED_FRONTIER,
            "rupe/2",
            TAG_VERSION_SIGNATURE,
            TAG_WEB,
            "sadrzaj/1",
            // also a version the library already announces
            TAG_EXCHANGE,
            TAG_GAPS,
        ] {
            assert_eq!(
                our_capabilities(["probni-korak/1", tag]),
                Err(ApplicationTagError::LibraryName { tag: tag.into() }),
                "{tag}"
            );
        }
        assert_eq!(
            ApplicationTagError::LibraryName {
                tag: "rupe/2".into()
            }
            .to_string(),
            "application tag has the name of a library tag: \"rupe/2\""
        );
        // the list keeps up with the library's own tags
        for tag in library_capabilities() {
            let (name, _) = parse_tag(&tag).unwrap();
            assert!(LIBRARY_TAG_NAMES.contains(&name), "{tag}");
        }
        assert!(LIBRARY_TAG_NAMES.contains(&NAME_WEB));
        assert!(LIBRARY_TAG_NAMES.contains(&NAME_CONTENT));
        // a name close to a library name is not one
        assert!(our_capabilities(["razmjena-karte/1", "web2/1", "rupe-x/1"]).is_ok());
    }

    #[test]
    fn negotiation_takes_the_highest_common_number() {
        let ours = library_capabilities();
        let all_ours = agreed(&[
            ("granica-odbijenih", 1),
            ("potpis-verzije", 1),
            ("razmjena", 1),
            ("rupe", 1),
        ]);
        type Case = (
            &'static str,
            Vec<String>,
            Vec<String>,
            BTreeMap<String, i64>,
        );
        let cases: &[Case] = &[
            ("no list", ours.clone(), vec![], agreed(&[("razmjena", 1)])),
            ("same list", ours.clone(), ours.clone(), all_ours),
            (
                "peer without refused frontier",
                ours.clone(),
                strings(&["razmjena/1"]),
                agreed(&[("razmjena", 1)]),
            ),
            (
                "unknown are ignored",
                ours.clone(),
                strings(&["razmjena/1", "web/1", "gocop-veza/1", "roj/3"]),
                agreed(&[("razmjena", 1)]),
            ),
            (
                "invalid are ignored",
                strings(&["razmjena/1", "web/01"]),
                strings(&["razmjena/01", "razmjena/1", "web/01"]),
                agreed(&[("razmjena", 1)]),
            ),
            (
                "highest common",
                strings(&["razmjena/1", "razmjena/2", "razmjena/3"]),
                strings(&["razmjena/4", "razmjena/2", "razmjena/1"]),
                agreed(&[("razmjena", 2)]),
            ),
            // the lower of the two highest would be 2, which one side does not speak
            (
                "common, not the lower of the highest",
                strings(&["razmjena/1", "razmjena/3"]),
                strings(&["razmjena/1", "razmjena/2"]),
                agreed(&[("razmjena", 1)]),
            ),
            (
                "several names",
                strings(&["razmjena/1", "web/1", "web/2"]),
                strings(&["web/2", "razmjena/1", "web/1"]),
                agreed(&[("razmjena", 1), ("web", 2)]),
            ),
            (
                "list without exchange",
                ours.clone(),
                strings(&["web/1"]),
                agreed(&[]),
            ),
            (
                "only invalid",
                ours.clone(),
                strings(&["razmjena/01", "Razmjena/1"]),
                agreed(&[("razmjena", 1)]),
            ),
            (
                "invalid next to valid",
                ours.clone(),
                strings(&["Razmjena/1", "web/1"]),
                agreed(&[]),
            ),
            (
                "nothing in common",
                strings(&["razmjena/2"]),
                vec![],
                agreed(&[]),
            ),
        ];
        for (what, ours, theirs, want) in cases {
            assert_eq!(&negotiate(ours, theirs), want, "{what}");
        }
        assert_eq!(negotiate(&ours, NONE), agreed(&[("razmjena", 1)]));
        let both = ["web/1", "web/2"];
        assert_eq!(negotiate(&both, &both)["web"], 2);
    }

    #[test]
    fn knowledge_is_cleaned_for_storing() {
        let v65 = "v".repeat(65);
        let k = Knowledge {
            capabilities: strings(&[
                "web/1",
                "razmjena/1",
                "razmjena/01",
                "razmjena/1",
                "gocop-veza/1",
                "Razmjena/2",
            ]),
            kinds: [
                ("akti", 1),
                ("nema-ga", 3),
                ("Akti", 1),
                ("", 1),
                ("a b", 1),
                ("dnevna_izvjesca", 2),
                ("nula", 0),
                ("minus", -1),
                (v65.as_str(), 1),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect(),
            awaiting_upgrade: -5,
            roles: vec![],
        };
        let lib = library_capabilities();
        let c = k.cleaned_with(&lib, NONE);
        assert_eq!(
            c.capabilities,
            strings(&["gocop-veza/1", "razmjena/1", "web/1"])
        );
        assert_eq!(
            c.kinds,
            agreed(&[("akti", 1), ("dnevna_izvjesca", 2), ("nema-ga", 3)])
        );
        assert_eq!(c.awaiting_upgrade, 0);

        let empty = Knowledge {
            awaiting_upgrade: 7,
            ..Knowledge::default()
        }
        .cleaned_with(&lib, NONE);
        assert_eq!(
            empty,
            Knowledge {
                awaiting_upgrade: 7,
                ..Knowledge::default()
            }
        );
        let invalid = Knowledge {
            capabilities: strings(&["Razmjena/1"]),
            kinds: agreed(&[("Akti", 1), ("nula", 0)]),
            ..Knowledge::default()
        }
        .cleaned_with(&lib, NONE);
        assert!(invalid.capabilities.is_empty() && invalid.kinds.is_empty());

        let mut many = Knowledge {
            capabilities: numbered("oznaka-", 40, 2),
            kinds: (0..1100).map(|i| (format!("vrsta_{i:04}"), 1)).collect(),
            ..Knowledge::default()
        };
        let c = many.cleaned_with(&lib, NONE);
        assert_eq!(c.capabilities, numbered("oznaka-", 32, 2));
        // razmjena/1 comes after the limit by name, and stays as this device has it
        many.capabilities.push(TAG_EXCHANGE.into());
        let c = many.cleaned_with(&lib, NONE);
        assert_eq!(c.capabilities.len(), MAX_PEER_TAGS);
        assert!(c.capabilities.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(c.capabilities[MAX_PEER_TAGS - 2], "oznaka-30/1");
        assert_eq!(c.capabilities[MAX_PEER_TAGS - 1], TAG_EXCHANGE);
        assert_eq!(c.kinds.len(), MAX_PEER_KINDS);
        assert_eq!(c.kinds.get("vrsta_1023"), Some(&1));
        assert_eq!(c.kinds.get("vrsta_1024"), None);
    }

    #[test]
    fn stored_knowledge_negotiates_like_the_list_that_came() {
        let lib = library_capabilities();
        let mut before_exchange = numbered("a", MAX_PEER_TAGS, 2);
        before_exchange.push(TAG_EXCHANGE.into());
        let came: Vec<Vec<String>> = vec![
            vec![],
            lib.clone(),
            strings(&["web/1"]),
            strings(&["Razmjena/1"]),
            strings(&["razmjena/01"]),
            strings(&["granica_odbijenih/1", "Web/1"]),
            before_exchange,
            numbered("web-", MAX_PEER_TAGS + 8, 2),
        ];
        for list in came {
            let stored = Knowledge {
                capabilities: list.clone(),
                ..Knowledge::default()
            }
            .cleaned_with(&lib, NONE);
            assert_eq!(
                negotiate(&lib, &stored.capabilities),
                negotiate(&lib, &list),
                "{list:?}"
            );
        }
    }

    #[test]
    fn application_tag_gets_priority_and_web_does_not() {
        let mut theirs = numbered("oznaka-", 40, 2);
        theirs.extend(strings(&["probni-korak/1", TAG_EXCHANGE]));
        let lib = library_capabilities();
        let with_app = our_capabilities(["probni-korak/1"]).unwrap();
        let k = Knowledge {
            capabilities: theirs,
            ..Knowledge::default()
        };
        let got = k.cleaned_with(&with_app, NONE).capabilities;
        assert_eq!(got.len(), MAX_PEER_TAGS);
        assert!(got.windows(2).all(|w| w[0] < w[1]));
        assert!(got.iter().any(|t| t == "probni-korak/1"));
        assert!(got.iter().any(|t| t == TAG_EXCHANGE));
        let got = k.cleaned_with(&lib, NONE).capabilities;
        assert!(!got.iter().any(|t| t == "probni-korak/1"));

        // web/1 in the priority keeps no place: oznaka-30/1 fits, web/1 does not
        let mut theirs = numbered("oznaka-", 40, 2);
        theirs.extend(strings(&[TAG_WEB, TAG_EXCHANGE]));
        let mut want = numbered("oznaka-", 31, 2);
        want.push(TAG_EXCHANGE.into());
        let k = Knowledge {
            capabilities: theirs,
            ..Knowledge::default()
        };
        let mut lib_web = lib.clone();
        lib_web.push(TAG_WEB.into());
        for priority in [
            lib_web,
            strings(&[TAG_WEB, TAG_EXCHANGE]),
            strings(&[TAG_WEB, "web/2", TAG_WEB, TAG_EXCHANGE]),
        ] {
            assert_eq!(
                k.cleaned_with(&priority, NONE).capabilities,
                want,
                "{priority:?}"
            );
        }
        assert_eq!(
            k.cleaned_with(&[TAG_WEB], NONE).capabilities,
            k.cleaned_with(NONE, NONE).capabilities
        );
    }

    #[test]
    fn priority_does_not_break_the_limit() {
        let theirs = numbered("oznaka-", 40, 2);
        let mut priority = Vec::new();
        for i in (0..40).rev() {
            priority.extend([
                format!("oznaka-{i:02}/1"),
                format!("oznaka-{i:02}/1"),
                "losa oznaka".into(),
            ]);
        }
        let got = cleaned_tags(&theirs, &priority);
        assert_eq!(got.len(), MAX_PEER_TAGS);
        assert!(got.windows(2).all(|w| w[0] < w[1]));
        // priority goes in its own order: 08 to 39 stay, not the first by name
        assert_eq!(got[0], "oznaka-08/1");
        assert_eq!(got[MAX_PEER_TAGS - 1], "oznaka-39/1");
        assert!(cleaned_tags(&["losa oznaka"], &priority).is_empty());
    }

    #[test]
    fn unknown_tags_are_valid_tags_with_names_this_device_does_not_know() {
        // the cases of Go's TestNepoznateOznake
        let lib = library_capabilities();
        assert_eq!(
            unknown_tags_with(
                &[
                    TAG_EXCHANGE,
                    TAG_GAPS,
                    "web/1",
                    "web/2",
                    "stranice/2",
                    "losa oznaka",
                    "razmjena/2",
                ],
                &lib
            ),
            strings(&["stranice/2"])
        );
        assert!(unknown_tags_with(&lib, &lib).is_empty());
        assert!(unknown_tags_with(NONE, &lib).is_empty());
        let mut many = numbered("oznaka-", 1000, 4);
        many.push(TAG_EXCHANGE.into());
        let got = unknown_tags_with(&many, &lib);
        assert_eq!(got.len(), MAX_PEER_TAGS - 1);
        assert!(got.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(got[0], "oznaka-0000/1");

        // the cases of Go's TestOznakeUzPrijavljenu
        let with_app = our_capabilities(["probni-korak/1"]).unwrap();
        assert_eq!(
            unknown_tags_with(
                &[
                    "probni-korak/1",
                    "probni-korak/2",
                    TAG_WEB,
                    TAG_GAPS,
                    "stranice/2"
                ],
                &with_app
            ),
            strings(&["stranice/2"])
        );
        assert_eq!(
            unknown_tags_with(&["probni-korak/1", TAG_WEB], &lib),
            strings(&["probni-korak/1"])
        );
        // web is known with no list; an invalid tag in the list does no harm
        assert_eq!(
            unknown_tags_with(&[TAG_WEB, "web/2", TAG_GAPS], &["losa oznaka", ""]),
            strings(&[TAG_GAPS])
        );
    }

    #[test]
    fn unknown_tags_are_the_stored_ones_without_the_known() {
        // 42 tags: the unknown are exactly the stored ones (oznaka-00 to oznaka-29)
        // without the known, also with web/1 in the known list (Go: TestOznakeUzPrijavljenu)
        let mut theirs = numbered("oznaka-", 40, 2);
        theirs.extend(strings(&["probni-korak/1", TAG_EXCHANGE]));
        let with_app = our_capabilities(["probni-korak/1"]).unwrap();
        let mut with_app_web = with_app.clone();
        with_app_web.push(TAG_WEB.into());
        let want = numbered("oznaka-", 30, 2);
        for known in [&with_app, &with_app_web] {
            let stored = Knowledge {
                capabilities: theirs.clone(),
                ..Knowledge::default()
            }
            .cleaned_with(known, NONE)
            .capabilities;
            let unknown = unknown_tags_with(&theirs, known);
            assert_eq!(unknown, want, "{known:?}");
            assert!(unknown.iter().all(|t| stored.contains(t)));
        }

        // web/1 in the known list keeps no place: oznaka-30/1 is stored and unknown,
        // web/1 is neither (Go: TestOznakeUzWebUPrednosti)
        let mut theirs = numbered("oznaka-", 40, 2);
        theirs.extend(strings(&[TAG_WEB, TAG_EXCHANGE]));
        let mut lib_web = library_capabilities();
        lib_web.push(TAG_WEB.into());
        assert_eq!(
            unknown_tags_with(&theirs, &lib_web),
            numbered("oznaka-", 31, 2)
        );
        assert_eq!(
            unknown_tags_with(&theirs, &library_capabilities()),
            numbered("oznaka-", 31, 2)
        );
    }

    #[test]
    fn only_known_roles_stay() {
        let known = ["izdaje", "preuzima"];
        let cases: &[(&[&str], &[&str])] = &[
            (&[], &[]),
            (&["nepoznata", "IZDAJE", ""], &[]),
            (
                &["preuzima", "izdaje", "preuzima", "brise-sve"],
                &["izdaje", "preuzima"],
            ),
            (&["preuzima"], &["preuzima"]),
        ];
        for (came, stays) in cases {
            let k = Knowledge {
                roles: strings(came),
                ..Knowledge::default()
            };
            assert_eq!(
                k.cleaned_with(&library_capabilities(), &known).roles,
                strings(stays)
            );
            assert!(
                k.cleaned_with(&library_capabilities(), NONE)
                    .roles
                    .is_empty()
            );
        }
        // the priority does not change the other fields
        let k = Knowledge {
            capabilities: strings(&["rupe/1"]),
            kinds: agreed(&[("akt", 2), ("Losa", 1)]),
            awaiting_upgrade: -3,
            roles: strings(&["preuzima", "nepoznata"]),
        };
        let want = Knowledge {
            capabilities: strings(&["rupe/1"]),
            kinds: agreed(&[("akt", 2)]),
            awaiting_upgrade: 0,
            roles: strings(&["preuzima"]),
        };
        for priority in [
            vec![],
            library_capabilities(),
            strings(&["rupe/1", "probni-korak/1"]),
        ] {
            assert_eq!(k.cleaned_with(&priority, &known), want);
        }
    }

    #[test]
    fn knowledge_comes_from_a_frontier() {
        let frontier = FrontierPayload {
            mogucnosti: strings(&["razmjena/1", "x"]),
            vrste: agreed(&[("akti", 2)]),
            ceka_nadogradnju: Some(-4),
            uloge: strings(&["preuzima"]),
            ..FrontierPayload::default()
        };
        assert_eq!(
            Knowledge::from_frontier(&frontier),
            Knowledge {
                capabilities: strings(&["razmjena/1", "x"]),
                kinds: agreed(&[("akti", 2)]),
                awaiting_upgrade: -4,
                roles: strings(&["preuzima"]),
            }
        );
        assert_eq!(
            Knowledge::from_frontier(&FrontierPayload::default()),
            Knowledge::default()
        );
    }
}
