//! Whether a version may enter the ledger.
//!
//! [`check`] is for a version that came from another computer, by exchange or in a file. It
//! asks for everything [`validity`] asks for, and looks at this computer's clock and name
//! too. Whoever writes the ledger calls it before the write: it leaves an invalid version
//! out, takes the rest of the message and goes on with the conversation.
//!
//! The author's signature is a separate check ([`crate::wire::version_signature`]).
//!
//! Checked against `provjeraPrimljene` in `vektori/vektori-knjige.json`, which Go wrote.

use crate::wire::{
    conversation_v1::VersionV1,
    go_time,
    record_time::{MAX_AHEAD_MS, RecordTimes, id_time_ms},
};
use std::fmt;

/// Why a version is not received. When more than one reason holds, [`check`] gives the one
/// that comes first here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// It has no id, no entity or no record id.
    Missing,
    /// Its id is not a canonical UUIDv7 ([`id_time_ms`]).
    IdForm,
    /// The author's name or the channel holds `|`, which separates the two in a frontier key.
    AuthorForm,
    /// It carries this computer's name and the time in its id is ahead of this clock. Only
    /// this computer writes under its name, by its own clock.
    OwnAhead,
    /// The time in its id is more than [`MAX_AHEAD_MS`] ahead of this clock.
    FromFuture,
    /// `created_at` is outside the years 1 to 9999 in UTC, or cannot be read.
    TimeOutOfRange,
    /// Its payload carries a time too far past the time in the id
    /// ([`crate::wire::record_time`]).
    RecordAhead,
}

impl Invalid {
    /// The version never enters, and its id is in order. The receiver may remember it as
    /// refused, and the sender then does not send it again. With any other reason it must
    /// not: a wrong id has no place in the order, and a version from the future is received
    /// once its time comes.
    pub fn may_be_remembered(self) -> bool {
        matches!(self, Self::TimeOutOfRange | Self::RecordAhead)
    }
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "nema oznaku, entitet ili identifikator zapisa",
            Self::IdForm => "ima oznaku koja nije ispravnog oblika",
            Self::AuthorForm => "ima znak | u imenu autora ili kanala",
            Self::OwnAhead => "nosi ime ovog računala, a vrijeme u oznaci je ispred njegova sata",
            Self::FromFuture => "ima vrijeme u oznaci predaleko ispred sata ovog računala",
            Self::TimeOutOfRange => "ima vrijeme nastanka izvan godina od 1. do 9999.",
            Self::RecordAhead => "nosi zapis s vremenom predaleko ispred vremena u oznaci",
        })
    }
}

impl std::error::Error for Invalid {}

/// Whether the version is in order on its own, on every computer and at any time. A computer
/// does not write or send one that is not.
pub fn validity(version: &VersionV1, times: &RecordTimes) -> Result<(), Invalid> {
    id_time(version)?;
    lasting(version, times)
}

/// Whether a received version may enter the ledger of the computer named `own_name`.
///
/// `now_ms` is this computer's clock in Unix milliseconds, rounded down, or the time in the
/// last id this computer gave when that is later: a received version is then never from the
/// future next to one written here a moment ago. An older version under this computer's name
/// passes, so a computer that lost its database gets its records back. With an empty
/// `own_name` no version counts as its own.
pub fn check(
    version: &VersionV1,
    own_name: &str,
    now_ms: i64,
    times: &RecordTimes,
) -> Result<(), Invalid> {
    let id_ms = id_time(version)?;
    if !own_name.is_empty() && version.node_id == own_name && id_ms > now_ms {
        return Err(Invalid::OwnAhead);
    }
    if id_ms > now_ms.saturating_add(MAX_AHEAD_MS) {
        return Err(Invalid::FromFuture);
    }
    lasting(version, times)
}

/// The time in the version's id, once its names and the id are in order.
fn id_time(version: &VersionV1) -> Result<i64, Invalid> {
    if version.version_id.is_empty() || version.entity.is_empty() || version.entity_id.is_empty() {
        return Err(Invalid::Missing);
    }
    let id_ms = id_time_ms(&version.version_id).ok_or(Invalid::IdForm)?;
    let channel = version.channel.as_deref().unwrap_or_default();
    if version.node_id.contains('|') || channel.contains('|') {
        return Err(Invalid::AuthorForm);
    }
    Ok(id_ms)
}

/// The reasons that keep a version out for good although its id is in order.
fn lasting(version: &VersionV1, times: &RecordTimes) -> Result<(), Invalid> {
    if !time_in_range(&version.created_at) {
        return Err(Invalid::TimeOutOfRange);
    }
    times.check(version).map_err(|_| Invalid::RecordAhead)
}

/// The seconds from the start of year 1 up to the start of year 10000, in UTC.
const YEARS: std::ops::Range<i64> = -62_135_596_800..253_402_300_800;

fn time_in_range(created_at: &str) -> bool {
    go_time::parse(created_at.as_bytes()).is_some_and(|t| YEARS.contains(&t.unix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{go_raw::RawJson, go_time::GoTime};
    use serde_json::Value;
    use std::collections::BTreeSet;

    const ALL: [(Invalid, &str); 7] = [
        (Invalid::Missing, "bez-oznake"),
        (Invalid::IdForm, "oblik-oznake"),
        (Invalid::AuthorForm, "oblik-autora"),
        (Invalid::OwnAhead, "vlastita-unaprijed"),
        (Invalid::FromFuture, "iz-buducnosti"),
        (Invalid::TimeOutOfRange, "vrijeme-izvan"),
        (Invalid::RecordAhead, "zapis-ispred"),
    ];

    fn outcome(got: Result<(), Invalid>) -> &'static str {
        match got {
            Ok(()) => "prima",
            Err(why) => ALL.iter().find(|(w, _)| *w == why).expect("in ALL").1,
        }
    }

    fn read_kad(v: &VersionV1) -> Option<GoTime> {
        let payload: Value = serde_json::from_slice(v.payload.as_bytes()).ok()?;
        go_time::parse(payload.get("kad")?.as_str()?.as_bytes())
    }

    fn own(node_id: &str, id: &str) -> VersionV1 {
        VersionV1 {
            version_id: id.into(),
            entity: "stavke".into(),
            entity_id: "s-1".into(),
            node_id: node_id.into(),
            ..VersionV1::default()
        }
    }

    #[test]
    fn received_version_vectors_match_go() {
        let v: Value = serde_json::from_str(include_str!("../../../vektori/vektori-knjige.json"))
            .expect("vektori-knjige.json");
        let input = |field: &str| v["ulaz"][field].as_str().unwrap();
        let now = go_time::parse(input("sada").as_bytes()).unwrap();
        let now_ms = now.unix * 1000 + i64::from(now.nanos / 1_000_000);
        assert_eq!(input("poljeVremena"), "kad");
        let mut times = RecordTimes::new();
        times.set(input("vrstaSVremenom"), read_kad);

        let mut outcomes = BTreeSet::new();
        for row in v["provjeraPrimljene"].as_array().unwrap() {
            let text = |field: &str| row[field].as_str().unwrap();
            let mut version = own(text("node_id"), text("version_id"));
            version.entity = text("entity").into();
            version.entity_id = text("entity_id").into();
            version.channel = Some(text("channel").into());
            if let Some(created_at) = row.get("created_at") {
                version.created_at = created_at.as_str().unwrap().into();
            }
            if let Some(payload) = row.get("payload") {
                version.payload = RawJson::from_bytes(payload.as_str().unwrap());
            }
            let got = outcome(check(&version, input("ovajCvor"), now_ms, &times));
            assert_eq!(got, text("ishod"), "{}", text("opis"));
            outcomes.insert(got);

            // Without a clock and a name the same reasons are left, except those two.
            let alone = outcome(validity(&version, &times));
            match got {
                "vlastita-unaprijed" | "iz-buducnosti" => {
                    assert!(!["vlastita-unaprijed", "iz-buducnosti"].contains(&alone));
                }
                _ => assert_eq!(alone, got, "{}", text("opis")),
            }
        }
        assert_eq!(
            outcomes.len(),
            ALL.len() + 1,
            "every outcome is in the vectors"
        );
    }

    #[test]
    fn only_a_lasting_reason_may_be_remembered() {
        let remembered: Vec<_> = ALL.iter().filter(|(w, _)| w.may_be_remembered()).collect();
        assert_eq!(
            remembered,
            [
                &(Invalid::TimeOutOfRange, "vrijeme-izvan"),
                &(Invalid::RecordAhead, "zapis-ispred")
            ]
        );
    }

    #[test]
    fn without_a_name_no_version_is_its_own() {
        // One minute ahead of the clock.
        let version = own("", "0199c82d-aa60-7000-8000-000000000001");
        let now = 1_760_000_000_000;
        assert_eq!(check(&version, "", now, &RecordTimes::new()), Ok(()));
        // The clock at either end does not overflow.
        assert_eq!(check(&version, "", i64::MAX, &RecordTimes::new()), Ok(()));
        assert_eq!(
            check(&version, "", i64::MIN, &RecordTimes::new()),
            Err(Invalid::FromFuture)
        );
    }

    #[test]
    fn a_time_that_cannot_be_read_is_out_of_range() {
        let mut version = own("racunalo-b", "0199c82c-c000-7000-8000-000000000001");
        for bad in ["", "x", "2025-10-09 08:53:20", "10000-01-01T00:00:00Z"] {
            version.created_at = bad.into();
            assert_eq!(
                validity(&version, &RecordTimes::new()),
                Err(Invalid::TimeOutOfRange),
                "{bad}"
            );
        }
    }
}
