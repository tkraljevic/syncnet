//! The time a record carries in its payload, checked against the time in the version's id.
//!
//! Some records carry their own time, and an order depends on it: of several decisions
//! about the same thing, the one with the latest time holds. Any computer may put the same
//! payload into a version of its own, with an id that is in order, so checking the id is
//! not enough.
//!
//! A version whose payload time is more than [`MAX_AHEAD_MS`] past the time in its own id
//! is invalid on every computer and for good. The two times are compared with each other,
//! never with the receiver's clock: the outcome is the same everywhere, and does not change
//! when that time comes.
//!
//! The library knows no kinds of records. The program says which entity carries a time and
//! how it is read ([`RecordTimes::set`]). An entity it does not name carries none.
//!
//! A receiver leaves such a version out, takes the rest of the message and goes on. The id
//! is in order, so the version may go into the frontier of refused versions, and its sender
//! does not send it again. A computer does not write such a version either.
//! [`crate::wire::received::check`] makes this check together with the others.
//!
//! Checked against `vektori/vektori-vremena-zapisa.json`, which Go reads too.

use crate::wire::conversation_v1::VersionV1;
use crate::wire::go_time::GoTime;
use std::{collections::BTreeMap, fmt};
use uuid::{Uuid, Variant};

/// How far past the time in the id the payload time may be, in milliseconds (5 minutes).
pub const MAX_AHEAD_MS: i64 = 5 * 60 * 1000;

/// Reads the time a version carries in its payload; `None` when it has none or it cannot
/// be read. The payload may come from anyone. The outcome may depend on the version alone,
/// not on a clock or a database, or two computers would not decide the same.
pub type ReadTime = fn(&VersionV1) -> Option<GoTime>;

/// The version carries a record time too far past the time in its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordAheadOfId;

impl fmt::Display for RecordAheadOfId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("nosi zapis s vremenom predaleko ispred vremena u oznaci")
    }
}

impl std::error::Error for RecordAheadOfId {}

/// Which entities carry a time in their payload, and how it is read.
#[derive(Debug, Clone, Default)]
pub struct RecordTimes(BTreeMap<String, ReadTime>);

impl RecordTimes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Names an entity that carries a time. Every release of the program that knows the
    /// entity has to name it the same way.
    pub fn set(&mut self, entity: impl Into<String>, read: ReadTime) {
        self.0.insert(entity.into(), read);
    }

    /// Checks one version. A version whose id is not a canonical UUIDv7 passes here: it is
    /// refused for its id, which is a separate check.
    pub fn check(&self, version: &VersionV1) -> Result<(), RecordAheadOfId> {
        let Some(read) = self.0.get(&version.entity) else {
            return Ok(());
        };
        let (Some(id_ms), Some(time)) = (id_time_ms(&version.version_id), read(version)) else {
            return Ok(());
        };
        let limit_ms = id_ms + MAX_AHEAD_MS;
        let limit = GoTime {
            unix: limit_ms.div_euclid(1000),
            nanos: u32::try_from(limit_ms.rem_euclid(1000)).expect("below 1000") * 1_000_000,
        };
        if (time.unix, time.nanos) > (limit.unix, limit.nanos) {
            return Err(RecordAheadOfId);
        }
        Ok(())
    }
}

/// The time in a version's id, in Unix milliseconds; `None` when the id is not a canonical
/// UUIDv7 (36 characters, lower case, version 7, variant of RFC 9562).
pub fn id_time_ms(version_id: &str) -> Option<i64> {
    let id = Uuid::try_parse(version_id).ok()?;
    if id.get_version_num() != 7
        || id.get_variant() != Variant::RFC4122
        || id.hyphenated().to_string() != version_id
    {
        return None;
    }
    let mut ms = [0_u8; 8];
    ms[2..].copy_from_slice(&id.as_bytes()[..6]);
    Some(i64::from_be_bytes(ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::go_raw::RawJson;
    use crate::wire::go_time;
    use serde_json::Value;
    use std::collections::BTreeSet;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../vektori/vektori-vremena-zapisa.json"))
            .expect("vektori-vremena-zapisa.json")
    }

    /// The field `kad` of the payload, as the vectors have it.
    fn read_kad(v: &VersionV1) -> Option<GoTime> {
        let payload: Value = serde_json::from_slice(v.payload.as_bytes()).ok()?;
        go_time::parse(payload.get("kad")?.as_str()?.as_bytes())
    }

    fn version(id: &str, entity: &str, payload: &str) -> VersionV1 {
        VersionV1 {
            version_id: id.into(),
            entity: entity.into(),
            entity_id: "z".into(),
            payload: RawJson::from_bytes(payload),
            ..VersionV1::default()
        }
    }

    #[test]
    fn record_time_vectors_match_go() {
        let v = vectors();
        assert_eq!(v["ulaz"]["polje"], "kad");
        assert_eq!(v["ulaz"]["najviseUnaprijedMs"], MAX_AHEAD_MS);
        let mut times = RecordTimes::new();
        times.set(v["ulaz"]["vrsta"].as_str().unwrap(), read_kad);

        let mut outcomes = BTreeSet::new();
        for row in v["primjeri"].as_array().unwrap() {
            let text = |field: &str| row[field].as_str().unwrap();
            let mut version = version(text("version_id"), text("entity"), text("payload"));
            version.archived = row["archived"].as_bool().unwrap();
            let got = match times.check(&version) {
                Ok(()) => "prima",
                Err(RecordAheadOfId) => "zapis-ispred",
            };
            assert_eq!(got, text("ishod"), "{}", text("opis"));
            outcomes.insert(got);
        }
        assert_eq!(outcomes.len(), 2, "both outcomes have to be in the vectors");
    }

    #[test]
    fn library_names_no_entity_itself() {
        let v = vectors();
        for row in v["primjeri"].as_array().unwrap() {
            let version = version(
                row["version_id"].as_str().unwrap(),
                row["entity"].as_str().unwrap(),
                row["payload"].as_str().unwrap(),
            );
            assert_eq!(RecordTimes::new().check(&version), Ok(()));
        }
    }

    #[test]
    fn only_a_canonical_id_has_a_time() {
        let good = "0199c306-6400-7000-8000-000000000001";
        assert_eq!(id_time_ms(good), Some(1_759_913_600_000));
        let mut times = RecordTimes::new();
        times.set("proba", read_kad);
        let far = r#"{"kad":"2100-01-01T00:00:00Z"}"#;
        assert_eq!(
            times.check(&version(good, "proba", far)),
            Err(RecordAheadOfId)
        );
        for bad in [
            "",
            "x",
            "0199C306-6400-7000-8000-000000000001",
            "0199c306640070008000000000000001",
            "{0199c306-6400-7000-8000-000000000001}",
            "urn:uuid:0199c306-6400-7000-8000-000000000001",
            "0199c306-6400-4000-8000-000000000001",
            "0199c306-6400-7000-7000-000000000001",
            "0199c306-6400-7000-c000-000000000001",
        ] {
            assert_eq!(id_time_ms(bad), None, "{bad}");
            assert_eq!(times.check(&version(bad, "proba", far)), Ok(()), "{bad}");
        }
    }
}
