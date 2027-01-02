//! Whose a device name is when two keys carry it (PROTOKOL §7).
//!
//! A membership is signed by the network key or by an admitter, and an admitter may not
//! know that the name is taken. The admitter writes the time of issue itself, so "issued
//! first" does not say reliably whose the name is. In this order, the name belongs to:
//!
//! 1. a key with a valid membership the network key signed;
//! 2. a key the network key ever confirmed under that name, as long as it has any valid
//!    membership, one an admitter renewed too;
//! 3. the key of the membership issued first.
//!
//! Of two keys in the same row the one confirmed earlier has the name. The same rule
//! holds for the membership chosen from the ledger ([`Memberships::holder`]), for the one
//! a device shows in its certificate ([`Memberships::accepts_shown`]) and for the author's
//! signature on a version ([`Memberships::may_sign`]). A device only an admitter let in is
//! not protected from another admitter by this.
//!
//! Checked against `vektori/vektori-imena.json`, which Go wrote.

use crate::identity::{parse_public_key, public_key_to_base64};
use crate::trust::{Instant, Membership, Revocation, RevocationScope, TrustError};
use ed25519_dalek::VerifyingKey;

/// How long after its expiry a membership still holds for the exchange (PROTOKOL §7).
pub const GRACE_SECS: i64 = 30 * 24 * 3600;

/// Rows of the rule, the stronger first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Row {
    ConfirmedNow,
    ConfirmedBefore,
    NotConfirmed,
}

/// The memberships and revocations a device knows, at one moment.
#[derive(Debug, Clone)]
pub struct Memberships<'a> {
    network_pub: VerifyingKey,
    /// In the order of issue.
    all: Vec<Membership>,
    revocations: &'a [Revocation],
    now_unix: i64,
}

impl<'a> Memberships<'a> {
    /// `memberships` are all the ledger has, those of deleted versions too, in the order
    /// of their version ids: of two issued at the same moment the earlier one counts as
    /// issued first. Nothing about them needs checking beforehand. `revocations` are those
    /// whose record id starts with `<vrsta>:<publicKey>:` (PROTOKOL §7).
    pub fn new(
        network_pub: VerifyingKey,
        memberships: Vec<Membership>,
        revocations: &'a [Revocation],
        now_unix: i64,
    ) -> Self {
        let mut all = memberships;
        all.sort_by_key(Membership::issued); // stable
        Self {
            network_pub,
            all,
            revocations,
            now_unix,
        }
    }

    /// The membership that holds for the name: of the key the name belongs to, the one
    /// issued last. `None` when no membership of that name holds.
    pub fn holder(&self, device_id: &str) -> Option<&Membership> {
        let valid = || {
            self.all
                .iter()
                .filter(|m| m.device_id == device_id && self.holds(m))
        };
        // `min_by_key` gives the first of equals, and memberships go in the order of issue.
        let key = &valid().min_by_key(|m| self.precedence(m))?.device_key;
        valid().rfind(|m| m.device_key == *key)
    }

    /// Whether a device that proved `proven` in TLS and showed `shown` in its certificate
    /// is a member under the name in `shown`.
    ///
    /// A membership an admitter signed takes no name from a key this device knows. One the
    /// network key signed is judged as if it already were in the ledger. An application
    /// that keeps its own list of known devices must for the former also check that the
    /// name has no other key there (PROTOKOL §7). `own_id` is this
    /// device's name, which no other device may carry.
    pub fn accepts_shown(&self, own_id: &str, shown: &Membership, proven: &VerifyingKey) -> bool {
        if shown.device_key != public_key_to_base64(proven.as_bytes())
            || shown.device_id == own_id
            || !self.holds(shown)
        {
            return false;
        }
        let same_key = |m: &Membership| m.device_key == shown.device_key;
        if shown.admitter.is_some() {
            return self.holder(&shown.device_id).is_none_or(same_key);
        }
        let mut all = self.all.clone();
        all.push(shown.clone());
        Self::new(self.network_pub, all, self.revocations, self.now_unix)
            .holder(&shown.device_id)
            .is_some_and(same_key)
    }

    /// Whether a version by the author `device_id` may carry a signature by `key` (base64
    /// as Go writes it). The signature itself is checked elsewhere.
    ///
    /// A key the network key confirmed under that name may always, expired and revoked
    /// too: a revocation does not undo versions already signed. A key only an admitter let
    /// in may while the network key has given the name to no other key, while the name is
    /// its own by the rule, or when it had the name at another time.
    pub fn may_sign(&self, device_id: &str, key: &str) -> bool {
        let signed: Vec<&Membership> = self
            .all
            .iter()
            .filter(|m| m.device_id == device_id && self.signature_holds(m))
            .collect();
        let mine: Vec<&Membership> = signed
            .iter()
            .copied()
            .filter(|m| m.device_key == key)
            .collect();
        if mine.is_empty() || mine.iter().any(|m| m.admitter.is_none()) {
            return !mine.is_empty();
        }
        // Memberships of the keys the network key confirmed, those an admitter renewed too.
        let confirmed: Vec<&Membership> = signed
            .iter()
            .copied()
            .filter(|m| {
                signed
                    .iter()
                    .any(|c| c.admitter.is_none() && c.device_key == m.device_key)
            })
            .collect();
        confirmed.is_empty()
            || self.holder(device_id).is_some_and(|m| m.device_key == key)
            || self.had_name(&mine, &confirmed)
    }

    /// The membership a device shows in its certificate: the last one the network key
    /// signed while it has not expired, because it carries the precedence where the name is
    /// not known yet, and otherwise the last one that holds. When none holds, the last one
    /// not revoked.
    pub fn to_show(&self, device_id: &str, key: &VerifyingKey) -> Option<&Membership> {
        let key = public_key_to_base64(key.as_bytes());
        let mine = || {
            self.all.iter().rev().filter(|m| {
                m.device_id == device_id && m.device_key == key && self.signature_holds(m)
            })
        };
        mine()
            .find(|m| {
                m.admitter.is_none() && m.expires_at.instant() > (self.now_unix, 0) && self.holds(m)
            })
            .or_else(|| mine().find(|m| self.holds(m)))
            .or_else(|| mine().find(|m| !self.revoked(m)))
    }

    /// One of `mine`, which an admitter signed, overlaps none of `theirs`. The time an
    /// admitter writes does not prove that the name was had before: only a revocation by
    /// the network key confirms that.
    fn had_name(&self, mine: &[&Membership], theirs: &[&Membership]) -> bool {
        mine.iter().any(|m| {
            let revoked = self.revoked_by_network(m);
            m.issued() <= (self.now_unix, 0)
                && !theirs.iter().any(|t| {
                    let before = revoked.is_some_and(|at| at <= t.issued());
                    !before && self.end(t).is_none_or(|end| m.issued() < end)
                })
        })
    }

    /// When the membership stopped holding: its expiry with the grace period, or an earlier
    /// revocation by the network key. `None` when it has no end.
    fn end(&self, m: &Membership) -> Option<Instant> {
        let (secs, nanos) = m.expires_at.instant();
        let expiry = (!m.expires_at.is_never()).then_some((secs.saturating_add(GRACE_SECS), nanos));
        match (expiry, self.revoked_by_network(m)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The moment the network key first revoked the membership.
    fn revoked_by_network(&self, m: &Membership) -> Option<Instant> {
        self.revocations
            .iter()
            .filter(|r| {
                r.scope() == RevocationScope::Membership
                    && r.signed_by(&self.network_pub)
                    && r.revokes_membership(m, &self.network_pub)
            })
            .map(|r| (r.revoked_at, r.revoked_at_nanos))
            .min()
    }

    /// The row of the membership's key under its name, then the place of the first membership
    /// the network key confirmed it with. The smaller one has the name.
    fn precedence(&self, m: &Membership) -> (Row, usize) {
        let mut confirmed = self
            .all
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.device_id == m.device_id
                    && c.device_key == m.device_key
                    && c.admitter.is_none()
                    && self.signature_holds(c)
                    && !self.revoked(c)
            })
            .peekable();
        let Some(&(first, _)) = confirmed.peek() else {
            return (Row::NotConfirmed, 0);
        };
        let row = if confirmed.any(|(_, c)| self.holds(c)) {
            Row::ConfirmedNow
        } else {
            Row::ConfirmedBefore
        };
        (row, first)
    }

    /// The membership holds now: signature, expiry with the grace period, revocations.
    fn holds(&self, m: &Membership) -> bool {
        let Ok(key) = parse_public_key(&m.device_key) else {
            return false;
        };
        let (expires, nanos) = m.expires_at.instant();
        let now = (self.now_unix, 0);
        let valid = match m.verify_at(&self.network_pub, &key, now) {
            Err(TrustError::Expired) => now < (expires.saturating_add(GRACE_SECS), nanos),
            other => other.is_ok(),
        };
        valid && !self.revoked(m)
    }

    /// The signature holds up to the network key at the moment of issue. Neither expiry nor
    /// revocations are looked at.
    fn signature_holds(&self, m: &Membership) -> bool {
        parse_public_key(&m.device_key)
            .is_ok_and(|key| m.verify_at(&self.network_pub, &key, m.issued()).is_ok())
    }

    fn revoked(&self, m: &Membership) -> bool {
        self.revocations
            .iter()
            .any(|r| r.revokes_membership(m, &self.network_pub))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{
        NetworkKey, Ovlast, REVOCATION_KIND_MEMBERSHIP, REVOCATION_KIND_OVLAST, Validity,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::Value;

    const NOW: i64 = 1_760_000_000;
    const DAY: i64 = 24 * 3600;
    const NAME: &str = "racunalo-x";

    /// The keys are the letters of the vectors, each from its own seed.
    fn key(letter: &str) -> SigningKey {
        let mut seed = [0x50; 32];
        seed[..letter.len()].copy_from_slice(letter.as_bytes());
        SigningKey::from_bytes(&seed)
    }

    fn b64(letter: &str) -> String {
        public_key_to_base64(key(letter).verifying_key().as_bytes())
    }

    fn day(v: &Value) -> i64 {
        NOW + v.as_i64().unwrap() * DAY
    }

    struct Case {
        network: NetworkKey,
        ovlast_from: i64,
        ovlast_for: i64,
    }

    impl Case {
        fn ovlast(&self, admitter: &str) -> Ovlast {
            self.network
                .issue_ovlast(
                    admitter,
                    &key(admitter).verifying_key(),
                    "mreza",
                    self.ovlast_from,
                    self.ovlast_for,
                )
                .unwrap()
        }

        fn membership(&self, v: &Value) -> Membership {
            let letter = v["kljuc"].as_str().unwrap();
            let issued_by = v["izdao"].as_str().unwrap();
            let device = key(letter).verifying_key();
            let from = day(&v["od"]);
            if issued_by != "mreza" {
                let validity = Validity {
                    issued_at: from,
                    valid_for_secs: day(&v["do"]) - from,
                };
                return Membership::admit_as(
                    &key(issued_by),
                    self.ovlast(issued_by),
                    NAME,
                    &device,
                    validity,
                )
                .unwrap();
            }
            let mut m = self
                .network
                .admit_member(
                    NAME,
                    &device,
                    "mreza",
                    Validity {
                        issued_at: from,
                        valid_for_secs: DAY,
                    },
                )
                .unwrap();
            m.expires_at = if v["do"].is_null() {
                crate::trust::Expiry::NEVER
            } else {
                crate::trust::Expiry::from_wire_unix(day(&v["do"]))
            };
            let signature = key("mreza").sign(&m.signed_bytes());
            m.signature = public_signature(&signature.to_bytes());
            m
        }

        fn revocation(&self, v: &Value) -> Revocation {
            let kind = v["vrsta"].as_str().unwrap();
            assert!([REVOCATION_KIND_MEMBERSHIP, REVOCATION_KIND_OVLAST].contains(&kind));
            Revocation {
                id: String::new(),
                kind: kind.to_owned(),
                target_id: NAME.to_owned(),
                public_key: b64(v["kljuc"].as_str().unwrap()),
                issued_at: day(&v["do"]),
                issued_at_nanos: 0,
                revoked_at: day(&v["kad"]),
                revoked_at_nanos: 0,
                revoked_by: v["izdao"].as_str().unwrap().to_owned(),
                signer_key: String::new(),
                signature: String::new(),
            }
            .sign(&key(v["izdao"].as_str().unwrap()))
        }
    }

    fn public_signature(bytes: &[u8]) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        STANDARD.encode(bytes)
    }

    fn vectors() -> (Case, Vec<Value>) {
        let v: Value = serde_json::from_str(include_str!("../../vektori/vektori-imena.json"))
            .expect("vektori-imena.json");
        let (from, to) = (day(&v["ulaz"]["ovlastOd"]), day(&v["ulaz"]["ovlastDo"]));
        let case = Case {
            network: NetworkKey::from_signing_key("mreza", key("mreza")),
            ovlast_from: from,
            ovlast_for: to - from,
        };
        (case, v["primjeri"].as_array().unwrap().clone())
    }

    #[test]
    fn name_vectors_match_go() {
        let (case, rows) = vectors();
        assert!(rows.len() > 100);
        for row in rows {
            let about = row["opis"].as_str().unwrap();
            let list = |field: &str| row[field].as_array().unwrap().clone();
            let memberships: Vec<_> = list("clanstva")
                .iter()
                .map(|m| case.membership(m))
                .collect();
            let revocations: Vec<_> = list("opozivi").iter().map(|r| case.revocation(r)).collect();
            let known = Memberships::new(case.network.public, memberships, &revocations, NOW);

            let holder = known.holder(NAME).map(|m| m.device_key.clone());
            assert_eq!(holder, row["ime"].as_str().map(b64), "{about}: name");

            let signers = list("potpis");
            for letter in ["A", "B", "C"] {
                assert_eq!(
                    known.may_sign(NAME, &b64(letter)),
                    signers.iter().any(|s| s == letter),
                    "{about}: signature by {letter}"
                );
            }
            for shown in list("pokazano") {
                let m = case.membership(&shown["clanstvo"]);
                let proven = parse_public_key(&m.device_key).unwrap();
                // As at Go's door: the key the ledger gives the name to is let in whatever
                // it shows.
                let let_in = holder.as_ref() == Some(&m.device_key)
                    || known.accepts_shown("cvor-a", &m, &proven);
                assert_eq!(
                    let_in,
                    shown["prima"].as_bool().unwrap(),
                    "{about}: shown {shown}"
                );
            }
        }
    }

    #[test]
    fn shown_membership_needs_the_proven_key_and_another_name() {
        let (case, _) = vectors();
        let m = case.membership(&serde_json::json!({"kljuc":"A","izdao":"mreza","od":-10,"do":90}));
        let known = Memberships::new(case.network.public, Vec::new(), &[], NOW);
        let (a, b) = (key("A").verifying_key(), key("B").verifying_key());
        assert!(known.accepts_shown("cvor-a", &m, &a));
        assert!(!known.accepts_shown("cvor-a", &m, &b));
        assert!(!known.accepts_shown(NAME, &m, &a));
    }

    #[test]
    fn shows_the_network_keys_membership_while_it_lasts() {
        let (case, _) = vectors();
        let by_network =
            case.membership(&serde_json::json!({"kljuc":"A","izdao":"mreza","od":-100,"do":50}));
        let renewed = case
            .membership(&serde_json::json!({"kljuc":"A","izdao":"primatelj","od":-10,"do":300}));
        let all = vec![renewed.clone(), by_network.clone()];
        let a = key("A").verifying_key();
        let at = |days: i64| {
            Memberships::new(case.network.public, all.clone(), &[], NOW + days * DAY)
                .to_show(NAME, &a)
                .cloned()
        };
        assert_eq!(at(0), Some(by_network));
        assert_eq!(at(51), Some(renewed.clone()));
        // Expired past the grace period: still the last one not revoked.
        assert_eq!(at(400), Some(renewed));

        let revocation = case.revocation(
            &serde_json::json!({"vrsta":"clanstvo","kljuc":"A","izdao":"mreza","do":0,"kad":0}),
        );
        let revocations = [revocation];
        let known = Memberships::new(case.network.public, all, &revocations, NOW);
        assert_eq!(known.to_show(NAME, &a), None);
    }
}
