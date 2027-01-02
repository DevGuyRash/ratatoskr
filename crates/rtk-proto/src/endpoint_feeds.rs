//! Signed authority-feed pages and their common verification (§3.9, §7.11, §8.5, §19).
use crate::{BurnNotice, EntryHash, FeedHead, KtTreeHead, Scope, Signed, Statement};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_types::{DeviceId, Generation, Outcome, SecretHandleId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// One authority-journal scope that an endpoint has applied through `position`, with an opaque
/// broker-keyed entry anchor in `hash`. A scope without a cursor is read from its first entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedCursor {
    pub scope: Scope,
    pub position: u64,
    pub hash: EntryHash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeedQuery {
    /// Custody's private replay cursor: a control that an earlier page named last, or `u64::MAX` for those
    /// after the signed grants. A normal endpoint asks for no custody evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_after: Option<Seq>,
    pub nonce: [u8; 32],
    pub device: DeviceId,
    pub spaces: Vec<SpaceId>,
    /// The endpoint's durable cursors, one per scope at most, positions above zero.
    pub cursors: Vec<FeedCursor>,
}
// The query is also part of the custodian's durable progress.
impl<'de> Deserialize<'de> for FeedQuery {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            control_after: crate::compat::Newer<Option<Seq>>,
            nonce: [u8; 32],
            device: DeviceId,
            spaces: Vec<SpaceId>,
            cursors: Vec<FeedCursor>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            control_after: fields.control_after.0,
            nonce: fields.nonce,
            device: fields.device,
            spaces: fields.spaces,
            cursors: fields.cursors,
        })
    }
}

impl Statement for FeedQuery {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feed-query", KeyClass::Device)
    }
}

/// Wire-compatible with the SDK's existing feed document. Values are never feed data.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthorityFeeds {
    pub revocation_head: Option<(FeedHead, Timestamp)>,
    pub revoked_tokens: Vec<Vec<u8>>,
    pub burn_head: Option<(FeedHead, Timestamp)>,
    pub tombstones: Vec<Signed<crate::Tombstone>>,
    pub kt_head: Option<KtTreeHead>,
    pub kt_at: Option<Timestamp>,
}
impl Statement for AuthorityFeeds {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feeds/2", KeyClass::Broker)
    }
}
/// A revocation of a secret as the authority journal holds it. The broker does not know whose
/// secret it is, so it says who asked: a holder counts it only from the creator its policy
/// names, in the space the secret was created in (§7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RevokedSecret {
    pub space: SpaceId,
    pub handle: SecretHandleId,
    /// The principal whose verified credential the request carried.
    pub issuer: rtk_types::PrincipalId,
    /// Only the generations up to this one ended; none means the secret, for good.
    pub through: Option<Generation>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct FeedSnapshot {
    /// Present for a single-space custody observation with published grants.
    pub custody: Option<crate::custody::CustodyHead>,
    pub nonce: [u8; 32],
    pub device: DeviceId,
    pub spaces: Vec<SpaceId>,
    /// The query's cursors this snapshot continues from.
    pub after: Vec<FeedCursor>,
    /// Where each scope was read through; the endpoint persists them as its next cursors.
    pub cursors: Vec<FeedCursor>,
    /// Signed heads, present only when every scope was read through its head. A partial
    /// snapshot claims no freshness: the endpoint persists its cursors and asks again.
    pub feeds: Option<Signed<AuthorityFeeds>>,
    /// Portable confirmation of a current home check (§18.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Signed<HomeCheck>>,
    /// Secret revocations journaled after the cursors.
    pub revoked_secrets: Vec<RevokedSecret>,
    /// Burn-feed notices journaled in the queried spaces after the cursors (§8.5).
    pub burns: Vec<BurnNotice>,
    /// The last sequenced positions in query order, omitting spaces closed by restore.
    /// Each position is read after the time the signed
    /// heads carry: who has applied the log up to there has missed no removal and no rotation
    /// sequenced by that time (§3.9, §4.7).
    pub logs: Vec<(SpaceId, Seq)>,
}
impl Statement for FeedSnapshot {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feed-snapshot", KeyClass::Broker)
    }
}

/// Verify against the reader's own challenge and committed prefix. Only the
/// signed heads on a complete page attest freshness. Persist entries and
/// cursors together, after checking that no intervening read won.
pub fn verified<'a>(
    snapshot: &'a Signed<FeedSnapshot>,
    query: &FeedQuery,
    sequencer: &VerifyingKey,
) -> Result<&'a FeedSnapshot, Outcome> {
    let snapshot = snapshot
        .verify(sequencer)
        .map_err(|_| Outcome::SignatureInvalid)?;
    if snapshot.device != query.device
        || snapshot.nonce != query.nonce
        || snapshot.spaces != query.spaces
        || snapshot.after != query.cursors
    {
        return Err(Outcome::SignatureInvalid);
    }
    let mut scopes = std::collections::BTreeSet::new();
    for cursor in &snapshot.cursors {
        if matches!(cursor.scope,Scope::Space(id) if !query.spaces.contains(&id))
            || cursor.position == 0
            || !scopes.insert(cursor.scope)
        {
            return Err(Outcome::SignatureInvalid);
        }
    }
    // Each scope's journal only grows, and what was applied of it stays (§19). This is judged for
    // each scope: the signed head covers whichever spaces were asked about, so it is lower after
    // this device left one, and another one at the same position after it joined one instead.
    for old in &query.cursors {
        let new = snapshot.cursors.iter().find(|new| new.scope == old.scope);
        if new.is_none_or(|new| new.position < old.position) {
            return Err(Outcome::PolicyInputStale);
        }
        if new.is_some_and(|new| new.position == old.position && new.hash != old.hash) {
            return Err(Outcome::PolicyDenied);
        }
    }

    if snapshot
        .revoked_secrets
        .iter()
        .any(|r| !query.spaces.contains(&r.space))
        || snapshot
            .burns
            .iter()
            .any(|b| !query.spaces.contains(&b.space))
    {
        return Err(Outcome::SignatureInvalid);
    }
    if let Some(signed) = &snapshot.feeds {
        signed
            .verify(sequencer)
            .map_err(|_| Outcome::SignatureInvalid)?;
        // A missing length gives no credit for reading a log to its end.
        // Each supplied length must name a distinct space in query order.
        let mut remaining = query.spaces.iter();
        let mut seen = std::collections::BTreeSet::new();
        for (space, _) in &snapshot.logs {
            if !seen.insert(space) || !remaining.any(|asked| asked == space) {
                return Err(Outcome::SignatureInvalid);
            }
        }
    } else if snapshot.cursors == query.cursors {
        return Err(Outcome::PolicyInputStale);
    }
    Ok(snapshot)
}

/// A device listed at its independently pinned home (§4.3, §18.4).
/// The signature covers the full certificate, including custody and issuer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryDevice {
    pub org: rtk_types::OrgId,
    pub certificate: crate::DeviceCertificate,
}

/// A complete home feed response for this device and challenge.
/// It supplies no membership or signing authority. The receipt can be
/// checked independently without exporting the home journal cursors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeCheck {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<DirectoryDevice>,
    pub agreement: [u8; 32],
    pub device: DeviceId,
    pub at: Timestamp,
    /// The signed changes of the home's keys, for an appointed server that knows it by an older
    /// one (§18.4). They prove themselves, so it reads them before it can check this receipt.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub key_changes: Vec<u8>,
    /// The lost server that was this device's home, where the operator who takes over from it signs
    /// this, because no home answers any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<[u8; 32]>,
    /// Whether the home holds the principal of this device on probation (§13.3). A server that was
    /// appointed to a conversation is no home and has nobody else to ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probationary: Option<bool>,
}
impl Statement for HomeCheck {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.home/1", KeyClass::Broker)
    }
}

impl HomeCheck {
    /// A receipt for a different device or a superseded key cannot authorize a post or Add.
    pub fn listed(&self, now: Timestamp) -> Option<&DirectoryDevice> {
        let listed = self.directory.as_ref()?;
        self.current(self.agreement, listed.certificate.device, now)
            .then_some(listed)
    }

    /// All three inputs came from the same observation.
    pub fn current(&self, agreement: [u8; 32], device: DeviceId, now: Timestamp) -> bool {
        use rtk_types::defaults::{
            BURN_SYNC_MAX_STALENESS, KT_MAX_STALENESS, REVOCATION_FEED_FRESHNESS,
        };
        self.agreement == agreement
            && self.device == device
            && [
                REVOCATION_FEED_FRESHNESS,
                BURN_SYNC_MAX_STALENESS,
                KT_MAX_STALENESS,
            ]
            .iter()
            .all(|age| self.at.is_fresh(now, *age))
    }
}
