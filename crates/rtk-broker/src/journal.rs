//! The broker's journal driver: the authority and execution-evidence journals through
//! `rtk-store`'s journal-first commit protocol, startup repair, and the restore decision.
//!
//! - **Commit (§19, §10.3).** Every authority event and every evidence event goes through
//!   [`rtk_store::commit_journal_first`] directly or via its typed wrappers: validate under
//!   the scope's fence, append at `applied_through + 1` with a generation check, and apply with
//!   the broker's handlers in the same primary transaction that advances `applied_through`. The
//!   requester is acknowledged and the consequence enforced only after that returns: a
//!   revocation ends sessions, a burn's notice is sequenced, an attempt is acknowledged.
//! - **Startup repair (JNL-19-STARTUP-REPAIR).** Before serving anything the broker replays every
//!   journal entry after `applied_through`, for every scope either the journal or the primary's
//!   scope registry names.
//! - **Restore (§19).** Each journal's health is inspected ([`rtk_store::inspect_journal`]);
//!   [`rtk_store::decide_restore`] decides. When either journal is unavailable, has a gap in its
//!   hash chain, or is behind its last witnessed head, the broker is fail-closed (§19 step 3): no
//!   dispatch, admission, claims, links, webhooks, bridge posts, notices, E2/E3 attempts or
//!   authority events; cursor reads only. An incomplete evidence journal also marks every E2/E3
//!   request since the last witnessed head `outcome-unknown: evidence-gap` (step 4). A restore
//!   from a backup (`restored = true`) over a `LocalOnly` authority journal, which can never prove
//!   its completeness, is fail-closed too. Over a complete authority journal and a `LocalOnly`
//!   evidence journal, and in a member's own daemon over two `LocalOnly` journals (§5.1), E2/E3
//!   work and authority changes stay closed while messages flow.
//!   Witness checkpointing of journal heads is `rtk-kt`'s; without configured witnessed
//!   heads, completeness is judged against the primary's applied positions, and the gap window
//!   starts at the epoch (over-marking, never under-marking).
//!
//! Failpoints: `journal.before_append`, `journal.after_append`, `journal.after_domain_write`
//! and `journal.after_apply` (in `rtk-store`), plus `broker.after_authority_commit` before the
//! broker acts on a committed authority event.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::RwLock;

use rtk_crypto::ComputePool;
use rtk_env::log::{Step, note};
use rtk_proto::{AuthorityEvent, EvidenceEvent, JournalEntry, RevocationTarget, Scope};
use rtk_store::{
    AppendOutcome, ApplyFuture, ApplyTxn, EvidenceGap, JournalApplier, JournalHealth, JournalKind,
    JournalStore, PrimaryStore, Qualification, RestoreDecision, RestoreFailure, SequencedTxn,
    SequencerLease, StateTable, StoreError, decide_restore, evidence_gap_id, inspect_journal,
    replay_journal,
};
use rtk_types::{DeviceId, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};
use crate::wire::{decode, encode, state_key};

/// Broker data needed to replay an authority event from the journal alone. Core events that
/// need no supplement retain their original wire encoding; earlier entries remain readable.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuthorityData {
    pub(crate) issuer: Option<Box<rtk_identity::IdentityAuthorityKeyCertificate>>,
    pub(crate) appointment: Option<Box<crate::succession::Appointment>>,
    pub(crate) sequenced_at: Option<Timestamp>,
    /// The position and time of the notice of this decision in its space's log. Nothing but earlier
    /// notices is sequenced there in between, so a restore can issue the same notice again (§19).
    pub(crate) notice: Option<NoticeSlot>,
    /// With an `after-ack` burn: the signed receipts it follows from, as the log publishes them to
    /// the members. A restored log may lack them, and without them nobody can check the burn (§8.6).
    pub(crate) acknowledgments: Option<Vec<rtk_proto::Signed<rtk_proto::Receipt>>>,
    /// With the announcement of a recovery: the principal's devices immediately before it, as the
    /// transparency log and the journal named them, each with its key then. Each may object to it,
    /// also once it is removed (§4.6).
    pub(crate) present: Option<Vec<rtk_proto::DeviceCertificate>>,
    /// Notices that took their place in the log before this decision, and whose place no entry has
    /// named yet. Without them a restore could not tell their positions from lost messages (§19).
    pub(crate) earlier: Vec<Placed>,
    pub(crate) legacy_encoding: bool,
    /// With the first policy of a space: who created it.
    pub(crate) creator: Option<Box<crate::membership::Creator>>,
    pub(crate) retention: Option<rtk_types::RetentionClass>,
    pub(crate) card: Option<crate::authority::StoredCard>,
    pub(crate) credential: Option<rtk_proto::Signed<rtk_proto::PrincipalCredential>>,
    pub(crate) delivery: Option<crate::delivery_outcome::DeliveryHistory>,
    /// The proof of a burn. New entries hold only what [`Burned`] keeps of it; the rest lies beside
    /// them until the space needs it no more (§8.6), and [`Journals::prove`] puts it here.
    pub(crate) burn_proof: Option<BurnProof>,
    pub(crate) burned: Option<crate::compact::Burned>,
    /// With a compaction: the journal positions of the burns it reduced.
    pub(crate) reduced: Option<Vec<u64>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoticeSlot {
    pub(crate) seq: rtk_types::Seq,
    pub(crate) at: Timestamp,
}

/// A notice whose place a later entry names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Placed {
    /// The journal position of the decision it is about: one that was made while the space was
    /// closed. None: the receipts that this very burn follows from.
    pub(crate) decision: Option<u64>,
    pub(crate) slot: NoticeSlot,
}

/// Notices of decisions that no entry has placed yet, until the next decision does.
pub(crate) fn unplaced_key() -> rtk_proto::DedupKey {
    state_key("unplaced-notices", &[])
}

// Proof-free records keep their original schema; proofs use the extended schema.
// This also preserves RCE's decode/re-encode equality for old persisted bytes (§4.2).
impl Serialize for AuthorityData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let legacy = self.legacy_encoding
            && self.issuer.is_none()
            && self.appointment.is_none()
            && self.burn_proof.is_none()
            && self.burned.is_none()
            && self.reduced.is_none()
            && self.retention.is_none()
            && self.acknowledgments.is_none()
            && self.notice.is_none()
            && self.earlier.is_empty()
            && self.creator.is_none()
            && self.present.is_none();
        let mut fields = match legacy {
            true => serializer.serialize_struct(
                "AuthorityDataV1",
                3 + usize::from(self.sequenced_at.is_some()),
            )?,
            false => serializer.serialize_struct(
                "AuthorityDataV2",
                4 + usize::from(self.issuer.is_some())
                    + usize::from(self.appointment.is_some())
                    + usize::from(self.retention.is_some())
                    + usize::from(self.acknowledgments.is_some())
                    + usize::from(self.burned.is_some())
                    + usize::from(self.reduced.is_some())
                    + usize::from(self.notice.is_some())
                    + usize::from(!self.earlier.is_empty())
                    + usize::from(self.present.is_some())
                    + usize::from(self.creator.is_some())
                    + usize::from(self.sequenced_at.is_some()),
            )?,
        };
        if self.acknowledgments.is_some() {
            fields.serialize_field("acknowledgments", &self.acknowledgments)?;
        }
        if let Some(appointment) = &self.appointment {
            fields.serialize_field("appointment", appointment)?;
        }
        if let Some(issuer) = &self.issuer {
            fields.serialize_field("issuer", issuer)?;
        }
        fields.serialize_field("card", &self.card)?;
        if self.creator.is_some() {
            fields.serialize_field("creator", &self.creator)?;
        }
        fields.serialize_field("credential", &self.credential)?;
        fields.serialize_field("delivery", &self.delivery)?;
        if !legacy {
            fields.serialize_field("burn_proof", &self.burn_proof)?;
        }
        if self.burned.is_some() {
            fields.serialize_field("burned", &self.burned)?;
        }
        if self.reduced.is_some() {
            fields.serialize_field("reduced", &self.reduced)?;
        }
        if !self.earlier.is_empty() {
            fields.serialize_field("earlier", &self.earlier)?;
        }
        if self.notice.is_some() {
            fields.serialize_field("notice", &self.notice)?;
        }
        if self.present.is_some() {
            fields.serialize_field("present", &self.present)?;
        }
        if self.retention.is_some() {
            fields.serialize_field("retention", &self.retention)?;
        }
        if self.sequenced_at.is_some() {
            fields.serialize_field("sequenced_at", &self.sequenced_at)?;
        }
        fields.end()
    }
}

// Accept exactly the pre-proof and proof-carrying schemas (architecture §4.2).
// RCE's map decoder still enforces canonical ordering, unique keys and size limits.
impl<'de> Deserialize<'de> for AuthorityData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AuthorityData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("AuthorityData with or without burn_proof")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut issuer = None;
                let mut appointment = None;
                let mut card = None;
                let mut credential = None;
                let mut delivery = None;
                let mut burn_proof = None;
                let mut burned = None;
                let mut reduced = None;
                let mut retention = None;
                let mut sequenced_at = None;
                let mut present = None;
                let mut creator = None;
                let mut notice = None;
                let mut earlier = Vec::new();
                let mut acknowledgments = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "sequenced_at" => sequenced_at = map.next_value()?,
                        "earlier" => {
                            earlier = map.next_value::<Vec<Placed>>()?;
                            if earlier.is_empty() {
                                return Err(serde::de::Error::custom("empty places extension"));
                            }
                        }
                        "notice" => {
                            let value = map.next_value::<Option<NoticeSlot>>()?;
                            if value.is_none() {
                                return Err(serde::de::Error::custom("empty notice extension"));
                            }
                            notice = value;
                        }
                        "acknowledgments" => {
                            let value = map
                                .next_value::<Option<Vec<rtk_proto::Signed<rtk_proto::Receipt>>>>(
                                )?;
                            if value.is_none() {
                                return Err(serde::de::Error::custom("empty receipts extension"));
                            }
                            acknowledgments = value;
                        }
                        "present" => {
                            let value =
                                map.next_value::<Option<Vec<rtk_proto::DeviceCertificate>>>()?;
                            if value.is_none() {
                                return Err(serde::de::Error::custom("empty device extension"));
                            }
                            present = value;
                        }
                        "issuer" => issuer = Some(map.next_value()?),
                        "appointment" => appointment = Some(map.next_value()?),
                        "creator" => {
                            creator = Some(Box::new(
                                map.next_value::<Option<crate::membership::Creator>>()?
                                    .ok_or_else(|| {
                                        serde::de::Error::custom("empty creator extension")
                                    })?,
                            ));
                        }
                        "card" => card = Some(map.next_value()?),
                        "credential" => credential = Some(map.next_value()?),
                        "delivery" => delivery = Some(map.next_value()?),
                        "burn_proof" => burn_proof = Some(map.next_value()?),
                        "burned" => burned = Some(map.next_value::<Option<_>>()?),
                        "reduced" => reduced = Some(map.next_value::<Option<_>>()?),
                        "retention" => {
                            let value = map.next_value::<Option<rtk_types::RetentionClass>>()?;
                            if value.is_none() {
                                return Err(serde::de::Error::custom("empty retention extension"));
                            }
                            retention = value;
                        }
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                &key,
                                &[
                                    "issuer",
                                    "appointment",
                                    "acknowledgments",
                                    "card",
                                    "creator",
                                    "credential",
                                    "delivery",
                                    "burn_proof",
                                    "burned",
                                    "earlier",
                                    "notice",
                                    "present",
                                    "reduced",
                                    "retention",
                                    "sequenced_at",
                                ],
                            ));
                        }
                    }
                }
                if matches!(burned, Some(None)) || matches!(reduced, Some(None)) {
                    return Err(serde::de::Error::custom("empty burn extension"));
                }
                Ok(AuthorityData {
                    burned: burned.flatten(),
                    reduced: reduced.flatten(),
                    issuer,
                    appointment,
                    creator,
                    sequenced_at,
                    notice,
                    earlier,
                    acknowledgments,
                    present,
                    legacy_encoding: burn_proof.is_none(),
                    retention,
                    card: card.ok_or_else(|| serde::de::Error::missing_field("card"))?,
                    credential: credential
                        .ok_or_else(|| serde::de::Error::missing_field("credential"))?,
                    delivery: delivery
                        .ok_or_else(|| serde::de::Error::missing_field("delivery"))?,
                    burn_proof: burn_proof.unwrap_or(None),
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Serialize, Deserialize)]
struct AuthorityRecord {
    event: AuthorityEvent,
    data: AuthorityData,
}

pub(crate) fn authority_body(event: &AuthorityEvent, data: AuthorityData) -> BrokerResult<Vec<u8>> {
    encode(&AuthorityRecord {
        event: event.clone(),
        data,
    })
}

pub(crate) fn authority_record(body: &[u8]) -> BrokerResult<(AuthorityEvent, AuthorityData)> {
    let record: AuthorityRecord = decode(body)?;
    Ok((record.event, record.data))
}

/// The authority event in an entry, or `None` for broker records without a core event:
/// a principal's certified enrollment status, a certificate renewal or a KT publication.
pub(crate) fn recorded_event(body: &[u8]) -> BrokerResult<Option<(AuthorityEvent, AuthorityData)>> {
    if decode::<crate::wire::PrincipalStatusSubmit>(body).is_ok()
        || decode::<crate::kt::KtRecord>(body).is_ok()
        || decode::<crate::org_root::Renewal>(body).is_ok()
    {
        return Ok(None);
    }
    authority_record(body).map(Some)
}

#[cfg(test)]
#[path = "journal_vectors.rs"]
mod vectors;

/// Whether the broker serves, and what it refuses (§19).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServingMode {
    /// Both journals are complete.
    Serving,
    /// Restored from a backup with a complete authority journal, over an execution-evidence
    /// journal that nothing shows to be complete (§19 step 4), or embedded in a member's own
    /// daemon without an independent store (§5.1): the evidence-gap requests are
    /// `outcome-unknown: evidence-gap`, and new E2/E3 attempts and authority events are refused;
    /// messages flow.
    EvidenceGap,
    /// A journal is unavailable, has a gap in its hash chain, or is behind its last witnessed
    /// head, or a backup was restored over an authority journal with no independent store, which
    /// can never show that it is complete (§19 step 3): no dispatch, admission, claims, links, webhooks, bridge posts,
    /// notices, E2/E3 attempts or authority events; cursor reads only.
    FailClosed,
}

/// The last journal heads the witnesses co-signed (§19: "the journal is complete" means its
/// hash chain is unbroken and its head is at or beyond the last witnessed head). Checkpointing
/// journal heads with the witnesses is `rtk-kt`'s; a start (a restore above all) takes the
/// heads kept apart from the broker, from the witnesses or a peer's mirror, and fails closed
/// over a journal behind one of them, or when one does not verify.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessedHeads {
    /// The witnesses and how many independent ones must co-sign a checkpoint.
    pub policy: rtk_kt::WitnessPolicy,
    /// The origin of the log the journal heads are checkpointed in.
    pub origin: String,
    /// That log's key.
    pub log_key: rtk_kt::TransparencyPublicKey,
    /// The authority journal's last witnessed head of each scope.
    pub authority: Vec<rtk_kt::WitnessedJournalHead>,
    /// The execution-evidence journal's.
    pub evidence: Vec<rtk_kt::WitnessedJournalHead>,
}

impl WitnessedHeads {
    /// Authenticate a snapshot and its extension of an already retained snapshot (PRD §19).
    pub(crate) fn check_extension(&self, old: Option<&Self>, now: Timestamp) -> BrokerResult<()> {
        if let Some(old) = old
            && (old.origin != self.origin
                || old.log_key != self.log_key
                || old.policy != self.policy)
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        self.check_positions(old, now)
    }

    /// Every set of positions verifies under its own origin, log key and witnesses. The caller
    /// checked what leads from the ones of `old` to these.
    pub(crate) fn check_positions(&self, old: Option<&Self>, now: Timestamp) -> BrokerResult<()> {
        for (kind, current, previous) in [
            (
                rtk_kt::JournalKind::Authority,
                &self.authority,
                old.map(|old| &old.authority),
            ),
            (
                rtk_kt::JournalKind::Evidence,
                &self.evidence,
                old.map(|old| &old.evidence),
            ),
        ] {
            let mut by_scope = std::collections::BTreeMap::new();
            for head in current {
                if by_scope.insert(head.journal_head.scope, head).is_some() {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                rtk_kt::check_journal_mirror(
                    kind,
                    head,
                    &head.journal_head,
                    &self.policy,
                    &self.origin,
                    &self.log_key,
                    now,
                )?;
            }
            for prior in previous.into_iter().flatten() {
                let next = by_scope
                    .get(&prior.journal_head.scope)
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
                rtk_kt::check_journal_mirror(
                    kind,
                    prior,
                    &next.journal_head,
                    &self.policy,
                    old.map_or(&self.origin, |prior| &prior.origin),
                    old.map_or(&self.log_key, |prior| &prior.log_key),
                    now,
                )?;
            }
        }
        Ok(())
    }

    /// The heads of `kind`'s journal by scope: verified (the checkpoint signed by the log key,
    /// co-signed by enough independent witnesses, and including the head), or not.
    fn verified(
        &self,
        kind: JournalKind,
        now: Timestamp,
    ) -> std::collections::BTreeMap<Scope, Option<rtk_proto::JournalHead>> {
        let (kind, heads) = match kind {
            JournalKind::Authority => (rtk_kt::JournalKind::Authority, &self.authority),
            JournalKind::Evidence => (rtk_kt::JournalKind::Evidence, &self.evidence),
        };
        let mut verified_heads =
            std::collections::BTreeMap::<Scope, Option<rtk_proto::JournalHead>>::new();
        for witnessed in heads {
            let head = witnessed.journal_head;
            let verified = rtk_kt::check_journal_mirror(
                kind,
                witnessed,
                &head,
                &self.policy,
                &self.origin,
                &self.log_key,
                now,
            )
            .is_ok();
            let candidate = verified.then_some(head);
            verified_heads
                .entry(head.scope)
                .and_modify(|previous| {
                    *previous = match (*previous, candidate) {
                        (Some(old), Some(new))
                            if old.position == new.position && old.hash != new.hash =>
                        {
                            None
                        }
                        (Some(old), Some(new)) => Some(if old.position >= new.position {
                            old
                        } else {
                            new
                        }),
                        _ => None,
                    };
                })
                .or_insert(candidate);
        }
        verified_heads
    }
}

/// What whoever runs the broker can do about one of [`RestoreReport::closed_spaces`].
pub const SPACE_CLOSED: &str = "the restored history of this space is incomplete or conflicts with the journal. It can be read and takes nothing new. Before accepting writes anywhere, check for a newer backup. Switching backups later may lose new messages or give one number to different messages. Members can continue in a new space";

/// What the operator says to a loss that journals beside the database cannot rule out (§19 step 3).
#[derive(Clone, Debug)]
pub enum Acceptance {
    /// Nothing yet: serve reads alone and say what there is to accept.
    Ask,
    /// The [`RestoreReport::acceptance`] of the decision that was shown.
    Code(String),
}

/// What a startup found and decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// What the operator repeats to accept this very loss ([`crate::accept_loss`]). Absent where
    /// nothing is missing, and where the journals show that something is: accepting that would
    /// revive what was revoked with the proof of it at hand.
    pub acceptance: Option<String>,
    /// The mode the broker serves in.
    pub mode: ServingMode,
    pub files: crate::blob::FileRecovery,
    /// Every journal problem found, by journal and scope.
    pub failures: Vec<(JournalKind, Scope, RestoreFailure)>,
    /// Every request marked `outcome-unknown: evidence-gap`, by space.
    pub evidence_gaps: Vec<(SpaceId, EvidenceGap)>,
    /// Scopes a restore found in a journal that the witnessed heads do not name: they were
    /// first used after the heads were published. Their chains are unbroken, but only the
    /// journal says that they are whole.
    pub unwitnessed: Vec<(JournalKind, Scope)>,
    /// Spaces that stay closed because the primary lacks ordinary messages from before an entry of
    /// the journals, each with the first missing position. They can be read. All others go on.
    pub closed_spaces: Vec<(SpaceId, rtk_types::Seq)>,
    /// Whether the hosted KT log holds every publication the journal does. While it does not,
    /// the broker serves no part of it.
    pub kt_complete: bool,
}

impl RestoreReport {
    /// The decision that [`Self::acceptance`] stands for, in fixed words (§20.1).
    pub fn loss(&self) -> String {
        let mut text = String::from(
            "The journals of this copy lay beside its database, so they end where the copy does, and nothing can show what happened after it was made. If you accept that loss, the server goes on from the copy:\n\
             - Whoever and whatever was removed or revoked after the copy was made is back, and what was deleted since may be there again. Repeat each removal, revocation and deletion at once.\n\
             - Messages from after the copy are lost here. A device that holds some of them stops in that space until a person there decides.\n\
             - The original never runs again. Two of them would show members two histories.\n",
        );
        match self.evidence_gaps.len() {
            0 => text.push_str("- No request with an effect outside is open in this copy.\n"),
            count => {
                text.push_str(&format!("- Nobody can tell whether these {count} requests took effect. None is ever tried again. Look each one up where it would have had its effect:\n"));
                for (space, gap) in &self.evidence_gaps {
                    text.push_str(&format!(
                        "    request {} in space {space}\n",
                        gap.request_id
                    ));
                }
            }
        }
        for (space, missing) in &self.closed_spaces {
            text.push_str(&format!(
                "- Space {space} stays closed from message {} on, because its history conflicts with the journals.\n",
                missing.0
            ));
        }
        text
    }
}

/// An outstanding read can straddle both marking and clearing a scope.
/// Track completed principal writes as well as still-blocked scopes.
#[derive(Default)]
struct Repairs {
    // One gate per outstanding scope. Wait here before checking out a
    // primary connection, never on the same PostgreSQL progress row.
    blocked: BTreeMap<Scope, Arc<tokio::sync::Mutex<()>>>,
    applied: BTreeMap<PrincipalId, u64>,
}

impl Repairs {
    fn complete(&mut self, scope: Scope) {
        if let Scope::Principal(id) = scope {
            let version = self.applied.entry(id).or_default();
            *version = version.wrapping_add(1);
        }
        self.blocked.remove(&scope);
    }
    fn version(&self, id: PrincipalId) -> u64 {
        self.applied.get(&id).copied().unwrap_or_default()
    }
}

/// The primary store, the two journals and the serving mode.
pub(crate) struct Journals<P, J> {
    pub(crate) primary: P,
    pub(crate) authority: J,
    pub(crate) evidence: J,
    compute: Arc<ComputePool>,
    tracker: tokio_util::task::TaskTracker,
    registered: std::sync::Mutex<BTreeSet<(u8, Scope)>>,
    mode: RwLock<ServingMode>,
    refusal: RwLock<Option<Outcome>>,
    /// Authority scopes whose primary view may be behind their journal (a commit failed after
    /// its append might have landed, and replay could not settle it): nothing reads their
    /// derived state until a replay succeeds.
    unrepaired: std::sync::Mutex<Repairs>,
    /// Set before an E1 append can be attempted, cleared only after apply/repair. Cancellation
    /// retains the mark. Each space actor owns these transitions; startup replays all scopes.
    pending_e1: std::sync::Mutex<BTreeSet<SpaceId>>,
    pub(crate) former: crate::keys::Former,
}

impl<P, J> Journals<P, J> {
    /// The bounded compute pool.
    pub(crate) fn compute(&self) -> &Arc<ComputePool> {
        &self.compute
    }
}

/// The primary-side registry of every scope ever journaled, kept so a restore notices a journal
/// that lost a scope entirely (the journal alone could not say what it no longer has).
const REGISTRY: &str = "broker.scope-registry";

fn kind_tag(kind: JournalKind) -> u8 {
    match kind {
        JournalKind::Authority => 0,
        JournalKind::Evidence => 1,
    }
}

impl<P, J> Journals<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    pub(crate) fn new(
        primary: P,
        authority: J,
        evidence: J,
        compute: Arc<ComputePool>,
        tracker: tokio_util::task::TaskTracker,
    ) -> Self {
        Self {
            primary,
            authority,
            evidence,
            compute,
            tracker,
            registered: std::sync::Mutex::new(BTreeSet::new()),
            mode: RwLock::new(ServingMode::FailClosed),
            refusal: RwLock::new(Some(Outcome::JournalUnavailable)),
            unrepaired: Default::default(),
            pending_e1: std::sync::Mutex::new(BTreeSet::new()),
            former: Default::default(),
        }
    }

    /// The key changes of the servers that wrote these stores (§18.4).
    pub(crate) fn with_former(mut self, former: crate::keys::Former) -> Self {
        self.former = former;
        self
    }

    /// The current serving mode.
    pub(crate) fn mode(&self) -> ServingMode {
        *self.mode.read().unwrap_or_else(|e| e.into_inner())
    }

    fn set_mode(&self, mode: ServingMode) {
        *self.mode.write().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    /// Serve nothing but cursor reads from now on, and refuse the rest with `refusal`.
    pub(crate) fn close(&self, refusal: Outcome) {
        *self.refusal.write().unwrap_or_else(|e| e.into_inner()) = Some(refusal);
        self.set_mode(ServingMode::FailClosed);
    }

    pub(crate) fn restore_refusal(&self) -> Outcome {
        self.refusal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or(Outcome::JournalUnavailable)
    }

    /// Refuse when the broker is fail-closed: everything but cursor reads.
    pub(crate) fn require_not_fail_closed(&self) -> BrokerResult<()> {
        if self.mode() == ServingMode::FailClosed {
            return Err(BrokerError::refused(self.restore_refusal()));
        }
        Ok(())
    }

    /// Refuse an authority event unless both journals are complete.
    pub(crate) fn require_serving(&self) -> BrokerResult<()> {
        if self.mode() != ServingMode::Serving {
            return Err(BrokerError::refused(self.restore_refusal()));
        }
        Ok(())
    }

    fn journal(&self, kind: JournalKind) -> &J {
        match kind {
            JournalKind::Authority => &self.authority,
            JournalKind::Evidence => &self.evidence,
        }
    }

    /// Record `(kind, scope)` in the primary's scope registry before its first append.
    async fn ensure_registered(&self, kind: JournalKind, scope: Scope) -> BrokerResult<()> {
        let entry = (kind_tag(kind), scope);
        if self
            .registered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&entry)
        {
            return Ok(());
        }
        let mut tx = self
            .primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, None)
            .await?;
        let key = state_key(REGISTRY, &[]);
        let mut set: BTreeSet<(u8, Scope)> = match tx.get(key).await? {
            Some(bytes) => decode(&bytes)?,
            None => BTreeSet::new(),
        };
        if set.insert(entry) {
            tx.put(key, encode(&set)?).await?;
            tx.commit().await?;
        } else {
            drop(tx);
        }
        self.registered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(entry);
        Ok(())
    }

    pub(crate) async fn registry(&self) -> BrokerResult<BTreeSet<(u8, Scope)>> {
        match self
            .primary
            .state(
                JournalKind::Authority,
                Scope::Deployment,
                state_key(REGISTRY, &[]),
            )
            .await?
        {
            Some(bytes) => decode(&bytes),
            None => Ok(BTreeSet::new()),
        }
    }

    /// Commit an authority event journal-first and apply it. `validate` runs under the scope's
    /// fence after any catch-up and before the append; nothing is acknowledged before this
    /// returns.
    ///
    /// The durable append is the commit point (§19), so a failure after it (the apply, or the
    /// primary commit) does not mean the event did not happen: the scope is settled from its
    /// journal before answering, and an event the journal holds is answered as committed. When
    /// the scope cannot be settled, it stays blocked (every read of its derived state refuses
    /// `journal-unavailable`) until a replay succeeds, so nothing acts on the stale view.
    pub(crate) async fn commit_authority<V>(
        &self,
        lease: SequencerLease,
        event: &AuthorityEvent,
        validate: V,
    ) -> BrokerResult<AppendOutcome>
    where
        V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    {
        self.commit_authority_keyed(lease, event, event.dedup_key()?, validate)
            .await
    }

    /// [`Journals::commit_authority`] under the deduplication key `key`, for an event whose own
    /// content does not tell one occurrence from the next (a principal listed, unlisted and
    /// listed again): the key names the occurrence, so a retry of it is recognized and a later
    /// one is not mistaken for it.
    pub(crate) async fn commit_authority_keyed<V>(
        &self,
        lease: SequencerLease,
        event: &AuthorityEvent,
        key: rtk_proto::DedupKey,
        validate: V,
    ) -> BrokerResult<AppendOutcome>
    where
        V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    {
        self.commit_authority_data(lease, event, key, AuthorityData::default(), validate)
            .await
    }

    /// Commit a burn. Its proof goes beside the entry, so that it can go when every device of the
    /// space agreed (§8.6). Without `link`, for a message sequenced before links were kept, it stays
    /// in the entry.
    pub(crate) async fn commit_burn<V>(
        &self,
        lease: SequencerLease,
        event: &AuthorityEvent,
        mut data: AuthorityData,
        link: Option<rtk_proto::ChainLink>,
        validate: V,
    ) -> BrokerResult<AppendOutcome>
    where
        V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    {
        let entry = event.dedup_key()?;
        let AuthorityEvent::Burn(notice) = event else {
            return Err(BrokerError::refused(Outcome::Malformed));
        };
        // Whatever it burned by, the log told of its receipts if it had got them all.
        let mut receipts = None;
        if let Some((published, at, said)) =
            self.published_receipts(notice.space, notice.seq).await?
        {
            data.earlier.push(Placed {
                decision: None,
                slot: NoticeSlot {
                    seq: published.seq,
                    at,
                },
            });
            data.acknowledgments = Some(said);
            receipts = Some(published);
        }
        if let Some(link) = link
            && let Some(proof) = data.burn_proof.take()
        {
            let proof = crate::compact::Proof {
                tombstone: proof.0,
                annotation: proof.1,
                acknowledgments: data.acknowledgments.take(),
            };
            let (bytes, burned) = proof.split(link, receipts)?;
            let name = rtk_store::Beside {
                entry,
                digest: burned.proof,
            };
            self.require_serving()?;
            self.authority
                .put_beside(event.scope(), name, bytes)
                .await
                .map_err(journal_error)?;
            data.burned = Some(burned);
        }
        self.commit_authority_data(lease, event, entry, data, validate)
            .await
    }

    pub(crate) async fn commit_authority_data<V>(
        &self,
        lease: SequencerLease,
        event: &AuthorityEvent,
        key: rtk_proto::DedupKey,
        data: AuthorityData,
        validate: V,
    ) -> BrokerResult<AppendOutcome>
    where
        V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    {
        let body = authority_body(event, data)?;
        self.commit_authority_body(lease, event.scope(), key, body, validate)
            .await
    }

    pub(crate) async fn commit_authority_body<V>(
        &self,
        lease: SequencerLease,
        scope: Scope,
        key: rtk_proto::DedupKey,
        body: Vec<u8>,
        validate: V,
    ) -> BrokerResult<AppendOutcome>
    where
        V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    {
        self.require_serving()?;
        self.settle(scope).await?;
        self.ensure_registered(JournalKind::Authority, scope)
            .await?;
        let before = self
            .primary
            .applied_head(JournalKind::Authority, scope)
            .await?
            .position;
        // Keep the scope blocked from before the first possibly durable write until its
        // application is known complete. Dropping this future at any await must not leave a
        // committed suffix invisible to the next operation.
        let writer = self.block_for_commit(scope).await?;
        // Dropping a submitted append future does not recall a SQLite writer
        // or a COMMIT already sent to a server. Keep the scope gate with the
        // operation until application finishes. If the receiver disappears,
        // dropping the returned guard leaves the marker for the next reader.
        let primary = self.primary.clone();
        let authority = self.authority.clone();
        let caller = tokio_util::sync::CancellationToken::new();
        let _cancel = caller.clone().drop_guard();
        let (writer, result) = self
            .tracker
            .spawn(async move {
                let result = rtk_store::commit_journal_first(
                    &primary,
                    &authority,
                    JournalKind::Authority,
                    lease,
                    (scope, key, body),
                    move |tx| {
                        Box::pin(async move {
                            validate(tx).await?;
                            if caller.is_cancelled() {
                                return Err(StoreError::Refused(Outcome::TimedOut));
                            }
                            Ok(())
                        })
                    },
                    &apply_authority::<P::ApplyTxn>,
                )
                .await;
                (writer, result)
            })
            .await
            .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
        let outcome = match result {
            Ok(outcome) => {
                self.repairs().complete(scope);
                drop(writer);
                outcome
            }
            Err(error) => {
                self.replay_authority(scope).await?;
                drop(writer);
                match self.appended(scope, before, key).await? {
                    // Durable in the journal and now applied: committed.
                    Some(entry) => AppendOutcome::Committed(entry.head()),
                    None => return Err(journal_error(error)),
                }
            }
        };
        rtk_env::failpoint!("broker.after_authority_commit")
            .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
        Ok(outcome)
    }

    fn repairs(&self) -> std::sync::MutexGuard<'_, Repairs> {
        self.unrepaired.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Own the gate before publishing it. If the committing future is dropped,
    /// the marker survives but the next waiter can immediately take over replay.
    async fn block_for_commit(
        &self,
        scope: Scope,
    ) -> BrokerResult<tokio::sync::OwnedMutexGuard<()>> {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let owner = gate.clone().lock_owned().await;
        loop {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                self.repairs().blocked.entry(scope)
            {
                slot.insert(gate);
                return Ok(owner);
            }
            // Another event started since this caller's first settle.
            self.settle(scope).await?;
        }
    }

    /// Fast path for a sequencer deciding whether to discover repair dependencies.
    pub(crate) fn has_blocked_scope(&self) -> bool {
        !self.repairs().blocked.is_empty()
    }

    /// Whether `scope`'s derived state may be behind its authority journal.
    pub(crate) fn needs_repair(&self, scope: Scope) -> bool {
        self.repairs().blocked.contains_key(&scope)
    }

    /// Recovery reads must honor burns at their durable commit point even when the primary
    /// cannot apply them. Read the journal itself; unavailable evidence never permits release.
    pub(crate) async fn journaled_burns(
        &self,
        space: SpaceId,
        requested: &BTreeSet<rtk_types::Seq>,
    ) -> BrokerResult<BTreeSet<rtk_types::Seq>> {
        let mut burns = BTreeSet::new();
        let mut from = 1;
        // Keep only this bounded release page, regardless of the space's journal length.
        while burns.len() < requested.len() {
            let entries = self
                .authority
                .read_from(Scope::Space(space), from, 128)
                .await
                .map_err(journal_error)?;
            let Some(last) = entries.last() else { break };
            from = last
                .position()
                .checked_add(1)
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
            for entry in entries {
                if let AuthorityEvent::Burn(notice) = authority_record(entry.body())?.0
                    && requested.contains(&notice.seq)
                {
                    burns.insert(notice.seq);
                }
            }
        }
        Ok(burns)
    }

    /// Share successful repair among waiters. A completed event may already
    /// have been replaced by another one when a waiter wakes up.
    pub(crate) async fn settle(&self, scope: Scope) -> BrokerResult<()> {
        loop {
            let Some(gate) = self.repairs().blocked.get(&scope).cloned() else {
                return Ok(());
            };
            let _owner = gate.lock().await;
            if self
                .repairs()
                .blocked
                .get(&scope)
                .is_some_and(|current| Arc::ptr_eq(current, &gate))
            {
                return self.replay_authority(scope).await;
            }
        }
    }

    /// Request a replay even if no failed local commit marked the scope.
    pub(crate) async fn repair(&self, scope: Scope) -> BrokerResult<()> {
        self.repairs().blocked.entry(scope).or_default();
        self.settle(scope).await
    }

    /// Called only by the gate owner. Apply every authority entry past the
    /// primary's applied position (§19). Failure or cancellation leaves it blocked, and the next
    /// owner goes on behind the last page that this one applied.
    async fn replay_authority(&self, scope: Scope) -> BrokerResult<()> {
        let replayed = loop {
            let page = rtk_store::replay_page(
                &self.primary,
                &self.authority,
                JournalKind::Authority,
                scope,
                &apply_authority::<P::ApplyTxn>,
            )
            .await;
            match page {
                Ok(false) => {}
                Ok(true) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        if replayed.is_ok() {
            self.repairs().complete(scope);
            Ok(())
        } else {
            note!(
                Warn,
                Step::Journal,
                "the authority journal could not be applied; scope blocked",
                space = scope.space(),
                principal = scope.principal(),
                org = scope.org()
            );
            Err(BrokerError::refused(Outcome::JournalUnavailable))
        }
    }

    /// Whether `scope`'s authority journal holds an entry carrying `key`.
    pub(crate) async fn holds(&self, scope: Scope, key: rtk_proto::DedupKey) -> BrokerResult<bool> {
        Ok(self.appended(scope, 0, key).await?.is_some())
    }

    /// A durable append alone is not yet permission to act (§19 steps 3–5).
    pub(crate) async fn applied(
        &self,
        scope: Scope,
        key: rtk_proto::DedupKey,
    ) -> BrokerResult<bool> {
        let Some(entry) = self.appended(scope, 0, key).await? else {
            return Ok(false);
        };
        let head = self
            .primary
            .applied_head(JournalKind::Authority, scope)
            .await?;
        Ok(entry.position() <= head.position)
    }

    async fn appended(
        &self,
        scope: Scope,
        after: u64,
        key: rtk_proto::DedupKey,
    ) -> BrokerResult<Option<JournalEntry>> {
        Ok(self
            .authority
            .find_dedup(scope, key)
            .await
            .map_err(journal_error)?
            .filter(|entry| entry.position() > after))
    }

    /// Settle any durable E1 append before another writer can use its sequence or ledger state.
    pub(crate) async fn repair_evidence(&self, space: SpaceId, acquired: bool) -> BrokerResult<()> {
        if !acquired
            && !self
                .pending_e1
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&space)
        {
            return Ok(());
        }
        replay_journal(
            &self.primary,
            &self.evidence,
            JournalKind::Evidence,
            Scope::Space(space),
            &apply_evidence::<P::ApplyTxn>,
        )
        .await
        .map_err(journal_error)?;
        self.pending_e1
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&space);
        Ok(())
    }

    pub(crate) async fn commit_e1(
        &self,
        lease: SequencerLease,
        record: crate::e1::Record,
        before_state: Vec<u8>,
        before_ledger: Option<Vec<u8>>,
    ) -> BrokerResult<AppendOutcome> {
        // A backup without independent evidence cannot prove an approval still unused.
        self.require_serving()?;
        let space = record.operation.space;
        let scope = Scope::Space(space);
        self.ensure_registered(JournalKind::Evidence, scope).await?;
        let state_key = record.state_key;
        let ledger_key = crate::budget::key(&record.operation.ledger);
        let approvals = record.approvals.clone();
        let key = crate::e1::key(record.item.dedup_key);
        let expected_operation = record.operation.clone();
        let expected_approvals = record.approvals.clone();
        let body = encode(&crate::e1::Envelope { e1: record })?;
        self.pending_e1
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(space);
        let outcome = rtk_store::commit_journal_first(
            &self.primary,
            &self.evidence,
            JournalKind::Evidence,
            lease,
            (scope, key, body),
            move |tx| {
                Box::pin(async move {
                    tx.require_e1().await?;
                    if tx.get_sequenced(StateTable::Registers, state_key).await?
                        != Some(before_state)
                        || tx
                            .get_sequenced(StateTable::LedgerSlices, ledger_key)
                            .await?
                            != before_ledger
                    {
                        return Err(StoreError::Fenced);
                    }
                    for approval in approvals {
                        if tx
                            .get(crate::wire::state_key("approval", &approval.0))
                            .await?
                            .is_some()
                        {
                            return Err(StoreError::Refused(Outcome::PolicyDenied));
                        }
                    }
                    Ok(())
                })
            },
            &apply_evidence::<P::ApplyTxn>,
        )
        .await
        .map_err(journal_error)?;
        self.pending_e1
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&space);
        if let AppendOutcome::Deduplicated(entry) = &outcome {
            let prior: crate::e1::Envelope = decode(entry.body())?;
            if prior.e1.operation != expected_operation || prior.e1.approvals != expected_approvals
            {
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
        }
        Ok(outcome)
    }

    /// §10.6. A duplicate starter is a previously authorized call, never
    /// permission for a second HTTP send under the same attempt number.
    pub(crate) async fn commit_ping(
        &self,
        lease: SequencerLease,
        signed: rtk_proto::Signed<crate::ping_hook::Evidence>,
        pending: Option<Vec<u8>>,
    ) -> BrokerResult<()> {
        self.require_serving()?;
        let scope = Scope::Space(signed.statement.space);
        self.ensure_registered(JournalKind::Evidence, scope).await?;
        let key = crate::ping_hook::key(signed.statement.registration);
        let outcome = rtk_store::commit_journal_first(
            &self.primary,
            &self.evidence,
            JournalKind::Evidence,
            lease,
            (scope, signed.statement.dedup()?, encode(&signed)?),
            move |tx| {
                Box::pin(async move {
                    if let Some(expected) = pending
                        && tx.get_sequenced(StateTable::Registers, key).await? != Some(expected)
                    {
                        return Err(StoreError::Fenced);
                    }
                    Ok(())
                })
            },
            &apply_evidence::<P::ApplyTxn>,
        )
        .await
        .map_err(journal_error)?;
        if matches!(outcome, AppendOutcome::Deduplicated(_)) {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        Ok(())
    }

    /// Commit an execution-evidence event journal-first (§10.3): the attempt is committed when
    /// its append is durable, and only then acknowledged. New attempts are refused unless the
    /// broker is fully serving.
    pub(crate) async fn commit_evidence<V>(
        &self,
        space: SpaceId,
        lease: SequencerLease,
        event: &EvidenceEvent,
        validate: V,
    ) -> BrokerResult<AppendOutcome>
    where
        V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    {
        self.require_not_fail_closed()?;
        if let EvidenceEvent::Attempt(attempt) = event {
            // A request marked by restore stays `outcome-unknown: evidence-gap` until a
            // reconciler resolves it; no executor re-executes it (§10.3).
            let request = attempt.record().statement.request_id;
            rtk_env::log::link(
                Some(request),
                Some(attempt.record().statement.attempt_id),
                None,
            );
            if self
                .primary
                .state(
                    JournalKind::Evidence,
                    Scope::Space(space),
                    evidence_gap_id(request),
                )
                .await?
                .is_some()
            {
                return Err(BrokerError::refused(Outcome::OutcomeUnknown {
                    reason: Some(rtk_types::UnknownReason::EvidenceGap),
                }));
            }
            if self.mode() != ServingMode::Serving {
                // An evidence journal that cannot be shown complete takes no new attempts.
                return Err(BrokerError::refused(self.restore_refusal()));
            }
        }
        self.ensure_registered(JournalKind::Evidence, Scope::Space(space))
            .await?;
        let submitted = event.dedup_key()?;
        rtk_store::commit_evidence_event(
            &self.primary,
            &self.evidence,
            space,
            lease,
            event,
            self.compute.clone(),
            validate,
            &move |tx, entry| evidence_with_slots(tx, entry, None, entry.dedup_key() == submitted),
        )
        .await
        .map_err(journal_error)
    }

    /// Record an admitted device key for standalone disclosures or authorized
    /// resolutions (§7.10, §10.2). The caller checks the corresponding authority.
    pub(crate) async fn admit_evidence_signer(
        &self,
        space: SpaceId,
        lease: SequencerLease,
        device: DeviceId,
        key: rtk_crypto::VerifyingKey,
    ) -> BrokerResult<()> {
        let mut tx = self
            .primary
            .begin_apply(JournalKind::Evidence, Scope::Space(space), Some(lease))
            .await?;
        tx.put(rtk_store::device_key_id(device), key.to_bytes().to_vec())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Read an authority-derived state record (`journal-unavailable` while its scope cannot be
    /// repaired).
    pub(crate) async fn authority_state(
        &self,
        scope: Scope,
        key: rtk_proto::DedupKey,
    ) -> BrokerResult<Option<Vec<u8>>> {
        self.settle(scope).await?;
        Ok(self
            .primary
            .state(JournalKind::Authority, scope, key)
            .await?)
    }

    /// Inside a space write, read on its existing connection. The caller has settled
    /// the dependencies before taking the fence. If a new repair starts meanwhile,
    /// refuse this attempt instead of queuing a second writer behind ourselves.
    pub(crate) async fn authority_at(
        &self,
        tx: Option<&mut P::Txn>,
        scope: Scope,
        key: rtk_proto::DedupKey,
    ) -> BrokerResult<Option<Vec<u8>>> {
        let Some(tx) = tx else {
            return self.authority_state(scope, key).await;
        };
        self.require_settled(scope)?;
        let mut values = tx
            .journal_values(JournalKind::Authority, scope, &[key])
            .await?;
        self.require_settled(scope)?;
        values
            .pop()
            .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))
    }

    fn require_settled(&self, scope: Scope) -> BrokerResult<()> {
        if self.needs_repair(scope) {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        Ok(())
    }

    /// The quiet hours a principal last chose, and when.
    pub(crate) async fn quiet_hours(
        &self,
        principal: PrincipalId,
    ) -> BrokerResult<Option<(Timestamp, Option<rtk_types::QuietHours>)>> {
        self.quiet_hours_at(None, principal).await
    }

    pub(crate) async fn quiet_hours_at(
        &self,
        tx: Option<&mut P::Txn>,
        principal: PrincipalId,
    ) -> BrokerResult<Option<(Timestamp, Option<rtk_types::QuietHours>)>> {
        self.authority_at(tx, Scope::Principal(principal), quiet_hours_key())
            .await?
            .map(|bytes| crate::wire::decode(&bytes))
            .transpose()
    }

    /// Whether `device` (of `principal`) or `principal` is revoked, from the applied authority
    /// journal.
    pub(crate) async fn is_revoked(
        &self,
        principal: PrincipalId,
        device: DeviceId,
    ) -> BrokerResult<bool> {
        self.is_revoked_at(None, principal, device).await
    }

    pub(crate) async fn is_revoked_at(
        &self,
        mut tx: Option<&mut P::Txn>,
        principal: PrincipalId,
        device: DeviceId,
    ) -> BrokerResult<bool> {
        let scope = Scope::Principal(principal);
        let keys = [revoked_device_key(device), revoked_principal_key()];
        loop {
            if tx.is_some() {
                self.require_settled(scope)?;
            } else {
                self.settle(scope).await?;
            }
            let version = self.repairs().version(principal);
            let revoked = if let Some(tx) = tx.as_deref_mut() {
                let values = tx
                    .journal_values(JournalKind::Authority, scope, &keys)
                    .await?;
                if values.len() != keys.len() {
                    return Err(BrokerError::refused(Outcome::JournalUnavailable));
                }
                values.iter().any(Option::is_some)
            } else {
                self.primary
                    .contains_either(JournalKind::Authority, scope, keys)
                    .await?
            };
            if revoked {
                return Ok(true);
            }
            let state = self.repairs();
            if !state.blocked.contains_key(&scope) && state.version(principal) == version {
                return Ok(false);
            }
        }
    }

    /// Startup: repair every scope, inspect both journals against their last witnessed heads
    /// (when given), and decide the serving mode. An error is a start that cannot tell its operator
    /// every evidence gap, so the broker does not serve.
    pub(crate) async fn restore(
        &self,
        restored: bool,
        embedded: bool,
        acceptance: Option<&Acceptance>,
        recovery: &crate::partner_return::Start,
        witnessed: Option<&WitnessedHeads>,
        now: Timestamp,
    ) -> BrokerResult<(RestoreReport, Option<Unjournaled>)> {
        let partner_return = recovery.pending().is_some();
        let restored = restored || partner_return;
        let registry = self.registry().await?;
        // Several checkpoints can expose the same fault in one scope.
        let mut failures = BTreeSet::new();
        let mut healths = Vec::new();
        if let Some(failure) = recovery.failure() {
            failures.insert((JournalKind::Evidence, Scope::Deployment, failure.clone()));
            healths.push((
                JournalKind::Evidence,
                JournalHealth::failed(failure.clone()),
            ));
        }
        let mut unwitnessed = Vec::new();
        // One verified head shows that the bundle is genuine. It was published as a whole, so
        // a scope it does not name did not exist then.
        let anchored = partner_return
            || witnessed.is_some_and(|witnessed| {
                [JournalKind::Authority, JournalKind::Evidence]
                    .into_iter()
                    .any(|kind| witnessed.verified(kind, now).values().any(Option::is_some))
            });
        // Whether the evidence of each scope inspected is complete.
        let mut evidence = std::collections::BTreeMap::new();
        let mut boundaries = std::collections::BTreeMap::new();
        let mut inspected_scopes = BTreeSet::new();
        for kind in [JournalKind::Authority, JournalKind::Evidence] {
            let journal = self.journal(kind);
            let heads = witnessed.map(|w| w.verified(kind, now)).unwrap_or_default();
            // Neither a stale note nor a later checkpoint supersedes an anchor
            // at a different position. Check each on the actual chain.
            let extra = recovery.heads(kind).iter().copied().chain(
                recovery
                    .note
                    .iter()
                    .flat_map(crate::mirror::streams)
                    .filter(|(evidence, _)| *evidence == (kind == JournalKind::Evidence))
                    .map(|(_, head)| head),
            );
            let mut anchors = BTreeMap::<Scope, Vec<rtk_proto::JournalHead>>::new();
            for head in extra {
                if heads.get(&head.scope) != Some(&Some(head)) {
                    let list = anchors.entry(head.scope).or_default();
                    if !list.contains(&head) {
                        list.push(head);
                    }
                }
            }
            // A restored independent journal needs independently retained completeness
            // evidence. An explicitly supplied but incomplete anchor bundle cannot silently
            // downgrade to the local-only exception of §5.1.
            let anchors_required = restored
                && (witnessed.is_some() || journal.qualification() != Qualification::LocalOnly);
            if anchors_required && !anchored {
                failures.insert((kind, Scope::Deployment, RestoreFailure::BehindWitness));
                healths.push((kind, JournalHealth::unavailable()));
            }
            // A scope with a witnessed head is inspected even when neither the journal nor
            // the (possibly older) primary names it any more.
            let mut scopes: BTreeSet<Scope> = registry
                .iter()
                .filter(|(tag, _)| *tag == kind_tag(kind))
                .map(|(_, scope)| *scope)
                .chain(heads.keys().copied())
                .chain(anchors.keys().copied())
                .collect();
            match journal.scopes().await {
                Ok(listed) => scopes.extend(listed),
                Err(error) => {
                    let health = JournalHealth::unreadable(&error);
                    for failure in health.failures() {
                        failures.insert((kind, Scope::Deployment, failure.clone()));
                    }
                    healths.push((kind, health));
                    // Keep the registry and witnessed scopes for reporting even
                    // when this inspection cannot enumerate the store itself.
                    if kind == JournalKind::Evidence {
                        evidence.extend(scopes.into_iter().map(|scope| (scope, false)));
                    }
                    continue;
                }
            }
            inspected_scopes.extend(scopes.iter().copied());
            for scope in scopes {
                let mut anchors_ok = true;
                for &anchor in anchors.get(&scope).into_iter().flatten() {
                    let health = inspect_journal(journal, scope, 0, Some(anchor)).await;
                    anchors_ok &= health.complete();
                    for failure in health.failures() {
                        failures.insert((kind, scope, failure.clone()));
                    }
                    healths.push((kind, health));
                }
                let health = match heads.get(&scope) {
                    // Witness evidence that does not verify cannot show completeness.
                    Some(None) => {
                        failures.insert((kind, scope, RestoreFailure::BehindWitness));
                        healths.push((kind, JournalHealth::unavailable()));
                        if kind == JournalKind::Evidence {
                            evidence.insert(scope, false);
                        }
                        continue;
                    }
                    Some(Some(head)) => self.repair_scope(kind, scope, Some(*head)).await,
                    None => {
                        if anchors_required && !anchors.contains_key(&scope) {
                            unwitnessed.push((kind, scope));
                        }
                        self.repair_scope(kind, scope, None).await
                    }
                };
                for failure in health.failures() {
                    failures.insert((kind, scope, failure.clone()));
                }
                if kind == JournalKind::Evidence {
                    if anchors_ok {
                        if partner_return && health.complete() {
                            boundaries.insert(scope, recovery.frontier(scope));
                        } else if !partner_return && let Some(position) = health.verified_witness()
                        {
                            boundaries.insert(scope, position);
                        }
                    }
                    evidence.insert(scope, anchors_ok && health.complete());
                }
                healths.push((kind, health));
            }
            self.registered
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(registry.iter().copied());
        }
        let mut worst = Vec::new();
        for kind in [JournalKind::Authority, JournalKind::Evidence] {
            let found = healths
                .iter()
                .filter(|(k, _)| *k == kind)
                .find(|(_, h)| !h.complete())
                .map(|(_, h)| h.clone());
            worst.push(match found {
                Some(health) => health,
                // No scope failed: the journal's (empty) deployment scope stands for it, so an
                // unreachable journal still reads as unavailable.
                None => inspect_journal(self.journal(kind), Scope::Deployment, 0, None).await,
            });
        }
        let qualification = |journal: &J| {
            if restored {
                journal.qualification()
            } else {
                // A LocalOnly journal is a failure only for a restore from backup.
                Qualification::Independent {
                    kind: rtk_store::IndependentKind::PostgresSynchronous,
                }
            }
        };
        let decision = decide_restore(
            &worst[0],
            &worst[1],
            qualification(&self.authority),
            qualification(&self.evidence),
            Vec::new(),
        );
        if restored {
            if self.authority.qualification() == Qualification::LocalOnly {
                failures.insert((
                    JournalKind::Authority,
                    Scope::Deployment,
                    RestoreFailure::LocalOnly,
                ));
            }
            if self.evidence.qualification() == Qualification::LocalOnly {
                failures.insert((
                    JournalKind::Evidence,
                    Scope::Deployment,
                    RestoreFailure::LocalOnly,
                ));
            }
        }
        // Whole as far as they go, and only without an independent store that could show the end:
        // that is a person's to accept.
        let acceptance = acceptance.filter(|_| decision.local_only());
        let mode = if acceptance.is_some() {
            // Until the decision itself is known below, and while it was only asked for.
            ServingMode::FailClosed
        } else if !partner_return
            && (decision.evidence_gap_only() || embedded && decision.local_only())
        {
            ServingMode::EvidenceGap
        } else if matches!(decision, RestoreDecision::Serve) {
            ServingMode::Serving
        } else {
            ServingMode::FailClosed
        };
        // Evidence gaps are marked exactly when the execution-evidence journal cannot be shown
        // complete (§19 step 4), not because the authority journal could not.
        let evidence_incomplete = match &decision {
            RestoreDecision::Serve => false,
            RestoreDecision::FailClosed {
                failures: decided, ..
            } => decided
                .iter()
                .any(|(kind, _)| *kind == JournalKind::Evidence),
        };
        let mut spaces = BTreeSet::new();
        for scope in evidence.keys() {
            if let Scope::Space(space) = scope {
                spaces.insert(*space);
            }
        }
        recovery.boundary("scan")?;
        let heads = healths
            .iter()
            .filter_map(|(kind, health)| Some((kind_tag(*kind), health.head()?)))
            .collect::<Vec<_>>();
        if evidence_incomplete || partner_return {
            // A space keeps its requests only where an independent journal shows its evidence
            // whole, and nothing is wrong with the journal as such.
            let mut found = failures.iter().filter(|f| f.0 == JournalKind::Evidence);
            let some_scopes_only = !partner_return
                && found.clone().next().is_some()
                && found.all(|(_, scope, _)| *scope != Scope::Deployment)
                && self.evidence.qualification() != Qualification::LocalOnly;
            spaces.extend(
                self.mark_gaps(some_scopes_only.then_some(&evidence), &boundaries, recovery)
                    .await?,
            );
        }
        // Report the outstanding marks, including those replayed from another
        // server and those made on an earlier, less complete inspection.
        let mut evidence_gaps = Vec::new();
        let mut pending = Unjournaled::new();
        let journaled = acceptance.is_some() || partner_return && mode == ServingMode::Serving;
        for space in spaces {
            let position = if journaled {
                self.primary
                    .applied_head(JournalKind::Evidence, Scope::Space(space))
                    .await?
                    .position
            } else {
                0
            };
            for (request, source) in rtk_store::evidence_marks(&self.primary, space).await? {
                evidence_gaps.push((space, EvidenceGap::new(request)));
                if journaled && source == rtk_store::GapSource::Primary {
                    pending
                        .entry(space)
                        .or_insert_with(|| (position, Vec::new()))
                        .1
                        .push(request);
                }
            }
        }
        // Read back rather than collected: an earlier start may have closed them.
        let mut closed_spaces = Vec::new();
        for scope in inspected_scopes {
            let Scope::Space(space) = scope else { continue };
            let state = self.primary.read_register(space, space_state_key()).await?;
            if let Some(bytes) = state
                && let Some(gap) = decode::<SpaceState>(&bytes)?.gap
            {
                closed_spaces.push((space, gap));
            }
        }
        let code = acceptance.map(|_| {
            let requests: Vec<_> = evidence_gaps
                .iter()
                .map(|(space, gap)| (space, gap.request_id))
                .collect();
            let decision = encode(&(&heads, &requests, &closed_spaces))?;
            let digest = rtk_crypto::sha256(&decision);
            Ok::<_, BrokerError>(data_encoding::HEXLOWER.encode(&digest[..8]))
        });
        let code = code.transpose()?;
        let mode = match (acceptance, &code) {
            (Some(Acceptance::Code(given)), Some(code)) if given == code => {
                note!(
                    Warn,
                    Step::Broker,
                    "the operator accepted that the journals end with this copy",
                    requests = evidence_gaps.len(),
                    closed_spaces = closed_spaces.len()
                );
                ServingMode::Serving
            }
            (Some(Acceptance::Code(_)), _) => {
                return Err(BrokerError::Config(
                    "this copy is not as it was when that code was shown. Repeat --accept-loss without a code and read it again".into(),
                ));
            }
            _ => mode,
        };
        *self.refusal.write().unwrap_or_else(|e| e.into_inner()) =
            decision.refusal().filter(|_| mode != ServingMode::Serving);
        self.set_mode(mode);
        Ok((
            RestoreReport {
                acceptance: code.filter(|_| mode != ServingMode::Serving),
                mode,
                files: Default::default(),
                closed_spaces,
                failures: failures.into_iter().collect(),
                evidence_gaps,
                unwitnessed,
                // `crate::kt::recover` decides, once the journals are repaired.
                kt_complete: false,
            },
            (partner_return || acceptance.is_some()).then_some(pending),
        ))
    }

    /// Burn order need not be send order. An intervening settlement may also
    /// be in the evidence journal, which is applied second. Only on a gap,
    /// index the unapplied, chain-checked suffixes before retrying authority.
    /// Domain writes and applied heads still follow their own journal order.
    /// What neither journal accounts for closes the space (§19): both are complete,
    /// but the primary is older than the messages it lacks.
    async fn replay_out_of_order(
        &self,
        kind: JournalKind,
        space: SpaceId,
    ) -> rtk_store::StoreResult<()> {
        let scope = Scope::Space(space);
        let mut slots = ReplaySlots::default();
        let state = self
            .primary
            .read_register(space, space_state_key())
            .await?
            .map(|bytes| decode::<SpaceState>(&bytes).map_err(store_invalid))
            .transpose()?
            .unwrap_or_default();
        for kind in [JournalKind::Authority, JournalKind::Evidence] {
            let journal = self.journal(kind);
            let applied = self.primary.applied_head(kind, scope).await?;
            // A backup may contain an applied decision whose notice was
            // still waiting for publication. Check the chain through the
            // applied head and index just the notice in that interval.
            let mut cursor =
                if kind == JournalKind::Authority && state.noticed_through < applied.position {
                    match state.noticed_through {
                        0 => rtk_proto::JournalHead::genesis(scope),
                        position => journal
                            .read_from(scope, position, 1)
                            .await?
                            .first()
                            .filter(|entry| entry.position() == position && entry.scope() == scope)
                            .ok_or(StoreError::EvidenceGap)?
                            .head(),
                    }
                } else {
                    applied
                };
            let end = journal.head(scope).await?;
            // Decisions without a place of their own, until a later entry names it.
            let mut unplaced = BTreeMap::new();
            while cursor.position < end.position {
                let entries = journal.read_from(scope, cursor.position + 1, 128).await?;
                let before = cursor.position;
                if kind == JournalKind::Authority {
                    crate::compact::collect(journal, scope, &entries, &mut slots.proofs).await?;
                }
                for entry in entries
                    .iter()
                    .take_while(|entry| entry.position() <= end.position)
                {
                    cursor = rtk_proto::verify_chain(&cursor, std::slice::from_ref(entry))
                        .map_err(store_invalid)?;
                    if cursor.position == applied.position && cursor.hash != applied.hash {
                        return Err(StoreError::EvidenceGap);
                    }
                    if kind == JournalKind::Authority
                        && let Some((event, data)) =
                            recorded_event(entry.body()).map_err(store_invalid)?
                    {
                        for placed in &data.earlier {
                            let slot = match placed.decision {
                                None => ReplaySlot::Receipts(Box::new(entry.clone()), placed.slot),
                                Some(position) => match unplaced.remove(&position) {
                                    Some(decision) => ReplaySlot::Notice(decision, placed.slot),
                                    // Its notice was published before the backup.
                                    None => continue,
                                },
                            };
                            if placed.slot.seq >= state.next_seq {
                                claim(&mut slots, placed.slot.seq, slot);
                            }
                        }
                        match data.notice {
                            Some(slot) if slot.seq < state.next_seq => {}
                            Some(slot) if cursor.position <= applied.position => {
                                let notice = ReplaySlot::Notice(Box::new(entry.clone()), slot);
                                claim(&mut slots, slot.seq, notice);
                            }
                            // Two servers wrote beside each other: a decision that the backup
                            // still had to announce was given this place too.
                            Some(slot) => {
                                if let Some(held) = slots.at.get_mut(&slot.seq) {
                                    *held = ReplaySlot::Contested;
                                }
                            }
                            None => {
                                if notice_of(scope, event, &data)
                                    .map_err(store_invalid)?
                                    .is_some()
                                {
                                    unplaced.insert(cursor.position, Box::new(entry.clone()));
                                }
                            }
                        }
                    }
                    if cursor.position <= applied.position {
                        continue;
                    }
                    let (seq, slot) = match kind {
                        JournalKind::Authority => {
                            let (notice, data) =
                                match authority_record(entry.body()).map_err(store_invalid)? {
                                    (AuthorityEvent::Burn(notice), data) => (notice, data),
                                    (AuthorityEvent::TombstonesCompacted { compaction, .. }, _) => {
                                        slots.covered = Some(compaction);
                                        continue;
                                    }
                                    _ => continue,
                                };
                            let proof = data.burn_proof.or_else(|| {
                                slots.proofs.get(&notice.seq).map(|proof| {
                                    Box::new((proof.tombstone.clone(), proof.annotation.clone()))
                                })
                            });
                            let Some(proof) = proof else {
                                if data.burned.is_some() {
                                    claim(&mut slots, notice.seq, ReplaySlot::Reduced);
                                }
                                continue;
                            };
                            check_burn(scope, &notice, &proof)?;
                            (
                                notice.seq,
                                ReplaySlot::Burn(
                                    proof.1.statement.epoch,
                                    Box::new(proof.0.statement.signed_header),
                                ),
                            )
                        }
                        JournalKind::Evidence => {
                            let Ok(record) = decode::<crate::e1::Envelope>(entry.body()) else {
                                continue;
                            };
                            if record.e1.item.space != space {
                                return Err(StoreError::EvidenceGap);
                            }
                            (record.e1.item.seq, ReplaySlot::Settlement)
                        }
                    };
                    claim(&mut slots, seq, slot);
                }
                if cursor.position == before {
                    return Err(StoreError::EvidenceGap);
                }
            }
            if cursor.hash != end.hash || cursor.generation > end.generation {
                return Err(StoreError::EvidenceGap);
            }
        }
        let slots = Arc::new(slots);
        if kind == JournalKind::Evidence {
            return replay_journal(&self.primary, &self.evidence, kind, scope, &|tx, entry| {
                evidence_with_slots(tx, entry, Some(slots.clone()), false)
            })
            .await;
        }
        replay_journal(&self.primary, &self.authority, kind, scope, &|tx, entry| {
            apply_replayed(tx, entry, Some(slots.clone()))
        })
        .await
    }

    /// Replay one scope past `applied_through` and inspect its chain, against its last
    /// witnessed head when there is one.
    async fn repair_scope(
        &self,
        kind: JournalKind,
        scope: Scope,
        witnessed: Option<rtk_proto::JournalHead>,
    ) -> JournalHealth {
        let journal = self.journal(kind);
        let replayed = match kind {
            JournalKind::Authority => {
                replay_journal(&self.primary, journal, kind, scope, &|tx, entry| {
                    apply_replayed(tx, entry, None)
                })
                .await
            }
            JournalKind::Evidence => {
                replay_journal(
                    &self.primary,
                    journal,
                    kind,
                    scope,
                    &apply_evidence::<P::ApplyTxn>,
                )
                .await
            }
        };
        let replayed = match (scope, replayed) {
            (Scope::Space(space), Err(StoreError::EvidenceGap)) => {
                self.replay_out_of_order(kind, space).await
            }
            (_, result) => result,
        };
        let applied = match self.primary.applied_head(kind, scope).await {
            Ok(head) => head.position,
            Err(_) => return JournalHealth::unavailable(),
        };
        let health = inspect_journal(journal, scope, applied, witnessed).await;
        match replayed {
            Ok(()) => health,
            Err(StoreError::Unavailable) => JournalHealth::unavailable(),
            Err(_) if health.complete() => {
                // Replay refused a suffix the inspection could not see (for example a primary
                // ahead of the journal): never treat that as complete.
                inspect_journal(journal, scope, u64::MAX, witnessed).await
            }
            Err(_) => health,
        }
    }

    /// Mark E2/E3 requests eligible since each space's verified evidence checkpoint.
    /// Without a verified boundary the uncertainty window starts at the epoch.
    async fn mark_gaps(
        &self,
        inspected: Option<&std::collections::BTreeMap<Scope, bool>>,
        boundaries: &std::collections::BTreeMap<Scope, u64>,
        recovery: &crate::partner_return::Start,
    ) -> BrokerResult<BTreeSet<SpaceId>> {
        let claims = self.primary.claims_since(Timestamp::UNIX_EPOCH).await?;
        let spaces: BTreeSet<_> = claims.into_iter().map(|(space, _)| space).collect();
        for &space in &spaces {
            let scope = Scope::Space(space);
            let complete = match inspected.map(|inspected| inspected.get(&scope)) {
                None => false,
                Some(Some(complete)) => *complete,
                // Neither the journal nor the primary names this scope: nothing was attempted.
                Some(None) => self
                    .repair_scope(JournalKind::Evidence, scope, None)
                    .await
                    .complete(),
            };
            if complete {
                continue;
            }
            recovery.boundary("enumerated")?;
            // Register before even a primary-only mark, so an interrupted scan
            // can find it again without depending on the claim still existing.
            self.ensure_registered(JournalKind::Evidence, scope).await?;
            recovery
                .mark(
                    &self.primary,
                    &self.evidence,
                    space,
                    boundaries.get(&scope).copied(),
                )
                .await?;
        }
        Ok(spaces)
    }

    /// The primary records completion only after every append and apply. On
    /// restart replay promotes committed batches before choosing what remains.
    pub(crate) async fn journal_gaps(
        &self,
        space: SpaceId,
        lease: SequencerLease,
        mut after: u64,
        requests: &[RequestId],
    ) -> BrokerResult<()> {
        let scope = Scope::Space(space);
        self.ensure_registered(JournalKind::Evidence, scope).await?;
        // Use the position from before reading the marks. A concurrent
        // reconciliation or another committed batch must invalidate this list.
        for batch in requests.chunks(GAP_BATCH) {
            let body = encode(&GapRecord {
                after,
                evidence_gaps: batch.to_vec(),
            })?;
            let key = state_key("restore-gaps", &body);
            let outcome = rtk_store::commit_journal_first(
                &self.primary,
                &self.evidence,
                JournalKind::Evidence,
                lease,
                (scope, key, body),
                move |tx| {
                    Box::pin(async move {
                        if tx.head().position != after {
                            return Err(StoreError::Fenced);
                        }
                        Ok(())
                    })
                },
                &apply_evidence::<P::ApplyTxn>,
            )
            .await
            .map_err(journal_error)?;
            after = match outcome {
                AppendOutcome::Committed(head) => head.position,
                AppendOutcome::Deduplicated(entry) => entry.position(),
            };
        }
        Ok(())
    }
}

/// The marks of a return that only the primary has.
pub(crate) type Unjournaled = BTreeMap<SpaceId, (u64, Vec<RequestId>)>;

/// A broker-only evidence entry (§19 step 4). Its predecessor distinguishes
/// a new gap after reconciliation from a retry of an interrupted append.
#[derive(Serialize, Deserialize)]
struct GapRecord {
    after: u64,
    evidence_gaps: Vec<RequestId>,
}

const GAP_BATCH: usize = 1024;

pub(crate) fn gap_record(entry: &JournalEntry) -> BrokerResult<Option<Vec<RequestId>>> {
    let Ok(record) = decode::<GapRecord>(entry.body()) else {
        return Ok(None);
    };
    if record.after.checked_add(1) != Some(entry.position())
        || !matches!(entry.scope(), Scope::Space(_))
        || record.evidence_gaps.is_empty()
        || record.evidence_gaps.len() > GAP_BATCH
        || entry.dedup_key() != state_key("restore-gaps", entry.body())
    {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    Ok(Some(record.evidence_gaps))
}

/// PRD §19 steps 3–4. A running node can inherit committed work without a
/// new request. The hint is never a decision: compare actual primary progress,
/// then replay under the primary lock. Only space actors need succession.
pub(crate) async fn recover_pending<P, J>(
    shared: Arc<crate::context::Shared<P, J>>,
    kind: JournalKind,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let follow = async {
        let mut after = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if shared.journals.mode() != ServingMode::Serving {
                continue;
            }
            match recover_page(&shared, kind, after).await {
                Ok(next) => after = next,
                Err(error) => {
                    note!(
                        Warn,
                        Step::Journal,
                        "pending journal applications could not be checked",
                        evidence = kind == JournalKind::Evidence,
                        outcome = rtk_types::HasOutcome::outcome(&error),
                        development_detail = rtk_env::log::causes(&error)
                    )
                }
            }
        }
    };
    tokio::select! {
        () = shared.cancel.cancelled() => {}
        () = follow => {}
    }
}

async fn recover_page<P, J>(
    shared: &Arc<crate::context::Shared<P, J>>,
    kind: JournalKind,
    after: Option<Scope>,
) -> BrokerResult<Option<Scope>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    const PAGE: usize = 128;
    let journals = &shared.journals;
    let journal = journals.journal(kind);
    let page = journal.pending_applications(after, PAGE).await?;
    if page.is_empty() {
        return Ok(None);
    }
    use futures::StreamExt;
    use std::time::Duration;
    // A slow scope gives its worker up after its time and keeps what it applied until then, so it
    // gets there in the end and the others get their turn meanwhile. Bound concurrency too:
    // replay must leave primary connections available for ordinary traffic.
    let next = if page.len() == PAGE {
        page.last().map(|row| row.0)
    } else {
        None
    };
    let mut checks = futures::stream::iter(page)
        .map(|(scope, position)| async move {
            let check = async {
                let applied = journals.primary.applied_head(kind, scope).await?.position;
                if position.is_some_and(|wanted| applied >= wanted) {
                    return Ok(Some(applied));
                }
                // An object-store intent can precede the head CAS. Never trigger
                // space succession on an orphan, or retire the future position.
                if journal.head(scope).await?.position <= applied {
                    return Ok(Some(applied));
                }
                if !matches!(scope, Scope::Space(_)) && kind == JournalKind::Authority {
                    // Exactly as at startup, replay cannot append and takes no generation.
                    // In particular another broker's KT scope determines its tenure.
                    let lock = shared.scope_lock(scope);
                    if let Ok(_guard) = lock.try_lock() {
                        journals.repair(scope).await?;
                    }
                }
                Ok::<_, BrokerError>(None)
            };
            (
                scope,
                tokio::time::timeout(Duration::from_secs(4), check).await,
            )
        })
        .buffer_unordered(4);
    let mut done = Vec::new();
    let mut spaces = BTreeSet::new();
    while let Some((scope, result)) = checks.next().await {
        match result {
            Ok(Ok(Some(position))) => done.push((scope, position)),
            Ok(Ok(None)) => {
                if matches!(scope, Scope::Space(_)) {
                    spaces.insert(scope);
                }
            }
            Ok(Err(error)) => {
                note!(
                    Warn,
                    Step::Journal,
                    "journal application will be retried",
                    evidence = kind == JournalKind::Evidence,
                    space = scope.space(),
                    principal = scope.principal(),
                    org = scope.org(),
                    outcome = rtk_types::HasOutcome::outcome(&error),
                    development_detail = rtk_env::log::causes(&error)
                )
            }
            Err(_) => note!(
                Warn,
                Step::Journal,
                "journal application timed out and will be retried",
                evidence = kind == JournalKind::Evidence,
                space = scope.space(),
                principal = scope.principal(),
                org = scope.org()
            ),
        }
    }
    if !done.is_empty()
        && let Err(error) = journal.acknowledge_applications(&done).await
    {
        note!(
            Warn,
            Step::Journal,
            "applied positions will be checked again",
            evidence = kind == JournalKind::Evidence,
            outcome = rtk_types::HasOutcome::outcome(&error),
            development_detail = rtk_env::log::causes(&error)
        );
    }
    // Only a space actor can move the sequencer fences and reload its view.
    // A busy actor leaves the hint for another pass.
    if !spaces.is_empty() {
        let available = match shared.leases.available(spaces).await {
            Ok(scopes) => scopes,
            Err(error) => {
                note!(
                    Warn,
                    Step::Journal,
                    "space recovery will be retried",
                    evidence = kind == JournalKind::Evidence,
                    outcome = rtk_types::HasOutcome::outcome(&error),
                    development_detail = rtk_env::log::causes(&error)
                );
                return Ok(next);
            }
        };
        for scope in available {
            if let Scope::Space(space) = scope {
                let _ = crate::space::handle(shared, space).submit(
                    crate::space::Command::Repair,
                    rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
                );
            }
        }
    }
    Ok(next)
}

fn journal_error(error: StoreError) -> BrokerError {
    match error {
        StoreError::Invalid(_)
        | StoreError::Newer(_)
        | StoreError::Forged(_)
        | StoreError::Medium { sent: false, .. }
        | StoreError::Backend(_) => BrokerError::refused(Outcome::JournalUnavailable),
        other => BrokerError::from(other),
    }
}

/// The state key a device revocation is recorded under (in the principal's scope).
pub(crate) fn revoked_device_key(device: DeviceId) -> rtk_proto::DedupKey {
    state_key("revoked-device", device.as_bytes())
}

/// The state key the removal of a device from its principal is recorded under (in the principal's
/// scope).
pub(crate) fn removed_device_key(device: DeviceId) -> rtk_proto::DedupKey {
    state_key("device-removed", device.as_bytes())
}

/// The state key a principal revocation is recorded under (in the principal's scope).
pub(crate) fn revoked_principal_key() -> rtk_proto::DedupKey {
    state_key("revoked-principal", &[])
}

/// The removal of a device that an identity record carries, signed as the record says.
pub(crate) fn removal_in(
    event: &AuthorityEvent,
) -> Option<rtk_proto::Signed<rtk_identity::DeviceSetRemoval>> {
    use rtk_identity::{DeviceSetChange, IdentityRecord};
    let AuthorityEvent::IdentityRecord { record, .. } = event else {
        return None;
    };
    match IdentityRecord::decode(record) {
        Ok(IdentityRecord::DeviceSet(DeviceSetChange::Removed { removal, signer }))
            if removal.verify(&signer).is_ok() =>
        {
            Some(removal)
        }
        _ => None,
    }
}

/// The revocation that a removal amounts to, for whoever does not read the principal's journal.
pub(crate) fn revocation_by(
    removal: &rtk_proto::Signed<rtk_identity::DeviceSetRemoval>,
) -> BrokerResult<AuthorityEvent> {
    let digest = rtk_proto::tagged_digest("ratatoskr.authority.device-removal", removal)?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    let removal = &removal.statement;
    Ok(AuthorityEvent::Revocation {
        id: rtk_proto::RevocationId::from_bytes(id),
        target: RevocationTarget::Device {
            principal: removal.principal,
            device: removal.device,
        },
        compromised_since: None,
        at: removal.removed_at,
    })
}

/// Only for identity entries journaled with a verified credential as revocations.
pub(crate) fn identity_revocation(event: &AuthorityEvent) -> BrokerResult<Option<AuthorityEvent>> {
    if let Some(removal) = removal_in(event) {
        return revocation_by(&removal).map(Some);
    }
    if let AuthorityEvent::IdentityRecord { record, .. } = event
        && let Ok(rtk_identity::IdentityRecord::Expulsion { expulsion, .. }) =
            rtk_identity::IdentityRecord::decode(record)
    {
        let mut id = [0; 16];
        id.copy_from_slice(&event.dedup_key()?.0[..16]);
        return Ok(Some(AuthorityEvent::Revocation {
            id: rtk_proto::RevocationId::from_bytes(id),
            target: expulsion.statement.target(),
            compromised_since: None,
            at: expulsion.statement.at,
        }));
    }
    Ok(None)
}

pub(crate) fn revocation_state(target: &RevocationTarget) -> (Scope, rtk_proto::DedupKey) {
    let key = match target {
        RevocationTarget::Device { device, .. } => revoked_device_key(*device),
        RevocationTarget::Principal(_) => revoked_principal_key(),
        RevocationTarget::Secret { handle, .. } => state_key("revoked-secret", handle.as_bytes()),
        RevocationTarget::SecretThrough {
            handle, through, ..
        } => state_key(
            "ended-secret-generations",
            &[handle.as_bytes().as_slice(), &through.0.to_be_bytes()].concat(),
        ),
        RevocationTarget::ExternalBinding { key, .. } => {
            state_key("revoked-binding", key.as_bytes())
        }
    };
    let scope = match target {
        RevocationTarget::Device { principal, .. }
        | RevocationTarget::ExternalBinding { principal, .. }
        | RevocationTarget::Principal(principal) => Scope::Principal(*principal),
        RevocationTarget::Secret { space, .. } | RevocationTarget::SecretThrough { space, .. } => {
            Scope::Space(*space)
        }
    };
    (scope, key)
}

/// The state key of a space's current broker-enforced policy.
pub(crate) fn policy_key() -> rtk_proto::DedupKey {
    state_key("policy", &[])
}

/// The state key of a principal's broker-enforced consent filter.
pub(crate) fn consent_filter_key() -> rtk_proto::DedupKey {
    state_key("consent-filter", &[])
}

/// The state key of a principal's quiet hours.
fn quiet_hours_key() -> rtk_proto::DedupKey {
    state_key("quiet-hours", &[])
}

/// The state key of a principal's visibility (in the principal's scope).
pub(crate) fn visibility_key() -> rtk_proto::DedupKey {
    state_key("visibility", &[])
}

/// The state key of a principal's directory card (in the principal's scope).
pub(crate) fn card_key() -> rtk_proto::DedupKey {
    state_key("card", &[])
}

/// The state key of a link's end (in its space's scope).
pub(crate) fn link_ended_key(link: rtk_types::LinkId) -> rtk_proto::DedupKey {
    state_key("link-ended", link.as_bytes())
}

/// The state key of a registration's removal (in its space's scope).
pub(crate) fn registration_removed_key(
    registration: rtk_types::RegistrationId,
) -> rtk_proto::DedupKey {
    state_key("registration-removed", registration.as_bytes())
}

pub(crate) fn registration_owner_key(
    registration: rtk_types::RegistrationId,
) -> rtk_proto::DedupKey {
    state_key("registration-owner", registration.as_bytes())
}

/// The state key of a burn record.
pub(crate) fn burn_key(seq: rtk_types::Seq) -> rtk_proto::DedupKey {
    state_key("burn", &seq.0.to_be_bytes())
}

/// The key of a space's sequencing state in its `Registers` table.
pub(crate) fn space_state_key() -> rtk_proto::DedupKey {
    state_key("space-state", &[])
}

/// A space's sequencing state, read and written under its fence in every sequenced
/// transaction (§19: decisions re-read stored state under the lock).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct SpaceState {
    /// The next sequence number (mirrors the store's own counter; checked on every append).
    pub(crate) next_seq: rtk_types::Seq,
    /// Sequence of the last wake checkpoint, changed atomically with its contents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) wake_seq: Option<rtk_types::Seq>,
    /// The space's current MLS epoch.
    pub(crate) epoch: u64,
    /// The roster version: bumped by every membership commit.
    pub(crate) roster_version: u64,
    /// The policy generation in force.
    pub(crate) policy_generation: rtk_types::Generation,
    /// The authority-journal position through which notices have been sequenced.
    pub(crate) noticed_through: u64,
    /// The latest controls of members that could change authority when they were sequenced. A space
    /// without any keeps the shape stored before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) changes: Option<AuthorityChanges>,
    /// The latest message whose header says `op_class: control` ([`ControlEntry`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) controls: Option<rtk_types::Seq>,
    /// An executor spending approvals must have checked through this withdrawal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) approval_revocation: Option<rtk_types::Seq>,
    /// The time of the latest item. Members judge an item by its time, so times never go back
    /// ([`Self::stamp`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_at: Option<Timestamp>,
    /// Messages, roster commits and completed acknowledgments change the
    /// inputs of a retention scan. Notices emitted by the scan itself do not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retention_revision: Option<u64>,
    /// Latest signed raise position and the highest unpublished floor (§8.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pending_floor: Option<(rtk_types::Seq, rtk_types::DurationMs)>,
    /// Last sealed authority edit that could restrict an existing budget (§14.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) spend_after: Option<rtk_types::Seq>,
    /// The first position a restore could not account for. The space takes nothing new from then
    /// on: some member may hold what the primary lacks (§19). Only another primary ends this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) gap: Option<rtk_types::Seq>,
}

impl SpaceState {
    pub(crate) fn check_approvals_through(
        &self,
        through: Option<rtk_types::Seq>,
    ) -> rtk_store::StoreResult<()> {
        if through < self.approval_revocation || through.is_some_and(|seq| seq >= self.next_seq) {
            note!(
                Refused,
                Step::Policy,
                "approval check must cover sequenced withdrawals",
                outcome = Outcome::PolicyInputStale
            );
            return Err(StoreError::Refused(Outcome::PolicyInputStale));
        }
        Ok(())
    }

    /// Nothing known accounts for `next_seq`. Without `slots` the journals were not asked yet.
    fn missing(&mut self, slots: Option<&ReplaySlots>) -> rtk_store::StoreResult<()> {
        if slots.is_none() {
            return Err(StoreError::EvidenceGap);
        }
        self.gap = Some(self.next_seq);
        Ok(())
    }

    pub(crate) fn retention_version(&self) -> (rtk_types::Generation, Option<u64>) {
        (self.policy_generation, self.retention_revision)
    }

    pub(crate) fn retention_changed(&mut self) -> BrokerResult<()> {
        self.retention_revision = Some(
            self.retention_revision
                .unwrap_or_default()
                .checked_add(1)
                .ok_or(BrokerError::refused(Outcome::Overloaded))?,
        );
        Ok(())
    }

    pub(crate) fn time(&self, now: Timestamp) -> Timestamp {
        self.last_at.map_or(now, |last| last.max(now))
    }

    /// The time of the next item, sequenced at `now`: a clock that was set back, or another broker's
    /// that runs behind, must not date it before the one it follows.
    pub(crate) fn stamp(&mut self, now: Timestamp) -> Timestamp {
        let at = self.time(now);
        self.last_at = Some(at);
        at
    }
}

impl<'de> Deserialize<'de> for SpaceState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            next_seq: rtk_types::Seq,
            epoch: u64,
            roster_version: u64,
            policy_generation: rtk_types::Generation,
            noticed_through: u64,
            #[serde(default)]
            changes: crate::wire::compat::Newer<Option<AuthorityChanges>>,
            #[serde(default)]
            controls: crate::wire::compat::Newer<Option<rtk_types::Seq>>,
            #[serde(default)]
            approval_revocation: crate::wire::compat::Newer<Option<rtk_types::Seq>>,
            #[serde(default)]
            last_at: crate::wire::compat::Newer<Option<Timestamp>>,
            #[serde(default)]
            wake_seq: crate::wire::compat::Newer<Option<rtk_types::Seq>>,
            #[serde(default)]
            retention_revision: crate::wire::compat::Newer<Option<u64>>,
            #[serde(default)]
            pending_floor:
                crate::wire::compat::Newer<Option<(rtk_types::Seq, rtk_types::DurationMs)>>,
            #[serde(default)]
            spend_after: crate::wire::compat::Newer<Option<rtk_types::Seq>>,
            #[serde(default)]
            gap: crate::wire::compat::Newer<Option<rtk_types::Seq>>,
        }
        let fields: Fields = crate::wire::compat::fields(deserializer)?;
        Ok(Self {
            next_seq: fields.next_seq,
            epoch: fields.epoch,
            roster_version: fields.roster_version,
            policy_generation: fields.policy_generation,
            noticed_through: fields.noticed_through,
            changes: fields.changes.0,
            controls: fields.controls.0,
            approval_revocation: fields.approval_revocation.0,
            last_at: fields.last_at.0,
            wake_seq: fields.wake_seq.0,
            retention_revision: fields.retention_revision.0,
            pending_floor: fields.pending_floor.0,
            spend_after: fields.spend_after.0,
            gap: fields.gap.0,
        })
    }
}

/// One message whose header says `op_class: control`, with the position of the one before it: the
/// chain a custodian's feed page is read from, so that no stop can be left out of it (§7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ControlEntry {
    pub(crate) mark: rtk_proto::custody::ControlMark,
    pub(crate) previous: Option<rtk_types::Seq>,
}

/// Where the chain's entry for `seq` is kept.
pub(crate) fn control_key(seq: rtk_types::Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("control-mark", &seq.0.to_be_bytes())
}

/// Where the position of the control after the one at `seq` is kept, and that of the first at 0.
pub(crate) fn next_control_key(seq: rtk_types::Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("control-next", &seq.0.to_be_bytes())
}

/// Where the latest control that may have changed authority was sequenced, and the latest one of any
/// other device: what a commit has to have seen, whoever its committer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuthorityChanges {
    pub(crate) last: (rtk_types::Seq, DeviceId),
    pub(crate) other: Option<(rtk_types::Seq, DeviceId)>,
}

impl AuthorityChanges {
    /// `device` sent one at `seq`, after all of `earlier`.
    pub(crate) fn then(earlier: Option<Self>, seq: rtk_types::Seq, device: DeviceId) -> Self {
        let other = earlier.and_then(|earlier| {
            if earlier.last.1 == device {
                earlier.other
            } else {
                Some(earlier.last)
            }
        });
        Self {
            last: (seq, device),
            other,
        }
    }
    /// Where the latest one of a device other than `committer` is.
    pub(crate) fn beside(&self, committer: DeviceId) -> Option<rtk_types::Seq> {
        if self.last.1 == committer {
            self.other.map(|(seq, _)| seq)
        } else {
            Some(self.last.0)
        }
    }
}

impl Default for SpaceState {
    fn default() -> Self {
        Self {
            next_seq: rtk_types::Seq(1),
            epoch: 0,
            roster_version: 0,
            policy_generation: rtk_types::Generation(0),
            noticed_through: 0,
            changes: None,
            controls: None,
            approval_revocation: None,
            last_at: None,
            wake_seq: None,
            retention_revision: None,
            pending_floor: None,
            spend_after: None,
            gap: None,
        }
    }
}

/// What the evidence apply handler keeps of an attempt (the broker-visible metadata only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AttemptSummary {
    pub(crate) request: rtk_types::RequestId,
    pub(crate) effect_id: rtk_types::EffectId,
    pub(crate) claim_generation: rtk_types::Generation,
    pub(crate) executor: DeviceId,
    pub(crate) effect_class: rtk_types::EffectClass,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    external_delivery: bool,
}

pub(crate) fn store_invalid(error: impl std::fmt::Display) -> StoreError {
    StoreError::Invalid(error.to_string())
}

pub(crate) fn store_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
    rtk_codec::to_vec(value).map_err(store_invalid)
}

/// Check the proposed position again under the journal append fence.
pub(crate) async fn notice_state(
    tx: &mut impl ApplyTxn,
    expected: Option<rtk_types::Seq>,
) -> rtk_store::StoreResult<SpaceState> {
    let stale = || StoreError::Refused(Outcome::PolicyInputStale);
    let bytes = tx
        .get_sequenced(StateTable::Registers, space_state_key())
        .await?
        .ok_or_else(stale)?;
    let state: SpaceState = rtk_codec::from_slice(&bytes).map_err(store_invalid)?;
    if state.gap.is_none().then_some(state.next_seq) != expected {
        return Err(stale());
    }
    Ok(state)
}

/// What the unapplied journal entries say of positions the primary lacks.
pub(crate) enum ReplaySlot {
    Burn(u64, Box<rtk_proto::SignedHeader>),
    /// A burn whose tombstone was reduced, so that only the range it lies in accounts for it.
    Reduced,
    /// The notice of the decision in this entry.
    Notice(Box<JournalEntry>, NoticeSlot),
    /// The receipts that the burn in this entry follows from.
    Receipts(Box<JournalEntry>, NoticeSlot),
    Settlement,
    /// Two entries name the position for different items, so neither accounts for it.
    Contested,
}

#[derive(Default)]
pub(crate) struct ReplaySlots {
    at: BTreeMap<rtk_types::Seq, ReplaySlot>,
    /// The proofs that still lie beside the burns, by the message they burned.
    proofs: BTreeMap<rtk_types::Seq, crate::compact::Proof>,
    /// The last range whose tombstones were reduced. Its sender chains rest on these heads.
    covered: Option<Box<rtk_proto::Compaction>>,
}

impl ReplaySlots {
    pub(crate) fn covered(&self) -> Option<&rtk_proto::Compaction> {
        self.covered.as_deref()
    }
    fn get(&self, seq: &rtk_types::Seq) -> Option<&ReplaySlot> {
        self.at.get(seq)
    }
}

fn claim(slots: &mut ReplaySlots, seq: rtk_types::Seq, slot: ReplaySlot) {
    slots
        .at
        .entry(seq)
        .and_modify(|held| *held = ReplaySlot::Contested)
        .or_insert(slot);
}

fn check_burn(
    scope: Scope,
    notice: &rtk_proto::BurnNotice,
    proof: &(
        rtk_proto::Signed<rtk_proto::Tombstone>,
        rtk_proto::SignedAnnotation,
    ),
) -> rtk_store::StoreResult<()> {
    let tombstone = &proof.0.statement;
    if scope != Scope::Space(notice.space)
        || tombstone.notice().map_err(store_invalid)? != *notice
        || proof.1.statement.message_ref() != tombstone.message_ref().map_err(store_invalid)?
    {
        return Err(StoreError::EvidenceGap);
    }
    Ok(())
}

/// An assigned number is no proof of what occupied earlier slots (§19).
/// Account for intervening senders in sequence order. The caller's burn or
/// append raises the SQL counter in this same transaction.
///
/// Without `slots` a missing position is an [`StoreError::EvidenceGap`]. With them everything the
/// journals say is known, so it closes the space for good: `gap` in the returned state, which the
/// caller stores. A replayed entry still takes effect there but adds nothing to the log.
pub(crate) async fn replay_state(
    tx: &mut impl ApplyTxn,
    seq: rtk_types::Seq,
    slots: Option<&ReplaySlots>,
) -> rtk_store::StoreResult<SpaceState> {
    let state = tx
        .get_sequenced(StateTable::Registers, space_state_key())
        .await?;
    let mut state: SpaceState = match state {
        Some(bytes) => rtk_codec::from_slice(&bytes).map_err(store_invalid)?,
        None => SpaceState::default(),
    };
    if seq.0 == 0 {
        return Err(StoreError::EvidenceGap);
    }
    while state.gap.is_none() && state.next_seq < seq {
        let covered = crate::compact::rest_on_heads(tx, state.next_seq, slots).await?;
        match slots.map(|slots| slots.get(&state.next_seq)) {
            Some(Some(ReplaySlot::Burn(..) | ReplaySlot::Reduced)) if covered => {}
            Some(Some(ReplaySlot::Burn(epoch, header))) if *epoch == state.epoch => {
                replay_sender(tx, header, &mut state, slots).await?;
                if state.gap.is_some() {
                    break;
                }
            }
            Some(Some(ReplaySlot::Notice(entry, slot))) => {
                let (event, data) = authority_record(entry.body()).map_err(store_invalid)?;
                let said = notice_of(entry.scope(), event, &data)
                    .map_err(store_invalid)?
                    .ok_or(StoreError::EvidenceGap)?;
                publish_replayed(tx, entry, &mut state, said, &data, *slot, slots).await?;
            }
            Some(Some(ReplaySlot::Receipts(entry, slot))) => {
                publish_receipts(tx, entry, &mut state, *slot, slots).await?;
            }
            Some(Some(ReplaySlot::Settlement)) => {}
            _ => {
                state.missing(slots)?;
                break;
            }
        }
        state.next_seq.0 += 1;
    }
    // Nor may the entry itself take a position that another one claims.
    if state.gap.is_none()
        && state.next_seq == seq
        && let Some(ReplaySlot::Contested) = slots.and_then(|slots| slots.get(&seq))
    {
        state.missing(slots)?;
    }
    Ok(state)
}

/// Advance once for a journaled message absent from the backup. Older stores
/// without sender heads rebuild from the log and signed burn notices (§9.1).
pub(crate) async fn replay_sender(
    tx: &mut impl ApplyTxn,
    header: &rtk_proto::SignedHeader,
    state: &mut SpaceState,
    slots: Option<&ReplaySlots>,
) -> rtk_store::StoreResult<()> {
    use StateTable::Registers;
    if tx
        .get_sequenced(Registers, state_key("sender-heads-ready", &[]))
        .await?
        .is_some()
    {
        let device = header.statement.sender_device;
        // A replayed header still bears the original signature. Resolve
        // its queue against the roster before this journal position.
        let roster: crate::wire::Roster = tx
            .get_sequenced(Registers, crate::space::roster_key())
            .await?
            .map(|bytes| rtk_codec::from_slice(&bytes))
            .transpose()
            .map_err(store_invalid)?
            .unwrap_or_default();
        let slot = roster
            .members
            .iter()
            .find_map(|(slot, member)| {
                (*slot != device
                    && member.certificate.statement.device == device
                    && header.verify(&member.key()).is_ok())
                .then_some(*slot)
            })
            .unwrap_or(device);
        let head = state_key("sender-head", slot.as_bytes());
        let prior = tx.get_sequenced(Registers, head).await?;
        let next = match crate::space::next_sender(prior, header) {
            Ok(next) => next,
            // The restored sender history cannot account for this position.
            Err(BrokerError::Refused(Outcome::HeaderMismatch)) => return state.missing(slots),
            Err(error) => return Err(store_invalid(error)),
        };
        tx.put_sequenced(Registers, head, next).await?;
    }
    Ok(())
}

/// The authority apply handler: derive the primary's view from one committed entry.
pub(crate) fn apply_authority<'a, T: ApplyTxn>(
    tx: &'a mut T,
    entry: &'a JournalEntry,
) -> ApplyFuture<'a> {
    apply_with_slots(tx, entry, None)
}

/// What members read in the log of a space about an authority decision, if anything.
pub(crate) fn notice_of(
    scope: Scope,
    event: AuthorityEvent,
    data: &AuthorityData,
) -> BrokerResult<Option<crate::wire::Notice>> {
    use crate::wire::Notice;
    Ok(match event {
        AuthorityEvent::RequestForceClose {
            operator, report, ..
        } => Some(Notice::RequestForceClosed {
            operator,
            report: decode(&report)?,
        }),
        AuthorityEvent::PolicyGeneration { policy, .. } => {
            let (policy, floor) = crate::floor::decode_policy(&policy)?;
            Some(match floor {
                Some(floor) => Notice::Floor {
                    policy: Box::new(policy),
                    floor,
                },
                None => Notice::Policy(Box::new(policy)),
            })
        }
        AuthorityEvent::Revocation { target, .. } => {
            crate::authority::secret_end(scope, target, data).map(Notice::SecretRevoked)
        }
        AuthorityEvent::Burn(notice) => Some(Notice::Burn(notice)),
        _ => None,
    })
}

/// Two histories may assign the same number to different items. A journal
/// decision for one must leave the other's content and delivery state alone.
async fn conflicts(
    tx: &mut impl ApplyTxn,
    seq: rtk_types::Seq,
    expected: rtk_types::HeaderDigest,
) -> rtk_store::StoreResult<bool> {
    if let Some(bytes) = tx.ciphertext(seq).await? {
        let item = crate::wire::LogRecord::decode(&bytes).map_err(store_invalid)?;
        return Ok(item.digest().map_err(store_invalid)? != expected);
    }
    // A burn leaves no content. Its delivery record still names the message.
    let history = tx
        .get_sequenced(StateTable::Registers, crate::delivery_outcome::key(seq))
        .await?
        .map(|bytes| decode::<crate::delivery_outcome::DeliveryHistory>(&bytes))
        .transpose()
        .map_err(store_invalid)?;
    Ok(history.is_some_and(|held| held.burned && held.target.header_digest != expected))
}

/// Close the space at `seq` if another history's item already stands there (§19).
pub(crate) async fn close_at_conflict(
    tx: &mut impl ApplyTxn,
    state: &mut SpaceState,
    seq: rtk_types::Seq,
    said: rtk_types::HeaderDigest,
) -> rtk_store::StoreResult<()> {
    if seq < state.next_seq && conflicts(tx, seq, said).await? {
        state.gap = Some(state.gap.unwrap_or(seq).min(seq));
    }
    Ok(())
}

type Receipts = Vec<rtk_proto::Signed<rtk_proto::Receipt>>;
type BurnProof = Box<(
    rtk_proto::Signed<rtk_proto::Tombstone>,
    rtk_proto::SignedAnnotation,
)>;

/// What the entry of the burn of `seq` says with its proof, wherever that lies, and the receipts it
/// follows from. Neither is there any more once the members agreed to do without (§8.6). What lies
/// beside the journal is read only with the slots.
fn replayed_proof(
    seq: rtk_types::Seq,
    data: &AuthorityData,
    slots: Option<&ReplaySlots>,
) -> rtk_store::StoreResult<(Option<BurnProof>, Option<Receipts>)> {
    if data.burned.is_none() {
        return Ok((data.burn_proof.clone(), data.acknowledgments.clone()));
    }
    let proofs = &slots.ok_or(StoreError::EvidenceGap)?.proofs;
    Ok(proofs.get(&seq).map_or((None, None), |proof| {
        (
            Some(Box::new((
                proof.tombstone.clone(),
                proof.annotation.clone(),
            ))),
            proof.acknowledgments.clone(),
        )
    }))
}

async fn publish_replayed(
    tx: &mut impl ApplyTxn,
    entry: &JournalEntry,
    state: &mut SpaceState,
    notice: crate::wire::Notice,
    data: &AuthorityData,
    slot: NoticeSlot,
    slots: Option<&ReplaySlots>,
) -> rtk_store::StoreResult<()> {
    let burn_proof = match &notice {
        crate::wire::Notice::Burn(burn) => replayed_proof(burn.seq, data, slots)?.0,
        _ => None,
    };
    let record = crate::wire::NoticeRecord {
        legacy_encoding: false,
        accepted_at: slot.at,
        epoch: state.epoch,
        notice,
        burn_proof,
    };
    let key = crate::wire::notice_dedup_key(entry.position()).map_err(store_invalid)?;
    crate::space::replay_notice(tx, entry.generation(), key, state.next_seq, record).await?;
    state.stamp(slot.at);
    Ok(())
}

/// Say again, where it was said, which receipts the burn in `entry` follows from.
async fn publish_receipts(
    tx: &mut impl ApplyTxn,
    entry: &JournalEntry,
    state: &mut SpaceState,
    slot: NoticeSlot,
    slots: Option<&ReplaySlots>,
) -> rtk_store::StoreResult<()> {
    let (event, data) = authority_record(entry.body()).map_err(store_invalid)?;
    let AuthorityEvent::Burn(burn) = event else {
        return Err(StoreError::EvidenceGap);
    };
    let (Some(proof), Some(acknowledgments)) = replayed_proof(burn.seq, &data, slots)? else {
        // Everybody has read them and agreed to do without, so their place stays empty. The entry
        // accounts for it at a change of server.
        return match data.burned {
            Some(_) => Ok(()),
            None => Err(StoreError::EvidenceGap),
        };
    };
    let target = proof.0.statement.message_ref().map_err(store_invalid)?;
    let published = data.burned.and_then(|burned| burned.receipts);
    let generation = published.map_or(entry.generation(), |published| published.generation);
    let record = crate::wire::NoticeRecord {
        legacy_encoding: false,
        accepted_at: slot.at,
        epoch: state.epoch,
        notice: crate::wire::Notice::Acknowledged {
            target,
            acknowledgments,
        },
        burn_proof: None,
    };
    let key = crate::acknowledgment::notice_key(target).map_err(store_invalid)?;
    crate::space::replay_notice(tx, generation, key, state.next_seq, record).await?;
    state.stamp(slot.at);
    Ok(())
}

/// [`apply_authority`] at a restore. A decision's notice takes the position and time it had, before
/// the entries that follow it: they were decided after it was sequenced.
fn apply_replayed<'a, T: ApplyTxn>(
    tx: &'a mut T,
    entry: &'a JournalEntry,
    slots: Option<Arc<ReplaySlots>>,
) -> ApplyFuture<'a> {
    Box::pin(async move {
        let Ok((event, data)) = authority_record(entry.body()) else {
            return apply_with_slots(tx, entry, slots).await;
        };
        if let AuthorityEvent::Burn(burn) = &event
            && conflicts(tx, burn.seq, burn.header_digest).await?
        {
            let mut state = replay_state(tx, burn.seq, slots.as_deref()).await?;
            state.gap = Some(state.gap.unwrap_or(burn.seq).min(burn.seq));
            return tx
                .put_sequenced(
                    StateTable::Registers,
                    space_state_key(),
                    store_encode(&state)?,
                )
                .await;
        }
        apply_with_slots(tx, entry, slots.clone()).await?;
        let said = notice_of(entry.scope(), event, &data).map_err(store_invalid)?;
        let (Some(notice), Some(said)) = (data.notice, said) else {
            return Ok(());
        };
        let mut state = replay_state(tx, notice.seq, slots.as_deref()).await?;
        let digest = said.digest().map_err(store_invalid)?;
        close_at_conflict(tx, &mut state, notice.seq, digest).await?;
        if state.gap.is_none() && state.next_seq == notice.seq {
            publish_replayed(tx, entry, &mut state, said, &data, notice, slots.as_deref()).await?;
            state.next_seq.0 = notice.seq.0.checked_add(1).ok_or(StoreError::EvidenceGap)?;
        }
        tx.put_sequenced(
            StateTable::Registers,
            space_state_key(),
            store_encode(&state)?,
        )
        .await
    })
}

fn apply_with_slots<'a, T: ApplyTxn>(
    tx: &'a mut T,
    entry: &'a JournalEntry,
    slots: Option<Arc<ReplaySlots>>,
) -> ApplyFuture<'a> {
    Box::pin(async move {
        if let Ok(record) = decode::<crate::wire::PrincipalStatusSubmit>(entry.body()) {
            let key = crate::authority::principal_status_key(record.status.statement.org);
            return tx.put(key, store_encode(&record.status)?).await;
        }
        if let Ok(record) = decode::<crate::org_root::Renewal>(entry.body()) {
            let later = record.renewal;
            if entry.scope() != Scope::Org(later.org) {
                return Err(StoreError::Fenced);
            }
            let key = crate::org_root::renewal_key(later.org);
            let mut held = tx
                .get(key)
                .await?
                .map(|bytes| decode::<Vec<rtk_identity::IdentityAuthorityKeyCertificate>>(&bytes))
                .transpose()
                .map_err(store_invalid)?
                .unwrap_or_default();
            held.retain(|cert| cert.key != later.key);
            held.push(later);
            return tx.put(key, store_encode(&held)?).await;
        }
        // Keep only the last publication. Its hash binds it to the head the
        // broker fences, and its MAC covers the log root before that update.
        if decode::<crate::kt::KtRecord>(entry.body()).is_ok() {
            return tx.put(crate::kt::last_key(), store_encode(entry)?).await;
        }
        let (event, data) = authority_record(entry.body()).map_err(store_invalid)?;
        if let Some(appointment) = &data.appointment {
            // A journal suffix alone cannot install an appointment over a
            // primary that lost the transfer or its agreed sequence history.
            let expected = store_encode(appointment)?;
            if appointment.event().map_err(store_invalid)? != event
                || entry.scope() != event.scope()
                || entry.generation() != appointment.statement.generation
                || (tx
                    .get_sequenced(StateTable::Registers, rtk_store::pending_transfer())
                    .await?
                    .as_deref()
                    != Some(expected.as_slice())
                    && crate::succession::lost::sealed(tx).await?.as_ref() != Some(&**appointment))
                || tx
                    .get_sequenced(StateTable::Registers, rtk_store::designated_broker())
                    .await?
                    .as_deref()
                    != Some(appointment.holder().as_bytes().as_slice())
            {
                return Err(StoreError::Fenced);
            }
            let prior = match tx.get(crate::succession::current_key()).await? {
                Some(bytes) => {
                    decode::<crate::succession::Appointment>(&bytes)
                        .map_err(store_invalid)?
                        .statement
                        .new_broker
                }
                None => rtk_proto::BrokerId::from_key(
                    &decode::<crate::SpacePolicy>(
                        &tx.get(policy_key()).await?.ok_or(StoreError::Fenced)?,
                    )
                    .map_err(store_invalid)?
                    .succession
                    .ok_or(StoreError::Fenced)?
                    .origin,
                ),
            };
            let retired_key = crate::succession::retired_key();
            let mut retired = tx
                .get(retired_key)
                .await?
                .map(|bytes| decode::<BTreeSet<rtk_proto::BrokerId>>(&bytes).map_err(store_invalid))
                .transpose()?
                .unwrap_or_default();
            if !retired.insert(prior)
                || retired.contains(&appointment.statement.new_broker)
                || retired.contains(&appointment.holder())
            {
                return Err(StoreError::Fenced);
            }
            tx.put(retired_key, store_encode(&retired)?).await?;
            tx.put(crate::succession::current_key(), expected).await?;
            tx.delete_sequenced(StateTable::Registers, rtk_store::pending_transfer())
                .await?;
        }
        if !data.earlier.is_empty()
            && let Some(bytes) = tx
                .get_sequenced(StateTable::Registers, unplaced_key())
                .await?
        {
            // This entry names their places from now on.
            let mut held: Vec<Placed> = decode(&bytes).map_err(store_invalid)?;
            held.retain(|placed| !data.earlier.contains(placed));
            tx.put_sequenced(StateTable::Registers, unplaced_key(), store_encode(&held)?)
                .await?;
        }
        if let Some(retention) = data.retention {
            let AuthorityEvent::PolicyGeneration { generation, .. } = &event else {
                return Err(StoreError::Refused(Outcome::Malformed));
            };
            if let Some(at) = data.sequenced_at {
                let key = crate::blob::floors_key();
                let mut changes: rtk_retention::policy::AttachmentFloors = tx
                    .get_sequenced(StateTable::Registers, key)
                    .await?
                    .as_deref()
                    .map(rtk_codec::from_slice)
                    .transpose()
                    .map_err(store_invalid)?
                    .unwrap_or_default();
                changes.publish(at, retention);
                tx.put_sequenced(StateTable::Registers, key, store_encode(&changes)?)
                    .await?;
            }
            tx.put(
                crate::retention_policy::key(),
                store_encode(&(*generation, retention))?,
            )
            .await?;
            // A changed envelope must re-evaluate already fired events too. Persist
            // the scan obligation with the publication so a restart cannot lose it.
            tx.put_sequenced(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
                store_encode(&Some(Timestamp::UNIX_EPOCH))?,
            )
            .await?;
        }

        if let Some(card) = data.card {
            tx.put(card_key(), store_encode(&card)?).await?;
        }
        if let Some(credential) = data.credential {
            if let AuthorityEvent::IdentityRecord { record, .. } = &event
                && let Ok(rtk_identity::IdentityRecord::Expulsion { expulsion, .. }) =
                    rtk_identity::IdentityRecord::decode(record)
            {
                tx.index_revocation(entry.position()).await?;
                let (_, key) = revocation_state(&expulsion.statement.target());
                tx.put(key, store_encode(&expulsion.statement.at)?).await?;
            }
            tx.put(
                crate::authority::credential_key(),
                store_encode(&credential)?,
            )
            .await?;
        }
        if let Some(delivery) = data.delivery {
            tx.put_sequenced(
                StateTable::Registers,
                crate::delivery_outcome::key(delivery.target.seq),
                store_encode(&delivery)?,
            )
            .await?;
            if let Some((sender, receipt)) = &delivery.claim {
                crate::reports::keep_burn(tx, *sender, receipt).await?;
            }
            if delivery.burned {
                // The journaled history now owns these decisions, including on restore.
                // Reclaim the per-recipient rows and candidate list atomically with it.
                let candidates_key = crate::delivery_outcome::candidates_key(delivery.target.seq);
                let mut devices = tx
                    .get_sequenced(StateTable::Registers, candidates_key)
                    .await?
                    .map(|bytes| decode::<BTreeSet<DeviceId>>(&bytes).map_err(store_invalid))
                    .transpose()?
                    .unwrap_or_default();
                devices.extend(delivery.delivered);
                for device in devices {
                    tx.delete_sequenced(
                        StateTable::Registers,
                        crate::delivery_outcome::recipient_key(delivery.target.seq, device),
                    )
                    .await?;
                }
                tx.delete_sequenced(StateTable::Registers, candidates_key)
                    .await?;
                tx.delete_sequenced(
                    StateTable::Registers,
                    crate::delivery_outcome::audience_key(delivery.target.seq),
                )
                .await?;
                tx.delete_sequenced(
                    StateTable::Registers,
                    crate::quorum::message_key(delivery.target.seq),
                )
                .await?;
            }
        }
        match &event {
            AuthorityEvent::RequestForceClose {
                space,
                request,
                operator,
                report,
                ..
            } => {
                let record: rtk_delivery::ForceCloseRecord =
                    decode(report).map_err(store_invalid)?;
                if record.request != *request {
                    return Err(StoreError::Refused(Outcome::HeaderMismatch));
                }
                let notice = crate::wire::Notice::RequestForceClosed {
                    operator: *operator,
                    report: record.clone(),
                }
                .digest()
                .map_err(store_invalid)?;
                crate::space::apply_force_close(
                    tx,
                    notice,
                    &crate::request_control::ForceClosed {
                        space: *space,
                        record,
                        acknowledgement: crate::wire::AuthorityAck {
                            position: entry.position(),
                            deduplicated: false,
                        },
                    },
                )
                .await
            }
            AuthorityEvent::Revocation { target, at, .. } => {
                if matches!(event.scope(), Scope::Principal(_)) {
                    tx.index_revocation(entry.position()).await?;
                }
                let (_, key) = revocation_state(target);
                tx.put(key, store_encode(at)?).await
            }
            AuthorityEvent::DeletionClaim {
                sender,
                receipt,
                space,
                queue,
            } => {
                if entry.scope() != Scope::Space(*space)
                    || !receipt.statement.claims_deletion()
                    || !matches!(receipt.statement.issuer(), rtk_proto::Issuer::Device(_))
                    || !matches!(receipt.statement.subject(), rtk_proto::ReceiptSubject::Message(r) if r.space == *space)
                {
                    return Err(StoreError::Refused(Outcome::Malformed));
                }
                if let Some(queue) = queue {
                    let rtk_proto::ReceiptSubject::Message(target) = queue.statement.subject()
                    else {
                        return Err(StoreError::Refused(Outcome::Malformed));
                    };
                    let slot = queue
                        .statement
                        .queue_device()
                        .ok_or(StoreError::Refused(Outcome::Malformed))?;
                    if queue.statement.subject() != receipt.statement.subject() {
                        return Err(StoreError::Refused(Outcome::Malformed));
                    }
                    tx.clear_pointer(slot, target.seq).await?;
                    crate::reports::keep_burn(tx, *sender, queue).await?;
                    note!(
                        Debug,
                        Step::Delivery,
                        "applied a recipient queue deletion",
                        seq = target.seq
                    );
                }
                crate::reports::keep_burn(tx, *sender, receipt).await
            }
            AuthorityEvent::ViewConsumed { space, counter } => {
                crate::read_claim::apply(tx, *space, counter).await
            }
            AuthorityEvent::SpaceClosed { space, record }
            | AuthorityEvent::SealedAuthority { space, record } => {
                crate::closure::apply(tx, *space, record, slots.as_deref()).await
            }
            AuthorityEvent::Membership { space, record } => {
                crate::membership::apply(tx, *space, record, slots.as_deref()).await
            }
            AuthorityEvent::Burn(notice) => {
                let mut state = replay_state(tx, notice.seq, slots.as_deref()).await?;
                // A backup can predate the message itself. Only the next missing
                // slot can be restored, and only from its matching signed header.
                // Older targets already contributed to the sender's chain.
                let proof = data.burn_proof.as_deref().cloned().or_else(|| {
                    let proof = slots.as_ref()?.proofs.get(&notice.seq)?;
                    Some((proof.tombstone.clone(), proof.annotation.clone()))
                });
                if state.gap.is_none()
                    && notice.seq == state.next_seq
                    && crate::compact::rest_on_heads(tx, notice.seq, slots.as_deref()).await?
                {
                    state.next_seq.0 =
                        notice.seq.0.checked_add(1).ok_or(StoreError::EvidenceGap)?;
                } else if state.gap.is_none() && notice.seq == state.next_seq {
                    match &proof {
                        Some(proof) if proof.1.statement.epoch == state.epoch => {
                            check_burn(tx.head().scope, notice, proof)?;
                            replay_sender(
                                tx,
                                &proof.0.statement.signed_header,
                                &mut state,
                                slots.as_deref(),
                            )
                            .await?;
                            if state.gap.is_none() {
                                state.next_seq.0 =
                                    notice.seq.0.checked_add(1).ok_or(StoreError::EvidenceGap)?;
                            }
                        }
                        _ => state.missing(slots.as_deref())?,
                    }
                }
                let ended = data
                    .burned
                    .as_ref()
                    .map(|burned| burned.time)
                    .or(data.burn_proof.as_ref().map(|proof| proof.0.statement.time));
                if let Some(ended) = ended {
                    state.stamp(ended);
                }
                tx.put_sequenced(
                    StateTable::Registers,
                    space_state_key(),
                    store_encode(&state)?,
                )
                .await?;
                if let Some(burned) = &data.burned {
                    crate::compact::burned(tx, notice.seq, entry.dedup_key(), burned).await?;
                }
                let ended = ended.or(data.sequenced_at).unwrap_or_default();
                tx.put_sequenced(
                    StateTable::Registers,
                    crate::blob::burned_at(notice.seq),
                    store_encode(&ended)?,
                )
                .await?;
                for key in [
                    crate::acknowledgment::key(notice.seq),
                    crate::compact::receipts_key(notice.seq),
                ] {
                    tx.delete_sequenced(StateTable::Registers, key).await?;
                }
                tx.burn_ciphertext(notice.seq).await?;
                crate::posts::burned(tx, notice.seq).await?;
                tx.put(burn_key(notice.seq), store_encode(notice)?).await
            }
            AuthorityEvent::TombstonesCompacted { compaction, .. } => {
                crate::compact::apply(tx, compaction).await
            }
            AuthorityEvent::PolicyGeneration {
                generation, policy, ..
            } => {
                let (policy, floor) = crate::floor::decode_policy(policy).map_err(store_invalid)?;
                let before = tx
                    .get(policy_key())
                    .await?
                    .map(|bytes| {
                        rtk_codec::from_slice::<crate::SpacePolicy>(&bytes).map_err(store_invalid)
                    })
                    .transpose()?;
                tx.put(policy_key(), store_encode(&policy)?).await?;
                if let Some(floor) = floor {
                    tx.put(crate::floor::state_key(), store_encode(&floor)?)
                        .await?;
                }
                let mut state: SpaceState = match tx
                    .get_sequenced(StateTable::Registers, space_state_key())
                    .await?
                {
                    Some(bytes) => rtk_codec::from_slice(&bytes).map_err(store_invalid)?,
                    None => SpaceState::default(),
                };
                if let Some(creator) = data.creator {
                    creator.apply(tx, &mut state).await?;
                }
                state.policy_generation = *generation;
                if data.retention.is_some() {
                    state.pending_floor = None;
                }
                crate::posts::policy_applied(tx, before.as_ref(), &policy, state.next_seq).await?;
                tx.put_sequenced(
                    StateTable::Registers,
                    space_state_key(),
                    store_encode(&state)?,
                )
                .await
            }
            AuthorityEvent::ConsentFilterChange {
                version, filter, ..
            } => {
                tx.put(consent_filter_key(), store_encode(&(*version, filter))?)
                    .await
            }
            AuthorityEvent::QuietHoursChange { at, hours, .. } => {
                tx.put(quiet_hours_key(), store_encode(&(*at, *hours))?)
                    .await
            }
            AuthorityEvent::VisibilityChange { visibility, .. } => {
                tx.put(visibility_key(), store_encode(visibility)?).await
            }
            AuthorityEvent::LinkEnded { link, end, .. } => {
                tx.put(link_ended_key(*link), store_encode(end)?).await?;
                // The row's ending state and the ciphertext's deletion are the link domain's.
                #[cfg(feature = "gateway-links")]
                rtk_links::serving::apply_link_end(tx, *link, *end).await?;
                Ok(())
            }
            AuthorityEvent::RegistrationDeclared {
                registration,
                registrant,
                device,
                kind,
                ..
            } => {
                tx.put(
                    registration_owner_key(*registration),
                    store_encode(&(*registrant, *kind, *device))?,
                )
                .await
            }
            AuthorityEvent::RegistrationRemoved {
                registration, kind, ..
            } => {
                tx.put(registration_removed_key(*registration), store_encode(kind)?)
                    .await
            }
            AuthorityEvent::OrgRoot { org, statement } => {
                crate::org_root::apply(tx, *org, statement).await
            }
            AuthorityEvent::DeviceRemoval { device, .. } => {
                tx.put(removed_device_key(*device), Vec::new()).await
            }
            // What a principal's own device journals of a removal (§4.6). The entry is also the
            // device's revocation, so that neither is ever without the other (§4.7). Whether the
            // submitter may remove the device was decided before it was journaled.
            AuthorityEvent::IdentityRecord { .. } => match removal_in(&event) {
                Some(removal) => {
                    // Even without a relay credential this closes local sessions.
                    tx.index_revocation(entry.position()).await?;
                    let removal = &removal.statement;
                    tx.put(removed_device_key(removal.device), Vec::new())
                        .await?;
                    tx.put(
                        revoked_device_key(removal.device),
                        store_encode(&removal.removed_at)?,
                    )
                    .await
                }
                None => Ok(()),
            },
            // Hosted services replay every event through Authority::committed. The journal
            // retains independent objects and their ordering; a latest-per-category row
            // cannot represent that state and must not be treated as a restore projection.
            _ => Ok(()),
        }
    })
}

/// §6.6, §9.3. An intent alone says nothing about completion. Match the signed
/// result to the original executor's attempt before attributing an export.
async fn record_success<T: ApplyTxn>(
    tx: &mut T,
    entry: &JournalEntry,
    event: &EvidenceEvent,
    submitted: bool,
) -> Result<(), StoreError> {
    let (attempt, request, effect, time, outcome) = match event {
        EvidenceEvent::Outcome(o) if o.statement.status == rtk_proto::OutcomeStatus::Done => {
            let r = &o.statement;
            (r.attempt_id, r.request_id, r.effect_id, r.time, Some(r))
        }
        EvidenceEvent::Reconciliation(o)
            if o.statement.resolution == rtk_proto::Resolution::ConfirmedDone =>
        {
            let r = &o.statement;
            (r.attempt_id, r.request_id, r.effect_id, r.time, None)
        }
        _ => return Ok(()),
    };
    let Some(bytes) = tx.get(state_key("attempt", attempt.as_bytes())).await? else {
        return Ok(());
    };
    let original: AttemptSummary = rtk_codec::from_slice(&bytes).map_err(store_invalid)?;
    if original.request != request
        || original.effect_id != effect
        || outcome.is_some_and(|record| {
            !record.matches_holder(
                original.executor,
                original.claim_generation,
                original.effect_class,
            )
        })
    {
        return Ok(());
    }
    // §19 step 4. Only a newly submitted positive E2 outcome, fenced by
    // the store against the current holder, resolves a restore mark. Mere
    // replay of old outcomes during journal repair never does.
    if submitted
        && original.effect_class == rtk_types::EffectClass::E2
        && outcome.is_some()
        && tx.get(evidence_gap_id(request)).await?.is_some()
    {
        rtk_store::clear_evidence_gap(tx, request).await?;
    }
    // A later holder can confirm delivery. Attribute it to the original
    // executor, with the same attempt ID as the audit deduplication key.
    if original.external_delivery {
        rtk_store::audit::Observation {
            action: rtk_store::audit::Action::ExternalDelivery(attempt),
            actor: original.executor,
            at: time,
            generation: entry.generation(),
        }
        .apply(tx)
        .await?;
    }
    Ok(())
}

/// A token can settle only a known, undecided attempt. Check while holding the
/// append fence so two submissions cannot both observe an undecided attempt.
pub(crate) async fn check_reconciliation<T: ApplyTxn>(
    tx: &mut T,
    record: &rtk_proto::ReconciliationRecord,
    now: Timestamp,
) -> Result<(), StoreError> {
    let attempt = record.attempt_id.as_bytes();
    let refused = || StoreError::Refused(Outcome::PolicyDenied);
    let previous = tx
        .get(reconciliation_key(record))
        .await?
        .map(|bytes| rtk_codec::from_slice::<rtk_proto::Resolution>(&bytes))
        .transpose()
        .map_err(store_invalid)?;
    let original = tx
        .get(state_key("attempt", attempt))
        .await?
        .map(|bytes| rtk_codec::from_slice::<AttemptSummary>(&bytes))
        .transpose()
        .map_err(store_invalid)?;
    if let Some(original) = &original
        && (original.request != record.request_id || original.effect_id != record.effect_id)
    {
        return Err(refused());
    }
    // Whoever decided had not seen a later attempt. That one may have used the same outside key,
    // which this decision would change for everybody who looks for it (§10.2).
    let latest = tx
        .get(state_key("latest-attempt", record.effect_id.as_bytes()))
        .await?;
    // A decision naming no attempt is stale as soon as the first one lands.
    // A named attempt may itself be missing after a restore (§19).
    // A retired journal never authorizes another attempt. Its independently
    // confirmed decisions name one specific attempt, even for a repeated effect.
    let archived = record
        .ceremony
        .as_ref()
        .is_some_and(|c| c.destination.is_some())
        && original.is_some()
        && tx
            .get_sequenced(StateTable::Registers, crate::succession::switch::cut_key())
            .await?
            .is_some();
    if !archived
        && latest.is_some_and(|latest| {
            record.attempt_id == rtk_types::AttemptId::from_bytes([0; 16])
                || (original.is_some() && latest != attempt)
        })
    {
        return Err(StoreError::Refused(Outcome::PolicyInputStale));
    }
    if let Some(proof) = &record.ceremony {
        // The SDK authenticates the declaration. New settlements must carry it.
        if proof.posture.as_ref().is_none_or(|bytes| bytes.is_empty()) {
            return Err(refused());
        }
        if proof.previous != previous || now >= proof.expiry {
            return Err(StoreError::Refused(Outcome::PolicyInputStale));
        }
        let used = state_key(
            "reconciliation-confirmation",
            &store_encode(&proof.confirmation)?,
        );
        if tx.get(used).await?.is_some() {
            return Err(refused());
        }
        return Ok(());
    }
    if original.is_none()
        || previous.is_some()
        || tx.get(evidence_gap_id(record.request_id)).await?.is_some()
        || tx
            .get(state_key(ENDED, record.effect_id.as_bytes()))
            .await?
            .is_some()
        // A broker whose requests had one effect each kept it under the request.
        || tx
            .get(state_key(ENDED, record.request_id.as_bytes()))
            .await?
            .is_some()
    {
        return Err(refused());
    }
    if let Some(bytes) = tx.get(state_key("outcome", attempt)).await? {
        let (status, _): (rtk_proto::OutcomeStatus, Option<rtk_types::Seq>) =
            rtk_codec::from_slice(&bytes).map_err(store_invalid)?;
        if status != rtk_proto::OutcomeStatus::Unknown {
            return Err(refused());
        }
    }
    Ok(())
}

/// The effects whose last reconciliation leaves nothing more to decide.
const ENDED: &str = "reconciliation-ended";

fn reconciliation_key(record: &rtk_proto::ReconciliationRecord) -> rtk_proto::DedupKey {
    if record.attempt_id == rtk_types::AttemptId::from_bytes([0; 16]) {
        state_key("reconciliation-whole", record.request_id.as_bytes())
    } else {
        state_key("reconciliation", record.attempt_id.as_bytes())
    }
}

/// The evidence apply handler: record broker-visible attempt metadata, outcomes, reconciler
/// resolutions (which clear an evidence-gap mark) and approval consumptions.
fn apply_evidence<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    evidence_with_slots(tx, entry, None, false)
}

fn evidence_with_slots<'a, T: ApplyTxn>(
    tx: &'a mut T,
    entry: &'a JournalEntry,
    slots: Option<Arc<ReplaySlots>>,
    submitted: bool,
) -> ApplyFuture<'a> {
    Box::pin(async move {
        if let Ok(envelope) = decode::<crate::e1::Envelope>(entry.body()) {
            return crate::e1::apply(tx, envelope.e1, slots.as_deref()).await;
        }
        if let Some(report) =
            crate::ping_hook::Evidence::from_entry(entry).map_err(store_invalid)?
        {
            return tx
                .put(
                    crate::ping_hook::report_key(report.registration),
                    store_encode(&report)?,
                )
                .await;
        }
        if let Some(requests) = gap_record(entry).map_err(store_invalid)? {
            return rtk_store::apply_evidence_gaps(tx, &requests).await;
        }
        let event = EvidenceEvent::from_body(entry.body()).map_err(store_invalid)?;
        record_success(tx, entry, &event, submitted).await?;
        match &event {
            EvidenceEvent::Attempt(attempt) => {
                let record = &attempt.record().statement;
                // These consumptions share the attempt's one durable append (§6.9). Replay
                // must reconstruct them before another executor can claim the approval.
                for approval in attempt.approvals() {
                    tx.put(
                        state_key("approval", &approval.0),
                        store_encode(&(record.request_id, record.time, entry.dedup_key()))?,
                    )
                    .await?;
                }
                let summary = AttemptSummary {
                    request: record.request_id,
                    effect_id: record.effect_id,
                    claim_generation: record.claim_generation,
                    executor: record.executor,
                    effect_class: record.effect_class,
                    external_delivery: attempt.disclosure().is_some_and(|intent| {
                        match &intent.statement.path {
                            rtk_proto::DisclosurePath::Webhook => true,
                            rtk_proto::DisclosurePath::Bridge(mode) => {
                                matches!(mode.as_str(), "mirror" | "relay-sealed")
                            }
                            _ => false,
                        }
                    }),
                };
                tx.put(
                    state_key("attempt", record.attempt_id.as_bytes()),
                    store_encode(&summary)?,
                )
                .await?;
                tx.put(
                    state_key("latest-attempt", record.effect_id.as_bytes()),
                    record.attempt_id.as_bytes().to_vec(),
                )
                .await
            }
            EvidenceEvent::Outcome(outcome) => {
                let record = &outcome.statement;
                tx.put(
                    state_key("outcome", record.attempt_id.as_bytes()),
                    store_encode(&(record.status, record.details_seq))?,
                )
                .await
            }
            EvidenceEvent::Reconciliation(resolution) => {
                let record = &resolution.statement;
                if record.resolution == rtk_proto::Resolution::ConfirmedDone
                    && let Some(bytes) = tx
                        .get_sequenced(
                            rtk_store::StateTable::Registers,
                            crate::succession::switch::cut_key(),
                        )
                        .await?
                    && crate::succession::switch::is_settlement(&bytes, entry.generation())?
                {
                    crate::space::close_retired_claim(tx, record).await?;
                }
                if let Some(proof) = &record.ceremony {
                    tx.put(
                        state_key(
                            "reconciliation-confirmation",
                            &store_encode(&proof.confirmation)?,
                        ),
                        Vec::new(),
                    )
                    .await?;
                }
                if record.resolution != rtk_proto::Resolution::ConfirmedNotDone
                    || record.attempt_id == rtk_types::AttemptId::from_bytes([0; 16])
                {
                    tx.put(state_key(ENDED, record.effect_id.as_bytes()), Vec::new())
                        .await?;
                }
                tx.put(
                    reconciliation_key(record),
                    store_encode(&record.resolution)?,
                )
                .await?;
                rtk_store::clear_evidence_gap(tx, record.request_id).await
            }
            EvidenceEvent::ApprovalConsumption(consumption) => {
                tx.put(
                    state_key("approval", &consumption.approval.0),
                    store_encode(&(consumption.request_id, consumption.time))?,
                )
                .await
            }
        }
    })
}

#[cfg(test)]
mod compat {
    //! Authority-journal data written before identity events existed replays byte for byte
    //! (architecture §4.2, §19); the earlier shape is spelled out independently of the current
    //! type.

    use super::{AuthorityData, AuthorityRecord, authority_record};
    use rtk_proto::{AuthorityEvent, ControllerStatement, ControllerStatementBody};
    use rtk_types::{PrincipalId, Timestamp};
    use serde::Serialize;

    #[derive(Serialize)]
    struct LegacyData {
        card: Option<crate::authority::StoredCard>,
        credential: Option<rtk_proto::Signed<rtk_proto::PrincipalCredential>>,
        delivery: Option<crate::delivery_outcome::DeliveryHistory>,
    }

    #[derive(Serialize)]
    struct LegacyRecord {
        event: AuthorityEvent,
        data: LegacyData,
    }

    fn event() -> AuthorityEvent {
        AuthorityEvent::ControllerVeto(rtk_proto::SignedControllerStatement {
            statement: ControllerStatement {
                principal: PrincipalId::from_bytes([1; 16]),
                body: ControllerStatementBody::Veto { change: [9; 32] },
                signed_at: Timestamp::from_millis(1_790_000_000_000),
            },
            signatures: Vec::new(),
        })
    }

    #[test]
    fn journal_data_written_before_identity_events_replays_byte_for_byte() {
        // The earlier data with nothing set, as the code before identity events wrote it.
        assert_eq!(
            rtk_codec::to_vec(&LegacyData {
                card: None,
                credential: None,
                delivery: None,
            })
            .unwrap(),
            data_encoding::HEXLOWER
                .decode(b"030463617264000864656c6976657279000a63726564656e7469616c00")
                .unwrap()
        );
        let legacy = rtk_codec::to_vec(&LegacyRecord {
            event: event(),
            data: LegacyData {
                card: None,
                credential: None,
                delivery: None,
            },
        })
        .unwrap();
        let (decoded, data) = authority_record(&legacy).unwrap();
        assert_eq!(decoded, event());
        assert_eq!(data.sequenced_at, None);
        let record = AuthorityRecord {
            event: decoded,
            data,
        };
        assert_eq!(rtk_codec::to_vec(&record).unwrap(), legacy);
        // An identity event's data carries the sequencer's time in the newer shape.
        let at = Timestamp::from_millis(1_790_000_000_001);
        let bytes = rtk_codec::to_vec(&AuthorityRecord {
            event: event(),
            data: AuthorityData {
                sequenced_at: Some(at),
                ..Default::default()
            },
        })
        .unwrap();
        assert_ne!(bytes, legacy);
        assert_eq!(authority_record(&bytes).unwrap().1.sequenced_at, Some(at));
        // The newer shape written with no time is not canonical.
        #[derive(Serialize)]
        struct Defaulted {
            card: Option<crate::authority::StoredCard>,
            credential: Option<rtk_proto::Signed<rtk_proto::PrincipalCredential>>,
            delivery: Option<crate::delivery_outcome::DeliveryHistory>,
            sequenced_at: Option<Timestamp>,
        }
        let bytes = rtk_codec::to_vec(&Defaulted {
            card: None,
            credential: None,
            delivery: None,
            sequenced_at: None,
        })
        .unwrap();
        assert!(rtk_codec::from_slice::<AuthorityData>(&bytes).is_err());
    }
}
