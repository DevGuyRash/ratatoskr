//! Effect evidence (§10.3, §7.10, §19): attempt records, outcome records, reconciler
//! resolutions, disclosure intents, approval consumptions, and the execution-evidence journal
//! event that carries them.
//!
//! Records carry only broker-visible metadata: identifiers, generations, the effect class, the
//! executor, the time, a coarse status, and the keyed 32-byte `args_commitment`. Never the
//! arguments, never a bare digest of them, never outcome details (those are sealed control
//! messages in the space; a record carries only their sequence reference), never a secret value,
//! name, policy, or destination.

use std::collections::BTreeSet;

use rtk_crypto::StatementClass;
use rtk_types::{
    AttemptId, DeviceId, EffectClass, EffectId, Generation, MessageRef, RequestId, Seq, SpaceId,
    ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::approval::ApprovalDigest;
use crate::ids::LedgerId;
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// `args_commitment = HMAC(effect_key, "ratatoskr.args" ‖ canonical(op, args, target,
/// effect_id))`, as `rtk_crypto::args_commitment` computes it. A PRF output, not a hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArgsCommitment(pub [u8; 32]);

/// The external idempotency key `ext_key` (§10.3), as `rtk_crypto::ext_key` derives it.
/// Pseudorandom to the external system; it is passed to it and is not secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExtKey(pub [u8; 32]);

/// The attempt record (§10.3), journaled with status `started` before any external call and
/// signed by the executing device. Its later coarse status (`done`, `failed-definite`,
/// `unknown`) and the sequence reference of its sealed outcome details are appended as an
/// [`OutcomeRecord`] naming this `attempt_id`, so each append is immutable once journaled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    /// This attempt.
    pub attempt_id: AttemptId,
    /// The logical effect.
    pub effect_id: EffectId,
    /// The request the effect serves.
    pub request_id: RequestId,
    /// The executor's claim generation; the broker fences on it.
    pub claim_generation: Generation,
    /// The effect class (E2 or E3 for journaled external effects).
    pub effect_class: EffectClass,
    /// The executing device.
    pub executor: DeviceId,
    /// When the attempt was journaled, by the executor's clock.
    pub time: Timestamp,
    /// The disclosure-ledger intent this attempt makes, when the operation is a disclosure.
    pub disclosure_ref: Option<LedgerId>,
    /// The keyed commitment to the operation's arguments.
    pub args_commitment: ArgsCommitment,
}

impl Statement for AttemptRecord {
    fn statement_class(&self) -> StatementClass {
        classes::ATTEMPT
    }
}

/// The coarse outcome status a record shows (§10.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeStatus {
    /// The effect happened.
    Done,
    /// A definite failure.
    FailedDefinite,
    /// The outcome cannot be determined (`outcome-unknown`).
    Unknown,
}

/// The state a disclosure-ledger entry moves to with an outcome (§7.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisclosureState {
    /// Intent recorded; the attempt has not started.
    Authorized,
    /// Attempt started and no outcome known.
    Possible,
    /// The sink or recipient returned acceptance, as observed by the entry's issuer.
    Acknowledged,
    /// The sink definitively refused, or it never left.
    Rejected,
    /// A reconciler recorded `confirmed-not-done`.
    NotOccurred,
    /// The endpoint claims the exposure happened; no other issuer observed it.
    EndpointClaimed,
}

/// The outcome record (§10.3): the coarse status of an attempt and the sequence reference of the
/// sealed control message holding its details. Signed by the executing device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeRecord {
    /// The attempt this is the outcome of.
    pub attempt_id: AttemptId,
    /// The logical effect.
    pub effect_id: EffectId,
    /// The request.
    pub request_id: RequestId,
    /// The executor's claim generation.
    pub claim_generation: Generation,
    /// The executing device.
    pub executor: DeviceId,
    /// When the outcome was recorded.
    pub time: Timestamp,
    /// The coarse status.
    pub status: OutcomeStatus,
    /// The sealed outcome-details message, once sequenced.
    pub details_seq: Option<Seq>,
    /// For a disclosure, the state its ledger entry moves to.
    pub disclosure_state: Option<DisclosureState>,
}

impl Statement for OutcomeRecord {
    fn statement_class(&self) -> StatementClass {
        classes::OUTCOME
    }
}

/// A reconciler's resolution of an `outcome-unknown` effect (§10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resolution {
    /// It happened; dependents unblock.
    ConfirmedDone,
    /// It did not happen; one deliberate re-run under `attempt_epoch + 1` is allowed.
    ConfirmedNotDone,
    /// Terminal.
    Abandoned,
}

/// A reconciler's record, signed by the reconciler's device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationRecord {
    /// The attempt resolved.
    pub attempt_id: AttemptId,
    /// The logical effect.
    pub effect_id: EffectId,
    /// The request.
    pub request_id: RequestId,
    /// The resolution.
    pub resolution: Resolution,
    /// The reconciler's device.
    pub reconciler: DeviceId,
    /// When it was resolved.
    pub time: Timestamp,
    /// The `attempt_epoch` a deliberate re-run uses, for `confirmed-not-done`.
    pub next_attempt_epoch: Option<u64>,
}

impl Statement for ReconciliationRecord {
    fn statement_class(&self) -> StatementClass {
        classes::RECONCILIATION
    }
}

/// What left the group (§7.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisclosedObject {
    /// A message.
    Message(MessageRef),
    /// A thread range.
    ThreadRange {
        /// The thread.
        thread: ThreadId,
        /// First sequence number.
        from: Seq,
        /// Last sequence number.
        to: Seq,
    },
    /// The space.
    Space,
}

/// The path an object left by (§7.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisclosurePath {
    /// A link and its level.
    Link(rtk_types::LinkLevel),
    /// An egress webhook delivery.
    Webhook,
    /// A bridge delivery and its mode.
    Bridge(String),
    /// A notify notice and its event type.
    Notify(String),
    /// A projection.
    Projection,
    /// A snapshot.
    Snapshot,
    /// A report.
    Report,
    /// An archive.
    Archive,
    /// A gateway read.
    GatewayRead,
    /// A call recording.
    CallRecording,
    /// A backup the user opted into.
    Backup,
}

/// Who received it (§7.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecipientClass {
    /// Link holders.
    LinkHolders,
    /// A named sink.
    NamedSink,
    /// A named platform.
    NamedPlatform,
    /// A custodian.
    Custodian,
    /// A gateway and its operator.
    Gateway,
}

/// A disclosure-ledger intent (§7.10), signed by the endpoint making the exposure and journaled
/// together with its attempt record. Sink identities and URLs are not here: they live in the
/// sealed ledger entry in the space, subject to detail retention.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureIntent {
    /// The ledger entry; the attempt record's `disclosure_ref`.
    pub ledger_id: LedgerId,
    /// The attempt making the exposure.
    pub attempt_id: AttemptId,
    /// The space whose ledger it is.
    pub space: SpaceId,
    /// What left.
    pub object: DisclosedObject,
    /// How.
    pub path: DisclosurePath,
    /// To whom.
    pub recipient_class: RecipientClass,
    /// Whether the recipient is host-operated.
    pub host_operated: bool,
    /// The acting device.
    pub actor: DeviceId,
    /// When.
    pub time: Timestamp,
    /// When the exposure ends, if it does.
    pub expiry: Option<Timestamp>,
}

impl Statement for DisclosureIntent {
    fn statement_class(&self) -> StatementClass {
        classes::DISCLOSURE_INTENT
    }
}

/// An approval consumed by an E1 operation's commit (§6.9). For E2/E3 operations the
/// consumption rides in the attempt's own append ([`AttemptEvent::approvals`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalConsumption {
    /// The consumed approval.
    pub approval: ApprovalDigest,
    /// The request whose operation consumed it.
    pub request_id: RequestId,
    /// The consuming device.
    pub consumer: DeviceId,
    /// When.
    pub time: Timestamp,
}

/// An attempt as one append (§7.10, §19): the signed record, the signed disclosure intent when
/// the operation is a disclosure, and the approvals the attempt consumes. The record's
/// `disclosure_ref` and the intent's `attempt_id` must name each other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawAttemptEvent")]
pub struct AttemptEvent {
    record: Signed<AttemptRecord>,
    disclosure: Option<Signed<DisclosureIntent>>,
    approvals: BTreeSet<ApprovalDigest>,
}

impl AttemptEvent {
    /// One append for `record`, its disclosure intent, and the approvals it consumes. Refused
    /// unless the record and the intent reference each other, or neither exists.
    pub fn new(
        record: Signed<AttemptRecord>,
        disclosure: Option<Signed<DisclosureIntent>>,
        approvals: BTreeSet<ApprovalDigest>,
    ) -> Result<Self, ProtoError> {
        let consistent = match (&record.statement.disclosure_ref, &disclosure) {
            (None, None) => true,
            (Some(ledger_id), Some(intent)) => {
                intent.statement.ledger_id == *ledger_id
                    && intent.statement.attempt_id == record.statement.attempt_id
                    && intent.statement.actor == record.statement.executor
            }
            _ => false,
        };
        if !consistent {
            return Err(ProtoError::Invalid(
                "attempt event: record and disclosure intent do not reference each other",
            ));
        }
        Ok(AttemptEvent {
            record,
            disclosure,
            approvals,
        })
    }

    /// The signed attempt record.
    pub fn record(&self) -> &Signed<AttemptRecord> {
        &self.record
    }

    /// The signed disclosure intent, for a disclosure.
    pub fn disclosure(&self) -> Option<&Signed<DisclosureIntent>> {
        self.disclosure.as_ref()
    }

    /// The approvals this attempt consumes.
    pub fn approvals(&self) -> &BTreeSet<ApprovalDigest> {
        &self.approvals
    }
}

#[derive(Deserialize)]
struct RawAttemptEvent {
    record: Signed<AttemptRecord>,
    disclosure: Option<Signed<DisclosureIntent>>,
    approvals: BTreeSet<ApprovalDigest>,
}

impl TryFrom<RawAttemptEvent> for AttemptEvent {
    type Error = ProtoError;

    fn try_from(raw: RawAttemptEvent) -> Result<Self, Self::Error> {
        AttemptEvent::new(raw.record, raw.disclosure, raw.approvals)
    }
}

/// An execution-evidence journal event (§19): the four entry kinds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceEvent {
    /// An attempt record with its disclosure intent and consumed approvals, as one append.
    Attempt(Box<AttemptEvent>),
    /// A recorded outcome status.
    Outcome(Signed<OutcomeRecord>),
    /// A reconciler's resolution.
    Reconciliation(Signed<ReconciliationRecord>),
    /// An approval consumed by an E1 commit.
    ApprovalConsumption(ApprovalConsumption),
}

impl EvidenceEvent {
    /// The journal deduplication key: a retry of the same event yields the same key, so the
    /// journal recognizes an append that already landed (§19).
    pub fn dedup_key(&self) -> Result<crate::journal::DedupKey, ProtoError> {
        Ok(crate::journal::DedupKey(tagged_digest(
            "ratatoskr.journal.evidence",
            self,
        )?))
    }

    /// The journal entry body: the event's RCE encoding.
    pub fn to_body(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode a journal entry body.
    pub fn from_body(body: &[u8]) -> Result<Self, ProtoError> {
        Ok(rtk_codec::from_slice(body)?)
    }
}
