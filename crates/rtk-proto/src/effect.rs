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

/// The first append of an attempt's logical record (§10.3, Spec 09 §2.5, §3.7, rule 40), signed
/// by the executing device.
///
/// PRD §10.3 specifies one signed attempt record. The execution-evidence journal is append-only
/// (§19), so that logical record is two appends, joined by `attempt_id`: this `AttemptRecord`,
/// journaled and durably acknowledged before any external call, then the [`OutcomeRecord`] the
/// executor appends after the call. Where each §10.3 field lives:
///
/// - The coarse status `started` is this append itself. There is no status field to set: an
///   `AttemptRecord` in the journal means the attempt is `started`, and until an `OutcomeRecord`
///   for the same `attempt_id` follows, it stays `started` (a crash before the outcome leaves
///   exactly this state).
/// - `attempt_id`, `effect_id`, `request_id`, `claim_generation`, `effect_class`, the executor,
///   the time, `disclosure_ref` (where the operation is a disclosure) and `args_commitment` are
///   fields of this record and are fixed by this append.
/// - The coarse statuses `done`, `failed-definite` and `unknown`, and the outcome sequence
///   reference, are not here: no outcome exists yet. They are the `status` and `details_seq` of
///   the [`OutcomeRecord`] appended later. No journaled entry is ever rewritten.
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

/// The coarse statuses an [`OutcomeRecord`] shows (§10.3). The fourth status, `started`, is not a
/// variant: it is the [`AttemptRecord`] append itself.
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

/// The second append of an attempt's logical record (§10.3 step 5, Spec 09 §3.9), signed by the
/// executing device and journaled the same way (journal-first) after the external call.
///
/// It completes the [`AttemptRecord`] with the same `attempt_id`, and carries the two §10.3 fields
/// that record cannot have yet:
///
/// - the coarse status `done`, `failed-definite` or `unknown` ([`OutcomeStatus`]), and
/// - the outcome sequence reference, `details_seq`: the sequence number of the sealed control
///   message holding the outcome details, required for every recorded outcome, `unknown`
///   included.
///
/// `disclosure_ref` stays in the `AttemptRecord` and is not repeated here; for a disclosure,
/// `disclosure_state` is the state the intent's ledger entry moves to. An attempt with no
/// `OutcomeRecord` is still `started`: that absence, not a record without details, is how a crash
/// before the outcome shows. Decoding refuses a record that fails [`OutcomeRecord::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawOutcomeRecord")]
pub struct OutcomeRecord {
    /// The attempt this is the outcome of.
    pub attempt_id: AttemptId,
    /// The logical effect.
    pub effect_id: EffectId,
    /// The request.
    pub request_id: RequestId,
    /// The claim generation that records this outcome. An E2 lookup
    /// can finish an earlier holder's attempt under a later fence (§10.4).
    pub claim_generation: Generation,
    /// The device recording and signing the outcome.
    pub executor: DeviceId,
    /// When the outcome was recorded.
    pub time: Timestamp,
    /// The coarse status.
    pub status: OutcomeStatus,
    /// The sequence reference of the sealed outcome-details control message. Required for every
    /// recorded outcome, `unknown` included (Spec 09 §3.9): [`OutcomeRecord::validate`] refuses
    /// `None`. It is an `Option` so that a record lacking it can be represented and refused where
    /// it is encoded and where it is decoded.
    pub details_seq: Option<Seq>,
    /// For a disclosure, the state its ledger entry moves to.
    pub disclosure_state: Option<DisclosureState>,
}

impl OutcomeRecord {
    /// Pair an authenticated, journal-fenced outcome with the attempt it
    /// ends (§10.3–4). Only a successful E2 lookup can cross a claim fence.
    pub fn matches_attempt(&self, attempt: &AttemptRecord) -> bool {
        self.attempt_id == attempt.attempt_id
            && self.effect_id == attempt.effect_id
            && self.request_id == attempt.request_id
            && self.matches_holder(
                attempt.executor,
                attempt.claim_generation,
                attempt.effect_class,
            )
    }

    /// Check the claim fields retained in a broker's attempt summary.
    /// The caller must also match the attempt, request and effect IDs.
    pub fn matches_holder(
        &self,
        executor: DeviceId,
        generation: Generation,
        class: EffectClass,
    ) -> bool {
        (self.claim_generation == generation && self.executor == executor)
            || (self.claim_generation > generation
                && class == EffectClass::E2
                && self.status == OutcomeStatus::Done)
    }

    /// Check the record's own invariants (§10.3, §7.10; Spec 09 §3.9): every explicitly recorded
    /// outcome references its sealed details message (the broker sees that the attempt finished,
    /// or that its result is uncertain, never what it returned), and a disclosure state is the one
    /// its status moves a ledger entry to: `acknowledged` or `endpoint-claimed` for `done`,
    /// `rejected` for `failed-definite`, `possible` for `unknown`. `authorized` is the intent's
    /// state and `not-occurred` a reconciler's, so neither is an outcome's. Whether the attempt is
    /// a disclosure at all is for whoever holds its [`AttemptRecord`].
    ///
    /// An `unknown` status is not a record without details: it is an outcome the executor
    /// records, with its sealed details like any other. An attempt that crashed before any
    /// outcome was recorded has no `OutcomeRecord` at all, and that absence, not an
    /// `OutcomeRecord`, is what a restoring endpoint reads as `outcome-unknown`.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.details_seq.is_none() {
            return Err(ProtoError::Invalid(
                "outcome: recorded outcome without its sealed details sequence reference",
            ));
        }
        let fits = matches!(
            (self.status, self.disclosure_state),
            (_, None)
                | (
                    OutcomeStatus::Done,
                    Some(DisclosureState::Acknowledged | DisclosureState::EndpointClaimed)
                )
                | (
                    OutcomeStatus::FailedDefinite,
                    Some(DisclosureState::Rejected)
                )
                | (OutcomeStatus::Unknown, Some(DisclosureState::Possible))
        );
        if !fits {
            return Err(ProtoError::Invalid(
                "outcome: disclosure state its status cannot produce",
            ));
        }
        Ok(())
    }
}

/// The decoded form before [`OutcomeRecord::validate`] runs.
#[derive(Deserialize)]
struct RawOutcomeRecord {
    attempt_id: AttemptId,
    effect_id: EffectId,
    request_id: RequestId,
    claim_generation: Generation,
    executor: DeviceId,
    time: Timestamp,
    status: OutcomeStatus,
    details_seq: Option<Seq>,
    disclosure_state: Option<DisclosureState>,
}

impl TryFrom<RawOutcomeRecord> for OutcomeRecord {
    type Error = ProtoError;

    fn try_from(raw: RawOutcomeRecord) -> Result<Self, Self::Error> {
        let record = OutcomeRecord {
            attempt_id: raw.attempt_id,
            effect_id: raw.effect_id,
            request_id: raw.request_id,
            claim_generation: raw.claim_generation,
            executor: raw.executor,
            time: raw.time,
            status: raw.status,
            details_seq: raw.details_seq,
            disclosure_state: raw.disclosure_state,
        };
        record.validate()?;
        Ok(record)
    }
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

/// Settling a request that is `outcome-unknown: evidence-gap`, as its reconciler (§10.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GapResolution {
    /// A decision about one retired attempt, with no permission to re-execute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<SpaceId>,
    /// The space.
    pub space: SpaceId,
    /// The request.
    pub request: RequestId,
    /// The latest attempt on record, which the decision is about; `None` when there is none.
    pub attempt: Option<rtk_types::AttemptId>,
    /// What is recorded about it.
    pub resolution: Resolution,
    /// The prior decision on this attempt that the person is asked to replace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<Resolution>,
}

impl<'de> Deserialize<'de> for GapResolution {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            destination: crate::compat::Newer<Option<SpaceId>>,
            space: SpaceId,
            request: RequestId,
            attempt: Option<AttemptId>,
            resolution: Resolution,
            #[serde(default)]
            previous: crate::compat::Newer<Option<Resolution>>,
        }
        let f: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            destination: f.destination.0,
            space: f.space,
            request: f.request,
            attempt: f.attempt,
            resolution: f.resolution,
            previous: f.previous.0,
        })
    }
}

impl GapResolution {
    /// The CER-7d text, shared by the presenting client and journal verifiers (§20.1).
    pub fn render(&self, id: rtk_types::ProposalId, expiry: Timestamp) -> String {
        if let (Some(destination), Some(attempt)) = (self.destination, self.attempt) {
            let action = match self.resolution {
                Resolution::ConfirmedDone => "Confirm that this attempt happened",
                Resolution::ConfirmedNotDone => "Confirm that this attempt did not happen",
                Resolution::Abandoned => "Abandon this attempt with its outcome unknown",
            };
            let prior = self.previous.map_or_else(String::new, |previous| {
                format!("Earlier decision {previous:?}.\n")
            });
            return format!(
                "{prior}Request {} in retired space {} has an unknown outcome after the move to {destination}.\n{action}?\nAttempt {attempt}. This records a decision only for this attempt. It cannot authorize another call.\nProposal {id} expires {}.\n",
                self.request,
                self.space,
                expiry.rfc3339()
            );
        }
        let mut text = format!(
            "Request {} in space {} is outcome-unknown: evidence-gap. The record of what was \
                 attempted for it is incomplete or was already decided about, so nobody can tell \
                 from it whether its effect happened.\n{}\n{}\n",
            self.request,
            self.space,
            self.attempt.map_or_else(
                || "No attempt is on record here.".to_owned(),
                |attempt| format!("The latest attempt on record here is {attempt}."),
            ),
            match self.resolution {
                Resolution::ConfirmedDone => "Record that it happened? It will not be run again.",
                Resolution::ConfirmedNotDone =>
                    "Record that it did not happen? It may then be run once more, which repeats the effect if it did happen.",
                Resolution::Abandoned =>
                    "Abandon it? It will not be run again, and whether it happened stays unknown.",
            }
        );
        if let Some(previous) = self.previous {
            let previous = match previous {
                Resolution::ConfirmedDone => "confirmed-done",
                Resolution::ConfirmedNotDone => "confirmed-not-done",
                Resolution::Abandoned => "abandoned",
            };
            text.push_str(&format!(
                "This replaces the previous decision of {previous}.\n"
            ));
        }
        text.push_str(&format!(
            "Proposal {id}; decide before {}.\n",
            expiry.rfc3339()
        ));
        text
    }
}

/// Proof of the human decision. The rest of the rendering is reconstructed from the
/// record and its journal scope, so no untyped proposal bytes enter the journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReconciliationCeremony {
    /// A decision about one retired attempt, with no permission to re-execute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<SpaceId>,
    pub created_at: Timestamp,
    pub expiry: Timestamp,
    pub confirmation: Signed<crate::CeremonyConfirmation>,
    pub previous: Option<Resolution>,
    /// RCE of the SDK's signed MemberPosture for the confirming device. Absent
    /// only in older journal entries, which must retain their signed encoding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posture: Option<serde_bytes::ByteBuf>,
}

impl<'de> Deserialize<'de> for ReconciliationCeremony {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            destination: crate::compat::Newer<Option<SpaceId>>,
            created_at: Timestamp,
            expiry: Timestamp,
            confirmation: Signed<crate::CeremonyConfirmation>,
            previous: Option<Resolution>,
            #[serde(default)]
            posture: crate::compat::Newer<Option<serde_bytes::ByteBuf>>,
        }
        let f: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            destination: f.destination.0,
            created_at: f.created_at,
            expiry: f.expiry,
            confirmation: f.confirmation,
            previous: f.previous,
            posture: f.posture.0,
        })
    }
}

/// A reconciler's record, signed by the reconciler's device. Decoding refuses a record that fails
/// [`ReconciliationRecord::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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
    /// The `attempt_epoch` a deliberate re-run uses: present for `confirmed-not-done` and for no
    /// other resolution.
    pub next_attempt_epoch: Option<u64>,
    /// Required for a gap or contradiction. Ordinary decisions retain their original encoding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<Box<ReconciliationCeremony>>,
}

impl ReconciliationRecord {
    /// Verify the separated confirmation under the reconciler principal's confirming
    /// device key, at settlement time even when reading history much later.
    pub fn verify_ceremony(
        &self,
        space: SpaceId,
        key: &rtk_crypto::VerifyingKey,
    ) -> Result<(), ProtoError> {
        let invalid = || ProtoError::Invalid("reconciliation: missing or mismatched ceremony");
        let proof = self.ceremony.as_ref().ok_or_else(invalid)?;
        let c = proof.confirmation.verify(key)?;
        let gap = GapResolution {
            destination: proof.destination,
            space,
            request: self.request_id,
            attempt: (self.attempt_id != AttemptId::from_bytes([0; 16])).then_some(self.attempt_id),
            resolution: self.resolution,
            previous: proof.previous,
        };
        if c.class != crate::CeremonyClass::AcknowledgeEvidenceGap
            || c.decision != crate::CeremonyDecision::Confirm
            || c.channel == crate::CeremonyChannel::SharedShell
            || c.confirmed_at < proof.created_at
            || c.confirmed_at >= proof.expiry
            || self.time < proof.created_at
            || self.time >= proof.expiry
            || c.rendered
                != crate::ceremony::digest(
                    c.proposal,
                    c.class,
                    &gap.render(c.proposal, proof.expiry),
                )?
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Check the record's own invariants (§10.2, §10.3 rule 37): the epoch increases only when a
    /// reconciler records `confirmed-not-done`, so that resolution names a next epoch above 0 (the
    /// first attempt's) and `confirmed-done` and `abandoned` name none. That it is exactly one
    /// more than the effect's previous epoch needs the effect's earlier records, so whoever folds
    /// them checks it.
    pub fn validate(&self) -> Result<(), ProtoError> {
        match (self.resolution, self.next_attempt_epoch) {
            (Resolution::ConfirmedNotDone, Some(epoch)) if epoch >= 1 => Ok(()),
            (Resolution::ConfirmedNotDone, _) => Err(ProtoError::Invalid(
                "reconciliation: confirmed-not-done without a next attempt epoch above 0",
            )),
            (_, None) => Ok(()),
            (_, Some(_)) => Err(ProtoError::Invalid(
                "reconciliation: a next attempt epoch outside confirmed-not-done",
            )),
        }
    }
}

/// The decoded form before [`ReconciliationRecord::validate`] runs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReconciliationRecord {
    attempt_id: AttemptId,
    effect_id: EffectId,
    request_id: RequestId,
    resolution: Resolution,
    reconciler: DeviceId,
    time: Timestamp,
    next_attempt_epoch: Option<u64>,
    #[serde(default)]
    ceremony: crate::compat::Newer<Option<Box<ReconciliationCeremony>>>,
}

impl<'de> Deserialize<'de> for ReconciliationRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawReconciliationRecord = crate::compat::fields(deserializer)?;
        let record = ReconciliationRecord {
            attempt_id: raw.attempt_id,
            effect_id: raw.effect_id,
            request_id: raw.request_id,
            resolution: raw.resolution,
            reconciler: raw.reconciler,
            time: raw.time,
            next_attempt_epoch: raw.next_attempt_epoch,
            ceremony: raw.ceremony.0,
        };
        record.validate().map_err(serde::de::Error::custom)?;
        Ok(record)
    }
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

/// The kind of service enlisted (§3.5). Its identity stays in the sealed declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostService {
    /// An I-2 webhook endpoint.
    Ingest,
    /// A proxy authorized to handle credentials.
    CredentialProxy,
    /// A host-operated secret custodian.
    Custodian,
    /// A gateway and its operator.
    Gateway,
    /// A summarizer with access to plaintext.
    Summarizer,
}

/// The path an object left by (§7.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisclosurePath {
    /// A service was enlisted. This alone says nothing about any particular message.
    HostEnlistment(HostService),
    /// An inbound payload verified at the host (§17.3 I-2).
    HostIngest,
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
    /// Metadata sent to an external media forwarder (§6.14). The nonce links this
    /// intent to the sealed announcement, which names the operator.
    CallForwarding([u8; 16]),
    /// A backup the user opted into.
    Backup,
    /// An unchanged S1 gift and its signed standing across spaces (§7.11).
    SecretCarry,
    /// A local copy sealed for possible later reporting (§9.4).
    ReportPreserve,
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

/// The signed record of the exact outgoing bytes (§17.3). The URL stays sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookEvidence {
    /// SHA-256 of the final body, including any encryption.
    pub payload_digest: [u8; 32],
    /// The approved destination required an operator exception.
    pub internal_exception: bool,
}

/// A disclosure-ledger intent (§7.10), signed by the endpoint making the exposure and journaled
/// together with its attempt record. Sink identities and URLs are not here: they live in the
/// sealed ledger entry in the space, subject to detail retention.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureIntent {
    /// Present for egress webhooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<WebhookEvidence>,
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
    /// §7.10. A disclosure without a claimed operation cannot choose a request or
    /// attempt belonging to another operation. Both IDs are specific to its issuer.
    pub fn disclosure_ids(
        space: SpaceId,
        actor: DeviceId,
        ledger: LedgerId,
    ) -> Result<(RequestId, AttemptId), ProtoError> {
        let digest = tagged_digest("ratatoskr.disclosure.ids/1", &(space, actor, ledger))?;
        let mut request = [0; 16];
        let mut attempt = [0; 16];
        request.copy_from_slice(&digest[..16]);
        attempt.copy_from_slice(&digest[16..]);
        Ok((
            RequestId::from_bytes(request),
            AttemptId::from_bytes(attempt),
        ))
    }

    /// This evidence records only an exposure. It cannot spend approvals or
    /// authorize execution under somebody else's claim.
    pub fn standalone_disclosure(&self) -> bool {
        let Some(intent) = self.disclosure() else {
            return false;
        };
        let d = &intent.statement;
        let r = &self.record().statement;
        r.effect_class == EffectClass::E1
            && r.claim_generation == Generation(0)
            && self.approvals().is_empty()
            && r.time == d.time
            && matches!(
                d.path,
                DisclosurePath::GatewayRead
                    | DisclosurePath::Backup
                    | DisclosurePath::Archive
                    | DisclosurePath::Projection
                    | DisclosurePath::CallForwarding(_)
                    | DisclosurePath::SecretCarry
                    | DisclosurePath::HostIngest
                    | DisclosurePath::HostEnlistment(_)
            )
            && Self::disclosure_ids(d.space, d.actor, d.ledger_id)
                .is_ok_and(|ids| ids == (r.request_id, r.attempt_id))
    }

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

/// Proof of a durable attempt append (§7.11, §10.3). The event digest covers
/// the signed attempt, any disclosure intent and every consumed approval.
/// Deduplication does not change the committed fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptCommit {
    pub space: SpaceId,
    pub position: u64,
    pub event: crate::DedupKey,
}

impl Statement for AttemptCommit {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.attempt.commit", rtk_crypto::KeyClass::Broker)
    }
}

/// The broker attests that this exact signed reconciliation passed its journal fence.
/// A sealed notification alone cannot establish that a role acted before a gap or decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationCommit {
    pub space: SpaceId,
    pub event: crate::DedupKey,
}

impl Statement for ReconciliationCommit {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.reconciliation.commit",
            rtk_crypto::KeyClass::Broker,
        )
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

    /// The journal entry body: the event's RCE encoding. Refused when an outcome or a
    /// reconciliation breaks its invariants, so no body is produced that [`Self::from_body`]
    /// would refuse.
    pub fn to_body(&self) -> Result<Vec<u8>, ProtoError> {
        match self {
            EvidenceEvent::Outcome(outcome) => outcome.statement.validate()?,
            EvidenceEvent::Reconciliation(record) => record.statement.validate()?,
            EvidenceEvent::Attempt(_) | EvidenceEvent::ApprovalConsumption(_) => {}
        }
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode a journal entry body; an outcome or a reconciliation that fails its invariants is
    /// refused.
    pub fn from_body(body: &[u8]) -> Result<Self, ProtoError> {
        Ok(rtk_codec::from_slice(body)?)
    }
}
