//! The [`EffectRunner`] (§10.2–§10.4, architecture §3.4): every E2/E3 effect of a typed request
//! runs through it, driving `rtk-delivery`'s effect machine journal-first:
//!
//! 1. under the request's execution lock, re-check authority, burn, freshness, the automation
//!    pause and the approvals the operation needs, then sign the attempt record with the device
//!    key and keep it in the local attempt log;
//! 2. append the record, the disclosure intent of a disclosure and the consumed approvals as one
//!    evidence event and wait for the broker's durable journal acknowledgment
//!    (an unavailable, fenced or uncertain append means no call), then emit the sealed `attempt` copy;
//! 3. take the one-call permit (persisted, so no second caller can take it) and hand it to the
//!    [`ExternalSystem`] with `attempt_id` and `ext_key`;
//! 4. seal the outcome details as a space message, then append the coarse outcome record; an
//!    ambiguous E2 outcome is looked up by the same `ext_key`, an ambiguous E3 `at-least-once`
//!    outcome is retried and counted as a possible duplicate, an ambiguous E3 `at-most-once`
//!    outcome is `outcome-unknown` for the reconciler;
//! 5. send the request's result, fenced by the claim, and wait for the broker to accept it.
//!
//! Each persistence boundary carries a failpoint (`executor.pb1` … `executor.pb5`). After a
//! crash at any of them, [`EffectRunner::run`] resumes from the local attempt log. A runner
//! never treats missing evidence as proof that no attempt happened: an executor that did not
//! journal the effect itself (a replacement executor, or one whose claim is not the first) and
//! has no authenticated evidence of the effect's attempts treats it as an evidence gap (E2:
//! lookup only; E3: `outcome-unknown: evidence-gap`), and a restored endpoint marks every
//! effect it touched that way when it resynchronizes (§4.6 rules 97–98).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use rtk_crypto::EffectKey;
use rtk_delivery::{
    AttemptState, EffectChecks, EffectDeclaration, EffectMachine, EpochResolution, JournalResult,
    LookupResult, ReconcilerDecision, RecoveryAction, SignerBinding, classify_operation,
};
use rtk_env::log::{Step, note};
use rtk_net::{Destination, HttpRequest, Limits, Network, SendProgress};
use rtk_proto::custody::bound_target;
use rtk_proto::{
    ApprovalDigest, AttemptEvent, AttemptRecord, ControlPayload, DisclosedObject, DisclosureIntent,
    DisclosurePath, EvidenceEvent, ExtKey, LedgerId, OutcomeRecord, OutcomeStatus, Payload,
    RecipientClass, ReconciliationRecord, Resolution, ResultStatus, Signed,
};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, E3Stance, EffectClass, EffectId, Generation, MessageRef,
    Outcome, RequestId, Seq, SpaceId, ThreadId, Timestamp, UnknownReason,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::client::BrokerClient;
use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::outbox::{Compose, OutboxId};
use crate::request::RequestRecord;
use crate::space;
use crate::store::kind;

pub(crate) mod replay;
mod settlement;
pub(crate) mod steps;
pub(crate) use settlement::EXTENSION_TARGET_CONTROL;
pub(crate) mod source;
pub use settlement::Shown;

/// What the deployment declares about an external system (§10.2): only a system that keeps
/// idempotency keys durably, offers lookup by key and retains keys longer than every retry
/// and redrive horizon is E2 for keyed writes. Short URL deletion (§10.6)
/// instead checks the current destination and tolerates repeated removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDeclaration {
    /// The system keeps idempotency keys durably.
    pub durable_external_keys: bool,
    /// The system answers outcome lookups by key.
    pub external_lookup: bool,
    /// How long it keeps a key.
    pub external_retention: DurationMs,
    /// Repeats are harmless (E3 `at-least-once` is allowed only then).
    pub duplicate_tolerant: bool,
}

/// The external system's response, sealed as the outcome details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalResponse {
    /// The HTTP status (or the adapter's equivalent), when one was received.
    pub status: Option<u16>,
    /// The body.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

impl ExternalResponse {
    fn none() -> Self {
        ExternalResponse {
            status: None,
            body: Vec::new(),
        }
    }
}

/// What one external call returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallResult {
    /// The system performed the effect (or replayed its retained outcome for this key).
    Done(ExternalResponse),
    /// A definite refusal: the effect did not happen.
    Refused(ExternalResponse),
    /// Nothing left this executor: the failure is provably before the call (not ambiguous).
    NotSent,
    /// Whether the effect happened cannot be told (timeout, reset, crash, ambiguous status).
    Ambiguous(ExternalResponse),
}

impl CallResult {
    /// Local export adapters persist their result under ext_key in one transaction. An uncertain
    /// transaction cannot become a definite refusal; the E2 runner must look up that same key. A
    /// transaction that failed and rolled back because of this endpoint's own storage or runtime
    /// did nothing and says nothing about the export, so it is not a refusal either (which
    /// would fail the request for good): the attempt was not sent, and the next run makes it
    /// again under the same key.
    pub(crate) fn local_error(error: SdkError) -> Self {
        let outcome = rtk_types::HasOutcome::outcome(&error);
        let body = outcome.to_string().into_bytes();
        if matches!(outcome, Outcome::OutcomeUnknown { .. }) {
            Self::Ambiguous(ExternalResponse { status: None, body })
        } else if !crate::receive::item_error(&error) {
            Self::NotSent
        } else {
            Self::Refused(ExternalResponse {
                status: Some(403),
                body,
            })
        }
    }
}

/// What an outcome lookup by `ext_key` found (E2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupAnswer {
    /// The key was acted on.
    Found(ExternalResponse),
    /// The key is unknown to the system.
    NotFound,
    /// A retained artifact expired or was erased, supported by the system's retention evidence.
    Burned,
    /// A refused lookup says nothing about an earlier attempt.
    Refused(Outcome),
    /// The lookup itself failed.
    Unknown,
}

/// The one-call permit an [`ExternalSystem`] receives once the attempt is durably journaled:
/// the attempt, the external idempotency key every executor derives alike for this effect and
/// attempt epoch, and the claim generation for systems that check fences (§10.3). A custodian
/// use request carries `attempt` and `ext_key` exactly as given here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectPermit {
    /// The classified external boundary.
    pub class: rtk_proto::ExternalClass,
    /// The space.
    pub space: SpaceId,
    /// The request the effect serves.
    pub request: RequestId,
    /// The logical effect.
    pub effect: EffectId,
    /// The journaled attempt.
    pub attempt: AttemptId,
    /// The external idempotency key.
    pub ext_key: ExtKey,
    /// The executor's claim generation (the fencing token).
    pub claim_generation: Generation,
    /// The executing device.
    pub executor: DeviceId,
    /// The disclosure-ledger entry this attempt's intent made, for a disclosure.
    pub disclosure: Option<LedgerId>,
}

impl EffectPermit {
    /// The exact journal evidence expected by the custodian's use protocol. The use adapter
    /// forwards this with its handle and passport; no secret value passes through the SDK.
    pub fn custodian_effect(&self) -> rtk_proto::UseEffect {
        rtk_proto::UseEffect::Journaled {
            class: self.class,
            attempt_id: self.attempt,
            ext_key: self.ext_key,
            claim_generation: Some(self.claim_generation),
        }
    }
}

/// A disclosure an effect makes (§7.10): its intent is journaled in the attempt's own append,
/// before the exposure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disclosure {
    /// What leaves the group.
    pub object: DisclosedObject,
    /// By which path.
    pub path: DisclosurePath,
    /// To whom.
    pub recipient_class: RecipientClass,
    /// Whether the recipient is host-operated.
    pub host_operated: bool,
    /// When the exposure ends, if it does.
    pub expiry: Option<Timestamp>,
}

/// The concrete external boundary of one effect: what is called once the attempt is journaled.
/// HTTP systems use [`HttpSystem`]; custodian uses, egress webhooks, bridge posts and shortener
/// calls supply their own, so every E2/E3 boundary shares one journal-first lifecycle.
pub trait ExternalSystem: Send + Sync {
    /// The deployment's declaration about the system.
    fn declaration(&self) -> ExternalDeclaration;
    /// The target the attempt's `args_commitment` binds.
    fn target(&self) -> &str;
    /// The disclosure the call makes, when it is one.
    fn disclosure(&self) -> Option<Disclosure> {
        None
    }
    /// Freeze a webhook body using the first ledger reference, before signing the intent.
    fn webhook_evidence(
        &self,
        _ledger: LedgerId,
        _args: &[u8],
    ) -> Result<Option<rtk_proto::WebhookEvidence>> {
        Ok(None)
    }
    /// The exact use of a secret the call will make, by the digest its custodian computes
    /// ([`crate::secret_driver::bound::uses`]). The attempt commits to it before the call, and the
    /// custodian admits no other use under that attempt (§7.11 step 4). `ledger` is the disclosure
    /// this attempt is to make.
    fn uses(
        &self,
        _ledger: Option<LedgerId>,
        _op: &str,
        _args: &[u8],
    ) -> impl Future<Output = Option<[u8; 32]>> + Send {
        async { None }
    }
    /// Signed lookup prefix for a public extension result that the daemon must finish
    /// even after the invocation ends (§16.4). Other adapters own their own completion.
    fn extension_lookup(&self) -> Option<&str> {
        None
    }
    /// Exact E2 input, authorizing request and prepaid sends including this one.
    fn extension_replay(&self) -> Option<(&[u8], RequestId, u32)> {
        None
    }
    /// Whether what a call returns is for its caller alone, as what a credential reads is (§7.11
    /// steps 7-8). The response then stays in this device's attempt log, where the same request
    /// reads it again. The space is told how the call ended and nothing derived from the response:
    /// a digest of a short one gives it away.
    fn private(&self) -> bool {
        false
    }
    /// Make the call under `permit` with the request's operation and arguments.
    fn call(
        &self,
        permit: &EffectPermit,
        op: &str,
        args: &[u8],
    ) -> impl Future<Output = CallResult> + Send;
    /// Look the outcome up by `permit.ext_key` (E2).
    fn lookup(&self, permit: &EffectPermit) -> impl Future<Output = LookupAnswer> + Send;
}

/// An external HTTP system: what the effect `POST`s to and where it looks outcomes up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectTarget {
    /// `POST` target, called with the `Idempotency-Key` header set to `ext_key`.
    pub effect_url: String,
    /// Lookup prefix: `GET <prefix><key>` answers 200 when the key was acted on, 404 when not.
    pub lookup_url: Option<String>,
    /// The deployment's declaration.
    pub declaration: ExternalDeclaration,
}

/// An [`ExternalSystem`] reached over HTTPS through `rtk-net` (the only constructor of outbound
/// connections). A 2xx is done; 400, 401, 403, 404, 410, 413 and 422 are definite refusals;
/// 408, 425, 429, every 5xx and every failure after the first byte left are ambiguous; a failure
/// before the first byte is not sent (§17.3).
pub struct HttpSystem {
    network: Network,
    limits: Limits,
    target: EffectTarget,
}

impl HttpSystem {
    /// A system at `target`, called through `network` within `limits`.
    pub fn new(network: Network, limits: Limits, target: EffectTarget) -> Self {
        HttpSystem {
            network,
            limits,
            target,
        }
    }
    /// The bounded lookup reply for adapters whose contract distinguishes different
    /// responses with the same HTTP status.
    pub async fn lookup_response(&self, permit: &EffectPermit) -> Option<rtk_net::HttpResponse> {
        let prefix = self.target.lookup_url.as_deref()?;
        let destination =
            Destination::parse(&format!("{prefix}{}", hex(&permit.ext_key.0))).ok()?;
        let request = HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new()));
        self.network
            .send(request, self.limits, SendProgress::default())
            .await
            .ok()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl ExternalSystem for HttpSystem {
    fn declaration(&self) -> ExternalDeclaration {
        self.target.declaration
    }

    fn target(&self) -> &str {
        &self.target.effect_url
    }

    async fn call(&self, permit: &EffectPermit, _op: &str, args: &[u8]) -> CallResult {
        let Ok(destination) = Destination::parse(&self.target.effect_url) else {
            return CallResult::NotSent;
        };
        let mut request = HttpRequest::new(
            http::Method::POST,
            destination,
            Zeroizing::new(args.to_vec()),
        );
        let Ok(key) = http::HeaderValue::from_str(&hex(&permit.ext_key.0)) else {
            return CallResult::NotSent;
        };
        request.headers.insert("idempotency-key", key);
        if let Ok(fence) = http::HeaderValue::from_str(&permit.claim_generation.0.to_string()) {
            request.headers.insert("fencing-token", fence);
        }
        match self
            .network
            .send(request, self.limits, SendProgress::default())
            .await
        {
            Ok(response) => {
                let observed = ExternalResponse {
                    status: Some(response.status.as_u16()),
                    body: response.body.to_vec(),
                };
                if response.status.is_success() {
                    CallResult::Done(observed)
                } else if rtk_delivery::definite_refusal(response.status.as_u16()) {
                    CallResult::Refused(observed)
                } else {
                    CallResult::Ambiguous(observed)
                }
            }
            Err(error) if error.is_pre_send() => CallResult::NotSent,
            Err(error) => CallResult::Ambiguous(ExternalResponse {
                status: error.response_status,
                body: Vec::new(),
            }),
        }
    }

    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        match self.lookup_response(permit).await {
            Some(response) if response.status.is_success() => {
                LookupAnswer::Found(ExternalResponse {
                    status: Some(response.status.as_u16()),
                    body: response.body.to_vec(),
                })
            }
            Some(response) if response.status == http::StatusCode::NOT_FOUND => {
                LookupAnswer::NotFound
            }
            _ => LookupAnswer::Unknown,
        }
    }
}

/// How an effect ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectOutcome {
    /// An effect the authenticated journal shows as done, in a space where this endpoint can send
    /// nothing, so its request has no result from here. No external call is repeated.
    Recovered {
        /// The authenticated original outcome, including its details sequence reference.
        record: Signed<OutcomeRecord>,
    },
    /// It happened; the request's result is sequenced.
    Done {
        /// The external response.
        response: ExternalResponse,
        /// The sequenced result message.
        result: MessageRef,
    },
    /// It happened, and nothing here says what it returned. That is neither an empty answer nor a
    /// failure, and the request's result says so too.
    DoneWithoutAnswer {
        /// The sequenced result message.
        result: MessageRef,
    },
    /// The last attempt was definitely refused, either live or in the authenticated journal.
    FailedDefinite {
        /// The external response, empty when only the journal record survived.
        response: ExternalResponse,
        /// The sequenced result, absent when recovery cannot post in this space.
        result: Option<MessageRef>,
        /// An earlier attempt may have acted (§10.2), so the effect as a whole did not certainly
        /// fail. Any posted result says that its outcome is unknown.
        earlier_open: bool,
    },
    /// The outcome cannot be determined: `outcome-unknown` (or `outcome-unknown: evidence-gap`),
    /// handed to the reconciler. The effect is never retried silently.
    OutcomeUnknown {
        /// `evidence-gap` when the evidence of earlier attempts is incomplete.
        reason: Option<UnknownReason>,
    },
    /// A reconciler abandoned the effect: terminal.
    Abandoned,
}

impl EffectOutcome {
    fn unknown(gap: bool) -> Self {
        EffectOutcome::OutcomeUnknown {
            reason: gap.then_some(UnknownReason::EvidenceGap),
        }
    }
}

/// Where an effect stands, as the endpoint that executes it knows (§10.2, §10.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectStanding {
    /// Nothing of it can have happened: no call was started, the last one provably never left, or a
    /// reconciler confirmed that it was not done. Only here may another request carry the effect: a
    /// second request has no history of the first, and would do it again.
    NotDone,
    /// A call was started, and nothing on record says that it did not happen: neither how the last
    /// one ended nor, where it may be repeated, how an earlier one did.
    Started,
    /// Its outcome is unknown, and a reconciler is asked for it.
    AwaitsReconciler,
    /// It happened.
    Done,
    /// It definitely failed, or a reconciler abandoned it.
    Ended,
}

/// The persisted local attempt log of one effect (§10.3 additional copies).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct AttemptLog {
    /// Compare-and-swap version for every persisted lifecycle transition.
    revision: u64,
    space: SpaceId,
    request: RequestId,
    thread: ThreadId,
    effect: EffectId,
    claim_generation: Generation,
    lease_expires: Timestamp,
    /// The current attempt, its disclosure intent, the approvals it consumes, and whether its
    /// one append was acknowledged.
    record: Option<Signed<AttemptRecord>>,
    disclosure: Option<Signed<DisclosureIntent>>,
    approvals: BTreeSet<ApprovalDigest>,
    record_acked: bool,
    record_position: Option<Seq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit: Option<rtk_crypto::Signature>,
    /// The target the attempt's commitment names: the custodian opens it (§7.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    /// The exact use of a secret the current attempt committed to with that target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uses: Option<[u8; 32]>,
    /// Every attempt ID used, in order.
    attempts: Vec<AttemptId>,
    /// The attempt whose one external call was started (the permit is taken once).
    call_started: Option<AttemptId>,
    /// The latest attempt whose call provably never left this executor, if no other followed it.
    not_sent: Option<AttemptId>,
    /// The earlier ones of which that is proved.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unsent: BTreeSet<AttemptId>,
    /// The outcome record of the current attempt and whether its append was acknowledged.
    outcome: Option<Signed<OutcomeRecord>>,
    outcome_acked: bool,
    /// The observed external response: what the effect returned only where [`Self::answer`] says so.
    response: Option<ExternalResponse>,
    /// `response` was shown for this effect by the outside system or its details, after a call
    /// that may have left another one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    answer_shown: bool,
    /// The original extension contract survives a catalog replacement. Never send a
    /// past attempt's key to a new lookup service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extension: Option<settlement::ExtensionLookup>,
    /// The extension whose call this is (§16.2c).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    made_by: Option<rtk_proto::ExtensionOrigin>,
    /// The result message.
    result: Option<OutboxId>,
    /// First attempt under this key, including an earlier holder's (§10.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_started: Option<Timestamp>,
    /// Possible and reported duplicates (§10.2 duplicate accounting).
    duplicates: u64,
    /// The evidence of earlier attempts is incomplete: never executed again until reconciled.
    evidence_gap: bool,
    /// Current resolutions for choosing the final decision about each attempt.
    resolutions: Vec<Signed<ReconciliationRecord>>,
}

impl AttemptLog {
    /// What the effect returned. The adapter decided that by the statuses its operation declares
    /// as completion, when it called or looked up. What an uncertain or refused call left behind,
    /// a 503 or an undeclared 202, is no answer, whatever a person decides afterwards.
    fn answer(&self) -> Option<&ExternalResponse> {
        let done = self
            .outcome
            .as_ref()
            .is_some_and(|outcome| outcome.statement.status == OutcomeStatus::Done);
        self.response.as_ref().filter(|_| self.answer_shown || done)
    }

    fn show_answer(&mut self, response: Option<ExternalResponse>) {
        self.answer_shown = response.is_some();
        self.response = response;
    }
    /// Whether the call of `attempt` provably never left this executor.
    fn never_left(&self, attempt: AttemptId) -> bool {
        self.not_sent == Some(attempt) || self.unsent.contains(&attempt)
    }
    /// Another attempt follows. What is proved of the last one stays proved.
    fn goes_on(&mut self) {
        self.unsent.extend(self.not_sent.take());
    }
}

/// Runs E2/E3 effects journal-first (§10.3).
pub struct EffectRunner {
    endpoint: Endpoint,
    pub(crate) made_by: Option<rtk_proto::ExtensionOrigin>,
}

/// How long a claim's lease lasts once taken.
pub use rtk_proto::CLAIM_LEASE;
const WAIT: Duration = Duration::from_secs(30);
/// How many automatic retries one run makes for an E3 `at-least-once` effect.
const AT_LEAST_ONCE_RETRIES: u32 = 3;

fn log_key(space: SpaceId, request: RequestId) -> Vec<u8> {
    crate::request::key(space, request)
}

/// Read the endpoint's own attempt log, checking the signed attempt before its fields become
/// the baseline for a verdict about a presented permit, arguments or target (PRD P8, §10.3).
fn read_log(ctx: &Ctx<'_>, key: &[u8]) -> Result<Option<AttemptLog>> {
    let log: Option<AttemptLog> = ctx.tx.get(kind::ATTEMPT, key)?;
    if let Some(record) = log.as_ref().and_then(|log| log.record.as_ref()) {
        let key = crate::evidence::historical_signer(ctx, record.statement.executor, record)
            .map_err(|error| {
                if crate::receive::item_error(&error) {
                    crate::store::corrupt("attempt signer")
                } else {
                    error
                }
            })?;
        record
            .verify(&key)
            .map_err(|_| crate::store::corrupt("attempt record"))?;
        if let Some(intent) = log.as_ref().and_then(|log| log.disclosure.as_ref()) {
            intent
                .verify(&key)
                .map_err(|_| crate::store::corrupt("disclosure intent"))?;
        }
    }
    if let Some(log) = &log {
        if let Some(outcome) = &log.outcome {
            outcome
                .verify(
                    &crate::receive::verdict(crate::evidence::historical_signer(
                        ctx,
                        outcome.statement.executor,
                        outcome,
                    ))?
                    .map_err(|_| crate::store::corrupt("outcome signer"))?,
                )
                .map_err(|_| crate::store::corrupt("outcome record"))?;
        }
        for record in &log.resolutions {
            record
                .verify(
                    &crate::receive::verdict(crate::evidence::historical_signer(
                        ctx,
                        record.statement.reconciler,
                        record,
                    ))?
                    .map_err(|_| crate::store::corrupt("reconciliation signer"))?,
                )
                .map_err(|_| crate::store::corrupt("reconciliation record"))?;
        }
    }
    Ok(log)
}

/// The space an effect takes content out of, whose own rules decide whether the host may read it
/// (§3.5). An endpoint runs its outbound effects from a space of its own, which says nothing about
/// the message they carry.
fn disclosed_space(object: Option<&DisclosedObject>, carrier: SpaceId) -> SpaceId {
    match object {
        Some(DisclosedObject::Message(message)) => message.space,
        _ => carrier,
    }
}

/// §10.3. Restore the round that determines the outside key. A decision
/// changes the key of the *next* attempt. Only the signed epoch orders
/// these decisions across devices, never the recorder's clock or the ID.
fn attempt_round(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    machine: &mut EffectMachine,
    for_attempt: Option<AttemptId>,
) -> Result<u64> {
    let effect = machine.effect();
    // A decision can arrive both with its receipt and on a later replay,
    // after the signer lost authority. It advanced the key exactly once.
    let prefix = log_key(space, request);
    let mut records = ctx
        .tx
        .scan::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &prefix)?;
    records.extend(
        ctx.tx
            .scan::<Signed<ReconciliationRecord>>(FORMER_DECISION, &prefix)?,
    );
    let mut epochs = Vec::new();
    for (_, record) in records {
        // A decision about one step says nothing of another.
        if record.statement.resolution != Resolution::ConfirmedNotDone
            || record.statement.effect_id != effect
        {
            continue;
        }
        let device = record.statement.reconciler;
        let key = crate::evidence::historical_signer(ctx, device, &record)?;
        epochs.push(EpochResolution {
            record,
            binding: SignerBinding { device, key },
            decision: ReconcilerDecision::Authorized,
        });
    }
    epochs.sort_by_key(|entry| entry.record.statement.next_attempt_epoch);
    epochs.dedup_by(|a, b| a.record == b.record);
    if let Some(attempt) = for_attempt
        && let Some(index) = epochs
            .iter()
            .position(|entry| entry.record.statement.attempt_id == attempt)
    {
        // Validate even the decisions after this attempt, but recover it
        // with only the decisions that preceded it.
        machine.clone().restore_epochs(&epochs)?;
        epochs.truncate(index);
    }
    machine.restore_epochs(&epochs)?;
    Ok(machine.attempt_epoch())
}

/// SDK-owned adapters verify the durable call state as well as the argument commitment;
/// calling their public trait method directly cannot manufacture a journaled authorization.
pub(crate) fn verify_local_permit(
    ctx: &mut Ctx<'_>,
    permit: &EffectPermit,
    op: &str,
    args: &[u8],
    target: &str,
) -> Result<()> {
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_in(ctx, permit.space)?;
    let key = log_key(permit.space, permit.request);
    let log = read_log(ctx, &key)?.ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
    let record = log
        .record
        .as_ref()
        .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
    if !log.record_acked
        || log.call_started != Some(permit.attempt)
        || log.effect != permit.effect
        || record.statement.attempt_id != permit.attempt
        || record.statement.executor != ctx.inner.device
        || permit.executor != ctx.inner.device
        || record.statement.disclosure_ref != permit.disclosure
        || permit.disclosure.is_none()
        || record.statement.claim_generation != permit.claim_generation
    {
        return Err(Outcome::Fenced.into());
    }
    // The journal backs the permit, so the request it was journaled for is this endpoint's own
    // record, and what the request keeps is read as such: a record missing or damaged there is a
    // fault of this endpoint's storage, never a verdict on the permit.
    let request = crate::request::load(ctx.tx, permit.space, permit.request)?
        .ok_or_else(|| crate::store::missing("request record"))?;
    let claim = request.claim.ok_or(SdkError::Outcome(Outcome::Fenced))?;
    if request.op != op
        || !claim.is_own(ctx)
        || claim.generation != permit.claim_generation
        || claim.expires() <= ctx.now
        || request.deadline <= ctx.now
    {
        return Err(Outcome::Fenced.into());
    }
    let secret = crate::request::effect_key(ctx.tx, permit.space, permit.request)?;
    let mut machine = EffectMachine::new(permit.effect, permit.request, classify_operation(None)?)?;
    attempt_round(ctx, permit.space, permit.request, &mut machine, None)?;
    if machine.external_key(&secret) != permit.ext_key
        || rtk_crypto::args_commitment(
            &secret,
            op,
            args,
            &bound_target(target, log.uses.as_ref()),
            &permit.effect,
        )? != record.statement.args_commitment.0
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let space: space::SpaceRecord =
        ctx.tx
            .require(kind::SPACE, permit.space.as_bytes(), "space record")?;
    if log
        .disclosure
        .as_ref()
        .is_some_and(|d| d.statement.host_operated)
    {
        let source = disclosed_space(
            log.disclosure.as_ref().map(|d| &d.statement.object),
            permit.space,
        );
        crate::space::host_export_gate(ctx, &space::load(ctx.tx, source)?)?;
    }
    crate::approval::committed(ctx.tx, permit.space, permit.request, &log.approvals)?;
    if crate::dispatch::automation_paused(ctx, &space)?
        || crate::andon::on_own_work(ctx, permit.space)?.stop_execution
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // The request's message is held by the record of the request itself.
    crate::receive::held(ctx.tx, request.message())?;
    crate::dispatch::retention_gate(ctx, request.message())?.map_err(SdkError::Outcome)?;
    crate::coordination::execution_gate(ctx, permit.space, permit.request)?;
    crate::dispatch::revalidate_execution(ctx, &space, request.message())?
        .map_err(SdkError::Outcome)?;
    Ok(())
}

/// Return the exact acknowledged evidence for an SDK-owned adapter's live call. This does
/// not grant authority: the adapter must also call [`verify_local_permit`] in this
/// transaction. It lets the adapter present the very event the broker's journal holds.
pub(crate) fn local_attempt_event(
    ctx: &Ctx<'_>,
    permit: &EffectPermit,
) -> Result<(AttemptEvent, Seq)> {
    let log: AttemptLog = ctx
        .tx
        .get(kind::ATTEMPT, &log_key(permit.space, permit.request))?
        .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
    let record = log
        .record
        .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
    let position = log
        .record_position
        .filter(|seq| seq.0 > 0)
        .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
    if !log.record_acked
        || log.call_started != Some(permit.attempt)
        || log.space != permit.space
        || log.request != permit.request
        || log.effect != permit.effect
        || log.claim_generation != permit.claim_generation
        || record.statement.attempt_id != permit.attempt
        || record.statement.executor != permit.executor
        || permit.executor != ctx.inner.device
        || record.statement.claim_generation != permit.claim_generation
        || record.statement.disclosure_ref != permit.disclosure
    {
        return Err(Outcome::Fenced.into());
    }
    Ok((
        AttemptEvent::new(record, log.disclosure, log.approvals)?,
        position,
    ))
}

/// The journal's receipt for one attempt of this device, and what its commitment was made with.
#[derive(Clone)]
pub(crate) struct JournaledAttempt {
    pub event: AttemptEvent,
    pub position: u64,
    pub commit: rtk_crypto::Signature,
    pub epoch: u64,
    pub target: String,
    pub uses: Option<[u8; 32]>,
}
pub(crate) fn receipt_of(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
) -> Result<Option<JournaledAttempt>> {
    let Some(log) = read_log(ctx, &log_key(space, request))? else {
        return Ok(None);
    };
    let (Some(record), Some(position), Some(commit), Some(target)) =
        (log.record, log.record_position, log.commit, log.target)
    else {
        return Ok(None);
    };
    if !log.record_acked || record.statement.attempt_id != attempt {
        return Ok(None);
    }
    let mut machine = EffectMachine::new(log.effect, request, classify_operation(None)?)?;
    let epoch = attempt_round(ctx, space, request, &mut machine, Some(attempt))?;
    Ok(Some(JournaledAttempt {
        event: AttemptEvent::new(record, log.disclosure, log.approvals)?,
        position: position.0,
        commit,
        epoch,
        target,
        uses: log.uses,
    }))
}

const EFFECT_RECEIPT: &str = "effect-receipt";

/// Keep the first observation per attempt and kind, including an earlier unknown
/// when reconciliation subsequently settles the same effect (§9.2).
fn keep_effect_receipt(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: AttemptId,
    effect: EffectId,
    kind: rtk_proto::ReceiptKind,
) -> Result<()> {
    let mut key = crate::evidence::outcome_key(space, attempt);
    key.extend(rtk_codec::to_vec(&kind)?);
    if !ctx.tx.exists(EFFECT_RECEIPT, &key)? {
        let receipt = rtk_proto::Receipt::new(
            kind,
            rtk_proto::ReceiptSubject::Effect {
                effect_id: effect,
                attempt_id: attempt,
            },
            rtk_proto::Issuer::Device(ctx.inner.device),
            ctx.now,
        )?;
        ctx.tx.put(
            EFFECT_RECEIPT,
            &key,
            &Signed::sign(receipt, ctx.inner.keys().signing())?,
        )?;
    }
    Ok(())
}

impl Endpoint {
    /// This executor's signed observations of an attempt, independent of its final disposition.
    pub async fn effect_receipts(
        &self,
        space: SpaceId,
        attempt: AttemptId,
    ) -> Result<Vec<Signed<rtk_proto::Receipt>>> {
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .scan::<Signed<rtk_proto::Receipt>>(
                    EFFECT_RECEIPT,
                    &crate::evidence::outcome_key(space, attempt),
                )?
                .into_iter()
                .map(|(_, receipt)| receipt)
                .collect())
        })
        .await
    }
}

fn persist_log(ctx: &Ctx<'_>, log: &mut AttemptLog) -> Result<()> {
    let tx = ctx.tx;
    let key = log_key(log.space, log.request);
    // The log being saved was read from this row, which nothing removes: one that is gone is a
    // fault of this endpoint's storage, not a fence another executor took.
    let old = read_log(ctx, &key)?.ok_or_else(|| crate::store::missing("attempt log"))?;
    if old.revision != log.revision {
        return Err(Outcome::CasConflict.into());
    }
    log.revision = log
        .revision
        .checked_add(1)
        .ok_or(SdkError::Outcome(Outcome::Fenced))?;
    if tx.exists(RECONCILE_PENDING, &key)? {
        tx.delete(RECONCILE_PENDING, &key)?;
    }
    if log.extension.is_some() {
        replay::changed(ctx.tx, log.space, log.request);
    }
    replay::reserve(ctx, log)?;
    tx.put(kind::ATTEMPT, &key, log)?;
    if log.record_acked
        && let Some(record) = &log.record
    {
        tx.put(
            crate::evidence::ATTEMPT,
            &crate::evidence::outcome_key(log.space, record.statement.attempt_id),
            record,
        )?;
    }
    if log.record_acked
        && let (Some(record), Some(position)) = (&log.record, log.record_position)
    {
        tx.put(
            "attempt-position",
            &crate::evidence::outcome_key(log.space, record.statement.attempt_id),
            &position,
        )?;
    }
    if log.outcome_acked
        && let Some(outcome) = &log.outcome
    {
        tx.put(
            crate::evidence::OUTCOME,
            &crate::evidence::outcome_key(log.space, outcome.statement.attempt_id),
            outcome,
        )?;
    }
    if log.record_acked
        && let (Some(record), Some(intent)) = (&log.record, &log.disclosure)
    {
        let event = rtk_proto::AttemptEvent::new(
            record.clone(),
            Some(intent.clone()),
            log.approvals.clone(),
        )?;
        crate::label_state::record_event(ctx, log.space, &EvidenceEvent::Attempt(Box::new(event)))?;
    }
    if log.outcome_acked
        && let Some(outcome) = &log.outcome
    {
        crate::label_state::record_event(ctx, log.space, &EvidenceEvent::Outcome(outcome.clone()))?;
        let observed = &outcome.statement;
        if crate::device_rotation::signed_here(ctx, observed.executor, outcome)?
            && observed.status == OutcomeStatus::Done
            && let Some(intent) = &log.disclosure
            && intent.statement.attempt_id == observed.attempt_id
        {
            use rtk_proto::ReceiptKind;
            let kind = match &intent.statement.path {
                DisclosurePath::Bridge(_) => Some(ReceiptKind::BridgePosted),
                DisclosurePath::Notify(_) => Some(ReceiptKind::NoticeSent),
                DisclosurePath::Webhook
                    if log
                        .response
                        .as_ref()
                        .and_then(|r| r.status)
                        .is_some_and(|s| (200..300).contains(&s)) =>
                {
                    Some(ReceiptKind::WebhookDelivered)
                }
                _ => None,
            };
            if let Some(kind) = kind {
                keep_effect_receipt(
                    ctx,
                    log.space,
                    observed.attempt_id,
                    observed.effect_id,
                    kind,
                )?;
            }
        }
    }
    ctx.next_generation()?;
    Ok(())
}

/// The per-request execution lock: every runner and clone of one endpoint shares it, so one
/// effect is driven by at most one caller at a time.
pub(crate) type EffectLocks = crate::endpoint::SharedLocks<(SpaceId, RequestId)>;

/// What tells the members of a space of a disclosure (§7.10).
pub(crate) const DISCLOSURE_CONTROL: &str = "rtk-sdk.disclosure";
/// What a reconciler sends into the space with its journaled resolution, so executors learn it.
pub(crate) const RECONCILIATION_CONTROL: &str = "rtk-sdk.reconciliation";

impl EffectRunner {
    /// Personal notification plans (§17.6) must originate on the registering
    /// endpoint. A peer can send the same operation but cannot supply aliases.
    pub async fn require_local_request(
        &self,
        space: SpaceId,
        request: RequestId,
        owner: rtk_types::PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Result<()> {
        if self.endpoint.device() != device {
            return Err(Outcome::PolicyDenied.into());
        }
        self.endpoint
            .run_changed(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.requester != owner
                    || held.header.statement.sender_device != device
                    || ctx.principal()? != owner
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok(())
            })
            .await
    }

    /// Recover the original immutable outbound plan after a worker/process restart. This
    /// uses the request's sealed argument store, never a second plaintext bridge spool.
    pub async fn outbound_arguments(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.endpoint
            .run_changed(move |ctx| {
                crate::facts::require_fresh_in(ctx, space)?;
                crate::recovery_evidence::require_ready(ctx)?;
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.history_only {
                    return Err(Outcome::BundleStale.into());
                }
                crate::receive::held(ctx.tx, held.message())?;
                crate::dispatch::retention_gate(ctx, held.message())?.map_err(SdkError::Outcome)?;
                let record = space::load(ctx.tx, space)?;
                crate::dispatch::revalidated(ctx, &record, held.message())?
                    .map_err(SdkError::Outcome)?;
                crate::request::args(ctx.tx, space, request)
            })
            .await
    }
    /// A runner for `endpoint`.
    pub fn new(endpoint: Endpoint) -> Self {
        EffectRunner {
            endpoint,
            made_by: None,
        }
    }

    async fn lock(&self, space: SpaceId, request: RequestId) -> tokio::sync::OwnedMutexGuard<()> {
        self.effect_lock(space, request).lock_owned().await
    }

    fn effect_lock(&self, space: SpaceId, request: RequestId) -> Arc<tokio::sync::Mutex<()>> {
        crate::endpoint::shared_lock(&self.endpoint.inner.effect_locks, (space, request))
    }

    /// Claim a held request for execution at fencing generation `generation` (§14.2): the claim
    /// is a sequenced `progress` message whose header carries the `claim` state change, which the
    /// broker fences.
    pub async fn claim(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        generation: Generation,
    ) -> Result<()> {
        self.claim_for(client, space, request, generation, CLAIM_LEASE)
            .await
    }

    /// Acquire a generation with the signed lease duration the broker must enforce.
    pub async fn claim_for(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        generation: Generation,
        lease: DurationMs,
    ) -> Result<()> {
        let _guard = self.lock(space, request).await;
        let held = self.request_record(space, request).await?;
        if held.history_only {
            return Err(SdkError::Outcome(Outcome::BundleStale));
        }
        let thread = held.header.statement.thread;
        let id = self
            .endpoint
            .claim_for(space, thread, request, generation, lease)
            .await?;
        client.wait_accepted(id, WAIT).await?;
        self.remember_claim(space, request, thread, generation)
            .await
    }

    /// Also used after a crash between the claim's acceptance and the local write.
    /// The caller holds the execution lock.
    async fn remember_claim(
        &self,
        space: SpaceId,
        request: RequestId,
        thread: ThreadId,
        generation: Generation,
    ) -> Result<()> {
        let made_by = self.made_by.clone();
        self.endpoint
            .run(move |ctx| {
                let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
                let claim = crate::request::require(ctx.tx, space, request)?
                    .claim
                    .ok_or(SdkError::Outcome(Outcome::Fenced))?;
                if !claim.is_own(ctx) || claim.generation != generation {
                    return Err(Outcome::Fenced.into());
                }
                let lease_expires = claim.expires();
                let key = log_key(space, request);
                let mut log = match read_log(ctx, &key)? {
                    Some(mut log) => {
                        if made_by.is_some() {
                            log.made_by = made_by;
                        }
                        log.claim_generation = generation;
                        log.lease_expires = lease_expires;
                        log
                    }
                    None => AttemptLog {
                        revision: 0,
                        space,
                        request,
                        thread,
                        effect,
                        claim_generation: generation,
                        lease_expires,
                        record: None,
                        disclosure: None,
                        approvals: BTreeSet::new(),
                        record_acked: false,
                        record_position: None,
                        commit: None,
                        target: None,
                        uses: None,
                        attempts: Vec::new(),
                        call_started: None,
                        not_sent: None,
                        unsent: BTreeSet::new(),
                        outcome: None,
                        outcome_acked: false,
                        response: None,
                        answer_shown: false,
                        extension: None,
                        made_by,
                        result: None,
                        key_started: None,
                        duplicates: 0,
                        evidence_gap: false,
                        resolutions: Vec::new(),
                    },
                };
                log.revision = log
                    .revision
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Fenced))?;
                ctx.tx.put(kind::ATTEMPT, &key, &log)
            })
            .await
    }

    pub(crate) async fn never_left(&self, space: SpaceId, request: RequestId) -> Result<bool> {
        self.endpoint
            .run(move |ctx| {
                let log = read_log(ctx, &log_key(space, request))?;
                Ok(log.is_some_and(|log| {
                    let last = log
                        .record
                        .as_ref()
                        .map(|record| record.statement.attempt_id);
                    last.is_some_and(|attempt| log.outcome.is_none() && log.never_left(attempt))
                }))
            })
            .await
    }

    async fn request_record(&self, space: SpaceId, request: RequestId) -> Result<RequestRecord> {
        self.endpoint
            .run(move |ctx| crate::request::require(ctx.tx, space, request))
            .await
    }

    /// The attempt log this endpoint keeps for the request: none unless it ran the effect. A log
    /// that cannot be read is a fault of this endpoint's own storage, not an absent one.
    async fn held_log(&self, space: SpaceId, request: RequestId) -> Result<Option<AttemptLog>> {
        self.endpoint
            .run(move |ctx| read_log(ctx, &log_key(space, request)))
            .await
    }

    async fn log(&self, space: SpaceId, request: RequestId) -> Result<AttemptLog> {
        self.held_log(space, request)
            .await?
            .ok_or(SdkError::Outcome(Outcome::Fenced))
    }

    async fn save(&self, log: &mut AttemptLog) -> Result<()> {
        let mut saved = log.clone();
        log.revision = self
            .endpoint
            .run(move |ctx| {
                persist_log(ctx, &mut saved)?;
                if saved.outcome_acked {
                    source::queue(ctx, &saved)?;
                }
                Ok(saved.revision)
            })
            .await?;
        Ok(())
    }

    async fn effect_key(&self, space: SpaceId, request: RequestId) -> Result<EffectKey> {
        self.endpoint
            .run(move |ctx| crate::request::effect_key(ctx.tx, space, request))
            .await
    }

    async fn args(&self, space: SpaceId, request: RequestId) -> Result<Zeroizing<Vec<u8>>> {
        self.endpoint
            .run(move |ctx| crate::request::args(ctx.tx, space, request))
            .await
    }

    /// The class and stance `op` runs under against a system that declares `declaration`, with
    /// this endpoint's retry and redrive horizons.
    pub async fn classification(
        &self,
        op: &str,
        declaration: ExternalDeclaration,
    ) -> Result<rtk_delivery::EffectClassification> {
        let descriptor = self.endpoint.inner.registry.resolve(op);
        if op == crate::links::UNSHORTEN && descriptor.effect_class == EffectClass::E2 {
            if !declaration.external_lookup || !declaration.duplicate_tolerant {
                return Ok(classify_operation(None)?);
            }
            return Ok(rtk_delivery::EffectClassification::short_url_deletion());
        }
        let settings = self.endpoint.operational_defaults().await?;
        Ok(classify_operation(Some(EffectDeclaration {
            class: Some(descriptor.effect_class),
            stance: descriptor.e3_stance,
            duplicate_tolerant: declaration.duplicate_tolerant,
            internal_transaction_dedup_fence: false,
            synchronous_durability: false,
            durable_external_keys: declaration.durable_external_keys,
            external_lookup: declaration.external_lookup,
            external_retention: declaration.external_retention,
            retry_horizon: settings.retry_horizon,
            redrive_horizon: settings.redrive_window,
            clock_skew: settings.signature_freshness,
        }))?)
    }

    /// The domain decisions in force at this boundary, decided again from the held request now:
    /// its validation steps 1–5 (authority with its capability token at this moment, consent,
    /// history-only import), its burn state under the retention gate, the automation pause, the
    /// claim fence and lease, the deadline, the restore and regression state.
    async fn checks(&self, held: &RequestRecord, log: &AttemptLog) -> Result<EffectChecks> {
        self.checks_of(held, log.evidence_gap).await
    }

    async fn checks_of(&self, held: &RequestRecord, gap: bool) -> Result<EffectChecks> {
        let message = held.message();
        let request_id = held.request_id();
        let decided = self
            .endpoint
            .run(move |ctx| {
                crate::recovery_evidence::require_ready(ctx)?;
                // The request is held, so its space and its message are records of this
                // endpoint's own: where storage does not return them it has failed, which fails
                // the check and says nothing about the request.
                let record: space::SpaceRecord =
                    ctx.tx
                        .require(kind::SPACE, message.space.as_bytes(), "space record")?;
                crate::receive::held(ctx.tx, message)?;
                let burn = crate::dispatch::retention_gate(ctx, message)?;
                let claims = crate::dispatch::still_claims(ctx, &record)?;
                let authority = crate::dispatch::revalidate_execution(ctx, &record, message)?
                    .map(|_| ())
                    .and(claims)
                    .and_then(|()| {
                        crate::coordination::execution_gate(ctx, message.space, request_id)
                            .map_err(|error| rtk_types::HasOutcome::outcome(&error))
                    });
                // Space warnings pause automation. Stop-execution holds running effects;
                // pause-dispatch is checked when starting claims or dispatch (§20, §14.5).
                let paused = crate::dispatch::automation_paused(ctx, &record)?
                    || crate::andon::on_own_work(ctx, message.space)?.stop_execution;
                let resync = crate::rejoin::resync_held(ctx.tx, message.space)?;
                let request = crate::request::load(ctx.tx, message.space, request_id)?
                    .ok_or_else(|| crate::store::missing("request record"))?;
                let claim = request.claim.ok_or(SdkError::Outcome(Outcome::Fenced))?;
                let key = log_key(message.space, request_id);
                if ctx.tx.get::<Generation>(GIVEN_BACK, &key)? == Some(claim.generation) {
                    return Err(Outcome::Fenced.into());
                }
                Ok((burn, authority, paused, resync, claim))
            })
            .await?;
        let (burn, authority, paused, resync, claim) = decided;
        let authority = match authority {
            Err(Outcome::TargetBurned | Outcome::NotVisible) => Err(Outcome::BurnedBeforeDelivery),
            other => other,
        };
        Ok(EffectChecks {
            // A warning never coexists with unrestricted automation (§20).
            authority: if paused {
                Err(Outcome::PolicyDenied)
            } else {
                authority
            },
            budget: Ok(()),
            burn,
            consent: Ok(()),
            current_holder: claim.device,
            claim_generation: claim.generation,
            lease_expires: claim.expires(),
            deadline: held.deadline,
            evidence_complete: !resync && !gap,
            broker_regressed: self.endpoint.broker_regressed(),
        })
    }

    async fn append(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        event: EvidenceEvent,
        approvals_through: Option<Seq>,
    ) -> Result<(JournalResult, Option<rtk_proto::AttemptAck>)> {
        match client.append_checked(space, event, approvals_through).await {
            Ok(ack) => Ok((JournalResult::DurableApplied, Some(ack))),
            Err(SdkError::Outcome(Outcome::Fenced)) => Ok((JournalResult::Fenced, None)),
            Err(SdkError::Outcome(Outcome::JournalUnavailable)) => {
                Ok((JournalResult::Unavailable, None))
            }
            // The broker may have committed this exact event, but it did not acknowledge it.
            // Keep the pending attempt and resend its unchanged deduplication key. An explicit
            // evidence gap remains a separate refusal; retrying cannot repair missing history.
            Err(SdkError::Outcome(Outcome::OutcomeUnknown { reason: None })) => {
                Ok((JournalResult::Unavailable, None))
            }
            Err(error) => Err(error),
        }
    }

    fn binding_of_self(&self) -> SignerBinding {
        SignerBinding {
            device: self.endpoint.device(),
            key: self.endpoint.device_key(),
        }
    }

    /// The signer binding of a device: this device, or a device whose key the recorded
    /// device-set chain of its principal certifies.
    async fn binding<T: rtk_proto::Statement + Clone + Send + Sync + 'static>(
        &self,
        device: DeviceId,
        record: &Signed<T>,
    ) -> Result<SignerBinding> {
        let record = record.clone();
        self.endpoint
            .run(move |ctx| {
                Ok(SignerBinding {
                    device,
                    key: crate::evidence::historical_signer(ctx, device, &record)?,
                })
            })
            .await
    }

    /// Whether the journal shows that an attempt before the current one acted, though a person had
    /// closed it as not done. A refusal of the current one is then no failure of the effect.
    async fn acted_before(&self, log: &AttemptLog) -> Result<bool> {
        let (space, effect) = (log.space, log.effect);
        let current = log.record.as_ref().map(|r| r.statement.attempt_id);
        self.endpoint
            .run(move |ctx| {
                for (_, record) in ctx
                    .tx
                    .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, effect.as_bytes())?
                {
                    let attempt = record.statement.attempt_id;
                    let outcome: Option<Signed<OutcomeRecord>> = ctx.tx.get(
                        crate::evidence::OUTCOME,
                        &crate::evidence::outcome_key(space, attempt),
                    )?;
                    if current != Some(attempt)
                        && outcome.is_some_and(|o| o.statement.status == OutcomeStatus::Done)
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await
    }

    /// Recover a particular attempt, or replay all rounds for a new one.
    async fn machine(
        &self,
        log: &AttemptLog,
        classification: rtk_delivery::EffectClassification,
        for_attempt: Option<AttemptId>,
    ) -> Result<EffectMachine> {
        let (space, request, effect) = (log.space, log.request, log.effect);
        self.endpoint
            .run(move |ctx| {
                let mut machine = EffectMachine::new(effect, request, classification)?;
                attempt_round(ctx, space, request, &mut machine, for_attempt)?;
                Ok(machine)
            })
            .await
    }

    /// Run the effect of a held, claimed request, or resume it after a crash: the local attempt
    /// log says where it stopped. Concurrent callers for one request are serialized; only one
    /// of them can ever take the external-call permit of an attempt.
    pub async fn run<S: ExternalSystem>(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        system: &S,
    ) -> Result<EffectOutcome> {
        // The runner composes a generic adapter's crypto/storage futures. Keep that large
        // state off each caller's poll stack instead of requiring a larger runtime stack.
        // Retention has its own explicit/daemon owner. Cleanup failure after an acknowledged
        // external call must not replace that effect's durable outcome with an unrelated error.
        self.execute(client, space, request, system, None).await
    }

    /// Continue only the question just looked up, never a later decision or
    /// another invocation. Keep the lock through the new journal reservation.
    pub async fn resume_extension<S: ExternalSystem>(
        &self,
        client: &BrokerClient,
        asked: &EffectPermit,
        system: &S,
    ) -> Result<EffectOutcome> {
        self.execute(client, asked.space, asked.request, system, Some(asked))
            .await
    }

    async fn execute<S: ExternalSystem>(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        system: &S,
        resume: Option<&EffectPermit>,
    ) -> Result<EffectOutcome> {
        rtk_env::log::link(Some(request), None, None);
        // Erase the adapter future here so the gateway's HTTP task need not recursively
        // prove Send through both the server and outgoing client stacks.
        let execution: futures::future::BoxFuture<'_, Result<EffectOutcome>> =
            Box::pin(self.execute_inner(client, space, request, system, resume));
        rtk_env::log::Context::for_request(request)
            .scope(self.endpoint.native_call(execution))
            .await?
    }

    async fn execute_inner<S: ExternalSystem>(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        system: &S,
        resume: Option<&EffectPermit>,
    ) -> Result<EffectOutcome> {
        let _guard = self.lock(space, request).await;
        if self.endpoint.retired_destination(space).await?.is_some() {
            return Err(Outcome::Fenced.into());
        }
        if let Some(asked) = resume {
            let Some((current, settlement::Question::Open)) =
                self.question(client, space, request).await?
            else {
                return Err(Outcome::Fenced.into());
            };
            let Some((_, source, sends)) = system.extension_replay() else {
                return Err(Outcome::PolicyDenied.into());
            };
            let saved = self.saved_input(&self.log(space, request).await?).await?;
            if current.attempt != asked.attempt
                || current.ext_key != asked.ext_key
                || sends == 0
                || !saved.is_some_and(|r| r.source == source && r.remaining == sends)
            {
                return Err(Outcome::Fenced.into());
            }
        }
        if self.endpoint.broker_regressed()
            || self
                .endpoint
                .run(move |ctx| crate::contradiction::lost(ctx.tx, space))
                .await?
        {
            return Err(SdkError::Outcome(Outcome::BrokerRecordRegressed));
        }
        let held = self.request_record(space, request).await?;
        if held.history_only {
            return Err(SdkError::Outcome(Outcome::BundleStale));
        }
        // Bind this execution plan to the log revision observed before
        // consulting the adapter, which can block while another runner commits.
        let mut log = self.log(space, request).await?;
        let classification = self.classification(&held.op, system.declaration()).await?;
        if !matches!(classification.class(), EffectClass::E2 | EffectClass::E3) {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        // A replacement needs both the independent journal and the
        // primary's restore decision before acting on a recovered outcome.
        // Keep the replay through covered: the next replay clears its proof.
        let first_holder = log.claim_generation == Generation(1);
        let replay = if first_holder {
            None
        } else {
            client.whole_evidence(space, request).await
        };
        let marked = self.marked(space, request).await?;
        if marked && classification.class() != EffectClass::E2 {
            return Ok(EffectOutcome::unknown(true));
        }
        // A signed gap permits only the lookup path, even on the first
        // holder with its own copy of an outcome or an unsent attempt.
        let synchronized = (first_holder || replay.is_some()) && !marked;
        if !synchronized {
            log.evidence_gap = true;
        }
        let complete = synchronized
            && self
                .endpoint
                .run({
                    let log = log.clone();
                    move |ctx| covered(ctx, &log)
                })
                .await?;
        drop(replay);
        if complete {
            log.evidence_gap = false;
            let mut records = self.attempt_copies(log.effect, request, true).await?;
            if records.len() > 1 {
                // A third holder may have no local log at all. Count earlier
                // attempts before deciding whether to look up, finish or retry.
                (log, records) = self
                    .endpoint
                    .run(move |ctx| {
                        inherit_attempt_history(ctx, &mut log, &records)?;
                        Ok((log, records))
                    })
                    .await?;
            }
            for record in records {
                let attempt = record.statement.attempt_id;
                let own = log.record.clone();
                let outcome: Option<Signed<OutcomeRecord>> = self
                    .endpoint
                    .run(move |ctx| {
                        // Only how the latest attempt ended says how the effect did. An earlier one
                        // may have been closed and deliberately followed by another (§10.2).
                        if !is_latest(ctx, space, request, attempt, own.as_ref())? {
                            return Ok(None);
                        }
                        verified_outcome(ctx, space, attempt)
                    })
                    .await?;
                if let Some(outcome) = outcome {
                    if outcome.statement.effect_id != log.effect
                        || outcome.statement.request_id != request
                        || outcome.statement.attempt_id != attempt
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    if outcome.statement.status != OutcomeStatus::Unknown {
                        if log.outcome.as_ref() != Some(&outcome) {
                            log.response = None;
                        }
                        log.record = Some(record);
                        log.record_acked = true;
                        log.outcome = Some(outcome.clone());
                        log.outcome_acked = true;
                        let operational = self
                            .endpoint
                            .run(move |ctx| Ok(space::load(ctx.tx, space)?.is_operational()))
                            .await?;
                        if !operational
                            && outcome.statement.status == OutcomeStatus::FailedDefinite
                            && self.acted_before(&log).await?
                        {
                            log.duplicates = log.duplicates.max(1);
                        }
                        self.save(&mut log).await?;
                        if !operational {
                            return Ok(match outcome.statement.status {
                                OutcomeStatus::Done => EffectOutcome::Recovered { record: outcome },
                                OutcomeStatus::FailedDefinite => EffectOutcome::FailedDefinite {
                                    response: log.response.unwrap_or_else(ExternalResponse::none),
                                    result: None,
                                    earlier_open: log.duplicates > 0,
                                },
                                OutcomeStatus::Unknown => EffectOutcome::unknown(false),
                            });
                        }
                        break;
                    }
                }
            }
        }
        self.adopt_resolutions(&mut log).await?;
        let effect_key = self.effect_key(space, request).await?;
        // Bind the exact guest input and its prepaid allowance, including for
        // re-invocations. A replacement cannot substitute a different body.
        let extension = if let Some(prefix) = system.extension_lookup() {
            let replay = system.extension_replay();
            let destination = match replay {
                Some((input, ..)) => rtk_crypto::args_commitment(
                    &effect_key,
                    "extension.replay",
                    input,
                    system.target(),
                    &log.effect,
                )?,
                None => rtk_crypto::args_commitment(
                    &effect_key,
                    "extension.target",
                    &(),
                    system.target(),
                    &log.effect,
                )?,
            };
            let mut contract = settlement::ExtensionLookup::new(
                prefix,
                system.declaration().external_retention,
                destination,
            );
            if let Some((input, source, sends)) = replay {
                let nonce = self
                    .endpoint
                    .run(|ctx| Ok(rtk_crypto::AeadNonce::random(ctx.rng)))
                    .await?;
                contract.replay = Some(settlement::Replay {
                    nonce: nonce.0,
                    source,
                    remaining: sends,
                    ciphertext: settlement::replay_key(&effect_key, log.effect)?.seal(
                        &nonce,
                        &destination,
                        input,
                    )?,
                });
            }
            Some(contract)
        } else {
            None
        };
        let target = extension
            .as_ref()
            .map_or_else(|| system.target().to_owned(), |contract| contract.target());
        // A copy outside the journal counts only for this exact operation (§10.3).
        // Recompute its use with its own disclosure, even when another executor made it.
        let mut copies = self.attempt_copies(log.effect, request, complete).await?;
        if !complete && !copies.is_empty() {
            let args = self.args(space, request).await?;
            let mut matching = Vec::new();
            for record in copies {
                let uses = system
                    .uses(record.statement.disclosure_ref, &held.op, args.as_slice())
                    .await;
                let expected = rtk_crypto::args_commitment(
                    &effect_key,
                    &held.op,
                    args.as_slice(),
                    &*bound_target(&target, uses.as_ref()),
                    &log.effect,
                )?;
                if record.statement.args_commitment.0 == expected {
                    matching.push(record);
                }
            }
            copies = matching;
        }
        // Neither an older record of this device nor a resolution for an earlier attempt says
        // anything about what another device attempted since. A log with neither is recovered from
        // the known attempts below.
        if log.record.is_some() || !log.resolutions.is_empty() {
            (log, copies) = self
                .endpoint
                .run(move |ctx| {
                    if take_over_latest(ctx, &mut log, &copies)? {
                        log.evidence_gap = !complete;
                        persist_log(ctx, &mut log)?;
                    }
                    Ok((log, copies))
                })
                .await?;
        }
        if let Some(record) = &log.record {
            let args = self.args(space, request).await?;
            log.uses = system
                .uses(record.statement.disclosure_ref, &held.op, args.as_slice())
                .await;
            if record.statement.args_commitment.0
                != rtk_crypto::args_commitment(
                    &effect_key,
                    &held.op,
                    args.as_slice(),
                    &*bound_target(&target, log.uses.as_ref()),
                    &log.effect,
                )?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if log.disclosure.is_none()
                && let Some(id) = record.statement.disclosure_ref
            {
                let executor = record.statement.executor;
                log.disclosure = self
                    .endpoint
                    .run(move |ctx| {
                        let intent: Signed<DisclosureIntent> = ctx.tx.require(
                            "disclosure-intent",
                            &[space.as_bytes().to_vec(), id.as_bytes().to_vec()].concat(),
                            "disclosure intent",
                        )?;
                        intent
                            .verify(&crate::evidence::historical_signer(ctx, executor, &intent)?)
                            .map_err(|_| crate::store::corrupt("disclosure intent"))?;
                        Ok(Some(intent))
                    })
                    .await?;
            }
            if !same_disclosure(log.disclosure.as_ref(), system.disclosure()) {
                return Err(Outcome::PolicyDenied.into());
            }
        }

        // Select the round after taking over the latest attempt. A former
        // decision advances the next round but does not settle this one.
        let decision = deciding(&log).cloned();
        let recovering = log
            .record
            .as_ref()
            .map(|r| r.statement.attempt_id)
            .filter(|id| marked || (decision.is_none() && log.not_sent != Some(*id)));
        let mut machine = self.machine(&log, classification, recovering).await?;
        if classification.class() == EffectClass::E2
            && decision.is_none()
            && let Some(first) = log.key_started
        {
            machine.limit_key_window(first);
        }
        let mut run = Run {
            runner: self,
            client,
            held,
            system,
            effect_key,
            extension,
            target: &target,
            retries: 0,
            posted_webhook: false,
            artifact: None,
        };

        let step = async {
            // A reconciler's resolution decides first.
            if !marked && let Some(resolution) = decision {
                match resolution.statement.resolution {
                    Resolution::ConfirmedDone => {
                        return run.finish(log, ResultStatus::Completed).await;
                    }
                    Resolution::Abandoned => {
                        return Ok(std::ops::ControlFlow::Break(EffectOutcome::Abandoned));
                    }
                    Resolution::ConfirmedNotDone
                        if log
                            .extension
                            .as_ref()
                            .is_some_and(|c| c.shown == Some(Resolution::ConfirmedNotDone)) =>
                    {
                        // A final negative covers the entire key, including earlier sends.
                        log.duplicates = 0;
                        return run.finish(log, ResultStatus::Failed(Outcome::Failed)).await;
                    }
                    Resolution::ConfirmedNotDone => {
                        // One deliberate re-run under the next attempt epoch (§10.2): the resolved
                        // attempt and its evidence gap are settled by the reconciler's record.
                        log.record = None;
                        log.key_started = None;
                        log.duplicates = 0;
                        log.response = None;
                        log.disclosure = None;
                        log.approvals.clear();
                        log.commit = None;
                        log.record_acked = false;
                        log.outcome = None;
                        log.outcome_acked = false;
                        log.call_started = None;
                        log.goes_on();
                        log.evidence_gap = false;
                        self.save(&mut log).await?;
                        return run.attempt(log, machine).await;
                    }
                }
            }

            // A recorded outcome: finish its append, then act on it.
            if !marked && let Some(outcome) = log.outcome.clone() {
                self.ensure_outcome(client, &mut log, &outcome).await?;
                return match outcome.statement.status {
                    OutcomeStatus::Done => run.finish(log, ResultStatus::Completed).await,
                    OutcomeStatus::FailedDefinite => {
                        run.finish(log, ResultStatus::Failed(Outcome::Failed)).await
                    }
                    OutcomeStatus::Unknown => run.ambiguous(log, machine).await,
                };
            }

            if let Some(record) = log.record.clone() {
                // An attempt whose append was not acknowledged: resend the same event.
                if !marked && !log.record_acked {
                    return run.journal_and_call(log, machine).await;
                }
                // The call provably never left: a new attempt under the same key is not ambiguous.
                if !marked && log.not_sent == Some(record.statement.attempt_id) {
                    return run.attempt(log, machine).await;
                }
                // Journaled with no outcome: the machine decides (§10.3 recovery).
                let evidence_complete =
                    !log.evidence_gap && !self.endpoint.resync_held(space).await?;
                let args = self.args(space, request).await?;
                let signer = self.binding(record.statement.executor, &record).await?;
                let action = machine.recover(
                    record,
                    None,
                    &signer,
                    &run.held.op,
                    args.as_slice(),
                    &*bound_target(&target, log.uses.as_ref()),
                    evidence_complete,
                    &run.effect_key,
                )?;
                return run.recovered(log, machine, action).await;
            }

            // Nothing journaled by this executor: another executor's sealed attempt copies, or no
            // evidence at all.
            if !copies.is_empty() {
                let copies = self
                    .endpoint
                    .run(move |ctx| {
                        Ok(ordered_attempts(ctx, space, request, &copies)?
                            .into_iter()
                            .cloned()
                            .collect::<Vec<_>>())
                    })
                    .await?;
                let args = self.args(space, request).await?;
                let mut action = RecoveryAction::Reconcile;
                // With no local attempt the ordered copies supply the one
                // whose recovery action we will use.
                if machine.attempt_epoch() > 0
                    && let Some(latest) = copies.last()
                {
                    machine = self
                        .machine(&log, classification, Some(latest.statement.attempt_id))
                        .await?;
                }
                for record in &copies {
                    let signer = self.binding(record.statement.executor, record).await?;
                    log.uses = system
                        .uses(
                            record.statement.disclosure_ref,
                            &run.held.op,
                            args.as_slice(),
                        )
                        .await;
                    // Only the authenticated complete replay can establish completeness.
                    action = machine.recover(
                        record.clone(),
                        None,
                        &signer,
                        &run.held.op,
                        args.as_slice(),
                        &*bound_target(&target, log.uses.as_ref()),
                        complete,
                        &run.effect_key,
                    )?;
                    if action == RecoveryAction::Contradicted {
                        break;
                    }
                }
                log.record = copies.last().cloned();
                log.record_acked = true;
                log.evidence_gap = !complete;
                self.save(&mut log).await?;
                return run.recovered(log, machine, action).await;
            }
            if (log.claim_generation > Generation(1) && !complete) || log.evidence_gap {
                // An earlier claim holder may have attempted the effect, and nothing here proves
                // otherwise: missing copies are not evidence of no attempt (§10.4).
                note!(
                    Warn,
                    Step::Attempt,
                    "effect evidence incomplete; no re-execution",
                    generation = log.claim_generation
                );
                log.evidence_gap = true;
                self.save(&mut log).await?;
                let action = machine.mark_evidence_gap(&run.effect_key);
                return run.recovered(log, machine, action).await;
            }
            run.attempt(log, machine).await
        }
        .await?;
        let outcome = run.drive(step).await?;
        if matches!(outcome, EffectOutcome::OutcomeUnknown { .. }) {
            // A gap with no known attempt cannot honestly name one. A transient
            // unknown resolved by lookup within drive is not the final observation.
            self.endpoint
                .run(move |ctx| {
                    if let Some(record) =
                        read_log(ctx, &log_key(space, request))?.and_then(|log| log.record)
                    {
                        keep_effect_receipt(
                            ctx,
                            space,
                            record.statement.attempt_id,
                            record.statement.effect_id,
                            rtk_proto::ReceiptKind::OutcomeUnknown,
                        )?;
                    }
                    Ok(())
                })
                .await?;
        }
        Ok(outcome)
    }

    async fn marked(&self, space: SpaceId, request: RequestId) -> Result<bool> {
        self.endpoint
            .run(move |ctx| Ok(crate::evidence::marked(ctx, space)?.contains(&request)))
            .await
    }

    /// Seal the outcome details as a sequenced space message; its sequence is the record's
    /// reference.
    async fn seal_details(
        &self,
        client: &BrokerClient,
        audience: Option<&RequestRecord>,
        log: &AttemptLog,
        attempt_id: AttemptId,
        response: &ExternalResponse,
    ) -> Result<Seq> {
        let mut compose = Compose::new(
            log.space,
            log.thread,
            Payload::Control(ControlPayload::OutcomeDetails {
                attempt_id,
                details: rtk_codec::to_vec(response)?,
            }),
        );
        // Where the call was private there is no answer in it, and everybody reads how it ended.
        if let Some(request) = audience {
            compose.audience = request.audience();
        }
        let id = self.endpoint.send(compose).await?;
        client.wait_accepted(id, WAIT).await
    }

    /// PB4 is shared by the call and a later positive E2 lookup (§19 step 4).
    async fn persist_outcome(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        log: &mut AttemptLog,
        machine: &mut EffectMachine,
        outcome: OutcomeRecord,
        response: ExternalResponse,
    ) -> Result<AttemptState> {
        let signed = Signed::sign(outcome, self.endpoint.keys().signing())?;
        let checks = self.checks(held, log).await?;
        let event = machine.record_outcome(
            signed.clone(),
            &self.binding_of_self(),
            &checks,
            self.endpoint.now(),
        )?;
        log.outcome = Some(signed);
        log.outcome_acked = false;
        log.response = Some(response);
        log.answer_shown = false;
        self.save(log).await?;
        let dedup = event.dedup_key()?;
        let (journaled, _) = self.append(client, log.space, event, None).await?;
        let state = machine.journal_result(dedup, journaled)?;
        log.outcome_acked = true;
        self.save(log).await?;
        rtk_env::failpoint!("executor.pb4")?;
        if state == AttemptState::Done
            && log.evidence_gap
            && self.marked(log.space, log.request).await?
        {
            // No result until a new signed snapshot confirms that the broker
            // applied this lookup and retired the restore mark.
            if !client.evidence_is_whole(log.space, log.request).await {
                return Err(Outcome::OutcomeUnknown {
                    reason: Some(UnknownReason::EvidenceGap),
                }
                .into());
            }
            log.evidence_gap = false;
            self.save(log).await?;
        }
        Ok(state)
    }

    /// Resume the exact signed PB4 append before publishing its result.
    async fn ensure_outcome(
        &self,
        client: &BrokerClient,
        log: &mut AttemptLog,
        outcome: &Signed<OutcomeRecord>,
    ) -> Result<()> {
        if log.outcome_acked {
            return Ok(());
        }
        match self
            .append(
                client,
                log.space,
                EvidenceEvent::Outcome(outcome.clone()),
                None,
            )
            .await?
            .0
        {
            JournalResult::DurableApplied => {}
            JournalResult::Fenced => return Err(Outcome::Fenced.into()),
            JournalResult::Unavailable => return Err(Outcome::JournalUnavailable.into()),
        }
        log.outcome_acked = true;
        self.save(log).await
    }

    /// Bring reconciliations received from the space into the log.
    async fn adopt_resolutions(&self, log: &mut AttemptLog) -> Result<()> {
        let (space, request) = (log.space, log.request);
        let received: Vec<(Vec<u8>, Signed<ReconciliationRecord>)> = self
            .endpoint
            .run(move |ctx| {
                let received: Vec<(Vec<u8>, Signed<ReconciliationRecord>)> = ctx
                    .tx
                    .scan(kind::RECONCILIATION, &log_key(space, request))?;
                for (_, record) in &received {
                    record
                        .verify(
                            &crate::receive::verdict(crate::evidence::historical_signer(
                                ctx,
                                record.statement.reconciler,
                                record,
                            ))?
                            .map_err(|_| crate::store::corrupt("reconciliation signer"))?,
                        )
                        .map_err(|_| crate::store::corrupt("reconciliation record"))?;
                }
                Ok(received)
            })
            .await?;
        let mut changed = false;
        for (_, record) in received {
            if !log.resolutions.contains(&record) {
                log.resolutions.push(record);
                changed = true;
            }
        }
        if changed {
            log.resolutions
                .sort_by_key(|r| r.statement.next_attempt_epoch.unwrap_or(u64::MAX));
            self.save(log).await?;
        }
        Ok(())
    }

    /// The sealed attempt copies of `effect`, verified under their historical device keys.
    /// A copy verified when stored; failed integrity on read is a local storage fault.
    async fn attempt_copies(
        &self,
        effect: EffectId,
        request: RequestId,
        journal_only: bool,
    ) -> Result<Vec<Signed<AttemptRecord>>> {
        self.endpoint
            .run(move |ctx| {
                let mut copies = if journal_only {
                    Vec::new()
                } else {
                    ctx.tx
                        .scan::<Signed<AttemptRecord>>(kind::ATTEMPT_COPY, effect.as_bytes())?
                };
                copies.extend(
                    ctx.tx.scan::<Signed<AttemptRecord>>(
                        crate::evidence::ATTEMPT,
                        effect.as_bytes(),
                    )?,
                );
                let mut all = std::collections::BTreeMap::new();
                for (key, copy) in copies {
                    // Several carrier requests can share one §10.6 effect. Each has its own claim and outcome.
                    if copy.statement.request_id != request {
                        continue;
                    }
                    copy.verify(
                        &crate::receive::verdict(crate::evidence::historical_signer(
                            ctx,
                            copy.statement.executor,
                            &copy,
                        ))?
                        .map_err(|_| crate::store::corrupt("attempt copy signer"))?,
                    )
                    .map_err(|_| crate::store::corrupt("attempt copy"))?;
                    // Authenticated journal records supersede non-authoritative copies.
                    all.insert(key, copy);
                }
                Ok(all.into_values().collect())
            })
            .await
    }

    /// Every attempt this endpoint knows for the request's effect: its local attempt log and
    /// the sealed attempt copies other executors sent into the space (§10.3).
    pub async fn known_attempts(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Vec<AttemptId>> {
        let effect = self
            .endpoint
            .run(move |ctx| crate::outbound::effect_id(ctx.tx, space, request))
            .await?;
        let mut known: Vec<AttemptId> = self
            .attempt_copies(effect, request, false)
            .await?
            .into_iter()
            .map(|record| record.statement.attempt_id)
            .collect();
        if let Some(log) = self.held_log(space, request).await? {
            known.extend(log.attempts);
        }
        known.sort();
        known.dedup();
        Ok(known)
    }

    /// Attempts a definite refusal has to account for, including earlier attempts
    /// without an answer. The full diagnostic list still includes unsent attempts.
    #[cfg(feature = "secret-driver")]
    pub(crate) async fn possibly_sent_attempts(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<BTreeSet<AttemptId>> {
        self.endpoint
            .run(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                let log = read_log(ctx, &log_key(space, request))?;
                may_have_acted(ctx, &held, log.as_ref())
            })
            .await
    }

    /// The signed attempt record this device journaled for the request's effect, once the
    /// journal has acknowledged it (§10.3). A reader that must name the attempt of an effect it
    /// just ran uses this: the recovered-record table only fills from a journal replay.
    pub async fn journaled_attempt(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<Signed<AttemptRecord>>> {
        let log = self.log(space, request).await?;
        Ok(log.record.filter(|_| log.record_acked))
    }

    /// This device's attempt for the request's effect while that effect is unreconciled: the
    /// journal acknowledged the attempt, no definite outcome was recorded for it, and no
    /// reconciler resolved that attempt (§10.2, §10.3). `None` when no attempt was journaled or the effect
    /// has been settled. A component that must name the effects a swap leaves running reads
    /// this: the answer comes from the journal, not from any process's memory.
    pub async fn unreconciled_attempt(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<Signed<AttemptRecord>>> {
        self.endpoint
            .run(move |ctx| {
                let key = log_key(space, request);
                let Some(log) = ctx.tx.get::<AttemptLog>(kind::ATTEMPT, &key)? else {
                    return Ok(None);
                };
                let definite = log
                    .outcome
                    .as_ref()
                    .is_some_and(|outcome| outcome.statement.status != OutcomeStatus::Unknown);
                // A resolution settles only the attempt it names (the rule `run` applies): one
                // for an earlier attempt, such as the `confirmed-not-done` that allowed this
                // deliberate re-run, settles nothing here.
                let resolutions = ctx
                    .tx
                    .scan::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &key)?;
                let reconciled = log.record.as_ref().is_some_and(|attempt| {
                    resolutions.iter().any(|(_, resolution)| {
                        resolution.statement.attempt_id == attempt.statement.attempt_id
                    })
                });
                Ok(log
                    .record
                    .filter(|_| log.record_acked && !definite && !reconciled))
            })
            .await
    }

    /// Is a fresh plan safe for this device's single-holder carrier? Even
    /// before a call, a journal gap or an attempt we cannot account for
    /// prevents replacement. A live plan keeps its original request ID.
    async fn replaceable_outbound(
        &self,
        event: crate::OutboundEvent,
        request: RequestId,
    ) -> Result<bool> {
        let space = event.message.space;
        let effect = event.effect_id(request)?;
        let known = self.attempt_copies(effect, request, false).await?;
        self.endpoint
            .run(move |ctx| {
                if crate::contradiction::lost(ctx.tx, space)? {
                    return Err(Outcome::BrokerRecordRegressed.into());
                }
                let log = read_log(ctx, &log_key(space, request))?;
                if let Some(log) = &log {
                    if log.effect != effect {
                        return Err(Outcome::TargetMismatch.into());
                    }
                    if log.evidence_gap || log.claim_generation != Generation(1) {
                        return Ok(false);
                    }
                }
                let held = crate::request::load(ctx.tx, space, request)?;
                if let Some(held) = &held {
                    if held.history_only
                        || held.result.is_some()
                        || held.header.statement.sender_device != ctx.inner.device
                        || crate::outbound::effect_id(ctx.tx, space, request)? != effect
                        || held.claim.is_some_and(|claim| !claim.is_own(ctx))
                        || held.last_generation(ctx.tx)?.0 > 1
                        || (held.deadline > ctx.now
                            && held.claim.is_none_or(|claim| claim.expires() > ctx.now))
                    {
                        return Ok(false);
                    }
                } else if log.is_some() {
                    return Ok(false);
                } else if crate::outbox::entries(ctx.tx, space)?.iter().any(|entry| {
                    entry.meta.kind == rtk_types::Kind::Request && entry.meta.request_id == request
                }) {
                    // The sequenced request and closure of its outbox row commit
                    // together. Until then keep the flight and its burn watch,
                    // even if the request deadline has already passed.
                    return Err(Outcome::DurablyQueued.into());
                }
                Ok(known.iter().all(|record| {
                    log.as_ref()
                        .is_some_and(|log| log.attempts.contains(&record.statement.attempt_id))
                }))
            })
            .await
    }

    /// Recovery evidence for a local outbound worker (§10.3, §10.6). An expired
    /// capability cannot undo a recorded call. This path grants no call permit
    /// and returns neither the arguments nor the external response.
    pub async fn settled_outbound(
        &self,
        client: &BrokerClient,
        event: crate::OutboundEvent,
        request: RequestId,
    ) -> Result<Option<EffectStanding>> {
        let space = event.message.space;
        let _guard = self.lock(space, request).await;
        let standing = self.standing(space, request).await?;
        if standing == EffectStanding::NotDone {
            if self.endpoint.broker_regressed() {
                return Err(Outcome::BrokerRecordRegressed.into());
            }
            return Ok(self
                .replaceable_outbound(event, request)
                .await?
                .then_some(standing));
        }
        if !matches!(standing, EffectStanding::Done | EffectStanding::Ended) {
            return Ok(None);
        }
        let mut log = self.log(space, request).await?;
        if log.effect != event.effect_id(request)? {
            return Err(Outcome::TargetMismatch.into());
        }
        // Finish an interrupted PB4 append even if execution has since expired.
        if let Some(outcome) = log.outcome.clone() {
            self.ensure_outcome(client, &mut log, &outcome).await?;
        }
        // While the request is usable, let the normal runner publish a missing
        // result (PB5) or return the original typed refusal.
        let now = self.endpoint.now();
        if (log.result.is_none() || standing == EffectStanding::Ended)
            && log.lease_expires > now
            && self.request_record(space, request).await?.deadline > now
            && crate::receive::verdict(self.outbound_arguments(space, request).await)?.is_ok()
        {
            return Ok(None);
        }
        Ok(Some(standing))
    }

    /// Where the request's effect stands by this endpoint's own records: its attempt log and the
    /// resolutions it holds. No broker is asked, so it answers while none can be reached.
    pub async fn standing(&self, space: SpaceId, request: RequestId) -> Result<EffectStanding> {
        self.endpoint
            .run(move |ctx| standing(ctx, space, request))
            .await
    }

    /// Hand an effect whose call was started, and whose outcome never got on record, to whoever
    /// reconciles it (§10.2), and say where it stands then. It is for an at-most-once effect: one
    /// that may be repeated finds out by running again.
    pub async fn hand_over(&self, space: SpaceId, request: RequestId) -> Result<EffectStanding> {
        // A call in progress has not lost its outcome.
        let _guard = self.lock(space, request).await;
        self.endpoint
            .run_changed(move |ctx| {
                if standing(ctx, space, request)? == EffectStanding::Started {
                    let key = log_key(space, request);
                    let log =
                        read_log(ctx, &key)?.ok_or_else(|| crate::store::missing("attempt log"))?;
                    ctx.tx.put(RECONCILE_PENDING, &key, &log.revision)?;
                }
                standing(ctx, space, request)
            })
            .await
    }

    /// Authenticated attempt records for diagnostics. Failed stored integrity is a local
    /// storage fault. The returned records contain metadata and commitments only.
    pub async fn attempt_records(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Vec<Signed<AttemptRecord>>> {
        let reference = self
            .endpoint
            .run(move |ctx| Ok(crate::request::require(ctx.tx, space, request)?.message()))
            .await?;
        if reference.space != space {
            return Err(Outcome::TargetMismatch.into());
        }
        self.endpoint.message_trace(reference).await?;
        self.endpoint
            .run(move |ctx| Self::attempt_records_in(ctx, space, request))
            .await
    }

    pub(crate) fn attempt_records_in(
        ctx: &Ctx<'_>,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Vec<Signed<AttemptRecord>>> {
        let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
        let mut records = Vec::new();
        let mut stored = ctx
            .tx
            .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, effect.as_bytes())?;
        // This device's own attempts stand under their space from the moment the journal
        // took them, and under their effect once the journal was read again.
        let own = ctx
            .tx
            .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, space.as_bytes())?;
        for (key, record) in own {
            if record.statement.request_id == request
                && stored.iter().all(|(_, known)| *known != record)
            {
                stored.push((key, record));
            }
        }
        for (_, record) in stored {
            record
                .verify(
                    &crate::receive::verdict(crate::evidence::historical_signer(
                        ctx,
                        record.statement.executor,
                        &record,
                    ))?
                    .map_err(|_| crate::store::corrupt("attempt signer"))?,
                )
                .map_err(|_| crate::store::corrupt("attempt record"))?;
            if record.statement.request_id == request && record.statement.effect_id == effect {
                records.push(record);
            }
        }
        records.extend(steps::attempts(ctx, space, request)?);
        let mut positions = Vec::with_capacity(records.len());
        for record in records {
            let position = ctx.tx.get::<Seq>(
                "attempt-position",
                &crate::evidence::outcome_key(space, record.statement.attempt_id),
            )?;
            positions.push((position, record));
        }
        positions.sort_by_key(|(position, _)| *position);
        Ok(positions.into_iter().map(|(_, record)| record).collect())
    }

    /// Authenticated outcome records paired with the request's attempt IDs.
    pub async fn outcome_records(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Vec<Signed<OutcomeRecord>>> {
        let attempts = self.attempt_records(space, request).await?;
        self.endpoint
            .run(move |ctx| Self::outcome_records_in(ctx, space, request, &attempts))
            .await
    }

    pub(crate) fn outcome_records_in(
        ctx: &Ctx<'_>,
        space: SpaceId,
        request: RequestId,
        attempts: &[Signed<AttemptRecord>],
    ) -> Result<Vec<Signed<OutcomeRecord>>> {
        let mut records = std::collections::BTreeMap::new();
        for attempt in attempts {
            if let Some(record) = ctx.tx.get::<Signed<OutcomeRecord>>(
                crate::evidence::OUTCOME,
                &crate::evidence::outcome_key(space, attempt.statement.attempt_id),
            )? {
                if record.statement.request_id != request
                    || !record.statement.matches_attempt(&attempt.statement)
                {
                    return Err(crate::store::corrupt("outcome record"));
                }
                record
                    .verify(&crate::evidence::historical_signer(
                        ctx,
                        record.statement.executor,
                        &record,
                    )?)
                    .map_err(|_| crate::store::corrupt("outcome record"))?;
                records.insert(record.statement.attempt_id, record);
            }
        }
        Ok(records.into_values().collect())
    }

    /// Possible and reported duplicates of this effect (§10.2 duplicate accounting).
    pub async fn duplicates(&self, space: SpaceId, request: RequestId) -> Result<u64> {
        Ok(self.log(space, request).await?.duplicates)
    }

    /// The local attempt log's attempt IDs for this effect, oldest first.
    pub async fn attempts(&self, space: SpaceId, request: RequestId) -> Result<Vec<AttemptId>> {
        Ok(self.log(space, request).await?.attempts)
    }

    /// What this executor kept of the external response to the last attempt, if it saw one.
    pub async fn last_response(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<ExternalResponse>> {
        Ok(self.log(space, request).await?.response)
    }

    /// Resolve an `outcome-unknown` effect as its named reconciler (§10.2, `rtk reconcile`):
    /// requires `reconcile` in the space. The signed resolution is journaled first, then sent
    /// into the space so the executors learn it: `confirmed-done` completes the effect,
    /// `abandoned` ends it, `confirmed-not-done` allows one deliberate re-run under the next
    /// attempt epoch.
    ///
    /// The decision is a person's (§20.1) wherever a gap in the evidence is possible and cannot
    /// be excluded, and wherever the attempt was resolved before, so that what a person decided is
    /// changed only by a person. It is then refused with a proposal, which
    /// [`Self::reconcile_evidence_gap`] completes. A token alone settles an attempt only if all of
    /// this holds: the space's journal was replayed to its head just now and holds the attempt,
    /// the broker marks no gap for the request, this device's own log has none, and nobody
    /// resolved the attempt yet.
    ///
    /// `note` is the reconciler's reason. It goes into the space, sealed, with the resolution.
    pub async fn reconcile(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        resolution: Resolution,
        note: String,
    ) -> Result<()> {
        // What takes effect in the space itself is never unknown, so nobody is asked about it.
        let held = self.request_record(space, request).await?;
        if self.endpoint.inner.registry.resolve(&held.op).effect_class == EffectClass::E1 {
            return Err(SdkError::Outcome(Outcome::CapabilityAbsent));
        }
        let _guard = self.lock(space, request).await;
        let replay = client.whole_evidence(space, request).await;
        let whole = replay.is_some();
        let attempt = self.latest_attempt(space, request).await?;
        rtk_env::log::link(Some(request), None, None);
        self.endpoint
            .run_changed({
                let note = note.clone();
                move |ctx| {
                    if !holds_reconcile(ctx, space)? {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    if whole && !needs_person(ctx, space, request, attempt)? {
                        return Ok(Ok(()));
                    }
                    let previous = decisions(ctx, space, request)?
                        .into_iter()
                        .filter(|record| record.attempt_id == attempt.unwrap_or(NO_ATTEMPT))
                        .max_by_key(|record| record.time)
                        .map(|record| record.resolution);
                    let (proposal, new) = crate::ceremony::require_once(
                        ctx,
                        crate::ceremony::TypedDecision::ReconcileEvidenceGap(
                            crate::ceremony::GapResolution {
                                destination: None,
                                previous,
                                space,
                                request,
                                attempt,
                                resolution,
                            },
                        ),
                        DurationMs::from_days(1),
                    )?;
                    // Beside the proposal and not in it: what a person confirms never shows the
                    // words of whoever asked (§20.1). Whoever asks again changes neither.
                    if new {
                        ctx.tx.put_with_secret(
                            GAP_NOTE,
                            proposal.as_bytes(),
                            &(),
                            Some(note.as_bytes()),
                        )?;
                    }
                    Ok(Err(SdkError::CeremonyRequired(proposal)))
                }
            })
            .await??;
        drop(replay);
        self.settle(client, space, request, attempt, resolution, note, None)
            .await
    }

    /// Complete the evidence-gap decision `proposal` with the ceremony confirmation of the
    /// person who made it, on a channel no agent can drive, and record it. The confirmation is
    /// used up by the transaction that records the resolution; until then it resumes it. It
    /// decides about the attempt it was shown with and about no later one.
    pub async fn reconcile_evidence_gap(
        &self,
        client: &BrokerClient,
        proposal: rtk_types::ProposalId,
        confirmation: Signed<rtk_proto::CeremonyConfirmation>,
    ) -> Result<()> {
        let (decided, _) = {
            let confirmation = confirmation.clone();
            self.endpoint
                .run(move |ctx| gap_decision(ctx, proposal, &confirmation))
                .await?
        };
        // What the journal can still tell comes first: a later attempt is another decision.
        if decided.destination.is_none() {
            if let Err(error) = client.synchronize_evidence(decided.space).await {
                note!(
                    Warn,
                    Step::Attempt,
                    "the evidence journal could not be read before a decision on a gap",
                    space = decided.space,
                    request = decided.request,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        let _guard = self.lock(decided.space, decided.request).await;
        let latest = if let Some(destination) = decided.destination {
            if self.endpoint.retired_destination(decided.space).await? != Some(destination)
                || client.successor_space != self.endpoint.session_of(destination).await?
            {
                return Err(Outcome::Fenced.into());
            }
            decided.attempt
        } else {
            self.latest_attempt(decided.space, decided.request).await?
        };
        let (note, ceremony) = self
            .endpoint
            .run_changed(move |ctx| {
                // Another confirmation may have completed it while this one waited.
                let (decided, pending) = gap_decision(ctx, proposal, &confirmation)?;
                if !holds_reconcile(ctx, decided.space)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                if latest != decided.attempt {
                    ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                    ctx.tx.delete(GAP_NOTE, proposal.as_bytes())?;
                    return Ok(Err(SdkError::Outcome(Outcome::PolicyInputStale)));
                }
                // Capture the declaration in the transaction that checked the ceremony.
                // Its signature and lifetime must also verify at the confirmation time.
                let posture = crate::posture::signed(
                    ctx.tx,
                    &ctx.inner.trust,
                    (pending.principal, confirmation.statement.device),
                    ctx.now,
                )?
                .ok_or(Outcome::SeparationRequired)?;
                check_confirmation_posture(
                    ctx,
                    pending.principal,
                    &confirmation.statement,
                    &posture,
                )?;
                let note = ctx.tx.get_secret(GAP_NOTE, proposal.as_bytes())?;
                let note = note.map_or_else(String::new, |note| {
                    String::from_utf8_lossy(&note).into_owned()
                });
                Ok(Ok((
                    note,
                    Box::new(rtk_proto::ReconciliationCeremony {
                        destination: decided.destination,
                        posture: Some(rtk_codec::to_vec(&posture)?.into()),
                        previous: decided.previous,
                        created_at: pending.created_at,
                        expiry: pending.expiry,
                        confirmation,
                    }),
                )))
            })
            .await??;
        if decided.destination.is_some() {
            return self.confirm_original(client, decided, ceremony).await;
        }
        self.settle(
            client,
            decided.space,
            decided.request,
            decided.attempt,
            decided.resolution,
            note,
            Some(ceremony),
        )
        .await
    }

    /// The latest attempt of the request's effect that this device knows of: its own log's,
    /// another executor's copy or the journal's.
    pub async fn latest_attempt(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<AttemptId>> {
        let effect = self
            .endpoint
            .run(move |ctx| crate::outbound::effect_id(ctx.tx, space, request))
            .await?;
        let mut prior: Vec<Signed<AttemptRecord>> =
            self.attempt_copies(effect, request, false).await?;
        prior.extend(
            self.held_log(space, request)
                .await?
                .and_then(|log| log.record),
        );
        self.endpoint
            .run(move |ctx| match latest_of(ctx, space, request, &prior)? {
                Some(record) => Ok(Some(record.statement.attempt_id)),
                // A request carried out in steps has none of its own.
                None => steps::open(ctx, space, request),
            })
            .await
    }

    /// Journal and announce a resolution that was allowed; the caller holds the effect's lock.
    /// With no attempt known, it names none and covers the effect as a whole.
    #[allow(clippy::too_many_arguments)]
    async fn settle(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        attempt: Option<AttemptId>,
        resolution: Resolution,
        note: String,
        ceremony: Option<Box<rtk_proto::ReconciliationCeremony>>,
    ) -> Result<()> {
        let held = self.request_record(space, request).await?;
        let me = self.endpoint.device();
        let attempt_id = attempt.unwrap_or(NO_ATTEMPT);
        let effect = self
            .endpoint
            .run(move |ctx| {
                let step = steps::attempts(ctx, space, request)?
                    .into_iter()
                    .find(|record| record.statement.attempt_id == attempt_id);
                match step {
                    Some(record) => Ok(record.statement.effect_id),
                    None => crate::outbound::effect_id(ctx.tx, space, request),
                }
            })
            .await?;
        // The machine checks the record against the effect it resolves.
        let descriptor = self.endpoint.inner.registry.resolve(&held.op);
        let settings = self.endpoint.operational_defaults().await?;
        let classification = classify_operation(Some(EffectDeclaration {
            class: Some(descriptor.effect_class),
            stance: descriptor.e3_stance,
            duplicate_tolerant: descriptor.e3_stance == E3Stance::AtLeastOnce,
            internal_transaction_dedup_fence: false,
            synchronous_durability: false,
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            retry_horizon: settings.retry_horizon,
            redrive_horizon: settings.redrive_window,
            clock_skew: settings.signature_freshness,
        }))?;
        let (mut machine, epoch) = self
            .endpoint
            .run(move |ctx| {
                let mut machine = EffectMachine::new(effect, request, classification)?;
                let epoch = attempt_round(ctx, space, request, &mut machine, None)?;
                Ok((machine, epoch))
            })
            .await?;
        let now = self.endpoint.now();
        let decided = ceremony
            .as_ref()
            .map(|proof| proof.confirmation.statement.proposal);
        let record = Signed::sign(
            ReconciliationRecord {
                ceremony,
                attempt_id,
                effect_id: effect,
                request_id: request,
                resolution,
                reconciler: me,
                time: now,
                next_attempt_epoch: (resolution == Resolution::ConfirmedNotDone)
                    .then_some(epoch.saturating_add(1)),
            },
            self.endpoint.keys().signing(),
        )?;
        let key = match self.effect_key(space, request).await {
            Ok(key) => key,
            // A burn took the request's content and with it the key of a further call, which a
            // resolution does not make: what already happened can still be settled.
            Err(SdkError::Outcome(Outcome::TargetBurned)) => EffectKey::from_bytes([0; 32]),
            Err(error) => return Err(error),
        };
        machine.mark_evidence_gap(&key);
        let binding = self.binding_of_self();
        let sink = self.endpoint.inner.trace.get();
        let observation = sink.map(|sink| {
            let input = rtk_delivery::trace::Input::Reconcile {
                machine: Box::new(machine.clone()),
                record: Box::new(record.clone()),
                binding: binding.clone(),
            };
            (sink, input)
        });
        let resolved = machine.reconcile(
            record.clone(),
            &binding,
            ReconcilerDecision::Authorized,
            now,
        );
        if let Some((sink, input)) = observation {
            sink.record(rtk_env::TraceRecord::new(
                input.machine(),
                rtk_codec::to_vec(&input).unwrap_or_default(),
                rtk_delivery::trace::encode(&resolved).unwrap_or_default(),
                now,
            ));
        }
        let event = resolved?;
        let dedup = event.dedup_key()?;
        let (journaled, ack) = self.append(client, space, event, None).await?;
        machine.journal_result(dedup, journaled)?;
        let signature = ack
            .and_then(|ack| ack.reconciliation)
            .ok_or(Outcome::JournalUnavailable)?;
        let body = rtk_codec::to_vec(&(record, signature))?;
        self.endpoint
            .run_changed(move |ctx| {
                record_reconciliation(ctx, space, &body)?;
                let main = space::load(ctx.tx, space)?.main_thread;
                crate::outbox::queue(
                    ctx,
                    Compose::new(
                        space,
                        main,
                        Payload::Control(ControlPayload::Domain {
                            name: RECONCILIATION_CONTROL.into(),
                            body,
                        }),
                    ),
                )?;
                if !note.trim().is_empty() {
                    let mut compose = Compose::new(
                        space,
                        main,
                        Payload::Control(ControlPayload::Domain {
                            name: RECONCILIATION_NOTE_CONTROL.into(),
                            body: rtk_codec::to_vec(&(request, note))?,
                        }),
                    );
                    compose.audience = crate::request::require(ctx.tx, space, request)?.audience();
                    crate::outbox::queue(ctx, compose)?;
                }
                if let Some(proposal) = decided {
                    ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                    ctx.tx.delete(GAP_NOTE, proposal.as_bytes())?;
                }
                Ok(())
            })
            .await
    }
}

/// The latest of a request's attempts. The claim's generation orders those of different devices.
/// Under one claim only journal positions establish order. For unordered
/// copies prefer unresolved work, breaking ties by ID, never executor time.
/// The inbox considers every unordered copy separately.
fn latest_of<'a>(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    records: impl IntoIterator<Item = &'a Signed<AttemptRecord>>,
) -> Result<Option<&'a Signed<AttemptRecord>>> {
    Ok(ordered_attempts(ctx, space, request, records)?.pop())
}

fn ordered_attempts<'a>(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    records: impl IntoIterator<Item = &'a Signed<AttemptRecord>>,
) -> Result<Vec<&'a Signed<AttemptRecord>>> {
    let settled: BTreeSet<AttemptId> = resolutions(ctx, space, request)?
        .iter()
        .map(|resolution| resolution.attempt_id)
        .collect();
    let mut ordered = Vec::new();
    for record in records {
        let attempt = &record.statement;
        if attempt.request_id != request {
            continue;
        }
        let position: Option<Seq> = ctx.tx.get(
            "attempt-position",
            &crate::evidence::outcome_key(space, attempt.attempt_id),
        )?;
        let order = (
            attempt.claim_generation,
            position.is_none(),
            position,
            !settled.contains(&attempt.attempt_id),
            attempt.attempt_id,
        );
        ordered.push((order, record));
    }
    ordered.sort_by_key(|(order, _)| *order);
    Ok(ordered.into_iter().map(|(_, record)| record).collect())
}

fn holds_reconcile(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let record = space::load(ctx.tx, space)?;
    Ok(record
        .policy
        .holds_at(ctx.principal()?, "reconcile", ctx.now))
}

/// The decision `proposal` asks for, if `confirmation` is its person's.
fn gap_decision(
    ctx: &Ctx<'_>,
    proposal: rtk_types::ProposalId,
    confirmation: &Signed<rtk_proto::CeremonyConfirmation>,
) -> Result<(crate::ceremony::GapResolution, rtk_proto::Proposal)> {
    use crate::ceremony::{self, TypedDecision};
    let pending =
        ceremony::pending(ctx.tx, proposal)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let TypedDecision::ReconcileEvidenceGap(decided) = ceremony::decision(&pending)? else {
        return Err(Outcome::Malformed.into());
    };
    ceremony::complete_own(ctx, &pending, confirmation, ceremony::Separation::Required)?;
    Ok((decided, pending))
}

/// The current journal must account for all known attempts, including
/// earlier ones that a later successful replay might otherwise obscure.
fn missing_attempt(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    effect: EffectId,
) -> Result<bool> {
    for source in [kind::ATTEMPT_COPY, crate::evidence::ATTEMPT] {
        for (_, record) in ctx
            .tx
            .scan::<Signed<AttemptRecord>>(source, effect.as_bytes())?
        {
            if record.statement.request_id == request
                && record.statement.effect_id == effect
                && !crate::evidence::holds(ctx, space, record.statement.attempt_id)?
            {
                verify_stored_attempt(ctx, &record)?;
                return Ok(true);
            }
        }
    }
    if let Some(log) = read_log(ctx, &log_key(space, request))? {
        for id in log.attempts {
            if !crate::evidence::holds(ctx, space, id)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether a person has to decide about `attempt` although the journal was just replayed and the
/// broker marks no gap: what this device holds leaves a gap possible, or the effect was decided
/// about or ended before.
fn needs_person(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: Option<AttemptId>,
) -> Result<bool> {
    let Some(attempt) = attempt else {
        // Nothing shows that nobody attempted it (§10.4).
        return Ok(true);
    };
    // A device that is catching up after a restore does not know what it did since its snapshot.
    if crate::rejoin::resync_held(ctx.tx, space)? {
        return Ok(true);
    }
    inconclusive_replay(ctx, space, request, attempt)
}

fn inconclusive_replay(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
) -> Result<bool> {
    // A sealed copy is not the journal, nor is what an earlier replay showed: an attempt that the
    // journal just replayed does not hold shows that it lost some or was replaced.
    let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
    if !crate::evidence::holds(ctx, space, attempt)?
        || missing_attempt(ctx, space, request, effect)?
    {
        return Ok(true);
    }
    contradicts(ctx, space, request, attempt, None)
}

/// Whether deciding about `attempt` goes against what is on record here. Where the decision is
/// known, `resolution` says it: one that says the same as the answer this device holds confirms it.
fn contradicts(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
    resolution: Option<Resolution>,
) -> Result<bool> {
    let definite =
        |outcome: &Signed<OutcomeRecord>| outcome.statement.status != OutcomeStatus::Unknown;
    let confirmed = |outcome: &Signed<OutcomeRecord>| {
        resolution.is_some()
            && outcome.statement.attempt_id == attempt
            && crate::evidence::outcome_decision(outcome.statement.status) == resolution
    };
    if let Some(log) = read_log(ctx, &log_key(space, request))?
        && (log.evidence_gap
            || log
                .outcome
                .as_ref()
                .is_some_and(|outcome| definite(outcome) && !confirmed(outcome)))
    {
        return Ok(true);
    }
    // To contradict an outcome on record is no routine either.
    if ctx
        .tx
        .get::<Signed<OutcomeRecord>>(
            crate::evidence::OUTCOME,
            &crate::evidence::outcome_key(space, attempt),
        )?
        .as_ref()
        .is_some_and(definite)
    {
        return Ok(true);
    }
    // A resolution that names no attempt covers the effect as a whole, and one that ended the
    // effect covers what was attempted later. Only a re-run that `confirmed-not-done` allowed for
    // an earlier attempt is a new question. It counts whether or not its author may still decide.
    let decided = decisions(ctx, space, request)?;
    Ok(decided.iter().any(|earlier| {
        earlier.attempt_id == attempt
            || earlier.attempt_id == NO_ATTEMPT
            || earlier.resolution != Resolution::ConfirmedNotDone
                && !steps::is_step(space, request, earlier.attempt_id, earlier.effect_id)
    }))
}

fn decisions(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Vec<ReconciliationRecord>> {
    let mut decided = resolutions(ctx, space, request)?;
    decided.extend(
        ctx.tx
            .scan::<Signed<ReconciliationRecord>>(FORMER_DECISION, &log_key(space, request))?
            .into_iter()
            .map(|(_, record)| record.statement),
    );
    Ok(decided)
}

/// Resolutions the journal holds whose authors may no longer decide here. They settle nothing.
const FORMER_DECISION: &str = "former-reconciliation";

/// Keep that `record`, whose signature the caller verified, once decided about its effect.
pub(crate) fn record_former_decision(
    ctx: &Ctx<'_>,
    space: SpaceId,
    record: &Signed<ReconciliationRecord>,
) -> Result<()> {
    let decision = &record.statement;
    let mut key = log_key(space, decision.request_id);
    key.extend_from_slice(decision.attempt_id.as_bytes());
    key.extend_from_slice(&decision.time.as_millis().to_be_bytes());
    replay::changed(ctx.tx, space, decision.request_id);
    ctx.tx.put(FORMER_DECISION, &key, record)
}

/// What a resolution names when no attempt is known: the effect as a whole.
const NO_ATTEMPT: AttemptId = AttemptId::from_bytes([0; 16]);

/// Why a reconciler settled a request as it did, in its own words: `(request, note)`. The signed
/// resolution is journaled where the host reads it, so the words travel apart from it, sealed.
pub(crate) const RECONCILIATION_NOTE_CONTROL: &str = "rtk-sdk.reconciliation-note";
/// The reason given with a request to settle an evidence gap, until its person decides.
const GAP_NOTE: &str = "evidence-gap-note";

/// Record a reconciler's resolution received in the space. The reconciler must hold
/// `reconcile` there and the record must verify under its device key.
pub(crate) fn record_reconciliation(ctx: &Ctx<'_>, space: SpaceId, body: &[u8]) -> Result<()> {
    let (record, signature): (Signed<ReconciliationRecord>, rtk_crypto::Signature) =
        rtk_codec::from_slice(body)?;
    let commit = Signed {
        statement: rtk_proto::ReconciliationCommit {
            space,
            event: EvidenceEvent::Reconciliation(record.clone()).dedup_key()?,
        },
        signature,
    };
    commit.verify(&crate::sequencer::key(ctx, space)?)?;
    apply_reconciliation(ctx, space, &record)
}

fn check_confirmation_posture(
    ctx: &Ctx<'_>,
    principal: rtk_types::PrincipalId,
    confirmation: &rtk_proto::CeremonyConfirmation,
    signed: &Signed<crate::MemberPosture>,
) -> Result<()> {
    if confirmation.channel != rtk_proto::CeremonyChannel::SeparateDevice {
        let at = confirmation.confirmed_at;
        return crate::ceremony::separated_by(ctx, principal, confirmation, at).map(drop);
    }
    let posture = crate::posture::presented(
        ctx,
        signed,
        (principal, confirmation.device),
        confirmation.confirmed_at,
    )?;
    crate::ceremony::check_separation(ctx, &posture)
}

/// Called only with a broker receipt or from authenticated journal replay.
pub(crate) fn apply_reconciliation(
    ctx: &Ctx<'_>,
    space: SpaceId,
    record: &Signed<ReconciliationRecord>,
) -> Result<()> {
    let reconciler = record.statement.reconciler;
    let principal = crate::facts::signed_by(ctx.tx, reconciler, record)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    crate::facts::sent(ctx, principal, reconciler, record)?;
    let held = space::load(ctx.tx, space)?;
    if !held.policy.holds_at(principal, "reconcile", ctx.now) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let decision = &record.statement;
    if crate::request::load(ctx.tx, space, decision.request_id)?.is_some()
        && !steps::belongs(
            ctx,
            space,
            decision.request_id,
            decision.attempt_id,
            decision.effect_id,
        )?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Some(proof) = &decision.ceremony {
        let device = proof.confirmation.statement.device;
        let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotAdmitted)?;
        let key = crate::evidence::historical_signer_in(&facts, device, &proof.confirmation)?;
        decision
            .verify_ceremony(space, &key)
            .map_err(|_| SdkError::Outcome(Outcome::PolicyDenied))?;
        let bytes = proof.posture.as_deref().ok_or(Outcome::PolicyDenied)?;
        let posture =
            rtk_codec::from_slice(bytes).map_err(|_| SdkError::Outcome(Outcome::PolicyDenied))?;
        check_confirmation_posture(ctx, principal, &proof.confirmation.statement, &posture)
            .map_err(|error| match error {
                SdkError::Outcome(Outcome::SeparationRequired) => {
                    SdkError::Outcome(Outcome::PolicyDenied)
                }
                other => other,
            })?;
    }
    let mut storage = log_key(space, record.statement.request_id);
    storage.extend_from_slice(record.statement.attempt_id.as_bytes());
    storage.extend_from_slice(&record.statement.time.as_millis().to_be_bytes());
    // A replay of the same record is not a contradiction. Still fold it into the
    // disclosure ledger, which may have learned of the attempt only during replay.
    if decision.ceremony.is_none()
        && ctx
            .tx
            .get::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &storage)?
            .as_ref()
            != Some(record)
        && (decision.attempt_id == NO_ATTEMPT
            || contradicts(
                ctx,
                space,
                decision.request_id,
                decision.attempt_id,
                Some(decision.resolution),
            )?)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !steps::is_step(
        space,
        decision.request_id,
        decision.attempt_id,
        decision.effect_id,
    ) {
        crate::coordination::reconciled(
            ctx,
            space,
            record.statement.request_id,
            record.statement.resolution,
        )?;
    }
    replay::changed(ctx.tx, space, decision.request_id);
    ctx.tx.put(kind::RECONCILIATION, &storage, record)?;
    crate::label_state::record_event(ctx, space, &EvidenceEvent::Reconciliation(record.clone()))
}

/// Record an executor's sealed attempt copy, keyed by its effect.
pub(crate) fn record_attempt(
    ctx: &Ctx<'_>,
    kind: &str,
    attempt: &Signed<AttemptRecord>,
) -> Result<()> {
    let mut key = attempt.statement.effect_id.as_bytes().to_vec();
    key.extend_from_slice(attempt.statement.attempt_id.as_bytes());
    ctx.tx.put(kind, &key, attempt)
}

pub(crate) fn receive_attempt_copy(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (principal, sender): (rtk_types::PrincipalId, DeviceId),
    attempt: &Signed<AttemptRecord>,
) -> Result<()> {
    let record = &attempt.statement;
    if record.executor != sender
        || !steps::belongs(
            ctx,
            space,
            record.request_id,
            record.attempt_id,
            record.effect_id,
        )?
    {
        return Ok(());
    }
    let Some(request) = crate::request::load(ctx.tx, space, record.request_id)? else {
        return Ok(());
    };
    if !request.claim.is_some_and(|claim| {
        claim.held_by(principal, sender) && claim.generation == record.claim_generation
    }) {
        return Ok(());
    }
    crate::facts::sent(ctx, principal, sender, attempt)?;
    replay::changed(ctx.tx, space, record.request_id);
    record_attempt(ctx, kind::ATTEMPT_COPY, attempt)?;
    if let Some(id) = record.disclosure_ref {
        let storage = [space.as_bytes().as_slice(), id.as_bytes()].concat();
        if let Some(intent) = ctx
            .tx
            .get::<Signed<DisclosureIntent>>("disclosure-intent", &storage)?
        {
            record_disclosure(ctx, &intent)?;
        }
    }
    Ok(())
}

/// The resolution that decides what a run of `log` does. One that ended the effect ends it whichever
/// attempt it names, also one this device never heard of: nothing is called after it. Otherwise it
/// is the one for the current attempt, or the last one where the log has none. A later resolution of
/// an attempt replaces the earlier one.
fn deciding(log: &AttemptLog) -> Option<&Signed<ReconciliationRecord>> {
    let current = log
        .record
        .as_ref()
        .map(|record| record.statement.attempt_id);
    let last_of = |attempt: AttemptId| {
        log.resolutions
            .iter()
            .filter(|resolution| resolution.statement.attempt_id == attempt)
            .max_by_key(|resolution| resolution.statement.time)
    };
    let own = match current {
        Some(attempt) => last_of(attempt),
        None => log
            .resolutions
            .last()
            .and_then(|r| last_of(r.statement.attempt_id)),
    };
    // What this log itself saw happen needs nobody's word.
    let known = log
        .outcome
        .as_ref()
        .is_some_and(|outcome| outcome.statement.status != OutcomeStatus::Unknown);
    let ended = log
        .resolutions
        .iter()
        .rev()
        .filter(|resolution| resolution.statement.resolution != Resolution::ConfirmedNotDone)
        .find(|resolution| last_of(resolution.statement.attempt_id) == Some(*resolution));
    match own {
        Some(own) if own.statement.resolution != Resolution::ConfirmedNotDone => Some(own),
        _ if known => own,
        _ => ended.or(own),
    }
}

/// Whether the replayed journal covers what may have been attempted under this log's claim: it was
/// read whole under that claim, and leaves out no attempt it once held.
fn covered(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<bool> {
    if !crate::evidence::covers(ctx, log.space, log.request, log.claim_generation)? {
        return Ok(false);
    }
    let known = ctx
        .tx
        .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, log.effect.as_bytes())?;
    for attempt in known
        .iter()
        .map(|(_, record)| record)
        .chain(log.record.as_ref().filter(|_| log.record_acked))
    {
        if crate::evidence::omits(ctx, log.space, attempt.statement.attempt_id)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the journal, and `own`, which it may not have yet, hold no later attempt of the effect.
fn is_latest(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
    own: Option<&Signed<AttemptRecord>>,
) -> Result<bool> {
    let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
    let journaled = ctx
        .tx
        .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, effect.as_bytes())?;
    let known = journaled.iter().map(|(_, record)| record).chain(own);
    Ok(latest_of(ctx, space, request, known)?.is_some_and(|r| r.statement.attempt_id == attempt))
}

/// Let `log` go on from the latest attempt of its effect if that is another one than its own. Where
/// this log has an outcome, only the journal can show that there is a later one. A resolution that names it then decides. Without one nothing here says
/// whether its call was made, so it is treated as after a crash behind the call (§10.3). Whether it
/// did.
fn take_over_latest(
    ctx: &Ctx<'_>,
    log: &mut AttemptLog,
    known: &[Signed<AttemptRecord>],
) -> Result<bool> {
    let ended = log
        .outcome
        .as_ref()
        .is_some_and(|outcome| outcome.statement.status != OutcomeStatus::Unknown);
    let own = log.record.clone();
    let latest = latest_of(ctx, log.space, log.request, known.iter().chain(&own))?.cloned();
    let Some(latest) = latest else {
        return Ok(false);
    };
    let attempt = latest.statement.attempt_id;
    if ended && attempt_position(ctx, log.space, attempt)?.is_none() {
        return Ok(false);
    }
    if own.is_some_and(|own| own.statement.attempt_id == attempt) {
        return Ok(false);
    }
    log.disclosure = None;
    log.approvals.clear();
    journaled_elsewhere(ctx, log, latest)?;
    Ok(true)
}

fn attempt_position(ctx: &Ctx<'_>, space: SpaceId, attempt: AttemptId) -> Result<Option<Seq>> {
    ctx.tx.get(
        "attempt-position",
        &crate::evidence::outcome_key(space, attempt),
    )
}

fn last_closed_position(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<Seq>> {
    let mut last_closed = None;
    for resolution in decisions(ctx, space, request)? {
        if resolution.resolution == Resolution::ConfirmedNotDone {
            last_closed = last_closed.max(attempt_position(ctx, space, resolution.attempt_id)?);
        }
    }
    Ok(last_closed)
}

impl EffectRunner {
    async fn within_retention(
        &self,
        space: SpaceId,
        request: RequestId,
        effect: EffectId,
        retention: DurationMs,
        required: Option<AttemptId>,
    ) -> Result<bool> {
        let records = self.attempt_copies(effect, request, true).await?;
        self.endpoint
            .run(move |ctx| {
                let closed = last_closed_position(ctx, space, request)?;
                let mut present = required.is_none();
                for record in records {
                    let a = record.statement;
                    if let Some(position) = attempt_position(ctx, space, a.attempt_id)?
                        && Some(position) <= closed
                    {
                        continue;
                    }
                    if ctx.now < a.time || ctx.now.saturating_since(a.time) >= retention {
                        return Ok(false);
                    }
                    present |= required == Some(a.attempt_id);
                }
                Ok(present)
            })
            .await
    }
}

/// §10.4 and §21.3. Another executor cannot tell which journaled
/// permits were unused. Within one key epoch, every attempt after the
/// first may have duplicated an earlier send. Keep a local count while
/// the latest attempt is our own, journaled or only reserved (we know our
/// unused permits), but never one below what others sent before it.
fn inherit_attempt_history(
    ctx: &Ctx<'_>,
    log: &mut AttemptLog,
    records: &[Signed<AttemptRecord>],
) -> Result<()> {
    let Some(latest) = latest_of(ctx, log.space, log.request, records)? else {
        return Ok(());
    };
    let class = latest.statement.effect_class;
    let last_closed = last_closed_position(ctx, log.space, log.request)?;
    let own = log.record.as_ref();
    let newest = latest_of(ctx, log.space, log.request, records.iter().chain(own))?;
    let own_is_newest = own.is_some() && newest == own;
    let mut sends = 0_u64;
    let mut others = 0_u64;
    let mut first = None;
    for record in records {
        let attempt = &record.statement;
        if attempt.request_id == log.request
            && attempt.effect_id == log.effect
            && attempt.effect_class == class
            && let Some(seq) = attempt_position(ctx, log.space, attempt.attempt_id)?
            && Some(seq) > last_closed
        {
            let start = (seq, attempt.time);
            first = Some(first.map_or(start, |old| start.min(old)));
            sends += 1;
            let own = crate::device_rotation::signed_here(ctx, attempt.executor, record)?;
            others += u64::from(!own);
        }
    }
    if class == EffectClass::E2
        && let Some((_, at)) = first
    {
        log.key_started = Some(if last_closed.is_some() {
            at
        } else {
            log.key_started.map_or(at, |prior| prior.min(at))
        });
    }
    let inherited = sends.saturating_sub(1);
    if own_is_newest {
        if last_closed.is_some() && log.record_acked {
            log.duplicates = log.duplicates.min(inherited);
        }
        log.duplicates = log.duplicates.max(others);
    } else {
        // Another holder went on after our reservation, which never left.
        log.duplicates = inherited;
    }
    Ok(())
}

/// Make `record` the current attempt of `log`: journaled, with the outcome the journal shows, and
/// possibly called where it shows none.
fn journaled_elsewhere(
    ctx: &Ctx<'_>,
    log: &mut AttemptLog,
    record: Signed<AttemptRecord>,
) -> Result<()> {
    let attempt = record.statement.attempt_id;
    log.commit = None;
    log.record_position = ctx.tx.get(
        "attempt-position",
        &crate::evidence::outcome_key(log.space, attempt),
    )?;
    log.record = Some(record);
    log.record_acked = true;
    // Nothing here says that the call was not made.
    log.call_started = Some(attempt);
    log.goes_on();
    log.unsent.remove(&attempt);
    log.outcome = ctx
        .tx
        .get::<Signed<OutcomeRecord>>(
            crate::evidence::OUTCOME,
            &crate::evidence::outcome_key(log.space, attempt),
        )?
        .filter(|outcome| outcome.statement.status != OutcomeStatus::Unknown);
    log.outcome_acked = log.outcome.is_some();
    log.response = None;
    log.extension = None;
    if !log.attempts.contains(&attempt) {
        log.attempts.push(attempt);
    }
    Ok(())
}

/// After a restore (§4.6): a log from before it knows less than the journal. The device may have
/// called since, so an attempt the journal holds is never called again as if it had not been, and
/// a later one takes the place of what the log ends with. What becomes of it is then decided as
/// after a crash behind the call (§10.3).
/// `only` one space, or every space the home broker sequences.
pub(crate) fn adopt_journaled_attempts(ctx: &Ctx<'_>, only: Option<SpaceId>) -> Result<()> {
    for (_, mut log) in ctx.tx.scan::<AttemptLog>(kind::ATTEMPT, &[])? {
        if !concerns(ctx, log.space, only)? {
            continue;
        }
        if log
            .outcome
            .as_ref()
            .is_some_and(|outcome| outcome.statement.status != OutcomeStatus::Unknown)
        {
            continue;
        }
        let journaled: Vec<Signed<AttemptRecord>> = ctx
            .tx
            .scan(crate::evidence::ATTEMPT, log.effect.as_bytes())?
            .into_iter()
            .map(|(_, record)| record)
            .collect();
        let Some(latest) = latest_of(ctx, log.space, log.request, &journaled)?.cloned() else {
            continue;
        };
        let attempt = latest.statement.attempt_id;
        let same = log
            .record
            .as_ref()
            .is_some_and(|record| record.statement.attempt_id == attempt);
        if same && log.record_acked {
            // It was journaled before the snapshot, and may have been called after it.
            if standing(ctx, log.space, log.request)? != EffectStanding::NotDone
                || log.not_sent == Some(attempt)
            {
                continue;
            }
        }
        if !same {
            inherit_attempt_history(ctx, &mut log, &journaled)?;
            log.disclosure = None;
            log.approvals.clear();
        }
        journaled_elsewhere(ctx, &mut log, latest)?;
        persist_log(ctx, &mut log)?;
    }
    Ok(())
}

/// Whether what a resynchronization settles is about `space`: a partner's space is settled by itself,
/// once its broker's journal was replayed (§18.1).
fn concerns(ctx: &Ctx<'_>, space: SpaceId, only: Option<SpaceId>) -> Result<bool> {
    match only {
        Some(only) => Ok(space == only),
        None => Ok(crate::sequencer::partner(ctx.tx, space)?.is_none()),
    }
}

/// After a restore (§4.6 rules 97–98): every effect this endpoint touched with no recorded
/// outcome is an evidence gap, unless the replayed journal covers it. E2 effects are looked up by
/// key; E3 effects stay `outcome-unknown: evidence-gap` until a reconciler resolves them.
pub(crate) fn mark_evidence_gaps(ctx: &Ctx<'_>, only: Option<SpaceId>) -> Result<usize> {
    let logs: Vec<(Vec<u8>, AttemptLog)> = ctx.tx.scan(kind::ATTEMPT, &[])?;
    let mut marked = 0;
    for (_, mut log) in logs {
        let finished = log
            .outcome
            .as_ref()
            .is_some_and(|o| o.statement.status != OutcomeStatus::Unknown);
        // The rule a run applies: a journal replayed whole under the claim this device holds leaves
        // no gap. What it attempted is in there, and what is not was never called (§10.3).
        if concerns(ctx, log.space, only)? && !finished && !log.evidence_gap && !covered(ctx, &log)?
        {
            log.evidence_gap = true;
            persist_log(ctx, &mut log)?;
            marked += 1;
        }
    }
    Ok(marked)
}

/// One run of one effect: the request, the external system and the effect key.
struct Run<'a, S> {
    runner: &'a EffectRunner,
    client: &'a BrokerClient,
    held: RequestRecord,
    system: &'a S,
    extension: Option<settlement::ExtensionLookup>,
    target: &'a str,
    effect_key: EffectKey,
    retries: u32,
    posted_webhook: bool,
    artifact: Option<ExternalResponse>,
}

type RunStep = std::ops::ControlFlow<EffectOutcome, Box<AttemptLog>>;

/// The permit of the log's current attempt.
fn permit_of(log: &AttemptLog, ext_key: ExtKey) -> Result<EffectPermit> {
    let record = log
        .record
        .as_ref()
        .ok_or(SdkError::Invalid("permit without an attempt"))?;
    Ok(EffectPermit {
        class: match record.statement.effect_class {
            EffectClass::E2 => rtk_proto::ExternalClass::E2,
            EffectClass::E3 => rtk_proto::ExternalClass::E3,
            // The runner journals an attempt only for an E2 or E3 effect.
            _ => return Err(crate::store::corrupt("attempt record")),
        },
        space: log.space,
        request: log.request,
        effect: log.effect,
        attempt: record.statement.attempt_id,
        ext_key,
        claim_generation: record.statement.claim_generation,
        executor: record.statement.executor,
        disclosure: record.statement.disclosure_ref,
    })
}

impl<S: ExternalSystem> Run<'_, S> {
    fn artifact_response(&self) -> bool {
        self.system.disclosure().is_some_and(|d| {
            matches!(
                d.path,
                rtk_proto::DisclosurePath::Archive | rtk_proto::DisclosurePath::Backup
            )
        })
    }

    fn retained_response(&self, response: &ExternalResponse) -> ExternalResponse {
        if self.artifact_response() {
            // The adapter owns artifact retention. Outcome history and the execution log
            // retain a receipt, not an extra copy of encrypted exports and their key wraps.
            ExternalResponse {
                status: response.status,
                body: rtk_crypto::sha256(&response.body).to_vec(),
            }
        } else {
            response.clone()
        }
    }

    /// What is posted of a response this device retains.
    fn posted_response(&self, retained: &ExternalResponse) -> ExternalResponse {
        if self.system.private() {
            ExternalResponse::none()
        } else {
            retained.clone()
        }
    }
    // Complete each attempt's future before polling its retry. Recursively awaiting retries
    // grows the poll stack across PB1-PB5 and can overflow even the bounded retry budget.
    async fn drive(&mut self, mut step: RunStep) -> Result<EffectOutcome> {
        loop {
            match step {
                std::ops::ControlFlow::Break(outcome) => return Ok(outcome),
                std::ops::ControlFlow::Continue(log) => {
                    let machine = self
                        .runner
                        .machine(
                            &log,
                            self.runner
                                .classification(&self.held.op, self.system.declaration())
                                .await?,
                            None,
                        )
                        .await?;
                    step = self.attempt(*log, machine).await?;
                }
            }
        }
    }

    fn endpoint(&self) -> &Endpoint {
        &self.runner.endpoint
    }

    async fn recheck_approvals(&self, log: &AttemptLog) -> Result<Option<Seq>> {
        let held = self.held.clone();
        let selected = log.approvals.clone();
        self.endpoint()
            .run(move |ctx| {
                let record = space::load(ctx.tx, held.space)?;
                let args = crate::request::args(ctx.tx, held.space, held.request_id())?;
                crate::approval::recheck(ctx, &record, &held, &args, &selected)?;
                Ok((!selected.is_empty()).then_some(record.cursor))
            })
            .await
    }

    /// PB1: everything an attempt needs is decided now, the record signed and logged, then
    /// journaled.
    async fn attempt(
        &mut self,
        mut log: AttemptLog,
        mut machine: EffectMachine,
    ) -> Result<RunStep> {
        let space = log.space;
        let request = log.request;
        let message = self.held.message();
        let (old, open) = self
            .endpoint()
            .run(move |ctx| {
                let old = crate::safety::asked_before(ctx, message)?;
                Ok((
                    old,
                    old && !unresolved_attempts(ctx, space, request)?.is_empty(),
                ))
            })
            .await?;
        if open {
            // Nothing is tried again for a request that has to be asked again. An earlier attempt of it
            // is somebody's to settle, before anybody is told to ask.
            return Box::pin(self.recovered(log, machine, RecoveryAction::Reconcile)).await;
        }
        if old {
            return Err(Outcome::EpochStale.into());
        }
        // Reserve before PB1. A later holder cannot prove that a journaled
        // attempt never left. A fresh invocation has its own prepaid budget.
        if let Some(contract) = &mut self.extension
            && let Some(replay) = &mut contract.replay
        {
            let Some(left) = replay.remaining.checked_sub(1) else {
                return Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(false)));
            };
            replay.remaining = left;
            if !self
                .runner
                .within_retention(space, request, log.effect, contract.retention, None)
                .await?
            {
                return Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(false)));
            }
        }
        // Stale authority (or a restore not yet resynchronized) starts no new E2/E3 attempt.
        let held = self.held.clone();
        let approvals = self
            .endpoint()
            .run(move |ctx| {
                crate::facts::require_fresh_in(ctx, space)?;
                let record = space::load(ctx.tx, space)?;
                let args = crate::request::args(ctx.tx, space, request)?;
                crate::approval::plan(ctx, &record, &held, &held.op, &args)
            })
            .await?;
        let checks = self.runner.checks(&self.held, &log).await?;
        let args = self.runner.args(space, request).await?;
        let now = self.endpoint().now();
        let attempt_id =
            AttemptId::from_bytes(self.endpoint().run(|ctx| Ok(ctx.random::<16>())).await?);
        rtk_env::log::link(Some(request), Some(attempt_id), Some(message));
        let mut disclosure = self.system.disclosure().map(|disclosure| DisclosureIntent {
            webhook: None,
            ledger_id: LedgerId::from_bytes(
                rtk_crypto::sha256(attempt_id.as_bytes())[..16]
                    .try_into()
                    .unwrap_or([0; 16]),
            ),
            attempt_id,
            space,
            object: disclosure.object,
            path: disclosure.path,
            recipient_class: disclosure.recipient_class,
            host_operated: disclosure.host_operated,
            actor: self.endpoint().device(),
            time: now,
            expiry: disclosure.expiry,
        });
        if let Some(intent) = &mut disclosure {
            intent.webhook = self
                .system
                .webhook_evidence(intent.ledger_id, args.as_slice())?;
        }
        let uses = self
            .system
            .uses(
                disclosure.as_ref().map(|d| d.ledger_id),
                &self.held.op,
                args.as_slice(),
            )
            .await;
        let target = bound_target(self.target, uses.as_ref());
        let args_commitment = rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
            &self.effect_key,
            &self.held.op,
            args.as_slice(),
            &target,
            &log.effect,
        )?);
        let record = AttemptRecord {
            attempt_id,
            effect_id: log.effect,
            request_id: log.request,
            claim_generation: log.claim_generation,
            effect_class: machine.classification().class(),
            executor: self.endpoint().device(),
            time: now,
            disclosure_ref: disclosure.as_ref().map(|d| d.ledger_id),
            args_commitment,
        };
        let signed = Signed::sign(record, self.endpoint().keys().signing())?;
        let disclosure = disclosure
            .map(|intent| Signed::sign(intent, self.endpoint().keys().signing()))
            .transpose()?;
        // The machine validates the event before anything is logged: a refused attempt leaves
        // no record behind.
        let event = machine.prepare(
            AttemptEvent::new(signed.clone(), disclosure.clone(), approvals.clone())?,
            &self.runner.binding_of_self(),
            &self.effect_key,
            &self.held.op,
            args.as_slice(),
            &*target,
            &checks,
            now,
        )?;
        let previous = log.record.clone();
        let own = self
            .endpoint()
            .run(move |ctx| {
                previous.map_or(Ok(false), |previous| {
                    let executor = previous.statement.executor;
                    crate::device_rotation::signed_here(ctx, executor, &previous)
                })
            })
            .await?;
        if log.record_acked
            && log.record.as_ref().is_some_and(|previous| {
                let previous = &previous.statement;
                log.not_sent != Some(previous.attempt_id)
                    && match machine.classification().class() {
                        // Another holder cannot exclude a POST, even on a miss.
                        // Only our own durable PB2 state proves we never started.
                        EffectClass::E2 => !own || log.call_started == Some(previous.attempt_id),
                        EffectClass::E3 => {
                            machine.classification().stance() == E3Stance::AtLeastOnce
                        }
                        EffectClass::E1 => false,
                    }
            })
        {
            // Count each possible duplicate with the new attempt's CAS, exactly once.
            // Recreating a machine or resending this attempt after PB1 must not reset or
            // increment the durable total (§10.2).
            log.duplicates = log.duplicates.saturating_add(1);
        }
        if machine.classification().class() == EffectClass::E2 {
            log.key_started
                .get_or_insert_with(|| log.record.as_ref().map_or(now, |r| r.statement.time));
        }
        log.extension = self.extension.clone();
        log.record = Some(signed);
        log.disclosure = disclosure;
        log.approvals = approvals;
        log.commit = None;
        log.target = Some(self.target.to_owned());
        log.uses = uses;
        log.record_acked = false;
        log.call_started = None;
        log.goes_on();
        log.attempts.push(attempt_id);
        self.runner.save(&mut log).await?;
        rtk_env::failpoint!("executor.pb1")?;
        // As in `run`: each step's state stays off the poll stack of the one before it.
        Box::pin(self.journal(log, machine, event)).await
    }

    /// An attempt logged before a crash whose append was not acknowledged: resend the same
    /// event. If the claim moved on meanwhile, that attempt was never called (calls wait for the
    /// acknowledgment), so a new attempt under the current claim starts instead.
    async fn journal_and_call(
        &mut self,
        mut log: AttemptLog,
        mut machine: EffectMachine,
    ) -> Result<RunStep> {
        let record = log
            .record
            .clone()
            .ok_or(SdkError::Invalid("journal without an attempt"))?;
        if record.statement.claim_generation != log.claim_generation {
            log.not_sent = Some(record.statement.attempt_id);
            return self.attempt(log, machine).await;
        }
        let checks = self.runner.checks(&self.held, &log).await?;
        let args = self.runner.args(log.space, log.request).await?;
        let event = machine.prepare(
            AttemptEvent::new(record, log.disclosure.clone(), log.approvals.clone())?,
            &self.runner.binding_of_self(),
            &self.effect_key,
            &self.held.op,
            args.as_slice(),
            &*bound_target(self.target, log.uses.as_ref()),
            &checks,
            self.endpoint().now(),
        )?;
        // As in `run`: each step's state stays off the poll stack of the one before it.
        Box::pin(self.journal(log, machine, event)).await
    }

    /// PB2: append the attempt (the same event on every resend), consume its approvals with the
    /// acknowledgment, emit the sealed attempt copy, then call.
    async fn journal(
        &mut self,
        mut log: AttemptLog,
        mut machine: EffectMachine,
        event: EvidenceEvent,
    ) -> Result<RunStep> {
        if let Some(disclosure) = self.system.disclosure().filter(|d| d.host_operated) {
            let space = disclosed_space(Some(&disclosure.object), log.space);
            self.endpoint()
                .run(move |ctx| crate::space::host_export_gate(ctx, &space::load(ctx.tx, space)?))
                .await?;
        }

        // Prepare bounded encrypted detail before PB1: no local validation can strand an
        // acknowledged at-most-once attempt between the journal and its call (§10.3).
        if let Some(intent) = &log.disclosure {
            let space = log.space;
            let ledger = intent.statement.ledger_id;
            let settings = self.endpoint().operational_defaults().await?;
            let detail = rtk_labels::ledger::SinkDetail {
                identity: rtk_net::Destination::parse_with_defaults(
                    self.system.target(),
                    &settings,
                )
                .map(|destination| destination.origin().as_str().to_owned())
                .unwrap_or_else(|_| self.system.target().to_owned()),
                url: self.system.target().to_owned(),
            };
            self.endpoint()
                .run(move |ctx| crate::ledger_retention::seal(ctx, space, ledger, &detail))
                .await?;
        }

        let record = log
            .record
            .clone()
            .ok_or(SdkError::Invalid("journal without an attempt"))?;
        let dedup = event.dedup_key()?;
        // Capture the cursor in the very transaction that rechecks the approvals.
        // A later cursor could include a withdrawal that this decision never saw.
        let through = self.recheck_approvals(&log).await?;
        let (journaled, position) = self
            .runner
            .append(self.client, log.space, event, through)
            .await?;
        log.record_position = position.map(|ack| Seq(ack.position));
        log.commit = position.and_then(|ack| ack.commit);
        machine.journal_result(dedup, journaled)?;
        // The commit point: the approvals the append carried are consumed with it.
        let (space, request, approvals) = (log.space, log.request, log.approvals.clone());
        log.record_acked = true;
        let mut saved = log.clone();
        log.revision = self
            .endpoint()
            .run(move |ctx| {
                persist_log(ctx, &mut saved)?;
                crate::approval::consume(ctx.tx, &approvals, space, request)?;
                if let Some(intent) = &saved.disclosure {
                    record_disclosure(ctx, intent)?;
                    source::queue(ctx, &saved)?;
                }
                Ok(saved.revision)
            })
            .await?;
        rtk_env::failpoint!("executor.before_attempt_copy")?;
        self.emit_attempt_copy(&log, record).await?;
        rtk_env::failpoint!("executor.pb2")?;
        self.require_undecided(&mut log, &machine).await?;
        Box::pin(self.call(log, machine)).await
    }

    /// A decision about an earlier attempt can enter the journal while its successor is being
    /// prepared. It changes the outside key, or ends the effect, and this attempt knows neither:
    /// whoever takes over would look for it under the next key and send again (§10.2). So nothing
    /// leaves before the journal, read again behind this attempt, shows none. The broker takes no
    /// later decision about an attempt this one replaced. A `repeatable` effect has no outside key
    /// and may be repeated without knowing, so there only a decision that is shown counts.
    async fn require_undecided(&self, log: &mut AttemptLog, machine: &EffectMachine) -> Result<()> {
        if log.claim_generation == Generation(1) && log.attempts.len() < 2 {
            return Ok(());
        }
        let known = log.resolutions.len();
        let whole = self.client.evidence_is_whole(log.space, log.request).await;
        self.runner.adopt_resolutions(log).await?;
        let repeatable = machine.classification().stance() == E3Stance::AtLeastOnce;
        // A former reconciler's decision advances the round without becoming
        // a current resolution in this log.
        let changed = log.resolutions.len() != known
            || self
                .runner
                .machine(log, machine.classification(), None)
                .await?
                .attempt_epoch()
                != machine.attempt_epoch();
        if (whole || repeatable) && !changed {
            return Ok(());
        }
        // An extension's open question ends by asking its service, which finds nothing.
        if log.extension.is_none() {
            log.not_sent = log.record.as_ref().map(|r| r.statement.attempt_id);
        }
        self.runner.save(log).await?;
        Err(if changed {
            Outcome::PolicyInputStale
        } else {
            Outcome::JournalUnavailable
        }
        .into())
    }

    /// The sealed `attempt` control message in this executor's sender chain (§10.3).
    async fn emit_attempt_copy(
        &self,
        log: &AttemptLog,
        record: Signed<AttemptRecord>,
    ) -> Result<()> {
        let window = log
            .extension
            .as_ref()
            .map(|c| replay::Window::new(log, &record.statement, c.retention));
        self.endpoint()
            .send(Compose::new(
                log.space,
                log.thread,
                Payload::Control(ControlPayload::Attempt(record)),
            ))
            .await?;
        if let Some(intent) = &log.disclosure {
            self.endpoint()
                .send(Compose::new(
                    log.space,
                    log.thread,
                    Payload::Control(ControlPayload::Domain {
                        name: DISCLOSURE_CONTROL.into(),
                        body: rtk_codec::to_vec(intent)?,
                    }),
                ))
                .await?;
        }
        // A webhook executes in a private carrier. Give the original
        // audience a signed declaration before calling out, without exposing
        // the private space, request, target URL or execution evidence.
        if let Some(signed) = &log.disclosure
            && signed.statement.path == DisclosurePath::Webhook
            && let DisclosedObject::Message(source) = signed.statement.object
            && source.space != log.space
        {
            let mut declaration = signed.statement.clone();
            declaration.space = source.space;
            let declared = Signed::sign(declaration, self.endpoint().keys().signing())?;
            let (thread, audience) = self
                .endpoint()
                .run(move |ctx| {
                    let held = crate::receive::held(ctx.tx, source)?;
                    Ok((held.header.statement.thread, held.header.statement.audience))
                })
                .await?;
            let mut copy = Compose::new(
                source.space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: DISCLOSURE_CONTROL.into(),
                    body: rtk_codec::to_vec(&declared)?,
                }),
            );
            copy.audience = audience;
            self.endpoint().send(copy).await?;
        }
        if let (Some(contract), Some(window)) = (&log.extension, window) {
            let mut copy = Compose::new(
                log.space,
                log.thread,
                Payload::Control(ControlPayload::Domain {
                    name: EXTENSION_TARGET_CONTROL.into(),
                    body: rtk_codec::to_vec(&(
                        2u8,
                        window,
                        contract.destination,
                        self.runner.saved_input(log).await?,
                    ))?,
                }),
            );
            copy.audience = self.held.audience();
            let id = self.endpoint().send(copy).await?;
            // If the executor dies after the POST, its replacement must already
            // have a durable way to verify the commitment (§10.4).
            self.client.wait_accepted(id, WAIT).await?;
        }
        Ok(())
    }

    /// PB3: take the one-call permit, then call.
    async fn call(&mut self, mut log: AttemptLog, mut machine: EffectMachine) -> Result<RunStep> {
        let (space, request, approvals) = (log.space, log.request, log.approvals.clone());
        self.endpoint()
            .run(move |ctx| crate::approval::committed(ctx.tx, space, request, &approvals))
            .await?;
        if let Some(disclosure) = self.system.disclosure().filter(|d| d.host_operated) {
            let space = disclosed_space(Some(&disclosure.object), log.space);
            self.endpoint()
                .run(move |ctx| crate::space::host_export_gate(ctx, &space::load(ctx.tx, space)?))
                .await?;
        }

        let checks = self.runner.checks(&self.held, &log).await?;
        let permit = machine.start_call(&self.effect_key, &checks, self.endpoint().now())?;
        let attempt = permit.attempt_id;
        // The permit is taken once, durably: a second caller (another runner, a racing task)
        // finds it taken and does not call.
        let (space, request) = (log.space, log.request);
        log = self
            .endpoint()
            .run(move |ctx| {
                let key = log_key(space, request);
                let mut stored =
                    read_log(ctx, &key)?.ok_or_else(|| crate::store::missing("attempt log"))?;
                let current = stored.record.as_ref().map(|r| r.statement.attempt_id);
                if crate::succession::retired(ctx.tx, space)? {
                    return Err(Outcome::Fenced.into());
                }
                if stored.revision != log.revision
                    || current != Some(attempt)
                    || stored.call_started == Some(attempt)
                {
                    return Err(SdkError::Outcome(Outcome::CasConflict));
                }
                stored.call_started = Some(attempt);
                persist_log(ctx, &mut stored)?;
                Ok(stored)
            })
            .await?;
        let permit = permit_of(&log, permit.ext_key)?;
        let args = self.runner.args(log.space, log.request).await?;
        rtk_env::failpoints::rendezvous("executor.before_external_call").await;
        if !machine.key_window_open(self.endpoint().now()) {
            // The durable permit and argument read can outlast the key.
            // Leave the earlier send open to lookup, never infer absence.
            return Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(false)));
        }
        self.posted_webhook = log
            .disclosure
            .as_ref()
            .is_some_and(|intent| intent.statement.webhook.is_some());
        let result = self
            .system
            .call(&permit, &self.held.op, args.as_slice())
            .await;
        rtk_env::failpoint!("executor.pb3")?;
        // A new invocation can resume PB1 without doing the earlier lookup
        // again. A refusal settles only this send, not the open effect.
        let result = match result {
            CallResult::Refused(response) if log.extension.is_some() && log.duplicates > 0 => {
                CallResult::Ambiguous(response)
            }
            CallResult::NotSent if log.extension.is_some() && log.duplicates > 0 => {
                CallResult::Ambiguous(ExternalResponse::none())
            }
            other => other,
        };
        match result {
            // An extension cannot carry its invocation grant into a later run.
            // Only the first holder's sole attempt proves that nothing left.
            CallResult::NotSent
                if log.extension.is_some()
                    && log.claim_generation == Generation(1)
                    && log.attempts == [attempt] =>
            {
                self.record(
                    log,
                    machine,
                    rtk_delivery::ExternalResult::FailedDefinite,
                    ExternalResponse::none(),
                )
                .await
            }
            CallResult::NotSent => {
                // Provably before the call: not ambiguous. The next run makes a new attempt
                // under the same key.
                log.not_sent = Some(attempt);
                self.runner.save(&mut log).await?;
                Err(SdkError::Outcome(Outcome::TargetUnavailable))
            }
            CallResult::Done(response) => {
                self.record(log, machine, rtk_delivery::ExternalResult::Done, response)
                    .await
            }
            CallResult::Refused(response) => {
                self.record(
                    log,
                    machine,
                    rtk_delivery::ExternalResult::FailedDefinite,
                    response,
                )
                .await
            }
            CallResult::Ambiguous(response) => {
                self.record(
                    log,
                    machine,
                    rtk_delivery::ExternalResult::Ambiguous,
                    response,
                )
                .await
            }
        }
    }

    async fn seal_details(
        &self,
        log: &AttemptLog,
        attempt_id: AttemptId,
        response: &ExternalResponse,
    ) -> Result<Seq> {
        self.runner
            .seal_details(
                self.client,
                (!self.system.private()).then_some(&self.held),
                log,
                attempt_id,
                &self.posted_response(&self.retained_response(response)),
            )
            .await
    }

    /// PB4: the sealed details, then the coarse outcome record, journal-first.
    async fn record(
        &mut self,
        log: AttemptLog,
        mut machine: EffectMachine,
        result: rtk_delivery::ExternalResult,
        response: ExternalResponse,
    ) -> Result<RunStep> {
        let attempt = log
            .record
            .as_ref()
            .map(|r| r.statement.attempt_id)
            .ok_or(SdkError::Invalid("outcome without an attempt"))?;
        let details = self.seal_details(&log, attempt, &response).await?;
        let outcome = machine.observe(result, Some(details), self.endpoint().now())?;
        self.append_outcome(log, machine, outcome, response).await
    }

    async fn append_outcome(
        &mut self,
        mut log: AttemptLog,
        mut machine: EffectMachine,
        outcome: OutcomeRecord,
        response: ExternalResponse,
    ) -> Result<RunStep> {
        let retained = self.retained_response(&response);
        if self.artifact_response() {
            self.artifact = Some(response);
        }
        let state = self
            .runner
            .persist_outcome(
                self.client,
                &self.held,
                &mut log,
                &mut machine,
                outcome,
                retained,
            )
            .await?;
        match state {
            AttemptState::Done => self.finish(log, ResultStatus::Completed).await,
            AttemptState::FailedDefinite => {
                self.finish(log, ResultStatus::Failed(Outcome::Failed))
                    .await
            }
            AttemptState::LookingUp => {
                let ext_key = machine.external_key(&self.effect_key);
                self.lookup(log, machine, ext_key).await
            }
            AttemptState::RetryReady => self.retry(log),
            _ => {
                note!(
                    Warn,
                    Step::Attempt,
                    "effect outcome unknown; handed to the reconciler",
                    evidence_gap = log.evidence_gap
                );
                Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(
                    log.evidence_gap,
                )))
            }
        }
    }

    /// A recorded `unknown` outcome found again on a later run.
    async fn ambiguous(&mut self, log: AttemptLog, mut machine: EffectMachine) -> Result<RunStep> {
        let record = log
            .record
            .clone()
            .ok_or(SdkError::Invalid("unknown outcome without an attempt"))?;
        let args = self.runner.args(log.space, log.request).await?;
        let evidence_complete =
            !log.evidence_gap && !self.endpoint().resync_held(log.space).await?;
        let signer = self
            .runner
            .binding(record.statement.executor, &record)
            .await?;
        let action = machine.recover(
            record,
            None,
            &signer,
            &self.held.op,
            args.as_slice(),
            &*bound_target(self.target, log.uses.as_ref()),
            evidence_complete,
            &self.effect_key,
        )?;
        self.recovered(log, machine, action).await
    }

    /// Act on what recovery decided.
    async fn recovered(
        &mut self,
        log: AttemptLog,
        machine: EffectMachine,
        action: RecoveryAction,
    ) -> Result<RunStep> {
        match action {
            RecoveryAction::Lookup(ext_key) => self.lookup(log, machine, ext_key).await,
            RecoveryAction::RetrySameKey => self.retry(log),
            RecoveryAction::Reconcile => {
                // PB2/PB3 have no outcome record. Publish the handoff only after
                // recovery decided against retrying, never during a live call.
                let key = log_key(log.space, log.request);
                let revision = log.revision;
                let gap = machine.has_evidence_gap() || log.evidence_gap;
                self.endpoint()
                    .run_changed(move |ctx| {
                        let mut current = read_log(ctx, &key)?
                            .ok_or_else(|| crate::store::missing("attempt log"))?;
                        if current.revision != revision {
                            return Err(Outcome::CasConflict.into());
                        }
                        // Complete journal replay may have cleared the restore gap in
                        // memory. Commit that change atomically with the inbox entry.
                        if current.evidence_gap != gap {
                            current.evidence_gap = gap;
                            persist_log(ctx, &mut current)?;
                        }
                        ctx.tx.put(RECONCILE_PENDING, &key, &current.revision)
                    })
                    .await?;
                note!(
                    Warn,
                    Step::Attempt,
                    "effect outcome unknown; handed to the reconciler",
                    evidence_gap = machine.has_evidence_gap() || log.evidence_gap
                );
                Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(
                    machine.has_evidence_gap() || log.evidence_gap,
                )))
            }
            RecoveryAction::Contradicted => {
                // A recomputed args commitment that does not match the journaled one: the
                // evidence conflicts (§10.3), the space is contradicted.
                let space = log.space;
                self.endpoint()
                    .run_changed(move |ctx| {
                        crate::space::contradict_with(ctx, space, "args-commitment-mismatch")
                    })
                    .await?;
                Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(true)))
            }
            RecoveryAction::Complete => Err(SdkError::Invalid("complete without an outcome")),
        }
    }

    /// E3 `at-least-once`: retry automatically within the run, each retry a possible duplicate
    /// that is counted (§10.2).
    fn retry(&mut self, mut log: AttemptLog) -> Result<RunStep> {
        self.retries = self.retries.saturating_add(1);
        // A 2xx says the sink accepted the request (§17.3). However its outcome was recorded,
        // it is never sent again automatically: a retry would duplicate what was accepted.
        let accepted = log
            .response
            .as_ref()
            .and_then(|response| response.status)
            .is_some_and(|status| (200..300).contains(&status));
        if accepted || self.posted_webhook || self.retries > AT_LEAST_ONCE_RETRIES {
            return Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(
                log.evidence_gap,
            )));
        }
        log.outcome = None;
        log.outcome_acked = false;
        Ok(std::ops::ControlFlow::Continue(Box::new(log)))
    }

    /// E2 recovery: look the outcome up by the same `ext_key`.
    async fn lookup(
        &mut self,
        log: AttemptLog,
        mut machine: EffectMachine,
        ext_key: ExtKey,
    ) -> Result<RunStep> {
        let permit = match log.record.as_ref() {
            Some(_) => permit_of(&log, ext_key)?,
            None => EffectPermit {
                class: rtk_proto::ExternalClass::E2,
                space: log.space,
                request: log.request,
                effect: log.effect,
                attempt: AttemptId::from_bytes([0; 16]),
                ext_key,
                claim_generation: log.claim_generation,
                executor: self.endpoint().device(),
                disclosure: None,
            },
        };
        let answer = self.system.lookup(&permit).await;
        let now = self.endpoint().now();
        match answer {
            LookupAnswer::Found(response) if log.record.is_some() => {
                let attempt = permit.attempt;
                let details = self.seal_details(&log, attempt, &response).await?;
                let checks = self.runner.checks(&self.held, &log).await?;
                let outcome =
                    machine.record_lookup(LookupResult::Found, Some(details), &checks, now)?;
                Box::pin(self.append_outcome(log, machine, outcome, response)).await
            }
            LookupAnswer::Found(_) => {
                // No attempt record to journal the found outcome against: no unjournaled
                // success is reported; the reconciler confirms it.
                Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(true)))
            }
            LookupAnswer::NotFound => {
                let evidence_complete =
                    !log.evidence_gap && !self.endpoint().resync_held(log.space).await?;
                if !self.posted_webhook
                    && machine.lookup_result(LookupResult::NotFound, evidence_complete, now)?
                        == AttemptState::RetryReady
                {
                    // The miss applies to the key we asked about. Only the
                    // new attempt takes a later round, if one was recorded.
                    let mut log = log;
                    log.outcome = None;
                    log.outcome_acked = false;
                    let next = self
                        .runner
                        .machine(&log, machine.classification(), None)
                        .await?;
                    if next.attempt_epoch() > machine.attempt_epoch() {
                        machine = next;
                        log.key_started = Some(now);
                    }
                    Box::pin(self.attempt(log, machine)).await
                } else {
                    Ok(std::ops::ControlFlow::Break(EffectOutcome::unknown(
                        log.evidence_gap || !evidence_complete,
                    )))
                }
            }
            LookupAnswer::Unknown | LookupAnswer::Refused(_) => Ok(std::ops::ControlFlow::Break(
                EffectOutcome::unknown(log.evidence_gap),
            )),
            LookupAnswer::Burned => Err(Outcome::TargetBurned.into()),
        }
    }

    /// PB5: send the request's result, fenced by the claim, and wait for the broker to accept it.
    async fn finish(&mut self, log: AttemptLog, status: ResultStatus) -> Result<RunStep> {
        // PB4 may have completed on another device, or a person confirmed it. A missing or private
        // answer is different from a real, empty response.
        let mut log = log;
        if status == ResultStatus::Completed && log.answer().is_none() && !self.artifact_response()
        {
            let answer = self.answer_elsewhere(&log).await?;
            log.show_answer(answer);
        }
        if self.runner.acted_before(&log).await? {
            log.duplicates = log.duplicates.max(1);
        }
        let status = match status {
            ResultStatus::Failed(_) => refusal(&log),
            completed => completed,
        };
        if status == ResultStatus::Completed && log.answer().is_none() {
            log.response = None;
        }
        let missing = log.response.is_none();
        let earlier_open = log.duplicates > 0;
        let receipt = log.response.clone().unwrap_or_else(ExternalResponse::none);
        let response = if let Some(response) = self.artifact.take() {
            response
        } else if self.artifact_response() && status == ResultStatus::Completed {
            let machine = self
                .runner
                .machine(
                    &log,
                    self.runner
                        .classification(&self.held.op, self.system.declaration())
                        .await?,
                    log.record.as_ref().map(|r| r.statement.attempt_id),
                )
                .await?;
            let permit = permit_of(&log, machine.external_key(&self.effect_key))?;
            match self.system.lookup(&permit).await {
                LookupAnswer::Found(response) => response,
                LookupAnswer::Burned => return Err(Outcome::TargetBurned.into()),
                LookupAnswer::Refused(outcome) => return Err(outcome.into()),
                LookupAnswer::NotFound | LookupAnswer::Unknown => {
                    return Err(Outcome::TargetUnavailable.into());
                }
            }
        } else {
            receipt.clone()
        };
        // An output is posted only where it is one: what a private call returned stays here.
        let output = (!missing && !self.system.private()).then_some(receipt.body);
        let id = self
            .runner
            .queue_completion(log.claim_generation, log, status.clone(), output)
            .await?;
        rtk_env::failpoint!("executor.pb5")?;
        self.client.wait_accepted(id, WAIT).await?;
        let result = self.endpoint().sent_ref(id).await?;
        Ok(std::ops::ControlFlow::Break(match status {
            ResultStatus::Completed if missing && !self.artifact_response() => {
                EffectOutcome::DoneWithoutAnswer { result }
            }
            ResultStatus::Completed => EffectOutcome::Done { response, result },
            ResultStatus::Failed(_) => EffectOutcome::FailedDefinite {
                response,
                result: Some(result),
                earlier_open,
            },
        }))
    }

    /// What an effect that happened returned, where this log does not hold it: from the details
    /// sealed with its outcome, else from the outside system, asked once by the effect's own key.
    async fn answer_elsewhere(&self, log: &AttemptLog) -> Result<Option<ExternalResponse>> {
        let Some(attempt) = log.record.clone().filter(|_| !self.system.private()) else {
            return Ok(None);
        };
        let (space, id) = (log.space, attempt.statement.attempt_id);
        let e2 = attempt.statement.effect_class == EffectClass::E2;
        let recorded = self
            .endpoint()
            .run(move |ctx| settlement::recorded_answer(ctx, space, &attempt.statement))
            .await?;
        if recorded.is_some() || !e2 || !self.system.declaration().external_lookup {
            return Ok(recorded);
        }
        let Some(permit) = self.runner.permit_by_key(log, id).await? else {
            return Ok(None);
        };
        Ok(match self.system.lookup(&permit).await {
            LookupAnswer::Found(response) => Some(response),
            LookupAnswer::NotFound
            | LookupAnswer::Unknown
            | LookupAnswer::Burned
            | LookupAnswer::Refused(_) => None,
        })
    }
}

/// What a request is told whose last attempt was definitely refused. While an earlier one may have
/// acted, nobody knows how its effect ended (§10.2).
fn refusal(log: &AttemptLog) -> ResultStatus {
    ResultStatus::Failed(if log.duplicates > 0 {
        Outcome::OutcomeUnknown { reason: None }
    } else {
        Outcome::Failed
    })
}

const RECONCILE_PENDING: &str = "effect-reconcile-pending";

fn standing(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<EffectStanding> {
    let key = log_key(space, request);
    let Some(log) = read_log(ctx, &key)? else {
        return Ok(EffectStanding::NotDone);
    };
    let Some(attempt) = log
        .record
        .as_ref()
        .map(|record| record.statement.attempt_id)
    else {
        return Ok(if log.evidence_gap {
            EffectStanding::AwaitsReconciler
        } else {
            EffectStanding::NotDone
        });
    };
    // A resolution decides first, as it does when the effect is run, and settles only the attempt
    // it names.
    let resolution = ctx
        .tx
        .scan::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &key)?
        .into_iter()
        .map(|(_, record)| record.statement)
        .filter(|resolution| resolution.attempt_id == attempt)
        .max_by_key(|resolution| resolution.time);
    if let Some(resolution) = resolution {
        return Ok(match resolution.resolution {
            Resolution::ConfirmedDone => EffectStanding::Done,
            Resolution::ConfirmedNotDone => EffectStanding::NotDone,
            Resolution::Abandoned => EffectStanding::Ended,
        });
    }
    // Each attempt of an effect that may be repeated is counted once an earlier one may have
    // happened. What became of the last one says nothing about that one.
    let earlier = log.duplicates > 0;
    match log.outcome.as_ref().map(|outcome| outcome.statement.status) {
        Some(OutcomeStatus::Done) => return Ok(EffectStanding::Done),
        Some(OutcomeStatus::FailedDefinite) if !earlier => return Ok(EffectStanding::Ended),
        Some(OutcomeStatus::FailedDefinite | OutcomeStatus::Unknown) | None => {}
    }
    Ok(if pending_reconciliation(ctx, &log)?.is_some() {
        EffectStanding::AwaitsReconciler
    } else if earlier || log.call_started == Some(attempt) && log.not_sent != Some(attempt) {
        EffectStanding::Started
    } else {
        EffectStanding::NotDone
    })
}

fn pending_reconciliation(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<Option<bool>> {
    if log.resolutions.iter().any(|resolution| {
        log.record
            .as_ref()
            .is_none_or(|record| resolution.statement.attempt_id == record.statement.attempt_id)
    }) {
        return Ok(None);
    }
    // Handed over as it stands now, also where the last attempt has a result and an earlier one
    // has none.
    let pending: Option<u64> = ctx
        .tx
        .get(RECONCILE_PENDING, &log_key(log.space, log.request))?;
    if pending == Some(log.revision) {
        return Ok(Some(log.evidence_gap));
    }
    if log.result.is_some() {
        return Ok(None);
    }
    if log.evidence_gap {
        return Ok(Some(true));
    }
    Ok(log
        .outcome
        .as_ref()
        .is_some_and(|o| o.statement.status == OutcomeStatus::Unknown)
        .then_some(false))
}

pub(crate) fn execution_summary(
    ctx: &Ctx<'_>,
    held: &RequestRecord,
) -> Result<rtk_explain::explain::RequestReport> {
    let id = held.request_id();
    let local = read_log(ctx, &log_key(held.space, id))?;
    let mut reconciliations: Vec<_> = resolutions(ctx, held.space, id)?
        .into_iter()
        .map(|decision| rtk_explain::explain::ReconciliationReport {
            attempt: (decision.attempt_id != NO_ATTEMPT).then_some(decision.attempt_id),
            at: decision.time,
            resolution: decision.resolution,
        })
        .collect();
    reconciliations.sort_by_key(|r| r.at);
    let mut duplicates = local.as_ref().map_or(0, |log| log.duplicates);
    if let Some((_, reference)) = held.result.as_ref()
        && let Some(message) = crate::receive::message(ctx.tx, held.space, reference.seq)?
        && message.has_content()
    {
        let body = crate::receive::held_body(ctx.tx, &message)?;
        let Payload::Result(result) = &body.payload else {
            return Err(crate::store::corrupt("request result"));
        };
        if result.request != held.request_id() {
            return Err(crate::store::corrupt("request result id"));
        }
        duplicates = duplicates.max(result.possible_duplicates);
    }
    // The signed decision can arrive before the local runner next adopts
    // it. Only a decision for this attempt settles its pending status.
    let final_outcome = if crate::evidence::marked(ctx, held.space)?.contains(&id) {
        Some(Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap),
        })
    } else if let Some((status, _)) = &held.result {
        match status {
            ResultStatus::Failed(outcome) => Some(outcome.clone()),
            ResultStatus::Completed => None,
        }
    } else if let Some(log) = local
        && !reconciliations.iter().any(|r| {
            log.record
                .as_ref()
                .is_none_or(|a| r.attempt == Some(a.statement.attempt_id))
        })
    {
        pending_reconciliation(ctx, &log)?.map(|gap| Outcome::OutcomeUnknown {
            reason: gap.then_some(UnknownReason::EvidenceGap),
        })
    } else {
        None
    };
    Ok(rtk_explain::explain::RequestReport {
        id,
        state: if held.result.is_some() {
            rtk_delivery::RequestState::OperationallyClosed
        } else {
            rtk_delivery::RequestState::Submitted
        },
        possible_duplicates: duplicates,
        final_outcome,
        reconciliations,
    })
}

/// How an effect stands for somebody who asks whether it happened (§20).
enum Standing {
    /// Its outcome is known, a reconciler settled it, or no call was ever authorized.
    Settled,
    /// Its executor may still report an outcome.
    Running,
    Unknown {
        gap: bool,
    },
    /// This device was answered, and the journal did not take the answer: nobody else knows it.
    Answered,
}

/// The answer to this device's call that the journal has not taken.
fn held_answer(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<Option<rtk_labels::ux::HeldAnswer>> {
    use rtk_labels::ux::HeldAnswer;
    let Some(outcome) = log.outcome.as_ref().filter(|_| !log.outcome_acked) else {
        return Ok(None);
    };
    let answer = match outcome.statement.status {
        OutcomeStatus::Done => HeldAnswer::Done,
        OutcomeStatus::FailedDefinite => HeldAnswer::Refused,
        OutcomeStatus::Unknown => return Ok(None),
    };
    // It may have been taken without this device learning so, or its request closed otherwise.
    let journaled: Option<Signed<OutcomeRecord>> = ctx.tx.get(
        crate::evidence::OUTCOME,
        &crate::evidence::outcome_key(log.space, outcome.statement.attempt_id),
    )?;
    let settled = journaled.is_some_and(|o| o.statement.status != OutcomeStatus::Unknown)
        || crate::request::load(ctx.tx, log.space, log.request)?
            .is_some_and(|held| held.result.is_some());
    Ok((!settled).then_some(answer))
}

/// Where the message with what `sender` says `attempt` was answered is held.
/// By the sender's place in the space of the attempt.
pub(crate) fn details_key(attempt: AttemptId, sender: DeviceId) -> Vec<u8> {
    [&attempt.as_bytes()[..], &sender.as_bytes()[..]].concat()
}

/// How much of a late answer is shown with the effect.
const LATE_ANSWER: usize = 4096;

/// What another executor was answered to `attempt` and sent into the space, where the journal has
/// no outcome of it (§10.4). A former holder's answer decides nothing here.
fn late_answer(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: Option<&Signed<AttemptRecord>>,
) -> Result<Option<rtk_labels::ux::LateAnswer>> {
    let Some(attempt) = attempt else {
        return Ok(None);
    };
    if crate::device_rotation::signed_here(ctx, attempt.statement.executor, attempt)? {
        return Ok(None);
    }
    let Some((told_at, response)) = settlement::sent_answer(ctx, space, attempt)? else {
        return Ok(None);
    };
    let shown = &response.body[..response.body.len().min(LATE_ANSWER)];
    // A cut through the last character leaves the rest readable.
    let text = match std::str::from_utf8(shown) {
        Ok(text) => Some(text),
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&shown[..error.valid_up_to()]).ok()
        }
        Err(_) => None,
    };
    Ok(Some(rtk_labels::ux::LateAnswer {
        device: attempt.statement.executor,
        told_at,
        status: response.status,
        text: text.filter(|text| !text.is_empty()).map(str::to_owned),
    }))
}

/// Where this device's own attempt stands. A process killed between the call and its record
/// leaves a journaled attempt without an outcome, and nothing else says so: such an attempt is
/// unknown as soon as no run of this process holds the effect.
fn local_standing(ctx: &Ctx<'_>, log: &AttemptLog, running: bool) -> Result<Standing> {
    // A resolution received here settles the attempt before the next run adopts it into the log.
    // One for an earlier attempt settles nothing about a deliberate re-run.
    if resolutions(ctx, log.space, log.request)?
        .iter()
        .any(|resolution| {
            log.record
                .as_ref()
                .is_none_or(|record| resolution.attempt_id == record.statement.attempt_id)
        })
    {
        return Ok(Standing::Settled);
    }
    if let Some(gap) = pending_reconciliation(ctx, log)? {
        return Ok(Standing::Unknown { gap });
    }
    let Some(record) = log.record.as_ref().filter(|_| log.record_acked) else {
        return Ok(Standing::Settled);
    };
    let attempt = record.statement.attempt_id;
    if held_answer(ctx, log)?.is_some() {
        return Ok(if running {
            Standing::Running
        } else {
            Standing::Answered
        });
    }
    if log.result.is_some() || log.outcome.is_some() || log.not_sent == Some(attempt) {
        return Ok(Standing::Settled);
    }
    // The journal may show an outcome that this log lost.
    let outcome: Option<Signed<OutcomeRecord>> = ctx.tx.get(
        crate::evidence::OUTCOME,
        &crate::evidence::outcome_key(log.space, attempt),
    )?;
    if outcome.is_some_and(|outcome| outcome.statement.status != OutcomeStatus::Unknown) {
        return Ok(Standing::Settled);
    }
    Ok(if running {
        Standing::Running
    } else {
        Standing::Unknown { gap: false }
    })
}

/// The reconcilers' resolutions of a request's effect, verified under their historical keys.
fn resolutions(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Vec<ReconciliationRecord>> {
    ctx.tx
        .scan::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &log_key(space, request))?
        .into_iter()
        .map(|(_, record)| {
            record
                .verify(
                    &crate::receive::verdict(crate::evidence::historical_signer(
                        ctx,
                        record.statement.reconciler,
                        &record,
                    ))?
                    .map_err(|_| crate::store::corrupt("reconciliation signer"))?,
                )
                .map_err(|_| crate::store::corrupt("reconciliation record"))?;
            Ok(record.statement)
        })
        .collect()
}

/// How many requests have an attempt on record without an outcome or a resolution, while no space
/// here holds the request: nothing says what they were for or whether somebody settled them.
fn unplaced_attempts(
    ctx: &Ctx<'_>,
    known: &BTreeMap<RequestId, Vec<Signed<AttemptRecord>>>,
) -> Result<u64> {
    let mut spaces = Vec::new();
    for (_, record) in ctx.tx.scan::<crate::space::SpaceRecord>(kind::SPACE, &[])? {
        spaces.push(record.space);
    }
    let mut settled = BTreeSet::new();
    for (_, outcome) in ctx
        .tx
        .scan::<Signed<OutcomeRecord>>(crate::evidence::OUTCOME, &[])?
    {
        if outcome.statement.status != OutcomeStatus::Unknown {
            settled.insert(outcome.statement.attempt_id);
        }
    }
    for (_, resolution) in ctx
        .tx
        .scan::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &[])?
    {
        settled.insert(resolution.statement.attempt_id);
    }
    let mut unplaced = 0;
    for (request, records) in known {
        let mut held = false;
        for space in &spaces {
            held |= crate::request::load(ctx.tx, *space, *request)?.is_some();
        }
        if !held
            && records
                .iter()
                .any(|record| !settled.contains(&record.statement.attempt_id))
        {
            unplaced += 1;
        }
    }
    Ok(unplaced)
}

impl Endpoint {
    /// The reconciliation inbox (§20): every external effect whose outcome is unknown, this
    /// device's own and those of other executors in the spaces this principal reads, in `space`
    /// or in all of them. Another executor's attempts are those of the evidence journal as last
    /// synchronized and of the sealed copies received in the space; while such an executor
    /// holds its claim it may still report, so its attempt counts as in progress.
    pub async fn unknown_effects(
        &self,
        space: Option<SpaceId>,
    ) -> Result<rtk_labels::ux::UnknownAnswer> {
        self.effect_inbox(space, false).await
    }

    /// Lookup candidates for the daemon (§10.4). A known outcome may still
    /// need a result, but must never reappear in the person's unknown inbox.
    pub async fn extension_questions(&self) -> Result<Vec<rtk_labels::ux::UnknownEffect>> {
        Ok(self.effect_inbox(None, true).await?.effects)
    }

    async fn effect_inbox(
        &self,
        space: Option<SpaceId>,
        include_missing_results: bool,
    ) -> Result<rtk_labels::ux::UnknownAnswer> {
        self.run(move |ctx| Self::effect_inbox_in(ctx, space, include_missing_results))
            .await
    }

    pub(crate) fn effect_inbox_in(
        ctx: &Ctx<'_>,
        space: Option<SpaceId>,
        include_missing_results: bool,
    ) -> Result<rtk_labels::ux::UnknownAnswer> {
        let me = ctx.principal()?;
        let mut inbox = rtk_labels::ux::UnknownAnswer {
            effects: Vec::new(),
            in_progress: 0,
            unplaced: 0,
        };
        let mut known: BTreeMap<RequestId, Vec<Signed<AttemptRecord>>> = BTreeMap::new();
        for kind in [kind::ATTEMPT_COPY, crate::evidence::ATTEMPT] {
            for (_, record) in ctx.tx.scan::<Signed<AttemptRecord>>(kind, &[])? {
                let held = known.entry(record.statement.request_id).or_default();
                if !held.contains(&record) {
                    held.push(record);
                }
            }
        }
        for (_, record) in ctx.tx.scan::<crate::space::SpaceRecord>(kind::SPACE, &[])? {
            let id = record.space;
            if space.is_some_and(|only| only != id) {
                continue;
            }
            let may_reconcile = record.policy.holds_at(me, "reconcile", ctx.now);
            // The attempt each local log speaks for. A log says nothing about a later attempt
            // of another executor, which took the request over (§10.4).
            let replayed = crate::evidence::complete(ctx, id)?;
            let marked = crate::evidence::marked(ctx, id)?;
            // A restore mark names the request even if the journal was
            // later repaired or the attempt itself remains missing.
            for request in &marked {
                let Some(held) = crate::request::load(ctx.tx, id, *request)? else {
                    continue;
                };
                let records = known.get(request).map_or(&[][..], Vec::as_slice);
                // The mark hides nothing this device was told, also about an attempt that
                // the restored journal has lost.
                let log = read_log(ctx, &log_key(id, *request))?;
                let own = log.as_ref().and_then(|log| log.record.as_ref());
                let latest = latest_of(ctx, id, *request, records.iter().chain(own))?;
                let held_answer = match &log {
                    Some(log) if latest.is_some() && latest == own => held_answer(ctx, log)?,
                    _ => None,
                };
                let late_answer = late_answer(ctx, id, latest)?;
                let attempt = latest.map(|r| &r.statement);
                inbox.effects.push(rtk_labels::ux::UnknownEffect {
                    space: id,
                    request: *request,
                    operation: held.op,
                    attempt: attempt.map(|r| r.attempt_id),
                    effect_class: attempt.map(|r| r.effect_class),
                    executor: attempt.map(|r| r.executor),
                    attempted_at: attempt.map(|r| r.time),
                    evidence_gap: true,
                    call_started: None,
                    held_answer,
                    late_answer,
                    may_reconcile,
                });
            }
            let mut own = BTreeSet::new();
            for (_, log) in ctx.tx.scan::<AttemptLog>(kind::ATTEMPT, id.as_bytes())? {
                if marked.contains(&log.request) {
                    continue;
                }
                own.extend(
                    log.record
                        .as_ref()
                        .map(|record| record.statement.attempt_id),
                );
                let running = ctx
                    .inner
                    .effect_locks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(id, log.request))
                    .and_then(Weak::upgrade)
                    .is_some_and(|lock| lock.try_lock().is_err());
                let gap = match local_standing(ctx, &log, running)? {
                    Standing::Settled | Standing::Answered
                        if include_missing_results
                            && !running
                            && log.extension.is_some()
                            && settlement::can_queue_result(ctx, &log)?
                            && log.record_acked
                            && !log.evidence_gap
                            && settlement::extension_status(ctx, &log)?.is_none()
                            && crate::request::load(ctx.tx, id, log.request)?
                                .is_some_and(|h| h.result.is_none() && !h.history_only) =>
                    {
                        false
                    }
                    Standing::Settled => continue,
                    Standing::Running => {
                        inbox.in_progress += 1;
                        continue;
                    }
                    Standing::Unknown { gap } => gap,
                    Standing::Answered if include_missing_results => continue,
                    Standing::Answered => false,
                };
                let signed = log.record.as_ref();
                let own_attempt = signed.map_or(Ok(false), |signed| {
                    crate::device_rotation::signed_here(ctx, signed.statement.executor, signed)
                })?;
                let attempt = signed.map(|record| &record.statement);
                inbox.effects.push(rtk_labels::ux::UnknownEffect {
                    space: id,
                    request: log.request,
                    operation: crate::request::load(ctx.tx, id, log.request)?
                        .map_or_else(|| "a request no longer held here".into(), |held| held.op),
                    attempt: attempt.map(|attempt| attempt.attempt_id),
                    effect_class: attempt.map(|attempt| attempt.effect_class),
                    executor: attempt.map(|attempt| attempt.executor),
                    attempted_at: attempt.map(|attempt| attempt.time),
                    evidence_gap: gap
                        || (replayed && missing_attempt(ctx, id, log.request, log.effect)?)
                        || match attempt {
                            Some(attempt) => crate::evidence::omits(ctx, id, attempt.attempt_id)?,
                            None => false,
                        },
                    call_started: attempt
                        .filter(|_| own_attempt)
                        .map(|attempt| log.call_started == Some(attempt.attempt_id)),
                    held_answer: held_answer(ctx, &log)?,
                    late_answer: late_answer(ctx, id, signed)?,
                    may_reconcile,
                });
            }
            if !record.policy.holds_at(me, "read", ctx.now) {
                continue;
            }
            for (request, records) in &known {
                if marked.contains(request) {
                    continue;
                }
                let Some(held) = crate::request::load(ctx.tx, id, *request)? else {
                    continue;
                };
                let effect = crate::outbound::effect_id(ctx.tx, id, *request)?;
                let of_effect = records
                    .iter()
                    .filter(|record| record.statement.effect_id == effect);
                // No step takes the place of another, so each is a question of its own.
                let steps = records.iter().filter(|record| {
                    let attempt = &record.statement;
                    held.op == steps::STEPPED
                        && steps::is_step(id, *request, attempt.attempt_id, attempt.effect_id)
                });
                let gap = replayed && missing_attempt(ctx, id, *request, effect)?;
                let mut ordered = Vec::new();
                let mut candidates = Vec::new();
                for record in of_effect {
                    let key = crate::evidence::outcome_key(id, record.statement.attempt_id);
                    // The retry this endpoint just appended can be past the replay
                    // head. Its acknowledged position still orders it after the
                    // earlier attempt. A replay that reached and omitted it cannot.
                    let attempt = record.statement.attempt_id;
                    if ctx.tx.exists("attempt-position", &key)?
                        && (!replayed
                            || crate::evidence::holds(ctx, id, attempt)?
                            || (own.contains(&attempt)
                                && !crate::evidence::omits(ctx, id, attempt)?))
                    {
                        ordered.push(record);
                    } else {
                        candidates.push(record);
                    }
                }
                candidates.extend(latest_of(ctx, id, *request, ordered)?);
                candidates.extend(steps);
                let settled = resolutions(ctx, id, *request)?;
                for candidate in candidates {
                    let attempt = &candidate.statement;
                    if own.contains(&attempt.attempt_id) {
                        continue;
                    }
                    verify_stored_attempt(ctx, candidate)?;
                    let outcome: Option<Signed<OutcomeRecord>> = ctx.tx.get(
                        crate::evidence::OUTCOME,
                        &crate::evidence::outcome_key(id, attempt.attempt_id),
                    )?;
                    // An executor's result and the time on a sealed copy cannot
                    // resolve an attempt. Only its outcome or resolution can.
                    if include_missing_results {
                        if held.result.is_some()
                            || held.history_only
                            || attempt.effect_class != EffectClass::E2
                        {
                            continue;
                        }
                    } else if outcome
                        .as_ref()
                        .is_some_and(|o| o.statement.status != OutcomeStatus::Unknown)
                        || settled
                            .iter()
                            .any(|resolution| resolution.attempt_id == attempt.attempt_id)
                    {
                        continue;
                    }
                    if !gap
                        && outcome.is_none()
                        // Of its own steps this device knows whether they still go on.
                        && if attempt.effect_id != effect
                            && crate::device_rotation::signed_here(ctx, attempt.executor, candidate)?
                        {
                            steps::under_way(ctx, attempt.attempt_id)
                        } else {
                            held.claim.as_ref().is_some_and(|claim| {
                                claim.generation == attempt.claim_generation
                                    && claim.expires() > ctx.now
                            })
                        }
                    {
                        inbox.in_progress += 1;
                        continue;
                    }
                    inbox.effects.push(rtk_labels::ux::UnknownEffect {
                        space: id,
                        request: *request,
                        operation: held.op.clone(),
                        attempt: Some(attempt.attempt_id),
                        effect_class: Some(attempt.effect_class),
                        executor: Some(attempt.executor),
                        attempted_at: Some(attempt.time),
                        evidence_gap: gap,
                        call_started: None,
                        held_answer: None,
                        late_answer: late_answer(ctx, id, Some(candidate))?,
                        may_reconcile,
                    });
                }
            }
        }
        // Nothing says which space an unplaced one belongs to, so only an answer about all
        // of them counts it.
        if space.is_none() {
            inbox.unplaced = unplaced_attempts(ctx, &known)?;
        }
        inbox
            .effects
            .sort_by_key(|effect| (effect.attempted_at, effect.space, effect.request));
        Ok(inbox)
    }
}

/// This endpoint's own effects that wait for a reconciler: `(space, request, evidence gap)`.
pub(crate) fn unknown(ctx: &Ctx<'_>) -> Result<Vec<(SpaceId, RequestId, bool)>> {
    let mut unknown = Vec::new();
    for (_, log) in ctx.tx.scan::<AttemptLog>(kind::ATTEMPT, &[])? {
        if let Some(gap) = pending_reconciliation(ctx, &log)? {
            unknown.push((log.space, log.request, gap));
        }
    }
    Ok(unknown)
}

pub(crate) fn local_disclosure(
    ctx: &Ctx<'_>,
    permit: &EffectPermit,
) -> Result<Signed<DisclosureIntent>> {
    let log = read_log(ctx, &log_key(permit.space, permit.request))?
        .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
    log.disclosure
        .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))
}

fn same_disclosure(
    actual: Option<&Signed<DisclosureIntent>>,
    expected: Option<Disclosure>,
) -> bool {
    match (actual, expected) {
        (None, None) => true,
        (Some(actual), Some(expected)) => {
            let actual = &actual.statement;
            actual.object == expected.object
                && actual.path == expected.path
                && actual.recipient_class == expected.recipient_class
                && actual.host_operated == expected.host_operated
                && actual.expiry == expected.expiry
        }
        _ => false,
    }
}
/// Check a kept attempt before using it as an exposure or execution baseline (PRD §7.10, §10.3).
fn verify_stored_attempt(ctx: &Ctx<'_>, record: &Signed<AttemptRecord>) -> Result<()> {
    record
        .verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                record.statement.executor,
                record,
            ))?
            .map_err(|_| crate::store::corrupt("attempt signer"))?,
        )
        .map_err(|_| crate::store::corrupt("attempt record"))?;
    Ok(())
}

fn disclosure_key(space: SpaceId, ledger: rtk_proto::LedgerId) -> Vec<u8> {
    [space.as_bytes().as_slice(), ledger.as_bytes()].concat()
}
/// Whether this device's ledger for `space` holds the disclosure `ledger`.
#[cfg(feature = "calls")]
pub(crate) fn disclosed(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    ledger: rtk_proto::LedgerId,
) -> Result<bool> {
    tx.exists("disclosure-intent", &disclosure_key(space, ledger))
}
pub(crate) fn record_disclosure(ctx: &Ctx<'_>, signed: &Signed<DisclosureIntent>) -> Result<()> {
    let tx = ctx.tx;
    let d = &signed.statement;
    let key = disclosure_key(d.space, d.ledger_id);
    if let Some(old) = ctx
        .tx
        .get::<Signed<DisclosureIntent>>("disclosure-intent", &key)?
    {
        old.verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                old.statement.actor,
                &old,
            ))?
            .map_err(|_| crate::store::corrupt("disclosure signer"))?,
        )
        .map_err(|_| crate::store::corrupt("disclosure intent"))?;
        if old != *signed {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    tx.put("disclosure-intent", &key, signed)?;
    let attempt: Option<Signed<AttemptRecord>> = tx.get(
        crate::evidence::ATTEMPT,
        &crate::evidence::outcome_key(d.space, d.attempt_id),
    )?;
    let attempt = match attempt {
        Some(attempt) => Some(attempt),
        None => {
            let mut found = None;
            for (_, attempt) in tx.scan::<Signed<AttemptRecord>>(kind::ATTEMPT_COPY, &[])? {
                verify_stored_attempt(ctx, &attempt)?;
                if attempt.statement.attempt_id == d.attempt_id
                    && attempt.statement.executor == d.actor
                    // A declaration can also be in the original audience's space.
                    // Only its actual carrier holds this attempt.
                    && attempt.statement.effect_id
                        == crate::outbound::effect_id(tx, d.space, attempt.statement.request_id)?
                {
                    found = Some(attempt);
                    break;
                }
            }
            found
        }
    };
    if let Some(attempt) = attempt {
        verify_stored_attempt(ctx, &attempt)?;
        crate::label_state::record_event(
            ctx,
            d.space,
            &EvidenceEvent::Attempt(Box::new(rtk_proto::AttemptEvent::new(
                attempt,
                Some(signed.clone()),
                Default::default(),
            )?)),
        )?;
    }
    Ok(())
}
/// Endpoint-declared evidence is never presented as a broker observation. A missing or
/// unknown outcome is a possible exposure; the intent is retained across burn and retries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosureEvidence {
    pub intent: Signed<DisclosureIntent>,
    pub outcome: Option<Signed<OutcomeRecord>>,
}
impl Endpoint {
    pub async fn disclosures(
        &self,
        space: SpaceId,
        after: Option<LedgerId>,
        limit: usize,
    ) -> Result<Vec<DisclosureEvidence>> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.run(move |ctx| {
            space::load(ctx.tx, space)?;
            let mut after =
                after.map(|id| [space.as_bytes().to_vec(), id.as_bytes().to_vec()].concat());
            let mut result = Vec::new();
            while result.len() < limit {
                let page = ctx.tx.scan_after::<Signed<DisclosureIntent>>(
                    "disclosure-intent",
                    space.as_bytes(),
                    after.as_deref(),
                    limit - result.len(),
                )?;
                if page.is_empty() {
                    break;
                }
                for (key, intent) in page {
                    after = Some(key);
                    intent
                        .verify(
                            &crate::receive::verdict(crate::evidence::historical_signer(
                                ctx,
                                intent.statement.actor,
                                &intent,
                            ))?
                            .map_err(|_| crate::store::corrupt("disclosure signer"))?,
                        )
                        .map_err(|_| crate::store::corrupt("disclosure intent"))?;
                    if intent.statement.space != space
                        || !crate::ledger_retention::access(ctx, &intent.statement)?.permits()
                    {
                        continue;
                    }
                    let outcome = disclosure_outcome(ctx, &intent.statement)?;
                    result.push(DisclosureEvidence { outcome, intent });
                }
            }
            Ok(result)
        })
        .await
    }
}

pub(crate) fn disclosure_outcome(
    ctx: &Ctx<'_>,
    intent: &DisclosureIntent,
) -> Result<Option<Signed<OutcomeRecord>>> {
    let outcome = verified_outcome(ctx, intent.space, intent.attempt_id)?;
    if outcome.as_ref().is_some_and(|o| {
        o.statement.attempt_id != intent.attempt_id || o.statement.executor != intent.actor
    }) {
        return Err(crate::store::corrupt("disclosure outcome binding"));
    }
    Ok(outcome)
}

pub(crate) fn receive_disclosure(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: rtk_types::PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    if let Ok(copy) = rtk_codec::from_slice::<source::Copy>(bytes) {
        return source::receive(ctx, space, sender, copy);
    }
    // A standalone disclosure has no request whose claim can authenticate
    // a separate attempt control. Verify the pair before recording either half.
    if let Ok(event) = rtk_codec::from_slice::<rtk_proto::AttemptEvent>(bytes) {
        let intent = event.disclosure().ok_or(Outcome::Malformed)?;
        if !event.standalone_disclosure()
            || intent.statement.space != space
            || intent.statement.time > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        crate::facts::sent(ctx, sender, intent.statement.actor, intent)?;
        crate::facts::sent(ctx, sender, intent.statement.actor, event.record())?;
        record_disclosure(ctx, intent)?;
        return crate::label_state::record_event(
            ctx,
            space,
            &EvidenceEvent::Attempt(Box::new(event)),
        );
    }
    let intent: Signed<DisclosureIntent> = rtk_codec::from_slice(bytes)?;
    if intent.statement.space != space
        || intent.statement.time > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::facts::sent(ctx, sender, intent.statement.actor, &intent)?;
    record_disclosure(ctx, &intent)
}

/// Every attempt of the request's effect that is known here: from the journal, by the copies of other
/// executors, and in this device's `local` log once the broker took it.
fn attempts_of(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    local: Option<&AttemptLog>,
) -> Result<BTreeSet<AttemptId>> {
    let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
    let mut attempts = BTreeSet::new();
    for (kind, prefix) in [
        (crate::evidence::ATTEMPT, effect.as_bytes().as_slice()),
        (crate::evidence::ATTEMPT, space.as_bytes().as_slice()),
        (kind::ATTEMPT_COPY, effect.as_bytes().as_slice()),
    ] {
        for (_, record) in ctx.tx.scan::<Signed<AttemptRecord>>(kind, prefix)? {
            verify_stored_attempt(ctx, &record)?;
            if record.statement.request_id == request && record.statement.effect_id == effect {
                attempts.insert(record.statement.attempt_id);
            }
        }
    }
    attempts.extend(
        steps::attempts(ctx, space, request)?
            .iter()
            .map(|record| record.statement.attempt_id),
    );
    attempts.extend(
        local
            .filter(|log| log.record_acked)
            .and_then(|log| log.record.as_ref())
            .map(|record| record.statement.attempt_id),
    );
    Ok(attempts)
}

/// What is known of the outside effect of a request that is only taken up when it is asked again.
/// Asked again, it is another effect with another key (§10.3), which no outside system recognizes.
pub(crate) enum Begun {
    /// Nothing went out, and nothing goes out any more.
    Never,
    /// Something may have. It is settled first, or somebody else is at it.
    Perhaps,
    /// The journal has to be read first.
    Unread,
}
/// Whether `held` asks for an effect outside, by its header or by what this device knows of its operation.
pub(crate) fn acts_outside(ctx: &Ctx<'_>, held: &RequestRecord) -> bool {
    let outside = |class| matches!(class, Some(EffectClass::E2 | EffectClass::E3));
    outside(held.header.statement.effect_class)
        || outside(Some(ctx.inner.registry.resolve(&held.op).effect_class))
}
/// The attempts of `held` known here that may have reached the outside, and that no reconciler found not
/// to have.
fn may_have_acted(
    ctx: &Ctx<'_>,
    held: &RequestRecord,
    log: Option<&AttemptLog>,
) -> Result<BTreeSet<AttemptId>> {
    let (space, request) = (held.space, held.request_id());
    let mut attempts = attempts_of(ctx, space, request, log)?;
    if let Some(log) = log {
        // An older local attempt may have no surviving copy or journal answer.
        attempts.extend(log.attempts.iter().copied());
        attempts.retain(|attempt| {
            let own = log.record.as_ref();
            let own = own.is_some_and(|own| own.statement.attempt_id == *attempt);
            // A call waits until the broker took its attempt.
            !log.never_left(*attempt) && (log.record_acked || !own)
        });
    }
    let mut decided = BTreeMap::new();
    for resolution in resolutions(ctx, space, request)? {
        let at = (resolution.time, resolution.resolution);
        let last = decided.entry(resolution.attempt_id).or_insert(at);
        if last.0 <= at.0 {
            *last = at;
        }
    }
    attempts.retain(|attempt| {
        !matches!(
            decided.get(attempt),
            Some((_, Resolution::ConfirmedNotDone))
        )
    });
    Ok(attempts)
}
/// The claim this device queued a decline of, by request.
const GIVEN_BACK: &str = "claim-given-back";
/// This device gives its claim of `generation` on `held` back, unless something of the request was begun
/// outside that did not definitely fail. If everybody declines, whoever asked reads that nobody was
/// willing (§12.9) and asks anew, by another effect with another key (§10.3). So whoever may have acted
/// goes on: it delivers the result it knows, or a reconciler settles it, or the request ends by its
/// deadline or by whoever asked. From here on this claim begins nothing.
pub(crate) fn give_back(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    generation: Generation,
) -> Result<()> {
    let held = crate::request::require(ctx.tx, space, request)?;
    if held
        .claim
        .is_none_or(|claim| !claim.is_own(ctx) || claim.generation != generation)
    {
        return Err(Outcome::Fenced.into());
    }
    let key = log_key(space, request);
    let log = read_log(ctx, &key)?;
    let failed =
        |outcome: &Signed<OutcomeRecord>| outcome.statement.status == OutcomeStatus::FailedDefinite;
    for attempt in may_have_acted(ctx, &held, log.as_ref())? {
        let known = verified_outcome(ctx, space, attempt)?;
        let own = log.as_ref().and_then(|log| log.outcome.as_ref());
        let own = own.filter(|outcome| outcome.statement.attempt_id == attempt);
        if !known.as_ref().or(own).is_some_and(failed) {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
    }
    if let Some(log) = log
        && log.evidence_gap
        && log.resolutions.is_empty()
        && !covered(ctx, &log)?
    {
        let reason = Some(UnknownReason::EvidenceGap);
        return Err(Outcome::OutcomeUnknown { reason }.into());
    }
    ctx.tx.put(GIVEN_BACK, &key, &generation)
}
/// See [`Begun`].
pub(crate) fn begun(ctx: &Ctx<'_>, held: &RequestRecord) -> Result<Begun> {
    let (space, request) = (held.space, held.request_id());
    let other = held.claim.filter(|claim| !claim.is_own(ctx));
    if other.is_some_and(|claim| claim.expires() > ctx.now) {
        return Ok(Begun::Perhaps);
    }
    let log = read_log(ctx, &log_key(space, request))?;
    if !may_have_acted(ctx, held, log.as_ref())?.is_empty() {
        return Ok(Begun::Perhaps);
    }
    if log.is_none() && !acts_outside(ctx, held) {
        return Ok(Begun::Never);
    }
    let read = match held.claim {
        Some(own) if other.is_none() => {
            crate::evidence::covers(ctx, space, request, own.generation)?
                || crate::evidence::closed_since(ctx, space, request, own.expires())?
        }
        claim => {
            let since = claim.map_or(Timestamp::from_millis(0), |claim| claim.expires());
            crate::evidence::complete_after(ctx, space, since)?
        }
    };
    if crate::rejoin::resync_held(ctx.tx, space)? || !read {
        return Ok(Begun::Unread);
    }
    // The journal itself is in doubt, and a reconciler decides.
    let gap = log.is_some_and(|log| log.evidence_gap && log.resolutions.is_empty());
    Ok(if gap { Begun::Perhaps } else { Begun::Never })
}
/// The outcome of `attempt` that the journal shows, if any.
fn verified_outcome(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: AttemptId,
) -> Result<Option<Signed<OutcomeRecord>>> {
    let outcome: Option<Signed<OutcomeRecord>> = ctx.tx.get(
        crate::evidence::OUTCOME,
        &crate::evidence::outcome_key(space, attempt),
    )?;
    if let Some(outcome) = &outcome {
        outcome
            .verify(
                &crate::receive::verdict(crate::evidence::historical_signer(
                    ctx,
                    outcome.statement.executor,
                    outcome,
                ))?
                .map_err(|_| crate::store::corrupt("outcome signer"))?,
            )
            .map_err(|_| crate::store::corrupt("outcome record"))?;
    }
    Ok(outcome)
}
/// Conservatively retained unresolved attempts for an operator force-close (§14.4).
pub(crate) fn unresolved_attempts(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<BTreeSet<AttemptId>> {
    let local = read_log(ctx, &log_key(space, request))?;
    let attempts = attempts_of(ctx, space, request, local.as_ref())?;
    let mut reconciled = BTreeSet::new();
    for (_, record) in ctx
        .tx
        .scan::<Signed<ReconciliationRecord>>(kind::RECONCILIATION, &log_key(space, request))?
    {
        record
            .verify(
                &crate::receive::verdict(crate::evidence::historical_signer(
                    ctx,
                    record.statement.reconciler,
                    &record,
                ))?
                .map_err(|_| crate::store::corrupt("reconciliation signer"))?,
            )
            .map_err(|_| crate::store::corrupt("reconciliation record"))?;
        if matches!(
            record.statement.resolution,
            Resolution::ConfirmedDone | Resolution::ConfirmedNotDone
        ) {
            reconciled.insert(record.statement.attempt_id);
        }
    }
    let mut unresolved = BTreeSet::new();
    for attempt in attempts {
        if reconciled.contains(&attempt) {
            continue;
        }
        if local.as_ref().is_some_and(|log| log.never_left(attempt)) {
            continue;
        }
        let outcome = verified_outcome(ctx, space, attempt)?;
        if local.as_ref().is_some_and(|log| log.evidence_gap)
            || outcome.is_none_or(|outcome| outcome.statement.status == OutcomeStatus::Unknown)
        {
            unresolved.insert(attempt);
        }
    }
    Ok(unresolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a local export adapter answers for a transaction that failed: a refusal only for a
    /// verdict, never for a fault of this endpoint, which was not sent; and an uncertain commit
    /// stays ambiguous.
    #[test]
    fn a_failed_adapter_transaction_is_refused_only_for_a_verdict() {
        let not_sent = [
            SdkError::Store(rtk_store::StoreError::Backend("medium".into())),
            SdkError::Store(rtk_store::StoreError::Invalid(
                "stored message record does not decode".into(),
            )),
            SdkError::Mls(rtk_mls::Error::Storage(rtk_mls::KvError::Unavailable)),
            SdkError::Failpoint("endpoint.apply_delivery".into()),
        ];
        for error in not_sent {
            assert_eq!(CallResult::local_error(error), CallResult::NotSent);
        }
        for error in [
            SdkError::Store(rtk_store::StoreError::CommitUnknown),
            SdkError::Store(rtk_store::StoreError::CommittedCheckpointPending),
        ] {
            assert!(matches!(
                CallResult::local_error(error),
                CallResult::Ambiguous(_)
            ));
        }
        for error in [
            SdkError::Outcome(Outcome::PolicyDenied),
            SdkError::Outcome(Outcome::TargetBurned),
        ] {
            assert!(matches!(
                CallResult::local_error(error),
                CallResult::Refused(_)
            ));
        }
    }
}
