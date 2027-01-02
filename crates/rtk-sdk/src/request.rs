//! Requests as this endpoint holds them (§6.4–§6.5, §10.4, §14.2): one record per `(space,
//! request)`, the claim each request is under, and its operational close by a fenced result.
//!
//! Request IDs are chosen by requesters, so every request-related record is keyed by its space
//! as well: a request ID reused in another space names another request. A request's lifecycle
//! moves only along `rtk-delivery`'s request machine, and only through sequenced, fenced
//! transitions: a claim is the sequenced `claim` state change the broker fenced, and a result
//! closes the request only when it names the request through its public `parent_request`
//! lineage, carries the `complete` transition at the current claim generation, and comes from
//! the device holding that claim (PRD §6.7 point 4, §10.4, §14.2).

use rtk_delivery::{CloseReason, LifecycleEvent, RequestState};
use rtk_proto::{
    Audience, PublicHeader, RequestPayload, ResultPayload, ResultStatus, SignedAnnotation,
    SignedHeader, StateChange,
};
use rtk_types::{
    DeviceId, Generation, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::endpoint::Ctx;
use crate::error::{Result, SdkError};
use crate::store::{Tx, kind};

/// The claim a request is under at this endpoint: the latest sequenced `claim` state change,
/// which the broker fenced at its generation (§14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClaimRecord {
    pub device: DeviceId,
    pub principal: PrincipalId,
    pub generation: Generation,
    pub at: Timestamp,
    #[serde(skip)]
    expires_at: Option<Timestamp>,
}

impl ClaimRecord {
    pub fn expires(self) -> Timestamp {
        // A pre-upgrade claim has no proven broker deadline. Fence it until a sequenced renewal.
        self.expires_at.unwrap_or(self.at)
    }

    /// Whether `principal` holds it with `device`. Two people can have the same device number.
    pub fn held_by(self, principal: PrincipalId, device: DeviceId) -> bool {
        self.principal == principal && self.device == device
    }

    /// Whether this device holds it.
    pub fn is_own(self, ctx: &Ctx<'_>) -> bool {
        ctx.principal()
            .is_ok_and(|principal| self.held_by(principal, ctx.inner.device))
    }
}

/// A request this endpoint holds, sent or received. Its arguments are content and live in the
/// record's secret column, so a burn removes them with the request message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RequestRecord {
    pub space: SpaceId,
    pub header: SignedHeader,
    pub annotation: SignedAnnotation,
    pub requester: PrincipalId,
    pub op: String,
    pub deadline: Timestamp,
    /// The latest claim.
    pub claim: Option<ClaimRecord>,
    /// How it was operationally closed, by which result message.
    pub result: Option<(ResultStatus, MessageRef)>,
    /// Imported from a stale bundle: history only, never executable (§5.1).
    pub history_only: bool,
}

pub(crate) const FEEDBACK_KEY: &str = "rtk-sdk.consent-feedback";
const FEEDBACK: &[u8] = b"ratatoskr.consent-feedback";
const RULE: &str = "dispatch-refusal-rule";
const PRIVATE_DENIAL: &str = "dispatch-private-denial";

pub(crate) fn feedback_key(ctx: &mut Ctx<'_>) -> Result<rtk_crypto::X25519Public> {
    let store = &ctx.inner.keystore;
    if let Some(key) = store.agreement_key(FEEDBACK_KEY)? {
        return Ok(key.public_key());
    }
    let key = rtk_crypto::X25519Secret::generate(ctx.rng);
    store.put_agreement_key(FEEDBACK_KEY, &key)?;
    Ok(key.public_key())
}

/// A refusal is durable even if a request carried an unusable feedback key.
pub(crate) fn record_refusal_rule(
    ctx: &Ctx<'_>,
    message: MessageRef,
    payload: &RequestPayload,
    result: &rtk_policy::ConsentResult,
    record: &crate::space::SpaceRecord,
    sender: PrincipalId,
    thread: rtk_types::ThreadId,
) -> Result<()> {
    let rtk_policy::ConsentResult::Deny { revealed_rule } = result else {
        return Ok(());
    };
    let Some(rule) = revealed_rule else {
        let world = crate::receive::dispatch_world(ctx, record, sender, thread, &payload.op)?;
        if let Some(manifest) = crate::consent::for_decision(ctx)?.manifest
            && rtk_policy::withdraws(
                ctx.now,
                &manifest,
                rtk_proto::ConsentAction::Dispatch,
                &world,
            )
        {
            // Keep only that a rule applied. Diagnostics can be copied to
            // other readers, including by the recipient itself (§21.5).
            ctx.tx.put(
                PRIVATE_DENIAL,
                &crate::store::seq_key(message.space, message.seq),
                &(),
            )?;
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Consent,
                "request declined without published feedback",
                outcome = Outcome::DeclinedByExecutor
            );
        }
        return Ok(());
    };
    let aad = rtk_codec::to_vec(&message)?;
    let bytes = rtk_codec::to_vec(rule)?;
    let sealed = payload
        .feedback_key
        .and_then(|public| rtk_crypto::hpke_seal(&public, FEEDBACK, &aad, &bytes).ok());
    ctx.tx.put(
        RULE,
        &crate::store::seq_key(message.space, message.seq),
        &(rule, sealed),
    )
}

type Disclosure = (rtk_policy::RuleRef, Option<rtk_crypto::HpkeEnvelope>);

pub(crate) fn disclosure(tx: &Tx<'_>, key: &[u8]) -> Result<Option<Disclosure>> {
    tx.get(RULE, key)
}

/// An older endpoint also kept private rules in RULE. Without sealed
/// feedback there is no evidence that the rule permitted disclosure.
pub(crate) fn local_refusal(
    tx: &Tx<'_>,
    key: &[u8],
) -> Result<(Option<rtk_policy::RuleRef>, bool)> {
    if tx.exists(PRIVATE_DENIAL, key)? {
        return Ok((None, true));
    }
    Ok(match disclosure(tx, key)? {
        Some((rule, Some(_))) => (Some(rule), false),
        Some((_, None)) => (None, true),
        None => (None, false),
    })
}

pub(crate) fn published_rule(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<Option<rtk_policy::RuleRef>> {
    let key = crate::store::seq_key(message.space, message.seq);
    let Some(denial) = ctx.tx.get::<rtk_proto::Denial>(kind::DENIAL, &key)? else {
        return Ok(None);
    };
    if denial.message != message || denial.outcome != Outcome::DeclinedByRecipientPolicy {
        return Ok(None);
    }
    let (Some(sealed), Some(secret)) = (
        denial.sealed_rule,
        ctx.inner.keystore.agreement_key(FEEDBACK_KEY)?,
    ) else {
        return Ok(None);
    };
    // A server can forge a denial. Never trust it as authority or let it break diagnostics.
    let aad = rtk_codec::to_vec(&message)?;
    Ok(rtk_crypto::hpke_open(&secret, FEEDBACK, &aad, &sealed)
        .ok()
        .and_then(|bytes| rtk_codec::from_slice(&bytes).ok()))
}

impl RequestRecord {
    pub(crate) fn owned_generation(&self, ctx: &Ctx<'_>) -> Result<Option<Generation>> {
        match self.claim {
            None => Ok(None),
            Some(claim)
                if claim.held_by(ctx.principal()?, ctx.inner.device)
                    && claim.expires() > ctx.now =>
            {
                Ok(Some(claim.generation))
            }
            Some(_) => Err(Outcome::Fenced.into()),
        }
    }

    pub(crate) fn last_generation(&self, tx: &Tx<'_>) -> Result<Generation> {
        match self.claim {
            Some(claim) => Ok(claim.generation),
            None => Ok(tx
                .get("released-generation", &key(self.space, self.request_id()))?
                .unwrap_or(Generation(0))),
        }
    }

    pub(crate) fn dispatch_allowed(
        &self,
        ctx: &Ctx<'_>,
        record: &crate::space::SpaceRecord,
    ) -> Result<bool> {
        Ok(crate::receive::dispatch_consent(
            ctx,
            record,
            self.requester,
            &self.header.statement,
            &self.op,
            self.message(),
        )?
        .is_allow())
    }

    pub fn message(&self) -> MessageRef {
        self.annotation.statement.message_ref()
    }

    pub fn request_id(&self) -> RequestId {
        self.header.statement.request_id
    }

    /// Who receives what is said about the request and what comes of it: whoever it was made to, and
    /// whoever made it (§6.3). The broker sends nobody else more than the header, and the others have
    /// the keys to read the rest.
    pub fn audience(&self) -> Audience {
        match &self.header.statement.audience {
            Audience::ThreadSubscribers => Audience::ThreadSubscribers,
            Audience::Principals(asked) => {
                let mut told = asked.clone();
                told.insert(self.requester);
                Audience::Principals(told)
            }
        }
    }
}

/// `space ‖ request`.
pub(crate) fn key(space: SpaceId, request: RequestId) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(request.as_bytes());
    key
}

/// Locate just this ID, including requests recorded before the index was added.
/// The key is the 16-byte space followed by the request. The index confers no access.
pub(crate) fn origins(tx: &Tx<'_>, request: RequestId) -> Result<Vec<SpaceId>> {
    let mut query = tx.raw().prepare(
        "SELECT substr(key,1,16) FROM sdk_records WHERE kind='request' AND substr(key,17)=?1",
    )?;
    let rows = query.query_map([request.as_bytes().as_slice()], |row| {
        row.get::<_, Vec<u8>>(0)
    })?;
    rows.map(|row| {
        Ok(SpaceId::from_bytes(crate::store::exact(
            &row?,
            "request space",
        )?))
    })
    .collect()
}

pub(crate) fn load(
    tx: &Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<RequestRecord>> {
    let key = key(space, request);
    let mut record: Option<RequestRecord> = tx.get(kind::REQUEST, &key)?;
    if let Some(claim) = record.as_mut().and_then(|record| record.claim.as_mut()) {
        claim.expires_at = tx.get("claim-deadline", &key)?;
    }
    Ok(record)
}

pub(crate) fn require(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<RequestRecord> {
    load(tx, space, request)?.ok_or(SdkError::Outcome(Outcome::NotFound))
}

/// Whether this endpoint recorded that the content of the request's message is gone: a burn
/// removes the request's secret columns together with its message.
fn content_gone(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    match load(tx, space, request)? {
        Some(held) => crate::dispatch::content_gone(tx, held.message()),
        None => Ok(false),
    }
}

/// The sealed body of the message that carries the request, as this endpoint validated it. The
/// arguments and the effect key are copied out of it when the request is recorded, and the
/// copies are checked against it when they are read: a copy that differs was damaged in storage.
fn carried(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<rtk_proto::SealedBody> {
    let held = require(tx, space, request)?;
    let message = crate::receive::held(tx, held.message())?;
    crate::receive::held_body(tx, &message)
}

/// The request's arguments: `target-burned` where its message burned, and a fault of this
/// endpoint's own storage where they are missing without a burn recorded
/// ([`crate::store::kept`]) or differ from the ones its message carries.
pub(crate) fn args(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<Zeroizing<Vec<u8>>> {
    require_readable(tx, space, request)?;
    let args = crate::store::kept(
        tx.get_secret(kind::REQUEST, &key(space, request))?,
        "request arguments",
        || content_gone(tx, space, request),
    )?;
    match carried(tx, space, request)?.payload {
        rtk_proto::Payload::Request(payload) if payload.args == *args => Ok(args),
        _ => Err(crate::store::corrupt("request arguments")),
    }
}

/// The key of the request's external effect, stored with the request and deleted by the burn of
/// its message: `target-burned` where that burn is recorded, and a fault of this endpoint's own
/// storage where the key is missing, has not the length it was stored with, or differs from the
/// one its message carries.
pub(crate) fn effect_key(
    tx: &Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<rtk_crypto::EffectKey> {
    require_readable(tx, space, request)?;
    let bytes = crate::store::kept(
        tx.get_secret(kind::EFFECT_KEY, &key(space, request))?,
        "effect key",
        || content_gone(tx, space, request),
    )?;
    let stored: [u8; 32] = crate::store::exact(&bytes, "effect key")?;
    match carried(tx, space, request)?.effect_key {
        Some(carried) if *carried.expose_secret() == stored => {
            Ok(rtk_crypto::EffectKey::from_bytes(stored))
        }
        _ => Err(crate::store::corrupt("effect key")),
    }
}

pub(crate) fn store(tx: &Tx<'_>, record: &RequestRecord) -> Result<()> {
    tx.put(
        kind::REQUEST,
        &key(record.space, record.request_id()),
        record,
    )
}

/// Record a sequenced request. A request ID already held in this space for another message is
/// a conflicting request identity and is refused (the first one stands).
pub(crate) fn record(
    tx: &Tx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    requester: PrincipalId,
    payload: &RequestPayload,
    history_only: bool,
) -> Result<()> {
    let statement = &header.statement;
    let message = annotation.statement.message_ref();
    if let Some(existing) = load(tx, statement.space, statement.request_id)? {
        if existing.message() != message {
            return Err(SdkError::Outcome(Outcome::CasConflict));
        }
        crate::request_lifecycle::ensure(tx, &existing)?;
        return Ok(());
    }
    let record = RequestRecord {
        space: statement.space,
        header: header.clone(),
        annotation: annotation.clone(),
        requester,
        op: payload.op.clone(),
        deadline: payload.deadline,
        claim: None,
        result: None,
        history_only,
    };
    crate::outbound::record(tx, statement.space, statement.request_id, &payload.args)?;
    crate::request_lifecycle::submit(tx, &record)?;
    if payload.independently_reproducible_evidence {
        // Keep the established request-record schema readable across upgrades. The contract
        // is authenticated by the sealed request, and persists independently of its content.
        tx.put(
            "request-evidence-contract",
            &key(statement.space, statement.request_id),
            &true,
        )?;
    }
    tx.put_with_secret(
        kind::REQUEST,
        &key(statement.space, statement.request_id),
        &record,
        Some(&payload.args),
    )
}

/// Record a sequenced request that only this member's own rules refuse. Its claims, its workflow, its
/// result and its cancellation count for the others, and so they are followed here as well (§6.6). Kept
/// is what stays of one whose content burned, and nothing here carries it out ([`refused`]).
pub(crate) fn record_refused(
    ctx: &crate::endpoint::Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    requester: PrincipalId,
    deadline: Timestamp,
    history_only: bool,
    parent_constraints: &[u8],
) -> Result<()> {
    let statement = &header.statement;
    if load(ctx.tx, statement.space, statement.request_id)?.is_some() {
        return Err(Outcome::CasConflict.into());
    }
    let record = RequestRecord {
        space: statement.space,
        header: header.clone(),
        annotation: annotation.clone(),
        requester,
        op: String::new(),
        deadline,
        claim: None,
        result: None,
        history_only,
    };
    crate::request_lifecycle::submit(ctx.tx, &record)?;
    store(ctx.tx, &record)?;
    crate::safety::record_request(ctx, &record, parent_constraints)
}

/// Whether this member refused `held` when it came. It keeps no content of it then.
pub(crate) fn refused(tx: &Tx<'_>, held: &RequestRecord) -> Result<bool> {
    let message = held.message();
    Ok(crate::receive::message(tx, message.space, message.seq)?
        .is_some_and(|held| matches!(held.status, crate::receive::MessageStatus::Denied(_))))
}
/// `not-visible` for a request that [`refused`] names.
fn require_readable(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    if let Some(held) = load(tx, space, request)?
        && refused(tx, &held)?
    {
        return Err(Outcome::NotVisible.into());
    }
    Ok(())
}

/// A sequenced claim-related state change on a request (`claim`, `renew`, `decline`): the
/// broker fenced it, so the sequence order decides which claim is current.
pub(crate) fn apply_claim(
    ctx: &Ctx<'_>,
    header: &PublicHeader,
    principal: PrincipalId,
    at: Timestamp,
) -> Result<()> {
    let tx = ctx.tx;
    let Some(change) = header.claimed_state_change else {
        return Ok(());
    };
    let Some(mut held) = load(tx, header.space, header.subject_request())? else {
        return Ok(());
    };
    let expires = || {
        at.checked_add(change.lease().ok_or(Outcome::Malformed)?)
            .filter(|expiry| *expiry > at)
            .ok_or(Outcome::Malformed)
    };
    match change {
        StateChange::Claim | StateChange::ClaimFor(_) => {
            if header.claim_generation > held.last_generation(tx)? {
                held.claim = Some(ClaimRecord {
                    device: header.sender_device,
                    principal,
                    generation: header.claim_generation,
                    at,
                    expires_at: Some(expires()?),
                });
                crate::delegate::claimed(tx, header)?;
                crate::quorum::observe(
                    ctx,
                    header.space,
                    crate::QuorumTarget::Request(header.subject_request()),
                    principal,
                )?;
                if let Some(parent) = held
                    .annotation
                    .statement
                    .local_parent(&held.header.statement)
                {
                    crate::quorum::observe(
                        ctx,
                        header.space,
                        crate::QuorumTarget::Children(parent),
                        principal,
                    )?;
                }
            }
        }
        StateChange::Renew | StateChange::RenewFor(_) => {
            if let Some(claim) = held.claim.as_mut()
                && claim.held_by(principal, header.sender_device)
                && claim.generation == header.claim_generation
            {
                claim.expires_at = Some(claim.expires().max(expires()?));
                claim.at = at;
            }
        }
        StateChange::Decline => {
            if held.claim.is_some_and(|claim| {
                claim.held_by(principal, header.sender_device)
                    && claim.generation == header.claim_generation
            }) {
                tx.put(
                    "released-generation",
                    &key(header.space, header.subject_request()),
                    &header.claim_generation,
                )?;
                held.claim = None;
            }
        }
        _ => return Ok(()),
    }
    // Keep the existing request encoding. The deadline is written atomically with the claim.
    let key = key(header.space, header.subject_request());
    if let Some(deadline) = held.claim.and_then(|claim| claim.expires_at) {
        tx.put("claim-deadline", &key, &deadline)?;
    } else {
        tx.delete("claim-deadline", &key)?;
    }
    store(tx, &held)
}

/// The last eligible holder declined (§6.6). This header can arrive after the broker
/// erased the progress body, so release the fence here even on header-only catch-up.
pub(crate) fn exhausted(ctx: &Ctx<'_>, header: &PublicHeader, at: Timestamp) -> Result<()> {
    let (space, request) = (header.space, header.subject_request());
    let Some(mut held) = load(ctx.tx, space, request)? else {
        return Ok(());
    };
    let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
    if lifecycle.state() != RequestState::Submitted {
        return Ok(());
    }
    lifecycle.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Cancelled,
            at: at.max(lifecycle.observed_at()),
        },
        Ok(()),
    )?;
    lifecycle.record_outcome(Outcome::NoWillingExecutor)?;
    crate::request_lifecycle::store(ctx, space, &lifecycle)?;
    let key = key(space, request);
    ctx.tx
        .put("released-generation", &key, &header.claim_generation)?;
    ctx.tx.delete("claim-deadline", &key)?;
    held.claim = None;
    store(ctx.tx, &held)
}

/// Step 4 for a result (§6.7, §10.4): it names its request through `parent_request`, closes it
/// with the `complete` transition at the current claim generation, and comes from the claim's
/// device; the request must still be open (or closed by this very result, when it is checked
/// again from the held copy). Anything else is refused: a result never closes a request in
/// another space, without a claim, from a stale holder, or twice. A failure to read the held
/// request is an error of this endpoint's own storage, returned as such: it is no verdict about
/// the result.
pub(crate) fn check_result(
    tx: &Tx<'_>,
    header: &PublicHeader,
    payload: &ResultPayload,
    message: MessageRef,
    sender: PrincipalId,
) -> Result<()> {
    if header.parent_request != Some(payload.request)
        || header.claimed_state_change != Some(StateChange::Complete)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let held = load(tx, header.space, payload.request)?.ok_or(Outcome::PolicyDenied)?;
    crate::safety::boundary_for_result(tx, header.space, payload.request)?;
    let claim = held.claim.ok_or(Outcome::Fenced)?;
    if !claim.held_by(sender, header.sender_device) || claim.generation != header.claim_generation {
        return Err(Outcome::Fenced.into());
    }
    match &held.result {
        None => Ok(()),
        Some((_, by)) if *by == message => Ok(()),
        Some(_) => Err(Outcome::PolicyDenied.into()),
    }
}

/// What `outcome`, by which somebody refused or ended `held`, says to whoever asked. `epoch-stale` tells
/// them to ask again. Asked again, an effect outside would be another one with another key, and whoever
/// refused it cannot say what others did, so of such a request it says only that nothing is known
/// (§10.3). A refusal is the word of one recipient, which need not know that: this device does.
pub(crate) fn became(held: &RequestRecord, outcome: Outcome) -> Outcome {
    // The registry can differ between readers. Even a reader who declined the
    // body has the sequenced class, which governs the shared result (§6.5).
    if outcome == Outcome::EpochStale
        && matches!(
            held.header.statement.effect_class,
            Some(rtk_types::EffectClass::E2 | rtk_types::EffectClass::E3)
        )
    {
        return Outcome::OutcomeUnknown { reason: None };
    }
    outcome
}
/// The status of `result`, which came in `space`, as whoever reads it here is told.
pub(crate) fn told(ctx: &Ctx<'_>, space: SpaceId, result: &ResultPayload) -> Result<ResultStatus> {
    let status = result.status.clone();
    Ok(match load(ctx.tx, space, result.request)? {
        Some(held) => ended(&held, status),
        None => status,
    })
}
/// The same of a result.
fn ended(held: &RequestRecord, status: ResultStatus) -> ResultStatus {
    match status {
        ResultStatus::Failed(outcome) => ResultStatus::Failed(became(held, outcome)),
        ResultStatus::Completed => status,
    }
}

/// Close a request by a result that passed [`check_result`], along `rtk-delivery`'s request
/// machine (submitted → operationally closed).
pub(crate) fn close(
    ctx: &Ctx<'_>,
    header: &PublicHeader,
    payload: &ResultPayload,
    (message, sender): (MessageRef, PrincipalId),
    at: Timestamp,
) -> Result<()> {
    let tx = ctx.tx;
    check_result(tx, header, payload, message, sender)?;
    let mut held = require(tx, header.space, payload.request)?;
    if held.result.is_some() {
        return Ok(());
    }
    let lifecycle_key = key(held.space, held.request_id());
    let mut lifecycle = crate::request_lifecycle::ensure(tx, &held)?;
    let submitted_at = held.annotation.statement.delivered_at;
    // The fenced claim check above is the authority for this sequenced lifecycle write.
    let state = lifecycle.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Completed,
            at: at.max(submitted_at),
        },
        Ok(()),
    )?;
    if state != RequestState::OperationallyClosed {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let status = ended(&held, payload.status.clone());
    lifecycle.record_outcome(match &status {
        ResultStatus::Completed => Outcome::DurablyQueued,
        ResultStatus::Failed(outcome) => outcome.clone(),
    })?;
    tx.put("request-lifecycle", &lifecycle_key, &lifecycle)?;
    crate::request_close::changed(tx, held.space, held.request_id())?;
    crate::effect::replay::changed(tx, held.space, held.request_id());
    held.result = Some((status, message));
    store(tx, &held)
}
