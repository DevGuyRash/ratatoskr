//! Durable, sequenced request acceptance and disputes (PRD §6.5, §10.1 and §14.2).
//! The sealed control is authenticated by the sender chain; acceptance additionally retains its domain-separated signature. Replays apply once with the message transaction.
use std::collections::BTreeSet;

use rtk_delivery::{
    AcceptanceEvidence, AcceptanceStatement, CloseReason, LifecycleEvent, RequestLifecycle,
};
use rtk_proto::{ControlPayload, Payload, PublicHeader, Signed, StateChange};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::{self, Compose, OutboxId};

pub(crate) const CONTROL: &str = "rtk-sdk.request-lifecycle";
const LIFECYCLE: &str = "request-lifecycle";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Change {
    Accept(Signed<AcceptanceStatement>),
    AcceptWithTerms(Signed<AcceptanceStatement>, Vec<crate::acceptance::Terms>),
    DisputeEvidence {
        request: RequestId,
        reason: String,
        evidence: Vec<AcceptanceEvidence>,
        resolve: bool,
    },
    Redrive {
        request: RequestId,
        generation: Generation,
    },
    DeadLetter {
        request: RequestId,
        generation: Generation,
        reason: Outcome,
    },
}

fn cites_locator(evidence: &[AcceptanceEvidence]) -> bool {
    evidence
        .iter()
        .any(|item| matches!(item, AcceptanceEvidence::Locator(_)))
}

// Both wire forms carry evidence inside the control, outside SealedBody::refs.
// Check again when an offline draft is released (§23.4).
pub(crate) fn control_cites_locator(name: &str, body: &[u8]) -> bool {
    // Malformed controls cannot supply evidence and retain their usual validation outcome.
    match name {
        CONTROL => rtk_codec::from_slice::<Change>(body).is_ok_and(|change| change.cites_locator()),
        crate::acceptance::CONTROL => rtk_codec::from_slice::<Signed<AcceptanceStatement>>(body)
            .is_ok_and(|signed| cites_locator(&signed.statement.evidence)),
        _ => false,
    }
}

impl Change {
    fn cites_locator(&self) -> bool {
        match self {
            Self::Accept(a) | Self::AcceptWithTerms(a, _) => cites_locator(&a.statement.evidence),
            Self::DisputeEvidence { evidence, .. } => cites_locator(evidence),
            Self::Redrive { .. } | Self::DeadLetter { .. } => false,
        }
    }

    fn request(&self) -> RequestId {
        match self {
            Self::Accept(a) | Self::AcceptWithTerms(a, _) => a.statement.request,
            Self::DisputeEvidence { request, .. }
            | Self::DeadLetter { request, .. }
            | Self::Redrive { request, .. } => *request,
        }
    }
}

pub(crate) fn load(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<RequestLifecycle> {
    ensure(ctx.tx, held)
}

/// Backfill requests held across an upgrade from their sequenced request/result (§6.5, §19).
pub(crate) fn ensure(
    tx: &crate::store::Tx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<RequestLifecycle> {
    let key = crate::request::key(held.space, held.request_id());
    if let Some(lifecycle) = tx.get(LIFECYCLE, &key)? {
        return Ok(lifecycle);
    }
    let mut lifecycle = submitted(held)?;
    if let Some((status, result)) = &held.result {
        let closed_at = crate::receive::message(tx, result.space, result.seq)?
            .filter(|message| message.reference() == *result)
            .ok_or(Outcome::PolicyInputStale)?
            .annotation
            .statement
            .delivered_at;
        lifecycle.apply(
            LifecycleEvent::OperationalClose {
                reason: CloseReason::Completed,
                at: closed_at,
            },
            Ok(()),
        )?;
        lifecycle.record_outcome(match status {
            rtk_proto::ResultStatus::Completed => Outcome::DurablyQueued,
            rtk_proto::ResultStatus::Failed(outcome) => outcome.clone(),
        })?;
    }
    tx.put(LIFECYCLE, &key, &lifecycle)?;
    Ok(lifecycle)
}

pub(crate) fn store(ctx: &Ctx<'_>, space: SpaceId, lifecycle: &RequestLifecycle) -> Result<()> {
    crate::request_close::changed(ctx.tx, space, lifecycle.id())?;
    ctx.tx.put(
        LIFECYCLE,
        &crate::request::key(space, lifecycle.id()),
        lifecycle,
    )
}
// A request can first reach the sequencer after its deadline (§5.1).
// The machine needs a positive interval, but the requester must see the
// timeout immediately, even at the exact sequencing timestamp.
fn submitted(held: &crate::request::RequestRecord) -> Result<RequestLifecycle> {
    let at = held.annotation.statement.delivered_at;
    let mut lifecycle = RequestLifecycle::submit(
        held.request_id(),
        Generation(1),
        at,
        held.deadline
            .max(at.saturating_add(rtk_types::DurationMs::from_millis(1))),
    )?
    .closing_within(held.header.statement.closing_windows());
    if held.deadline <= at {
        lifecycle.record_outcome(Outcome::TimedOut)?;
    }
    Ok(lifecycle)
}

pub(crate) fn submit(
    tx: &crate::store::Tx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<()> {
    let lifecycle = submitted(held)?;
    tx.put(
        LIFECYCLE,
        &crate::request::key(held.space, held.request_id()),
        &lifecycle,
    )
}

pub(crate) fn authorize(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
    sender: PrincipalId,
    device: DeviceId,
    change: &Change,
    at: Timestamp,
) -> Result<()> {
    if held.history_only {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Change::DeadLetter { generation, .. } | Change::Redrive { generation, .. } = change {
        if held.claim.is_none_or(|claim| {
            claim.principal != sender
                || claim.device != device
                || claim.generation != *generation
                || claim.expires() <= at
        }) {
            return Err(Outcome::Fenced.into());
        }
    } else if !may_judge(ctx, held, sender)? {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

pub(crate) fn dispute_resolvers(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<BTreeSet<PrincipalId>> {
    if !crate::request_close::open_dispute(ctx.tx, held.space, held.request_id())? {
        return Ok(BTreeSet::new());
    }
    let mut resolvers = BTreeSet::from([held.requester]);
    resolvers.extend(appointed(ctx, held)?);
    Ok(resolvers)
}

fn appointed(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<Option<PrincipalId>> {
    ctx.tx.get(
        "request-acceptance-authority",
        &crate::request::key(held.space, held.request_id()),
    )
}

/// Whether `principal` is the requester or the acceptance authority that the request names (§6.5).
fn may_judge(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
    principal: PrincipalId,
) -> Result<bool> {
    Ok(held.requester == principal || appointed(ctx, held)? == Some(principal))
}

// A verified resolution can settle a header-only dispute even when the
// appointment was erased before the reader saw the objection.
fn dispute_event(
    ctx: &Ctx<'_>,
    space: SpaceId,
    lifecycle: &mut RequestLifecycle,
    resolve: bool,
    at: Timestamp,
) -> Result<LifecycleEvent> {
    if !resolve {
        return Ok(LifecycleEvent::Dispute { at });
    }
    if lifecycle.state() != rtk_delivery::RequestState::Disputed
        && crate::request_close::open_dispute(ctx.tx, space, lifecycle.id())?
    {
        // The local window may have elapsed while the timeline still
        // holds evidence. Only the signed resolution is outstanding.
        lifecycle.tick(at)?;
        if lifecycle.terminal() {
            return Ok(LifecycleEvent::Tick { now: at });
        }
        lifecycle.apply(LifecycleEvent::Dispute { at }, Ok(()))?;
    }
    Ok(LifecycleEvent::ResolveDispute { at })
}

pub(crate) fn receive(
    ctx: &Ctx<'_>,
    header: &PublicHeader,
    sender: PrincipalId,
    bytes: &[u8],
    at: Timestamp,
) -> Result<()> {
    let change: Change = rtk_codec::from_slice(bytes)?;
    let (space, device) = (header.space, header.sender_device);
    let held = crate::request::require(ctx.tx, space, change.request())?;
    if held.history_only {
        return Err(Outcome::PolicyDenied.into());
    }
    if !(matches!(change, Change::DisputeEvidence { resolve: true, .. })
        && change.request() == header.subject_request()
        && crate::request_close::proves_resolution(ctx.tx, header, sender, at)?)
    {
        authorize(ctx, &held, sender, device, &change, at)?;
    }
    let mut lifecycle = load(ctx, &held)?;
    match change {
        Change::Redrive { .. } => {
            if lifecycle.state() != rtk_delivery::RequestState::Submitted {
                lifecycle.redrive(at)?;
            }
            ctx.tx.delete(
                "handling-redrive-pending",
                &crate::store::seq_key(held.message().space, held.message().seq),
            )?;
        }
        Change::Accept(statement) => {
            return crate::acceptance::record(ctx, space, sender, device, statement, at, &[]);
        }
        Change::AcceptWithTerms(statement, terms) => {
            return crate::acceptance::record(ctx, space, sender, device, statement, at, &terms);
        }
        Change::DeadLetter { reason, .. } => {
            lifecycle.apply(
                LifecycleEvent::OperationalClose {
                    reason: CloseReason::DeadLettered,
                    at,
                },
                Ok(()),
            )?;
            lifecycle.record_outcome(reason)?;
        }
        Change::DisputeEvidence {
            reason,
            evidence,
            resolve,
            ..
        } => {
            if reason.trim().is_empty() || reason.len() > 4096 || evidence.len() > 1024 {
                return Err(Outcome::Malformed.into());
            }
            let event = dispute_event(ctx, space, &mut lifecycle, resolve, at)?;
            lifecycle.apply(event, Ok(()))?;
            ctx.tx.put(
                if resolve {
                    "request-resolution-evidence"
                } else {
                    "request-dispute-evidence"
                },
                &crate::request::key(space, held.request_id()),
                &(sender, reason, evidence, at),
            )?;
        }
    }
    store(ctx, space, &lifecycle)
}

/// Apply an authenticated header transition even without the sealed statement. A
/// statement burns with the closure it brings (§8.4), so it can be gone before a member read it,
/// and a member that never learned of the closure would keep what the closure deletes.
///
/// `crate::request_close` has checked that the signer may make the change as far as headers tell.
/// An acceptance needs the statement in its body. Without it the request lapses, which keeps
/// evidence longer and never shorter.
pub(crate) fn follow(
    ctx: &Ctx<'_>,
    header: &PublicHeader,
    request: RequestId,
    change: StateChange,
    sender: PrincipalId,
    at: Timestamp,
) -> Result<()> {
    let Some(held) = crate::request::load(ctx.tx, header.space, request)? else {
        return Ok(());
    };
    if held.history_only
        || (change == StateChange::Cancel
            && held.claim.is_none_or(|claim| claim.expires() <= at)
            && !crate::effect::unresolved_attempts(ctx, header.space, request)?.is_empty())
    {
        return Ok(());
    }
    let mut lifecycle = load(ctx, &held)?;
    let at = at.max(lifecycle.observed_at());
    let close = |reason| LifecycleEvent::OperationalClose { reason, at };
    let event = match change {
        StateChange::Complete => close(CloseReason::Completed),
        StateChange::DeadLetter => close(CloseReason::DeadLettered),
        // A claimed request closes only once its holder stopped (§14.4).
        StateChange::Cancel
            if held.claim.is_none_or(|claim| {
                claim.expires() <= at
                    || (request == header.subject_request()
                        && claim.device == header.sender_device
                        && header.claim_generation == claim.generation)
            }) =>
        {
            close(CloseReason::Cancelled)
        }
        // Standing governs acceptance. The timeline separately holds evidence.
        StateChange::Dispute if may_judge(ctx, &held, sender)? => LifecycleEvent::Dispute { at },
        // take_in verified the requester or the current appointment opening
        // against this space, request and signer, even if the appointment burned.
        StateChange::ResolveDispute | StateChange::AppointedResolve(_) => {
            if lifecycle.state() == rtk_delivery::RequestState::Submitted {
                return Ok(());
            }
            dispute_event(ctx, header.space, &mut lifecycle, true, at)?
        }
        _ => return Ok(()),
    };
    // A change that does not follow from the request's state changes nothing, as with a body.
    if lifecycle.apply(event, Ok(())).is_err() {
        return Ok(());
    }
    store(ctx, header.space, &lifecycle)
}

impl Endpoint {
    /// Accept only a completed request, with signed evidence, as requester or named authority (§6.5).
    pub async fn accept_request(
        &self,
        space: SpaceId,
        request: RequestId,
        evidence: Vec<AcceptanceEvidence>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            let generation = load(ctx, &held)?.generation();
            let change = Change::Accept(Signed::sign(
                AcceptanceStatement {
                    request,
                    generation,
                    authority: ctx.principal()?,
                    evidence,
                    at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?);
            queue(ctx, space, change)
        })
        .await
    }
    /// Raise or resolve a dispute; neither transition asserts that the work was correct (§6.5).
    pub async fn dispute_request(
        &self,
        space: SpaceId,
        request: RequestId,
        reason: String,
        resolve: bool,
    ) -> Result<OutboxId> {
        self.dispute_request_with_evidence(space, request, reason, Vec::new(), resolve)
            .await
    }
    /// Retain dispute and resolution evidence with the authenticated sequenced statement (§6.5).
    pub async fn dispute_request_with_evidence(
        &self,
        space: SpaceId,
        request: RequestId,
        reason: String,
        evidence: Vec<AcceptanceEvidence>,
        resolve: bool,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            queue(
                ctx,
                space,
                Change::DisputeEvidence {
                    request,
                    reason,
                    evidence,
                    resolve,
                },
            )
        })
        .await
    }
    pub async fn request_dispute_evidence(
        &self,
        space: SpaceId,
        request: RequestId,
        resolve: bool,
    ) -> Result<Vec<AcceptanceEvidence>> {
        self.run(move |ctx| {
            let row: Option<(PrincipalId, String, Vec<AcceptanceEvidence>, Timestamp)> =
                ctx.tx.get(
                    if resolve {
                        "request-resolution-evidence"
                    } else {
                        "request-dispute-evidence"
                    },
                    &crate::request::key(space, request),
                )?;
            Ok(row.map(|(_, _, evidence, _)| evidence).unwrap_or_default())
        })
        .await
    }
}
pub(crate) fn queue(ctx: &mut Ctx<'_>, space: SpaceId, change: Change) -> Result<OutboxId> {
    // Validate against the same machine without changing the projection until sequencing.
    let held = crate::request::require(ctx.tx, space, change.request())?;
    let principal = ctx.principal()?;
    authorize(ctx, &held, principal, ctx.inner.device, &change, ctx.now)?;
    if change.cites_locator() {
        crate::withdrawal::require_named(ctx.tx, "locator")?;
    }
    let mut lifecycle = load(ctx, &held)?;
    let preview_at = ctx.now.max(lifecycle.observed_at());
    let mut terms = Vec::new();
    match &change {
        Change::Redrive { .. } => {
            if lifecycle.state() != rtk_delivery::RequestState::Submitted {
                lifecycle.redrive(preview_at)?;
            }
        }
        Change::Accept(a) | Change::AcceptWithTerms(a, _) => {
            terms =
                crate::acceptance::check_evidence(ctx, &held, &a.statement.evidence, preview_at)?;
            lifecycle.accept(
                a.clone(),
                &ctx.inner.keys().signing().verifying_key(),
                principal,
                &BTreeSet::from([principal]),
                preview_at,
            )?;
        }
        Change::DeadLetter { reason, .. } => {
            lifecycle.apply(
                LifecycleEvent::OperationalClose {
                    reason: CloseReason::DeadLettered,
                    at: preview_at,
                },
                Ok(()),
            )?;
            lifecycle.record_outcome(reason.clone())?;
        }
        Change::DisputeEvidence {
            reason,
            evidence,
            resolve,
            ..
        } => {
            if reason.trim().is_empty() || reason.len() > 4096 || evidence.len() > 1024 {
                return Err(Outcome::Malformed.into());
            }
            let event = dispute_event(ctx, space, &mut lifecycle, *resolve, preview_at)?;
            lifecycle.apply(event, Ok(()))?;
        }
    }
    let change = match change {
        Change::Accept(signed) if !terms.is_empty() => Change::AcceptWithTerms(signed, terms),
        other => other,
    };
    let mut compose = Compose::new(
        space,
        held.header.statement.thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&change)?,
        }),
    );
    compose.audience = held.audience();
    // The header states the change, so that the sequencer burns what the request's closure
    // burns (§8.4).
    let stated = match &change {
        Change::Accept(_) | Change::AcceptWithTerms(_, _) => {
            Some((StateChange::Accept, Generation(0)))
        }
        Change::DisputeEvidence { resolve: false, .. } => {
            Some((StateChange::Dispute, Generation(0)))
        }
        Change::DisputeEvidence { resolve: true, .. } => {
            Some((StateChange::ResolveDispute, Generation(0)))
        }
        Change::DeadLetter { generation, .. } => Some((StateChange::DeadLetter, *generation)),
        Change::Redrive { .. } => None,
    };
    if let Some((mut state, generation)) = stated {
        if principal != held.requester
            && matches!(state, StateChange::Accept | StateChange::ResolveDispute)
        {
            let opening = ctx
                .tx
                .get(
                    crate::coordination::OPENING,
                    &crate::request::key(space, held.request_id()),
                )?
                .ok_or(Outcome::DependencyMissing)?;
            state = if state == StateChange::Accept {
                StateChange::AppointedAccept(opening)
            } else {
                StateChange::AppointedResolve(opening)
            };
        }
        compose.state_change = Some((state, generation));
        compose.request = Some(outbox::RequestHeader {
            request_id: held.request_id(),
            parent: None,
            op_class: rtk_types::OpClass::Control,
            effect_class: None,
            capability: None,
            effect_key: None,
        });
    }
    outbox::queue(ctx, compose)
}
