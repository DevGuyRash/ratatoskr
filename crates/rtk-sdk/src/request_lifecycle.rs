//! Durable, sequenced request acceptance and disputes (PRD §6.5, §10.1 and §14.2).
//! The sealed control is authenticated by the sender chain; acceptance additionally retains its domain-separated signature. Replays apply once with the message transaction.
use std::collections::BTreeSet;

use rtk_delivery::{AcceptanceEvidence, AcceptanceStatement, LifecycleEvent, RequestLifecycle};
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::{self, Compose, OutboxId};
use crate::Result;

pub(crate) const CONTROL: &str = "rtk-sdk.request-lifecycle";
const LIFECYCLE: &str = "request-lifecycle";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Change {
    Accept(Signed<AcceptanceStatement>),
    Dispute { request: RequestId, reason: String },
    Resolve { request: RequestId, reason: String },
}
impl Change {
    fn request(&self) -> RequestId {
        match self {
            Self::Accept(a) => a.statement.request,
            Self::Dispute { request, .. } | Self::Resolve { request, .. } => *request,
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
    let at = held.annotation.statement.delivered_at;
    let mut lifecycle = RequestLifecycle::submit(
        held.request_id(),
        Generation(1),
        at,
        held.deadline
            .max(at.saturating_add(rtk_types::DurationMs::from_millis(1))),
    )?;
    if let Some((status, result)) = &held.result {
        let closed_at = crate::receive::message(tx, result.space, result.seq)?
            .filter(|message| message.reference() == *result)
            .ok_or(Outcome::PolicyInputStale)?
            .annotation
            .statement
            .delivered_at;
        lifecycle.apply(
            LifecycleEvent::OperationalClose {
                reason: rtk_delivery::CloseReason::Completed,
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
    ctx.tx.put(
        LIFECYCLE,
        &crate::request::key(space, lifecycle.id()),
        lifecycle,
    )
}
pub(crate) fn submit(
    tx: &crate::store::Tx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<()> {
    let at = held.annotation.statement.delivered_at;
    let lifecycle = RequestLifecycle::submit(
        held.request_id(),
        Generation(1),
        at,
        held.deadline
            .max(at.saturating_add(rtk_types::DurationMs::from_millis(1))),
    )?;
    tx.put(
        LIFECYCLE,
        &crate::request::key(held.space, held.request_id()),
        &lifecycle,
    )
}

fn apply(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    change: Change,
    at: Timestamp,
) -> Result<()> {
    let held = crate::request::require(ctx.tx, space, change.request())?;
    if held.history_only {
        return Err(Outcome::PolicyDenied.into());
    }
    let policy = crate::space::load(ctx.tx, space)?;
    let admin = policy.policy.holds(sender, "space:admin");
    let authorized = sender == held.requester || admin;
    if !authorized {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut lifecycle = load(ctx, &held)?;
    match change {
        Change::Accept(statement) => {
            let key = crate::facts::device_key(ctx.tx, ctx.now, sender, device)?;
            lifecycle.accept(statement, &key, sender, &BTreeSet::from([sender]), at)?;
        }
        Change::Dispute { reason, .. } | Change::Resolve { reason, .. }
            if reason.trim().is_empty() || reason.len() > 4096 =>
        {
            return Err(Outcome::Malformed.into());
        }
        Change::Dispute { .. } => {
            lifecycle.apply(LifecycleEvent::Dispute { at }, Ok(()))?;
        }
        Change::Resolve { .. } => {
            lifecycle.apply(LifecycleEvent::ResolveDispute { at }, Ok(()))?;
        }
    }
    store(ctx, space, &lifecycle)
}

pub(crate) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
    at: Timestamp,
) -> Result<()> {
    apply(
        ctx,
        space,
        sender,
        device,
        rtk_codec::from_slice(bytes)?,
        at,
    )
}

impl Endpoint {
    /// Accept only a completed request, with signed evidence, as requester or space authority (§6.5).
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
                ctx.inner.keys.signing(),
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
        self.run_changed(move |ctx| {
            queue(
                ctx,
                space,
                if resolve {
                    Change::Resolve { request, reason }
                } else {
                    Change::Dispute { request, reason }
                },
            )
        })
        .await
    }
}
fn queue(ctx: &mut Ctx<'_>, space: SpaceId, change: Change) -> Result<OutboxId> {
    // Validate against the same machine without changing the projection until sequencing.
    let held = crate::request::require(ctx.tx, space, change.request())?;
    let principal = ctx.principal()?;
    let policy = crate::space::load(ctx.tx, space)?;
    if held.history_only
        || (held.requester != principal && !policy.policy.holds(principal, "space:admin"))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut lifecycle = load(ctx, &held)?;
    match &change {
        Change::Accept(a) => lifecycle.accept(
            a.clone(),
            &ctx.inner.keys.signing().verifying_key(),
            principal,
            &BTreeSet::from([principal]),
            ctx.now,
        )?,
        Change::Dispute { reason, .. } | Change::Resolve { reason, .. }
            if reason.trim().is_empty() || reason.len() > 4096 =>
        {
            return Err(Outcome::Malformed.into());
        }
        Change::Dispute { .. } => {
            lifecycle.apply(LifecycleEvent::Dispute { at: ctx.now }, Ok(()))?;
        }
        Change::Resolve { .. } => {
            lifecycle.apply(LifecycleEvent::ResolveDispute { at: ctx.now }, Ok(()))?;
        }
    }
    outbox::queue(
        ctx,
        Compose::new(
            space,
            held.header.statement.thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(&change)?,
            }),
        ),
    )
}
