//! Persistent cancellation trees, cooperative interrupt reports and inherited constraints (PRD §14.4–14.9).
//! Each transition is a sender-authenticated sealed control in the ordinary space order. A cancellation immediately closes the execution gate; operational closure waits for stopped/cleanup reports.
use crate::endpoint::{Ctx, Endpoint};
use crate::{Compose, OutboxId, Result, SdkError};
use rtk_delivery::{CancellationTree, CooperativeInterrupt, SafetyCommand as Command, SafetyView};
use rtk_policy::InheritedConstraints;
use rtk_proto::{ControlPayload, Payload};
use rtk_types::{
    DeviceId, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId, SpaceId,
    Timestamp,
};

pub(crate) const CONTROL: &str = "rtk-sdk.safety";
const TREE: &str = "cancellation-tree";
const CONSTRAINTS: &str = "request-constraints";
const INTERRUPT: &str = "cooperative-interrupt";
fn tree(ctx: &Ctx<'_>, space: SpaceId) -> Result<CancellationTree> {
    Ok(ctx.tx.get(TREE, space.as_bytes())?.unwrap_or_default())
}

pub(crate) fn record_request(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<()> {
    if held.history_only {
        return Ok(());
    }
    let key = crate::request::key(held.space, held.request_id());
    if ctx.tx.exists(CONSTRAINTS, &key)? {
        return Ok(());
    }
    let mut tree = tree(ctx, held.space)?;
    tree.add(held.request_id(), held.header.statement.parent_request)?;
    ctx.tx.put(TREE, held.space.as_bytes(), &tree)?;
    let record = crate::space::load(ctx.tx, held.space)?;
    let own = record
        .policy
        .authority
        .get(&held.requester)
        .map(|s| s.statement.rules.inherited.clone())
        .unwrap_or_default();
    let parent = match held.header.statement.parent_request {
        Some(parent) => constraints(ctx, held.space, parent)?,
        None => InheritedConstraints::default(),
    };
    let mut effective = parent.attenuate(own.as_set().iter().cloned());
    if let Some(certificate) = crate::receive::message(ctx.tx, held.space, held.message().seq)?
        .and_then(|m| m.sender_certificate)
    {
        let args = crate::request::args(ctx.tx, held.space, held.request_id())?
            .ok_or(SdkError::Outcome(Outcome::TargetBurned))?;
        crate::receive::authority(
            ctx,
            &record,
            &held.header.statement,
            &certificate,
            &held.op,
            &args,
            rtk_policy::Boundary::Dispatch,
        )
        .map_err(SdkError::Outcome)?;
    }
    if let Some(verified) = ctx
        .tx
        .get::<InheritedConstraints>("validated-request-constraints", &key)?
    {
        effective = effective.attenuate(verified.as_set().iter().cloned());
    }
    ctx.tx.put(CONSTRAINTS, &key, &effective)
}
/// Walk authenticated request parents at every boundary so a later restriction also applies to existing descendants (§14.9).
pub(crate) fn constraints(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<InheritedConstraints> {
    let mut result = InheritedConstraints::default();
    let mut current = Some(request);
    for _ in 0..=crate::receive::MAX_HOPS {
        let Some(id) = current else {
            return Ok(result);
        };
        if let Some(held) = crate::request::load(ctx.tx, space, id)? {
            let own: InheritedConstraints = ctx
                .tx
                .get(CONSTRAINTS, &crate::request::key(space, id))?
                .unwrap_or_default();
            result = result.attenuate(own.as_set().iter().cloned());
            current = held.header.statement.parent_request;
        } else {
            return Err(Outcome::DependencyMissing.into());
        }
    }
    Err(Outcome::PolicyDenied.into())
}
pub(crate) fn boundary(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    let tree = tree(ctx, space)?;
    if crate::request::load(ctx.tx, space, request)?.is_some() {
        tree.check_boundary(request)?;
    }
    Ok(())
}
pub(crate) fn boundary_for_result(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<()> {
    let tree: CancellationTree = tx.get(TREE, space.as_bytes())?.unwrap_or_default();
    tree.check_boundary(request)?;
    Ok(())
}
fn requester(ctx: &Ctx<'_>, space: SpaceId, request: RequestId, sender: PrincipalId) -> Result<()> {
    let held = crate::request::require(ctx.tx, space, request)?;
    if held.requester != sender
        && !crate::space::load(ctx.tx, space)?
            .policy
            .holds(sender, "space:admin")
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}
fn holder(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    device: DeviceId,
    generation: Generation,
    at: Timestamp,
) -> Result<()> {
    let held = crate::request::require(ctx.tx, space, request)?;
    if held.claim.is_none_or(|claim| {
        claim.device != device
            || claim.generation != generation
            || claim.at.saturating_add(crate::CLAIM_LEASE) <= at
    }) {
        return Err(Outcome::Fenced.into());
    }
    Ok(())
}
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    command: Command,
    at: Timestamp,
) -> Result<()> {
    let mut tree = tree(ctx, space)?;
    match command {
        Command::Cancel {
            request,
            cleanup,
            reason,
        } => {
            requester(ctx, space, request, sender)?;
            if reason.trim().is_empty()
                || reason.len() > 4096
                || cleanup.len() > 1024
                || cleanup
                    .iter()
                    .any(|s| s.deadline <= at || s.completed_at.is_some())
            {
                return Err(Outcome::Malformed.into());
            }
            if tree.cancellation(request).is_some() {
                return Ok(());
            }
            let affected = tree.cancel(request, Ok(()))?;
            for step in cleanup {
                tree.add_cleanup(request, step)?;
            }
            for affected in affected {
                let held = crate::request::require(ctx.tx, space, affected)?;
                let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
                if held.claim.is_none() && held.result.is_none() {
                    let cancellation = tree
                        .cancellation_mut(affected)
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    cancellation.acknowledge()?;
                    cancellation.stop()?;
                    // No running executor implies no provider work to assert undone; explicit cleanup still needs reports.
                    if cancellation.cleanup(at).is_ok() {
                        lifecycle.apply(
                            rtk_delivery::LifecycleEvent::OperationalClose {
                                reason: rtk_delivery::CloseReason::Cancelled,
                                at,
                            },
                            Ok(()),
                        )?;
                        crate::request_lifecycle::store(ctx, space, &lifecycle)?;
                    }
                }
            }
        }
        Command::AcknowledgeCancellation {
            request,
            generation,
        } => {
            holder(ctx, space, request, device, generation, at)?;
            tree.cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .acknowledge()?;
        }
        Command::Stopped {
            request,
            generation,
        } => {
            holder(ctx, space, request, device, generation, at)?;
            tree.cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .stop()?;
            let held = crate::request::require(ctx.tx, space, request)?;
            let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
            if lifecycle.state() == rtk_delivery::RequestState::Submitted {
                lifecycle.apply(
                    rtk_delivery::LifecycleEvent::OperationalClose {
                        reason: rtk_delivery::CloseReason::Cancelled,
                        at,
                    },
                    Ok(()),
                )?;
                crate::request_lifecycle::store(ctx, space, &lifecycle)?;
            }
        }
        Command::Cleanup {
            request,
            step,
            generation,
        } => {
            holder(ctx, space, request, device, generation, at)?;
            let completion = tree
                .cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .complete_cleanup(step, at);
            ctx.tx.put(TREE, space.as_bytes(), &tree)?;
            // A late report is retained as evidence; the final cleanup operation returns timed-out.
            if let Err(error) = completion
                && error.outcome() != Outcome::TimedOut
            {
                return Err(error.into());
            }
        }
        Command::CleanedUp {
            request,
            generation,
        } => {
            holder(ctx, space, request, device, generation, at)?;
            tree.cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .cleanup(at)?;
        }
        Command::AcknowledgeInterrupt { interrupt }
        | Command::SafePoint { interrupt }
        | Command::CouldNotInterrupt { interrupt } => {
            if interrupt.space != space {
                return Err(Outcome::TargetMismatch.into());
            }
            let key = interrupt_key(interrupt, sender);
            let mut held: CooperativeInterrupt = ctx
                .tx
                .get(INTERRUPT, &key)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            match command {
                Command::AcknowledgeInterrupt { .. } => held.acknowledge(at)?,
                Command::SafePoint { .. } => held.safe_point(at)?,
                _ => held.report_could_not(at)?,
            }
            ctx.tx.put(INTERRUPT, &key, &held)?;
        }
    }
    ctx.tx.put(TREE, space.as_bytes(), &tree)
}
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    body: &[u8],
    at: Timestamp,
) -> Result<()> {
    apply(ctx, space, sender, device, rtk_codec::from_slice(body)?, at)
}
fn interrupt_key(message: MessageRef, principal: PrincipalId) -> Vec<u8> {
    let mut key = crate::store::seq_key(message.space, message.seq);
    key.extend_from_slice(principal.as_bytes());
    key
}
pub(crate) fn notify(
    ctx: &Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    payload: &rtk_proto::InterruptPayload,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, message.space)?;
    let me = ctx.principal()?;
    let tier = crate::posture::current(ctx.tx, ctx.inner.device, ctx.now)?
        .map_or(rtk_types::WakeTier::A, |p| p.declaration.wake_tier);
    let consent =
        crate::consent::decide(ctx, rtk_proto::ConsentAction::Wake, &record, sender, None)?
            .is_allow()
            .then_some(())
            .ok_or(Outcome::DeclinedByRecipientPolicy);
    let interrupt = CooperativeInterrupt::notify(
        payload.request,
        payload.deadline,
        ctx.now,
        record.policy.holds(sender, "interrupt"),
        consent,
        tier,
    )?;
    ctx.tx
        .put(INTERRUPT, &interrupt_key(message, me), &interrupt)
}
impl Endpoint {
    /// Sequence a cancellation or safe-point report using the owning delivery machine (§14.4–14.6).
    pub async fn safety_control(&self, space: SpaceId, command: Command) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            ctx.tx.raw().execute_batch("SAVEPOINT safety_preview")?;
            let preview = apply(
                ctx,
                space,
                ctx.principal()?,
                ctx.inner.device,
                command.clone(),
                ctx.now,
            );
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO safety_preview; RELEASE safety_preview")?;
            preview?;
            let thread = crate::space::load(ctx.tx, space)?.main_thread;
            crate::outbox::queue(
                ctx,
                Compose::new(
                    space,
                    thread,
                    Payload::Control(ControlPayload::Domain {
                        name: CONTROL.into(),
                        body: rtk_codec::to_vec(&command)?,
                    }),
                ),
            )
        })
        .await
    }
    pub async fn cancellation(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<SafetyView>> {
        self.run(move |ctx| {
            Ok(tree(ctx, space)?
                .cancellation(request)
                .cloned()
                .map(SafetyView::Cancellation))
        })
        .await
    }
    /// Reading the interrupt evaluates its deadline, retaining a missed deadline even if no agent reports (§14.6).
    pub async fn cooperative_interrupt(&self, message: MessageRef) -> Result<SafetyView> {
        self.run_changed(move |ctx| {
            let key = interrupt_key(message, ctx.principal()?);
            let mut interrupt: CooperativeInterrupt = ctx
                .tx
                .get(INTERRUPT, &key)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            interrupt.tick(ctx.now);
            ctx.tx.put(INTERRUPT, &key, &interrupt)?;
            Ok(SafetyView::Interrupt(interrupt))
        })
        .await
    }
    /// Add restrictions for a request and every descendant. The caller cannot replace or remove inherited items (§14.9).
    pub async fn inherited_constraints(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<InheritedConstraints> {
        self.run(move |ctx| constraints(ctx, space, request)).await
    }
}

pub(crate) const CONSTRAINT_CONTROL: &str = "rtk-sdk.request-constraints";
pub(crate) fn receive_constraints(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let (request, additional): (
        RequestId,
        std::collections::BTreeSet<rtk_policy::Constraint>,
    ) = rtk_codec::from_slice(bytes)?;
    requester(ctx, space, request, sender)?;
    if additional.len() > 1024 {
        return Err(Outcome::Malformed.into());
    }
    let current = constraints(ctx, space, request)?;
    ctx.tx.put(
        CONSTRAINTS,
        &crate::request::key(space, request),
        &current.attenuate(additional),
    )
}
impl Endpoint {
    pub async fn add_request_constraints(
        &self,
        space: SpaceId,
        request: RequestId,
        additional: std::collections::BTreeSet<rtk_policy::Constraint>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            requester(ctx, space, request, ctx.principal()?)?;
            if additional.len() > 1024 {
                return Err(Outcome::Malformed.into());
            }
            let thread = crate::space::load(ctx.tx, space)?.main_thread;
            crate::outbox::queue(
                ctx,
                Compose::new(
                    space,
                    thread,
                    Payload::Control(ControlPayload::Domain {
                        name: CONSTRAINT_CONTROL.into(),
                        body: rtk_codec::to_vec(&(request, additional))?,
                    }),
                ),
            )
        })
        .await
    }
}

pub(crate) fn apply_force_close(
    ctx: &Ctx<'_>,
    space: SpaceId,
    report: &rtk_delivery::ForceCloseRecord,
) -> Result<()> {
    if crate::request::load(ctx.tx, space, report.request)?.is_none() {
        return Ok(());
    }
    let mut tree = tree(ctx, space)?;
    if tree.cancellation(report.request).is_none() {
        tree.cancel(report.request, Ok(()))?;
    }
    let cancellation = tree
        .cancellation_mut(report.request)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if cancellation.force_close_record().is_none() {
        cancellation.force_close(Ok(()), report.at)?;
    }
    ctx.tx.put(TREE, space.as_bytes(), &tree)?;
    ctx.tx.put(
        "force-close-report",
        &crate::request::key(space, report.request),
        report,
    )?;
    let held = crate::request::require(ctx.tx, space, report.request)?;
    let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
    if lifecycle.state() == rtk_delivery::RequestState::Submitted {
        lifecycle.apply(
            rtk_delivery::LifecycleEvent::OperationalClose {
                reason: rtk_delivery::CloseReason::Cancelled,
                at: report.at,
            },
            Ok(()),
        )?;
        if !report.unknown_attempts.is_empty() {
            lifecycle.record_outcome(Outcome::OutcomeUnknown { reason: None })?;
        }
        crate::request_lifecycle::store(ctx, space, &lifecycle)?;
    }
    Ok(())
}
impl Endpoint {
    /// Operator escape hatch. The broker records the content-free report in its policy authority event before any local projection changes (§14.4).
    pub async fn force_close_request(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<rtk_delivery::ForceCloseRecord> {
        let report = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                if !record.policy.holds(ctx.principal()?, "space:admin") {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(prior) = ctx
                    .tx
                    .get("force-close-report", &crate::request::key(space, request))?
                {
                    return Ok(prior);
                }
                let mut tree = tree(ctx, space)?;
                if tree.cancellation(request).is_none() {
                    tree.cancel(request, Ok(()))?;
                }
                let cancellation = tree
                    .cancellation_mut(request)
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                for attempt in crate::effect::unresolved_attempts(ctx, space, request)? {
                    cancellation.record_unknown_attempt(attempt)?;
                }
                Ok(cancellation.force_close(Ok(()), ctx.now)?)
            })
            .await?;
        let _: rtk_broker::wire::AuthorityAck = client
            .request(
                &rtk_broker::floor::ForceClose {
                    space,
                    record: report.clone(),
                },
                std::time::Duration::from_secs(15),
            )
            .await?;
        // The received authority notice applies the same projection at every endpoint; this caller can complete immediately after the durable acknowledgment.
        let saved = report.clone();
        self.run_changed(move |ctx| apply_force_close(ctx, space, &saved))
            .await?;
        Ok(report)
    }
    pub async fn force_close_report(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<rtk_delivery::ForceCloseRecord> {
        self.run(move |ctx| {
            ctx.tx
                .get("force-close-report", &crate::request::key(space, request))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
}
