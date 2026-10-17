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

const HEADER_INDEX: &str = "request-header-index";
pub(crate) fn record_request(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<()> {
    if held.history_only {
        return Ok(());
    }
    record_header(ctx, &held.header, &held.annotation, held.requester)
}
pub(crate) fn record_header(
    ctx: &Ctx<'_>,
    header: &rtk_proto::SignedHeader,
    annotation: &rtk_proto::SignedAnnotation,
    requester: PrincipalId,
) -> Result<()> {
    let h = &header.statement;
    let key = crate::request::key(h.space, h.request_id);
    let reference = annotation.statement.message_ref();
    if let Some(previous) = ctx.tx.get::<MessageRef>(HEADER_INDEX, &key)? {
        if previous != reference {
            return Err(Outcome::CasConflict.into());
        }
        return Ok(());
    }
    if let Some(held) = crate::request::load(ctx.tx, h.space, h.request_id)?
        && held.message() != reference
    {
        return Err(Outcome::CasConflict.into());
    }
    ctx.tx.put(HEADER_INDEX, &key, &reference)?;
    if ctx.tx.exists(CONSTRAINTS, &key)? {
        return Ok(());
    }
    let mut tree = tree(ctx, h.space)?;
    tree.add(h.request_id, h.parent_request)?;
    ctx.tx.put(TREE, h.space.as_bytes(), &tree)?;
    let record = crate::space::load(ctx.tx, h.space)?;
    let own = record
        .policy
        .authority
        .get(&requester)
        .map(|s| s.statement.rules.inherited.clone())
        .unwrap_or_default();
    let parent = match h.parent_request {
        Some(parent) => constraints(ctx, h.space, parent)?,
        None => InheritedConstraints::default(),
    };
    let mut effective = parent.attenuate(own.as_set().iter().cloned());
    if let Some(capability) = &h.capability_ref {
        let token = rtk_policy::CapabilityToken::from_bytes(capability.0.clone())?;
        effective = effective.attenuate(rtk_policy::capability_constraints(
            &token,
            record.policy.capability_root,
        )?);
    }
    if let Some(verified) = ctx
        .tx
        .get::<InheritedConstraints>("validated-request-constraints", &key)?
    {
        effective = effective.attenuate(verified.as_set().iter().cloned());
    }
    ctx.tx.put(CONSTRAINTS, &key, &effective)?;
    if let Some(report) = ctx
        .tx
        .get::<rtk_delivery::ForceCloseRecord>("force-close-report", &key)?
    {
        apply_force_close(ctx, h.space, &report)?;
    }
    Ok(())
}
fn header_record(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<crate::receive::MessageRecord>> {
    let Some(reference) = ctx
        .tx
        .get::<MessageRef>(HEADER_INDEX, &crate::request::key(space, request))?
    else {
        return Ok(None);
    };
    Ok(crate::receive::message(ctx.tx, space, reference.seq)?
        .filter(|m| m.reference() == reference))
}
pub(crate) fn parent_ancestry(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<rtk_delivery::ParentAncestry>> {
    let header = if let Some(held) = crate::request::load(ctx.tx, space, request)? {
        Some(held.header)
    } else {
        header_record(ctx, space, request)?.map(|m| m.header)
    };
    Ok(header.map(|h| rtk_delivery::ParentAncestry {
        request,
        digest: h.statement.ancestry_digest,
        hop_count: h.statement.hop_count,
    }))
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
        let parent = if let Some(held) = crate::request::load(ctx.tx, space, id)? {
            held.header.statement.parent_request
        } else if let Some(held) = header_record(ctx, space, id)? {
            held.header.statement.parent_request
        } else {
            return Err(Outcome::DependencyMissing.into());
        };
        let own: InheritedConstraints = ctx
            .tx
            .get(CONSTRAINTS, &crate::request::key(space, id))?
            .unwrap_or_default();
        result = result.attenuate(own.as_set().iter().cloned());
        current = parent;
    }
    Err(Outcome::PolicyDenied.into())
}
pub(crate) fn boundary(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    let tree = tree(ctx, space)?;
    if crate::request::load(ctx.tx, space, request)?.is_some()
        || ctx
            .tx
            .exists(HEADER_INDEX, &crate::request::key(space, request))?
    {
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
    let requester = if let Some(held) = crate::request::load(ctx.tx, space, request)? {
        held.requester
    } else {
        header_record(ctx, space, request)?
            .ok_or(SdkError::Outcome(Outcome::NotFound))?
            .sender
    };
    if requester != sender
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
            let _ = tree.cancel(request, Ok(()))?;
            for step in cleanup {
                tree.add_cleanup(request, step)?;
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
            let unknown = crate::effect::unresolved_attempts(ctx, space, request)?;
            let cancellation = tree
                .cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            for attempt in &unknown {
                cancellation.record_unknown_attempt(*attempt)?;
            }
            cancellation.stop()?;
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
                if !unknown.is_empty() {
                    lifecycle.record_outcome(Outcome::OutcomeUnknown { reason: None })?;
                }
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
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    payload: &rtk_proto::InterruptPayload,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, message.space)?;
    let me = ctx.principal()?;
    let original = crate::receive::message(ctx.tx, message.space, message.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let mut targets = std::collections::BTreeSet::new();
    for certificate in crate::space::roster(ctx, message.space)? {
        if crate::ops::addressed(
            ctx.tx,
            &record,
            &original.header.statement,
            certificate.principal,
        )? {
            targets.insert(certificate.principal);
        }
    }
    // A remote slot tracks issuance, not delivery or preemption. Only that recipient's signed control advances it past Notified.
    for recipient in targets.iter().copied().filter(|recipient| *recipient != me) {
        let key = interrupt_key(message, recipient);
        if !ctx.tx.exists(INTERRUPT, &key)? {
            let pending = CooperativeInterrupt::notify(
                payload.request,
                payload.deadline,
                original.annotation.statement.delivered_at,
                record.policy.holds(sender, "interrupt"),
                Ok(()),
                rtk_types::WakeTier::A,
            )?;
            ctx.tx.put(INTERRUPT, &key, &pending)?;
        }
    }
    if !targets.contains(&me) {
        return Ok(());
    }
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
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: CONTROL.into(),
                    body: rtk_codec::to_vec(&command)?,
                }),
            );
            if let Command::Stopped {
                request,
                generation,
            } = command
            {
                compose.request = Some(crate::outbox::RequestHeader {
                    request_id: request,
                    parent: None,
                    op_class: rtk_types::OpClass::Inform,
                    effect_class: None,
                    capability: None,
                    effect_key: None,
                });
                compose.state_change = Some((rtk_proto::StateChange::Cancel, generation));
            }
            crate::outbox::queue(ctx, compose)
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
    ctx.tx.put(
        "force-close-report",
        &crate::request::key(space, report.request),
        report,
    )?;
    let held_request = crate::request::load(ctx.tx, space, report.request)?;
    if held_request.is_none()
        && !ctx
            .tx
            .exists(HEADER_INDEX, &crate::request::key(space, report.request))?
    {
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
    let Some(held) = held_request else {
        return Ok(());
    };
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
    /// Operator escape hatch. The broker records the content-free report in its authority event before any local projection changes (§14.4).
    pub async fn force_close_request(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<rtk_delivery::ForceCloseRecord> {
        client.synchronize_evidence(space).await?;
        let report = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                let principal = ctx.principal()?;
                if !record.policy.holds(principal, "space:admin")
                    && !(record.policy.kind == crate::SpaceKind::Solo
                        && record.policy.creator == principal)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(prior) = ctx
                    .tx
                    .get("force-close-report", &crate::request::key(space, request))?
                {
                    return Ok(prior);
                }
                let mut cancellation = tree(ctx, space)?
                    .cancellation(request)
                    .cloned()
                    .unwrap_or_else(|| rtk_delivery::Cancellation::new(request, Vec::new()));
                for attempt in crate::effect::unresolved_attempts(ctx, space, request)? {
                    cancellation.record_unknown_attempt(attempt)?;
                }
                Ok(cancellation.force_close(Ok(()), ctx.now)?)
            })
            .await?;
        let result: rtk_broker::request_control::ForceClosed = client
            .request(
                &rtk_broker::request_control::ForceClose {
                    space,
                    record: report.clone(),
                },
                std::time::Duration::from_secs(15),
            )
            .await?;
        let mut expected = report;
        expected.at = result.record.at;
        if result.space != space || result.record != expected {
            return Err(Outcome::HeaderMismatch.into());
        }
        let saved = result.record.clone();
        self.run_changed(move |ctx| apply_force_close(ctx, space, &saved))
            .await?;
        Ok(result.record)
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

impl Endpoint {
    /// Recipient-authenticated reports visible to a notification's sender and members holding its history (§14.6).
    pub async fn interrupt_reports(
        &self,
        message: MessageRef,
    ) -> Result<Vec<rtk_delivery::InterruptReport>> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, message.space)?;
            if !record.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::NotVisible.into());
            }
            let original = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if original.reference() != message {
                return Err(Outcome::TargetMismatch.into());
            }
            let mut reports = Vec::new();
            for (key, mut interrupt) in ctx.tx.scan::<CooperativeInterrupt>(
                INTERRUPT,
                &crate::store::seq_key(message.space, message.seq),
            )? {
                let bytes: [u8; 16] = key
                    .get(24..)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(SdkError::Invalid("interrupt recipient key"))?;
                interrupt.tick(ctx.now);
                ctx.tx.put(INTERRUPT, &key, &interrupt)?;
                reports.push(rtk_delivery::InterruptReport {
                    recipient: PrincipalId::from_bytes(bytes),
                    interrupt,
                });
            }
            Ok(reports)
        })
        .await
    }
}
