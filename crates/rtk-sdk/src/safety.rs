//! Persistent cancellation trees, cooperative interrupt reports and inherited constraints (PRD §14.4–14.9).
//! Each transition is a sender-authenticated sealed control in the ordinary space order. A cancellation immediately closes the execution gate; operational closure follows a stopped report or proof that no handler started.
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
const PENDING: &str = "native-pending-interrupt";
const INTERRUPT: &str = "cooperative-interrupt";
const UNKNOWN_CLEANUP: &str = "cancellation-unknown-cleanup";
const CLEANUP_DUE: &str = "cleanup-due";
const NODE: &str = "cancellation-request";
const RETIRED: &str = "cancellation-request-retired";
const CHILD: &str = "cancellation-child";
type Node = (Option<RequestId>, Option<rtk_delivery::Cancellation>);
fn migrate_tree(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<()> {
    if tx.exists("cancellation-row-schema-v1", space.as_bytes())? {
        return Ok(());
    }
    if let Some(tree) = tx.get::<CancellationTree>(TREE, space.as_bytes())? {
        for (id, parent, cancellation) in tree.rows() {
            tx.put(
                NODE,
                &crate::request::key(space, id),
                &(parent, cancellation.cloned()),
            )?;
            if let Some(parent) = parent {
                tx.put(
                    CHILD,
                    &[crate::request::key(space, parent), id.as_bytes().to_vec()].concat(),
                    &id,
                )?;
            }
        }
        tx.delete(TREE, space.as_bytes())?;
    }
    // Requests held before this projection existed still participate in cancellation
    // propagation. Backfill every parent edge once, before serving any boundary (§19).
    for (_, held) in
        tx.scan::<crate::request::RequestRecord>(crate::store::kind::REQUEST, space.as_bytes())?
    {
        let id = held.request_id();
        let key = crate::request::key(space, id);
        if !tx.exists(NODE, &key)? && !tx.exists(RETIRED, &key)? {
            tx.put(
                NODE,
                &key,
                &(
                    held.annotation
                        .statement
                        .local_parent(&held.header.statement),
                    Option::<rtk_delivery::Cancellation>::None,
                ),
            )?;
        }
        if let Some(parent) = held
            .annotation
            .statement
            .local_parent(&held.header.statement)
        {
            tx.put(
                CHILD,
                &[crate::request::key(space, parent), id.as_bytes().to_vec()].concat(),
                &id,
            )?;
        }
    }
    tx.put("cancellation-row-schema-v1", space.as_bytes(), &())
}
fn node(tx: &crate::store::Tx<'_>, space: SpaceId, request: RequestId) -> Result<Node> {
    migrate_tree(tx, space)?;
    let key = crate::request::key(space, request);
    if let Some(node) = tx.get(NODE, &key)?.or(tx.get(RETIRED, &key)?) {
        return Ok(node);
    }
    let parent = if let Some(held) = crate::request::load(tx, space, request)? {
        held.annotation
            .statement
            .local_parent(&held.header.statement)
    } else if let Some(reference) = tx.get::<MessageRef>(HEADER_INDEX, &key)? {
        let held = crate::receive::message(tx, space, reference.seq)?.ok_or(Outcome::NotFound)?;
        held.annotation
            .statement
            .local_parent(&held.header.statement)
    } else {
        return Err(Outcome::NotFound.into());
    };
    tx.put(
        NODE,
        &key,
        &(parent, Option::<rtk_delivery::Cancellation>::None),
    )?;
    if let Some(parent) = parent {
        tx.put(
            CHILD,
            &[
                crate::request::key(space, parent),
                request.as_bytes().to_vec(),
            ]
            .concat(),
            &request,
        )?;
    }
    Ok((parent, None))
}
fn single(ctx: &Ctx<'_>, space: SpaceId, id: RequestId) -> Result<CancellationTree> {
    let (_, cancellation) = node(ctx.tx, space, id)?;
    Ok(CancellationTree::from_rows(vec![(id, None, cancellation)])?)
}

/// Cancel dependent workflow steps and collect the requests to stop in this transaction.
fn cancel_workflows(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<(CancellationTree, std::collections::BTreeSet<RequestId>)> {
    let mut pending = vec![request];
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut expanded = std::collections::BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            continue;
        }
        if rows.len() >= CancellationTree::MAX_REQUESTS {
            return Err(Outcome::Malformed.into());
        }
        let (_, cancellation) = node(ctx.tx, space, id)?;
        // The transient cancellation set can have several paths to a step.
        // store_tree preserves the original parent of every persisted node.
        rows.push((id, (id != request).then_some(request), cancellation));
        // A cut in shared closure evidence never releases a local executor
        // from the cancellation of an ancestor it knows (§14.4).
        if !expanded.contains(&id) {
            let affected = crate::coordination::cancel_dependents(ctx, space, id)?;
            expanded.extend(affected.iter().copied());
            pending.extend(affected);
        }
        pending.extend(
            ctx.tx
                .scan::<RequestId>(CHILD, &crate::request::key(space, id))?
                .into_iter()
                .map(|(_, child)| child),
        );
    }
    Ok((CancellationTree::from_rows(rows)?, expanded))
}
/// The requester signed a cancellation whose body is unavailable (§14.4).
/// Keep the execution gate closed without reconstructing cleanup or reasons.
pub(crate) fn stop_known(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    if crate::request::load(ctx.tx, space, request)?.is_none()
        && !ctx
            .tx
            .exists(HEADER_INDEX, &crate::request::key(space, request))?
    {
        return Ok(());
    }
    let (mut known, _) = cancel_workflows(ctx, space, request)?;
    if known.cancellation(request).is_none() {
        known.cancel(request, Ok(()))?;
        ctx.tx
            .put(UNKNOWN_CLEANUP, &crate::request::key(space, request), &())?;
        store_tree(ctx, space, &known)?;
    }
    Ok(())
}

/// A sequenced cancellation with no executor, or the later release of
/// that executor, establishes a stop. Never invent completion of cleanup
/// whose plan is unavailable or has steps still outstanding (§14.4).
fn stop_unclaimed(
    cancellation: &mut rtk_delivery::Cancellation,
    at: Timestamp,
    known: bool,
) -> Result<()> {
    use rtk_delivery::CancellationState;
    if cancellation.state() == CancellationState::Requested {
        cancellation.acknowledge()?;
    }
    if cancellation.state() == CancellationState::Acknowledged {
        cancellation.stop()?;
        if known
            && let Err(error) = cancellation.cleanup(at)
            && !matches!(error.outcome(), Outcome::PolicyDenied | Outcome::TimedOut)
        {
            return Err(error.into());
        }
    }
    Ok(())
}

/// The holder declined after the cancellation or its lease ended before
/// another cancellation was sequenced. Preserve any declared cleanup.
pub(crate) fn released(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    at: Timestamp,
) -> Result<()> {
    let key = crate::request::key(space, request);
    if !ctx.tx.exists(NODE, &key)? && !ctx.tx.exists(RETIRED, &key)? {
        return Ok(());
    }
    let mut known = single(ctx, space, request)?;
    if let Some(cancel) = known.cancellation_mut(request)
        && crate::effect::unresolved_attempts(ctx, space, request)?.is_empty()
    {
        stop_unclaimed(cancel, at, !ctx.tx.exists(UNKNOWN_CLEANUP, &key)?)?;
        store_tree(ctx, space, &known)?;
    }
    Ok(())
}

fn store_tree(ctx: &Ctx<'_>, space: SpaceId, tree: &CancellationTree) -> Result<()> {
    for (id, _, cancellation) in tree.rows() {
        let old = node(ctx.tx, space, id)?;
        let next = (old.0, cancellation.cloned());
        if old != next {
            ctx.tx.delete(RETIRED, &crate::request::key(space, id))?;
            ctx.tx.put(NODE, &crate::request::key(space, id), &next)?;
            if old.1.is_none() && next.1.is_some() {
                changed(ctx, space, id)?;
            }
        }
    }
    Ok(())
}
pub(crate) fn retire(
    ctx: &Ctx<'_>,
    space: SpaceId,
    lifecycle: &rtk_delivery::RequestLifecycle,
) -> Result<()> {
    if !lifecycle.terminal() {
        return Ok(());
    }
    migrate_tree(ctx.tx, space)?;
    let id = lifecycle.id();
    let key = crate::request::key(space, id);
    if !ctx.tx.exists(NODE, &key)?
        || !ctx
            .tx
            .scan_after::<RequestId>(CHILD, &key, None, 1)?
            .is_empty()
    {
        return Ok(());
    }
    let mut tree = single(ctx, space, id)?;
    if tree.retire(lifecycle).is_err() {
        return Ok(());
    }
    let old = node(ctx.tx, space, id)?;
    ctx.tx.put(RETIRED, &key, &old)?;
    ctx.tx.delete(NODE, &key)?;
    if let Some(parent) = old.0 {
        ctx.tx.delete(
            CHILD,
            &[crate::request::key(space, parent), id.as_bytes().to_vec()].concat(),
        )?;
    }
    Ok(())
}

const HEADER_INDEX: &str = "request-header-index";
pub(crate) fn record_request(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
    parent_constraints: &[u8],
) -> Result<()> {
    if held.history_only {
        return Ok(());
    }
    record_header(
        ctx,
        &held.header,
        &held.annotation,
        held.requester,
        Some(parent_constraints),
    )
}
pub(crate) fn record_header(
    ctx: &Ctx<'_>,
    header: &rtk_proto::SignedHeader,
    annotation: &rtk_proto::SignedAnnotation,
    requester: PrincipalId,
    parent_constraints: Option<&[u8]>,
) -> Result<()> {
    let h = &header.statement;
    let local_parent = annotation.statement.local_parent(h);
    migrate_tree(ctx.tx, h.space)?;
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
    if let Some(parent) = local_parent {
        single(ctx, h.space, parent)?.check_boundary(parent)?;
    }
    if h.parent_request == Some(h.request_id) {
        return Err(Outcome::CasConflict.into());
    }
    ctx.tx.put(
        NODE,
        &key,
        &(local_parent, Option::<rtk_delivery::Cancellation>::None),
    )?;
    if let Some(parent) = local_parent {
        ctx.tx.put(
            CHILD,
            &[
                crate::request::key(h.space, parent),
                h.request_id.as_bytes().to_vec(),
            ]
            .concat(),
            &h.request_id,
        )?;
    }
    let record = crate::space::load(ctx.tx, h.space)?;
    let own = record
        .policy
        .rules(requester)
        .map(|rules| rules.inherited.clone())
        .unwrap_or_default();
    let parent = match local_parent {
        Some(parent) => constraints(ctx, h.space, parent)?,
        None if annotation.statement.proven_parent.is_some() => {
            let Some(bytes) = parent_constraints else {
                // Without the sealed restrictions no descendant can derive authority.
                return Ok(());
            };
            rtk_codec::from_slice(bytes)?
        }
        None => InheritedConstraints::default(),
    };
    let mut effective = parent.attenuate(own.as_set().iter().cloned());
    if let Some(capability) = &h.capability_ref {
        let (_, token) = crate::capability::request_token(capability, h.sender_device)?;
        let issuer = crate::capability::issuer(ctx, &record, &token)?;
        effective = effective.attenuate(rtk_policy::capability_constraints(&token, issuer.root)?);
    }
    if let Some(verified) = ctx
        .tx
        .get::<InheritedConstraints>("validated-request-constraints", &key)?
    {
        effective = effective.attenuate(verified.as_set().iter().cloned());
    }
    ctx.tx.put(CONSTRAINTS, &key, &effective)?;
    if h.sender_device == ctx.inner.device
        && annotation.statement.proven_parent.is_some()
        && let Some(parent) = h.parent_request
        && let Some(origin) = ctx
            .tx
            .get::<SpaceId>(crate::ops::FOREIGN_PARENT, &h.idempotency_key.0)?
    {
        follow(
            ctx,
            Forward {
                origin,
                parent,
                space: h.space,
                child: h.request_id,
            },
        )?;
    }
    if let Some(report) = ctx
        .tx
        .get::<rtk_delivery::ForceCloseRecord>("force-close-report", &key)?
    {
        apply_force_close(ctx, h.space, &report)?;
    }
    Ok(())
}
pub(crate) fn header_record(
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
/// A request as whoever asked for it signed it, wherever this device keeps it.
struct Asked {
    local_parent: Option<RequestId>,
    message: MessageRef,
    header: rtk_proto::SignedHeader,
    requester: PrincipalId,
}
/// `request`, first by its own record: one from a stale bundle has no entry in the index, and the
/// message of one that burned may be compacted.
fn asked(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<Asked>> {
    if let Some(held) = crate::request::load(ctx.tx, space, request)? {
        return Ok(Some(Asked {
            local_parent: held
                .annotation
                .statement
                .local_parent(&held.header.statement),
            message: held.message(),
            requester: held.requester,
            header: held.header,
        }));
    }
    Ok(header_record(ctx, space, request)?.map(|held| Asked {
        local_parent: held
            .annotation
            .statement
            .local_parent(&held.header.statement),
        message: held.reference(),
        requester: held.sender,
        header: held.header,
    }))
}
/// The request in `message` and those it comes from, as far as they are known here, and whether that is
/// all of them.
fn lineage(ctx: &Ctx<'_>, message: MessageRef) -> Result<(Vec<Asked>, bool)> {
    let mut known = Vec::new();
    let mut current =
        crate::receive::message(ctx.tx, message.space, message.seq)?.map(|held| Asked {
            local_parent: held
                .annotation
                .statement
                .local_parent(&held.header.statement),
            message: held.reference(),
            requester: held.sender,
            header: held.header,
        });
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let Some(held) = current else {
            return Ok((known, false));
        };
        if !seen.insert(held.header.statement.request_id) {
            return Err(Outcome::PolicyDenied.into());
        }
        let parent = held.local_parent;
        known.push(held);
        let Some(parent) = parent else {
            return Ok((known, true));
        };
        current = asked(ctx, message.space, parent)?;
    }
}
pub(crate) fn parent_ancestry(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<rtk_delivery::ParentAncestry>> {
    Ok(
        asked(ctx, space, request)?.map(|held| rtk_delivery::ParentAncestry {
            request,
            digest: held.header.statement.ancestry_digest,
            hop_count: held.header.statement.hop_count,
        }),
    )
}
/// Walk authenticated request parents at every boundary so a later restriction also applies to existing descendants (§14.9).
pub(crate) fn constraints(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<InheritedConstraints> {
    let mut result = InheritedConstraints::default();
    let mut current = Some(request);
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let Some(id) = current else {
            return Ok(result);
        };
        if !seen.insert(id) {
            return Err(Outcome::PolicyDenied.into());
        }
        let held = asked(ctx, space, id)?.ok_or(Outcome::DependencyMissing)?;
        let own: Option<InheritedConstraints> =
            ctx.tx.get(CONSTRAINTS, &crate::request::key(space, id))?;
        if own.is_none()
            && held.local_parent.is_none()
            && held.header.statement.parent_request.is_some()
        {
            return Err(Outcome::DependencyMissing.into());
        }
        let own = own.unwrap_or_default();
        result = result.attenuate(own.as_set().iter().cloned());
        current = held.local_parent;
    }
}
/// Whether somebody who asked for the request in `message`, or for one it comes from, may have narrowed
/// it without this device having read that. Who asked for one that is not known here, nobody can say.
pub(crate) fn may_be_constrained(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let (known, whole) = lineage(ctx, message)?;
    for held in known {
        let (requester, given) = (held.requester, held.message.seq);
        if ctx.tx.exists(
            FORWARD_PENDING,
            &crate::request::key(message.space, held.header.statement.request_id),
        )? || crate::missed::may_have_taken_back(ctx.tx, message.space, requester, given)?
        {
            return Ok(true);
        }
    }
    Ok(!whole && crate::missed::lacks_a_withdrawal(ctx.tx, message.space)?)
}
/// Only for a local decision to start or delegate. A missing copy here
/// cannot change what a step already sequenced means to the other members.
pub(crate) fn require_current(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<()> {
    if may_be_constrained(ctx, held.message())? {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Policy,
            "request may lack an inherited restriction",
            space = held.space,
            outcome = Outcome::PolicyInputStale
        );
        return Err(Outcome::PolicyInputStale.into());
    }
    boundary(ctx, held.space, held.request_id())
}

/// Whether the request in `message`, or one it comes from, was asked before something this device may
/// have missed for good when it was let in again. Then it may have been restricted or withdrawn, no copy
/// will say so, and it has to be asked again ([`crate::missed`]). One that comes from a request not known
/// here may be as old as any.
pub(crate) fn asked_before(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    if !crate::missed::asks_anew(ctx.tx, message.space)? {
        return Ok(false);
    }
    let (known, whole) = lineage(ctx, message)?;
    if !whole || crate::missed::asked_before(ctx.tx, message.space, message.seq)? {
        return Ok(true);
    }
    for held in known {
        if crate::missed::asked_before(ctx.tx, message.space, held.message.seq)? {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn boundary(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    if crate::request::load(ctx.tx, space, request)?.is_some()
        || ctx
            .tx
            .exists(HEADER_INDEX, &crate::request::key(space, request))?
    {
        single(ctx, space, request)?.check_boundary(request)?;
    }
    Ok(())
}
pub(crate) fn cancelled(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<bool> {
    Ok(node(tx, space, request)?.1.is_some())
}
pub(crate) fn boundary_for_result(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<()> {
    let (_, cancellation) = node(tx, space, request)?;
    let tree = CancellationTree::from_rows(vec![(request, None, cancellation)])?;
    tree.check_boundary(request)?;
    Ok(())
}
fn requester(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    sender: PrincipalId,
) -> Result<bool> {
    let requester = asked(ctx, space, request)?
        .ok_or(Outcome::NotFound)?
        .requester;
    if requester != sender
        && !crate::space::load(ctx.tx, space)?
            .policy
            .holds_at(sender, "space:admin", ctx.now)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(requester == sender)
}
fn holder(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    sender: PrincipalId,
    device: DeviceId,
    generation: Generation,
    at: Timestamp,
) -> Result<()> {
    let held = crate::request::require(ctx.tx, space, request)?;
    if held.claim.is_none_or(|claim| claim.expires() <= at) && generation == Generation(0) {
        return requester(ctx, space, request, sender).map(drop);
    }
    if held.claim.is_none_or(|claim| {
        !claim.held_by(sender, device) || claim.generation != generation || claim.expires() <= at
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
    let request = match &command {
        Command::AcknowledgeCancellation { request, .. }
        | Command::Stopped { request, .. }
        | Command::Cleanup { request, .. }
        | Command::CleanedUp { request, .. } => Some(*request),
        _ => None,
    };
    let mut tree = match request {
        Some(request) => single(ctx, space, request)?,
        None => CancellationTree::default(),
    };
    match command {
        Command::Cancel {
            request,
            cleanup,
            reason,
        } => {
            let by_requester = requester(ctx, space, request, sender)?;
            if reason.trim().is_empty()
                || reason.len() > 4096
                || cleanup.len() > 1024
                || cleanup
                    .iter()
                    .any(|s| s.deadline <= at || s.completed_at.is_some())
            {
                return Err(Outcome::Malformed.into());
            }
            let workflow_steps;
            (tree, workflow_steps) = cancel_workflows(ctx, space, request)?;
            if tree.cancellation(request).is_some() {
                return Ok(());
            }
            let affected = tree.cancel(request, Ok(()))?;
            for step in cleanup {
                let mut key = step.deadline.as_millis().to_be_bytes().to_vec();
                key.extend(crate::request::key(space, request));
                ctx.tx
                    .put(CLEANUP_DUE, &key, &(step.deadline, space, request))?;
                tree.add_cleanup(request, step)?;
            }
            for id in affected {
                let Some(held) = crate::request::load(ctx.tx, space, id)? else {
                    continue;
                };
                if held.claim.is_some_and(|claim| claim.expires() > at)
                    || !crate::effect::unresolved_attempts(ctx, space, id)?.is_empty()
                {
                    continue;
                }
                let cancellation = tree.cancellation_mut(id).ok_or(Outcome::NotFound)?;
                stop_unclaimed(cancellation, at, true)?;
                // request_close follows shared parent edges. Workflow steps
                // have their own sealed cancellation independent of those edges.
                if id != request && by_requester && !workflow_steps.contains(&id) {
                    continue;
                }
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
        }
        Command::AcknowledgeCancellation {
            request,
            generation,
        } => {
            holder(ctx, space, request, sender, device, generation, at)?;
            tree.cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .acknowledge()?;
        }
        Command::Stopped {
            request,
            generation,
        } => {
            holder(ctx, space, request, sender, device, generation, at)?;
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
            holder(ctx, space, request, sender, device, generation, at)?;
            let completion = tree
                .cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .complete_cleanup(step, at);
            store_tree(ctx, space, &tree)?;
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
            holder(ctx, space, request, sender, device, generation, at)?;
            tree.cancellation_mut(request)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .cleanup(at)?;
        }
        Command::AcknowledgeInterrupt { interrupt }
        | Command::SafePoint { interrupt }
        | Command::CouldNotInterrupt { interrupt } => {
            if interrupt.space != space
                || crate::receive::message(ctx.tx, space, interrupt.seq)?
                    .is_none_or(|original| original.reference() != interrupt)
            {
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
            if sender == ctx.principal()?
                && !matches!(command, Command::AcknowledgeInterrupt { .. })
            {
                ctx.tx.delete(PENDING, &key)?;
            }
            ctx.tx.put(INTERRUPT, &key, &held)?;
        }
    }
    store_tree(ctx, space, &tree)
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
/// Ordinary mail has no deadline field. Both ends derive the same window from
/// the signed delivery timestamp, even after a restart (§11.1, §14.6).
pub(crate) fn interrupt_terms(
    payload: &Payload,
    delivered: Timestamp,
) -> (Option<RequestId>, Timestamp) {
    match payload {
        Payload::Interrupt(terms) => (terms.request, terms.deadline),
        _ => (
            None,
            delivered.saturating_add(rtk_types::DurationMs::from_secs(30)),
        ),
    }
}

pub(crate) fn notify(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    payload: &Payload,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, message.space)?;
    let me = ctx.principal()?;
    let original = crate::receive::message(ctx.tx, message.space, message.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let header = &original.header.statement;
    if header.wake_requested != rtk_types::WakeLevel::Interrupt {
        return Ok(());
    }
    if !crate::dispatch::wake_rights(ctx, &record, sender).interrupt {
        return Ok(());
    }
    let (request, deadline) = interrupt_terms(payload, original.annotation.statement.delivered_at);
    // A remote slot tracks issuance, not delivery or preemption. Only that recipient's signed control advances it past Notified.
    for recipient in header
        .wake_targets
        .iter()
        .copied()
        .filter(|recipient| *recipient != me)
    {
        if !crate::ops::addressed(ctx.tx, &record, header, recipient)? {
            continue;
        }
        let key = interrupt_key(message, recipient);
        if !ctx.tx.exists(INTERRUPT, &key)? {
            let pending = CooperativeInterrupt::notify(
                request,
                deadline,
                original.annotation.statement.delivered_at,
                true,
                Ok(()),
                rtk_types::WakeTier::A,
            )?;
            ctx.tx.put(INTERRUPT, &key, &pending)?;
        }
    }
    Ok(())
}

/// Only the final dispatch minimum can authorize this device's safe-point transition.
pub(crate) fn start_interrupt(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    request: Option<RequestId>,
    deadline: Timestamp,
) -> Result<()> {
    let me = ctx.principal()?;
    let key = interrupt_key(message, me);
    if ctx.tx.exists(INTERRUPT, &key)? {
        return Ok(());
    }
    let tier = crate::posture::current(
        ctx.tx,
        &ctx.inner.trust,
        (ctx.principal()?, ctx.inner.device),
        ctx.now,
    )?
    .map_or(rtk_types::WakeTier::A, |p| p.declaration.wake_tier);
    let interrupt = CooperativeInterrupt::notify(request, deadline, ctx.now, true, Ok(()), tier)?;
    ctx.tx.put(INTERRUPT, &key, &interrupt)?;
    if tier == rtk_types::WakeTier::A {
        if ctx
            .inner
            .native_calls
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
        {
            // A non-cancellable call is already committed. Never promise its return by a deadline.
            queue_control(
                ctx,
                message.space,
                Command::CouldNotInterrupt { interrupt: message },
            )?;
        } else {
            ctx.tx.put(PENDING, &key, &(message, deadline))?;
        }
    }
    Ok(())
}

fn queue_control(ctx: &mut Ctx<'_>, space: SpaceId, command: Command) -> Result<OutboxId> {
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&command)?,
        }),
    );
    // The header states the change, so that the sequencer burns what the request's
    // closure burns (§8.4). A claimed request is cancelled once its holder stopped.
    let me = ctx.principal()?;
    let cancelled = match command {
        Command::Stopped {
            request,
            generation,
        } => Some((request, rtk_proto::StateChange::Cancel, generation)),
        Command::Cancel { request, .. } => crate::request::load(ctx.tx, space, request)?
            .filter(|held| held.requester == me)
            .map(|held| {
                (
                    request,
                    if held.claim.is_none() && held.result.is_none() {
                        rtk_proto::StateChange::Cancel
                    } else {
                        rtk_proto::StateChange::CancelDescendants
                    },
                    rtk_types::Generation(0),
                )
            }),
        _ => None,
    };
    if let Some((request, change, generation)) = cancelled {
        compose.request = Some(crate::outbox::RequestHeader {
            request_id: request,
            parent: None,
            op_class: rtk_types::OpClass::Control,
            effect_class: None,
            capability: None,
            effect_key: None,
        });
        compose.state_change = Some((change, generation));
    }
    crate::outbox::queue(ctx, compose)
}

/// Consume each pending stop once, in the same transaction as its report. A refusal
/// must commit so the sender can see the report even if the runtime never retries.
pub(crate) fn pause(ctx: &mut Ctx<'_>) -> Result<bool> {
    let mut stopped = false;
    for (key, (interrupt, deadline)) in ctx.tx.scan::<(MessageRef, Timestamp)>(PENDING, &[])? {
        // A device may have left since dispatch. A stop it can no longer
        // answer must not roll back the reports for its remaining spaces.
        if ctx.now < deadline
            && let Some(record) = crate::space::find(ctx.tx, interrupt.space)?
            && crate::space::require_sendable(&record).is_ok()
        {
            queue_control(ctx, interrupt.space, Command::SafePoint { interrupt })?;
            stopped = true;
        }
        ctx.tx.delete(PENDING, &key)?;
    }
    Ok(stopped)
}

struct NativeCall(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl Drop for NativeCall {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

impl Endpoint {
    /// Run one non-cancellable Tier A model or tool call (§14.6). Drive
    /// `next_dispatch` concurrently. A pending stop returns policy-denied
    /// without polling the future. Calls already in progress run to completion.
    pub async fn native_call<F: std::future::Future>(&self, call: F) -> Result<F::Output> {
        let _active = self
            .run_changed(|ctx| {
                if pause(ctx)? {
                    return Ok(None);
                }
                let calls = ctx.inner.native_calls.clone();
                calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                Ok(Some(NativeCall(calls)))
            })
            .await?
            .ok_or(Outcome::PolicyDenied)?;
        Ok(call.await)
    }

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
            queue_control(ctx, space, command)
        })
        .await
    }
    /// Observe a bounded batch of cleanup deadlines, even without a worker response (§14.4).
    pub async fn settle_due_cleanup(&self) -> Result<usize> {
        let count = self
            .run(|ctx| {
                let mut count = 0;
                for (key, (deadline, space, request)) in ctx
                    .tx
                    .scan_after::<(Timestamp, SpaceId, RequestId)>(CLEANUP_DUE, &[], None, 256)?
                {
                    if deadline > ctx.now {
                        break;
                    }
                    let mut tree = single(ctx, space, request)?;
                    if let Some(cancel) = tree.cancellation_mut(request) {
                        cancel.observe_cleanup(ctx.now);
                        store_tree(ctx, space, &tree)?;
                    }
                    ctx.tx.delete(CLEANUP_DUE, &key)?;
                    count += 1;
                }
                Ok(count)
            })
            .await?;
        if count > 0 {
            self.notify();
        }
        Ok(count)
    }

    pub async fn cancellation(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<SafetyView>> {
        self.run(move |ctx| {
            let tree = single(ctx, space, request)?;
            let Some(mut cancellation) = tree.cancellation(request).cloned() else {
                return Ok(None);
            };
            cancellation.observe_cleanup(ctx.now);
            cancellation.local_generation = crate::monetary::generation_stop(ctx, space, request)?;
            Ok(Some(SafetyView::Cancellation(cancellation)))
        })
        .await
    }
    /// Evaluate the interrupt deadline from its durable notification and recipient reports (§14.6).
    pub async fn cooperative_interrupt(&self, message: MessageRef) -> Result<SafetyView> {
        self.run(move |ctx| {
            if crate::receive::message(ctx.tx, message.space, message.seq)?
                .is_none_or(|original| original.reference() != message)
            {
                return Err(Outcome::TargetMismatch.into());
            }
            let key = interrupt_key(message, ctx.principal()?);
            let mut interrupt: CooperativeInterrupt = ctx
                .tx
                .get(INTERRUPT, &key)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            interrupt.tick(ctx.now);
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

// Only the device which sent the child holds its proof binding. Relay through
// ordinary requester controls, so a recipient never needs the parent's space
// keys, and no cancellation reason or cleanup plan crosses the boundary.
const FORWARD: &str = "foreign-request-children";
const FORWARD_PENDING: &str = "foreign-request-update";
const FORWARD_SENT: &str = "foreign-request-outbox";

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
struct Forward {
    origin: SpaceId,
    parent: RequestId,
    space: SpaceId,
    child: RequestId,
}

fn follow(ctx: &Ctx<'_>, link: Forward) -> Result<()> {
    let child = crate::request::key(link.space, link.child);
    let mut ancestor = Some(link.parent);
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = ancestor {
        if !seen.insert(id) {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut key = crate::request::key(link.origin, id);
        key.extend_from_slice(&child);
        ctx.tx.put(FORWARD, &key, &link)?;
        ancestor = asked(ctx, link.origin, id)?.and_then(|held| held.local_parent);
    }
    // Include a change ordered between signing the child and getting its receipt.
    ctx.tx.put(FORWARD_PENDING, &child, &link)
}

fn changed(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    for (_, link) in ctx
        .tx
        .scan::<Forward>(FORWARD, &crate::request::key(space, request))?
    {
        ctx.tx.put(
            FORWARD_PENDING,
            &crate::request::key(link.space, link.child),
            &link,
        )?;
    }
    Ok(())
}

fn queue_constraints(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    additional: std::collections::BTreeSet<rtk_policy::Constraint>,
) -> Result<OutboxId> {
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
}

/// Reconcile from durable state, including after rejection, restart or a
/// second tightening during a send. Never roll a parent back on a send error.
pub(crate) fn forward_changes(ctx: &mut Ctx<'_>) -> Result<()> {
    ctx.recover_records(FORWARD_PENDING, |ctx, key| {
        let Some(Forward {
            origin,
            parent,
            space,
            child,
        }) = ctx.tx.get(FORWARD_PENDING, key)?
        else {
            return Ok(());
        };
        if let Some(id) = ctx.tx.get::<OutboxId>(FORWARD_SENT, key)? {
            if crate::outbox::load(ctx.tx, id)?.is_some_and(|entry| entry.waits()) {
                return Ok(());
            }
            ctx.tx.delete(FORWARD_SENT, key)?;
        }
        if cancelled(ctx.tx, space, child)? {
            return ctx.tx.delete(FORWARD_PENDING, key);
        }
        let stop = cancelled(ctx.tx, origin, parent)?;
        let id = if stop {
            queue_control(
                ctx,
                space,
                Command::Cancel {
                    request: child,
                    cleanup: Vec::new(),
                    reason: "Parent request cancelled".into(),
                },
            )?
        } else {
            let inherited = constraints(ctx, origin, parent)?;
            let present = constraints(ctx, space, child)?;
            let delta: std::collections::BTreeSet<_> = inherited
                .as_set()
                .difference(present.as_set())
                .take(1024)
                .cloned()
                .collect();
            if delta.is_empty() {
                return ctx.tx.delete(FORWARD_PENDING, key);
            }
            queue_constraints(ctx, space, child, delta)?
        };
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Policy,
            "queued an inherited request restriction across spaces",
            space,
            cancelled = stop
        );
        ctx.tx.put(FORWARD_SENT, key, &id)
    })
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
    )?;
    changed(ctx, space, request)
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
            queue_constraints(ctx, space, request, additional)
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
    let (mut tree, _) = cancel_workflows(ctx, space, report.request)?;
    if tree.cancellation(report.request).is_none() {
        tree.cancel(report.request, Ok(()))?;
    }
    let cancellation = tree
        .cancellation_mut(report.request)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if cancellation.force_close_record().is_none() {
        cancellation.force_close(Ok(()), report.at)?;
    }
    store_tree(ctx, space, &tree)?;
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
                if !record.policy.holds_at(principal, "space:admin", ctx.now)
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
                let mut cancellation = single(ctx, space, request)?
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
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, message.space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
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
