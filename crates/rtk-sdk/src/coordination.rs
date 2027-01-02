//! Durable endpoint coordination for PRD §6.6, §6.13, §10.1 and §14.4.
//! Sealed commands apply in the ordinary authenticated message transaction. Workflow execution rechecks the actual request's authority and claim; it never creates a second effect runner.
use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::{self, Compose, OutboxId};
use crate::{Result, SdkError};
use rtk_delivery::{
    Claim, ClaimCoordinator, CommitRevealRound, CoordinationCommand as Command, CoordinationView,
    Workflow,
};
use rtk_proto::{ControlPayload, Payload, ResultStatus};
use rtk_types::{
    DeviceId, Generation, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk-sdk.coordination";
pub(crate) const OPENING: &str = "request-appointment-opening";
const ROUND: &str = "coordination-round";
const WORKFLOW: &str = "coordination-workflow";
const STEP_WORKFLOW: &str = "coordination-step-workflow";
const OWNER: &str = "coordination-owner";
const WAIT: &str = "causal-wait";

fn key(space: SpaceId, id: RequestId) -> Vec<u8> {
    crate::request::key(space, id)
}
fn round(ctx: &Ctx<'_>, space: SpaceId, id: RequestId) -> Result<CommitRevealRound> {
    let storage_key = key(space, id);
    if !ctx.tx.exists(ROUND, &storage_key)? {
        return Err(Outcome::NotFound.into());
    }
    let bytes = crate::store::kept(
        ctx.tx.get_secret(ROUND, &storage_key)?,
        "commit-reveal round",
        || Ok(false),
    )?;
    crate::store::stored(ROUND, &bytes)
}
fn save_round(
    ctx: &Ctx<'_>,
    space: SpaceId,
    id: RequestId,
    round: &CommitRevealRound,
) -> Result<()> {
    ctx.tx.put_with_secret(
        ROUND,
        &key(space, id),
        &(),
        Some(&rtk_codec::to_vec(round)?),
    )
}
fn workflow(ctx: &Ctx<'_>, space: SpaceId, id: RequestId) -> Result<Workflow> {
    ctx.tx
        .get(WORKFLOW, &key(space, id))?
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}
/// Follow the same graph for a request cancellation, a workflow control and
/// a stop learned from a surviving signed header (§6.6, §14.4).
pub(crate) fn cancel_dependents(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Vec<RequestId>> {
    let Some(id) = ctx
        .tx
        .get::<RequestId>(STEP_WORKFLOW, &key(space, request))?
    else {
        return Ok(Vec::new());
    };
    let mut graph = workflow(ctx, space, id)?;
    let affected = graph.cancel(request)?;
    ctx.tx.put(WORKFLOW, &key(space, id), &graph)?;
    Ok(affected)
}
fn owner(ctx: &Ctx<'_>, space: SpaceId, id: RequestId, principal: PrincipalId) -> Result<()> {
    let owner: PrincipalId = ctx
        .tx
        .get(OWNER, &key(space, id))?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if owner != principal
        && !crate::space::load(ctx.tx, space)?
            .policy
            .holds_at(principal, "space:admin", ctx.now)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}
fn claimed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    id: RequestId,
    device: DeviceId,
    generation: Generation,
    at: Timestamp,
) -> Result<ClaimCoordinator> {
    let held = crate::request::require(ctx.tx, space, id)?;
    let claim = held.claim.ok_or(SdkError::Outcome(Outcome::Fenced))?;
    let coordinator = ClaimCoordinator::from_stored(
        id,
        claim.generation,
        Some(Claim {
            request_id: id,
            holder: claim.device,
            claim_generation: claim.generation,
            lease_expires_at: claim.expires(),
        }),
        BTreeSet::new(),
        BTreeSet::new(),
    )?;
    coordinator.check(device, generation, at)?;
    Ok(coordinator)
}

pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    command: Command,
    at: Timestamp,
    late: bool,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    if !record.policy.holds_at(sender, "send", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    match command {
        Command::AcceptanceAuthority { request, authority } => {
            let held = crate::request::require(ctx.tx, space, request)?;
            if sender != held.requester || crate::request_lifecycle::load(ctx, &held)?.terminal() {
                return Err(Outcome::PolicyDenied.into());
            }
            if !crate::space::roster(ctx, space)?
                .iter()
                .any(|member| member.principal == authority)
            {
                return Err(Outcome::NotAdmitted.into());
            }
            ctx.tx.put(
                "request-acceptance-authority",
                &key(space, request),
                &authority,
            )?;
        }
        Command::CreateRound {
            round,
            participants,
            commit_deadline,
            reveal_deadline,
        } => {
            if participants.len() > 1024 || commit_deadline <= at {
                return Err(Outcome::Malformed.into());
            }
            let roster: BTreeSet<_> = crate::space::roster(ctx, space)?
                .into_iter()
                .map(|m| m.principal)
                .collect();
            if !participants.is_subset(&roster) {
                return Err(Outcome::NotAdmitted.into());
            }
            if ctx.tx.exists(ROUND, &key(space, round))? {
                return Err(Outcome::CasConflict.into());
            }
            save_round(
                ctx,
                space,
                round,
                &CommitRevealRound::new(participants, commit_deadline, reveal_deadline)?,
            )?;
            ctx.tx.put(OWNER, &key(space, round), &sender)?;
        }
        Command::Commit { round: id, digest } => {
            let mut round = round(ctx, space, id)?;
            round.add_commitment(sender, digest, at)?;
            save_round(ctx, space, id, &round)?;
        }
        Command::Reveal {
            round: id,
            answer,
            nonce,
        } => {
            if answer.len() > 65536 {
                return Err(Outcome::Malformed.into());
            }
            let mut round = round(ctx, space, id)?;
            if round.phase() == rtk_delivery::RevealPhase::Committing {
                round.begin_reveal(at)?;
            }
            round.open(sender, answer, &nonce, at)?;
            save_round(ctx, space, id, &round)?;
        }
        Command::CreateWorkflow {
            workflow: id,
            steps,
        } => {
            if steps.is_empty() || steps.len() > 1024 {
                return Err(Outcome::Malformed.into());
            }
            if ctx.tx.exists(WORKFLOW, &key(space, id))? {
                return Err(Outcome::CasConflict.into());
            }
            for step in &steps {
                let request = crate::request::require(ctx.tx, space, step.request)?;
                crate::safety::boundary(ctx, space, step.request)?;
                if request.requester != sender
                    || request.header.statement.effect_class != Some(step.effect_class)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                // What became of the request since says nothing about whether it was open then. A
                // device that cannot tell holds it back.
                if !late
                    && (request.claim.is_some()
                        || request.result.is_some()
                        || crate::request_lifecycle::load(ctx, &request)?.state()
                            != rtk_delivery::RequestState::Submitted
                        || !crate::effect::unresolved_attempts(ctx, space, step.request)?
                            .is_empty())
                {
                    return Err(Outcome::PolicyDenied.into());
                }
            }
            let requests: Vec<_> = steps.iter().map(|step| step.request).collect();
            for request in &requests {
                if ctx.tx.exists(STEP_WORKFLOW, &key(space, *request))? {
                    return Err(Outcome::CasConflict.into());
                }
            }
            let workflow = Workflow::new(steps)?;
            for request in requests {
                ctx.tx.put(STEP_WORKFLOW, &key(space, request), &id)?;
            }
            ctx.tx.put(WORKFLOW, &key(space, id), &workflow)?;
            ctx.tx.put(OWNER, &key(space, id), &sender)?;
        }
        Command::BeginStep {
            workflow: id,
            request,
            generation,
            resume,
        } => {
            let andon = crate::andon::in_force(ctx.tx, space, sender)?;
            if andon.stop_execution || (!resume && andon.pause_dispatch) {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut graph = workflow(ctx, space, id)?;
            let held = crate::request::require(ctx.tx, space, request)?;
            // Whether whoever does the work may, that device asked before it said so, and asks again before
            // each effect. Here counts only what every member holds: not what this one waits for, burned
            // or consents to.
            crate::safety::boundary(ctx, space, request)?;
            let thread = held.header.statement.thread;
            let kind = rtk_types::Kind::Request;
            let authority = (record.policy)
                .posts(held.requester, &kind, thread, at)
                .then_some(())
                .ok_or(Outcome::PolicyDenied);
            let claim = claimed(ctx, space, request, device, generation, at)?;
            if resume {
                graph.resume(request, authority, &claim, device, generation, at)?;
            } else {
                graph.begin(request, authority, &claim, device, generation, at)?;
            }
            ctx.tx.put(WORKFLOW, &key(space, id), &graph)?;
        }
        Command::FinishStep {
            workflow: id,
            request,
            generation,
            outcome,
        } => {
            let claim = claimed(ctx, space, request, device, generation, at)?;
            let held = crate::request::require(ctx.tx, space, request)?;
            if matches!(held.result, Some((ResultStatus::Completed, _)))
                && held.header.statement.effect_class == Some(rtk_types::EffectClass::E3)
                && !crate::effect::unresolved_attempts(ctx, space, request)?.is_empty()
            {
                return Err(Outcome::OutcomeUnknown { reason: None }.into());
            }
            let actual = match held.result.clone() {
                Some((ResultStatus::Completed, _)) => None,
                Some((ResultStatus::Failed(outcome), _)) => Some(outcome),
                None => return Err(Outcome::DependencyMissing.into()),
            };
            let outcome = outcome.map(|outcome| crate::request::became(&held, outcome));
            if actual != outcome {
                return Err(Outcome::HeaderMismatch.into());
            }
            let mut graph = workflow(ctx, space, id)?;
            graph.check_execution(request, &claim, device, generation, at)?;
            graph.finish(request, outcome)?;
            ctx.tx.put(WORKFLOW, &key(space, id), &graph)?;
        }
        Command::CancelWorkflow {
            workflow: id,
            request,
        } => {
            owner(ctx, space, id, sender)?;
            if ctx
                .tx
                .get::<RequestId>(STEP_WORKFLOW, &key(space, request))?
                != Some(id)
            {
                return Err(Outcome::NotFound.into());
            }
            crate::safety::apply(
                ctx,
                space,
                sender,
                device,
                rtk_delivery::SafetyCommand::Cancel {
                    request,
                    cleanup: Vec::new(),
                    reason: "workflow cancellation".into(),
                },
                at,
            )?;
        }
        Command::Compensated {
            workflow: id,
            request,
        } => {
            owner(ctx, space, id, sender)?;
            let mut graph = workflow(ctx, space, id)?;
            graph.compensated(request)?;
            ctx.tx.put(WORKFLOW, &key(space, id), &graph)?;
        }
        Command::RegisterHistory { register, history } => {
            if !record.policy.holds_at(sender, "space:admin", ctx.now)
                || !crate::ops::is_register_name(&register)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            set_history(ctx.tx, space, &register, history)?;
        }
    }
    Ok(())
}

pub(crate) const HISTORY: &str = "register-history-mode";
pub(crate) type HistoryRules = std::collections::BTreeMap<String, rtk_delivery::RegisterHistory>;

fn set_history(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    register: &str,
    history: rtk_delivery::RegisterHistory,
) -> Result<()> {
    if !crate::ops::is_register_name(register) {
        return Err(Outcome::Malformed.into());
    }
    rtk_delivery::Register::with_history(register, history)?;
    let key = rtk_codec::to_vec(&(space, register))?;
    if history == rtk_delivery::RegisterHistory::All {
        tx.delete(HISTORY, &key)
    } else {
        tx.put(HISTORY, &key, &history)
    }
}

/// Rules are policy even for a register with no writes yet. RCE tuples start with
/// their first field, so this also finds rules written before handoffs carried them.
pub(crate) fn histories(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<HistoryRules> {
    let mut rules = HistoryRules::new();
    for (key, history) in tx.scan(HISTORY, &rtk_codec::to_vec(&space)?)? {
        let (_, register): (SpaceId, String) = rtk_codec::from_slice(&key)?;
        if history != rtk_delivery::RegisterHistory::All {
            rules.insert(register, history);
        }
    }
    Ok(rules)
}

pub(crate) fn replace_histories(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    rules: &HistoryRules,
) -> Result<()> {
    tx.delete_prefix(HISTORY, &rtk_codec::to_vec(&space)?)?;
    for (register, history) in rules {
        set_history(tx, space, register, *history)?;
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Admission,
        "replaced local register retention rules with the space snapshot",
        space
    );
    Ok(())
}

/// Whether the command in `body` takes work from somebody that was theirs to do: one that cancels steps,
/// and one that binds requests to a workflow, after which nobody carries one out before its turn.
pub(crate) fn takes_away(body: &[u8]) -> bool {
    rtk_codec::from_slice(body).is_ok_and(|command: Command| {
        matches!(
            command,
            Command::CreateWorkflow { .. } | Command::CancelWorkflow { .. }
        )
    })
}
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    header: &rtk_proto::PublicHeader,
    bytes: &[u8],
    at: Timestamp,
) -> Result<()> {
    let space = message.space;
    let device = header.sender_device;
    if let Some(rtk_proto::StateChange::Appoint(commitment)) = header.claimed_state_change {
        let (request, authority, opening): (RequestId, PrincipalId, [u8; 16]) =
            rtk_codec::from_slice(bytes)?;
        if header.subject_request() != request
            || commitment
                != rtk_retention::request::appointment(space, request, authority, opening)?
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        apply(
            ctx,
            space,
            sender,
            device,
            Command::AcceptanceAuthority { request, authority },
            at,
            false,
        )?;
        return ctx.tx.put(OPENING, &key(space, request), &opening);
    }
    let command = rtk_codec::from_slice(bytes)?;
    if matches!(command, Command::AcceptanceAuthority { .. }) {
        return Err(Outcome::HeaderMismatch.into());
    }
    // It may cancel a workflow whose beginning this device went on without. Then it cannot say yet what
    // that takes away.
    if let Command::CancelWorkflow { workflow, .. } = &command
        && !ctx.tx.exists(WORKFLOW, &key(space, *workflow))?
        && crate::missed::lacks_a_withdrawal_before(ctx.tx, message, sender)?
    {
        ctx.unjudged.set(true);
    }
    // A copy of what this device went on without.
    let late = message.seq <= crate::space::load(ctx.tx, space)?.cursor;
    apply(ctx, space, sender, device, command, at, late)
}

#[derive(Serialize, Deserialize)]
struct CausalWait {
    dependencies: Vec<MessageRef>,
    deadline: Timestamp,
}
pub(crate) fn wait_gate(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let Some(wait) = ctx
        .tx
        .get::<CausalWait>(WAIT, &crate::store::seq_key(message.space, message.seq))?
    else {
        return Ok(true);
    };
    let mut ready = true;
    for reference in wait.dependencies {
        let state = if crate::facts::burn_notice(ctx.tx, reference.space, reference.seq)?.is_some()
        {
            rtk_delivery::Dependency::Burned
        } else {
            match crate::receive::message(ctx.tx, reference.space, reference.seq)? {
                Some(held) if held.reference() != reference => rtk_delivery::Dependency::Unknown,
                Some(held) if held.status == crate::receive::MessageStatus::Burned => {
                    rtk_delivery::Dependency::Burned
                }
                Some(_) => rtk_delivery::Dependency::Arrived,
                None if ctx.tx.exists(
                    crate::store::kind::AHEAD,
                    &crate::store::seq_key(reference.space, reference.seq),
                )? =>
                {
                    rtk_delivery::Dependency::Pending
                }
                None => rtk_delivery::Dependency::Unknown,
            }
        };
        ready &= rtk_delivery::wait_for(ctx.now, wait.deadline, state)?;
    }
    Ok(ready)
}

impl Endpoint {
    /// Sequence a durable coordination transition. Its result becomes visible only after broker acceptance.
    pub async fn coordinate(&self, space: SpaceId, command: Command) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let thread = record.main_thread;
            // `apply` judges a step as every member does. What holds only this device's work, it asks
            // itself.
            if let Command::BeginStep {
                request, resume, ..
            } = command
            {
                let andon = crate::andon::on_own_work(ctx, space)?;
                if andon.stop_execution || (!resume && andon.pause_dispatch) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let held = crate::request::require(ctx.tx, space, request)?;
                if !resume {
                    crate::safety::require_current(ctx, &held)?;
                }
                let work = if resume {
                    crate::dispatch::revalidate_execution(ctx, &record, held.message())?
                } else if crate::safety::asked_before(ctx, held.message())? {
                    Err(Outcome::EpochStale)
                } else if !wait_gate(ctx, held.message())? {
                    Err(Outcome::DependencyMissing)
                } else {
                    crate::dispatch::revalidated(ctx, &record, held.message())?
                };
                work.map_err(SdkError::Outcome)?;
                crate::dispatch::retention_gate(ctx, held.message())?.map_err(SdkError::Outcome)?;
            }
            // Validate in a savepoint, then discard the preview: only sequence order mutates machines.
            ctx.tx
                .raw()
                .execute_batch("SAVEPOINT coordination_preview")?;
            let result = apply(
                ctx,
                space,
                ctx.principal()?,
                ctx.inner.device,
                command.clone(),
                ctx.now,
                false,
            );
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO coordination_preview; RELEASE coordination_preview")?;
            result?;
            if let Command::AcceptanceAuthority { request, authority } = command {
                let opening: [u8; 16] = ctx.random();
                let mut compose = Compose::new(
                    space,
                    thread,
                    Payload::Control(ControlPayload::Domain {
                        name: CONTROL.into(),
                        body: rtk_codec::to_vec(&(request, authority, opening))?,
                    }),
                );
                compose.request = Some(outbox::RequestHeader {
                    request_id: request,
                    parent: None,
                    // It ends an earlier appointment, and nobody may burn it.
                    op_class: rtk_types::OpClass::Control,
                    effect_class: None,
                    capability: None,
                    effect_key: None,
                });
                compose.state_change = Some((
                    rtk_proto::StateChange::Appoint(rtk_retention::request::appointment(
                        space, request, authority, opening,
                    )?),
                    Generation(0),
                ));
                return outbox::queue(ctx, compose);
            }
            outbox::queue(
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
    /// Read a round or workflow at the current time from its durable messages and deadlines.
    pub async fn coordination(&self, space: SpaceId, id: RequestId) -> Result<CoordinationView> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            if ctx.tx.exists(ROUND, &key(space, id))? {
                let mut round = round(ctx, space, id)?;
                let withheld = if round.phase() == rtk_delivery::RevealPhase::Closed {
                    ctx.tx
                        .get("round-withheld", &key(space, id))?
                        .unwrap_or_default()
                } else {
                    // Local expiry is a view so timely openings can still arrive during
                    // catch-up. Before the reveal deadline there is no withheld outcome.
                    round.close(ctx.now).unwrap_or_default()
                };
                Ok(CoordinationView::Round { round, withheld })
            } else {
                Ok(CoordinationView::Workflow(workflow(ctx, space, id)?))
            }
        })
        .await
    }
    /// Hold a message until all explicitly known sequenced references arrive, or its deadline. Unknown references are rejected when their space is not known locally (§6.6).
    pub async fn wait_for(
        &self,
        message: MessageRef,
        dependencies: Vec<MessageRef>,
        deadline: Timestamp,
    ) -> Result<bool> {
        self.run_changed(move |ctx| {
            if dependencies.is_empty() || dependencies.len() > 1024 || deadline <= ctx.now {
                return Err(Outcome::DependencyMissing.into());
            }
            for reference in &dependencies {
                crate::space::find(ctx.tx, reference.space)?.ok_or(Outcome::DependencyMissing)?;
                if reference.seq.0 == 0
                    || *reference == message
                    || (reference.space == message.space && reference.seq >= message.seq)
                {
                    return Err(Outcome::DependencyMissing.into());
                }
            }
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if held.reference() != message {
                return Err(Outcome::TargetMismatch.into());
            }
            ctx.tx.put(
                WAIT,
                &crate::store::seq_key(message.space, message.seq),
                &CausalWait {
                    dependencies,
                    deadline,
                },
            )?;
            wait_gate(ctx, message)
        })
        .await
    }
}

pub(crate) fn reconciled(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    resolution: rtk_proto::Resolution,
) -> Result<()> {
    for (key, mut graph) in ctx.tx.scan::<Workflow>(WORKFLOW, space.as_bytes())? {
        if graph.state(request) == Some(rtk_delivery::WorkflowStepState::OutcomeUnknown) {
            graph.reconciled(request, resolution)?;
            ctx.tx.put(WORKFLOW, &key, &graph)?;
        }
    }
    Ok(())
}

impl Endpoint {
    /// Operate the broker's journaled rotating send grant, waiting until its new policy fence is installed locally (§6.6).
    pub async fn floor(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        action: rtk_broker::floor::FloorAction,
    ) -> Result<rtk_broker::floor::FloorStatus> {
        let mut changes = self.changes();
        let budget = std::time::Duration::from_secs(15);
        let result: rtk_broker::floor::FloorStatus = client
            .request(&rtk_broker::floor::FloorChange { space, action }, budget)
            .await?;
        tokio::time::timeout(budget, async {
            loop {
                if self
                    .run(move |ctx| {
                        crate::space::header_generation(ctx.tx, &crate::space::load(ctx.tx, space)?)
                    })
                    .await?
                    >= result.generation
                {
                    return Ok::<(), SdkError>(());
                }
                changes
                    .changed()
                    .await
                    .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
            }
        })
        .await
        .map_err(|_| SdkError::Outcome(Outcome::TimedOut))??;
        Ok(result)
    }
}

/// Requests bound to a workflow execute only inside their sequenced step. This gate is shared by tool calls and EffectRunner (§6.6).
pub(crate) fn execution_gate(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    let Some(id) = ctx
        .tx
        .get::<RequestId>(STEP_WORKFLOW, &key(space, request))?
    else {
        return Ok(());
    };
    let graph = workflow(ctx, space, id)?;
    if graph.state(request) != Some(rtk_delivery::WorkflowStepState::Executing) {
        return Err(Outcome::DependencyMissing.into());
    }
    let held = crate::request::require(ctx.tx, space, request)?;
    let generation = held
        .claim
        .ok_or(SdkError::Outcome(Outcome::Fenced))?
        .generation;
    let claim = claimed(ctx, space, request, ctx.inner.device, generation, ctx.now)?;
    graph.check_execution(request, &claim, ctx.inner.device, generation, ctx.now)?;
    Ok(())
}
/// Dispatch may brief a ready step; execution still needs BeginStep, its live claim and a fresh authority check.
pub(crate) fn dispatch_ready(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    let Some(id) = ctx
        .tx
        .get::<RequestId>(STEP_WORKFLOW, &key(space, request))?
    else {
        return Ok(true);
    };
    let graph = workflow(ctx, space, id)?;
    Ok(graph.ready(request)
        || graph.state(request) == Some(rtk_delivery::WorkflowStepState::Executing))
}
