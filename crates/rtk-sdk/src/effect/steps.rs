//! One claimed request whose external effects are its steps (PRD §10.3 "effect identity", §7.11
//! "Using a secret" step 4). A confined run asks once, and each use it makes is an effect of its
//! own under that request: its own effect ID, outside key, attempt and outcome. Before the call only
//! the attempt's append is waited for. The outcome follows once whoever asked has the answer.
//!
//! A step is named after its one attempt, so whoever holds the record can tell which it is. It is
//! never tried again, here or on another device: the tool that asked is gone. After a crash each
//! step without an outcome stays unknown by itself, until a reconciler decides about it.
use super::*;

/// The operation whose requests have steps.
pub(super) const STEPPED: &str = "secret.use";

/// Whether `effect` is the step of `request` that `attempt` is the one attempt of.
pub(crate) fn is_step(
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
    effect: EffectId,
) -> bool {
    rtk_crypto::effect_id(&space, &request, attempt.as_bytes()) == effect
}

/// Whether `effect` is `request`'s own effect or, by `attempt`, a step of it.
pub(crate) fn belongs(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
    effect: EffectId,
) -> Result<bool> {
    Ok(is_step(space, request, attempt, effect)
        || effect == crate::outbound::effect_id(ctx.tx, space, request)?)
}

/// Every step's attempt known here, from the journal and by the copies of other executors.
pub(super) fn attempts(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Vec<Signed<AttemptRecord>>> {
    let mut steps: Vec<Signed<AttemptRecord>> = Vec::new();
    if crate::request::load(ctx.tx, space, request)?.is_none_or(|held| held.op != STEPPED) {
        return Ok(steps);
    }
    for kind in [crate::evidence::ATTEMPT, kind::ATTEMPT_COPY] {
        for (_, record) in ctx.tx.scan::<Signed<AttemptRecord>>(kind, &[])? {
            let attempt = &record.statement;
            if attempt.request_id == request
                && is_step(space, request, attempt.attempt_id, attempt.effect_id)
                && steps
                    .iter()
                    .all(|known| known.statement.attempt_id != attempt.attempt_id)
            {
                verify_stored_attempt(ctx, &record)?;
                steps.push(record);
            }
        }
    }
    steps.sort_by_key(|record| (record.statement.time, record.statement.attempt_id));
    Ok(steps)
}

/// The step a reconciler decides about next: the earliest whose outcome nobody knows.
pub(super) fn open(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<AttemptId>> {
    let steps = attempts(ctx, space, request)?;
    if steps.is_empty() {
        return Ok(None);
    }
    let unresolved = unresolved_attempts(ctx, space, request)?;
    Ok(steps
        .iter()
        .map(|record| record.statement.attempt_id)
        .find(|attempt| unresolved.contains(attempt)))
}

/// Whether this process still makes the step or records how it ended.
pub(super) fn under_way(ctx: &Ctx<'_>, attempt: AttemptId) -> bool {
    ctx.inner
        .step_receipts
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(&attempt)
}

/// A journaled step while its call is under way, for the custodian's proof.
#[derive(Clone)]
pub(crate) struct Receipt {
    pub journaled: JournaledAttempt,
    pub args: Zeroizing<Vec<u8>>,
}
/// The steps this process has not settled yet. One has a receipt once it is in the journal.
pub(crate) type Receipts = std::sync::Mutex<BTreeMap<AttemptId, Option<Receipt>>>;

/// Keeps a step among those under way. When it is dropped, also because the run was cancelled in
/// the middle of a call, a step without an outcome is one that nobody knows the end of.
struct UnderWay(Endpoint, AttemptId);
impl UnderWay {
    fn new(endpoint: &Endpoint, attempt: AttemptId) -> Self {
        let way = Self(endpoint.clone(), attempt);
        way.set(None);
        way
    }
    fn set(&self, receipt: Option<Receipt>) {
        self.0
            .inner
            .step_receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(self.1, receipt);
    }
}
impl Drop for UnderWay {
    fn drop(&mut self) {
        self.0
            .inner
            .step_receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.1);
    }
}

/// A claimed request that is carried out step by step.
pub struct Steps {
    runner: EffectRunner,
    held: RequestRecord,
    generation: Generation,
    usable_until: Timestamp,
    effect_key: EffectKey,
    /// Each step that is not settled yet holds it for reading.
    open: Arc<tokio::sync::RwLock<()>>,
}

/// What became of one step.
pub struct Step {
    /// The answer, or why nothing left this device.
    pub result: Result<CallResult>,
    /// What is still to be recorded, by [`Steps::settle`], once the attempt was sent to the journal.
    pub unsettled: Option<Unsettled>,
}
impl Step {
    fn not_begun(error: impl Into<SdkError>) -> Self {
        Self {
            result: Err(error.into()),
            unsettled: None,
        }
    }
}

/// An attempt whose outcome is not in the journal yet.
pub struct Unsettled {
    way: UnderWay,
    _open: tokio::sync::OwnedRwLockReadGuard<()>,
    record: Signed<AttemptRecord>,
    position: Option<Seq>,
    status: OutcomeStatus,
    response: ExternalResponse,
}
impl Unsettled {
    /// Something that belongs to the use could not be recorded, so nobody can rely on how it ended.
    pub fn in_doubt(&mut self) {
        self.status = OutcomeStatus::Unknown;
    }
}

impl EffectRunner {
    /// Carry out the steps of `request`, which this device claimed.
    pub async fn steps(&self, space: SpaceId, request: RequestId) -> Result<Steps> {
        let held = self.request_record(space, request).await?;
        let claim = held.claim.ok_or(Outcome::Fenced)?;
        if held.op != STEPPED || held.history_only || claim.device != self.endpoint.device() {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Steps {
            runner: Self::new(self.endpoint.clone()),
            generation: claim.generation,
            usable_until: claim.expires().min(held.deadline),
            effect_key: self.effect_key(space, request).await?,
            open: Default::default(),
            held,
        })
    }
}

impl EffectRunner {
    /// The permit of this device's step `attempt`, to ask by its external key how it ended. None
    /// where somebody knows, or this principal may not decide.
    pub async fn open_step(
        &self,
        space: SpaceId,
        request: RequestId,
        attempt: AttemptId,
    ) -> Result<Option<EffectPermit>> {
        let key = match self.effect_key(space, request).await {
            Ok(key) => key,
            // Nobody can say any more what the outside knows it by.
            Err(SdkError::Outcome(Outcome::TargetBurned)) => return Ok(None),
            Err(error) => return Err(error),
        };
        self.endpoint
            .run(move |ctx| {
                let Some(record) = attempts(ctx, space, request)?
                    .into_iter()
                    .find(|record| record.statement.attempt_id == attempt)
                else {
                    return Ok(None);
                };
                let own =
                    crate::device_rotation::signed_here(ctx, record.statement.executor, &record)?;
                let step = record.statement;
                if !own
                    || under_way(ctx, attempt)
                    || !holds_reconcile(ctx, space)?
                    || !unresolved_attempts(ctx, space, request)?.contains(&attempt)
                {
                    return Ok(None);
                }
                Ok(Some(EffectPermit {
                    class: match step.effect_class {
                        EffectClass::E2 => rtk_proto::ExternalClass::E2,
                        EffectClass::E3 => rtk_proto::ExternalClass::E3,
                        EffectClass::E1 => return Ok(None),
                    },
                    space,
                    request,
                    effect: step.effect_id,
                    attempt,
                    ext_key: ExtKey(rtk_crypto::ext_key(&key, &step.effect_id, 0)),
                    claim_generation: step.claim_generation,
                    executor: step.executor,
                    disclosure: None,
                }))
            })
            .await
    }

    /// Record what was shown about the step `asked` was given out for. False where somebody
    /// decided about it meanwhile.
    pub async fn settle_step(
        &self,
        client: &BrokerClient,
        asked: &EffectPermit,
        shown: Shown,
    ) -> Result<bool> {
        let (space, request) = (asked.space, asked.request);
        let _guard = self.lock(space, request).await;
        if self
            .open_step(space, request, asked.attempt)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        let (attempt, how) = (Some(asked.attempt), shown.resolution);
        self.settle(client, space, request, attempt, how, shown.note, None)
            .await?;
        Ok(true)
    }
}

impl Steps {
    pub fn request(&self) -> RequestId {
        self.held.request_id()
    }

    /// Whether the claim and the deadline leave time for another step.
    pub fn usable(&self, now: Timestamp) -> bool {
        now.saturating_add(DurationMs::from_mins(1)) < self.usable_until
    }

    /// Journal one use with the arguments `args`, and make it.
    pub async fn step<S: ExternalSystem>(
        &self,
        client: &BrokerClient,
        args: &[u8],
        system: &S,
    ) -> Step {
        let open = self.open.clone().read_owned().await;
        let prepared = match self.prepare(args, system).await {
            Ok(prepared) => prepared,
            Err(error) => return Step::not_begun(error),
        };
        let (mut machine, event, record, target, uses) = prepared;
        let mut unsettled = Unsettled {
            _open: open,
            way: UnderWay::new(&self.runner.endpoint, record.statement.attempt_id),
            record,
            position: None,
            // Until the call starts, nothing left this device.
            status: OutcomeStatus::FailedDefinite,
            response: ExternalResponse::none(),
        };
        let permit = self
            .journal(
                client,
                args,
                &mut machine,
                event,
                &mut unsettled,
                target,
                uses,
            )
            .await;
        let result = match permit {
            Ok(permit) => {
                let result = system.call(&permit, &self.held.op, args).await;
                (unsettled.status, unsettled.response) = match &result {
                    CallResult::Done(response) => (OutcomeStatus::Done, response.clone()),
                    CallResult::Refused(response) => {
                        (OutcomeStatus::FailedDefinite, response.clone())
                    }
                    CallResult::NotSent => {
                        (OutcomeStatus::FailedDefinite, ExternalResponse::none())
                    }
                    CallResult::Ambiguous(response) => (OutcomeStatus::Unknown, response.clone()),
                };
                match rtk_env::failpoint!("executor.pb3") {
                    Ok(()) => Ok(result),
                    // As after a crash here: nobody saw the answer.
                    Err(error) => {
                        unsettled.status = OutcomeStatus::Unknown;
                        unsettled.response = ExternalResponse::none();
                        Err(error.into())
                    }
                }
            }
            Err(error) => Err(error),
        };
        // The journal may have taken an attempt whose answer was lost. One it refused is not there.
        let taken = unsettled.position.is_some()
            || matches!(&result, Err(SdkError::Outcome(Outcome::JournalUnavailable)));
        Step {
            result,
            unsettled: taken.then_some(unsettled),
        }
    }

    /// Everything an attempt needs is decided and signed before the journal is asked.
    #[allow(clippy::type_complexity)]
    async fn prepare<S: ExternalSystem>(
        &self,
        args: &[u8],
        system: &S,
    ) -> Result<(
        EffectMachine,
        EvidenceEvent,
        Signed<AttemptRecord>,
        String,
        Option<[u8; 32]>,
    )> {
        let endpoint = &self.runner.endpoint;
        let (space, request) = (self.held.space, self.request());
        let held = self.held.clone();
        let exact = Zeroizing::new(args.to_vec());
        let attempt_id = endpoint
            .run(move |ctx| {
                crate::facts::require_fresh_in(ctx, space)?;
                // An approval is for the exact content of a request of its own.
                let record = space::load(ctx.tx, space)?;
                if !crate::approval::plan(ctx, &record, &held, &held.op, &exact)?.is_empty() {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok(AttemptId::from_bytes(ctx.random::<16>()))
            })
            .await?;
        rtk_env::log::link(Some(request), Some(attempt_id), Some(self.held.message()));
        let checks = self.runner.checks_of(&self.held, false).await?;
        let effect = rtk_crypto::effect_id(&space, &request, attempt_id.as_bytes());
        let classification = self
            .runner
            .classification(&self.held.op, system.declaration())
            .await?;
        let mut machine = EffectMachine::new(effect, request, classification)?;
        let target = system.target().to_owned();
        let uses = system.uses(None, &self.held.op, args).await;
        let bound = bound_target(&target, uses.as_ref());
        let now = endpoint.now();
        let record = Signed::sign(
            AttemptRecord {
                attempt_id,
                effect_id: effect,
                request_id: request,
                claim_generation: self.generation,
                effect_class: classification.class(),
                executor: endpoint.device(),
                time: now,
                disclosure_ref: None,
                args_commitment: rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
                    &self.effect_key,
                    &self.held.op,
                    args,
                    &*bound,
                    &effect,
                )?),
            },
            endpoint.keys().signing(),
        )?;
        let event = machine.prepare(
            AttemptEvent::new(record.clone(), None, BTreeSet::new())?,
            &self.runner.binding_of_self(),
            &self.effect_key,
            &self.held.op,
            args,
            &*bound,
            &checks,
            now,
        )?;
        drop(bound);
        Ok((machine, event, record, target, uses))
    }

    /// The one wait before a call: the attempt's durable append.
    #[allow(clippy::too_many_arguments)]
    async fn journal(
        &self,
        client: &BrokerClient,
        args: &[u8],
        machine: &mut EffectMachine,
        event: EvidenceEvent,
        unsettled: &mut Unsettled,
        target: String,
        uses: Option<[u8; 32]>,
    ) -> Result<EffectPermit> {
        let space = self.held.space;
        let dedup = event.dedup_key()?;
        rtk_env::failpoint!("executor.pb1")?;
        let (journaled, ack) = self.runner.append(client, space, event, None).await?;
        machine.journal_result(dedup, journaled)?;
        let ack = ack.ok_or(Outcome::JournalUnavailable)?;
        unsettled.position = Some(Seq(ack.position));
        let record = &unsettled.record;
        unsettled.way.set(Some(Receipt {
            journaled: JournaledAttempt {
                event: AttemptEvent::new(record.clone(), None, BTreeSet::new())?,
                position: ack.position,
                commit: ack.commit.ok_or(Outcome::JournalUnavailable)?,
                epoch: 0,
                target,
                uses,
            },
            args: Zeroizing::new(args.to_vec()),
        }));
        rtk_env::failpoint!("executor.pb2")?;
        // What was stopped or withdrawn while the journal wrote does not start.
        let checks = self.runner.checks_of(&self.held, false).await?;
        let started = machine.start_call(&self.effect_key, &checks, self.runner.endpoint.now())?;
        let statement = &record.statement;
        Ok(EffectPermit {
            class: match statement.effect_class {
                EffectClass::E2 => rtk_proto::ExternalClass::E2,
                EffectClass::E3 => rtk_proto::ExternalClass::E3,
                EffectClass::E1 => return Err(Outcome::PolicyDenied.into()),
            },
            space,
            request: statement.request_id,
            effect: statement.effect_id,
            attempt: statement.attempt_id,
            ext_key: started.ext_key,
            claim_generation: statement.claim_generation,
            executor: statement.executor,
            disclosure: None,
        })
    }

    /// Record how a step ended: the members' copy of its attempt, the sealed details and the
    /// journal's outcome. Whoever asked for the use has the answer by now.
    pub async fn settle(&self, client: &BrokerClient, step: Unsettled) -> Result<()> {
        let endpoint = &self.runner.endpoint;
        let (space, thread) = (self.held.space, self.held.header.statement.thread);
        let attempt = step.record.statement.clone();
        if let Some(position) = step.position {
            let copy = step.record.clone();
            endpoint
                .run(move |ctx| {
                    let key = crate::evidence::outcome_key(space, copy.statement.attempt_id);
                    ctx.tx.put(crate::evidence::ATTEMPT, &key, &copy)?;
                    ctx.tx.put("attempt-position", &key, &position)
                })
                .await?;
            let copy = Payload::Control(ControlPayload::Attempt(step.record.clone()));
            endpoint.send(Compose::new(space, thread, copy)).await?;
        }
        let mut sealed = Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::OutcomeDetails {
                attempt_id: attempt.attempt_id,
                details: rtk_codec::to_vec(&step.response)?,
            }),
        );
        sealed.audience = self.held.audience();
        let id = endpoint.send(sealed).await?;
        let details = client.wait_accepted(id, WAIT).await?;
        let outcome = Signed::sign(
            OutcomeRecord {
                attempt_id: attempt.attempt_id,
                effect_id: attempt.effect_id,
                request_id: attempt.request_id,
                claim_generation: attempt.claim_generation,
                executor: attempt.executor,
                time: endpoint.now(),
                status: step.status,
                details_seq: Some(details),
                disclosure_state: None,
            },
            endpoint.keys().signing(),
        )?;
        rtk_env::failpoint!("executor.pb4")?;
        let event = EvidenceEvent::Outcome(outcome.clone());
        let mut tries = 0;
        loop {
            // The same event each time: the journal takes it once.
            match self
                .runner
                .append(client, space, event.clone(), None)
                .await?
                .0
            {
                JournalResult::DurableApplied => break,
                JournalResult::Fenced => return Err(Outcome::Fenced.into()),
                JournalResult::Unavailable if tries < 3 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_secs(tries)).await;
                }
                JournalResult::Unavailable => return Err(Outcome::JournalUnavailable.into()),
            }
        }
        endpoint
            .run(move |ctx| {
                let key = crate::evidence::outcome_key(space, attempt.attempt_id);
                ctx.tx.put(crate::evidence::OUTCOME, &key, &outcome)?;
                if outcome.statement.status == OutcomeStatus::Unknown {
                    keep_effect_receipt(
                        ctx,
                        space,
                        attempt.attempt_id,
                        attempt.effect_id,
                        rtk_proto::ReceiptKind::OutcomeUnknown,
                    )?;
                }
                Ok(())
            })
            .await
    }

    /// Close the request once each of its steps is settled or given up. How each step ended is in the journal by itself.
    pub async fn finish(&self) -> Result<()> {
        // The journal takes no outcome under a request that has ended.
        let _open = self.open.write().await;
        let (space, request) = (self.held.space, self.request());
        let (thread, generation) = (self.held.header.statement.thread, self.generation);
        self.runner
            .endpoint
            .run_changed(move |ctx| {
                crate::ops::queue_result(
                    ctx,
                    space,
                    thread,
                    rtk_proto::ResultPayload {
                        request,
                        output_unavailable: true,
                        status: ResultStatus::Completed,
                        output: Vec::new(),
                        possible_duplicates: 0,
                    },
                    Some(generation),
                    None,
                    None,
                )
                .map(|_| ())
            })
            .await
    }
}
