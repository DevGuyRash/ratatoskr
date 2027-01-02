//! Settling an effect whose outcome is unknown by what somebody who knows it says (PRD §10.2,
//! §10.6): the custodian that made the call, or the outside system asked by the effect's own
//! external key. The asker gets the key from [`EffectRunner::open_question`] and hands what it
//! was shown to [`EffectRunner::settle_shown`].
//!
//! Nothing here calls the outside system for the effect again. A settlement is the ordinary signed
//! resolution of a reconciler: it needs `reconcile` in the space, and whatever a token alone may
//! not settle (§20.1) stays open for a person.
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ExtensionLookup {
    prefix: [u8; 32],
    pub destination: [u8; 32],
    pub retention: DurationMs,
    pub shown: Option<Resolution>,
    // In memory until PB1. The attempt log never owns the saved input.
    #[serde(skip)]
    pub replay: Option<Replay>,
}

// The control may outlive the request. Losing the request's effect key
// must also make the saved body unreadable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Replay {
    pub source: RequestId,
    pub remaining: u32,
    pub nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

pub(super) fn replay_key(key: &EffectKey, effect: EffectId) -> Result<rtk_crypto::AeadKey> {
    let mut bytes = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        effect.as_bytes(),
        key.expose_secret(),
        b"rtk-sdk.extension-replay/1",
        bytes.as_mut(),
    )?;
    Ok(rtk_crypto::AeadKey::from_bytes(bytes))
}

impl ExtensionLookup {
    pub(super) fn new(prefix: &str, retention: DurationMs, destination: [u8; 32]) -> Self {
        Self {
            prefix: rtk_crypto::sha256(prefix.as_bytes()),
            retention,
            destination,
            shown: None,
            replay: None,
        }
    }

    pub(super) fn target(&self) -> String {
        format!(
            "extension/1/{}/{}/{}",
            hex(&self.prefix),
            self.retention.as_millis(),
            hex(&self.destination)
        )
    }
}

pub(crate) const EXTENSION_TARGET_CONTROL: &str = "rtk-sdk.extension-target";

pub(super) fn target_key(space: SpaceId, executor: DeviceId, attempt: AttemptId) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        executor.as_bytes(),
        attempt.as_bytes(),
    ]
    .concat()
}

/// What showed how an attempt ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// What it settles the attempt as.
    pub resolution: Resolution,
    /// What the call returned, for one that is confirmed as done.
    pub response: Option<ExternalResponse>,
    /// What was asked and what it said. It goes into the space, sealed, with the resolution.
    pub note: String,
}

/// Only an open question can supply replay input. A restore mark admits
/// positive E2 evidence but neither a retry nor a token-only reconciliation.
pub(super) enum Question {
    Open,
    Settled(Resolution),
    LookupOnly,
}

impl EffectRunner {
    /// The permit of this device's attempt (or an adopted extension attempt), to ask
    /// by its external key how it ended. An extension may need the response
    /// even after settlement. None where no answer is needed or allowed, a
    /// later one is known, the evidence has or may have a gap, a person decides, or this principal
    /// does not hold `reconcile`.
    pub async fn open_question(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<EffectPermit>> {
        let Ok(_guard) = self.effect_lock(space, request).try_lock_owned() else {
            return Ok(None);
        };
        self.question(client, space, request)
            .await
            .map(|q| q.map(|(permit, _)| permit))
    }

    /// Settle the attempt `asked` was given out for as `shown`. Says whether it did: not where the
    /// question is no longer the same one.
    pub async fn settle_shown(
        &self,
        client: &BrokerClient,
        asked: &EffectPermit,
        shown: Shown,
    ) -> Result<bool> {
        let (space, request) = (asked.space, asked.request);
        let _guard = self.lock(space, request).await;
        let Some((now, question)) = self.question(client, space, request).await? else {
            return Ok(false);
        };
        if now.attempt != asked.attempt
            || now.ext_key != asked.ext_key
            || matches!(question, Question::Settled(decision) if decision != shown.resolution)
        {
            return Ok(false);
        }
        let mut log = self.log(space, request).await?;
        if let Some(contract) = &mut log.extension {
            if (shown.resolution == Resolution::ConfirmedDone) != shown.response.is_some() {
                return Err(Outcome::Malformed.into());
            }
            if matches!(question, Question::LookupOnly) {
                let Some(response) = shown.response else {
                    return Ok(false);
                };
                return self
                    .record_extension_lookup(client, log, asked, response)
                    .await;
            }
            if shown.resolution == Resolution::ConfirmedNotDone {
                // A forgotten key cannot prove absence. Count from the first attempt,
                // including earlier sends and other holders, never the last retry.
                if !self
                    .within_retention(
                        space,
                        request,
                        log.effect,
                        contract.retention,
                        Some(asked.attempt),
                    )
                    .await?
                {
                    return Ok(false);
                }
            }
            contract.shown = Some(shown.resolution);
            log.show_answer(shown.response);
            self.save(&mut log).await?;
        } else if let Some(response) = shown.response {
            // First, so that whoever reads the effect as done finds what it returned.
            log.show_answer(Some(response));
            self.save(&mut log).await?;
        }
        // The original decision stands. Recording a second resolution could
        // advance the attempt epoch twice for a single confirmed absence.
        if matches!(question, Question::Settled(_)) {
            return Ok(true);
        }
        self.settle(
            client,
            space,
            request,
            Some(asked.attempt),
            shown.resolution,
            shown.note,
            None,
        )
        .await?;
        Ok(true)
    }

    /// Close the request `asked` was given out for, where the journal shows that its effect
    /// happened and nobody can say any more what it returned. Its result says exactly that. Says
    /// whether the question was still that one.
    pub async fn close_without_answer(
        &self,
        client: &BrokerClient,
        asked: &EffectPermit,
    ) -> Result<bool> {
        let (space, request) = (asked.space, asked.request);
        let _guard = self.lock(space, request).await;
        let Some((now, Question::Settled(Resolution::ConfirmedDone))) =
            self.question(client, space, request).await?
        else {
            return Ok(false);
        };
        let mut log = self.log(space, request).await?;
        let Some(contract) = &mut log.extension else {
            return Ok(false);
        };
        if now.attempt != asked.attempt || now.ext_key != asked.ext_key {
            return Ok(false);
        }
        contract.shown = Some(Resolution::ConfirmedDone);
        self.save(&mut log).await?;
        Ok(true)
    }

    /// §19 step 4. Journal a provider's positive answer under this holder's
    /// own fence, against the original signed attempt. No new attempt.
    async fn record_extension_lookup(
        &self,
        client: &BrokerClient,
        mut log: AttemptLog,
        asked: &EffectPermit,
        response: ExternalResponse,
    ) -> Result<bool> {
        let held = self.request_record(log.space, log.request).await?;
        let contract = log.extension.as_ref().ok_or(Outcome::Fenced)?;
        let target = contract.target();
        let declaration = ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: contract.retention,
            duplicate_tolerant: false,
        };
        let classification = self.classification(&held.op, declaration).await?;
        self.adopt_resolutions(&mut log).await?;
        let record = log.record.clone().ok_or(Outcome::Fenced)?;
        let mut machine = self
            .machine(&log, classification, Some(record.statement.attempt_id))
            .await?;
        let signer = self.binding(record.statement.executor, &record).await?;
        let action = machine.recover(
            record,
            None,
            &signer,
            &held.op,
            self.args(log.space, log.request).await?.as_slice(),
            target.as_str(),
            false,
            &self.effect_key(log.space, log.request).await?,
        )?;
        if action != RecoveryAction::Lookup(asked.ext_key) {
            return Ok(false);
        }
        let details = self
            .seal_details(client, Some(&held), &log, asked.attempt, &response)
            .await?;
        let checks = self.checks(&held, &log).await?;
        let outcome = machine.record_lookup(
            LookupResult::Found,
            Some(details),
            &checks,
            self.endpoint.now(),
        )?;
        log.evidence_gap = true;
        self.persist_outcome(client, &held, &mut log, &mut machine, outcome, response)
            .await?;
        Ok(true)
    }

    /// Drop a legacy secret creation's sealed recovery copy after installation or
    /// termination (§10.6). This changes no attempt, outcome, or reconciliation decision.
    pub async fn forget_exchange_response(&self, space: SpaceId, request: RequestId) -> Result<()> {
        let _guard = self.lock(space, request).await;
        let device = self.endpoint.device();
        self.endpoint
            .run(move |ctx| {
                let Some(mut log) = read_log(ctx, &log_key(space, request))? else {
                    return Ok(());
                };
                if log
                    .response
                    .as_ref()
                    .is_none_or(|response| response.body.is_empty())
                    || standing(ctx, space, request)? != EffectStanding::Done
                {
                    return Ok(());
                }
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.op != "secret.create"
                    || held.requester != ctx.principal()?
                    || held.header.statement.sender_device != device
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                log.show_answer(None);
                persist_log(ctx, &mut log)
            })
            .await
    }

    /// What this device holds of the response of an effect that happened.
    pub async fn done_response(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<ExternalResponse>> {
        self.endpoint
            .run(move |ctx| {
                if standing(ctx, space, request)? != EffectStanding::Done {
                    return Ok(None);
                }
                Ok(read_log(ctx, &log_key(space, request))?.and_then(|log| log.answer().cloned()))
            })
            .await
    }

    /// The caller holds the effect's lock.
    pub(super) async fn question(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<(EffectPermit, Question)>> {
        let Some(log) = self.held_log(space, request).await? else {
            return Ok(None);
        };
        // Where an effect may be repeated, what became of its last attempt says nothing about the
        // ones before it.
        let Some(record) = log
            .record
            .clone()
            .filter(|r| log.duplicates == 0 || r.statement.effect_class == EffectClass::E2)
        else {
            return Ok(None);
        };
        let attempt = record.statement.attempt_id;
        if (!self.made_here(&record).await? && log.extension.is_none())
            || self.latest_attempt(space, request).await? != Some(attempt)
        {
            return Ok(None);
        }
        let open = self
            .endpoint
            .run({
                let log = log.clone();
                move |ctx| {
                    // The ordinary adapter may continue an unanswered call.
                    // A retired space grants only check_original's read.
                    Ok(!crate::succession::retired(ctx.tx, space)?
                        && holds_reconcile(ctx, space)?
                        && (log.extension.is_some()
                            || matches!(
                                local_standing(ctx, &log, false)?,
                                Standing::Unknown { gap: false }
                            )))
                }
            })
            .await?;
        // Refresh the journal before accepting a settlement or a fresh answer.
        if !open {
            return Ok(None);
        }
        let whole = client.evidence_is_whole(space, request).await;
        let marked = log.extension.is_some() && self.marked(space, request).await?;
        if !whole && !marked {
            return Ok(None);
        }
        let settled = if log.extension.is_some() {
            if log.result.is_some()
                || (log.evidence_gap && !marked)
                || self.endpoint.broker_regressed()
            {
                return Ok(None);
            }
            let held = self.request_record(space, request).await?;
            if held.result.is_some()
                || !held.claim.is_some_and(|claim| {
                    claim.device == self.endpoint.device()
                        && claim.generation == log.claim_generation
                        && claim.expires() > self.endpoint.now()
                })
                || self.latest_attempt(space, request).await? != Some(attempt)
                || !self
                    .endpoint
                    .run({
                        let log = log.clone();
                        move |ctx| {
                            if marked {
                                return may_confirm_lookup(ctx, space, request, attempt);
                            }
                            covered(ctx, &log)
                        }
                    })
                    .await?
            {
                return Ok(None);
            }
            if marked {
                return Ok(self
                    .permit_by_key(&log, attempt)
                    .await?
                    .map(|permit| (permit, Question::LookupOnly)));
            }
            self.endpoint
                .run(move |ctx| recovered_decision(ctx, space, request, attempt))
                .await?
        } else {
            None
        };
        if settled.is_none()
            && self
                .endpoint
                .run({
                    let log = log.clone();
                    move |ctx| {
                        let review = if log.extension.is_some() {
                            lookup_needs_person(ctx, space, request, attempt)?
                        } else {
                            needs_person(ctx, space, request, Some(attempt))?
                        };
                        Ok(review
                            || !matches!(
                                local_standing(ctx, &log, false)?,
                                Standing::Unknown { gap: false }
                            ))
                    }
                })
                .await?
        {
            return Ok(None);
        }
        if let Some(decision) = settled {
            // PB4 has already sequenced the response. A negative or abandoned
            // decision also stands on its own, even if no body survives.
            let response = self
                .endpoint
                .run(move |ctx| {
                    if decision == Resolution::ConfirmedDone {
                        recorded_answer(ctx, space, &record.statement)
                    } else {
                        recorded_response(ctx, space, &record.statement)
                    }
                })
                .await?;
            if response.is_some() || decision != Resolution::ConfirmedDone {
                let mut log = log;
                if let Some(contract) = &mut log.extension {
                    contract.shown = Some(decision);
                    log.show_answer(response);
                    self.save(&mut log).await?;
                }
                return Ok(None);
            }
        }
        Ok(self
            .permit_by_key(&log, attempt)
            .await?
            .map(|permit| (permit, settled.map_or(Question::Open, Question::Settled))))
    }

    /// The permit of this device's own latest attempt, whatever was recorded or decided about it,
    /// to ask whoever made the call what they hold. None where no attempt was made here, or a burn
    /// took the key.
    pub async fn attempt_permit(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<EffectPermit>> {
        let Some(log) = self.held_log(space, request).await? else {
            return Ok(None);
        };
        match &log.record {
            Some(record) if self.made_here(record).await? => {
                let attempt = record.statement.attempt_id;
                self.permit_by_key(&log, attempt).await
            }
            _ => Ok(None),
        }
    }

    async fn made_here(&self, record: &Signed<AttemptRecord>) -> Result<bool> {
        let record = record.clone();
        self.endpoint
            .run(move |ctx| {
                let executor = record.statement.executor;
                crate::device_rotation::signed_here(ctx, executor, &record)
            })
            .await
    }

    pub(super) async fn permit_by_key(
        &self,
        log: &AttemptLog,
        attempt: AttemptId,
    ) -> Result<Option<EffectPermit>> {
        let (space, request) = (log.space, log.request);
        let effect = log.effect;
        let epoch = self
            .endpoint
            .run(move |ctx| {
                let mut machine = EffectMachine::new(effect, request, classify_operation(None)?)?;
                attempt_round(ctx, space, request, &mut machine, Some(attempt))
            })
            .await?;
        let key = match self.effect_key(space, request).await {
            Ok(key) => key,
            // A burn took the key with the request's content: nobody can be asked by it.
            Err(SdkError::Outcome(Outcome::TargetBurned)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let ext_key = ExtKey(rtk_crypto::ext_key(&key, &effect, epoch));
        permit_of(log, ext_key).map(Some)
    }
}

impl EffectRunner {
    /// Read the original adapter input only for a still-open question. The
    /// runner checks its commitment again before admitting a new attempt.
    pub async fn extension_replay(
        &self,
        client: &BrokerClient,
        asked: &EffectPermit,
    ) -> Result<Option<(Zeroizing<Vec<u8>>, RequestId, u32)>> {
        let (space, request) = (asked.space, asked.request);
        let _guard = self.lock(space, request).await;
        let Some((current, Question::Open)) = self.question(client, space, request).await? else {
            return Ok(None);
        };
        if current.attempt != asked.attempt || current.ext_key != asked.ext_key {
            return Ok(None);
        }
        let log = self.log(space, request).await?;
        let Some(contract) = &log.extension else {
            return Ok(None);
        };
        let Some(replay) = self.saved_input(&log).await? else {
            return Ok(None);
        };
        let key = self.effect_key(space, request).await?;
        Ok(Some((
            replay_key(&key, log.effect)?.open(
                &rtk_crypto::AeadNonce(replay.nonce),
                &contract.destination,
                &replay.ciphertext,
            )?,
            replay.source,
            replay.remaining,
        )))
    }

    /// Resume the latest E2 question under a live claim (§10.4). The executor
    /// that replaces a dead one can ask, but never inherits its authority to POST.
    /// A complete journal answer goes straight to the pending result pass and
    /// returns no permit, since there is nothing left to ask the service.
    pub async fn open_extension_question(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        prefix: &str,
        retention: DurationMs,
    ) -> Result<Option<EffectPermit>> {
        let held = self.request_record(space, request).await?;
        let me = self.endpoint.device();
        if self.endpoint.retired_destination(space).await?.is_some()
            || self.endpoint.broker_regressed()
            || held.history_only
            || held.result.is_some()
            || held
                .claim
                .is_some_and(|c| c.device != me && c.expires() > self.endpoint.now())
        {
            return Ok(None);
        }
        let Ok(guard) = self.effect_lock(space, request).try_lock_owned() else {
            return Ok(None);
        };
        let whole = client.evidence_is_whole(space, request).await;
        let marked = self.marked(space, request).await?;
        if !whole && !marked {
            return Ok(None);
        }
        if !marked {
            self.endpoint
                .run(move |ctx| replay::reopen_reservation(ctx, space, request))
                .await?;
        }
        drop(guard);
        let Some(attempt) = self.latest_attempt(space, request).await? else {
            return Ok(None);
        };
        let Some((record, destinations, generation)) = self
            .endpoint
            .run(move |ctx| {
                if !holds_reconcile(ctx, space)?
                    || if marked {
                        !may_confirm_lookup(ctx, space, request, attempt)?
                    } else {
                        lookup_needs_person(ctx, space, request, attempt)?
                            && recovered_decision(ctx, space, request, attempt)?.is_none()
                    }
                {
                    return Ok(None);
                }
                let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
                let key = [effect.as_bytes().as_slice(), attempt.as_bytes()].concat();
                let Some(record) = ctx
                    .tx
                    .get::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, &key)?
                else {
                    return Ok(None);
                };
                verify_stored_attempt(ctx, &record)?;
                let r = &record.statement;
                if r.effect_class != EffectClass::E2
                    || r.request_id != request
                    || r.effect_id != effect
                    || r.attempt_id != attempt
                {
                    return Ok(None);
                }
                let own = read_log(ctx, &log_key(space, request))?
                    .filter(|log| log.record.as_ref() == Some(&record));
                // A restart invalidates the previous replay. Once refreshed,
                // a matching saved response is enough for the result pass.
                if !marked
                    && let Some(log) = &own
                    && extension_status(ctx, log)?.is_some()
                {
                    return Ok(None);
                }
                let own = own.and_then(|log| log.extension.map(|c| c.destination));
                let target = |a: &AttemptRecord| {
                    ctx.tx.get::<[u8; 32]>(
                        EXTENSION_TARGET_CONTROL,
                        &target_key(space, a.executor, a.attempt_id),
                    )
                };
                // The holder may have stopped between the append and the control, and any of
                // them may have named a wrong one. The commitment below picks the right one.
                // Borrow only the destination, never a send budget.
                let mut destinations: Vec<_> = own.into_iter().chain(target(r)?).collect();
                for (_, prior) in ctx
                    .tx
                    .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, effect.as_bytes())?
                {
                    let a = &prior.statement;
                    if a.request_id == request
                        && a.effect_id == effect
                        && a.effect_class == r.effect_class
                        && a.args_commitment == r.args_commitment
                        && crate::evidence::holds(ctx, space, a.attempt_id)?
                        && let Some(found) = target(a)?
                    {
                        verify_stored_attempt(ctx, &prior)?;
                        destinations.push(found);
                    }
                }
                if destinations.is_empty() {
                    return Ok(None);
                }
                let generation =
                    crate::request::require(ctx.tx, space, request)?.last_generation(ctx.tx)?;
                Ok(Some((record, destinations, generation)))
            })
            .await?
        else {
            return Ok(None);
        };
        let key = self.effect_key(space, request).await?;
        let args = self.args(space, request).await?;
        let mut matching = None;
        for destination in destinations {
            let contract = ExtensionLookup::new(prefix, retention, destination);
            let commitment = rtk_crypto::args_commitment(
                &key,
                &held.op,
                args.as_slice(),
                contract.target().as_str(),
                &record.statement.effect_id,
            )?;
            if commitment == record.statement.args_commitment.0 {
                matching = Some(contract);
                break;
            }
        }
        let contract = matching.ok_or(Outcome::PolicyDenied)?;
        if held
            .claim
            .is_none_or(|c| c.expires() <= self.endpoint.now())
        {
            self.claim(
                client,
                space,
                request,
                generation.next().ok_or(Outcome::Fenced)?,
            )
            .await?;
        }
        let Ok(_guard) = self.effect_lock(space, request).try_lock_owned() else {
            return Ok(None);
        };
        if let Some(claim) = held
            .claim
            .filter(|claim| claim.device == me && claim.expires() > self.endpoint.now())
            && self
                .held_log(space, request)
                .await?
                .is_none_or(|log| log.claim_generation != claim.generation)
        {
            self.remember_claim(
                space,
                request,
                held.header.statement.thread,
                claim.generation,
            )
            .await?;
        }
        let mut log = self.log(space, request).await?;
        if log.result.is_some()
            || (log.evidence_gap && !marked)
            || self.latest_attempt(space, request).await? != Some(attempt)
        {
            return Ok(None);
        }
        if log.record.as_ref() != Some(&record) || log.extension.is_none() {
            let known = self.attempt_copies(log.effect, request, true).await?;
            self.endpoint
                .run(move |ctx| {
                    inherit_attempt_history(ctx, &mut log, &known)?;
                    log.disclosure = None;
                    log.approvals.clear();
                    journaled_elsewhere(ctx, &mut log, record)?;
                    log.extension = Some(contract);
                    persist_log(ctx, &mut log)
                })
                .await?;
        }
        self.question(client, space, request)
            .await
            .map(|q| q.map(|(permit, _)| permit))
    }

    /// PB5 has its own recovery pass. A settled effect has already disappeared from
    /// the unknown inbox, even if the process died before it queued the result.
    pub async fn pending_extension_results(&self) -> Result<Vec<(SpaceId, RequestId)>> {
        self.endpoint
            .run(|ctx| {
                let mut pending = Vec::new();
                for (_, log) in ctx.tx.scan::<AttemptLog>(kind::ATTEMPT, &[])? {
                    if pending_result(ctx, &log)? {
                        pending.push((log.space, log.request));
                    }
                }
                Ok(pending)
            })
            .await
    }

    /// Finish an extension result without invoking the guest or taking a call permit.
    /// A new claim only fences the result. Never replace an uncertain outbox send.
    pub async fn finish_extension_result(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<()> {
        let _guard = self.lock(space, request).await;
        let held = self.request_record(space, request).await?;
        if self.endpoint.retired_destination(space).await?.is_some()
            || self.endpoint.broker_regressed()
            || held.result.is_some()
            || held.history_only
        {
            return Ok(());
        }
        let live = held
            .claim
            .filter(|claim| claim.expires() > self.endpoint.now());
        if live.is_some_and(|claim| claim.device != self.endpoint.device()) {
            return Err(Outcome::Fenced.into());
        }
        let Some(mut log) = self
            .endpoint
            .run(move |ctx| {
                let Some(log) = read_log(ctx, &log_key(space, request))? else {
                    return Ok(None);
                };
                Ok(
                    (log.record_acked && log.extension.is_some() && can_queue_result(ctx, &log)?)
                        .then_some(log),
                )
            })
            .await?
        else {
            return Ok(());
        };
        let Some(record) = &log.record else {
            return Ok(());
        };
        let attempt = record.statement.attempt_id;
        let previous = held.claim;
        let returning = log.evidence_gap
            || previous.is_none_or(|claim| {
                claim.device != self.endpoint.device() || claim.generation != log.claim_generation
            });
        // A former holder cannot prove ownership under the lost lease. Before
        // competing, prove only the saved answer against the latest attempt.
        if returning && !client.evidence_is_whole(space, request).await {
            return Ok(());
        }
        let generation = if let Some(claim) = live {
            claim.generation
        } else {
            if self.latest_attempt(space, request).await? != Some(attempt) {
                return Ok(());
            }
            let Some(next) = self
                .endpoint
                .run({
                    let log = log.clone();
                    move |ctx| next_result_claim(ctx, &log, previous, returning)
                })
                .await?
            else {
                return Ok(());
            };
            // This lease is for delivery only. Do not rewrite the execution
            // generation or clear its evidence gap, even after acceptance.
            let id = self
                .endpoint
                .claim(space, log.thread, request, next)
                .await?;
            client.wait_accepted(id, WAIT).await?;
            if returning && !client.evidence_is_whole(space, request).await {
                return Ok(());
            }
            next
        };
        if self.latest_attempt(space, request).await? != Some(attempt) {
            return Ok(());
        }
        let Some(status) = self
            .endpoint
            .run({
                let log = log.clone();
                move |ctx| {
                    let held = crate::request::require(ctx.tx, space, request)?;
                    if !held.claim.is_some_and(|claim| {
                        claim.is_own(ctx)
                            && claim.generation == generation
                            && claim.expires() > ctx.now
                    }) {
                        return Err(Outcome::Fenced.into());
                    }
                    if !result_released(ctx, &log, Some(generation))?
                        || (returning
                            && (!crate::evidence::covers(ctx, space, request, generation)?
                                || !confirmed_answer(ctx, &log)?))
                    {
                        return Ok(None);
                    }
                    extension_status(ctx, &log)
                }
            })
            .await?
        else {
            return Ok(());
        };
        log.result = None;
        // A final negative covers the entire key, including earlier sends.
        if log
            .extension
            .as_ref()
            .is_some_and(|c| c.shown == Some(Resolution::ConfirmedNotDone))
        {
            log.duplicates = 0;
        }
        if !returning
            && let Some(outcome) = log
                .outcome
                .clone()
                .filter(|o| o.statement.status != OutcomeStatus::Unknown)
        {
            self.ensure_outcome(client, &mut log, &outcome).await?;
        }
        let output = match status {
            ResultStatus::Completed => log.answer(),
            ResultStatus::Failed(_) => log.response.as_ref(),
        }
        .map(|response| response.body.clone());
        self.queue_completion(generation, log, status, output)
            .await?;
        Ok(())
    }

    pub(super) async fn queue_completion(
        &self,
        generation: Generation,
        mut log: AttemptLog,
        status: ResultStatus,
        output: Option<Vec<u8>>,
    ) -> Result<OutboxId> {
        if let Some(id) = log.result {
            return Ok(id);
        }
        // The outbox entry and its identity in the log commit together, before
        // transport can prepare the result and sign its send generation (§4.6).
        self.endpoint
            .run_changed(move |ctx| {
                // What comes back from an extension's call is the extension's content. A device
                // that finishes another's call knows only the operation.
                let made_by = match &log.made_by {
                    Some(origin) => Some(origin.clone()),
                    None if log.extension.is_some() => {
                        crate::extension::origin_of(ctx, log.space, log.request)?
                    }
                    None => None,
                };
                let id = crate::ops::queue_result(
                    ctx,
                    log.space,
                    log.thread,
                    rtk_proto::ResultPayload {
                        request: log.request,
                        output_unavailable: status == ResultStatus::Completed && output.is_none(),
                        status,
                        output: output.unwrap_or_default(),
                        possible_duplicates: log.duplicates,
                    },
                    Some(generation),
                    None,
                    made_by,
                )?;
                log.result = Some(id);
                persist_log(ctx, &mut log)?;
                Ok(id)
            })
            .await
    }
}

pub(super) fn can_queue_result(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<bool> {
    if crate::evidence::marked(ctx, log.space)?.contains(&log.request) {
        return Ok(false);
    }
    result_released(ctx, log, None)
}

fn result_released(ctx: &Ctx<'_>, log: &AttemptLog, sending: Option<Generation>) -> Result<bool> {
    let Some(id) = log.result else {
        return Ok(true);
    };
    // Only a stored failure releases the old send. An exhausted but
    // unanswered transmission still owns its prepared bytes.
    let Some(entry) = crate::outbox::load(ctx.tx, id)? else {
        return Ok(false);
    };
    match entry.state {
        crate::outbox::EntryState::Failed(Outcome::Fenced) => Ok(true),
        crate::outbox::EntryState::Failed(Outcome::TargetUnavailable) => {
            // One bounded result send per claim. Expiry allows discovery,
            // but finish_extension_result must win a new claim before queuing.
            let refused = entry.meta.claim_generation;
            if let Some(generation) = sending {
                return Ok(generation > refused);
            }
            Ok(
                crate::request::load(ctx.tx, log.space, log.request)?.is_some_and(|held| {
                    held.claim.is_none_or(|claim| {
                        claim.expires() <= ctx.now || claim.generation > refused
                    })
                }),
            )
        }
        _ => Ok(false),
    }
}

/// Recheck the claim after reading the journal. A renewal or another
/// takeover invalidates the snapshot used to decide whether to compete.
fn next_result_claim(
    ctx: &Ctx<'_>,
    log: &AttemptLog,
    previous: Option<crate::request::ClaimRecord>,
    returning: bool,
) -> Result<Option<Generation>> {
    let held = crate::request::require(ctx.tx, log.space, log.request)?;
    if held.claim != previous
        || held.claim.is_some_and(|claim| claim.expires() > ctx.now)
        || held.result.is_some()
        || held.history_only
        || (returning && !confirmed_answer(ctx, log)?)
        || extension_status(ctx, log)?.is_none()
    {
        return Ok(None);
    }
    Ok(Some(
        held.last_generation(ctx.tx)?
            .next()
            .ok_or(Outcome::Fenced)?,
    ))
}

/// Positive proof of a result is independent of authority to make a call.
/// The replay must include the very same signed attempt and decision, even
/// for the original reconciler whose local decision would normally suffice.
fn confirmed_answer(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<bool> {
    let (Some(contract), Some(record)) = (&log.extension, &log.record) else {
        return Ok(false);
    };
    let attempt = record.statement.attempt_id;
    let Some(saved) = contract.shown.or_else(|| {
        log.outcome
            .as_ref()
            .and_then(|o| crate::evidence::outcome_decision(o.statement.status))
    }) else {
        return Ok(false);
    };
    let key = [log.effect.as_bytes().as_slice(), attempt.as_bytes()].concat();
    Ok(record.statement.effect_class == EffectClass::E2
        && record.statement.request_id == log.request
        && record.statement.effect_id == log.effect
        // Without a response only the one that was closed as lacking its answer is confirmed.
        && (saved != Resolution::ConfirmedDone
            || log.answer().is_some()
            || contract.shown == Some(Resolution::ConfirmedDone))
        && holds_reconcile(ctx, log.space)?
        && ctx
            .tx
            .get::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, &key)?
            .as_ref()
            == Some(record)
        && !missing_attempt(ctx, log.space, log.request, log.effect)?
        && recovered_decision(ctx, log.space, log.request, attempt)? == Some(saved))
}

fn pending_result(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<bool> {
    if crate::succession::retired(ctx.tx, log.space)?
        || !log.record_acked
        || log.extension.is_none()
        || !crate::request::load(ctx.tx, log.space, log.request)?
            .is_some_and(|held| held.result.is_none() && !held.history_only)
        || !can_queue_result(ctx, log)?
    {
        return Ok(false);
    }
    if log.evidence_gap {
        // A failed replay discards the previous head. Keep the saved answer
        // discoverable for another read, never as permission to claim or send.
        if !crate::evidence::complete(ctx, log.space)? {
            return Ok(log.extension.as_ref().is_some_and(|c| c.shown.is_some()));
        }
        return confirmed_answer(ctx, log);
    }
    Ok(extension_status(ctx, log)?.is_some())
}

pub(super) fn extension_status(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<Option<ResultStatus>> {
    let (Some(contract), Some(record)) = (&log.extension, &log.record) else {
        return Ok(None);
    };
    if let Some(shown) = contract.shown {
        // A saved lookup reply alone does not prove the resolution was journaled.
        let decision = resolutions(ctx, log.space, log.request)?
            .into_iter()
            .filter(|r| r.attempt_id == record.statement.attempt_id)
            .max_by_key(|r| r.time);
        let local =
            decision.is_some_and(|r| r.reconciler == ctx.inner.device && r.resolution == shown);
        if !local
            && recovered_decision(ctx, log.space, log.request, record.statement.attempt_id)?
                != Some(shown)
        {
            return Ok(None);
        }
        return Ok(match shown {
            Resolution::ConfirmedDone => Some(ResultStatus::Completed),
            Resolution::ConfirmedNotDone => Some(ResultStatus::Failed(Outcome::Failed)),
            // Work ended without learning whether the outside effect occurred.
            Resolution::Abandoned => Some(ResultStatus::Failed(Outcome::OutcomeUnknown {
                reason: None,
            })),
        });
    }
    Ok(match &log.outcome {
        Some(outcome)
            if log.response.is_some()
                && outcome.statement.attempt_id == record.statement.attempt_id =>
        {
            match outcome.statement.status {
                OutcomeStatus::Done => Some(ResultStatus::Completed),
                OutcomeStatus::FailedDefinite => Some(refusal(log)),
                OutcomeStatus::Unknown => None,
            }
        }
        _ => None,
    })
}

// A lookup requires the authenticated replay for this request. An
// unrelated space waiting for home cannot supply it or veto it. This
// applies only to looking up an existing key, never to sending a call.
fn lookup_held(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(crate::rejoin::resync_held(ctx.tx, space)?
        && !crate::succession::following_intact(ctx, space)?)
}

fn lookup_needs_person(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
) -> Result<bool> {
    Ok(lookup_held(ctx, space)? || inconclusive_replay(ctx, space, request, attempt)?)
}

/// An unfinished attempt or a PB4 success can be confirmed by lookup.
/// A different decision still needs a person (§19 step 4, §20.1).
fn may_confirm_lookup(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
) -> Result<bool> {
    if !crate::evidence::complete(ctx, space)?
        || !crate::evidence::holds(ctx, space, attempt)?
        || lookup_held(ctx, space)?
        || missing_attempt(
            ctx,
            space,
            request,
            crate::outbound::effect_id(ctx.tx, space, request)?,
        )?
    {
        return Ok(false);
    }
    Ok(!contradicts(ctx, space, request, attempt, None)?
        || recovered_decision(ctx, space, request, attempt)? == Some(Resolution::ConfirmedDone))
}

/// Only recover an answer that agrees with a decision in the current signed
/// replay. A sealed resolution alone cannot authorize this path.
fn recovered_decision(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    attempt: AttemptId,
) -> Result<Option<Resolution>> {
    if lookup_held(ctx, space)? || !crate::evidence::holds(ctx, space, attempt)? {
        return Ok(None);
    }
    let Some(decision) = crate::evidence::settlement(ctx, space, attempt)? else {
        return Ok(None);
    };
    if ctx
        .tx
        .scan::<Signed<ReconciliationRecord>>(FORMER_DECISION, &log_key(space, request))?
        .iter()
        .any(|(_, record)| {
            let r = &record.statement;
            r.attempt_id == attempt
                || r.attempt_id == NO_ATTEMPT
                || r.resolution != Resolution::ConfirmedNotDone
        })
    {
        return Ok(None);
    }
    let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
    for r in resolutions(ctx, space, request)? {
        if r.effect_id != effect
            || (r.attempt_id == attempt && r.resolution != decision)
            || (r.attempt_id != attempt && r.resolution != Resolution::ConfirmedNotDone)
        {
            return Ok(None);
        }
    }
    if let Some(outcome) = ctx.tx.get::<Signed<OutcomeRecord>>(
        crate::evidence::OUTCOME,
        &crate::evidence::outcome_key(space, attempt),
    )? && (outcome.statement.request_id != request
        || outcome.statement.effect_id != effect
        || outcome.statement.attempt_id != attempt
        || crate::evidence::outcome_decision(outcome.statement.status)
            .is_some_and(|fact| fact != decision))
    {
        return Ok(None);
    }
    Ok(Some(decision))
}

/// What the details sealed with an outcome say the effect returned: nothing where it was refused, or
/// where a private call posted none.
pub(super) fn recorded_answer(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: &AttemptRecord,
) -> Result<Option<ExternalResponse>> {
    let key = crate::evidence::outcome_key(space, attempt.attempt_id);
    let done = ctx
        .tx
        .get::<Signed<OutcomeRecord>>(crate::evidence::OUTCOME, &key)?
        .is_some_and(|outcome| outcome.statement.status == OutcomeStatus::Done);
    if !done {
        return Ok(None);
    }
    Ok(recorded_response(ctx, space, attempt)?.filter(|r| *r != ExternalResponse::none()))
}

/// Read only the sealed details referenced by this attempt's signed terminal
/// outcome. An unknown response (for example a 503) is never the result.
fn recorded_response(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: &AttemptRecord,
) -> Result<Option<ExternalResponse>> {
    let Some(outcome) = ctx.tx.get::<Signed<OutcomeRecord>>(
        crate::evidence::OUTCOME,
        &crate::evidence::outcome_key(space, attempt.attempt_id),
    )?
    else {
        return Ok(None);
    };
    let record = &outcome.statement;
    if record.status == OutcomeStatus::Unknown {
        return Ok(None);
    }
    // A later holder may have journaled the answer it found by lookup.
    if !record.matches_attempt(attempt) {
        return Err(Outcome::Fenced.into());
    }
    let Some(seq) = record.details_seq else {
        return Ok(None);
    };
    let signer = crate::facts::signed_by(ctx.tx, record.executor, &outcome)?;
    match details(ctx, space, seq, attempt, (signer, record.executor))? {
        Details::Answer(_, response) => Ok(Some(response)),
        Details::Unreadable => Ok(None),
        Details::Foreign => Err(Outcome::PolicyDenied.into()),
    }
}

/// What a message says an attempt was answered.
enum Details {
    /// When the space took the message, and the answer.
    Answer(Timestamp, ExternalResponse),
    /// It isn't held here, or its content is gone.
    Unreadable,
    /// It isn't about this attempt, not from its executor or not to the request's readers.
    Foreign,
}

fn details(
    ctx: &Ctx<'_>,
    space: SpaceId,
    seq: rtk_types::Seq,
    attempt: &AttemptRecord,
    (signer, executor): (Option<rtk_types::PrincipalId>, rtk_types::DeviceId),
) -> Result<Details> {
    let Some(message) = crate::receive::message(ctx.tx, space, seq)?.filter(|m| {
        matches!(
            m.status,
            crate::receive::MessageStatus::Validated | crate::receive::MessageStatus::Own
        )
    }) else {
        return Ok(Details::Unreadable);
    };
    if Some(message.sender) != signer
        || message.header.statement.sender_device != executor
        || message.header.statement.audience
            != crate::request::require(ctx.tx, space, attempt.request_id)?.audience()
    {
        return Ok(Details::Foreign);
    }
    if crate::dispatch::retention_gate(ctx, message.reference())?.is_err() {
        return Ok(Details::Unreadable);
    }
    let (_, body) = crate::receive::held_opened(ctx.tx, &message)?;
    match body.payload {
        Payload::Control(ControlPayload::OutcomeDetails {
            attempt_id,
            details,
        }) if attempt_id == attempt.attempt_id => Ok(rtk_codec::from_slice(&details)
            .map_or(Details::Foreign, |answer| {
                Details::Answer(message.annotation.statement.delivered_at, answer)
            })),
        _ => Ok(Details::Foreign),
    }
}

/// The answer the executor of `attempt` sent into the space, where the journal has none for it. A
/// message that is not that executor's own about this attempt says nothing.
pub(super) fn sent_answer(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: &Signed<AttemptRecord>,
) -> Result<Option<(Timestamp, ExternalResponse)>> {
    let Some(signer) = crate::facts::signed_by(ctx.tx, attempt.statement.executor, attempt)? else {
        return Ok(None);
    };
    let attempt = &attempt.statement;
    let place = crate::chain::slot(ctx.tx, space, signer, attempt.executor)?;
    let journaled = ctx.tx.exists(
        crate::evidence::OUTCOME,
        &crate::evidence::outcome_key(space, attempt.attempt_id),
    )?;
    let sent: Option<MessageRef> = ctx.tx.get(
        kind::OUTCOME_DETAILS,
        &details_key(attempt.attempt_id, place),
    )?;
    let held = crate::request::load(ctx.tx, space, attempt.request_id)?.is_some();
    let Some(sent) = sent.filter(|sent| held && !journaled && sent.space == space) else {
        return Ok(None);
    };
    let executor = (Some(signer), attempt.executor);
    Ok(match details(ctx, space, sent.seq, attempt, executor)? {
        Details::Answer(at, response) if response != ExternalResponse::none() => {
            Some((at, response))
        }
        _ => None,
    })
}

/// A recovery observation never authorizes a retry, closes an original
/// claim, spends an approval or advances the evidence journal.
const ORIGINAL_REVIEW: &str = "fresh-original-review";
const OBSERVED: &str = "fresh-original-observation";

#[derive(Serialize, Deserialize)]
struct Observation {
    digest: [u8; 32],
    record: Signed<ReconciliationRecord>,
    receipt: Option<Signed<rtk_proto::ReconciliationCommit>>,
}

impl EffectRunner {
    /// Review one specific journaled action after retirement (§§10.2, 18.4).
    /// A second attempt of the same request has its own review and receipt.
    pub async fn review_original(
        &self,
        space: SpaceId,
        request: RequestId,
        attempt: AttemptId,
        resolution: Resolution,
        work: Signed<rtk_broker::succession::fresh::Work>,
    ) -> Result<rtk_types::ProposalId> {
        let (plan, certificate) = self.endpoint.appointed_space(space).await?;
        let proposal = &certificate.offer.statement.proposal;
        let proof = self.endpoint.read_work(proposal.successor, work).await?;
        let destination = self
            .endpoint
            .archive_holder(space)
            .await?
            .ok_or(Outcome::Fenced)?;
        if self.endpoint.retired_destination(space).await? != Some(plan.destination)
            || proof.appointment != plan.statement.anchor.hash
            || proof.head != proposal.evidence
        {
            return Err(Outcome::Fenced.into());
        }
        let item = proof
            .attempts
            .iter()
            .find(|a| a.request == request && a.attempt == attempt)
            .ok_or(Outcome::NotFound)?
            .clone();
        if item.class != EffectClass::E3 {
            return Err(Outcome::PolicyDenied.into());
        }
        self.endpoint
            .run_changed(move |ctx| {
                if !holds_reconcile(ctx, space)? || !holds_reconcile(ctx, destination)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                let key = crate::evidence::outcome_key(space, attempt);
                if ctx.tx.exists(OBSERVED, &key)? {
                    return Err(Outcome::CasConflict.into());
                }
                let (id, _) = crate::ceremony::require_once(
                    ctx,
                    crate::ceremony::TypedDecision::ReconcileEvidenceGap(
                        crate::ceremony::GapResolution {
                            destination: Some(destination),
                            space,
                            request,
                            attempt: Some(attempt),
                            resolution,
                            previous: item.resolution,
                        },
                    ),
                    DurationMs::from_days(1),
                )?;
                ctx.tx.put(ORIGINAL_REVIEW, id.as_bytes(), &item)?;
                Ok(id)
            })
            .await
    }

    pub(super) async fn confirm_original(
        &self,
        client: &BrokerClient,
        decision: crate::ceremony::GapResolution,
        ceremony: Box<rtk_proto::ReconciliationCeremony>,
    ) -> Result<()> {
        let space = decision.space;
        let (plan, _) = self.endpoint.appointed_space(space).await?;
        let destination = decision.destination.ok_or(Outcome::Fenced)?;
        if client.successor_space != self.endpoint.session_of(destination).await?
            || self.endpoint.archive_holder(space).await? != Some(destination)
        {
            return Err(Outcome::Fenced.into());
        }
        let proposal = ceremony.confirmation.statement.proposal;
        let attempt = decision.attempt.ok_or(Outcome::Fenced)?;
        let observed = self
            .endpoint
            .run_changed(move |ctx| {
                if !holds_reconcile(ctx, destination)? || !holds_reconcile(ctx, space)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                let item: rtk_broker::succession::fresh::OriginalAttempt = ctx
                    .tx
                    .get(ORIGINAL_REVIEW, proposal.as_bytes())?
                    .ok_or(Outcome::Fenced)?;
                if item.attempt != attempt
                    || item.request != decision.request
                    || item.resolution != decision.previous
                {
                    return Err(Outcome::Fenced.into());
                }
                let key = crate::evidence::outcome_key(space, attempt);
                if let Some(saved) = ctx.tx.get::<Observation>(OBSERVED, &key)? {
                    if saved
                        .record
                        .statement
                        .ceremony
                        .as_ref()
                        .is_none_or(|c| c.confirmation.statement.proposal != proposal)
                    {
                        return Err(Outcome::CasConflict.into());
                    }
                    return Ok(saved);
                }
                let record = Signed::sign(
                    ReconciliationRecord {
                        ceremony: Some(ceremony),
                        attempt_id: attempt,
                        effect_id: item.effect,
                        request_id: item.request,
                        resolution: decision.resolution,
                        reconciler: ctx.inner.device,
                        time: ctx.now,
                        next_attempt_epoch: (decision.resolution == Resolution::ConfirmedNotDone)
                            .then(|| item.epoch.checked_add(1).ok_or(Outcome::Fenced))
                            .transpose()?,
                    },
                    ctx.inner.keys().signing(),
                )?;
                let saved = Observation {
                    record,
                    digest: item.digest,
                    receipt: None,
                };
                ctx.tx.put(OBSERVED, &key, &saved)?;
                Ok(saved)
            })
            .await?;
        self.finish_original(client, space, &plan, observed)
            .await
            .map(|_| ())
    }

    /// Whether a person already decided about this attempt of a retired space here.
    pub async fn decided_original(&self, space: SpaceId, attempt: AttemptId) -> Result<bool> {
        let key = crate::evidence::outcome_key(space, attempt);
        self.endpoint
            .run(move |ctx| {
                Ok(ctx
                    .tx
                    .get::<Observation>(OBSERVED, &key)?
                    .is_some_and(|saved| saved.record.statement.ceremony.is_some()))
            })
            .await
    }

    /// Bring a person's saved decision to the new server. An interruption can outlast the proposal
    /// it came from, so the same signed decision goes again and nobody has to decide twice.
    pub async fn resend_original(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        attempt: AttemptId,
        resolution: Resolution,
    ) -> Result<Signed<rtk_proto::ReconciliationCommit>> {
        let _guard = self.lock(space, request).await;
        let (plan, _) = self.endpoint.appointed_space(space).await?;
        let key = crate::evidence::outcome_key(space, attempt);
        let observed = self
            .endpoint
            .run(move |ctx| {
                let saved: Observation = ctx.tx.get(OBSERVED, &key)?.ok_or(Outcome::NotFound)?;
                let record = &saved.record.statement;
                if record.request_id != request {
                    return Err(Outcome::NotFound.into());
                }
                if record.resolution != resolution || record.ceremony.is_none() {
                    return Err(Outcome::CasConflict.into());
                }
                Ok(saved)
            })
            .await?;
        self.finish_original(client, space, &plan, observed).await
    }

    async fn finish_original(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        plan: &rtk_broker::succession::fresh::Plan,
        observed: Observation,
    ) -> Result<Signed<rtk_proto::ReconciliationCommit>> {
        if let Some(receipt) = observed.receipt {
            return Ok(receipt);
        }
        let receipt = self.commit_original(client, space, plan, &observed).await?;
        let statement = &observed.record.statement;
        let key = crate::evidence::outcome_key(space, statement.attempt_id);
        let proposal = statement
            .ceremony
            .as_ref()
            .ok_or(Outcome::Fenced)?
            .confirmation
            .statement
            .proposal;
        self.endpoint
            .run_changed(move |ctx| {
                let mut saved: Observation = ctx.tx.get(OBSERVED, &key)?.ok_or(Outcome::Fenced)?;
                if saved.record != observed.record {
                    return Err(Outcome::CasConflict.into());
                }
                saved.receipt = Some(receipt.clone());
                ctx.tx.put(OBSERVED, &key, &saved)?;
                ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                ctx.tx.delete(ORIGINAL_REVIEW, proposal.as_bytes())?;
                ctx.next_generation()?;
                Ok(receipt)
            })
            .await
    }

    async fn commit_original(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        plan: &rtk_broker::succession::fresh::Plan,
        observed: &Observation,
    ) -> Result<Signed<rtk_proto::ReconciliationCommit>> {
        let event = EvidenceEvent::Reconciliation(observed.record.clone()).dedup_key()?;
        let destination = self
            .endpoint
            .archive_holder(space)
            .await?
            .ok_or(Outcome::Fenced)?;
        let reply = client
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                rtk_broker::succession::fresh::SETTLE.into(),
                rtk_broker::succession::fresh::Settlement {
                    source: space,
                    destination,
                    agreement: plan
                        .agreement_id()
                        .map_err(|_| SdkError::Outcome(Outcome::Fenced))?,
                    attempt_digest: observed.digest,
                    record: observed.record.clone(),
                },
            )
            .await?;
        let receipt: Signed<rtk_proto::ReconciliationCommit> = rtk_codec::from_slice(&reply.body)?;
        let signer = self
            .endpoint
            .run(move |ctx| crate::succession::retention_key(ctx, space))
            .await?;
        let proof = receipt.verify(&signer)?;
        if proof.space != space || proof.event != event {
            return Err(Outcome::Fenced.into());
        }
        Ok(receipt)
    }

    /// Resolve the catalog entry locally. Nothing in an operator handover
    /// specifies the service, arguments, original key or lookup URL.
    pub async fn original_operation(&self, space: SpaceId, request: RequestId) -> Result<String> {
        Ok(self.request_record(space, request).await?.op)
    }

    /// PRD §§10.3, 18.4. A read by the original key only. A missing
    /// receipt (including expiry of the provider's record) proves nothing.
    pub async fn check_original(
        &self,
        space: SpaceId,
        request: RequestId,
        work: Signed<rtk_broker::succession::fresh::Work>,
        contract: Option<(&str, &str, DurationMs)>,
        lookup: impl AsyncFnOnce(&EffectPermit) -> Option<Shown>,
    ) -> Result<()> {
        let _guard = self.lock(space, request).await;
        let (plan, certificate) = self.endpoint.appointed_space(space).await?;
        let proposal = &certificate.offer.statement.proposal;
        let proof = self
            .endpoint
            .read_work(proposal.successor, work.clone())
            .await?;
        if proof.appointment != plan.statement.anchor.hash || proof.head != proposal.evidence {
            return Err(Outcome::Fenced.into());
        }
        let Some(item) = proof.attempts.iter().rev().find(|a| a.request == request) else {
            return Err(SdkError::OriginalUnknown(
                "The signed work report lacks this attempt. Ask the appointed operator for the original journal entry.",
            ));
        };
        // No point-in-time evidence head has placed an E3 attempt before
        // this anchor. Its original evidence survives, its status is unknown.
        if item.class != EffectClass::E2 {
            return Err(SdkError::OriginalUnknown(
                "The journal cannot place this E3 action before the checkpoint. Ask the original executor for evidence.",
            ));
        }
        let more = proof.part.is_some_and(|(n, count)| n < count);
        if !more && item.executor != self.endpoint.device() {
            return Err(SdkError::OriginalUnknown(
                "Ask the device that ran this request to check its original receipt.",
            ));
        }
        let Some(log) = self.held_log(space, request).await? else {
            return Err(SdkError::OriginalUnknown(
                "Ask the original executor to restore its local request journal.",
            ));
        };
        let Some(record) = &log.record else {
            return Err(SdkError::OriginalUnknown(
                "Ask the original executor for its signed attempt.",
            ));
        };
        if !log.record_acked || log.evidence_gap {
            return Err(SdkError::OriginalUnknown(
                "This device lacks a complete journal acknowledgment. Ask the operator to recover the original evidence journal.",
            ));
        }
        // Store coverage separately so a missing page, a crash or an
        // unrelated appointment cannot turn partial evidence into a lookup.
        let effect = log.effect;
        let index = rtk_proto::tagged_digest(
            "ratatoskr.original.pages/1",
            &(space, request, effect, proof.head, proof.appointment),
        )?;
        let item = item.clone();
        let required = log.attempts.clone();
        let complete = self.endpoint.run(move |ctx| {
            use rtk_broker::succession::fresh::WorkProgress;
            const COVERAGE:&str = "original-work-pages";
            let mut progress = ctx.tx.get::<WorkProgress>(COVERAGE,&index)?.unwrap_or_default();
            let complete = progress.include(&work.statement,request,effect,&required)
                .map_err(|_| SdkError::OriginalUnknown("Check the signed attempts against the executor’s log. Supply this request’s work pages in order starting with its first page."))?;
            if work.statement.part.is_some() {
                ctx.tx.put(COVERAGE,&index,&progress)?;
                rtk_env::log::note!(Info,rtk_env::log::Step::Broker,
                    "checked a signed work page against the original appointment",space=space,request=request,complete=complete);
            }
            Ok(complete)
        }).await?;
        if !complete {
            return Err(SdkError::OriginalUnknown(
                "Page checked. Repeat reconcile with the next work page for this request. No lookup has run.",
            ));
        }
        if log.effect != item.effect
            || !item
                .matches(record)
                .map_err(|_| SdkError::Outcome(Outcome::HeaderMismatch))?
        {
            return Err(SdkError::OriginalUnknown(
                "The signed attempts disagree. Ask the operator and executor to compare their records.",
            ));
        }
        let (attempt, digest, effect, revision) =
            (item.attempt, item.digest, item.effect, log.revision);
        let key = crate::evidence::outcome_key(space, attempt);
        let check = key.clone();
        let signed = record.clone();
        let inspection = certificate.offer.statement;
        let destination = self
            .endpoint
            .archive_holder(space)
            .await?
            .unwrap_or(plan.destination);
        let (allowed, observed) = self
            .endpoint
            .run(move |ctx| {
                verify_stored_attempt(ctx, &signed)?;
                let saved = ctx.tx.get::<Observation>(OBSERVED, &check)?;
                let observed = saved.as_ref().is_some_and(|o| o.digest == digest);
                let committed = observed && saved.is_some_and(|o| o.receipt.is_some());
                // The original inspection pins the old work. Its device
                // counter predates every send in the new conversation.
                // After activation use the live destination comparison
                // while retaining the old attempt and both sets of rights.
                if crate::succession::retired(ctx.tx, space)? {
                    crate::succession::require_ready(ctx, destination)?;
                    if !space::load(ctx.tx, destination)?.is_operational()
                        || !holds_reconcile(ctx, destination)?
                        || crate::rejoin::restore_unresolved(ctx.tx, destination)?
                    {
                        return Err(SdkError::OriginalUnknown(
                            "Ask the administrator of the new space to check the executor’s current membership and reconciliation rights.",
                        ));
                    }
                } else {
                    crate::succession::ballot_ready(ctx, &inspection)?;
                }
                let allowed = holds_reconcile(ctx, space)?
                    && !crate::rejoin::restore_unresolved(ctx.tx, space)?
                    && (committed || !contradicts(ctx, space, request, attempt, None)?);
                Ok((allowed, observed))
            })
            .await?;
        if !allowed {
            return Err(SdkError::OriginalUnknown(
                "Ask the original administrator to check reconciliation rights and the executor to compare its saved decisions with the journal.",
            ));
        }
        if item.resolution.is_some() || item.recorded.is_some_and(|r| r != OutcomeStatus::Unknown) {
            return Err(SdkError::OriginalUnknown(
                "The journal already records a decision. Ask the reconciler for that receipt.",
            ));
        }
        if observed {
            return Ok(());
        }
        let Some((name, prefix, retention)) = contract else {
            return Err(SdkError::OriginalUnknown(
                "Ask the operator for the original extension with its signed outcome lookup and retention period.",
            ));
        };
        let Some(original) = log.extension.as_ref() else {
            return Err(SdkError::OriginalUnknown(
                "This device has no saved lookup contract. Ask the original executor for proof of the outcome.",
            ));
        };
        let held = self.request_record(space, request).await?;
        if held.op != name
            || held.history_only
            || held.result.is_some()
            || original.shown.is_some()
            || log.call_started != Some(attempt)
            || log.not_sent == Some(attempt)
        {
            return Err(SdkError::OriginalUnknown(
                "This request is no longer open for lookup here. Ask the original executor for its latest result.",
            ));
        }
        let configured = ExtensionLookup::new(prefix, retention, original.destination);
        if configured.target() != original.target() {
            return Err(SdkError::OriginalUnknown(
                "The lookup contract changed. Ask the operator to restore the original extension and destination.",
            ));
        }
        let Some(permit) = self.permit_by_key(&log, attempt).await? else {
            return Err(SdkError::OriginalUnknown(
                "The original request key is unavailable. Ask the outside service for a receipt.",
            ));
        };
        let effect_key = self.effect_key(space, request).await?;
        let args = self.args(space, request).await?;
        if permit.ext_key != ExtKey(rtk_crypto::ext_key(&effect_key, &item.effect, item.epoch))
            || record.statement.args_commitment.0
                != rtk_crypto::args_commitment(
                    &effect_key,
                    &held.op,
                    args.as_slice(),
                    &configured.target(),
                    &item.effect,
                )?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let Some(shown) = lookup(&permit).await else {
            return Err(SdkError::OriginalUnknown(
                "The outside service did not confirm completion. Ask it for the receipt for the original key.",
            ));
        };
        if shown.resolution != Resolution::ConfirmedDone || shown.response.is_none() {
            return Err(SdkError::OriginalUnknown(
                "The outside service supplied no positive receipt. Ask it to check the original key.",
            ));
        }
        // Save only the positive observation against the old attempt. A
        // lost reply can repeat a read but cannot repeat the action.
        if self.endpoint.appointed_space(space).await?.0 != plan {
            return Err(Outcome::Fenced.into());
        }
        self.endpoint
            .run_changed(move |ctx| {
                if read_log(ctx, &log_key(space, request))?.is_none_or(|l| l.revision != revision)
                    || !holds_reconcile(ctx, space)?
                    || contradicts(ctx, space, request, attempt, None)?
                {
                    return Err(SdkError::OriginalUnknown("The local record changed during lookup. Ask the executor to compare its latest evidence before checking again."));
                }
                let record = Signed::sign(
                    ReconciliationRecord {
                        attempt_id: attempt,
                        effect_id: effect,
                        request_id: request,
                        resolution: Resolution::ConfirmedDone,
                        reconciler: ctx.inner.device,
                        time: ctx.now,
                        next_attempt_epoch: None,
                        ceremony: None,
                    },
                    ctx.inner.keys().signing(),
                )?;
                let mut log = log;
                log.response = shown.response;
                persist_log(ctx, &mut log)?;
                ctx.tx.put(
                    OBSERVED,
                    &key,
                    &Observation {
                        digest,
                        record,
                        receipt: None,
                    },
                )?;
                ctx.next_generation()?;
                Ok(())
            })
            .await
    }

    /// Finish a positive observation once. Use exactly the original signed
    /// decision after a crash, including when only the reply was lost.
    pub async fn settle_original(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Signed<rtk_proto::ReconciliationCommit>> {
        let _guard = self.lock(space, request).await;
        let (plan, _) = self.endpoint.appointed_space(space).await?;
        let holder = self
            .endpoint
            .archive_holder(space)
            .await?
            .ok_or(Outcome::Fenced)?;
        if self.endpoint.retired_destination(space).await? != Some(plan.destination)
            || client.successor_space != self.endpoint.session_of(holder).await?
        {
            return Err(Outcome::Fenced.into());
        }
        let (key, observed) = self
            .endpoint
            .run(move |ctx| {
                let log = read_log(ctx, &log_key(space, request))?.ok_or(Outcome::NotFound)?;
                let attempt = log.call_started.ok_or(Outcome::Fenced)?;
                let key = crate::evidence::outcome_key(space, attempt);
                let saved: Observation = ctx.tx.get(OBSERVED, &key)?.ok_or(Outcome::NotFound)?;
                if !holds_reconcile(ctx, space)?
                    || log.evidence_gap
                    || saved.record.statement.effect_id != log.effect
                    || saved.record.statement.request_id != request
                    || saved.record.statement.reconciler != ctx.inner.device
                    || saved.receipt.is_none() && contradicts(ctx, space, request, attempt, None)?
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok((key, saved))
            })
            .await?;
        if let Some(receipt) = observed.receipt {
            return Ok(receipt);
        }
        let receipt = self
            .commit_original(client, space, &plan, &observed)
            .await?;
        self.endpoint
            .run_changed(move |ctx| {
                let mut saved: Observation = ctx.tx.get(OBSERVED, &key)?.ok_or(Outcome::Fenced)?;
                if saved.record != observed.record {
                    return Err(Outcome::CasConflict.into());
                }
                if let Some(old) = saved.receipt {
                    return Ok(old);
                }
                apply_reconciliation(ctx, space, &saved.record)?;
                let mut log = read_log(ctx, &log_key(space, request))?.ok_or(Outcome::NotFound)?;
                log.resolutions.push(saved.record.clone());
                log.extension.as_mut().ok_or(Outcome::Fenced)?.shown =
                    Some(Resolution::ConfirmedDone);
                persist_log(ctx, &mut log)?;
                let mut held = crate::request::require(ctx.tx, space, request)?;
                held.claim = None;
                crate::request::store(ctx.tx, &held)?;
                let mut lifecycle = crate::request_lifecycle::ensure(ctx.tx, &held)?;
                if lifecycle.state() == rtk_delivery::RequestState::Submitted {
                    lifecycle.apply(
                        rtk_delivery::LifecycleEvent::OperationalClose {
                            reason: rtk_delivery::CloseReason::Completed,
                            at: lifecycle.observed_at().max(saved.record.statement.time),
                        },
                        Ok(()),
                    )?;
                    crate::request_lifecycle::store(ctx, space, &lifecycle)?;
                }
                saved.receipt = Some(receipt.clone());
                ctx.tx.put(OBSERVED, &key, &saved)?;
                ctx.next_generation()?;
                Ok(receipt)
            })
            .await
    }
}
