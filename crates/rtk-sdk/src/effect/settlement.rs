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
    pub prefix: String,
    pub retention: DurationMs,
    pub shown: Option<Resolution>,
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

impl EffectRunner {
    /// The permit of this device's own attempt, to ask by its external key how it ended. None where
    /// there is nothing to ask or no answer could settle it here: the attempt runs or is settled, a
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
        self.question(client, space, request).await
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
        let same = self
            .question(client, space, request)
            .await?
            .is_some_and(|now| now.attempt == asked.attempt && now.ext_key == asked.ext_key);
        if !same {
            return Ok(false);
        }
        let mut log = self.log(space, request).await?;
        if let Some(contract) = &mut log.extension {
            if shown.resolution == Resolution::ConfirmedNotDone {
                // A forgotten key cannot prove absence. Count from the first attempt,
                // including earlier sends and other holders, never the last retry.
                let records = self.attempt_copies(log.effect, true).await?;
                let now = self.endpoint.now();
                if !records.iter().any(|r| r.statement.attempt_id == asked.attempt)
                    || records.iter().any(|r| now < r.statement.time ||
                        now.saturating_since(r.statement.time) >= contract.retention)
                {
                    return Ok(false);
                }
            }
            contract.shown = Some(shown.resolution);
            log.response = shown.response;
            self.save(&mut log).await?;
        } else if let Some(response) = shown.response {
            // First, so that whoever reads the effect as done finds what it returned.
            log.response = Some(response);
            self.save(&mut log).await?;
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
                Ok(read_log(ctx, &log_key(space, request))?.and_then(|log| log.response))
            })
            .await
    }

    /// The caller holds the effect's lock.
    async fn question(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<EffectPermit>> {
        let Some(log) = self.held_log(space, request).await? else {
            return Ok(None);
        };
        // Where an effect may be repeated, what became of its last attempt says nothing about the
        // ones before it.
        let Some(record) = log.record.clone().filter(|_| log.duplicates == 0) else {
            return Ok(None);
        };
        let attempt = record.statement.attempt_id;
        if record.statement.executor != self.endpoint.device()
            || self.latest_attempt(space, request).await? != Some(attempt)
        {
            return Ok(None);
        }
        let open = self
            .endpoint
            .run({
                let log = log.clone();
                move |ctx| {
                    Ok(holds_reconcile(ctx, space)?
                        && matches!(
                            local_standing(ctx, &log, false)?,
                            Standing::Unknown { gap: false }
                        ))
                }
            })
            .await?;
        // The journal is read last: it is the one step that asks the broker.
        if !open || !client.evidence_is_whole(space, request).await {
            return Ok(None);
        }
        let for_a_person = self
            .endpoint
            .run(move |ctx| needs_person(ctx, space, request, Some(attempt)))
            .await?;
        if for_a_person {
            return Ok(None);
        }
        self.permit_by_key(&log, attempt).await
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
            Some(record) if record.statement.executor == self.endpoint.device() => {
                let attempt = record.statement.attempt_id;
                self.permit_by_key(&log, attempt).await
            }
            _ => Ok(None),
        }
    }

    async fn permit_by_key(
        &self,
        log: &AttemptLog,
        attempt: AttemptId,
    ) -> Result<Option<EffectPermit>> {
        let (space, request) = (log.space, log.request);
        // Each `confirmed-not-done` before this attempt gave the effect a new key (§10.3). One
        // about this attempt changes the key of the next.
        let epoch = self
            .endpoint
            .run(move |ctx| {
                Ok(resolutions(ctx, space, request)?
                    .iter()
                    .filter(|record| {
                        record.resolution == Resolution::ConfirmedNotDone
                            && record.attempt_id != attempt
                    })
                    .count() as u64)
            })
            .await?;
        let key = match self.effect_key(space, request).await {
            Ok(key) => key,
            // A burn took the key with the request's content: nobody can be asked by it.
            Err(SdkError::Outcome(Outcome::TargetBurned)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let ext_key = ExtKey(rtk_crypto::ext_key(&key, &log.effect, epoch));
        permit_of(log, ext_key).map(Some)
    }
}

impl EffectRunner {
    /// Check the provisioned service against the one this invocation was allowed to
    /// contact before handing it the lookup key (§16.4).
    pub async fn extension_lookup_matches(&self, permit: &EffectPermit, prefix: &str) -> Result<bool> {
        let log = self.log(permit.space, permit.request).await?;
        Ok(log.record.is_some_and(|r| r.statement.attempt_id == permit.attempt)
            && log.extension.is_some_and(|contract| contract.prefix == prefix))
    }

    /// PB5 has its own recovery pass. A settled effect has already disappeared from
    /// the unknown inbox, even if the process died before it queued the result.
    pub async fn pending_extension_results(&self) -> Result<Vec<(SpaceId, RequestId)>> {
        self.endpoint.run(|ctx| {
            let mut pending = Vec::new();
            for (_, log) in ctx.tx.scan::<AttemptLog>(kind::ATTEMPT, &[])? {
                if log.extension.is_none() || !log.record_acked || log.evidence_gap
                    || !log.record.as_ref().is_some_and(|r| r.statement.executor == ctx.inner.device)
                    || !crate::request::load(ctx.tx, log.space, log.request)?
                        .is_some_and(|held| held.result.is_none() && !held.history_only)
                {
                    continue;
                }
                if let Some(id) = log.result
                    && !crate::outbox::load(ctx.tx, id)?.is_some_and(|entry|
                        matches!(entry.status(), crate::outbox::OutboxStatus::Failed(Outcome::Fenced)))
                {
                    continue;
                }
                if extension_status(ctx, &log)?.is_some() {
                    pending.push((log.space, log.request));
                }
            }
            Ok(pending)
        }).await
    }

    /// Finish an extension result without invoking the guest or taking a call permit.
    /// A new claim only fences the result. Never replace an uncertain outbox send.
    pub async fn finish_extension_result(&self, client: &BrokerClient, space: SpaceId, request: RequestId) -> Result<()> {
        let held = self.request_record(space, request).await?;
        let Some(claim) = held.claim.filter(|claim| claim.device == self.endpoint.device()) else {
            return Err(Outcome::Fenced.into());
        };
        if held.result.is_some() || held.history_only {
            return Ok(());
        }
        if claim.expires() <= self.endpoint.now() {
            self.claim(client, space, request, claim.generation.next().ok_or(Outcome::Fenced)?).await?;
        }
        let _guard = self.lock(space, request).await;
        let mut log = self.log(space, request).await?;
        let Some(record) = &log.record else { return Ok(()) };
        if record.statement.executor != self.endpoint.device() || !log.record_acked || log.evidence_gap
            || self.latest_attempt(space, request).await? != Some(record.statement.attempt_id) {
            return Ok(());
        }
        if let Some(id) = log.result {
            if !matches!(self.endpoint.outbox_status(id).await?, crate::outbox::OutboxStatus::Failed(Outcome::Fenced)) {
                return Ok(());
            }
            log.result = None;
        }
        let Some(status) = self.endpoint.run({
            let log = log.clone();
            move |ctx| extension_status(ctx, &log)
        }).await? else { return Ok(()) };
        let body = log.response.as_ref().map(|response| response.body.clone()).unwrap_or_default();
        self.queue_completion(log, status, body).await?;
        Ok(())
    }

    pub(super) async fn queue_completion(&self, mut log: AttemptLog, status: ResultStatus, body: Vec<u8>) -> Result<OutboxId> {
        if let Some(id) = log.result {
            return Ok(id);
        }
        // The outbox entry and its identity in the log commit together, before
        // transport can prepare the result and sign its send generation (§4.6).
        self.endpoint.run_changed(move |ctx| {
            let id = crate::ops::queue_result(ctx, log.space, log.thread, rtk_proto::ResultPayload { request: log.request, status, output: body, possible_duplicates: log.duplicates }, Some(log.claim_generation), None)?;
            log.result = Some(id);
            persist_log(ctx, &mut log)?;
            Ok(id)
        }).await
    }
}

fn extension_status(ctx: &Ctx<'_>, log: &AttemptLog) -> Result<Option<ResultStatus>> {
    let (Some(contract), Some(record)) = (&log.extension, &log.record) else { return Ok(None) };
    if let Some(shown) = contract.shown {
        // A saved lookup reply alone does not prove the resolution was journaled.
        let decision = resolutions(ctx, log.space, log.request)?.into_iter()
            .filter(|r| r.attempt_id == record.statement.attempt_id)
            .max_by_key(|r| r.time);
        if !decision.is_some_and(|r| r.reconciler == ctx.inner.device && r.resolution == shown) {
            return Ok(None);
        }
        return Ok(match shown {
            Resolution::ConfirmedDone => Some(ResultStatus::Completed),
            Resolution::ConfirmedNotDone => Some(ResultStatus::Failed(Outcome::Failed)),
            Resolution::Abandoned => None,
        });
    }
    Ok(match &log.outcome {
        Some(outcome) if log.outcome_acked && outcome.statement.attempt_id == record.statement.attempt_id => match outcome.statement.status {
            OutcomeStatus::Done => Some(ResultStatus::Completed),
            OutcomeStatus::FailedDefinite => Some(ResultStatus::Failed(Outcome::Failed)),
            OutcomeStatus::Unknown => None,
        },
        _ => None,
    })
}
