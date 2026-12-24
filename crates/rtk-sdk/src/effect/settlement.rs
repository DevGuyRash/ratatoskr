//! Settling an effect whose outcome is unknown by what somebody who knows it says (PRD §10.2,
//! §10.6): the custodian that made the call, or the outside system asked by the effect's own
//! external key. The asker gets the key from [`EffectRunner::open_question`] and hands what it
//! was shown to [`EffectRunner::settle_shown`].
//!
//! Nothing here calls the outside system for the effect again. A settlement is the ordinary signed
//! resolution of a reconciler: it needs `reconcile` in the space, and whatever a token alone may
//! not settle (§20.1) stays open for a person.
use super::*;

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
        if let Some(response) = shown.response {
            // First, so that whoever reads the effect as done finds what it returned.
            let mut log = self.log(space, request).await?;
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
