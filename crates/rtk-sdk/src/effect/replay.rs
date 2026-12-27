//! The temporary input of an E2 extension takeover (PRD §§9, 10.2–10.4, 16.4).
//! Only the replay row and its transport carry the saved call. PB5 needs the
//! commitment and the lookup contract even after the input has gone.
use super::*;
use settlement::{EXTENSION_TARGET_CONTROL, Replay, target_key};

const INPUT: &str = "extension-replay";
const LIVE: &str = "extension-replay-live/2";
const EXPIRY: &str = "extension-replay-expiry/1";
const DRAFT: &str = "extension-replay-draft/2";
const CLOSED: &str = "extension-replay-closed/1";

#[derive(Serialize, Deserialize, Clone, Copy)]
pub(super) struct Window {
    space: SpaceId,
    request: RequestId,
    executor: DeviceId,
    attempt: AttemptId,
    generation: Generation,
    expires: Timestamp,
}

impl Window {
    pub(super) fn new(log: &AttemptLog, record: &AttemptRecord, retention: DurationMs) -> Self {
        Self {
            space: log.space,
            request: log.request,
            executor: record.executor,
            attempt: record.attempt_id,
            generation: record.claim_generation,
            expires: log
                .key_started
                .unwrap_or(record.time)
                .saturating_add(retention),
        }
    }

    fn key(self) -> Vec<u8> {
        target_key(self.space, self.executor, self.attempt)
    }

    fn index(self, ctx: &Ctx<'_>, suffix: &[u8]) -> Result<Vec<u8>> {
        let request = log_key(self.space, self.request);
        let key = [request.as_slice(), suffix].concat();
        ctx.tx.put(
            EXPIRY,
            &expiry_key(self.expires, &key),
            &(self.expires, request),
        )?;
        Ok(key)
    }

    fn ended(self, ctx: &Ctx<'_>) -> Result<bool> {
        if ctx.now >= self.expires || ctx.tx.exists(CLOSED, &self.key())? {
            return Ok(true);
        }
        let Some(request) = crate::request::load(ctx.tx, self.space, self.request)? else {
            return Ok(true);
        };
        if request.result.is_some() || crate::dispatch::content_gone(ctx.tx, request.message())? {
            return Ok(true);
        }
        let key = crate::evidence::outcome_key(self.space, self.attempt);
        if ctx
            .tx
            .get::<Signed<OutcomeRecord>>(crate::evidence::OUTCOME, &key)?
            .is_some_and(|o| o.statement.status != OutcomeStatus::Unknown)
        {
            return Ok(true);
        }
        // Only the latest journaled attempt can be resumed. In particular,
        // the last prepaid send carries no input to replace the previous one.
        let effect = crate::outbound::effect_id(ctx.tx, self.space, self.request)?;
        let position: Option<Seq> = ctx.tx.get("attempt-position", &key)?;
        // PB2 precedes evidence replay. Include our acknowledged log and
        // other holders’ authenticated attempt copies in that interval.
        let own = ctx
            .tx
            .get::<AttemptLog>(kind::ATTEMPT, &log_key(self.space, self.request))?
            .filter(|log| log.record_acked)
            .and_then(|log| log.record);
        let journal = ctx
            .tx
            .scan::<Signed<AttemptRecord>>(crate::evidence::ATTEMPT, effect.as_bytes())?;
        let copies = ctx
            .tx
            .scan::<Signed<AttemptRecord>>(kind::ATTEMPT_COPY, effect.as_bytes())?;
        for record in own
            .into_iter()
            .chain(journal.into_iter().chain(copies).map(|(_, record)| record))
        {
            let other = record.statement;
            if other.claim_generation > self.generation
                || (position.is_some()
                    && ctx.tx.get::<Seq>(
                        "attempt-position",
                        &crate::evidence::outcome_key(self.space, other.attempt_id),
                    )? > position)
            {
                return Ok(true);
            }
        }
        Ok(decisions(ctx, self.space, self.request)?.iter().any(|d| {
            d.attempt_id == self.attempt
                || d.attempt_id == NO_ATTEMPT
                || d.resolution != Resolution::ConfirmedNotDone
        }))
    }

    fn keep(self, ctx: &Ctx<'_>, input: &Replay, message: Option<MessageRef>) -> Result<()> {
        let key = self.key();
        if input.remaining == 0 || self.ended(ctx)? {
            if let Some(m) = message {
                crate::receive::retire_retry(ctx, m.space, m.seq)?;
            }
            return Ok(());
        }
        let live = self.index(ctx, &key)?;
        if let Some((_, Some(prior))) = ctx.tx.get::<(Window, Option<MessageRef>)>(LIVE, &live)? {
            if let Some(m) = message.filter(|m| *m != prior) {
                crate::receive::retire_retry(ctx, m.space, m.seq)?;
            }
            return Ok(());
        }
        ctx.tx.put(INPUT, &key, input)?;
        ctx.tx.put(LIVE, &live, &(self, message))
    }
}

pub(super) fn reserve(ctx: &Ctx<'_>, log: &mut AttemptLog) -> Result<()> {
    if let (Some(record), Some(contract)) = (&log.record, &mut log.extension)
        && let Some(input) = contract.replay.take()
        && record.statement.effect_class == EffectClass::E2
        && input.remaining > 0
    {
        let retention = contract.retention;
        Window::new(log, &record.statement, retention).keep(ctx, &input, None)?;
    }
    Ok(())
}

/// PB1 cannot have sent. Under the effect lock a fresh journal replay
/// covering this claim can distinguish an unpublished reservation from
/// a lost acknowledgment. Only the former can yield to the previous input.
pub(super) fn reopen_reservation(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    let Some(mut log) = read_log(ctx, &log_key(space, request))? else {
        return Ok(());
    };
    let Some(pending) = log.record.as_ref().map(|r| &r.statement) else {
        return Ok(());
    };
    if log.record_acked
        || log.extension.is_none()
        || log.evidence_gap
        || log.outcome.is_some()
        || log.call_started.is_some()
        || pending.executor != ctx.inner.device
        || pending.effect_class != EffectClass::E2
        || !covered(ctx, &log)?
        || crate::evidence::holds(ctx, space, pending.attempt_id)?
        || crate::rejoin::resync_held(ctx.tx, space)?
        || !holds_reconcile(ctx, space)?
    {
        return Ok(());
    }
    let records: Vec<Signed<AttemptRecord>> = ctx
        .tx
        .scan(crate::evidence::ATTEMPT, log.effect.as_bytes())?
        .into_iter()
        .map(|(_, record)| record)
        .collect();
    let Some(prior) = latest_of(ctx, space, request, &records)? else {
        return Ok(());
    };
    let a = &prior.statement;
    if a.request_id != request
        || a.effect_id != log.effect
        || a.effect_class != EffectClass::E2
        || a.args_commitment != pending.args_commitment
        || !crate::evidence::holds(ctx, space, a.attempt_id)?
        || !ctx
            .tx
            .exists(INPUT, &target_key(space, a.executor, a.attempt_id))?
    {
        return Ok(());
    }
    verify_stored_attempt(ctx, prior)?;
    let id = pending.attempt_id;
    ctx.tx
        .put(CLOSED, &target_key(space, pending.executor, id), &())?;
    log.attempts.retain(|attempt| *attempt != id);
    log.disclosure = None;
    log.approvals.clear();
    log.record = None;
    inherit_attempt_history(ctx, &mut log, &records)?;
    let contract = log.extension.take();
    journaled_elsewhere(ctx, &mut log, prior.clone())?;
    log.extension = contract;
    persist_log(ctx, &mut log)
}

impl EffectRunner {
    pub(super) async fn saved_input(&self, log: &AttemptLog) -> Result<Option<Replay>> {
        let Some(record) = &log.record else {
            return Ok(None);
        };
        let key = target_key(
            log.space,
            record.statement.executor,
            record.statement.attempt_id,
        );
        self.endpoint.run(move |ctx| ctx.tx.get(INPUT, &key)).await
    }
}

// Revision two carries a fixed expiry from the first use of the key. The
// receiving device need not have installed the extension or adopted a claim.
type Target = (u8, Window, [u8; 32], Option<Replay>);

pub(crate) fn track_draft(ctx: &Ctx<'_>, id: OutboxId, payload: &Payload) -> Result<()> {
    if let Some(window) = input_window(payload) {
        changed(ctx.tx, window.space, window.request);
        ctx.tx
            .put(DRAFT, &window.index(ctx, &id.0)?, &(id, window))?;
    }
    Ok(())
}

pub(crate) fn receive_extension_target(
    ctx: &Ctx<'_>,
    message: MessageRef,
    executor: DeviceId,
    bytes: &[u8],
    history_only: bool,
) -> Result<()> {
    if !history_only
        && let Ok((2, window, target, input)) = rtk_codec::from_slice::<Target>(bytes)
        && window.executor == executor
        && window.space == message.space
    {
        ctx.tx
            .put(EXTENSION_TARGET_CONTROL, &window.key(), &target)?;
        changed(ctx.tx, window.space, window.request);
        if let Some(input) = input {
            window.keep(ctx, &input, Some(message))?;
        }
    } else {
        // An old control has no trustworthy end time for its saved input.
        if !history_only {
            let old = rtk_codec::from_slice::<(AttemptId, [u8; 32], Option<Replay>)>(bytes)
                .map(|(id, target, _)| (id, target))
                .or_else(|_| rtk_codec::from_slice::<(AttemptId, [u8; 32])>(bytes));
            if let Ok((attempt, target)) = old {
                ctx.tx.put(
                    EXTENSION_TARGET_CONTROL,
                    &target_key(message.space, executor, attempt),
                    &target,
                )?;
            }
        }
        crate::receive::retire_retry(ctx, message.space, message.seq)?;
    }
    Ok(())
}

fn expiry_key(expires: Timestamp, key: &[u8]) -> Vec<u8> {
    [&expires.as_millis().to_be_bytes()[..], key].concat()
}

pub(crate) fn changed(tx: &crate::store::Tx<'_>, space: SpaceId, request: RequestId) {
    tx.replay_checks
        .borrow_mut()
        .insert(log_key(space, request));
}

fn input_window(payload: &Payload) -> Option<Window> {
    if let Payload::Control(ControlPayload::Domain { name, body }) = payload
        && name == EXTENSION_TARGET_CONTROL
        && let Ok((2, window, _, Some(_))) = rtk_codec::from_slice::<Target>(body)
    {
        Some(window)
    } else {
        None
    }
}

pub(crate) fn burned(tx: &crate::store::Tx<'_>, payload: &Payload) {
    if let Some(window) = input_window(payload) {
        changed(tx, window.space, window.request);
    }
}

// Only the earliest deadline matters on an unrelated endpoint read.
pub(crate) fn expire(ctx: &Ctx<'_>) -> Result<()> {
    while let Some((key, (expires, request))) = ctx
        .tx
        .scan_after::<(Timestamp, Vec<u8>)>(EXPIRY, &[], None, 1)?
        .pop()
    {
        if expires > ctx.now {
            break;
        }
        ctx.tx.delete(EXPIRY, &key)?;
        purge(ctx, &request)?;
    }
    Ok(())
}

// Check new evidence before commit, after request and message projections agree.
pub(crate) fn finish(ctx: &Ctx<'_>) -> Result<()> {
    for request in ctx.tx.replay_checks.take() {
        purge(ctx, &request)?;
    }
    Ok(())
}

fn purge(ctx: &Ctx<'_>, request: &[u8]) -> Result<()> {
    for (key, (window, message)) in ctx.tx.scan::<(Window, Option<MessageRef>)>(LIVE, request)? {
        if window.ended(ctx)?
            || match message {
                Some(m) => crate::dispatch::content_gone(ctx.tx, m)?,
                None => false,
            }
        {
            ctx.tx.delete(INPUT, &window.key())?;
            ctx.tx.delete(EXPIRY, &expiry_key(window.expires, &key))?;
            ctx.tx.delete(LIVE, &key)?;
            ctx.tx.put(CLOSED, &window.key(), &())?;
            if let Some(m) = message {
                crate::receive::retire_retry(ctx, m.space, m.seq)?;
            }
        }
    }
    for (key, (id, window)) in ctx.tx.scan::<(OutboxId, Window)>(DRAFT, request)? {
        if crate::outbox::holds_body(ctx.tx, id.key())? {
            if !window.ended(ctx)? {
                continue;
            }
            crate::outbox::burn_derived_draft(ctx, id)?;
            crate::outbox::forget_body(ctx.tx, id.key())?;
            if let Some(mut entry) = crate::outbox::load(ctx.tx, id)?
                && let crate::outbox::EntryState::Prepared { mls, .. } = &mut entry.state
            {
                mls.clear();
                crate::outbox::store(ctx.tx, &entry)?;
            }
        }
        ctx.tx.delete(DRAFT, &key)?;
        ctx.tx.delete(EXPIRY, &expiry_key(window.expires, &key))?;
    }
    Ok(())
}
