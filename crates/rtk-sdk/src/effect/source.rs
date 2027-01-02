//! §7.10, §10.6. A webhook, bridge or notice may execute in a note-to-self.
//! Send only its signed disclosure and coarse result to the original audience.
use super::*;
use rtk_types::RegistrationId;

#[derive(Serialize, Deserialize)]
pub(super) struct Copy {
    registration: RegistrationId,
    attempt: AttemptEvent,
    outcome: Option<Signed<OutcomeRecord>>,
}

const BINDING: &str = "disclosed-registration";
const SENT: &str = "source-disclosure-sent";

pub(super) fn queue(ctx: &mut Ctx<'_>, log: &AttemptLog) -> Result<()> {
    let (Some(intent), Some(record)) = (&log.disclosure, &log.record) else {
        return Ok(());
    };
    let DisclosedObject::Message(message) = intent.statement.object else {
        return Ok(());
    };
    if !log.record_acked
        || !crate::device_rotation::signed_here(ctx, record.statement.executor, record)?
        || !matches!(
            intent.statement.path,
            DisclosurePath::Webhook | DisclosurePath::Bridge(_) | DisclosurePath::Notify(_)
        )
    {
        return Ok(());
    }
    let Some(registration) = crate::outbound::registration(ctx.tx, log.space, log.request)? else {
        return Ok(());
    };
    let outcome = if log.outcome_acked {
        log.outcome.clone()
    } else {
        None
    };
    let key = rtk_codec::to_vec(&(
        message.space,
        record.statement.attempt_id,
        outcome.as_ref().map(|o| o.statement.status),
    ))?;
    if ctx.tx.exists(SENT, &key)? {
        return Ok(());
    }
    let Some(held) = crate::receive::message(ctx.tx, message.space, message.seq)?
        .filter(|m| m.reference() == message)
    else {
        // A digest can name a synthetic reference, with no single source audience.
        return Ok(());
    };
    let mut statement = intent.statement.clone();
    statement.space = message.space;
    let intent = Signed::sign(statement, ctx.inner.keys().signing())?;
    let copy = Copy {
        registration,
        attempt: AttemptEvent::new(record.clone(), Some(intent), Default::default())?,
        outcome,
    };
    let mut compose = Compose::new(
        message.space,
        held.header.statement.thread,
        Payload::Control(ControlPayload::Domain {
            name: DISCLOSURE_CONTROL.into(),
            body: rtk_codec::to_vec(&copy)?,
        }),
    );
    compose.audience = held.header.statement.audience.clone();
    crate::outbox::queue(ctx, compose)?;
    ctx.tx.put(SENT, &key, &())
}

pub(super) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: rtk_types::PrincipalId,
    copy: Copy,
) -> Result<()> {
    let event = copy.attempt;
    let intent = event.disclosure().ok_or(Outcome::Malformed)?;
    let d = &intent.statement;
    if d.space != space
        || !matches!(d.object, DisclosedObject::Message(message) if message.space == space)
        || !matches!(
            d.path,
            DisclosurePath::Webhook | DisclosurePath::Bridge(_) | DisclosurePath::Notify(_)
        )
        || d.time > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        || !event.approvals().is_empty()
        || event.record().statement.effect_class == EffectClass::E1
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::facts::sent(ctx, sender, d.actor, intent)?;
    crate::facts::sent(ctx, sender, d.actor, event.record())?;
    if let Some(result) = &copy.outcome {
        crate::facts::sent(ctx, sender, d.actor, result)?;
        if result.statement.attempt_id != d.attempt_id || result.statement.executor != d.actor {
            return Err(Outcome::TargetMismatch.into());
        }
    }
    let key = disclosure_key(space, d.ledger_id);
    if ctx
        .tx
        .get::<RegistrationId>(BINDING, &key)?
        .is_some_and(|id| id != copy.registration)
    {
        return Err(Outcome::Fenced.into());
    }
    ctx.tx.put(BINDING, &key, &copy.registration)?;
    record_disclosure(ctx, intent)?;
    crate::label_state::record_event(ctx, space, &EvidenceEvent::Attempt(Box::new(event)))?;
    if let Some(outcome) = copy.outcome {
        crate::label_state::record_event(ctx, space, &EvidenceEvent::Outcome(outcome))?;
    }
    Ok(())
}

pub(crate) fn binding(
    tx: &crate::store::Tx<'_>,
    d: &DisclosureIntent,
) -> Result<Option<rtk_labels::ledger::ExportedObjectId>> {
    Ok(tx
        .get::<RegistrationId>(BINDING, &disclosure_key(d.space, d.ledger_id))?
        .map(rtk_labels::ledger::ExportedObjectId::Registration))
}
