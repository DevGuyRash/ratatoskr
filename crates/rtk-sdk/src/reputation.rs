//! Local, explainable reputation (PRD §13.3; spec 11 §2.7, §4.8). This endpoint derives a signal
//! from each event §13.3 names that it observes itself: a message it bounced, a defect report it
//! filed, a message it quarantined, a report it verified. A signal cites the message it rests on,
//! goes to its subject, which can answer it, and fades. There is no score and no ledger: nothing
//! here grants or removes a right, and only the observer's own devices share its judgments.
use crate::dispatch::content_gone;
use crate::endpoint::{Ctx, Endpoint};
use crate::receive::{self, verdict};
use crate::{Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Audience, ControlPayload, Payload, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, Kind, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

const SIGNAL: &str = "reputation-signal";
const RESPONSE: &str = "reputation-response";
const RESPONSE_REF: &str = "reputation-response-ref";
/// The sealed control that shows a subject a signal about it.
pub(crate) const SIGNAL_CONTROL: &str = "rtk-sdk.reputation-signal";
/// Authenticated in-group domain name of a subject's reputation response.
pub const REPUTATION_RESPONSE_CONTROL: &str = "rtk-sdk.reputation-response";
/// How long a signal takes to lose half its weight.
pub const REPUTATION_HALF_LIFE: DurationMs = DurationMs::from_days(30);
/// A signal this many half-lives old weighs under a thousandth, and is forgotten.
const FORGOTTEN: u64 = 10;
/// The most signals about one principal derived in a day, whatever it does.
const DAILY: usize = 16;
/// The most signals one device may have shown this principal.
const SHOWN: usize = 256;
const MAX_TEXT: usize = 4096;

/// Names the event a signal rests on: the same for every endpoint that observed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SignalId(pub [u8; 16]);

/// What was observed about the subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SignalKind {
    /// The observer refused a message of the subject and told it so. The evidence is the message.
    Bounce,
    /// The observer reported a defect in what the subject owns. The evidence is the report.
    DefectReport,
    /// The observer quarantined a message of the subject: handling it kept failing, or it was
    /// part of a wake loop. The evidence is the message.
    Quarantine,
    /// The observer, a declared moderator, verified a franked report of a message of the subject.
    /// The evidence is the message.
    VerifiedReport,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationResponse {
    pub signal: SignalId,
    pub subject: PrincipalId,
    pub device: DeviceId,
    pub text: String,
    pub at: Timestamp,
}
impl Statement for ReputationResponse {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.reputation-response", KeyClass::Device)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationSignal {
    pub id: SignalId,
    pub subject: PrincipalId,
    pub observer: DeviceId,
    pub evidence: MessageRef,
    pub kind: SignalKind,
    pub observed_at: Timestamp,
    pub half_life: DurationMs,
}
impl Statement for ReputationSignal {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.reputation-signal", KeyClass::Device)
    }
}

/// A signal as it stands now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReputationView {
    pub signal: ReputationSignal,
    /// Number of completed half-lives: the local policy weight is multiplied by 2^-n.
    pub half_lives: u64,
    /// Burned evidence is usable only as an attestation, never as verifiable evidence.
    pub evidence_unavailable: bool,
    /// The subject's answer.
    pub response: Option<Signed<ReputationResponse>>,
}

fn signal_id(subject: PrincipalId, kind: SignalKind, evidence: MessageRef) -> Result<SignalId> {
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.sdk.reputation-signal-id",
        &(subject, kind, evidence),
    )?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(SignalId(id))
}
fn event_key(subject: PrincipalId, id: SignalId) -> Vec<u8> {
    [subject.as_bytes().as_slice(), &id.0].concat()
}
fn key(signal: &ReputationSignal) -> Vec<u8> {
    let mut key = event_key(signal.subject, signal.id);
    key.extend_from_slice(signal.observer.as_bytes());
    key
}
fn half_lives(signal: &ReputationSignal, now: Timestamp) -> Result<u64> {
    now.saturating_since(signal.observed_at)
        .as_millis()
        .checked_div(signal.half_life.as_millis())
        .ok_or_else(|| crate::store::corrupt("reputation signal"))
}
fn faded(signal: &ReputationSignal, now: Timestamp) -> Result<bool> {
    Ok(half_lives(signal, now)? >= FORGOTTEN)
}

/// Whether the message a signal cites can no longer be shown: it burned, or it is not held here.
/// A refused message is held as it was delivered, so its refusal can still be checked.
fn evidence_unavailable(ctx: &Ctx<'_>, evidence: MessageRef) -> Result<bool> {
    let held = receive::message(ctx.tx, evidence.space, evidence.seq)?
        .filter(|held| held.reference() == evidence);
    Ok(match held {
        None => true,
        Some(held) if matches!(held.status, receive::MessageStatus::Denied(_)) => {
            content_gone(ctx.tx, evidence)?
        }
        Some(_) => crate::dispatch::retention_gate(ctx, evidence)?.is_err(),
    })
}

/// Derive this endpoint's signal about `subject` from an event it observed itself, once per
/// event, and show it to the subject. Observing never fails the event it observes.
pub(crate) fn observe(
    ctx: &mut Ctx<'_>,
    subject: PrincipalId,
    kind: SignalKind,
    evidence: MessageRef,
) -> Result<()> {
    if subject == ctx.principal()? {
        return Ok(());
    }
    let signal = ReputationSignal {
        id: signal_id(subject, kind, evidence)?,
        subject,
        observer: ctx.inner.device,
        evidence,
        kind,
        observed_at: ctx.now,
        half_life: REPUTATION_HALF_LIFE,
    };
    if ctx.tx.exists(SIGNAL, &key(&signal))? {
        return Ok(());
    }
    let mut today = 0;
    for (at, old) in ctx
        .tx
        .scan::<ReputationSignal>(SIGNAL, subject.as_bytes())?
    {
        if faded(&old, ctx.now)? {
            ctx.tx.delete(SIGNAL, &at)?;
            ctx.tx.delete(RESPONSE, &event_key(old.subject, old.id))?;
        } else if old.observer == ctx.inner.device
            && ctx.now.saturating_since(old.observed_at) < DurationMs::from_days(1)
        {
            today += 1;
        }
    }
    if today >= DAILY {
        return Ok(());
    }
    // The subject sees it where it can be reached: in the space it happened in. A signal that
    // cannot be shown to it there is not kept either (§13.3).
    ctx.tx.raw().execute_batch("SAVEPOINT reputation_show")?;
    let kept = ctx
        .tx
        .put(SIGNAL, &key(&signal), &signal)
        .and_then(|()| show(ctx, signal));
    match verdict(kept) {
        Ok(Ok(())) => ctx.tx.raw().execute_batch("RELEASE reputation_show")?,
        Ok(Err(outcome)) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO reputation_show; RELEASE reputation_show")?;
            tracing::debug!(target: "rtk_sdk", %outcome, "no reputation signal: its subject cannot be shown it");
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

fn show(ctx: &mut Ctx<'_>, signal: ReputationSignal) -> Result<()> {
    let record = crate::space::load(ctx.tx, signal.evidence.space)?;
    if !crate::space::roster(ctx, record.space)?
        .iter()
        .any(|member| member.principal == signal.subject)
    {
        return Err(Outcome::NotVisible.into());
    }
    let subject = signal.subject;
    let signed = Signed::sign(signal, ctx.inner.keys().signing())?;
    control(
        ctx,
        &record,
        SIGNAL_CONTROL,
        rtk_codec::to_vec(&signed)?,
        [subject].into(),
    )?;
    tell(ctx, &signed.statement)
}

/// Queue a sealed control for `to` and this principal's own devices.
fn control(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    name: &str,
    body: Vec<u8>,
    mut to: std::collections::BTreeSet<PrincipalId>,
) -> Result<crate::OutboxId> {
    to.insert(ctx.principal()?);
    let mut compose = crate::Compose::new(
        record.space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: name.into(),
            body,
        }),
    );
    compose.audience = Audience::Principals(to);
    crate::outbox::queue(ctx, compose)
}

/// This endpoint refused `message` with `outcome` and queued the denial its sender receives.
pub(crate) fn bounced(ctx: &mut Ctx<'_>, message: MessageRef, outcome: &Outcome) -> Result<()> {
    // What this endpoint lacked, or what time or the host did, says nothing about the sender.
    if !matches!(
        outcome,
        Outcome::Malformed
            | Outcome::HeaderMismatch
            | Outcome::PolicyDenied
            | Outcome::BudgetDenied
            | Outcome::DeclinedByRecipientPolicy
            | Outcome::DeclinedByExecutor
    ) {
        return Ok(());
    }
    let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(());
    };
    // Whoever carried the message chose who it claims to be from until step 1 authenticated it: a
    // refusal there says nothing about that principal.
    if held.refused_at.is_some_and(|step| step < 2) {
        return Ok(());
    }
    // A bounced signal or answer would otherwise beget another signal.
    if matches!(
        held.header.statement.kind,
        Kind::Control | Kind::Receipt | Kind::Checkpoint
    ) {
        return Ok(());
    }
    observe(ctx, held.sender, SignalKind::Bounce, message)
}

/// This endpoint sent a defect report to the owners of its target, and it was sequenced.
pub(crate) fn defect_reported(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    audience: &Audience,
) -> Result<()> {
    if let Audience::Principals(owners) = audience {
        for owner in owners {
            observe(ctx, *owner, SignalKind::DefectReport, message)?;
        }
    }
    Ok(())
}

/// This endpoint stopped handling `message`, or its sender's wakes with it.
pub(crate) fn quarantined(ctx: &mut Ctx<'_>, message: MessageRef) -> Result<()> {
    match receive::message(ctx.tx, message.space, message.seq)? {
        Some(held) => observe(ctx, held.sender, SignalKind::Quarantine, message),
        None => Ok(()),
    }
}

/// This endpoint, a declared moderator, opened a franked report and verified it.
pub(crate) fn report_verified(
    ctx: &mut Ctx<'_>,
    source: MessageRef,
    sender: DeviceId,
) -> Result<()> {
    match crate::facts::principal_of(ctx.tx, sender)? {
        Some(subject) => observe(ctx, subject, SignalKind::VerifiedReport, source),
        None => Ok(()),
    }
}

/// Keep a signal `sender` shows this principal about itself.
pub(crate) fn apply_signal(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let signed: Signed<ReputationSignal> = rtk_codec::from_slice(bytes)?;
    let signal = &signed.statement;
    let me = ctx.principal()?;
    if signal.subject != me {
        return Ok(());
    }
    if sender == me
        || signal.observer != device
        || signal.evidence.space != space
        || signal.half_life != REPUTATION_HALF_LIFE
        || signal.id != signal_id(me, signal.kind, signal.evidence)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    signed.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        sender,
        device,
    )?)?;
    // A cited message this endpoint holds must be what the signal says it is.
    if let Some(held) = receive::message(ctx.tx, space, signal.evidence.seq)? {
        let author = match signal.kind {
            SignalKind::DefectReport => sender,
            _ => me,
        };
        if held.reference() != signal.evidence
            || held.sender != author
            || (signal.kind == SignalKind::DefectReport)
                != (held.header.statement.kind == Kind::DefectReport)
        {
            return Err(Outcome::TargetMismatch.into());
        }
    }
    keep(ctx, signal)
}

/// Neither another copy nor another delivery path restarts the clock.
fn keep(ctx: &Ctx<'_>, signal: &ReputationSignal) -> Result<()> {
    if ctx.tx.exists(SIGNAL, &key(signal))? || faded(signal, ctx.now)? {
        return Ok(());
    }
    let mut shown = 0;
    for (at, old) in ctx
        .tx
        .scan::<ReputationSignal>(SIGNAL, signal.subject.as_bytes())?
    {
        if faded(&old, ctx.now)? {
            ctx.tx.delete(SIGNAL, &at)?;
        } else if old.observer == signal.observer {
            shown += 1;
        }
    }
    if shown >= SHOWN {
        return Err(Outcome::Overloaded.into());
    }
    let mut signal = signal.clone();
    signal.observed_at = signal.observed_at.min(ctx.now);
    ctx.tx.put(SIGNAL, &key(&signal), &signal)
}

/// Keep the subject's answer to a signal this endpoint knows.
pub(crate) fn apply_response(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let (evidence, response): (MessageRef, Signed<ReputationResponse>) =
        rtk_codec::from_slice(bytes)?;
    let value = &response.statement;
    if evidence.space != message.space
        || value.subject != sender
        || value.device != device
        || value.text.len() > MAX_TEXT
    {
        return Err(Outcome::PolicyDenied.into());
    }
    response.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        sender,
        device,
    )?)?;
    let at = event_key(sender, value.signal);
    let signals = ctx.tx.scan::<ReputationSignal>(SIGNAL, &at)?;
    let Some((_, signal)) = signals.first() else {
        return Ok(());
    };
    if signal.evidence != evidence {
        return Err(Outcome::TargetMismatch.into());
    }
    save_answer(ctx, signal, &response, message)?;
    if sender != ctx.principal()? {
        for (_, observed) in signals {
            if observed.observer == ctx.inner.device {
                tell(ctx, &observed)?;
            }
        }
    }
    Ok(())
}

fn save_answer(
    ctx: &Ctx<'_>,
    signal: &ReputationSignal,
    response: &Signed<ReputationResponse>,
    message: MessageRef,
) -> Result<()> {
    let reference = rtk_codec::to_vec(&signal.evidence)?;
    let at = event_key(signal.subject, signal.id);
    // Different signals can cite the same evidence. Order answers per event, and
    // also keep the latest reference for the evidence-based inspection API.
    if let Some(previous) = ctx.tx.get::<MessageRef>(RESPONSE_REF, &at)?
        && previous.seq >= message.seq
    {
        return Ok(());
    }
    ctx.tx.put(RESPONSE, &at, response)?;
    ctx.tx.put(RESPONSE_REF, &at, &message)?;
    if ctx
        .tx
        .get::<MessageRef>(RESPONSE_REF, &reference)?
        .is_none_or(|previous| previous.seq < message.seq)
    {
        ctx.tx.put(RESPONSE_REF, &reference, &message)?;
    }
    Ok(())
}

fn view(ctx: &Ctx<'_>, signal: ReputationSignal) -> Result<ReputationView> {
    Ok(ReputationView {
        half_lives: half_lives(&signal, ctx.now)?,
        evidence_unavailable: evidence_unavailable(ctx, signal.evidence)?,
        response: ctx
            .tx
            .get(RESPONSE, &event_key(signal.subject, signal.id))?,
        signal,
    })
}

impl Endpoint {
    /// The signals this principal's devices derived, and those others derived about this principal, with
    /// the subject's answers. This is local evidence, never a global score or a roster.
    pub async fn reputation_observations(
        &self,
        space: Option<SpaceId>,
    ) -> Result<Vec<ReputationView>> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            let mut views = Vec::new();
            let devices = own_devices(ctx, me)?;
            for (_, signal) in ctx.tx.scan::<ReputationSignal>(SIGNAL, &[])? {
                if space.is_some_and(|space| signal.evidence.space != space)
                    || faded(&signal, ctx.now)?
                {
                    continue;
                }
                if signal.subject != me
                    && signal.observer != ctx.inner.device
                    && !devices
                        .device(signal.observer)
                        .is_some_and(|device| device.is_active())
                {
                    continue;
                }
                views.push(view(ctx, signal)?);
            }
            views.sort_by_key(|view| (view.signal.observed_at, view.signal.id));
            Ok(views)
        })
        .await
    }

    /// Answer, as its subject, every signal shown to this principal that cites `evidence`. The
    /// answer is sealed to their observers and remains prose, never authorization.
    pub async fn respond_reputation_evidence(
        &self,
        evidence: MessageRef,
        text: String,
    ) -> Result<crate::OutboxId> {
        if text.trim().is_empty() || text.len() > MAX_TEXT {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            let mut signals: std::collections::BTreeMap<_, std::collections::BTreeSet<_>> =
                Default::default();
            for (_, signal) in ctx.tx.scan::<ReputationSignal>(SIGNAL, me.as_bytes())? {
                if signal.evidence == evidence
                    && !faded(&signal, ctx.now)?
                    && let Some(observer) = crate::facts::principal_of(ctx.tx, signal.observer)?
                {
                    signals.entry(signal.id).or_default().insert(observer);
                }
            }
            let record = crate::space::load(ctx.tx, evidence.space)?;
            let mut first = None;
            for (signal, observers) in signals {
                let response = Signed::sign(
                    ReputationResponse {
                        signal,
                        subject: me,
                        device: ctx.inner.device,
                        text: text.clone(),
                        at: ctx.now,
                    },
                    ctx.inner.keys().signing(),
                )?;
                let id = control(
                    ctx,
                    &record,
                    REPUTATION_RESPONSE_CONTROL,
                    rtk_codec::to_vec(&(evidence, response))?,
                    observers,
                )?;
                first.get_or_insert(id);
            }
            first.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }

    /// The sequenced response associated with an input, when one was observed here.
    pub async fn reputation_response_ref(
        &self,
        evidence: MessageRef,
    ) -> Result<Option<MessageRef>> {
        self.run(move |ctx| ctx.tx.get(RESPONSE_REF, &rtk_codec::to_vec(&evidence)?))
            .await
    }
}

/// The same sealed note-to-self as blocks (§6.11). Only the observing device speaks,
/// authenticated by MLS. A copy never becomes another device's observation.
pub(crate) const SHARED_CONTROL: &str = "rtk-sdk.observation/1";

#[derive(Serialize, Deserialize)]
struct Observation {
    signal: ReputationSignal,
    header: rtk_proto::SignedHeader,
    annotation: rtk_proto::SignedAnnotation,
    answer: Option<(
        Signed<ReputationResponse>,
        rtk_proto::SignedHeader,
        rtk_proto::SignedAnnotation,
    )>,
}

fn tell(ctx: &mut Ctx<'_>, signal: &ReputationSignal) -> Result<()> {
    for record in crate::space::all(ctx.tx)? {
        if crate::blocks::is_shared(ctx, &record)? {
            share(ctx, &record, signal)?;
        }
    }
    Ok(())
}

/// On joining a note or admitting a device, include earlier, still relevant observations.
pub(crate) fn pass_on(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    if crate::blocks::is_shared(ctx, &record)? {
        for (_, signal) in ctx.tx.scan::<ReputationSignal>(SIGNAL, &[])? {
            if signal.observer == ctx.inner.device && !faded(&signal, ctx.now)? {
                share(ctx, &record, &signal)?;
            }
        }
    }
    Ok(())
}

fn share(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    signal: &ReputationSignal,
) -> Result<()> {
    let evidence = signal.evidence;
    let Some(held) = receive::message(ctx.tx, evidence.space, evidence.seq)? else {
        return Ok(());
    };
    let at = event_key(signal.subject, signal.id);
    // Older stores indexed the answer's location only by evidence.
    let location = match ctx.tx.get::<MessageRef>(RESPONSE_REF, &at)? {
        Some(reference) => Some(reference),
        None => ctx.tx.get(RESPONSE_REF, &rtk_codec::to_vec(&evidence)?)?,
    };
    let answer = match (ctx.tx.get(RESPONSE, &at)?, location) {
        (Some(answer), Some(reference)) => receive::message(ctx.tx, evidence.space, reference.seq)?
            .filter(|message| message.reference() == reference)
            .map(|message| (answer, message.header, message.annotation)),
        _ => None,
    };
    let observation = Observation {
        signal: signal.clone(),
        header: held.header,
        annotation: held.annotation,
        answer,
    };
    // A held or unavailable note must never prevent showing the signal to its subject.
    if let Err(outcome) = verdict(control(
        ctx,
        record,
        SHARED_CONTROL,
        rtk_codec::to_vec(&observation)?,
        Default::default(),
    ))? {
        tracing::debug!(target: "rtk_sdk", %outcome, "observation not shared");
    }
    Ok(())
}

fn own_devices(ctx: &Ctx<'_>, me: PrincipalId) -> Result<rtk_identity::DeviceSet> {
    let facts = crate::facts::load(ctx.tx, me)?.ok_or(Outcome::NotAdmitted)?;
    facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)
}

/// Check again at release. A revoked device can still be an MLS member until removal.
pub(crate) fn check_note(ctx: &mut Ctx<'_>, record: &crate::space::SpaceRecord) -> Result<()> {
    let me = ctx.principal()?;
    if record.policy.kind != crate::SpaceKind::Solo {
        return Err(Outcome::PolicyDenied.into());
    }
    let devices = own_devices(ctx, me)?;
    let roster = crate::space::roster(ctx, record.space)?;
    if roster.is_empty()
        || roster.iter().any(|member| {
            member.principal != me
                || !devices
                    .device(member.device)
                    .is_some_and(|device| device.is_active())
        })
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

pub(crate) fn receive_shared(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    sender: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    if record.policy.kind != crate::SpaceKind::Solo
        || sender != ctx.principal()?
        || !crate::facts::is_active(ctx, sender, device)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let Observation {
        signal,
        header,
        annotation,
        answer,
    } = rtk_codec::from_slice(bytes)?;
    let evidence = signal.evidence;
    if signal.observer != device
        || signal.subject == sender
        || signal.half_life != REPUTATION_HALF_LIFE
        || signal.id != signal_id(signal.subject, signal.kind, evidence)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // A device's word is an attestation of its local decision. Require independent
    // evidence of the underlying event even on a device outside the original space.
    let h = &header.statement;
    let defect = signal.kind == SignalKind::DefectReport;
    if crate::sequencer::verify_item(ctx, &annotation)?.message_ref() != evidence
        || header.digest()? != evidence.header_digest
        || h.space != evidence.space
        || defect != (h.kind == Kind::DefectReport)
        || (defect
            && (h.sender_device != device
                || !matches!(&h.audience, Audience::Principals(owners) if owners.contains(&signal.subject))))
        || (matches!(signal.kind, SignalKind::Bounce | SignalKind::Quarantine)
            && matches!(&h.audience, Audience::Principals(to) if !to.contains(&sender)))
        || (!defect && crate::facts::principal_of(ctx.tx, h.sender_device)? != Some(signal.subject))
        || receive::message(ctx.tx, evidence.space, evidence.seq)?
            .is_some_and(|held| held.reference() != evidence)
    {
        return Err(Outcome::TargetMismatch.into());
    }
    crate::evidence::historical_signer(ctx, h.sender_device, &header)?;
    if faded(&signal, ctx.now)? {
        return Ok(());
    }
    keep(ctx, &signal)?;
    if let Some((answer, control, receipt)) = answer {
        let value = &answer.statement;
        let reference = crate::sequencer::verify_item(ctx, &receipt)?.message_ref();
        if reference.space != evidence.space
            || reference.seq <= evidence.seq
            || control.digest()? != reference.header_digest
            || control.statement.kind != Kind::Control
            || control.statement.space != evidence.space
            || control.statement.sender_device != value.device
            || !matches!(&control.statement.audience, Audience::Principals(to) if to.contains(&sender))
            || value.signal != signal.id
            || value.subject != signal.subject
            || value.text.len() > MAX_TEXT
        {
            return Err(Outcome::TargetMismatch.into());
        }
        crate::evidence::historical_signer(ctx, value.device, &control)?;
        answer.verify(&crate::facts::device_key(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            value.subject,
            value.device,
        )?)?;
        save_answer(ctx, &signal, &answer, reference)?;
    }
    Ok(())
}
