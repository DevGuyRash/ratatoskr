//! Envelope precedence, trigger conjunction and acceptance evidence (§8.2–§8.4, C1).

use rtk_proto::HeaderBurnClass;
use rtk_types::{
    BurnClass, BurnTrigger, ClosingWindows, DurationMs, Generation, Outcome, PrincipalId,
    RetentionClass, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{Error, error::prohibited};

/// Unset is distinct from an explicitly infinite ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ceiling {
    Default,
    Finite(DurationMs),
    Infinite,
}

/// Inner retention levels may raise the floor or shorten the ceiling (PRD §8.2–§8.3).
pub fn tighten_retention(
    outer: RetentionClass,
    inner: RetentionClass,
) -> Result<RetentionClass, Error> {
    let ceiling = earlier(outer.ceiling(), inner.ceiling());
    RetentionClass::new(outer.floor().max(inner.floor()), ceiling)
        .ok_or(Error::Refused(Outcome::BurnConflictsRetentionFloor))
}

/// Resolve an existing message or thread under today's policy (§8.3). A hold raises
/// the signed ceiling if needed. The current ceiling then caps both signed bounds.
pub fn live_retention(current: RetentionClass, sent: RetentionClass) -> RetentionClass {
    let held = sent.ceiling().map(|end| end.max(current.floor()));
    let ceiling = earlier(current.ceiling(), held);
    let floor = current.floor().max(sent.floor());
    let floor = ceiling.map_or(floor, |end| floor.min(end));
    RetentionClass::new(floor, ceiling).expect("floor capped at the effective ceiling")
}

fn earlier(a: Option<DurationMs>, b: Option<DurationMs>) -> Option<DurationMs> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub retention: RetentionClass,
    pub generation: Generation,
}

/// A configured default cannot shorten a mandatory retention floor (§8.3).
/// Explicit finite ceilings are validated separately and never discarded.
pub fn default_ceiling(floor: DurationMs, configured: DurationMs) -> Result<DurationMs, Error> {
    (configured >= floor)
        .then_some(configured)
        .ok_or(Error::DefaultCeilingBelowFloor)
}

impl Envelope {
    pub fn new(
        floor: DurationMs,
        ceiling: Ceiling,
        burn_enabled: bool,
        generation: Generation,
    ) -> Result<Self, Error> {
        let ceiling = match ceiling {
            Ceiling::Default if burn_enabled => {
                Some(default_ceiling(floor, rtk_types::defaults::BURN_CEILING)?)
            }
            Ceiling::Default | Ceiling::Infinite => None,
            Ceiling::Finite(c) => Some(c),
        };
        Ok(Self {
            retention: RetentionClass::new(floor, ceiling)
                .ok_or(Error::Invalid("floor exceeds ceiling"))?,
            generation,
        })
    }

    /// A prospective auditor can be named before joining, but the evidence
    /// floor must already be in force when the space is created (§8.9).
    pub fn validate_audit_floor(&self, auditor: Option<PrincipalId>) -> Result<(), Error> {
        if auditor.is_some() && self.retention.floor() == DurationMs::ZERO {
            return Err(Error::Invalid("content audit needs a retention floor"));
        }
        Ok(())
    }

    /// Validate every trigger the policy permits, even when it is not the default.
    pub fn validate_allowed(&self, allowed: &BurnClass) -> Result<(), Error> {
        validate_triggers(allowed)?;
        if self.retention.ceiling().is_none() && allowed.triggers().iter().any(needs_ceiling) {
            return Err(prohibited(&crate::error::PC_11));
        }
        Ok(())
    }

    /// Default triggers must fit inside C; individual messages still expire at C absolutely.
    pub fn validate_default(&self, class: &HeaderBurnClass, now: Timestamp) -> Result<(), Error> {
        check_send(self, class, now)?;
        if let Some(end) = self.ceiling_at(now)? {
            for trigger in class.triggers.triggers() {
                if trigger_deadline(*trigger, now)?.is_some_and(|at| at > end) {
                    return Err(Error::Invalid("default trigger exceeds ceiling"));
                }
            }
        }
        Ok(())
    }

    /// A policy-generation change: publish to every member before using it. Only live
    /// messages use the new floor; a copy machine never resurrects a deleted message.
    pub fn legal_hold(&self, floor: DurationMs) -> Result<Self, Error> {
        if floor < self.retention.floor() {
            return Err(Error::Invalid("legal hold lowers floor"));
        }
        let ceiling = self.retention.ceiling().map(|c| c.max(floor));
        Ok(Self {
            retention: RetentionClass::new(floor, ceiling)
                .ok_or(Error::Invalid("hold envelope"))?,
            generation: self
                .generation
                .next()
                .ok_or(Error::Invalid("policy generation overflow"))?,
        })
    }

    pub fn floor_at(&self, sequenced_at: Timestamp) -> Result<Timestamp, Error> {
        add(sequenced_at, self.retention.floor())
    }
    pub fn ceiling_at(&self, sequenced_at: Timestamp) -> Result<Option<Timestamp>, Error> {
        self.retention
            .ceiling()
            .map(|c| add(sequenced_at, c))
            .transpose()
    }
}

/// Publish this metadata to prospective members and on each policy generation change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionDisclosure {
    pub envelope: Envelope,
    pub auditor: Option<PrincipalId>,
    pub compact_tombstones: bool,
    pub force_mls_update_after_burn: bool,
    pub reporting_enabled: bool,
}

impl RetentionDisclosure {
    pub fn validate_content_audit(
        &self,
        members: &std::collections::BTreeSet<PrincipalId>,
    ) -> Result<(), Error> {
        if self
            .auditor
            .is_some_and(|auditor| !members.contains(&auditor))
        {
            return Err(Error::Invalid("auditor is not a space member"));
        }
        self.envelope.validate_audit_floor(self.auditor)
    }
}

pub(crate) fn add(at: Timestamp, duration: DurationMs) -> Result<Timestamp, Error> {
    at.checked_add(duration)
        .ok_or(Error::Invalid("timestamp overflow"))
}

fn needs_ceiling(trigger: &BurnTrigger) -> bool {
    matches!(
        trigger,
        BurnTrigger::AfterAck | BurnTrigger::OnOperationalClose | BurnTrigger::OnDisputeClose
    )
}

pub fn validate_triggers(class: &BurnClass) -> Result<(), Error> {
    if class
        .triggers()
        .contains(&BurnTrigger::AfterNReads { n: 0 })
    {
        return Err(Error::Invalid("zero read limit"));
    }
    Ok(())
}

pub fn trigger_deadline(
    trigger: BurnTrigger,
    sequenced_at: Timestamp,
) -> Result<Option<Timestamp>, Error> {
    match trigger {
        BurnTrigger::AtTime { at } => Ok(Some(at)),
        BurnTrigger::AfterDuration { after } => Ok(Some(add(sequenced_at, after)?)),
        _ => Ok(None),
    }
}

type FileLimits = (DurationMs, Option<DurationMs>);

/// Ordered changes to the space envelope for still-live files (§8.3).
/// A change is effective at its sequencing time, even if the first read or
/// physical sweep happens much later. Replaying a publication is idempotent.
#[derive(Default, Serialize, Deserialize)]
pub struct AttachmentFloors(std::collections::BTreeMap<Timestamp, Vec<FileLimits>>);

impl AttachmentFloors {
    /// Index of the last policy already in the primary backup (§19).
    pub fn checkpoint(&self) -> usize {
        self.0
            .values()
            .map(Vec::len)
            .sum::<usize>()
            .saturating_sub(1)
    }

    /// Count the policy in the backup and every intervening publication,
    /// including a rise and fall at one timestamp with no ceiling.
    pub fn peak_since(&self, checkpoint: usize) -> DurationMs {
        self.0
            .values()
            .flatten()
            .skip(checkpoint)
            .map(|&(floor, _)| floor)
            .max()
            .unwrap_or_default()
    }

    pub fn record(&mut self, at: Timestamp, floor: DurationMs) {
        let ceiling = self
            .0
            .range(..=at)
            .next_back()
            .and_then(|(_, changes)| changes.last())
            .and_then(|(_, cap)| *cap);
        self.append(at, (floor, ceiling.map(|cap| cap.max(floor))));
    }

    /// The published space envelope, including any change to the absolute ceiling.
    pub fn publish(&mut self, at: Timestamp, policy: RetentionClass) {
        self.append(at, (policy.floor(), policy.ceiling()));
    }

    fn append(&mut self, at: Timestamp, limits: FileLimits) {
        // The sequencer can stamp successive publications identically.
        // An intervening ceiling can end a file even within one tick.
        let changes = self.0.entry(at).or_default();
        if changes.last() != Some(&limits) {
            changes.push(limits);
        }
    }

    /// A file may carry a deadline or acquire one after acceptance. Apply every
    /// intervening hold until that deadline or the message ceiling actually
    /// ends the use. A later publication cannot revive it.
    pub fn file_lifetime(
        &self,
        sent: Timestamp,
        class: RetentionClass,
        deadline: Option<Timestamp>,
    ) -> (Timestamp, Timestamp) {
        self.limits(sent, class.floor(), class.ceiling(), deadline, true)
    }

    /// A restore deferral has a fixed minimum independent of C. Later
    /// holds only apply while preservation is still outstanding (§19).
    pub fn recovery_end(&self, start: Timestamp, until: Timestamp) -> Timestamp {
        let mut due = until;
        for (&at, changes) in self.0.range(start..) {
            if at >= due {
                break;
            }
            for &(floor, _) in changes {
                due = until.max(at).max(start.saturating_add(floor));
            }
        }
        due
    }

    /// Introductions follow their own timer and live holds, independently
    /// of the maximum age of messages.
    pub fn introduction_lifetime(
        &self,
        uploaded: Timestamp,
        until: Timestamp,
    ) -> (Timestamp, Timestamp) {
        let deadline = until.min(uploaded.saturating_add(DurationMs::from_days(28)));
        self.limits(uploaded, DurationMs::ZERO, None, Some(deadline), false)
    }

    /// Return the effective end and the earliest permitted explicit deletion.
    pub fn lifetime(
        &self,
        sent: Timestamp,
        original: Timestamp,
        minimum: DurationMs,
    ) -> (Timestamp, Timestamp) {
        self.limits(sent, minimum, None, Some(original), true)
    }

    fn limits(
        &self,
        sent: Timestamp,
        signed_floor: DurationMs,
        signed_ceiling: Option<DurationMs>,
        deadline: Option<Timestamp>,
        apply_ceiling: bool,
    ) -> (Timestamp, Timestamp) {
        let bounds = |minimum: DurationMs, limit: Option<DurationMs>| {
            // A legal hold can raise the old signed ceiling (§8.3).
            // A ceiling in the current space policy remains absolute.
            let signed = signed_ceiling.map(|c| c.max(minimum));
            let ceiling = limit
                .filter(|_| apply_ceiling)
                .into_iter()
                .chain(signed)
                .min()
                .map_or(Timestamp::from_millis(u64::MAX), |c| sent.saturating_add(c));
            let floor = sent.saturating_add(signed_floor.max(minimum)).min(ceiling);
            (deadline.unwrap_or(ceiling).max(floor).min(ceiling), floor)
        };
        let mut lifetime = bounds(DurationMs::ZERO, None);
        if let Some(&(minimum, limit)) = self
            .0
            .range(..sent)
            .next_back()
            .and_then(|(_, changes)| changes.last())
        {
            lifetime = bounds(minimum, limit);
        }
        for (&at, changes) in self.0.range(sent..) {
            for &(minimum, limit) in changes {
                if at >= lifetime.0 && at > sent {
                    return lifetime;
                }
                lifetime = bounds(minimum, limit);
                lifetime.0 = lifetime.0.max(at);
            }
        }
        lifetime
    }
}

/// Check a committed file end at the original sequencer timestamp (§8.3).
pub fn check_attachment_floor(
    class: RetentionClass,
    sequenced_at: Timestamp,
    end: Option<Timestamp>,
    hide_until_floor: bool,
) -> Result<(), Error> {
    if let Some(at) = end {
        if at <= sequenced_at {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if !hide_until_floor && at < add(sequenced_at, class.floor())? {
            return Err(Error::Refused(Outcome::BurnConflictsRetentionFloor));
        }
    }
    Ok(())
}

/// Pure preflight: it never claims a read or writes any record.
pub fn check_send(
    envelope: &Envelope,
    class: &HeaderBurnClass,
    sequenced_at: Timestamp,
) -> Result<(), Error> {
    envelope.validate_allowed(&class.triggers)?;
    let floor = envelope.floor_at(sequenced_at)?;
    envelope.ceiling_at(sequenced_at)?;
    for trigger in class.triggers.triggers() {
        let conflict = match trigger_deadline(*trigger, sequenced_at)? {
            Some(at) => at < floor,
            None => envelope.retention.floor() > DurationMs::ZERO && !class.hide_until_floor,
        };
        if conflict {
            return Err(Error::Refused(Outcome::BurnConflictsRetentionFloor));
        }
    }
    Ok(())
}

/// Thread replaces the space default; every inner level adds restrictions. A recipient
/// copy's result must be evaluated locally, never published as a global message burn.
pub fn resolve_policy(
    space: &HeaderBurnClass,
    thread: Option<&HeaderBurnClass>,
    message: &HeaderBurnClass,
    recipient_copy: &HeaderBurnClass,
    attachment: &HeaderBurnClass,
) -> ResolvedPolicy {
    let mut resolved_message = tighten(thread.unwrap_or(space), message);
    resolved_message.hide_until_floor = message.hide_until_floor;
    let message = resolved_message;
    ResolvedPolicy {
        attachment: tighten(&tighten(&message, recipient_copy), attachment),
        recipient_copy: tighten(&message, recipient_copy),
        message,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPolicy {
    pub message: HeaderBurnClass,
    pub recipient_copy: HeaderBurnClass,
    pub attachment: HeaderBurnClass,
}

/// A time limit confirmed for the messages already seen by the editor (§8.3).
/// Its signed cut is a sequence number, independent of every device's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tightening {
    pub through: rtk_types::Seq,
    pub trigger: BurnTrigger,
}

impl Tightening {
    pub fn valid(&self) -> bool {
        matches!(
            self.trigger,
            BurnTrigger::AtTime { .. } | BurnTrigger::AfterDuration { .. }
        )
    }
}

/// Preserve permanent control state and the read and request contracts as sent.
/// Dispute evidence therefore still waits for its request to close.
pub fn timed_class(
    rules: &[Tightening],
    seq: rtk_types::Seq,
    header: &rtk_proto::PublicHeader,
) -> HeaderBurnClass {
    let original = &header.burn_class;
    if rules.is_empty()
        || matches!(
            header.kind,
            rtk_types::Kind::Control | rtk_types::Kind::Checkpoint
        )
        || original.triggers.triggers().iter().any(|t| {
            !matches!(
                t,
                BurnTrigger::AtTime { .. } | BurnTrigger::AfterDuration { .. }
            )
        })
    {
        return original.clone();
    }
    let additional = HeaderBurnClass {
        triggers: BurnClass::new(
            rules
                .iter()
                .filter(|r| seq <= r.through && r.valid())
                .map(|r| r.trigger),
        ),
        hide_until_floor: false,
    };
    tighten(original, &additional)
}

/// Retaining all old triggers ensures a later policy never loosens a sent message.
/// Hide-until-floor is the sender's choice; a tightening cannot enable it silently.
pub fn tighten(original: &HeaderBurnClass, additional: &HeaderBurnClass) -> HeaderBurnClass {
    HeaderBurnClass {
        triggers: BurnClass::new(
            original
                .triggers
                .triggers()
                .iter()
                .chain(additional.triggers.triggers())
                .copied(),
        ),
        hide_until_floor: original.hide_until_floor,
    }
}

/// How long evidence must remain independently reproducible; no active dispute is silently
/// closed by this arithmetic. The request driver supplies dispute resolution separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptanceContract {
    pub independently_reproducible: bool,
    pub request_deadline: Timestamp,
    pub windows: ClosingWindows,
}

impl AcceptanceContract {
    /// Evidence that stays reproducible until a request due at `request_deadline` can no longer be
    /// disputed.
    pub fn evidence(request_deadline: Timestamp, windows: ClosingWindows) -> Self {
        Self {
            independently_reproducible: true,
            request_deadline,
            windows,
        }
    }
    pub fn retain_until(&self) -> Result<Timestamp, Error> {
        add(
            add(self.request_deadline, self.windows.acceptance)?,
            self.windows.dispute,
        )
    }

    pub fn check(
        &self,
        envelope: &Envelope,
        class: &HeaderBurnClass,
        sequenced_at: Timestamp,
    ) -> Result<(), Error> {
        self.check_evidence(envelope, class, sequenced_at, None)
    }

    /// Include the first sealed file end, resolved at acceptance (§8.4).
    pub fn check_evidence(
        &self,
        envelope: &Envelope,
        class: &HeaderBurnClass,
        sequenced_at: Timestamp,
        first_file_end: Option<Timestamp>,
    ) -> Result<(), Error> {
        if !self.independently_reproducible {
            return Ok(());
        }
        let end = self.retain_until()?;
        let conflict = || Error::Refused(Outcome::BurnConflictsAcceptanceContract);
        if first_file_end.is_some_and(|at| at < end)
            || envelope
                .ceiling_at(sequenced_at)?
                .is_some_and(|at| at < end)
        {
            return Err(conflict());
        }
        for trigger in class.triggers.triggers() {
            match trigger {
                BurnTrigger::OnDisputeClose => {}
                _ => match trigger_deadline(*trigger, sequenced_at)? {
                    Some(at) if at >= end => {}
                    _ => return Err(conflict()),
                },
            }
        }
        Ok(())
    }
}

/// Window begins after the later of operational close and acceptance, or after lapse.
pub fn dispute_window_end(
    operational_close: Timestamp,
    accepted_at: Option<Timestamp>,
    acceptance_deadline: DurationMs,
    dispute_window: DurationMs,
) -> Result<Timestamp, Error> {
    let base = match accepted_at {
        Some(at) => at.max(operational_close),
        None => add(operational_close, acceptance_deadline)?,
    };
    add(base, dispute_window)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BurnCause {
    Trigger(BurnTrigger),
    Ceiling,
    SecretExpiry,
    Explicit,
    OwnCopy,
    /// The local source of a managed copy burned (§8.8).
    SourceBurn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BurnScope {
    Global,
    RecipientLocal,
}

impl BurnCause {
    pub fn scope(self) -> BurnScope {
        match self {
            Self::Trigger(t) if t.is_per_principal() => BurnScope::RecipientLocal,
            Self::OwnCopy | Self::SourceBurn => BurnScope::RecipientLocal,
            _ => BurnScope::Global,
        }
    }
}

/// Evidence-derived inputs. Construct through `ReadClaims::facts` or
/// `integrity::verify_trigger_authorization`; callers cannot assert that a trigger fired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TriggerFacts {
    pub(crate) target: Option<rtk_types::MessageRef>,
    pub(crate) principal: Option<PrincipalId>,
    pub(crate) at: Option<Timestamp>,
    pub(crate) generation: Option<Generation>,
    pub(crate) read_attempts: u32,
    pub(crate) event: Option<BurnCause>,
    pub(crate) active_read: Option<(rtk_types::DeviceId, u32)>,
}
impl TriggerFacts {
    /// An event trigger that fired at `at`, for the sequencer that sequenced the event itself, or
    /// an endpoint that has applied the sequenced event. Evidence somebody else presents goes
    /// through `integrity::verify_trigger_authorization`.
    pub fn sequenced(
        target: rtk_types::MessageRef,
        trigger: BurnTrigger,
        at: Timestamp,
        generation: Generation,
    ) -> Self {
        Self {
            target: Some(target),
            at: Some(at),
            generation: Some(generation),
            event: Some(BurnCause::Trigger(trigger)),
            ..Self::default()
        }
    }
    /// The endpoint verified the loss of a source of this local copy (§8.8).
    pub fn source_burn(target: rtk_types::MessageRef, principal: PrincipalId) -> Self {
        Self {
            target: Some(target),
            principal: Some(principal),
            event: Some(BurnCause::SourceBurn),
            ..Self::default()
        }
    }

    /// The local counter or the broker confirmed that no further views remain (§8.4).
    pub fn consumed(
        target: rtk_types::MessageRef,
        principal: PrincipalId,
        class: &HeaderBurnClass,
    ) -> Result<Self, Error> {
        Ok(Self {
            target: Some(target),
            principal: Some(principal),
            read_attempts: read_limit(class).ok_or(Error::Invalid("no per-principal trigger"))?,
            ..Self::default()
        })
    }

    /// `principal` chose to burn its own copy (§8.2).
    pub fn own_copy(
        target: rtk_types::MessageRef,
        principal: PrincipalId,
        at: Timestamp,
        generation: Generation,
    ) -> Self {
        Self {
            target: Some(target),
            principal: Some(principal),
            at: Some(at),
            generation: Some(generation),
            event: Some(BurnCause::OwnCopy),
            ..Self::default()
        }
    }
    pub fn target(&self) -> Option<rtk_types::MessageRef> {
        self.target
    }
    pub fn principal(&self) -> Option<PrincipalId> {
        self.principal
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum BurnDecision {
    Keep,
    Hide {
        cause: BurnCause,
        delete_at: Timestamp,
    },
    Delete(BurnCause),
}

/// C > F > triggers > delivery. Hidden/pending triggers must be saved by the driver and
/// passed again on subsequent evaluations (the copy machine does so).
pub(crate) fn evaluate(
    envelope: &Envelope,
    class: &HeaderBurnClass,
    sequenced_at: Timestamp,
    now: Timestamp,
    facts: TriggerFacts,
    pending: Option<BurnCause>,
) -> Result<BurnDecision, Error> {
    validate_triggers(&class.triggers)?;
    if envelope
        .ceiling_at(sequenced_at)?
        .is_some_and(|at| now >= at)
    {
        return Ok(BurnDecision::Delete(BurnCause::Ceiling));
    }
    let mut cause = pending;
    if let Some(event) = facts.event
        && (!matches!(event, BurnCause::Trigger(t) if !class.triggers.triggers().contains(&t)))
        && (cause.is_none() || event.scope() == BurnScope::Global)
    {
        cause = Some(event);
    }
    for trigger in class.triggers.triggers() {
        let fires = match trigger {
            BurnTrigger::ViewOnce => facts.read_attempts >= 1,
            BurnTrigger::AfterNReads { n } => facts.read_attempts >= *n,
            BurnTrigger::AtTime { at } => now >= *at,
            BurnTrigger::AfterDuration { after } => now >= add(sequenced_at, *after)?,
            BurnTrigger::AfterAck => false,
            BurnTrigger::OnOperationalClose => false,
            BurnTrigger::OnDisputeClose => false,
            BurnTrigger::OnSpaceClose => false,
        };
        // A global burn must not be hidden by an already consumed recipient-local trigger.
        if fires
            && (cause.is_none() || cause.is_some_and(|c| c.scope() == BurnScope::RecipientLocal))
        {
            cause = Some(BurnCause::Trigger(*trigger));
        }
    }
    let Some(cause) = cause else {
        return Ok(BurnDecision::Keep);
    };
    let floor = envelope.floor_at(sequenced_at)?;
    // Without a floor nothing is held, also where this clock is behind the sequencer's.
    if envelope.retention.floor() != DurationMs::ZERO && now < floor {
        if matches!(cause, BurnCause::Explicit | BurnCause::OwnCopy) && !class.hide_until_floor {
            return Err(Error::Refused(Outcome::BurnConflictsRetentionFloor));
        }
        // A legal hold can move the floor after send; it always prevents deletion.
        return Ok(BurnDecision::Hide {
            cause,
            delete_at: floor,
        });
    }
    Ok(BurnDecision::Delete(cause))
}

/// Combine the current space envelope with a message's stricter retention class. The
/// send-time envelope distinguishes an inherited space default (which a legal hold may raise)
/// from a message-specific ceiling. The current floor still wins over all non-ceiling burns;
/// a legal hold raises a shorter message ceiling to the floor in the same generation.
/// Pass this result to copy/trigger decisions and tombstone verification.
pub fn effective_envelope(
    current: &Envelope,
    at_send: &Envelope,
    header: &rtk_proto::PublicHeader,
) -> Result<Envelope, Error> {
    if header.policy_generation != at_send.generation || current.generation < at_send.generation {
        return Err(Error::Refused(Outcome::PolicyInputStale));
    }
    let sent = header.retention_class;
    if sent.floor() < at_send.retention.floor()
        || at_send
            .retention
            .ceiling()
            .is_some_and(|c| sent.ceiling().is_none_or(|s| s > c))
    {
        return Err(Error::Refused(Outcome::HeaderMismatch));
    }
    // Inherited bounds follow the current policy. Keep only the message's
    // stricter bounds when resolving its lifetime.
    let floor = if sent.floor() == at_send.retention.floor() {
        DurationMs::ZERO
    } else {
        sent.floor()
    };
    let ceiling = if sent.ceiling() == at_send.retention.ceiling() {
        None
    } else {
        sent.ceiling()
    };
    let limits = RetentionClass::new(floor, ceiling)
        .expect("removing inherited bounds only widens a valid class");
    Ok(Envelope {
        retention: live_retention(current.retention, limits),
        generation: current.generation,
    })
}

/// Secret expiry is a mandatory time trigger, so hide-until-floor cannot make an invalid
/// send fit. An already sequenced message may subsequently be retained by a legal hold.
pub fn check_secret_expiry(
    envelope: &Envelope,
    sequenced_at: Timestamp,
    expiry: Timestamp,
) -> Result<(), Error> {
    if expiry < envelope.floor_at(sequenced_at)? {
        return Err(Error::Refused(Outcome::BurnConflictsRetentionFloor));
    }
    Ok(())
}

/// Earliest known deadline for an expiry scheduler. Event triggers are driven by their
/// sequenced facts; time triggers never wait for an acknowledgment. This function reads no clock.
pub fn next_deadline(
    envelope: &Envelope,
    class: &HeaderBurnClass,
    sequenced_at: Timestamp,
    secret_expiry: Option<Timestamp>,
    pending: Option<BurnCause>,
) -> Result<Option<Timestamp>, Error> {
    let floor = envelope.floor_at(sequenced_at)?;
    let mut deadline = envelope.ceiling_at(sequenced_at)?;
    let mut include = |at: Timestamp| {
        let at = at.max(floor);
        deadline = Some(deadline.map_or(at, |old| old.min(at)));
    };
    if pending.is_some() {
        include(floor);
    }
    if let Some(at) = secret_expiry {
        include(at);
    }
    for trigger in class.triggers.triggers() {
        if let Some(at) = trigger_deadline(*trigger, sequenced_at)? {
            include(at);
        }
    }
    Ok(deadline)
}

pub(crate) fn read_limit(class: &HeaderBurnClass) -> Option<u32> {
    class
        .triggers
        .triggers()
        .iter()
        .filter_map(|t| match t {
            rtk_types::BurnTrigger::ViewOnce => Some(1),
            rtk_types::BurnTrigger::AfterNReads { n } => Some(*n),
            _ => None,
        })
        .min()
}
