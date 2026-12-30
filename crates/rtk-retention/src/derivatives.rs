//! Managed inheritance, quotes, redaction and external delivery limits (§6.7, §8.8, §17.3).
use crate::{
    Error,
    error::prohibited,
    feed::{BurnFeed, GatedAction},
    integrity::{DeviceRoster, SequencedHeader, VerifiedTombstone, verify_body, verify_sender},
    policy::{BurnScope, Envelope, add, check_send, trigger_deadline},
};
use rtk_proto::{DerivativeValue, Excerpt, HeaderBurnClass, Quote, tagged_digest};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, Generation, MessageRef, Outcome, Param, PrincipalId,
    RetentionClass, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct SourceClass {
    pub source: MessageRef,
    pub sequenced_at: Timestamp,
    pub burn: HeaderBurnClass,
    pub retention: RetentionClass,
}

impl SourceClass {
    /// Resolve retention inputs from the actual signed header and sequencer annotation.
    pub fn verify(
        message: SequencedHeader<'_>,
        devices: &DeviceRoster,
        broker: &rtk_crypto::VerifyingKey,
    ) -> Result<Self, Error> {
        let h = verify_sender(message.header, devices)?;
        h.validate()?;
        let a = message.annotation.verify(broker)?;
        if a.seq.0 == 0 || a.space != h.space || a.header_digest != message.header.digest()? {
            return Err(Error::Refused(Outcome::TargetMismatch));
        }
        Ok(Self {
            source: a.message_ref(),
            sequenced_at: a.delivered_at,
            burn: h.burn_class.clone(),
            retention: h.retention_class,
        })
    }
}

/// When something made of `sources` at `now` is made. The sequencer dated them, and by the clock of
/// whoever makes it they may lie ahead (§3.9). Nothing is older than what it is made of, so it is
/// made no earlier than the latest of them. That needs no limit: the time only says how long the
/// source still lasts, whose end the sequencer's date decides either way.
pub fn made_at(sources: &[SourceClass], now: Timestamp) -> Timestamp {
    sources
        .iter()
        .fold(now, |latest, source| latest.max(source.sequenced_at))
}

/// Normalize relative source times against their original sequencing time. This prevents a
/// newly created quote, summary or cross-post from resetting an older object's lifetime.
pub fn inherit(
    sources: &[SourceClass],
    created_at: Timestamp,
) -> Result<(BurnClass, RetentionClass), Error> {
    let mut triggers = Vec::new();
    let mut floor = DurationMs::ZERO;
    let mut ceiling: Option<DurationMs> = None;
    for s in sources {
        crate::policy::validate_triggers(&s.burn.triggers)?;
        if created_at < s.sequenced_at {
            return Err(Error::Invalid("derivative predates source"));
        }
        floor = floor.max(add(s.sequenced_at, s.retention.floor())?.saturating_since(created_at));
        if let Some(c) = s.retention.ceiling() {
            let end = add(s.sequenced_at, c)?;
            if end <= created_at {
                return Err(Error::Refused(Outcome::TargetBurned));
            }
            let remaining = end.saturating_since(created_at);
            ceiling = Some(ceiling.map_or(remaining, |old| old.min(remaining)));
        }
        for trigger in s.burn.triggers.triggers() {
            match trigger_deadline(*trigger, s.sequenced_at)? {
                Some(at) => {
                    if at <= created_at {
                        return Err(Error::Refused(Outcome::TargetBurned));
                    }
                    triggers.push(BurnTrigger::AtTime { at });
                }
                None => triggers.push(*trigger),
            }
        }
    }
    Ok((
        BurnClass::new(triggers),
        RetentionClass::new(floor, ceiling)
            .ok_or(Error::Refused(Outcome::BurnConflictsRetentionFloor))?,
    ))
}

/// A partial order: every required event must be retained; time and read limits may tighten.
/// Relative times are compared using each object's own sequencing time.
fn at_least_as_strict(candidate: &SourceClass, source: &SourceClass) -> Result<bool, Error> {
    let a_floor = add(candidate.sequenced_at, candidate.retention.floor())?;
    let b_floor = add(source.sequenced_at, source.retention.floor())?;
    if a_floor < b_floor {
        return Ok(false);
    }
    if let Some(c) = source.retention.ceiling() {
        // A derivative can wait in an outbox before it is sequenced. Its relative ceiling
        // alone would restart that wait; an inherited absolute time trigger also caps its
        // lifetime, even when the sequencer timestamp is later than composition (§8.8).
        let mut deadline = candidate
            .retention
            .ceiling()
            .map(|ceiling| add(candidate.sequenced_at, ceiling))
            .transpose()?;
        for trigger in candidate.burn.triggers.triggers() {
            if let Some(at) = trigger_deadline(*trigger, candidate.sequenced_at)? {
                let at = at.max(a_floor);
                deadline = Some(deadline.map_or(at, |old| old.min(at)));
            }
        }
        let Some(deadline) = deadline else {
            return Ok(false);
        };
        if deadline > add(source.sequenced_at, c)? {
            return Ok(false);
        }
    }
    for required in source.burn.triggers.triggers() {
        let mut met = false;
        for actual in candidate.burn.triggers.triggers() {
            met |= match (
                trigger_deadline(*required, source.sequenced_at)?,
                trigger_deadline(*actual, candidate.sequenced_at)?,
            ) {
                (Some(r), Some(a)) => a <= r,
                (None, None) => match (required, actual) {
                    (BurnTrigger::AfterNReads { n }, BurnTrigger::AfterNReads { n: m }) => m <= n,
                    (BurnTrigger::AfterNReads { .. }, BurnTrigger::ViewOnce) => true,
                    (BurnTrigger::ViewOnce, BurnTrigger::AfterNReads { n: 1 }) => true,
                    _ => actual == required,
                },
                _ => false,
            };
        }
        if !met {
            return Ok(false);
        }
    }
    Ok(true)
}

/// For quotes this also rejects a destination floor that exceeds the source's expiry.
pub fn check_quote_class(
    reply: &SourceClass,
    target: &SourceClass,
    envelope: &Envelope,
) -> Result<(), Error> {
    if let Some(c) = target.retention.ceiling()
        && envelope.floor_at(reply.sequenced_at)? > add(target.sequenced_at, c)?
    {
        return Err(Error::Refused(Outcome::BurnConflictsRetentionFloor));
    }
    check_send(envelope, &reply.burn, reply.sequenced_at)?;
    if !at_least_as_strict(reply, target)? {
        return Err(Error::Refused(Outcome::QuoteWeakensClass));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivativeKind<'a> {
    Quote,
    Summary,
    Fork,
    CrossPost,
    LinkSnapshot,
    Webhook,
    Bridge(&'a str),
    Artifact,
}

/// Cross-domain decisions from rtk-policy (§12.1/§12.9), kept separate so creation,
/// per-object consent and current delivery authority cannot substitute for one another.
pub struct ExportAuthority {
    pub creation: Result<(), Outcome>,
    pub author_consent: Result<(), Outcome>,
    pub delivery: Result<(), Outcome>,
    pub space_allows: bool,
    pub declassify_right: bool,
}
/// Authenticated projection metadata and latest recorded consent generation from rtk-policy.
pub struct ConsentFreshness {
    pub at: Timestamp,
    pub generation: Generation,
    pub latest_generation: Generation,
    pub max_age: DurationMs,
}
pub struct ExportChecks<'a> {
    pub kind: DerivativeKind<'a>,
    pub source: SequencedHeader<'a>,
    pub body: &'a rtk_proto::SealedBody,
    pub destination_space: Option<SpaceId>,
    pub consent: ConsentFreshness,
    pub authority: ExportAuthority,
    pub relax_inheritance: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivativeDecision {
    pub declassified: bool,
}

pub fn check_export(
    c: ExportChecks<'_>,
    devices: &DeviceRoster,
    broker: &rtk_crypto::VerifyingKey,
    now: Timestamp,
) -> Result<DerivativeDecision, Error> {
    let source = SourceClass::verify(c.source, devices, broker)?;
    verify_body(&c.source.header.statement, c.body)?;
    if c.source.header.statement.kind == rtk_types::Kind::Secret {
        return Err(prohibited(&crate::error::PC_40));
    }
    Param::ConsentFreshness
        .check(rtk_types::defaults::Value::Duration(c.consent.max_age))
        .map_err(Error::Refused)?;
    if c.consent.generation != c.consent.latest_generation
        || now
            .checked_since(c.consent.at)
            .is_none_or(|age| age > c.consent.max_age)
    {
        return Err(Error::Refused(Outcome::PolicyStaleSyncRequired));
    }
    let same_space = c.destination_space == Some(source.source.space);
    let policy_value = match c.kind {
        DerivativeKind::Quote => c.body.derivative_policy.quote,
        DerivativeKind::CrossPost | DerivativeKind::Fork => c.body.derivative_policy.cross_post,
        DerivativeKind::LinkSnapshot => c.body.derivative_policy.snapshot,
        DerivativeKind::Webhook => c.body.derivative_policy.webhook,
        DerivativeKind::Bridge(platform) => {
            if c.body.derivative_policy.bridge_platforms.contains(platform) {
                DerivativeValue::Allow
            } else {
                DerivativeValue::Deny
            }
        }
        DerivativeKind::Summary | DerivativeKind::Artifact => c.body.derivative_policy.project,
    };
    c.authority.author_consent.map_err(Error::Refused)?;
    let author_allows = policy_value == DerivativeValue::Allow
        || (policy_value == DerivativeValue::WithinSpace && same_space);
    if !author_allows {
        return Err(if c.relax_inheritance {
            prohibited(&crate::error::PC_35)
        } else if c.kind == DerivativeKind::Quote {
            Error::Refused(Outcome::QuoteDeniedByAuthor)
        } else {
            Error::Refused(Outcome::DeclinedByRecipientPolicy)
        });
    }
    if matches!(c.kind, DerivativeKind::Webhook | DerivativeKind::Bridge(_))
        && source.burn.is_per_principal()
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    c.authority.creation.map_err(Error::Refused)?;
    c.authority.delivery.map_err(Error::Refused)?;
    if (!c.authority.space_allows || c.relax_inheritance) && !c.authority.declassify_right {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    let declassified = c.relax_inheritance || !c.authority.space_allows;
    Ok(DerivativeDecision { declassified })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionMarker {
    pub reply: MessageRef,
    pub excerpt_digest: [u8; 32],
    pub target: MessageRef,
    pub authorization_ref: [u8; 32],
}

/// An index of managed references, never plaintext. Persist its markers so re-decryption of
/// a reply cannot re-materialize an excerpt. Each endpoint keeps its own instance.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ManagedQuotes {
    quotes: BTreeMap<(MessageRef, [u8; 32]), MessageRef>,
    redactions: BTreeMap<(MessageRef, [u8; 32]), RedactionMarker>,
}
impl ManagedQuotes {
    pub fn track(
        &mut self,
        reply: MessageRef,
        target: MessageRef,
        quote: &Quote,
    ) -> Result<(), Error> {
        if reply.space != target.space || target.seq >= reply.seq {
            return Err(Error::Invalid("noncausal or cross-space reply"));
        }
        check_excerpt_digest(quote)?;
        let key = (reply, quote.excerpt_digest);
        if self.quotes.get(&key).is_some_and(|old| *old != target) {
            return Err(Error::Refused(Outcome::TargetMismatch));
        }
        self.quotes.insert(key, target);
        Ok(())
    }
    pub fn apply_burn(
        &mut self,
        t: &VerifiedTombstone,
        local_principal: PrincipalId,
    ) -> Result<Vec<RedactionMarker>, Error> {
        if t.scope() == BurnScope::RecipientLocal && t.principal() != Some(local_principal) {
            return Ok(Vec::new());
        }
        let target = t.target()?;
        let authorization_ref = t.record().statement.burn_authorization.digest()?;
        let mut markers = Vec::new();
        for (&(reply, excerpt_digest), &source) in &self.quotes {
            if source == target {
                let marker = RedactionMarker {
                    reply,
                    excerpt_digest,
                    target,
                    authorization_ref,
                };
                self.redactions
                    .insert((reply, excerpt_digest), marker.clone());
                markers.push(marker);
            }
        }
        Ok(markers)
    }
    pub fn apply_feed(&mut self, feed: &BurnFeed) -> Vec<RedactionMarker> {
        let mut markers = Vec::new();
        for (&(reply, excerpt_digest), &target) in &self.quotes {
            if let Some(notice) = feed.notice(&target) {
                let marker = RedactionMarker {
                    reply,
                    excerpt_digest,
                    target,
                    authorization_ref: notice.authorization_ref,
                };
                self.redactions
                    .insert((reply, excerpt_digest), marker.clone());
                markers.push(marker);
            }
        }
        markers
    }
    pub fn marker(&self, reply: MessageRef, excerpt_digest: [u8; 32]) -> Option<&RedactionMarker> {
        self.redactions.get(&(reply, excerpt_digest))
    }
}

pub fn excerpt_digest(excerpt: &Excerpt) -> Result<[u8; 32], Error> {
    Ok(tagged_digest("ratatoskr.quote-excerpt", excerpt)?)
}
fn check_excerpt_digest(quote: &Quote) -> Result<(), Error> {
    if excerpt_digest(&quote.excerpt)? != quote.excerpt_digest {
        return Err(Error::Refused(Outcome::QuoteNotInTarget));
    }
    Ok(())
}

pub struct HeldTarget<'a> {
    pub message: SequencedHeader<'a>,
    pub body: &'a rtk_proto::SealedBody,
    pub local_copy: Option<&'a crate::copy::RecipientCopy>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuoteRendering {
    Bare,
    Verified,
    /// Inject with the reply sender's trust floor, never as the original author's words.
    Unverified,
    Hidden(Outcome),
}

pub struct QuoteContext<'a> {
    pub reply: &'a SourceClass,
    pub target: MessageRef,
    pub quote: Option<&'a Quote>,
    pub held: Option<HeldTarget<'a>>,
    pub feed: &'a BurnFeed,
    pub managed: &'a ManagedQuotes,
    pub max_staleness: DurationMs,
    pub devices: &'a DeviceRoster,
    pub broker_key: &'a rtk_crypto::VerifyingKey,
}

/// Call for every render AND injection. A hidden rendering supplies a placeholder, never
/// excerpt text; quote policy denial leaves the remainder of the reply intact.
pub fn render_quote(c: QuoteContext<'_>, now: Timestamp) -> Result<QuoteRendering, Error> {
    render_quote_with_relaxation(c, now, None)
}

/// As [`render_quote`], with a controller decision the caller verified
/// for this target before the reply (§12.9). Verify the unchanged body.
pub fn render_quote_with_relaxation(
    c: QuoteContext<'_>,
    now: Timestamp,
    relaxed: Option<DerivativeValue>,
) -> Result<QuoteRendering, Error> {
    crate::policy::validate_triggers(&c.reply.burn.triggers)?;
    if c.feed.space() != c.reply.source.space
        || c.reply.source.space != c.target.space
        || c.target.seq >= c.reply.source.seq
    {
        return Err(Error::Refused(Outcome::TargetMismatch));
    }
    if c.held
        .as_ref()
        .and_then(|held| held.local_copy)
        .is_some_and(|copy| copy.target() != c.target)
    {
        return Ok(QuoteRendering::Hidden(Outcome::TargetMismatch));
    }
    // Persisted burn knowledge is sufficient to suppress the excerpt, even after the
    // historical sender key or body is unavailable. Never re-verify content to redact it.
    if c.feed.notice(&c.target).is_some()
        || c.held
            .as_ref()
            .and_then(|h| h.local_copy)
            .is_some_and(|copy| copy.is_deleted())
        || c.quote
            .is_some_and(|q| c.managed.marker(c.reply.source, q.excerpt_digest).is_some())
    {
        return Ok(QuoteRendering::Hidden(Outcome::TargetBurned));
    }
    let held_class = c
        .held
        .as_ref()
        .map(|held| SourceClass::verify(held.message, c.devices, c.broker_key))
        .transpose()?;
    if held_class
        .as_ref()
        .is_some_and(|class| class.source != c.target)
    {
        return Ok(QuoteRendering::Hidden(Outcome::TargetMismatch));
    }
    let Some(quote) = c.quote else {
        return Ok(if c.held.is_some() {
            QuoteRendering::Bare
        } else {
            QuoteRendering::Hidden(Outcome::TargetUnavailable)
        });
    };
    check_excerpt_digest(quote)?;
    if let Some(held) = c.held {
        verify_body(&held.message.header.statement, held.body)?;
        let present = match (&quote.excerpt, &held.body.payload) {
            (Excerpt::SecretHandle(id), rtk_proto::Payload::Secret(secret)) => {
                *id == secret.handle.id()
            }
            (Excerpt::Text(text), payload) => excerpt_in_payload(text, payload),
            _ => false,
        };
        if !present {
            return Err(Error::Refused(Outcome::QuoteNotInTarget));
        }
        if relaxed.unwrap_or(held.body.derivative_policy.quote) == DerivativeValue::Deny {
            return Ok(QuoteRendering::Hidden(Outcome::QuoteDeniedByAuthor));
        }
        // Floor compatibility is a send-time check. A later legal hold delays existing
        // messages; it cannot retroactively make their signed quote classes invalid.
        if !at_least_as_strict(
            c.reply,
            held_class
                .as_ref()
                .ok_or(Error::Invalid("held target class missing"))?,
        )? {
            return Err(Error::Refused(Outcome::QuoteWeakensClass));
        }
        gate_quote(
            c.feed,
            c.reply.source,
            c.max_staleness,
            now,
            QuoteRendering::Verified,
        )
    } else {
        gate_quote(
            c.feed,
            c.reply.source,
            c.max_staleness,
            now,
            QuoteRendering::Unverified,
        )
    }
}
fn gate_quote(
    feed: &BurnFeed,
    reply: MessageRef,
    max: DurationMs,
    now: Timestamp,
    ready: QuoteRendering,
) -> Result<QuoteRendering, Error> {
    match feed.check_gate(GatedAction::Quote { reply: reply.seq }, now, max) {
        Ok(()) => Ok(ready),
        Err(Error::Refused(Outcome::QuoteHiddenSyncRequired)) => {
            Ok(QuoteRendering::Hidden(Outcome::QuoteHiddenSyncRequired))
        }
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalBurnDecision {
    Eligible,
    Deferred,
    CancelBeforeFirstByte,
    AlreadyInFlightNotRecallable,
}
/// Consult the applied feed at the transmission boundary. A remote burn learned only
/// after first-byte transmission cannot be called cancelled; retries still stop immediately.
pub fn external_delivery(
    feed: &BurnFeed,
    action: GatedAction,
    source: &SourceClass,
    copy: &crate::copy::RecipientCopy,
    first_byte_at: Option<Timestamp>,
    now: Timestamp,
    max_staleness: DurationMs,
) -> Result<ExternalBurnDecision, Error> {
    if feed.space() != source.source.space || copy.target() != source.source {
        return Err(Error::Refused(Outcome::TargetMismatch));
    }
    if first_byte_at.is_some_and(|at| at > now) {
        return Err(Error::Unverifiable(
            "transmission timestamp is in the future",
        ));
    }
    if feed.notice(&source.source).is_some() || !copy.may_deliver() {
        return Ok(if first_byte_at.is_some() {
            ExternalBurnDecision::AlreadyInFlightNotRecallable
        } else {
            ExternalBurnDecision::CancelBeforeFirstByte
        });
    }
    if matches!(action, GatedAction::Egress | GatedAction::BridgePost)
        && source.burn.is_per_principal()
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    match feed.check_gate(action, now, max_staleness) {
        Ok(()) => Ok(ExternalBurnDecision::Eligible),
        Err(Error::Refused(Outcome::PolicyInputStale))
            if action != GatedAction::GatewayDerivative =>
        {
            Ok(ExternalBurnDecision::Deferred)
        }
        Err(error) => Err(error),
    }
}

/// Burned evidence still supports the fact of acceptance, never correctness or re-verification.
/// `authority` must be a verified handle with its organization, or a `PrincipalId`, taken from
/// authenticated identity state, never a display name. Non-identifier characters are escaped
/// so caller-supplied text cannot inject controls, formatting or another attestation clause.
/// Time is rendered in UTC from the supplied attestation time, never the local clock. Values
/// beyond RFC 3339's calendar range use an exact, readable duration from the Unix epoch.
pub fn burned_citation(authority: impl core::fmt::Display, at: Timestamp) -> String {
    let authority: String = authority
        .to_string()
        .chars()
        .map(|c| {
            if (c.is_alphanumeric()
                && !matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'))
                || matches!(c, '@' | '.' | '_' | '-' | ':')
            {
                c.to_string()
            } else {
                format!("\\u{{{:x}}}", u32::from(c))
            }
        })
        .collect();
    let time = utc(at);
    format!("attested by {authority} at {time}; content no longer available.")
}

/// What a view says of a message whose sender chose `hide-until-floor` (§8.3).
pub fn hide_until_floor_label(floor: Timestamp) -> String {
    format!(
        "A burn trigger hides this message from every view at once. It is deleted at the retention floor, {}.",
        utc(floor)
    )
}

fn utc(at: Timestamp) -> String {
    let millis = at.as_millis();
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000)
        .ok()
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| {
            format!(
                "Unix epoch + {} days {:02}:{:02}:{:02}.{:03}",
                millis / 86_400_000,
                (millis / 3_600_000) % 24,
                (millis / 60_000) % 60,
                (millis / 1_000) % 60,
                millis % 1_000,
            )
        })
}

// Compare with the payload's actual text/data fields, never metadata, opening keys or an
// arbitrary string supplied by a renderer. Structured records without text remain bare replies.
fn excerpt_in_payload(excerpt: &str, payload: &rtk_proto::Payload) -> bool {
    use rtk_proto::{ControlPayload, Payload::*};
    let bytes_contain = |bytes: &[u8]| {
        excerpt.is_empty()
            || bytes
                .windows(excerpt.len())
                .any(|b| b == excerpt.as_bytes())
    };
    match payload {
        Text(p) => p.text.contains(excerpt),
        Progress(p) => p.note.contains(excerpt),
        Notice(p) => p.text.contains(excerpt),
        Interrupt(p) => p.reason.contains(excerpt),
        DefectReport(p) => {
            p.observed.contains(excerpt)
                || p.expected.contains(excerpt)
                || p.steps.iter().any(|s| s.contains(excerpt))
        }
        Request(p) => bytes_contain(&p.args),
        Result(p) => bytes_contain(&p.output),
        State(p) => bytes_contain(&p.value),
        External(p) => bytes_contain(&p.content),
        ApprovalRequest(p) => bytes_contain(&p.args),
        Control(ControlPayload::OutcomeDetails { details, .. }) => bytes_contain(details),
        Control(ControlPayload::Domain { body, .. }) | Extension { body, .. } => {
            bytes_contain(body)
        }
        Report(body) | Introduction(body) | JoinRequest(body) => bytes_contain(body),
        _ => false,
    }
}
