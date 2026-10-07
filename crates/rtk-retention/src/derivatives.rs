//! Managed inheritance, quotes, redaction and external delivery limits (§6.7, §8.8, §17.3).
use crate::{
    Error,
    error::prohibited,
    feed::{BurnFeed, GatedAction},
    integrity::VerifiedTombstone,
    policy::{BurnScope, Envelope, add, check_send, trigger_deadline},
};
use rtk_proto::{
    DerivativePolicy, DerivativeValue, Excerpt, HeaderBurnClass, Quote, tagged_digest,
};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, MessageRef, Outcome, Param, PrincipalId, RetentionClass,
    SecretHandleId, SpaceId, Timestamp,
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
pub fn at_least_as_strict(candidate: &SourceClass, source: &SourceClass) -> Result<bool, Error> {
    let a_floor = add(candidate.sequenced_at, candidate.retention.floor())?;
    let b_floor = add(source.sequenced_at, source.retention.floor())?;
    if a_floor < b_floor {
        return Ok(false);
    }
    if let Some(c) = source.retention.ceiling() {
        let Some(cc) = candidate.retention.ceiling() else {
            return Ok(false);
        };
        if add(candidate.sequenced_at, cc)? > add(source.sequenced_at, c)? {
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

/// Consent and effective-authority decisions come from the policy driver. The sealed author
/// policy is checked again here; declassification can never override it or stale consent.
pub struct ExportChecks<'a> {
    pub kind: DerivativeKind<'a>,
    pub source_space: SpaceId,
    pub destination_space: Option<SpaceId>,
    pub author_policy: &'a DerivativePolicy,
    pub consent_at: Timestamp,
    pub consent_freshness: DurationMs,
    pub author_consent_allows: bool,
    pub creation_approved: bool,
    pub effective_authority: bool,
    pub space_allows: bool,
    pub source_is_secret: bool,
    pub source_burn: &'a HeaderBurnClass,
    pub relax_inheritance: bool,
    pub declassify_right: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivativeDecision {
    pub declassified: bool,
    pub audit_and_ledger_required: bool,
}

pub fn check_export(c: ExportChecks<'_>, now: Timestamp) -> Result<DerivativeDecision, Error> {
    if c.source_is_secret {
        return Err(prohibited("PC-40"));
    }
    Param::ConsentFreshness
        .check(rtk_types::defaults::Value::Duration(c.consent_freshness))
        .map_err(Error::Refused)?;
    if now
        .checked_since(c.consent_at)
        .is_none_or(|age| age > c.consent_freshness)
    {
        return Err(Error::Refused(Outcome::PolicyStaleSyncRequired));
    }
    let same_space = c.destination_space == Some(c.source_space);
    let policy_value = match c.kind {
        DerivativeKind::Quote => c.author_policy.quote,
        DerivativeKind::CrossPost | DerivativeKind::Fork => c.author_policy.cross_post,
        DerivativeKind::LinkSnapshot => c.author_policy.snapshot,
        DerivativeKind::Webhook => c.author_policy.webhook,
        DerivativeKind::Bridge(platform) => {
            if c.author_policy.bridge_platforms.contains(platform) {
                DerivativeValue::Allow
            } else {
                DerivativeValue::Deny
            }
        }
        DerivativeKind::Summary | DerivativeKind::Artifact => c.author_policy.project,
    };
    let author_allows = c.author_consent_allows
        && (policy_value == DerivativeValue::Allow
            || (policy_value == DerivativeValue::WithinSpace && same_space));
    if !author_allows {
        return Err(if c.relax_inheritance {
            prohibited("PC-35")
        } else if c.kind == DerivativeKind::Quote {
            Error::Refused(Outcome::QuoteDeniedByAuthor)
        } else {
            Error::Refused(Outcome::DeclinedByRecipientPolicy)
        });
    }
    if matches!(c.kind, DerivativeKind::Webhook | DerivativeKind::Bridge(_))
        && c.source_burn.is_per_principal()
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    if !c.creation_approved
        || !c.effective_authority
        || ((!c.space_allows || c.relax_inheritance) && !c.declassify_right)
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    let declassified = c.relax_inheritance || !c.space_allows;
    Ok(DerivativeDecision {
        declassified,
        audit_and_ledger_required: declassified,
    })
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

pub enum HeldContent<'a> {
    Text(&'a str),
    SecretHandle(SecretHandleId),
}
pub struct HeldTarget<'a> {
    pub class: &'a SourceClass,
    pub content: HeldContent<'a>,
    pub author_allows_quote: bool,
    pub burned: bool,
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
    pub envelope: &'a Envelope,
    pub feed: &'a BurnFeed,
    pub managed: &'a ManagedQuotes,
    pub max_staleness: DurationMs,
}

/// Call for every render AND injection. A hidden rendering supplies a placeholder, never
/// excerpt text; quote policy denial leaves the remainder of the reply intact.
pub fn render_quote(c: QuoteContext<'_>, now: Timestamp) -> Result<QuoteRendering, Error> {
    if c.feed.space() != c.reply.source.space
        || c.reply.source.space != c.target.space
        || c.target.seq >= c.reply.source.seq
    {
        return Err(Error::Refused(Outcome::TargetMismatch));
    }
    if let Some(held) = &c.held
        && held.class.source != c.target
    {
        return Ok(QuoteRendering::Hidden(Outcome::TargetMismatch));
    }
    if c.feed.notice(&c.target).is_some()
        || c.held.as_ref().is_some_and(|h| h.burned)
        || c.quote
            .is_some_and(|q| c.managed.marker(c.reply.source, q.excerpt_digest).is_some())
    {
        return Ok(QuoteRendering::Hidden(Outcome::TargetBurned));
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
        let present = match (&quote.excerpt, held.content) {
            (Excerpt::Text(excerpt), HeldContent::Text(text)) => text.contains(excerpt.as_str()),
            (Excerpt::SecretHandle(a), HeldContent::SecretHandle(b)) => *a == b,
            _ => false,
        };
        if !present {
            return Err(Error::Refused(Outcome::QuoteNotInTarget));
        }
        if !held.author_allows_quote {
            return Ok(QuoteRendering::Hidden(Outcome::QuoteDeniedByAuthor));
        }
        check_quote_class(c.reply, held.class, c.envelope)?;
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
/// The `burn_known` input is the endpoint's current knowledge. A remote burn learned only
/// after first-byte transmission cannot be called cancelled; retries still stop immediately.
pub fn external_delivery(
    feed: &BurnFeed,
    action: GatedAction,
    class: &HeaderBurnClass,
    burn_known: bool,
    first_byte_written: bool,
    now: Timestamp,
    max_staleness: DurationMs,
) -> Result<ExternalBurnDecision, Error> {
    if burn_known {
        return Ok(if first_byte_written {
            ExternalBurnDecision::AlreadyInFlightNotRecallable
        } else {
            ExternalBurnDecision::CancelBeforeFirstByte
        });
    }
    if matches!(action, GatedAction::Egress | GatedAction::BridgePost) && class.is_per_principal() {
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

/// Edits do not mutate history or inherit the target's lifecycle; each version burns under
/// its own signed class. Selection follows the sequencer's total order.
pub fn may_supersede(
    author: PrincipalId,
    actor: PrincipalId,
    kind: &rtk_types::Kind,
) -> Result<(), Error> {
    if actor != author || *kind != rtk_types::Kind::Text {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    Ok(())
}

/// Burned evidence still supports the fact of acceptance, never correctness or re-verification.
pub fn burned_citation(authority: PrincipalId, at: Timestamp) -> String {
    format!(
        "attested by {authority} at {}; content no longer available.",
        at.as_millis()
    )
}
