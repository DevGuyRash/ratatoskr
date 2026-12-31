//! Sender-authenticated lineage on every message and inherited classes on controlled derivations (PRD §14.8, §6.6 and §8.8).
use std::collections::BTreeSet;

use crate::endpoint::Ctx;
use crate::receive::MessageRecord;
use crate::space::SpaceRecord;
use crate::store::{Tx, seq_key};
use crate::{Compose, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_proto::{
    BurnTriggerClass, HeaderBurnClass, MessageLineage, Payload, PublicHeader, SealedBody,
    TrustFloor,
};
use rtk_types::{BurnClass, BurnTrigger, MessageRef, Outcome, RetentionClass, Timestamp};

/// What `compose` is made of itself. The lineage names the sources of these as well. The target of a
/// quote is not among them: a reply goes on without an excerpt that ended.
pub(crate) fn direct(tx: &Tx<'_>, compose: &Compose) -> Result<BTreeSet<MessageRef>> {
    let mut sources = compose.derived_from.clone();
    if let Payload::Reaction(reaction) = &compose.payload {
        sources.insert(reaction.target);
    }
    let copied = compose.attachments.iter();
    sources.extend(copied.filter_map(|attachment| attachment.source));
    // A foreign parent contributes signed ancestry and sealed constraints,
    // not a copy of a message the child space has no authority to read.
    if compose.parent_constraints.is_empty()
        && let Some(parent) = compose.request.as_ref().and_then(|r| r.parent)
    {
        sources.insert(crate::request::require(tx, compose.space, parent.0)?.message());
    }
    Ok(sources)
}

pub(crate) fn compose(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    compose: &mut Compose,
    burn: &mut HeaderBurnClass,
) -> Result<MessageLineage> {
    // An extension's kind is sent by the module that declares it, or by whoever declared it here
    // (§6.1).
    if let Payload::Extension { kind, .. } = &compose.payload
        && !ctx.inner.registry.declares_kind(kind)
        && compose
            .extension
            .as_ref()
            .is_none_or(|origin| origin.operation.namespace() != kind.namespace())
    {
        return Err(Outcome::CapabilityAbsent.into());
    }
    let mut sources = direct(ctx.tx, compose)?;
    // A bare reply references its target without copying content (§6.7).
    if compose.quote.is_some() {
        sources.extend(compose.reply_to);
    }
    if sources.len() > 1024 {
        return Err(Outcome::Malformed.into());
    }
    let mut result = MessageLineage {
        parent_constraints: Vec::new(),
        derived_from: sources.clone(),
        trust_floor: ceiling(
            &compose.payload,
            ctx.identity()?.certificate.statement.client_class,
            compose.extension.is_some(),
        ),
        extension: compose.extension.clone(),
    };
    let mut classes = Vec::new();
    for reference in sources {
        if reference.space != record.space {
            if !matches!(&compose.payload, Payload::External(value) if value.source.starts_with("ratatoskr:space/"))
            {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::derivation::check_export(ctx, &compose.payload)?;
        }
        crate::dispatch::retention_gate(ctx, reference)?.map_err(SdkError::Outcome)?;
        let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
            .filter(|m| m.reference() == reference)
            .ok_or(SdkError::Outcome(Outcome::DependencyMissing))?;
        let source = crate::receive::held_body(ctx.tx, &held)?;
        result.trust_floor = result.trust_floor.min(floor(ctx, &held, &source)?);
        result.derived_from.extend(source.lineage.derived_from);
        let from = crate::space::load(ctx.tx, reference.space)?;
        classes.push(crate::space_management::source_class(ctx.tx, &from, &held)?);
    }
    if !classes.is_empty() {
        let at = rtk_retention::derivatives::made_at(&classes, ctx.now);
        let (inherited, retention) = rtk_retention::derivatives::inherit(&classes, at)?;
        let mut triggers = burn.triggers.triggers().to_vec();
        triggers.extend_from_slice(inherited.triggers());
        if let Some(ceiling) = retention.ceiling() {
            triggers.push(BurnTrigger::AtTime {
                at: at.saturating_add(ceiling),
            });
        }
        burn.triggers = BurnClass::new(triggers);
        let envelope = record.policy.envelope()?;
        if matches!(compose.payload, Payload::Reaction(_)) {
            compose.retention = Some(rtk_retention::policy::tighten_retention(
                compose.retention.unwrap_or(retention),
                retention,
            )?);
        } else if envelope.retention.floor() < retention.floor() {
            return Err(Outcome::BurnConflictsRetentionFloor.into());
        }
    }
    if result.derived_from.len() > 1024 {
        return Err(Outcome::Malformed.into());
    }
    Ok(result)
}

/// The highest floor a message of its own may state: what its payload is, and which kind of device
/// sealed it. What an extension made is as untrusted as anything from outside (§16.2c).
fn ceiling(payload: &Payload, device: rtk_types::ClientClass, extension: bool) -> TrustFloor {
    match payload {
        Payload::External(value) if crate::external::names_bridge(value) => {
            TrustFloor::BridgeAsserted
        }
        Payload::External(_) => TrustFloor::External,
        _ if extension => TrustFloor::External,
        _ if device == rtk_types::ClientClass::HostTrusting => TrustFloor::HostAsserted,
        _ => TrustFloor::MemberVerified,
    }
}

/// [`crate::external::floor`] of a message this endpoint holds.
pub(crate) fn floor(ctx: &Ctx<'_>, held: &MessageRecord, body: &SealedBody) -> Result<TrustFloor> {
    let at = held.annotation.statement.delivered_at;
    crate::external::floor(ctx, held.reference(), held.sender, at, body)
}

fn held(tx: &Tx<'_>, source: MessageRef) -> Result<Option<MessageRecord>> {
    let held = crate::receive::message(tx, source.space, source.seq)?;
    Ok(held.filter(|held| held.reference() == source))
}

/// The end that `body` takes from its sources, once more when it is sealed: the ceiling can have come
/// or fallen while it waited (§8.3, §8.8). A source that is not here any more leaves what was found
/// when `body` was queued. `made_of` are the [`direct`] ones: without one of them, or the quoted one,
/// `body` is not sent. `retention` is what its header will name.
pub(crate) fn renew(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    (body, made_of): (&SealedBody, &BTreeSet<MessageRef>),
    retention: RetentionClass,
    burn: &mut HeaderBurnClass,
) -> Result<()> {
    if crate::state_control::lasts(&body.payload) {
        return Ok(());
    }
    let signed = crate::space::header_generation(ctx.tx, record)?;
    let mut end: Option<Timestamp> = None;
    for source in body.lineage.derived_from.union(made_of) {
        if made_of.contains(source) && crate::derivation::burned_everywhere(ctx.tx, *source)? {
            return Err(Outcome::TargetBurned.into());
        }
        let Some(held) = held(ctx.tx, *source)? else {
            continue;
        };
        let Some(from) = crate::space::find(ctx.tx, source.space)? else {
            continue;
        };
        let mut rules = vec![from.policy.envelope()?];
        if source.space == record.space {
            // The members judge a quote by these, which can be older.
            rules.extend(crate::space::rules_at(ctx.tx, record, signed)?);
        }
        for rules in rules {
            let header = &held.header.statement;
            let kept = crate::space_management::envelope_under(ctx.tx, rules, header)?;
            let Some(ceiling) = kept.retention.ceiling() else {
                continue;
            };
            let at = held
                .annotation
                .statement
                .delivered_at
                .saturating_add(ceiling);
            if at > ctx.now {
                end = Some(end.map_or(at, |end| end.min(at)));
            } else if made_of.contains(source)
                || (body.quote.is_some() && body.reply_to == Some(*source))
            {
                return Err(Outcome::TargetBurned.into());
            }
        }
    }
    if let Some(at) = end {
        let triggers = burn.triggers.triggers().iter().copied();
        burn.triggers = BurnClass::new(triggers.chain([BurnTrigger::AtTime { at }]));
        let envelope = rtk_retention::policy::Envelope {
            retention,
            ..record.policy.envelope()?
        };
        rtk_retention::policy::check_send(&envelope, burn, ctx.now)?;
    }
    Ok(())
}

pub(crate) fn check(
    ctx: &Ctx<'_>,
    opened: &rtk_proto::Opened,
    sender: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    let body = opened.body();
    if body.lineage.derived_from.len() > 1024 {
        return Err(Outcome::Malformed.into());
    }
    let extension = body.lineage.extension.as_ref();
    if body.lineage.trust_floor > ceiling(&body.payload, sender.client_class, extension.is_some()) {
        return Err(Outcome::HeaderMismatch.into());
    }
    // A module emits only the kinds of its own namespace (§6.1, §16.2).
    if let (Payload::Extension { kind, .. }, Some(origin)) = (&body.payload, extension)
        && kind.namespace() != origin.operation.namespace()
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let header = &opened.header().statement;
    if let Payload::Reaction(reaction) = &body.payload
        && (reaction.target.space != header.space
            || !body.lineage.derived_from.contains(&reaction.target))
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    // One in the clear names no other space, so it cannot repeat what a source says of one.
    let clear =
        crate::transparent::travels(&crate::space::load(ctx.tx, header.space)?, &header.kind)?;
    for reference in &body.lineage.derived_from {
        if reference.space == header.space && reference.seq >= opened.annotation().statement.seq {
            return Err(Outcome::HeaderMismatch.into());
        }
        let Some(held) = crate::receive::message(ctx.tx, reference.space, reference.seq)? else {
            continue;
        };
        if held.reference() != *reference {
            return Err(Outcome::TargetMismatch.into());
        }
        if held.has_content() {
            let source = crate::receive::held_body(ctx.tx, &held)?;
            if body.lineage.trust_floor > source.lineage.trust_floor
                || !source
                    .lineage
                    .derived_from
                    .iter()
                    .filter(|named| !clear || named.space == header.space)
                    .all(|named| body.lineage.derived_from.contains(named))
            {
                return Err(Outcome::HeaderMismatch.into());
            }
        }
        let source_header = &held.header.statement;
        let record = crate::space::load(ctx.tx, header.space)?;
        let envelope = crate::space_management::thread_envelope(ctx.tx, &record, header.thread)?;
        rtk_retention::derivatives::check_quote_class(
            &rtk_retention::derivatives::SourceClass {
                source: opened.annotation().statement.message_ref(),
                sequenced_at: opened.annotation().statement.delivered_at,
                burn: header.burn_class.clone(),
                retention: header.retention_class,
            },
            &rtk_retention::derivatives::SourceClass {
                source: *reference,
                sequenced_at: held.annotation.statement.delivered_at,
                burn: crate::request_close::applicable(
                    &header.kind,
                    source_header.burn_class.clone(),
                ),
                retention: source_header.retention_class,
            },
            &envelope,
        )?;
    }
    Ok(())
}

/// The messages that a held one was made of, by the held one.
const MADE_OF: &str = "made-of";
/// What was made of a message, by that message and then by what was made.
const MADE: &str = "made-from";

fn made_key(source: MessageRef, made: MessageRef) -> Vec<u8> {
    let mut key = seq_key(source.space, source.seq);
    key.extend_from_slice(&seq_key(made.space, made.seq));
    key
}

/// The messages whose content went into `body`. It names two others without taking them in: the
/// target of a quote, which takes only its excerpt along when it ends (§6.7), and the parent of a
/// request. What those were made of is named with them. Where the quoted message is not here, nobody
/// can tell its sources from the rest, and the reply keeps the end in its header.
fn taken_in(tx: &Tx<'_>, header: &PublicHeader, body: &SealedBody) -> Result<BTreeSet<MessageRef>> {
    let mut sources = body.lineage.derived_from.clone();
    if sources.is_empty() || crate::state_control::lasts(&body.payload) {
        return Ok(BTreeSet::new());
    }
    let quoted = body.quote.as_ref().and(body.reply_to);
    let parent = match header.parent_request {
        Some(parent) => crate::request::load(tx, header.space, parent)?.map(|held| held.message()),
        None => None,
    };
    for named in [quoted, parent].into_iter().flatten() {
        if !sources.remove(&named) {
            continue;
        }
        match held(tx, named)?.filter(MessageRecord::has_content) {
            Some(held) => {
                for source in crate::receive::held_body(tx, &held)?.lineage.derived_from {
                    sources.remove(&source);
                }
            }
            None if quoted == Some(named) => return Ok(BTreeSet::new()),
            None => {}
        }
    }
    Ok(sources)
}

/// Whether `made` can name `source`, which had ended by then, only because something else that it is
/// made of once did: a reply that lost its excerpt goes on, and what is made of it holds nothing of the
/// quoted message. What is not here any more cannot tell.
fn only_named(tx: &Tx<'_>, sources: &BTreeSet<MessageRef>, source: MessageRef) -> Result<bool> {
    for other in sources.iter().filter(|other| **other != source) {
        let Some(held) = held(tx, *other)?.filter(MessageRecord::has_content) else {
            return Ok(true);
        };
        let names = crate::receive::held_body(tx, &held)?.lineage.derived_from;
        let key = seq_key(other.space, other.seq);
        if names.contains(&source)
            && !tx
                .get::<BTreeSet<MessageRef>>(MADE_OF, &key)?
                .is_some_and(|taken| taken.contains(&source))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Keep of what `message` was made, so that it ends with that here (§8.8). Its own header can name a
/// later end where a ceiling came or fell after it was sequenced. Summaries and copies are told of
/// their sources in their own way ([`crate::derivation`]).
pub(crate) fn record(
    ctx: &Ctx<'_>,
    message: MessageRef,
    at: Timestamp,
    header: &PublicHeader,
    body: &SealedBody,
) -> Result<()> {
    if matches!(body.payload, Payload::External(_)) {
        return Ok(());
    }
    let named = taken_in(ctx.tx, header, body)?;
    let mut sources = BTreeSet::new();
    let mut over = false;
    for source in named.iter().copied().filter(|source| *source != message) {
        // The log is applied in order, so a burn that is known here came before `message`.
        let ended = ended(ctx.tx, source, &header.kind, at)?;
        if ended && only_named(ctx.tx, &named, source)? {
            continue;
        }
        over |= ended;
        sources.insert(source);
        ctx.tx.put(MADE, &made_key(source, message), &message)?;
    }
    if sources.is_empty() {
        return Ok(());
    }
    ctx.tx
        .put(MADE_OF, &seq_key(message.space, message.seq), &sources)?;
    if over {
        crate::dispatch::retire_later(ctx.tx, message)?;
    }
    Ok(())
}

/// Drop what was kept of a message whose content is gone.
pub(crate) fn forget(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    let key = seq_key(message.space, message.seq);
    let Some(sources) = tx.get::<BTreeSet<MessageRef>>(MADE_OF, &key)? else {
        return Ok(());
    };
    for source in sources {
        tx.delete(MADE, &made_key(source, message))?;
    }
    tx.delete(MADE_OF, &key)
}

/// Whether something that `message` was made of has ended.
pub(crate) fn outlived(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let key = seq_key(message.space, message.seq);
    let Some(sources) = ctx.tx.get::<BTreeSet<MessageRef>>(MADE_OF, &key)? else {
        return Ok(false);
    };
    let Some(held) = held(ctx.tx, message)? else {
        return Ok(false);
    };
    for source in sources {
        if ended(ctx.tx, source, &held.header.statement.kind, ctx.now)? {
            note!(
                Info,
                Step::Client,
                "a message ends with what it was made of",
                space = message.space,
                seq = message.seq
            );
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `source` has ended by `at` for what was made of it, a message of `kind`: by its time, its
/// ceiling or an explicit burn for everybody. An event that burned the source is no end here: what
/// was made of it carries that trigger itself, and the event is another one for it. A request goes on
/// after an explicit burn of what it was made of, because its cancellation closes it.
fn ended(tx: &Tx<'_>, source: MessageRef, kind: &rtk_types::Kind, at: Timestamp) -> Result<bool> {
    let notice = crate::facts::burn_notice(tx, source.space, source.seq)?
        .filter(|notice| notice.header_digest == source.header_digest);
    Ok(match notice.map(|notice| notice.trigger_class) {
        Some(BurnTriggerClass::TimeBased | BurnTriggerClass::Ceiling) => true,
        Some(BurnTriggerClass::Explicit) if *kind != rtk_types::Kind::Request => true,
        _ => end_of(tx, source)?.is_some_and(|end| end <= at),
    })
}

/// When `source` ends by time under the rules that hold now, if it was ever held here.
fn end_of(tx: &Tx<'_>, source: MessageRef) -> Result<Option<Timestamp>> {
    let (Some(held), Some(from)) = (held(tx, source)?, crate::space::find(tx, source.space)?)
    else {
        return Ok(None);
    };
    let class = crate::space_management::source_class(tx, &from, &held)?;
    let ceiling = class.retention.ceiling();
    let timed = class.burn.triggers.triggers().iter();
    Ok(timed
        .filter_map(|trigger| match trigger {
            BurnTrigger::AtTime { at } => Some(*at),
            BurnTrigger::AfterDuration { after } => Some(class.sequenced_at.saturating_add(*after)),
            _ => None,
        })
        .chain(ceiling.map(|ceiling| class.sequenced_at.saturating_add(ceiling)))
        .min())
}

/// `source` ended here. Retire what was made of it and has to end with it, and pass each on.
pub(crate) fn end_with(
    ctx: &Ctx<'_>,
    source: MessageRef,
    mut ended: impl FnMut(MessageRef) -> Result<()>,
) -> Result<()> {
    let prefix = seq_key(source.space, source.seq);
    let mut after = None;
    loop {
        let rows = ctx
            .tx
            .scan_after::<MessageRef>(MADE, &prefix, after.as_deref(), 64)?;
        if rows.is_empty() {
            return Ok(());
        }
        for (key, made) in rows {
            if outlived(ctx, made)?
                && crate::dispatch::retire_one(ctx, made, crate::dispatch::LocalBurn::Source)?
            {
                ended(made)?;
            }
            after = Some(key);
        }
    }
}
