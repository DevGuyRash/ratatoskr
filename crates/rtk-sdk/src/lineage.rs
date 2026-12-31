//! Sender-authenticated lineage on every message and inherited classes on controlled derivations (PRD §14.8, §6.6 and §8.8).
use std::collections::BTreeSet;

use crate::endpoint::Ctx;
use crate::receive::MessageRecord;
use crate::space::SpaceRecord;
use crate::store::Tx;
use crate::{Compose, Result, SdkError};
use rtk_proto::{HeaderBurnClass, MessageLineage, Payload, SealedBody, TrustFloor};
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
