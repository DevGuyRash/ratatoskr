//! Sender-authenticated lineage on every message and inherited classes on controlled derivations (PRD §14.8, §6.6 and §8.8).
use std::collections::BTreeSet;

use crate::endpoint::Ctx;
use crate::receive::MessageRecord;
use crate::space::SpaceRecord;
use crate::store::Tx;
use crate::{Compose, Result, SdkError};
use rtk_proto::{HeaderBurnClass, MessageLineage, Payload, SealedBody, TrustFloor};
use rtk_types::{BurnClass, BurnTrigger, MessageRef, Outcome, Timestamp};

pub(crate) fn compose(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    compose: &Compose,
    burn: &mut HeaderBurnClass,
) -> Result<MessageLineage> {
    let mut sources = compose.derived_from.clone();
    sources.extend(
        compose
            .attachments
            .iter()
            .filter_map(|attachment| attachment.source),
    );
    // A bare reply references its target without copying content (§6.7).
    if compose.quote.is_some() {
        sources.extend(compose.reply_to);
    }
    if let Some(parent) = compose.request.as_ref().and_then(|r| r.parent) {
        sources.insert(crate::request::require(ctx.tx, record.space, parent.0)?.message());
    }
    if sources.len() > 1024 {
        return Err(Outcome::Malformed.into());
    }
    let mut result = MessageLineage {
        derived_from: sources.clone(),
        trust_floor: if matches!(compose.payload, Payload::External(_)) {
            TrustFloor::External
        } else if ctx.identity()?.certificate.statement.client_class
            == rtk_types::ClientClass::HostTrusting
        {
            TrustFloor::HostAsserted
        } else {
            TrustFloor::MemberVerified
        },
    };
    let mut classes = Vec::new();
    for reference in sources {
        if reference.space != record.space {
            if !matches!(&compose.payload, Payload::External(value) if value.source.starts_with("ratatoskr:space/"))
            {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::derivation::send_check(ctx, &compose.payload)?;
        }
        crate::dispatch::retention_gate(ctx, reference)?.map_err(SdkError::Outcome)?;
        let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
            .filter(|m| m.reference() == reference)
            .ok_or(SdkError::Outcome(Outcome::DependencyMissing))?;
        let source = crate::receive::held_body(ctx.tx, &held)?;
        result.derived_from.extend(source.lineage.derived_from);
        result.trust_floor = result.trust_floor.min(source.lineage.trust_floor);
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
        if envelope.retention.floor() < retention.floor() {
            return Err(Outcome::BurnConflictsRetentionFloor.into());
        }
    }
    if result.derived_from.len() > 1024 {
        return Err(Outcome::Malformed.into());
    }
    Ok(result)
}

/// How the sources a text names came into it. It names those it was made of itself and also theirs.
struct Named {
    /// What another source names. That one has its limits since it was sent, under the rules of then.
    through: BTreeSet<MessageRef>,
    /// The sources whose content is not here: each may have brought any older one.
    unread: Vec<MessageRef>,
}

impl Named {
    fn of(tx: &Tx<'_>, lineage: &MessageLineage) -> Result<Self> {
        let (mut through, mut unread) = (BTreeSet::new(), Vec::new());
        for named in &lineage.derived_from {
            match held(tx, *named)?.filter(|held| held.has_content()) {
                Some(held) => {
                    through.extend(crate::receive::held_body(tx, &held)?.lineage.derived_from);
                }
                None => unread.push(*named),
            }
        }
        Ok(Self { through, unread })
    }
    /// Whether the text was made of `source` itself for all this device can tell.
    fn is_direct(&self, source: MessageRef) -> bool {
        let older = |unread: &MessageRef| unread.space == source.space && unread.seq < source.seq;
        !self.through.contains(&source) && self.unread.iter().all(older)
    }
}

/// Whether `body` answers `source` without its words, as a reply also does whose excerpt ended while it
/// waited: that one goes out and keeps nothing of `source`.
fn only_answers(body: &SealedBody, source: MessageRef) -> bool {
    body.reply_to == Some(source) && body.quote.is_none()
}

fn held(tx: &Tx<'_>, source: MessageRef) -> Result<Option<MessageRecord>> {
    let held = crate::receive::message(tx, source.space, source.seq)?;
    Ok(held.filter(|held| held.reference() == source))
}

/// The end that `body` takes from its sources, once more when it is sealed: the ceiling can have come
/// or fallen while it waited (§8.3, §8.8). A source that is not here any more leaves what was found
/// when `body` was queued.
pub(crate) fn renew(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    body: &SealedBody,
    burn: &mut HeaderBurnClass,
) -> Result<()> {
    if body.lineage.derived_from.is_empty() || crate::state_control::lasts(&body.payload) {
        return Ok(());
    }
    let named = Named::of(ctx.tx, &body.lineage)?;
    let signed = crate::space::header_generation(ctx.tx, record)?;
    let mut end: Option<Timestamp> = None;
    for source in &body.lineage.derived_from {
        let Some(held) = held(ctx.tx, *source)? else {
            continue;
        };
        let Some(from) = crate::space::find(ctx.tx, source.space)? else {
            continue;
        };
        let mut rules = vec![from.policy.envelope()?];
        if source.space == record.space {
            // The members judge by these ([`check`]), which can be older.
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
            } else if !named.through.contains(source) && !only_answers(body, *source) {
                return Err(Outcome::TargetBurned.into());
            }
        }
    }
    if let Some(at) = end {
        let triggers = burn.triggers.triggers().iter().copied();
        burn.triggers = BurnClass::new(triggers.chain([BurnTrigger::AtTime { at }]));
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
    let sender_floor = if matches!(body.payload, Payload::External(_)) {
        TrustFloor::External
    } else if sender.client_class == rtk_types::ClientClass::HostTrusting {
        TrustFloor::HostAsserted
    } else {
        TrustFloor::MemberVerified
    };
    if body.lineage.trust_floor > sender_floor {
        return Err(Outcome::HeaderMismatch.into());
    }
    let header = &opened.header().statement;
    // One in the clear names no other space, so it cannot repeat what a source says of one.
    let record = crate::space::load(ctx.tx, header.space)?;
    let clear = crate::transparent::travels(&record, &header.kind)?;
    let rules = match crate::state_control::lasts(&body.payload) {
        true => None,
        false => crate::space::rules_at(ctx.tx, &record, header.policy_generation)?,
    };
    let named = Named::of(ctx.tx, &body.lineage)?;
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
        // The rules of the space end a source whose header names no end. They count as the sender knew
        // them, and for what the text was made of itself: the sender may hold nothing of what came
        // through that, and may know other rules of another space.
        let retention = match &rules {
            Some(rules)
                if reference.space == header.space
                    && named.is_direct(*reference)
                    && !only_answers(body, *reference) =>
            {
                crate::space_management::envelope_under(ctx.tx, rules.clone(), source_header)?
                    .retention
            }
            _ => source_header.retention_class,
        };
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
                retention,
            },
            &envelope,
        )?;
    }
    Ok(())
}
