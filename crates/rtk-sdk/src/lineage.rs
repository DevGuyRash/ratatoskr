//! Sender-authenticated lineage on every message and inherited classes on controlled derivations (PRD §14.8, §6.6 and §8.8).
use crate::endpoint::Ctx;
use crate::{Compose, Result, SdkError};
use rtk_proto::{HeaderBurnClass, MessageLineage, Payload, TrustFloor};
use rtk_types::Outcome;

pub(crate) fn compose(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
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
    if let Some(source) = compose.reply_to
        && crate::receive::message(ctx.tx, source.space, source.seq)?
            .is_some_and(|m| m.reference() == source && m.has_content())
    {
        sources.insert(source);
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
        classes.push(rtk_retention::derivatives::SourceClass {
            source: reference,
            sequenced_at: held.annotation.statement.delivered_at,
            burn: held.header.statement.burn_class,
            retention: held.header.statement.retention_class,
        });
    }
    if !classes.is_empty() {
        let at = rtk_retention::derivatives::made_at(&classes, ctx.now);
        let (inherited, retention) = rtk_retention::derivatives::inherit(&classes, at)?;
        let mut triggers = burn.triggers.triggers().to_vec();
        triggers.extend_from_slice(inherited.triggers());
        if let Some(ceiling) = retention.ceiling() {
            triggers.push(rtk_types::BurnTrigger::AtTime {
                at: at.saturating_add(ceiling),
            });
        }
        burn.triggers = rtk_types::BurnClass::new(triggers);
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
