//! Sender-authenticated lineage on every message and inherited classes on controlled derivations (PRD §14.8, §6.6 and §8.8).
use crate::endpoint::Ctx;
use crate::{Compose, Result, SdkError};
use rtk_proto::{HeaderBurnClass, MessageLineage, Payload, SealedBody, TrustFloor};
use rtk_types::Outcome;

pub(crate) fn compose(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    compose: &Compose,
    burn: &mut HeaderBurnClass,
) -> Result<MessageLineage> {
    let mut sources = compose.derived_from.clone();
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
        let bytes = crate::receive::message_body(ctx.tx, reference.space, reference.seq)?
            .ok_or(SdkError::Outcome(Outcome::DependencyBurned))?;
        let source = SealedBody::from_plaintext(&bytes)?;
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
        let (inherited, retention) = rtk_retention::derivatives::inherit(&classes, ctx.now)?;
        let mut triggers = burn.triggers.triggers().to_vec();
        triggers.extend_from_slice(inherited.triggers());
        if let Some(ceiling) = retention.ceiling() {
            triggers.push(rtk_types::BurnTrigger::AtTime {
                at: ctx.now.saturating_add(ceiling),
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
) -> std::result::Result<(), Outcome> {
    let body = opened.body();
    if body.lineage.derived_from.len() > 1024 {
        return Err(Outcome::Malformed);
    }
    let sender_floor = if matches!(body.payload, Payload::External(_)) {
        TrustFloor::External
    } else if sender.client_class == rtk_types::ClientClass::HostTrusting {
        TrustFloor::HostAsserted
    } else {
        TrustFloor::MemberVerified
    };
    if body.lineage.trust_floor > sender_floor {
        return Err(Outcome::HeaderMismatch);
    }
    let header = &opened.header().statement;
    for reference in &body.lineage.derived_from {
        if reference.space == header.space && reference.seq >= opened.annotation().statement.seq {
            return Err(Outcome::HeaderMismatch);
        }
        let Some(held) = crate::receive::message(ctx.tx, reference.space, reference.seq)
            .map_err(|e| rtk_types::HasOutcome::outcome(&e))?
        else {
            continue;
        };
        if held.reference() != *reference {
            return Err(Outcome::TargetMismatch);
        }
        if let Some(bytes) = crate::receive::message_body(ctx.tx, reference.space, reference.seq)
            .map_err(|e| rtk_types::HasOutcome::outcome(&e))?
        {
            let source = SealedBody::from_plaintext(&bytes)
                .map_err(|e| rtk_types::HasOutcome::outcome(&e))?;
            if body.lineage.trust_floor > source.lineage.trust_floor
                || !source
                    .lineage
                    .derived_from
                    .is_subset(&body.lineage.derived_from)
            {
                return Err(Outcome::HeaderMismatch);
            }
        }
        let source_header = &held.header.statement;
        let record = crate::space::load(ctx.tx, header.space)
            .map_err(|e| rtk_types::HasOutcome::outcome(&e))?;
        let envelope = crate::space_management::thread_envelope(ctx.tx, &record, header.thread)
            .map_err(|e| rtk_types::HasOutcome::outcome(&e))?;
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
                burn: source_header.burn_class.clone(),
                retention: source_header.retention_class,
            },
            &envelope,
        )
        .map_err(|e| rtk_types::HasOutcome::outcome(&e))?;
    }
    Ok(())
}
