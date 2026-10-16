//! Broker frame and notice binding (§5, §8.5, §13.9). Both SDK session bindings apply
//! authenticated notices here, in sequence, using the owning SDK admission and burn paths.
use crate::SdkError;
use crate::{Endpoint, OutboxId, Result};
use rtk_broker::wire::MembershipCommit;
use rtk_proto::{Frame, SendMessage};
use rtk_types::{HasOutcome, Outcome};

pub(crate) const PUBLISHED_SPACE: &str = "native-space-published";

pub(crate) async fn outbox_frame(
    endpoint: &Endpoint,
    id: OutboxId,
    message: SendMessage,
    corr: u64,
) -> Result<Frame> {
    endpoint
        .run(move |ctx| {
            let entry = crate::outbox::load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
            let crate::outbox::EntryKind::Commit(purpose) = entry.kind else {
                return Ok(Frame::wrap(corr, &message)?);
            };
            let mut commit = MembershipCommit {
                device_generation: message.device_generation,
                header: message.header,
                mls: message.mls,
                adds: Vec::new(),
                removes: Vec::new(),
                welcome: Vec::new(),
            };
            match *purpose {
                crate::space::CommitPurpose::Add {
                    consent,
                    welcome,
                    candidate,
                    ..
                } => {
                    let facts =
                        crate::facts::load(ctx.tx, candidate)?.ok_or(Outcome::PolicyInputStale)?;
                    let certificate = facts
                        .chain
                        .iter()
                        .find(|c| consent.verify(&c.certificate.statement.device_key).is_ok())
                        .ok_or(Outcome::NotAdmitted)?
                        .certificate
                        .clone();
                    crate::facts::device_key(
                        ctx.tx,
                        ctx.now,
                        candidate,
                        certificate.statement.device,
                    )?;
                    commit.adds.push(certificate);
                    commit.welcome = welcome;
                }
                crate::space::CommitPurpose::Remove { device } => commit.removes.push(device),
                crate::space::CommitPurpose::Update => {}
            }
            Frame::wrap(corr, &commit).map_err(SdkError::from)
        })
        .await
}

pub(crate) fn apply_notice(
    ctx: &mut crate::endpoint::Ctx<'_>,
    notice: rtk_broker::wire::NoticeDeliver,
) -> Result<()> {
    let annotation = notice.annotation.verify(&ctx.inner.trust.broker)?;
    if notice
        .notice
        .digest()
        .map_err(|_| SdkError::from(Outcome::Malformed))?
        != annotation.header_digest
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    crate::receive::observe_generation(ctx.tx, annotation.space, annotation.generation)?;
    if let rtk_broker::wire::Notice::Policy(policy) = &notice.notice
        && annotation.seq == rtk_types::Seq(1)
    {
        let record = crate::space::load(ctx.tx, annotation.space)?;
        if record.cursor != rtk_types::Seq(0)
            || record.policy.generation != rtk_types::Generation(1)
            || **policy != crate::local_broker::initial_policy(&record)?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if annotation.epoch != crate::space::info(ctx, annotation.space)?.epoch {
            return Err(Outcome::EpochStale.into());
        }
    }
    let key = crate::store::seq_key(annotation.space, annotation.seq);
    if let Some(old) = ctx
        .tx
        .get::<rtk_broker::wire::NoticeDeliver>("native-broker-notice", &key)?
        && old != notice
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // A notice's sealed payload is untrusted airlock data. Roll back its effects and record
    // item failures without blocking the authenticated log; storage/runtime failures retry.
    ctx.tx.raw().execute_batch("SAVEPOINT rtk_notice")?;
    match apply_notice_payload(ctx, &notice) {
        Ok(()) => ctx.tx.raw().execute_batch("RELEASE rtk_notice")?,
        Err(error) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO rtk_notice; RELEASE rtk_notice")?;
            if !crate::receive::item_error(&error) {
                return Err(error);
            }
            if let SdkError::Retention(rtk_retention::Error::Contradicted(reason)) = &error {
                crate::space::contradict_with(ctx, annotation.space, reason)?;
            }
            let outcome = error.outcome();
            tracing::warn!(target: "rtk_sdk", space = %annotation.space, seq = annotation.seq.0, %outcome, "broker notice rejected; continuing the session");
            ctx.tx
                .put("native-broker-notice-rejected", &key, &outcome)?;
        }
    }
    ctx.tx.put("native-broker-notice", &key, &notice)
}

fn apply_notice_payload(
    ctx: &mut crate::endpoint::Ctx<'_>,
    notice: &rtk_broker::wire::NoticeDeliver,
) -> Result<()> {
    let annotation = &notice.annotation.statement;
    match &notice.notice {
        rtk_broker::wire::Notice::Policy(policy) => {
            policy
                .validate(annotation.space)
                .map_err(|_| SdkError::from(Outcome::Malformed))?;
            if let Some(old) = ctx.tx.get::<rtk_broker::SpacePolicy>(
                "native-broker-policy",
                annotation.space.as_bytes(),
            )? && (policy.generation < old.generation
                || (policy.generation == old.generation && **policy != old))
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            ctx.tx
                .put("native-broker-policy", annotation.space.as_bytes(), policy)?;
        }
        rtk_broker::wire::Notice::Burn(burn) => {
            if burn.space != annotation.space || burn.seq >= annotation.seq {
                return Err(Outcome::Malformed.into());
            }
            if let Some(held) = crate::receive::message(ctx.tx, burn.space, burn.seq)?
                && held.reference().header_digest != burn.header_digest
            {
                return Err(
                    rtk_retention::Error::Contradicted("burn-notice-header-conflict").into(),
                );
            }
            // A sequencer signature alone cannot authorize suppression (§8.6). Reuse the
            // full feed's retention verifier before deleting any controlled copy or excerpt.
            let (tombstone, target_annotation) = notice
                .burn_proof
                .as_deref()
                .ok_or(Outcome::PolicyInputStale)?;
            let verified =
                crate::facts::verify_tombstone_with(ctx, tombstone, Some(target_annotation))?
                    .ok_or(Outcome::PolicyInputStale)?;
            if verified.notice()? != *burn {
                return Err(rtk_retention::Error::Contradicted(
                    "burn-notice-authorization-conflict",
                )
                .into());
            }
            ctx.tx.put(
                "burn-tombstone",
                &crate::store::seq_key(burn.space, burn.seq),
                tombstone,
            )?;
            crate::receive::apply_burn_notice(ctx, burn)?;
            ctx.tx.put(
                crate::store::kind::BURN,
                &crate::store::seq_key(burn.space, burn.seq),
                burn,
            )?;
            // Retain the pending marker: erasure alone does not attest full-tombstone
            // integrity or a complete, fresh feed for subsequent gateway disclosures.
            ctx.tx.put(
                "native-burn-pending",
                &crate::store::seq_key(burn.space, burn.seq),
                burn,
            )?;
            ctx.tx.put(
                "native-burn-notice",
                &crate::store::seq_key(burn.space, burn.seq),
                &notice,
            )?;
        }
        rtk_broker::wire::Notice::BudgetSettled { request, .. } => {
            ctx.tx.put(
                "budget-settlement",
                &crate::request::key(annotation.space, *request),
                &notice,
            )?;
        }
        rtk_broker::wire::Notice::JoinRequest {
            requester,
            request,
            sealed,
        } => crate::join::receive_join_notice(ctx, annotation.space, *requester, *request, sealed)?,
    }
    Ok(())
}
