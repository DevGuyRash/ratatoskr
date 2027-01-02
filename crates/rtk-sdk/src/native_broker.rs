//! Broker frame and notice binding (§5, §8.5, §13.9). Both SDK session bindings apply
//! authenticated notices here, in sequence, using the owning SDK admission and burn paths.
use crate::SdkError;
use crate::receive::BurnedItem;
use crate::{Endpoint, OutboxId, Result};
use rtk_broker::wire::MembershipCommit;
use rtk_proto::{Frame, SendMessage};
use rtk_types::{HasOutcome, Outcome, SpaceId};

pub(crate) const NOTICE: &str = "native-broker-notice";
pub(crate) const PUBLISHED_SPACE: &str = "native-space-published";
/// A space made here that its broker does not know, because publishing it failed, and why the last
/// try did. Nothing about it is asked of the broker until a later try succeeds.
const UNPUBLISHED_SPACE: &str = "native-space-unpublished";

/// The broker knows `space`.
pub(crate) fn published(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<()> {
    tx.put(PUBLISHED_SPACE, space.as_bytes(), &())?;
    tx.delete(UNPUBLISHED_SPACE, space.as_bytes())
}

/// Whether publishing `space` failed and it was never published before.
pub(crate) fn is_unpublished(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(UNPUBLISHED_SPACE, space.as_bytes())
}

/// Whether this principal made the space and nothing shows that its broker ever took it.
pub(crate) fn never_published(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<bool> {
    use crate::SpaceState::{Active, PendingPublication, Rejoining};
    Ok(
        matches!(record.state, Active | PendingPublication | Rejoining)
            && record.cursor.0 == 0
            && record.policy.creator == ctx.principal()?
            && !ctx.tx.exists(PUBLISHED_SPACE, record.space.as_bytes())?
            && crate::sequencer::partner(ctx.tx, record.space)?.is_none(),
    )
}

/// Keep why publishing `space` failed. One that was published before stays so.
pub(crate) fn not_published(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    outcome: &Outcome,
) -> Result<()> {
    if let Some(record) = crate::space::find(ctx.tx, space)?
        && never_published(ctx, &record)?
    {
        ctx.tx.put(UNPUBLISHED_SPACE, space.as_bytes(), outcome)?;
    }
    Ok(())
}

/// A space made here that its broker does not know yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpublishedSpace {
    pub space: SpaceId,
    pub name: String,
    /// Why the last try to publish it failed. `None` before the first one ended.
    pub failed: Option<Outcome>,
}

impl Endpoint {
    /// The spaces made here that their broker does not know yet, whose publication
    /// ([`Endpoint::publish_space`]) is still to be done.
    pub async fn unpublished_spaces(&self) -> Result<Vec<UnpublishedSpace>> {
        self.run(|ctx| {
            let mut unpublished = Vec::new();
            for record in crate::space::all(ctx.tx)? {
                if never_published(ctx, &record)? {
                    unpublished.push(UnpublishedSpace {
                        space: record.space,
                        name: record.shown_name(),
                        failed: ctx.tx.get(UNPUBLISHED_SPACE, record.space.as_bytes())?,
                    });
                }
            }
            Ok(unpublished)
        })
        .await
    }
}
// Keep the persisted retry key used by earlier admission-only builds.
const NOTICE_RETRY: &str = "native-broker-join-retry";
const MAX_NOTICE_RETRIES: u8 = 3;
const MAX_PENDING_NOTICES: usize = 64;
const MAX_PENDING_NOTICES_PER_KIND: usize = MAX_PENDING_NOTICES / 2;

pub(crate) fn permission_key(
    consent: &rtk_proto::Signed<rtk_proto::JoinConsent>,
) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.identity.join-permission",
        consent,
    )?)
}

pub(crate) async fn outbox_frame(
    endpoint: &Endpoint,
    id: OutboxId,
    message: SendMessage,
    corr: u64,
    native: bool,
) -> Result<Frame> {
    endpoint
        .run(move |ctx| {
            let entry = crate::outbox::load(ctx.tx, id)?
                .ok_or_else(|| crate::store::missing("outbox entry"))?;
            let crate::outbox::EntryKind::Commit(purpose) = entry.kind else {
                return Ok(Frame::wrap(corr, &message)?);
            };
            // Even the basic session must tell the sequencer which device is
            // returning, so its Welcome can prove the replacement (§4.6).
            if !native
                && !matches!(
                    &*purpose,
                    crate::space::CommitPurpose::Add {
                        replaces: Some(_),
                        ..
                    }
                )
            {
                return Ok(Frame::wrap(corr, &message)?);
            }
            rtk_env::failpoint!("outbox.before_commit")?;
            let commit = membership_commit(ctx, id, *purpose, message)?;
            require_admitted(ctx, &commit)?;
            Frame::wrap(corr, &commit).map_err(SdkError::from)
        })
        .await
}

/// The commit entry `id` as the sequencer admits it (§4.3): the sealed commit `message` with whom it
/// adds and removes, and the evidence for that.
pub(crate) fn membership_commit(
    ctx: &crate::endpoint::Ctx<'_>,
    id: OutboxId,
    purpose: crate::space::CommitPurpose,
    message: SendMessage,
) -> Result<MembershipCommit> {
    let mut commit = MembershipCommit {
        device_generation: message.device_generation,
        header: message.header,
        mls: message.mls,
        adds: Vec::new(),
        removes: Vec::new(),
        welcome: Vec::new(),
        rotation: None,
        consents: Vec::new(),
        permissions: Vec::new(),
        rests_on: crate::outbox::commit_basis(ctx.tx, id)?,
    };
    match purpose {
        crate::space::CommitPurpose::Add {
            consent,
            welcome,
            candidate,
            replaces,
            ..
        } => {
            if let Some(old) = replaces {
                commit.removes.push(crate::chain::slot(
                    ctx.tx,
                    commit.header.statement.space,
                    candidate,
                    old,
                )?);
            }
            let facts = crate::facts::load(ctx.tx, candidate)?.ok_or(Outcome::PolicyInputStale)?;
            let certificate = facts
                .chain
                .iter()
                .find(|c| consent.verify(&c.certificate.statement.device_key).is_ok())
                .ok_or(Outcome::NotAdmitted)?
                .certificate
                .clone();
            commit.adds.push(certificate);
            // The device's consent goes with it: the evidence of its admission the
            // space's sequencer gives the broker homing its principal (§4.6).
            if let Some(permission) = ctx
                .tx
                .get("identity-join-permission", &permission_key(&consent)?)?
            {
                commit.permissions.push(permission);
            }
            commit.consents.push(*consent);
            commit.welcome = welcome;
        }
        crate::space::CommitPurpose::Remove { device } => commit.removes.push(device),
        crate::space::CommitPurpose::Update => {}
        crate::space::CommitPurpose::Rotate(rotation) => commit.rotation = Some(rotation),
    }
    Ok(commit)
}

/// Whoever `commit` adds still has the device that it adds.
pub(crate) fn require_admitted(
    ctx: &crate::endpoint::Ctx<'_>,
    commit: &MembershipCommit,
) -> Result<()> {
    for added in &commit.adds {
        let added = &added.statement;
        crate::facts::device_key(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            added.principal,
            added.device,
        )?;
    }
    Ok(())
}

/// Bind the payload before a courier can put anything in the gap buffer.
pub(crate) fn verify_notice(
    ctx: &crate::endpoint::Ctx<'_>,
    notice: &rtk_broker::wire::NoticeDeliver,
) -> Result<()> {
    let annotation = crate::sequencer::verify_item(ctx, &notice.annotation)?;
    if notice
        .notice
        .digest()
        .map_err(|_| SdkError::from(Outcome::Malformed))?
        != annotation.header_digest
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    Ok(())
}

pub(crate) fn apply_notice(
    ctx: &mut crate::endpoint::Ctx<'_>,
    notice: rtk_broker::wire::NoticeDeliver,
) -> Result<()> {
    verify_notice(ctx, &notice)?;
    let annotation = &notice.annotation.statement;
    let key = crate::store::seq_key(annotation.space, annotation.seq);
    if let Some(old) = ctx
        .tx
        .get::<rtk_broker::wire::NoticeDeliver>(NOTICE, &key)?
    {
        old.annotation
            .verify(&crate::sequencer::key_of(ctx, &old.annotation)?)
            .map_err(|_| crate::store::corrupt("broker notice"))?;
        if old
            .notice
            .digest()
            .map_err(|_| crate::store::corrupt("broker notice"))?
            != old.annotation.statement.header_digest
        {
            return Err(crate::store::corrupt("broker notice"));
        }
        if old != notice {
            return Err(Outcome::PolicyDenied.into());
        }
        return Ok(());
    }
    crate::receive::observe_generation(ctx.tx, annotation.space, annotation.generation)?;
    if let rtk_broker::wire::Notice::Policy(policy) = &notice.notice
        && annotation.seq == rtk_types::Seq(1)
    {
        let record = crate::space::load(ctx.tx, annotation.space)?;
        // For a fresh group the signed receipt installed the projection
        // of the old header. A new creator template could grant more.
        let expected = if ctx
            .tx
            .exists(crate::succession::ARCHIVE, annotation.space.as_bytes())?
        {
            ctx.tx
                .get::<rtk_broker::SpacePolicy>(
                    crate::join::BROKER_POLICY,
                    annotation.space.as_bytes(),
                )?
                .ok_or(Outcome::PolicyInputStale)?
        } else {
            if record.policy.generation != rtk_types::Generation(1) {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::local_broker::initial_policy(ctx, &record)?
        };
        if record.cursor != rtk_types::Seq(0) || **policy != expected {
            return Err(Outcome::PolicyDenied.into());
        }
        if annotation.epoch != crate::space::info(ctx, annotation.space)?.epoch {
            return Err(Outcome::EpochStale.into());
        }
    }
    // A notice's sealed payload is untrusted airlock data. Roll back item failures without
    // blocking the authenticated log; retain transient admission and burn failures for retry.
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
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "a notice of the sequencer had no effect here",
                space = annotation.space,
                seq = annotation.seq,
                outcome = error.outcome()
            );
            if let SdkError::Retention(rtk_retention::Error::Contradicted(reason)) = &error {
                crate::space::contradict_with(ctx, annotation.space, reason)?;
            }
            let outcome = error.outcome();
            if outcome == Outcome::PolicyInputStale
                && matches!(notice.notice, rtk_broker::wire::Notice::Burn(_))
                && let Some((tombstone, _)) = notice.burn_proof.as_deref()
                && tombstone.statement.message_ref()?.space == annotation.space
            {
                crate::facts::keep_burners(ctx, tombstone)?;
            }
            if outcome == Outcome::PolicyInputStale
                && matches!(
                    notice.notice,
                    rtk_broker::wire::Notice::JoinRequest { .. }
                        | rtk_broker::wire::Notice::Burn(_)
                )
            {
                let pending = ctx.tx.scan::<u8>(NOTICE_RETRY, &[])?;
                let mut same_kind = 0;
                for (pending_key, _) in &pending {
                    if let Some(parked) = ctx
                        .tx
                        .get::<rtk_broker::wire::NoticeDeliver>(NOTICE, pending_key)?
                    {
                        parked
                            .annotation
                            .verify(&crate::sequencer::key_of(ctx, &parked.annotation)?)
                            .map_err(|_| crate::store::corrupt("pending broker notice"))?;
                        if parked
                            .notice
                            .digest()
                            .map_err(|_| crate::store::corrupt("pending broker notice"))?
                            != parked.annotation.statement.header_digest
                        {
                            return Err(crate::store::corrupt("pending broker notice"));
                        }
                        if std::mem::discriminant(&parked.notice)
                            == std::mem::discriminant(&notice.notice)
                        {
                            same_kind += 1;
                        }
                    }
                }
                // Reserve half the shared budget for each kind so admission traffic cannot
                // crowd out burns, or burns crowd out admission (§8.5, §13.9).
                if pending.len() < MAX_PENDING_NOTICES && same_kind < MAX_PENDING_NOTICES_PER_KIND {
                    ctx.tx.put(NOTICE_RETRY, &key, &0u8)?;
                }
            }
        }
    }
    ctx.tx.put(NOTICE, &key, &notice)
}

/// Retry transient admission and burn failures when feeds or identity facts change
/// (§5.1, §8.5–§8.6, §13.9).
/// The original notice is already durable; at most 32 of each kind wait (64 total), each for
/// three further attempts.
pub(crate) fn retry_notices(ctx: &mut crate::endpoint::Ctx<'_>) -> Result<()> {
    for (key, attempts) in ctx.tx.scan::<u8>(NOTICE_RETRY, &[])? {
        let Some(notice) = ctx
            .tx
            .get::<rtk_broker::wire::NoticeDeliver>(NOTICE, &key)?
        else {
            ctx.tx.delete(NOTICE_RETRY, &key)?;
            continue;
        };
        ctx.tx.raw().execute_batch("SAVEPOINT rtk_notice_retry")?;
        match apply_notice_payload(ctx, &notice) {
            Ok(()) => {
                ctx.tx.raw().execute_batch("RELEASE rtk_notice_retry")?;
                ctx.tx.delete(NOTICE_RETRY, &key)?;
            }
            Err(error) => {
                ctx.tx
                    .raw()
                    .execute_batch("ROLLBACK TO rtk_notice_retry; RELEASE rtk_notice_retry")?;
                if !crate::receive::item_error(&error) {
                    return Err(error);
                }
                let attempts = attempts.saturating_add(1);
                if let SdkError::Retention(rtk_retention::Error::Contradicted(reason)) = &error {
                    crate::space::contradict_with(ctx, notice.annotation.statement.space, reason)?;
                }
                if error.outcome() == Outcome::PolicyInputStale && attempts < MAX_NOTICE_RETRIES {
                    ctx.tx.put(NOTICE_RETRY, &key, &attempts)?;
                } else {
                    ctx.tx.delete(NOTICE_RETRY, &key)?;
                }
            }
        }
    }
    Ok(())
}

/// A generation authenticates at most one policy (§7.7, §12.2). Use
/// the same check when comparing a carried tail without applying it.
pub(crate) fn check_policy_notice(
    space: rtk_types::SpaceId,
    old: Option<&rtk_broker::SpacePolicy>,
    policy: &rtk_broker::SpacePolicy,
) -> Result<()> {
    policy
        .validate(space)
        .map_err(|_| SdkError::from(Outcome::Malformed))?;
    if old.is_some_and(|old| {
        policy.generation < old.generation || (policy.generation == old.generation && policy != old)
    }) {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}

fn apply_notice_payload(
    ctx: &mut crate::endpoint::Ctx<'_>,
    notice: &rtk_broker::wire::NoticeDeliver,
) -> Result<()> {
    notice
        .annotation
        .verify(&crate::sequencer::key_of(ctx, &notice.annotation)?)
        .map_err(|_| crate::store::corrupt("broker notice payload"))?;
    if notice
        .notice
        .digest()
        .map_err(|_| crate::store::corrupt("broker notice payload"))?
        != notice.annotation.statement.header_digest
    {
        return Err(crate::store::corrupt("broker notice payload"));
    }
    let annotation = &notice.annotation.statement;
    match &notice.notice {
        // Applied on receipt even before this position drains (§18.6).
        rtk_broker::wire::Notice::SecretRevoked(_) => {}
        rtk_broker::wire::Notice::RequestForceClosed { report, .. } => {
            crate::safety::apply_force_close(ctx, annotation.space, report)?;
            crate::request_close::forced(
                ctx.tx,
                (annotation.space, annotation.seq),
                report.request,
                annotation.header_digest,
                report.at,
            )?;
            crate::request_close::settle(ctx, annotation.space)?;
        }
        rtk_broker::wire::Notice::Policy(policy)
        | rtk_broker::wire::Notice::Floor { policy, .. } => {
            let old = ctx.tx.get::<rtk_broker::SpacePolicy>(
                "native-broker-policy",
                annotation.space.as_bytes(),
            )?;
            check_policy_notice(annotation.space, old.as_ref(), policy)?;
            crate::succession::past::server_changed(
                ctx.tx,
                annotation.space,
                old.as_ref(),
                policy,
                annotation.seq,
            )?;
            ctx.tx
                .put("native-broker-policy", annotation.space.as_bytes(), policy)?;
            crate::space::broker_generation_began(
                ctx.tx,
                annotation.space,
                policy.generation,
                annotation.seq,
            )?;
        }
        rtk_broker::wire::Notice::Burn(burn) => {
            // The burned message must precede its notice in the ordered log (§8.5).
            if burn.space != annotation.space || burn.seq >= annotation.seq {
                return Err(Outcome::Malformed.into());
            }
            match crate::receive::burned_item(ctx, notice, burn)? {
                BurnedItem::Same | BurnedItem::NotShown => {}
                BurnedItem::Another => return Ok(()),
                BurnedItem::Unproven => {
                    return Err(
                        rtk_retention::Error::Contradicted("burn-notice-header-conflict").into(),
                    );
                }
            }
            // A sequencer signature alone cannot authorize suppression (§8.6). Reuse the
            // full feed's retention verifier before deleting any controlled copy or excerpt.
            let Some((tombstone, target_annotation)) = notice.burn_proof.as_deref() else {
                return crate::facts::record_burn_notice_only(ctx, burn);
            };
            if crate::receive::message(ctx.tx, burn.space, burn.seq)?.is_none() {
                return crate::facts::record_burn_notice_only(ctx, burn);
            }
            let verified_notice = if crate::facts::has_verified_tombstone(ctx.tx, tombstone)? {
                // Live notice replay obeys the same irreversible-burn rule as ordered
                // catch-up, including pre-upgrade proofs without generation references.
                tombstone.statement.notice()?
            } else {
                match crate::facts::verify_tombstone_with(ctx, tombstone, Some(target_annotation)) {
                    Ok(Some(verified)) => verified.notice()?,
                    Ok(None) => {
                        // Pre-history is notice-only. Missing signer facts and future policies
                        // remain pending for the ordinary authenticated-notice retry path.
                        return crate::facts::record_burn_notice_only(ctx, burn);
                    }
                    Err(error) => return Err(error),
                }
            };
            if verified_notice != *burn {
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
            // A notice does not attest a complete, fresh feed for gateway disclosures.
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
        rtk_broker::wire::Notice::Acknowledged {
            target,
            acknowledgments,
        } => {
            if target.space != annotation.space || target.seq >= annotation.seq {
                return Err(Outcome::Malformed.into());
            }
            crate::acknowledgment::receive(
                ctx,
                annotation.seq,
                annotation.delivered_at,
                *target,
                acknowledgments,
            )?;
        }
        rtk_broker::wire::Notice::WelcomeRefused(signed) => {
            crate::contact::receive_refusal(ctx, annotation.space, signed)?
        }
        rtk_broker::wire::Notice::JoinRequest {
            requester,
            request,
            sealed,
        } => crate::join::receive_join_notice(ctx, annotation.space, *requester, *request, sealed)?,
    }
    Ok(())
}
