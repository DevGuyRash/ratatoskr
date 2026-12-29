//! Ordered native authority catch-up before freshness claims (PRD §6.7, §8.5–§8.6).
use crate::endpoint::Ctx;
use crate::store::{kind, seq_key};
use crate::{BrokerClient, Result, SdkError};
use rtk_retention::integrity::VerifiedTombstone;
use rtk_types::{HasOutcome, Outcome, Seq, SpaceId, Timestamp};

/// Burns that could not be judged for good yet, by space and the time they were decided.
const UNVERIFIED: &str = "burn-unverified";
/// Messages said to be burned that no complete pass of the feed settled: nothing discloses them.
const PENDING: &str = "native-burn-pending";
/// What is known of a burn in [`UNVERIFIED`], by message.
const WAITING: &str = "burn-waiting";
/// How long a burn that was authorized as far as this endpoint knew waits for the log at most.
const LONGEST_WAIT: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

/// A burn that arrived ahead of the applied log. Whether it was authorized shows only when the log
/// gets there: somebody may have lost the right before it, or been given it. Until then the
/// message is hidden and not deleted, so that nothing is gone for good on the word of somebody who
/// had lost the right.
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
struct Waiting {
    /// When the sequencer decided the burn.
    decided: Timestamp,
    /// When this endpoint learned of it.
    since: Timestamp,
    /// Whether the state it held then authorized it.
    authorized: bool,
}

type Entry = rtk_proto::Signed<rtk_retention::feed::BurnFeedRecord>;

enum Judged {
    /// Authorized; none when the policy it burned under predates what this endpoint knows.
    Verified(Option<Box<VerifiedTombstone>>),
    /// Something it needs is not here yet.
    Waits,
    /// Nothing authorizes it: the entry is kept as evidence and the space contradicted.
    Contradicted,
}

/// Judge `entry` by the state here. `reached`: the log is applied up to the burn, so that what is
/// missing here was missing then.
fn judge(ctx: &mut Ctx<'_>, space: SpaceId, entry: &Entry, reached: bool) -> Result<Judged> {
    let Some((tombstone, annotation)) = &entry.statement.proof else {
        return Ok(Judged::Verified(None));
    };
    let seq = tombstone.statement.seq;
    if crate::succession::archive(ctx.tx, space)?.is_some_and(|(_, through, _)| seq > through) {
        return Ok(Judged::Verified(None));
    }
    if crate::receive::message(ctx.tx, space, seq)?.is_none() {
        // The log has not brought the message, or passed it before this device joined.
        let ahead = seq > crate::space::load(ctx.tx, space)?.cursor;
        return Ok(if ahead {
            Judged::Waits
        } else {
            Judged::Verified(None)
        });
    }
    match crate::facts::verify_tombstone_with(ctx, tombstone, Some(annotation)) {
        Ok(verified) => Ok(Judged::Verified(verified.map(Box::new))),
        // The log says who may burn. Until it is applied up to the burn, a right given since may
        // be missing here.
        Err(SdkError::Retention(rtk_retention::Error::Contradicted(_)))
            if !reached && !passed(ctx, space, tombstone.statement.time)? =>
        {
            Ok(Judged::Waits)
        }
        Err(SdkError::Retention(rtk_retention::Error::Contradicted(_))) => {
            refuse(ctx, space, entry, seq)?;
            Ok(Judged::Contradicted)
        }
        Err(error) if error.outcome() == Outcome::PolicyInputStale => Ok(Judged::Waits),
        Err(error) => Err(error),
    }
}

/// Keep an entry that nothing authorizes as evidence and contradict the space (§8.6).
fn refuse(ctx: &mut Ctx<'_>, space: SpaceId, entry: &Entry, seq: Seq) -> Result<()> {
    ctx.tx
        .put("burn-feed-conflict", &seq_key(space, seq), entry)?;
    crate::space::contradict_with(ctx, space, "invalid-burn-authorization")
}

/// Whether the log is applied past everything decided at `time`.
pub(crate) fn passed(ctx: &Ctx<'_>, space: SpaceId, time: Timestamp) -> Result<bool> {
    // The opening fixed the entire applicable policy prefix. No later
    // source message can change the decision or release a parked proof.
    Ok(crate::succession::retired(ctx.tx, space)?
        || crate::receive::applied_until(ctx.tx, space)?.is_some_and(|at| at > time))
}

/// Whether any burn arrived ahead of the log and still waits for it.
pub(crate) fn any_waiting(tx: &crate::store::Tx<'_>) -> Result<bool> {
    tx.any_with_prefix(WAITING, &[])
}

/// Whether a burn that arrived ahead of the log hides this message until the log gets there.
pub(crate) fn hidden(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<bool> {
    match ctx.tx.get::<Waiting>(WAITING, &seq_key(space, seq))? {
        Some(waiting) => Ok(!passed(ctx, space, waiting.decided)?),
        None => Ok(false),
    }
}

/// A burn that the log has passed and that still cannot be judged.
pub(crate) fn unjudged(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<(Seq, Outcome)>> {
    for (_, entry) in unverified(ctx, space)? {
        if let Some((tombstone, _)) = &entry.statement.proof
            && passed(ctx, space, tombstone.statement.time)?
        {
            return Ok(Some((tombstone.statement.seq, Outcome::PolicyInputStale)));
        }
    }
    Ok(None)
}

fn time_key(space: SpaceId, decided: Timestamp, seq: Seq) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(&decided.as_millis().to_be_bytes());
    key.extend_from_slice(&seq.0.to_be_bytes());
    key
}

/// Let `entry` wait for the log. The rest of the feed does not wait for it.
fn park(ctx: &mut Ctx<'_>, space: SpaceId, entry: &Entry, authorized: bool) -> Result<()> {
    let Some((tombstone, _)) = &entry.statement.proof else {
        return Ok(());
    };
    crate::facts::forget_verification(ctx.tx, tombstone)?;
    let statement = &tombstone.statement;
    let key = seq_key(space, statement.seq);
    ctx.tx.put(
        UNVERIFIED,
        &time_key(space, statement.time, statement.seq),
        entry,
    )?;
    if !ctx.tx.exists(WAITING, &key)? {
        ctx.tx.put(
            WAITING,
            &key,
            &Waiting {
                decided: statement.time,
                since: ctx.now,
                authorized,
            },
        )?;
    }
    ctx.tx.put(PENDING, &key, &statement.notice()?)
}

/// Delete the copy that a verified burn names.
fn commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    verified: &VerifiedTombstone,
    annotation: Option<&rtk_proto::SignedAnnotation>,
) -> Result<()> {
    let notice = verified.notice()?;
    let key = seq_key(space, notice.seq);
    ctx.tx.put("burn-tombstone", &key, verified.record())?;
    if let Some(annotation) = annotation {
        ctx.tx.put("burn-annotation", &key, annotation)?;
    }
    crate::receive::apply_burn_notice(ctx, &notice)
}

fn unverified(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<(Vec<u8>, Entry)>> {
    ctx.tx.scan(UNVERIFIED, space.as_bytes())
}

/// Before an item sequenced at `at` applies: judge the burns decided before it. The state here is
/// now the one they were decided under. Judged later, somebody who lost the right afterwards would
/// seem never to have had it (§8.6, §18.5).
pub(crate) fn catch_up(ctx: &mut Ctx<'_>, space: SpaceId, at: Timestamp) -> Result<()> {
    let mut after = None;
    while let Some((key, entry)) = ctx
        .tx
        .scan_after::<Entry>(UNVERIFIED, space.as_bytes(), after.as_deref(), 1)?
        .pop()
    {
        let decided = entry
            .statement
            .proof
            .as_ref()
            .map(|(t, _)| t.statement.time);
        if decided.is_some_and(|decided| decided >= at) {
            break;
        }
        // A contradiction stops the space, and the message shows again.
        let _ = settle_one(ctx, space, &key, &entry, true)?;
        after = Some(key);
    }
    Ok(())
}

/// Judge one waiting burn for good if the log got there (`reached`), or if it waited for a day.
fn settle_one(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    key: &[u8],
    entry: &Entry,
    reached: bool,
) -> Result<std::result::Result<(), Outcome>> {
    entry
        .verify(&crate::succession::retention_key(ctx, space)?)
        .map_err(|_| crate::store::corrupt("unverified burn"))?;
    let Some((tombstone, annotation)) = &entry.statement.proof else {
        ctx.tx.delete(UNVERIFIED, key)?;
        return Ok(Ok(()));
    };
    let message = seq_key(space, tombstone.statement.seq);
    if !crate::facts::has_verified_tombstone(ctx.tx, tombstone)? {
        let overdue = ctx
            .tx
            .get::<Waiting>(WAITING, &message)?
            .is_some_and(|waiting| {
                waiting.authorized && ctx.now >= waiting.since.saturating_add(LONGEST_WAIT)
            });
        if !reached && !overdue && !passed(ctx, space, tombstone.statement.time)? {
            return Ok(Ok(()));
        }
        match judge(ctx, space, entry, reached)? {
            Judged::Verified(Some(verified)) => commit(ctx, space, &verified, Some(annotation))?,
            Judged::Verified(None) => {}
            Judged::Waits => return Ok(Ok(())),
            Judged::Contradicted => {
                ctx.tx.delete(UNVERIFIED, key)?;
                ctx.tx.delete(WAITING, &message)?;
                ctx.tx.delete(PENDING, &message)?;
                return Ok(Err(Outcome::PolicyDenied));
            }
        }
    }
    ctx.tx.delete(UNVERIFIED, key)?;
    ctx.tx.delete(WAITING, &message)?;
    ctx.tx.delete(PENDING, &message)?;
    Ok(Ok(()))
}

/// Neither a failed read nor a notice without its deletion proof
/// establishes a complete burn feed (§8.5).
pub(crate) fn pending(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(ctx.tx.exists("burn-sync-error", space.as_bytes())?
        || ctx.tx.any_with_prefix(PENDING, space.as_bytes())?)
}

/// Revisit outstanding old-writer proofs in the replacement's signed
/// projection. Keep the old feed floor, waiting markers and all erasures.
pub(crate) fn retire(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<()> {
    if tx.any_with_prefix(UNVERIFIED, space.as_bytes())? {
        tx.delete_prefix(UNVERIFIED, space.as_bytes())?;
        tx.delete("native-burn-private-anchors-v2", space.as_bytes())?;
    }
    Ok(())
}

/// Judge again what waited.
pub(crate) fn settle(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
) -> Result<std::result::Result<(), Outcome>> {
    for (key, entry) in unverified(ctx, space)? {
        if let Err(outcome) = settle_one(ctx, space, &key, &entry, false)? {
            return Ok(Err(outcome));
        }
    }
    Ok(Ok(()))
}

impl BrokerClient {
    /// Replay the burn feeds of the spaces the own broker sequences. Those of a partner's are read
    /// with the rest of what its broker says ([`Self::follow_partners`]).
    pub async fn synchronize_burns(&self) -> Result<()> {
        let scope = self.successor_space;
        let spaces = self
            .endpoint
            .run(move |ctx| {
                let (route, _) = crate::succession::Route::load(ctx, scope)?;
                let mut spaces = Vec::new();
                for record in crate::space::all(ctx.tx)? {
                    if (route.serves(record.space)
                        || route
                            .archive
                            .is_some_and(|(source, _)| source == record.space))
                        && record.is_followed()
                        && crate::sequencer::partner(ctx.tx, record.space)?.is_none()
                        && !crate::native_broker::is_unpublished(ctx.tx, record.space)?
                    {
                        spaces.push(record.space);
                    }
                }
                Ok(spaces)
            })
            .await?;
        self.synchronize_burns_in(spaces).await
    }

    pub(crate) async fn synchronize_burns_in(&self, spaces: Vec<SpaceId>) -> Result<()> {
        for space in spaces {
            let result = self.synchronize_space_burns(space).await;
            // Persist the failure on either route. A scoped caller has no
            // unrelated work and needs the cause before trying again.
            let failure = result
                .as_ref()
                .err()
                .filter(|_| self.successor_space == Some(space))
                .map(HasOutcome::outcome);
            self.endpoint
                .run_changed(move |ctx| {
                    match result {
                        Ok(()) => ctx.tx.delete("burn-sync-error", space.as_bytes())?,
                        Err(error) => {
                            ctx.tx
                                .put("burn-sync-error", space.as_bytes(), &error.outcome())?;
                            if let Some(feed) = ctx.tx.get::<rtk_retention::feed::BurnFeed>(
                                kind::BURN_FEED,
                                space.as_bytes(),
                            )? {
                                ctx.tx.put(
                                    kind::BURN_FEED,
                                    space.as_bytes(),
                                    &rtk_retention::feed::BurnFeed::resume(feed)?,
                                )?;
                            }
                        }
                    }
                    Ok(())
                })
                .await?;
            if let Some(outcome) = failure {
                return Err(SdkError::RecoveryStep {
                    outcome,
                    reason: "The sequencer could not verify this space’s burn history. Ask its operator to check continuity of the authority journal and member feed, then refresh again.",
                });
            }
        }
        Ok(())
    }

    pub(crate) async fn synchronize_space_burns(&self, space: rtk_types::SpaceId) -> Result<()> {
        let lock = {
            let mut locks = self
                .endpoint
                .inner
                .evidence_locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|_, lock| lock.strong_count() != 0);
            match locks.get(&space).and_then(std::sync::Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
                    locks.insert(space, std::sync::Arc::downgrade(&lock));
                    lock
                }
            }
        };
        let _replay = lock.lock().await;
        self.endpoint
            .run_changed(move |ctx| settle(ctx, space))
            .await?
            .map_err(SdkError::Outcome)?;
        loop {
            let (query, waiting) = self
                .endpoint
                .run(move |ctx| {
                    if !ctx
                        .tx
                        .exists("native-burn-private-anchors-v2", space.as_bytes())?
                    {
                        if let Some(old) = ctx.tx.get::<rtk_retention::feed::BurnFeed>(
                            kind::BURN_FEED,
                            space.as_bytes(),
                        )? {
                            ctx.tx.put(
                                "native-burn-anchor-floor",
                                space.as_bytes(),
                                &(old.journal_head(), old.confirmed_head().cloned()),
                            )?;
                        }
                        // Replay once into the private namespace. Keep verified tombstones,
                        // erasure facts and policy history, and retain the old rollback floors
                        // until this pass completes, including across a restart (§8.5, §19).
                        ctx.tx.put(
                            kind::BURN_FEED,
                            space.as_bytes(),
                            &rtk_retention::feed::BurnFeed::new(space),
                        )?;
                        ctx.tx
                            .put("native-burn-private-anchors-v2", space.as_bytes(), &true)?;
                    }
                    let feed: rtk_retention::feed::BurnFeed = ctx
                        .tx
                        .get(kind::BURN_FEED, space.as_bytes())?
                        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(space));
                    let query = rtk_broker::burn_feed::Query {
                        space,
                        after: feed.journal_head().position,
                        nonce: ctx.random(),
                    };
                    // The broker journals a burn before it tells anyone, so its answer covers
                    // every burn heard of by now. One heard of later may not be in it.
                    let waiting = ctx
                        .tx
                        .scan::<rtk_proto::BurnNotice>("native-burn-pending", space.as_bytes())?;
                    Ok((query, waiting))
                })
                .await?;
            let frame = self
                .domain_request(
                    rtk_proto::caps::SIGNATURE_BINDING
                        .parse()
                        .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                    "burn.sync".into(),
                    query.clone(),
                )
                .await?;
            let page: rtk_proto::Signed<rtk_broker::burn_feed::Page> =
                rtk_codec::from_slice_with_limits(
                    &frame.body,
                    rtk_codec::Limits {
                        max_size: rtk_proto::MAX_FRAME_LEN,
                        max_depth: 48,
                        max_seq_len: 65536,
                    },
                )?;
            let complete = self
                .endpoint
                .run_changed(move |ctx| {
                    let sequencer = crate::succession::retention_key(ctx, space)?;
                    let page = page.verify(&sequencer)?;
                    if page.query.space != query.space
                        || page.query.after != query.after
                        || page.query.nonce != query.nonce
                    {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    let head = page.head.verify(&sequencer)?;
                    ctx.inner.observe_clock(&sequencer, head.at);
                    let mut feed: rtk_retention::feed::BurnFeed = ctx
                        .tx
                        .get(kind::BURN_FEED, space.as_bytes())?
                        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(space));
                    if feed.journal_head().position != query.after {
                        return Err(Outcome::CasConflict.into());
                    }
                    for entry in &page.entries {
                        let record = entry.verify(&sequencer)?;
                        if record.head.position > head.journal.position {
                            return Err(Outcome::Malformed.into());
                        }
                        let proof = &record.proof;
                        let verified = match proof {
                            Some((tombstone, _))
                                if !crate::facts::has_verified_tombstone(ctx.tx, tombstone)? =>
                            {
                                // Nothing burned later than the broker says it is now.
                                if tombstone.statement.time > head.at {
                                    refuse(ctx, space, entry, tombstone.statement.seq)?;
                                    return Ok(Err(Outcome::PolicyDenied));
                                }
                                match judge(ctx, space, entry, false)? {
                                    // Ahead of the log the state here may be older than the one
                                    // the burn was decided under: the message is hidden, and
                                    // judged and deleted when the log gets there.
                                    Judged::Verified(Some(_))
                                        if !passed(ctx, space, tombstone.statement.time)? =>
                                    {
                                        park(ctx, space, entry, true)?;
                                        None
                                    }
                                    Judged::Verified(verified) => verified.map(|v| *v),
                                    Judged::Waits => {
                                        park(ctx, space, entry, false)?;
                                        None
                                    }
                                    Judged::Contradicted => {
                                        return Ok(Err(Outcome::PolicyDenied));
                                    }
                                }
                            }
                            // An identical stored proof already committed its erasure.
                            // Old stores need no new authorization to replay it (§8.6).
                            _ => None,
                        };
                        if match feed.apply_record(entry, &sequencer, verified.as_ref(), true) {
                            Ok(effects) => effects,
                            Err(rtk_retention::Error::Contradicted(_)) => {
                                ctx.tx.put(
                                    "burn-feed-conflict",
                                    &seq_key(space, rtk_types::Seq(record.head.position)),
                                    entry,
                                )?;
                                crate::space::contradict_with(
                                    ctx,
                                    space,
                                    "authority-feed-gap-or-fork",
                                )?;
                                return Ok(Err(Outcome::PolicyDenied));
                            }
                            Err(error) => return Err(error.into()),
                        }
                        .is_some()
                        {
                            let verified = verified
                                .as_ref()
                                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                            commit(ctx, space, verified, proof.as_ref().map(|(_, a)| a))?;
                        } else if let Some(notice) = &record.notice {
                            // Legacy proof-less burns and messages never held are notices,
                            // never deletion authority. They cannot stall the ordered pass.
                            crate::facts::record_burn_notice_only(ctx, notice)?;
                        }
                    }
                    let complete = feed.journal_head().position == head.journal.position;
                    if complete {
                        if let Some((old, confirmed)) = ctx.tx.get::<(
                            rtk_proto::JournalHead,
                            Option<rtk_retention::feed::BurnFeedHead>,
                        )>(
                            "native-burn-anchor-floor",
                            space.as_bytes(),
                        )? && (feed.journal_head().position < old.position
                            || feed.journal_head().generation < old.generation
                            || confirmed
                                .is_some_and(|old| head.through < old.through || head.at < old.at))
                        {
                            return Err(Outcome::PolicyInputStale.into());
                        }
                        match feed.finish_sync(&page.head, &sequencer, ctx.now) {
                            Ok(()) => {}
                            Err(rtk_retention::Error::Contradicted(reason)) => {
                                ctx.tx.put("burn-head-conflict", space.as_bytes(), page)?;
                                crate::space::contradict_with(ctx, space, reason)?;
                                return Ok(Err(Outcome::PolicyDenied));
                            }
                            Err(error) => return Err(error.into()),
                        }
                        ctx.tx
                            .delete("native-burn-anchor-floor", space.as_bytes())?;
                        for (key, _) in &waiting {
                            ctx.tx.delete(PENDING, key)?;
                        }
                        for (_, entry) in unverified(ctx, space)? {
                            if let Some(notice) = &entry.statement.notice {
                                ctx.tx.put(PENDING, &seq_key(space, notice.seq), notice)?;
                            }
                        }
                    } else if page.entries.is_empty() {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    ctx.tx.put(kind::BURN_FEED, space.as_bytes(), &feed)?;
                    Ok(Ok(complete))
                })
                .await?
                .map_err(SdkError::Outcome)?;
            if complete {
                break;
            }
        }
        Ok(())
    }
}
