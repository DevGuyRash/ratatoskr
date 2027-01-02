//! Ordered native authority catch-up before freshness claims (PRD §6.7, §8.5–§8.6).
use crate::endpoint::Ctx;
use crate::store::{kind, seq_key};
use crate::{BrokerClient, Result, SdkError};
use rtk_retention::integrity::VerifiedTombstone;
use rtk_types::{HasOutcome, Outcome, Seq, SpaceId, Timestamp};

/// Burns that could not be judged for good yet, by space and the time they were decided.
const UNVERIFIED: &str = "burn-unverified";
/// Last contiguous journal position read with receipts and close statements.
/// An ordinary page advances the burn feed without carrying this evidence.
const EVIDENCE_THROUGH: &str = "closed-burn-evidence-through";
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

/// Judge `entry` by the state here. What is missing where the log is applied up to the burn was
/// missing then. Where the broker lost a part of the log, what is missing may be in that part: a
/// burn that cannot be checked then waits, and hides the message until the log is back.
fn judge(ctx: &mut Ctx<'_>, space: SpaceId, entry: &Entry, log: Log) -> Result<Judged> {
    let reached = log == Log::Reached;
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
        Ok(None)
            if !reached
                && (log == Log::Ended || closed(ctx.tx, space)?)
                && !passed(ctx, space, tombstone.statement.time)? =>
        {
            Ok(Judged::Waits)
        }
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
        let _ = settle_one(ctx, space, &key, &entry, Log::Reached)?;
        after = Some(key);
    }
    Ok(())
}

/// How far the log of a space is applied, for a burn that waits for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Log {
    /// What comes may still say who had the right to burn.
    GoesOn,
    /// It is applied up to the burn.
    Reached,
    /// All that the broker still has is applied, and it takes nothing new (§19). Nothing that comes
    /// can say more, so a right this device knows of counts now. One it does not know of may be in
    /// what the broker lost, and is no contradiction.
    Ended,
}

/// Judge one waiting burn for good if the log got there or ended, or if it waited for a day.
fn settle_one(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    key: &[u8],
    entry: &Entry,
    log: Log,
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
        if log == Log::GoesOn && !overdue && !passed(ctx, space, tombstone.statement.time)? {
            return Ok(Ok(()));
        }
        match judge(ctx, space, entry, log)? {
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
    Ok(unread(ctx.tx, space)?
        || ctx.tx.any_with_prefix(PENDING, space.as_bytes())? && !closed(ctx.tx, space)?)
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
fn settle(ctx: &mut Ctx<'_>, space: SpaceId, log: Log) -> Result<std::result::Result<(), Outcome>> {
    for (key, entry) in unverified(ctx, space)? {
        if let Err(outcome) = settle_one(ctx, space, &key, &entry, log)? {
            return Ok(Err(outcome));
        }
    }
    Ok(Ok(()))
}

// Keep the signature as well as the length, even if a later response
// regresses. No plaintext or attachment declaration is sent back.
const SIGNED_LENGTH: &str = "burn-signed-length";

fn witnessed(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<Option<Box<rtk_broker::burn_feed::Witnessed>>> {
    use rtk_broker::burn_feed::Witnessed;
    let Some(end) = crate::contradiction::lost_from(ctx.tx, space)? else {
        return Ok(None);
    };
    let key = crate::succession::retention_key(ctx, space)?;
    let head = ctx
        .tx
        .get::<rtk_proto::Signed<rtk_retention::feed::BurnFeedHead>>(
            SIGNED_LENGTH,
            space.as_bytes(),
        )?
        .filter(|h| h.statement.through.0 > end && h.verify(&key).is_ok());
    let cursor = crate::space::load(ctx.tx, space)?.cursor;
    if cursor.0 > end
        && head.as_ref().is_none_or(|h| h.statement.through < cursor)
        && let Some(item) = crate::receive::message(ctx.tx, space, cursor)?
        && item.annotation.verify(&key).is_ok()
    {
        return Ok(Some(Box::new(Witnessed::Delivery(item.annotation))));
    }
    Ok(head.map(|head| Box::new(Witnessed::Length(head))))
}

/// How long the broker last signed the log of `space` to be, as far as this device keeps it.
pub(crate) fn signed_length(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Seq> {
    Ok(tx
        .get::<rtk_retention::feed::BurnFeed>(kind::BURN_FEED, space.as_bytes())?
        .and_then(|feed| feed.confirmed_head().map(|head| head.through))
        .unwrap_or_default())
}

/// Why the last replay of the burns of `space` failed, if it did.
const FAILED: &str = "burn-sync-error";

/// Whether burns of `space` may still be unknown here that a later replay brings. A broker that
/// says that it lost messages there signs no such list any more: nothing is waited for, and the
/// space itself is held (§19).
pub(crate) fn unread(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(tx
        .get::<Outcome>(FAILED, space.as_bytes())?
        .is_some_and(|outcome| outcome != Outcome::BrokerRecordRegressed))
}

/// Whether the broker said at the last replay that it lost messages of `space`.
pub(crate) fn closed(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(tx.get::<Outcome>(FAILED, space.as_bytes())? == Some(Outcome::BrokerRecordRegressed))
}

/// Judge again what waited, with nothing new to go by but the time.
pub(crate) fn settle_overdue(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
) -> Result<std::result::Result<(), Outcome>> {
    settle(ctx, space, Log::GoesOn)
}

/// The log of `space` was read to its end: carry out the deletions of a space that its broker
/// closed, for which nothing more comes. Returns whether it did close it.
pub(crate) fn read_to_end(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<bool> {
    let closed = closed(ctx.tx, space)?;
    if closed {
        // A contradiction is recorded with the space, like one that a replay finds.
        let _ = settle(ctx, space, Log::Ended)?;
    }
    Ok(closed)
}

/// One page of a space's deletions, as the broker signed it.
enum Answer {
    Whole(rtk_proto::Signed<rtk_broker::burn_feed::Page>),
    /// The broker lost messages of the space, and signs no length of its log.
    Closed(rtk_proto::Signed<rtk_broker::burn_feed::ClosedPage>),
}

/// What both kinds of page say.
struct Read<'a> {
    query: &'a rtk_broker::burn_feed::Query,
    entries: &'a [Entry],
    journal: rtk_proto::FeedHead,
    at: Timestamp,
}

impl Answer {
    fn read(&self, key: &rtk_crypto::VerifyingKey) -> Result<Read<'_>> {
        Ok(match self {
            Self::Whole(page) => {
                let page = page.verify(key)?;
                let head = page.head.verify(key)?;
                Read {
                    query: &page.query,
                    entries: &page.entries,
                    journal: head.journal,
                    at: head.at,
                }
            }
            Self::Closed(page) => {
                let page = page.verify(key)?;
                let head = page.head.verify(key)?;
                Read {
                    query: &page.query,
                    entries: &page.entries,
                    journal: head.journal,
                    at: head.at,
                }
            }
        })
    }

    /// Take what the deletions on this page follow from, where the log that held it is lost. The
    /// caller has verified the page. It is checked like what comes with the log.
    fn take_evidence(&self, ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
        use rtk_broker::burn_feed::Evidence;
        let Self::Closed(page) = self else {
            return Ok(());
        };
        for evidence in &page.statement.evidence {
            match evidence {
                Evidence::Acknowledged {
                    target,
                    acknowledgments,
                } => {
                    if target.space != space {
                        return Err(Outcome::Malformed.into());
                    }
                    // Receipts that seem to be missing contradict nobody: a removal that this
                    // device cannot have read may explain it. So they stand behind everything.
                    let behind = Seq(u64::MAX);
                    let at = page.statement.head.statement.at;
                    crate::acknowledgment::receive(ctx, behind, at, *target, acknowledgments)?;
                }
                Evidence::SpaceClosed { header, annotation } => {
                    crate::space_close::prove(ctx, space, annotation, header)?;
                }
            }
        }
        Ok(())
    }

    /// The last page was applied: check its head and record a loss it shows.
    fn finish(
        &self,
        ctx: &mut Ctx<'_>,
        feed: &mut rtk_retention::feed::BurnFeed,
        key: &rtk_crypto::VerifyingKey,
    ) -> Result<Option<crate::Regression>> {
        match self {
            Self::Whole(page) => finish(ctx, feed, &page.statement.head),
            Self::Closed(page) => {
                feed.finish_closed(&page.statement.head, key, ctx.now)?;
                Ok(None)
            }
        }
    }

    fn keep_as_evidence(&self, ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
        match self {
            Self::Whole(page) => ctx.tx.put("burn-head-conflict", space.as_bytes(), page),
            Self::Closed(page) => ctx.tx.put("burn-head-conflict", space.as_bytes(), page),
        }
    }
}

/// Commit a verified authority replay even when the ordinary message log is
/// shorter (§19). Save its loss in the same transaction as the feed cursor.
pub(crate) fn finish(
    ctx: &Ctx<'_>,
    feed: &mut rtk_retention::feed::BurnFeed,
    head: &rtk_proto::Signed<rtk_retention::feed::BurnFeedHead>,
) -> Result<Option<crate::Regression>> {
    let space = feed.space();
    let key = crate::sequencer::key(ctx, space)?;
    match feed.finish_sync(head, &key, ctx.now) {
        Ok(()) => {
            ctx.tx.put(SIGNED_LENGTH, space.as_bytes(), head)?;
            Ok(None)
        }
        Err(rtk_retention::Error::Refused(Outcome::BrokerRecordRegressed)) => {
            let old = feed
                .confirmed_head()
                .ok_or_else(|| crate::store::corrupt("burn head"))?;
            crate::contradiction::regressed(
                ctx,
                crate::Regression {
                    space: Some(space),
                    held: old.through.0,
                    broker: head.statement.through.0,
                },
            )
        }
        Err(error) => Err(error.into()),
    }
}

/// What a complete replay of a space's deletions covers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coverage {
    /// The broker signs how long the log is.
    Whole,
    /// The broker lost messages of the space. Every deletion is there.
    Closed,
}

const QUOTE_SYNC: &str = "quote-burn-sync";

pub(crate) fn schedule(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if !ctx.tx.exists(QUOTE_SYNC, space.as_bytes())? {
        ctx.tx.put(QUOTE_SYNC, space.as_bytes(), &space)?;
        ctx.inner.quote_sync.notify_one();
    }
    Ok(())
}

impl BrokerClient {
    /// Read through the session command queue so the driver can receive the answer.
    /// One pending refresh per space survives an offline read and a restart.
    pub(crate) async fn refresh_quotes(&self) {
        let mut status = self.status();
        loop {
            if status
                .wait_for(crate::client::ClientStatus::in_session)
                .await
                .is_err()
            {
                return;
            }
            let pending = self
                .endpoint
                .run(|ctx| {
                    let rows = ctx.tx.scan::<SpaceId>(QUOTE_SYNC, &[])?;
                    let mut spaces = Vec::new();
                    for (key, space) in rows {
                        ctx.tx.delete(QUOTE_SYNC, &key)?;
                        if crate::space::find(ctx.tx, space)?
                            .is_some_and(|record| record.is_followed())
                        {
                            spaces.push(space);
                        }
                    }
                    Ok(spaces)
                })
                .await;
            let refreshed = match pending {
                Ok(spaces) if spaces.is_empty() => Ok(()),
                Ok(spaces) => self.synchronize_burns_in(spaces).await.map(drop),
                Err(error) => Err(error),
            };
            if let Err(error) = refreshed {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Journal,
                    "the burns of quoted messages could not be read",
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
            tokio::select! {
                () = self.endpoint.inner.quote_sync.notified() => {}
                result = status.changed() => if result.is_err() { return; }
            }
        }
    }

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
                    if (route.serves(record.space) || route.archive.contains_key(&record.space))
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
            let told = self
                .endpoint
                .run_changed(move |ctx| {
                    let mut told = None;
                    match result {
                        Ok(Some(_)) => {
                            ctx.tx.delete(FAILED, space.as_bytes())?;
                            crate::contradiction::reopened(ctx, space)?;
                        }
                        Ok(None) => {
                            let outcome = Outcome::BrokerRecordRegressed;
                            ctx.tx.put(FAILED, space.as_bytes(), &outcome)?;
                            told = crate::contradiction::told(ctx, space)?;
                            // A device that has more than the broker applied all there is.
                            if ctx.inner.read_to_end.contains(&space, None)
                                || crate::contradiction::short(ctx.tx, space)?
                            {
                                read_to_end(ctx, space)?;
                            }
                        }
                        Err(error) => {
                            ctx.tx.put(FAILED, space.as_bytes(), &error.outcome())?;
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
                    Ok(told)
                })
                .await?;
            if let Some(outcome) = failure {
                return Err(SdkError::RecoveryStep {
                    outcome,
                    reason: "The sequencer could not verify this space’s burn history. Ask its operator to check continuity of the authority journal and member feed, then refresh again.",
                });
            }
            if let (Some(loss), Some(status)) = (told, self.status_tx.upgrade()) {
                crate::client::publish_regression(&status, space, loss);
            }
        }
        Ok(())
    }

    /// Replay the deletions of one space. Returns how long the broker signs its log to be, or
    /// nothing if it says that it lost messages there.
    pub(crate) async fn synchronize_space_burns(
        &self,
        space: rtk_types::SpaceId,
    ) -> Result<Option<Seq>> {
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
            .run_changed(move |ctx| settle_overdue(ctx, space))
            .await?
            .map_err(SdkError::Outcome)?;
        let mut coverage = Coverage::Whole;
        let mut reported = false;
        loop {
            let (query, waiting, start, before) = self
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
                    let start = feed.journal_head();
                    let after = if coverage == Coverage::Closed
                        && ctx.tx.any_with_prefix(UNVERIFIED, space.as_bytes())?
                    {
                        ctx.tx
                            .get::<u64>(EVIDENCE_THROUGH, space.as_bytes())?
                            .unwrap_or(0)
                            .min(start.position)
                    } else {
                        start.position
                    };
                    let query = rtk_broker::burn_feed::Query {
                        witnessed: witnessed(ctx, space)?,
                        space,
                        after,
                        nonce: ctx.random(),
                    };
                    // The broker journals a burn before it tells anyone, so its answer covers
                    // every burn heard of by now. One heard of later may not be in it.
                    let waiting = ctx
                        .tx
                        .scan::<rtk_proto::BurnNotice>("native-burn-pending", space.as_bytes())?;
                    Ok((
                        query,
                        waiting,
                        start,
                        crate::space::load(ctx.tx, space)?.cursor,
                    ))
                })
                .await?;
            let op = match coverage {
                Coverage::Whole => "burn.sync",
                Coverage::Closed => rtk_broker::burn_feed::CLOSED,
            };
            let answer = self
                .domain_request(
                    rtk_proto::caps::SIGNATURE_BINDING
                        .parse()
                        .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                    op.into(),
                    query.clone(),
                )
                .await;
            let frame = match answer {
                Err(error)
                    if coverage == Coverage::Whole
                        && error.outcome() == Outcome::BrokerRecordRegressed =>
                {
                    coverage = Coverage::Closed;
                    continue;
                }
                answer => answer?,
            };
            let limits = rtk_codec::Limits {
                max_size: rtk_proto::MAX_FRAME_LEN,
                max_depth: 48,
                max_seq_len: 65536,
            };
            let answer = match coverage {
                Coverage::Whole => {
                    Answer::Whole(rtk_codec::from_slice_with_limits(&frame.body, limits)?)
                }
                Coverage::Closed => {
                    Answer::Closed(rtk_codec::from_slice_with_limits(&frame.body, limits)?)
                }
            };
            let (complete, loss, length) = self
                .endpoint
                .run_changed(move |ctx| {
                    let sequencer = crate::succession::retention_key(ctx, space)?;
                    let page = answer.read(&sequencer)?;
                    if page.query.space != query.space
                        || page.query.after != query.after
                        || page.query.nonce != query.nonce
                    {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    ctx.inner.observe_clock(&sequencer, page.at);
                    answer.take_evidence(ctx, space)?;
                    let log = match &answer {
                        Answer::Whole(_) => Log::GoesOn,
                        Answer::Closed(_) => Log::Ended,
                    };
                    let mut feed: rtk_retention::feed::BurnFeed = ctx
                        .tx
                        .get(kind::BURN_FEED, space.as_bytes())?
                        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(space));
                    if feed.journal_head() != start {
                        return Err(Outcome::CasConflict.into());
                    }
                    let mut through = query.after;
                    for entry in page.entries {
                        let record = entry.verify(&sequencer)?;
                        if record.head.position > page.journal.position {
                            return Err(Outcome::Malformed.into());
                        }
                        if through < start.position {
                            // Only the additional evidence is new. Never rewind
                            // the verified feed or apply a deletion twice.
                            if record.head.scope != start.scope
                                || record.head.position != through + 1
                                || (record.head.position == start.position && record.head != start)
                            {
                                return Err(Outcome::PolicyDenied.into());
                            }
                            through = record.head.position;
                            continue;
                        }
                        through = record.head.position;
                        let proof = &record.proof;
                        let verified = match proof {
                            Some((tombstone, _))
                                if !crate::facts::has_verified_tombstone(ctx.tx, tombstone)? =>
                            {
                                // Nothing burned later than the broker says it is now.
                                if tombstone.statement.time > page.at {
                                    refuse(ctx, space, entry, tombstone.statement.seq)?;
                                    return Ok(Err(Outcome::PolicyDenied));
                                }
                                match judge(ctx, space, entry, log)? {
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
                            if proof.is_some() || !crate::compaction::wait_for_word(ctx, notice)? {
                                crate::facts::record_burn_notice_only(ctx, notice)?;
                            }
                        }
                        if let Some(compacted) = &record.compacted {
                            let (compaction, signers) = compacted.as_ref();
                            if let Err(outcome) =
                                crate::compaction::settle(ctx, space, compaction, signers)?
                            {
                                return Ok(Err(outcome));
                            }
                        }
                    }
                    if coverage == Coverage::Closed
                        && through > query.after
                        && ctx
                            .tx
                            .get::<u64>(EVIDENCE_THROUGH, space.as_bytes())?
                            .unwrap_or(0)
                            == query.after
                    {
                        ctx.tx.put(EVIDENCE_THROUGH, space.as_bytes(), &through)?;
                    }
                    let complete = through == page.journal.position
                        && feed.journal_head().position == page.journal.position;
                    let mut loss = None;
                    let length = match &answer {
                        Answer::Whole(page) => Some(page.statement.head.statement.through),
                        Answer::Closed(_) => None,
                    };
                    if complete {
                        if let Some((old, confirmed)) = ctx.tx.get::<(
                            rtk_proto::JournalHead,
                            Option<rtk_retention::feed::BurnFeedHead>,
                        )>(
                            "native-burn-anchor-floor",
                            space.as_bytes(),
                        )? {
                            if feed.journal_head().position < old.position
                                || feed.journal_head().generation < old.generation
                            {
                                return Err(Outcome::PolicyInputStale.into());
                            }
                            if let Some(confirmed) = confirmed {
                                feed.restore_coverage(confirmed)?;
                            }
                        }
                        match answer.finish(ctx, &mut feed, &sequencer) {
                            Ok(report) => loss = report,
                            Err(SdkError::Retention(rtk_retention::Error::Contradicted(
                                reason,
                            ))) => {
                                answer.keep_as_evidence(ctx, space)?;
                                crate::space::contradict_with(ctx, space, reason)?;
                                return Ok(Err(Outcome::PolicyDenied));
                            }
                            Err(error) => return Err(error),
                        }
                        // Only compare deliveries held before the request.
                        // New ones can race a perfectly current signed answer.
                        if let Some(end) = length
                            && end < before
                        {
                            loss = crate::contradiction::regressed(
                                ctx,
                                crate::Regression {
                                    space: Some(space),
                                    held: before.0,
                                    broker: end.0,
                                },
                            )?;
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
                    if complete && through > query.after {
                        rtk_env::log::note!(
                            Debug,
                            rtk_env::log::Step::Journal,
                            "comparing newly applied burn prefix",
                            space,
                            through
                        );
                        crate::verification::judge_waiting(ctx)?;
                    }
                    Ok(Ok((complete, loss, length)))
                })
                .await?
                .map_err(SdkError::Outcome)?;
            if let Some(loss) = loss {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Journal,
                    "broker-record-regressed: shorter signed burn coverage",
                    space,
                    held = loss.held,
                    shown = loss.broker
                );
                if let Some(status) = self.status_tx.upgrade() {
                    crate::client::publish_regression(&status, space, loss);
                }
            }
            // A shorter signed response can itself be the first evidence
            // of loss. Return our proof now, before ordinary traffic resumes.
            if complete && !reported && loss.is_some() && coverage == Coverage::Whole {
                reported = true;
                continue;
            }
            if complete {
                return Ok(length);
            }
        }
    }
}
