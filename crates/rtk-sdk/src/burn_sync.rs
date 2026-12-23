//! Ordered native authority catch-up before freshness claims (PRD §6.7, §8.5–§8.6).
use crate::endpoint::Ctx;
use crate::store::{kind, seq_key};
use crate::{BrokerClient, Result, SdkError};
use rtk_retention::integrity::VerifiedTombstone;
use rtk_types::{HasOutcome, Outcome, SpaceId};

/// Burns of messages held here that could not be judged yet, by message.
const UNVERIFIED: &str = "burn-unverified";
/// Messages said to be burned that no complete pass of the feed settled: nothing discloses them.
const PENDING: &str = "native-burn-pending";

type Entry = rtk_proto::Signed<rtk_retention::feed::BurnFeedRecord>;

enum Judged {
    /// Authorized; none when the policy it burned under predates what this endpoint knows.
    Verified(Option<Box<VerifiedTombstone>>),
    /// Something it needs is not here yet.
    Waits,
    /// Nothing authorizes it: the entry is kept as evidence and the space contradicted.
    Contradicted,
}

fn judge(ctx: &mut Ctx<'_>, space: SpaceId, entry: &Entry) -> Result<Judged> {
    let Some((tombstone, annotation)) = &entry.statement.proof else {
        return Ok(Judged::Verified(None));
    };
    match crate::facts::verify_tombstone_with(ctx, tombstone, Some(annotation)) {
        Ok(verified) => Ok(Judged::Verified(verified.map(Box::new))),
        // The log says who may burn. Until it is applied up to the burn, a right given since may
        // be missing here.
        Err(SdkError::Retention(rtk_retention::Error::Contradicted(_)))
            if crate::receive::applied_until(ctx.tx, space)?
                .is_some_and(|at| at <= tombstone.statement.time) =>
        {
            Ok(Judged::Waits)
        }
        Err(SdkError::Retention(rtk_retention::Error::Contradicted(_))) => {
            ctx.tx.put(
                "burn-feed-conflict",
                &seq_key(space, tombstone.statement.seq),
                entry,
            )?;
            crate::space::contradict_with(ctx, space, "invalid-burn-authorization")?;
            Ok(Judged::Contradicted)
        }
        Err(error) if error.outcome() == Outcome::PolicyInputStale => Ok(Judged::Waits),
        Err(error) => Err(error),
    }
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
    crate::receive::apply_burn_notice(ctx, &notice)?;
    ctx.tx.put(kind::BURN, &key, &notice)
}

fn unverified(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<(Vec<u8>, Entry)>> {
    ctx.tx.scan(UNVERIFIED, space.as_bytes())
}

/// Judge again what waited.
fn settle(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<std::result::Result<(), Outcome>> {
    for (key, entry) in unverified(ctx, space)? {
        entry
            .verify(&ctx.inner.trust.broker)
            .map_err(|_| crate::store::corrupt("unverified burn"))?;
        let settled = match &entry.statement.proof {
            Some((tombstone, _)) => crate::facts::has_verified_tombstone(ctx.tx, tombstone)?,
            None => true,
        };
        if !settled {
            match judge(ctx, space, &entry)? {
                Judged::Verified(Some(verified)) => {
                    let annotation = entry.statement.proof.as_ref().map(|(_, a)| a);
                    commit(ctx, space, &verified, annotation)?;
                }
                Judged::Verified(None) => {}
                Judged::Waits => continue,
                Judged::Contradicted => return Ok(Err(Outcome::PolicyDenied)),
            }
        }
        ctx.tx.delete(UNVERIFIED, &key)?;
        ctx.tx.delete(PENDING, &key)?;
    }
    Ok(Ok(()))
}

impl BrokerClient {
    pub async fn synchronize_burns(&self) -> Result<()> {
        let spaces = self
            .endpoint
            .run(|ctx| {
                Ok(crate::space::all(ctx.tx)?
                    .into_iter()
                    .filter(|s| s.state == crate::SpaceState::Active)
                    .map(|s| s.space)
                    .collect::<Vec<_>>())
            })
            .await?;
        for space in spaces {
            let result = self.synchronize_space_burns(space).await;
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
        }
        Ok(())
    }

    async fn synchronize_space_burns(&self, space: rtk_types::SpaceId) -> Result<()> {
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
            let query = self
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
                    Ok(rtk_broker::burn_feed::Query {
                        space,
                        after: feed.journal_head().position,
                        nonce: ctx.random(),
                    })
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
                    let page = page.verify(&ctx.inner.trust.broker)?;
                    if page.query.space != query.space
                        || page.query.after != query.after
                        || page.query.nonce != query.nonce
                    {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    let head = page.head.verify(&ctx.inner.trust.broker)?;
                    let mut feed: rtk_retention::feed::BurnFeed = ctx
                        .tx
                        .get(kind::BURN_FEED, space.as_bytes())?
                        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(space));
                    if feed.journal_head().position != query.after {
                        return Err(Outcome::CasConflict.into());
                    }
                    for entry in &page.entries {
                        let record = entry.verify(&ctx.inner.trust.broker)?;
                        if record.head.position > head.journal.position {
                            return Err(Outcome::Malformed.into());
                        }
                        let proof = &record.proof;
                        let verified = match proof {
                            Some((tombstone, _))
                                if crate::receive::message(
                                    ctx.tx,
                                    space,
                                    tombstone.statement.seq,
                                )?
                                .is_some()
                                    && !crate::facts::has_verified_tombstone(
                                        ctx.tx, tombstone,
                                    )? =>
                            {
                                match judge(ctx, space, entry)? {
                                    Judged::Verified(verified) => verified.map(|v| *v),
                                    // The rest of the feed does not wait for it. The copy is
                                    // disclosed to nobody meanwhile, and the entry is judged
                                    // again at every pass.
                                    Judged::Waits => {
                                        let key = seq_key(space, tombstone.statement.seq);
                                        ctx.tx.put(UNVERIFIED, &key, entry)?;
                                        ctx.tx.put(
                                            PENDING,
                                            &key,
                                            &tombstone.statement.notice()?,
                                        )?;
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
                        if match feed.apply_record(
                            entry,
                            &ctx.inner.trust.broker,
                            verified.as_ref(),
                            true,
                        ) {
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
                        match feed.finish_sync(&page.head, &ctx.inner.trust.broker, ctx.now) {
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
                        ctx.tx.delete_prefix(PENDING, space.as_bytes())?;
                        for (key, entry) in unverified(ctx, space)? {
                            if let Some(notice) = &entry.statement.notice {
                                ctx.tx.put(PENDING, &key, notice)?;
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
