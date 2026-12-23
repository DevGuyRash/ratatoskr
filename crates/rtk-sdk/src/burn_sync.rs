//! Ordered native authority catch-up before freshness claims (PRD §6.7, §8.5–§8.6).
use crate::store::{kind, seq_key};
use crate::{BrokerClient, Result, SdkError};
use rtk_types::{HasOutcome, Outcome};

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
                            Some((tombstone, annotation))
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
                                match crate::facts::verify_tombstone_with(
                                    ctx,
                                    tombstone,
                                    Some(annotation),
                                ) {
                                    Ok(verified) => verified,
                                    // The log says who may burn. Until it is applied up to the
                                    // burn, a right given since may be missing here.
                                    Err(SdkError::Retention(
                                        rtk_retention::Error::Contradicted(_),
                                    )) if crate::receive::applied_until(ctx.tx, space)?
                                        .is_some_and(|at| at <= tombstone.statement.time) =>
                                    {
                                        return Err(Outcome::PolicyInputStale.into());
                                    }
                                    Err(SdkError::Retention(
                                        rtk_retention::Error::Contradicted(_),
                                    )) => {
                                        ctx.tx.put(
                                            "burn-feed-conflict",
                                            &seq_key(space, tombstone.statement.seq),
                                            entry,
                                        )?;
                                        crate::space::contradict_with(
                                            ctx,
                                            space,
                                            "invalid-burn-authorization",
                                        )?;
                                        return Ok(Err(Outcome::PolicyDenied));
                                    }
                                    Err(error) => return Err(error),
                                }
                            }
                            // An identical stored proof already committed its erasure.
                            // Old stores need no new authorization to replay it (§8.6).
                            _ => None,
                        };
                        if let Some(effects) = match feed.apply_record(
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
                        } {
                            let verified = verified
                                .as_ref()
                                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                            let notice = verified.notice()?;
                            ctx.tx.put(
                                "burn-tombstone",
                                &seq_key(space, effects.target.seq),
                                verified.record(),
                            )?;
                            if let Some((_, annotation)) = proof {
                                ctx.tx.put(
                                    "burn-annotation",
                                    &seq_key(space, effects.target.seq),
                                    annotation,
                                )?;
                            }
                            crate::receive::apply_burn_notice(ctx, &notice)?;
                            ctx.tx
                                .put(kind::BURN, &seq_key(space, effects.target.seq), &notice)?;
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
                        ctx.tx
                            .delete_prefix("native-burn-pending", space.as_bytes())?;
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
