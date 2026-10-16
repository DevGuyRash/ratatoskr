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
                            if entry.position() > head.journal.position {
                                return Err(Outcome::Malformed.into());
                            }
                            let proof = rtk_broker::burn_feed::proof(entry.body())
                                .map_err(|e| SdkError::Outcome(e.outcome()))?;
                            let verified = match &proof {
                                Some((tombstone, annotation)) => {
                                    match crate::facts::verify_tombstone_with(
                                        ctx,
                                        tombstone,
                                        Some(annotation),
                                    ) {
                                        Ok(verified) => verified,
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
                                None => None,
                            };
                            if let Some(effects) = match feed.apply_with_decoder(
                                entry,
                                verified.as_ref(),
                                true,
                                |bytes| {
                                    rtk_broker::burn_feed::event(bytes)
                                        .map_err(|e| rtk_retention::Error::Refused(e.outcome()))
                                },
                            ) {
                                Ok(effects) => effects,
                                Err(rtk_retention::Error::Contradicted(_)) => {
                                    ctx.tx.put(
                                        "burn-feed-conflict",
                                        &seq_key(space, rtk_types::Seq(entry.position())),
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
                                if let Some((_, annotation)) = &proof {
                                    ctx.tx.put(
                                        "burn-annotation",
                                        &seq_key(space, effects.target.seq),
                                        annotation,
                                    )?;
                                }
                                crate::receive::apply_burn_notice(ctx, &notice)?;
                                ctx.tx.put(
                                    kind::BURN,
                                    &seq_key(space, effects.target.seq),
                                    &notice,
                                )?;
                            }
                        }
                        let complete = feed.journal_head().position == head.journal.position;
                        if complete {
                            feed.finish_sync(&page.head, &ctx.inner.trust.broker, ctx.now)?;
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
        }
        Ok(())
    }
}
