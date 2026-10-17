//! Broker deadline recovery, sequenced time/ceiling burns and retained trigger proofs (PRD §8.1, §8.3–§8.6).
use super::*;
use rtk_retention::{
    copy::RecipientCopy,
    policy::{BurnCause, BurnDecision, Envelope, TriggerFacts},
};

/// One broker-owned timer wakes dormant spaces at their earliest deadline (PRD §8.1).
pub(crate) async fn start<P, J>(shared: &Arc<Shared<P, J>>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Recovery/read-only modes cannot append burn authority; their cursor reads remain
    // available without starting a maintenance retry loop (PRD §19).
    if shared.journals.mode() != crate::ServingMode::Serving {
        return;
    }
    // Recover deadlines through the owning actor before startup completes. Waiting for each scan
    // also keeps startup work bounded and out of subsequent audit collection cycles.
    let initial = discover_spaces(shared).await;
    let mut discovered = initial.is_some();
    let worker = shared.clone();
    shared.tracker.spawn(async move {
        let period = std::time::Duration::from_secs(1);
        let mut discovery = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        discovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let changed = worker.retention_changed.notified();
            let next = worker
                .retention_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(space, at)| (*space, *at));
            let deadline = async {
                match next {
                    Some((_, at)) => {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            at.saturating_since(worker.now()).as_millis(),
                        ))
                        .await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = worker.cancel.cancelled() => break,
                () = changed => continue,
                _ = discovery.tick(), if !discovered => {
                    let spaces = tokio::select! {
                        () = worker.cancel.cancelled() => break,
                        result = discover_spaces(&worker) => result,
                    };
                    if let Some(spaces) = spaces {
                        let now = worker.now();
                        let mut deadlines = worker.retention_deadlines.lock().unwrap_or_else(|e| e.into_inner());
                        for space in spaces {
                            deadlines.entry(space).or_insert(now);
                        }
                        discovered = true;
                    }
                    continue;
                }
                () = deadline => {}
            }
            let Some((space, at)) = next else { continue };
            if at > worker.now() {
                continue;
            }
            let removed = {
                let mut deadlines = worker
                    .retention_deadlines
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if deadlines.get(&space) == Some(&at) {
                    deadlines.remove(&space);
                    true
                } else {
                    false
                }
            };
            if removed {
                // The actor owns the scan; one large space cannot delay another's tick.
                if let Err(error) = handle(&worker, space).submit(
                    Command::RetentionTick { reply: None },
                    DurationMs::from_millis(worker.limits.retry_after_ms),
                ) {
                    retry(&worker, space, &error);
                }
            }
        }
    });
    if let Some(spaces) = initial {
        for space in spaces {
            if let Err(error) = tick(shared, space).await {
                retry(shared, space, &error);
            }
        }
    }
}

async fn tick<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (reply, result) = oneshot::channel();
    handle(shared, space).submit(
        Command::RetentionTick { reply: Some(reply) },
        DurationMs::from_millis(shared.limits.retry_after_ms),
    )?;
    result
        .await
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?
}

pub(super) fn retry<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId, error: &BrokerError)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if shared.journals.mode() != crate::ServingMode::Serving {
        return;
    }
    let outcome = rtk_types::HasOutcome::outcome(error);
    tracing::warn!(%outcome, "retention maintenance refused");
    // A deposed sequencer leaves maintenance to its successor; transient load/store
    // failures retain a deadline instead of losing the only dormant-space wakeup.
    if outcome != Outcome::Fenced {
        shared
            .retention_deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(space, shared.now().saturating_add(DurationMs::from_secs(1)));
        shared.retention_changed.notify_one();
    }
}

async fn discover_spaces<P, J>(shared: &Arc<Shared<P, J>>) -> Option<Vec<SpaceId>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scopes = match shared.journals.authority.scopes().await {
        Ok(scopes) => scopes,
        Err(error) => {
            tracing::warn!(outcome = %rtk_types::HasOutcome::outcome(&error), "retention discovery unavailable");
            return None;
        }
    };
    Some(
        scopes
            .into_iter()
            .filter_map(|scope| match scope {
                Scope::Space(space) => Some(space),
                _ => None,
            })
            .collect(),
    )
}

impl<P, J> Actor<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn retention_envelope(&self, header: &rtk_proto::PublicHeader) -> BrokerResult<Envelope> {
        Ok(match self.retention_policy {
            Some((generation, retention)) => Envelope {
                retention: rtk_retention::policy::live_retention(retention, header.retention_class)
                    .map_err(|e| BrokerError::from_outcome(&e))?,
                generation,
            },
            None => Envelope {
                retention: header.retention_class,
                generation: header.policy_generation,
            },
        })
    }

    pub(super) fn schedule_retention(
        &mut self,
        header: &rtk_proto::PublicHeader,
        sequenced_at: Timestamp,
    ) -> BrokerResult<()> {
        if let Some(at) = rtk_retention::policy::next_deadline(
            &self.retention_envelope(header)?,
            &header.burn_class,
            sequenced_at,
            None,
            None,
        )
        .map_err(|e| BrokerError::from_outcome(&e))?
        {
            self.retention_next = Some(self.retention_next.map_or(at, |old| old.min(at)));
        }
        Ok(())
    }

    /// A handoff checks only its requested rows; maintenance visits the full retained log.
    /// Both paths use the same sequenced burn decision and journal commit (PRD §8.5).
    pub(super) async fn expire_content(
        &mut self,
        targets: Option<BTreeSet<Seq>>,
    ) -> BrokerResult<()> {
        if !self.exists() {
            return Ok(());
        }
        let shared = self.shared.clone();
        let now = self.now();
        let full_scan = targets.is_none();
        if full_scan && self.retention_next.is_none_or(|at| at > now) {
            return Ok(());
        }
        self.retention_policy = shared
            .journals
            .authority_state(Scope::Space(self.space), crate::retention_policy::key())
            .await?
            .map(|bytes| decode::<(Generation, rtk_types::RetentionClass)>(&bytes))
            .transpose()?;
        let mut next_deadline = None;

        let mut from = Seq(1);
        let mut requested = targets.map(BTreeSet::into_iter);
        // Each page is bounded. The space actor owns the full scan so sends, delivery and
        // burns cannot interleave between a decision and its journal-first commit.
        loop {
            let page = match requested.as_mut() {
                Some(requested) => {
                    let Some(seq) = requested.next() else { break };
                    let mut page = shared
                        .journals
                        .primary
                        .read_space_from(self.space, seq, 1)
                        .await?;
                    page.retain(|item| item.seq == seq);
                    page
                }
                None => {
                    shared
                        .journals
                        .primary
                        .read_space_from(self.space, from, 128)
                        .await?
                }
            };
            if page.is_empty() {
                if requested.is_some() {
                    continue;
                }
                break;
            }
            for item in page {
                from = Seq(item
                    .seq
                    .0
                    .checked_add(1)
                    .ok_or_else(|| BrokerError::refused(Outcome::Overloaded))?);
                let record = LogRecord::decode(&item.ciphertext)?;
                let LogRecord::Message(message) = &record else {
                    continue;
                };
                let header = &message.header.statement;
                let target = MessageRef {
                    space: self.space,
                    seq: item.seq,
                    header_digest: message.header.digest()?,
                };
                let envelope = self.retention_envelope(header)?;
                let mut copy = RecipientCopy::new(
                    target,
                    self.roster
                        .members
                        .get(&header.sender_device)
                        .map_or(PrincipalId::from_bytes([0; 16]), |member| member.principal),
                    record.accepted_at(),
                );
                let decision = copy
                    .evaluate(&envelope, &header.burn_class, now, TriggerFacts::default())
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let authorization = match decision.burn {
                    BurnDecision::Delete(BurnCause::Ceiling) => BurnAuthorization::Ceiling {
                        policy_generation: envelope.generation,
                    },
                    BurnDecision::Delete(BurnCause::Trigger(
                        rtk_types::BurnTrigger::AtTime { .. }
                        | rtk_types::BurnTrigger::AfterDuration { .. },
                    )) => BurnAuthorization::TimeBased {
                        sequenced_at: record.accepted_at(),
                        fired_at: now,
                    },
                    _ => {
                        if let Some(at) = rtk_retention::policy::next_deadline(
                            &envelope,
                            &header.burn_class,
                            record.accepted_at(),
                            None,
                            None,
                        )
                        .map_err(|e| BrokerError::from_outcome(&e))?
                        {
                            next_deadline =
                                Some(next_deadline.map_or(at, |old: Timestamp| old.min(at)));
                        }
                        continue;
                    }
                };
                let lease = self.writable().await?;
                let tombstone = Signed::sign(
                    rtk_proto::Tombstone {
                        seq: item.seq,
                        signed_header: message.header.clone(),
                        burn_authorization: authorization,
                        time: now,
                    },
                    shared.keys.signing(),
                )?;
                let annotation = shared.signer().annotation(
                    self.space,
                    item.seq,
                    item.generation,
                    &record,
                    WakeLevel::None,
                )?;
                let event = rtk_proto::AuthorityEvent::Burn(tombstone.statement.notice()?);
                let history_key = crate::delivery_outcome::key(item.seq);
                let mut tx = self.begin(lease).await?;
                let (prior, history) = crate::delivery_outcome::for_burn(&mut tx, target).await?;
                drop(tx);
                shared
                    .journals
                    .commit_authority_data(
                        lease,
                        &event,
                        event.dedup_key()?,
                        crate::journal::AuthorityData {
                            delivery: Some(history),
                            burn_proof: Some(Box::new((tombstone, annotation))),
                            ..Default::default()
                        },
                        move |tx| {
                            Box::pin(async move {
                                if rtk_store::ApplyTxn::get_sequenced(
                                    tx,
                                    StateTable::Registers,
                                    history_key,
                                )
                                .await?
                                    != prior
                                {
                                    return Err(rtk_store::StoreError::Refused(
                                        Outcome::CasConflict,
                                    ));
                                }
                                Ok(())
                            })
                        },
                    )
                    .await?;
                self.burns.burn(item.seq);
            }
        }
        if full_scan {
            self.retention_next = next_deadline;
        }
        self.publish_notices().await
    }
}
