//! Broker deadline recovery, sequenced time/ceiling burns and retained trigger proofs (PRD §8.1, §8.3–§8.6).
use super::*;
use rtk_env::log::{Step, note};
use rtk_retention::{
    copy::RecipientCopy,
    policy::{BurnCause, BurnDecision, Envelope, TriggerFacts},
};

/// One broker-owned timer wakes dormant spaces at their earliest deadline (PRD §8.1).
pub(crate) async fn start<P, J>(shared: &Arc<Shared<P, J>>) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Recovery/read-only modes cannot append burn authority (PRD §19).
    if shared.journals.mode() != crate::ServingMode::Serving {
        return Ok(());
    }
    // Recover only the stored schedule. A space whose deadline is not due must not
    // acquire a lease, advance a fence or publish a new witnessed head (§8.1, §19).
    for scope in shared.journals.authority.scopes().await? {
        let Scope::Space(space) = scope else { continue };
        if shared.elsewhere(space) {
            continue;
        }
        match stored_deadline(shared, space).await {
            Ok(Some(at)) => {
                shared
                    .retention_deadlines
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(space, at);
            }
            Ok(None) => {}
            Err(error) => retry(shared, space, &error),
        }
        if shared.archive_for(space).is_some() {
            continue;
        }
        if let Err(error) = crate::partner_hook::recover(shared, space).await {
            note!(
                Warn,
                Step::Maintenance,
                "owners of webhooks at a partner deferred",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
        }
        if let Err(error) = crate::member_hook::recover(shared, space).await {
            note!(
                Warn,
                Step::Maintenance,
                "member transport recovery deferred",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
        }
        if let Err(error) = crate::ingest_hook::recover(shared, space).await {
            note!(
                Warn,
                Step::Maintenance,
                "ingest recovery deferred",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
        }
        if let Err(error) = crate::ping_hook::recover(shared, space).await {
            note!(
                Warn,
                Step::Maintenance,
                "ping recovery deferred",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
        }
    }
    let worker = shared.clone();
    shared.tracker.spawn(async move {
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
                            at.saturating_since(worker.now()).as_millis().min(60_000),
                        ))
                        .await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = worker.cancel.cancelled() => break,
                () = changed => continue,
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
                    Command::RetentionTick,
                    DurationMs::from_millis(worker.limits.retry_after_ms),
                ) {
                    retry(&worker, space, &error);
                }
            }
        }
    });
    Ok(())
}

/// Pre-schedule stores have no register: derive their deadline with reads only, until
/// a writable actor load persists it. All policy decisions remain in rtk-retention.
pub(super) async fn stored_deadline<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
) -> BrokerResult<Option<Timestamp>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(bytes) = shared
        .journals
        .primary
        .read_register(space, crate::retention_policy::deadline_key())
        .await?
    {
        return decode(&bytes);
    }
    let policy = shared
        .journals
        .primary
        .state(
            JournalKind::Authority,
            Scope::Space(space),
            crate::retention_policy::key(),
        )
        .await?
        .map(|bytes| decode::<(Generation, rtk_types::RetentionClass)>(&bytes))
        .transpose()?;
    let mut next = None;
    let mut from = Seq(1);
    loop {
        let page = shared
            .journals
            .primary
            .read_space_from(space, from, 128)
            .await?;
        if page.is_empty() {
            return Ok(next);
        }
        for item in page {
            from = Seq(item
                .seq
                .0
                .checked_add(1)
                .ok_or_else(|| BrokerError::refused(Outcome::Overloaded))?);
            let LogRecord::Message(message) = LogRecord::decode(&item.ciphertext)? else {
                continue;
            };
            if let Some(at) = rtk_retention::policy::next_deadline(
                &retention_envelope(&message.header.statement, policy, None),
                &message.header.statement.burn_class,
                message.accepted_at,
                None,
                None,
            )
            .map_err(|e| BrokerError::from_outcome(&e))?
            {
                next = Some(next.map_or(at, |old: Timestamp| old.min(at)));
            }
        }
    }
}

pub(super) fn retry<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId, error: &BrokerError)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let outcome = rtk_types::HasOutcome::outcome(error);
    note!(
        Warn,
        Step::Maintenance,
        "retention maintenance refused",
        space,
        outcome,
        development_detail = rtk_env::log::causes(error)
    );
    // A deposed sequencer leaves maintenance to its successor; transient load/store
    // failures retain a deadline instead of losing the only dormant-space wakeup.
    if outcome != Outcome::Fenced {
        let delay = {
            let mut retries = shared
                .retention_retry_delay
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let delay = retries.entry(space).or_insert(DurationMs::from_millis(500));
            *delay = delay.saturating_add(*delay).min(DurationMs::from_secs(60));
            *delay
        };
        shared
            .retention_deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(space, shared.now().saturating_add(delay));
        shared.retention_changed.notify_one();
    } else {
        shared
            .retention_retry_delay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&space);
    }
}

/// What holds `header`'s content: the space's `policy`, tightened by the header, and a legal hold that is
/// `pending`.
pub(crate) fn retention_envelope(
    header: &rtk_proto::PublicHeader,
    policy: Option<(Generation, rtk_types::RetentionClass)>,
    pending: Option<(Seq, DurationMs)>,
) -> Envelope {
    let mut envelope = match policy {
        Some((generation, retention)) => Envelope {
            retention: rtk_retention::policy::live_retention(retention, header.retention_class),
            generation,
        },
        None => Envelope {
            retention: header.retention_class,
            generation: header.policy_generation,
        },
    };
    // A role or listing publication leaves the ordered floor in force.
    if let Some((_, floor)) = pending {
        let hold = rtk_types::RetentionClass::new(floor, None)
            .expect("a floor without a ceiling is always valid");
        envelope.retention = rtk_retention::policy::live_retention(hold, envelope.retention);
    }
    envelope
}

/// What the event triggers of one message have come to.
#[derive(Default)]
struct Fired {
    /// The trigger that fired, and the authorization a tombstone of it carries.
    event: Option<(TriggerFacts, BurnAuthorization)>,
    /// The receipts that authorization follows from.
    acknowledgments: Option<Vec<Signed<rtk_proto::Receipt>>>,
    /// When a trigger will fire if nothing else happens: the end of a dispute window.
    due: Option<Timestamp>,
}
impl Fired {
    fn now(facts: TriggerFacts, authorization: BurnAuthorization) -> Self {
        Self {
            event: Some((facts, authorization)),
            acknowledgments: None,
            due: None,
        }
    }
    fn waits(due: Option<Timestamp>) -> Self {
        Self {
            event: None,
            acknowledgments: None,
            due,
        }
    }
}

impl<P, J> Actor<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    pub(super) fn retention_deadline(
        &self,
        header: &rtk_proto::PublicHeader,
        sequenced_at: Timestamp,
    ) -> BrokerResult<Option<Timestamp>> {
        let deadline = rtk_retention::policy::next_deadline(
            &retention_envelope(header, self.retention_policy, self.state.pending_floor),
            &header.burn_class,
            sequenced_at,
            None,
            None,
        )
        .map_err(|e| BrokerError::from_outcome(&e))?;
        Ok(match (self.retention_next, deadline) {
            (Some(old), Some(at)) => Some(old.min(at)),
            (old, at) => old.or(at),
        })
    }

    /// Whether an event trigger of `target` fired, with what authorizes its burn (§8.4, §8.6).
    async fn fired(
        &mut self,
        target: MessageRef,
        record: &LogRecord,
        generation: Generation,
        now: Timestamp,
    ) -> BrokerResult<Fired> {
        use rtk_types::BurnTrigger;
        let LogRecord::Message(message) = record else {
            return Ok(Fired::default());
        };
        let header = &message.header.statement;
        let triggers = header.burn_class.triggers.triggers();
        if let Some(closure) = self.closure
            && triggers.contains(&BurnTrigger::OnSpaceClose)
        {
            return Ok(Fired::now(
                TriggerFacts::sequenced(target, BurnTrigger::OnSpaceClose, closure.at, generation),
                BurnAuthorization::SpaceClose {
                    close_statement: *closure.statement.as_bytes(),
                },
            ));
        }
        let mut due = None;
        if crate::closure::burns_with_request(header)
            && let Some(bytes) = self
                .shared
                .journals
                .primary
                .read_register(
                    self.space,
                    crate::closure::request_key(header.subject_request()),
                )
                .await?
        {
            let timeline: rtk_retention::request::RequestTimeline = decode(&bytes)?;
            for trigger in [BurnTrigger::OnOperationalClose, BurnTrigger::OnDisputeClose] {
                if !triggers.contains(&trigger) {
                    continue;
                }
                if let Some(closure) = timeline
                    .closure(header.subject_request(), trigger, now)
                    .map_err(|e| BrokerError::from_outcome(&e))?
                {
                    let at = closure
                        .dispute_closed_at
                        .unwrap_or(closure.operational_closed_at);
                    return Ok(Fired::now(
                        TriggerFacts::sequenced(target, trigger, at, generation),
                        closure.authorization(),
                    ));
                }
                due = timeline
                    .closes_at(trigger)
                    .map_err(|e| BrokerError::from_outcome(&e))?;
            }
        }
        // The after-ack path sequences an acknowledgment notice before a
        // burn. An archive cannot publish that notice or accept new acks.
        if self.shared.archive_for(self.space).is_some() {
            return Ok(Fired::waits(due));
        }
        let recipients = crate::acknowledgment::recipients(record, target.seq, &self.roster);
        if !recipients.is_empty()
            && let Some(bytes) = self
                .shared
                .journals
                .primary
                .read_register(self.space, crate::acknowledgment::key(target.seq))
                .await?
        {
            let held: Acknowledgments = decode(&bytes)?;
            if recipients.iter().all(|device| held.contains_key(device)) {
                let acknowledgments: Vec<_> = held.into_values().collect();
                let digests = acknowledgments
                    .iter()
                    .map(rtk_retention::integrity::receipt_digest)
                    .collect::<Result<_, _>>()
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                // The evidence precedes the burn in the log. Its key makes a repetition harmless.
                // The log of a space that a restore closed takes none. The journal holds the receipts
                // with the burn, and members read them there.
                if self.state.gap.is_none() {
                    if self.unpublished != 0 {
                        self.publish_notices().await?;
                    }
                    self.sequence_notices(
                        vec![(
                            crate::acknowledgment::notice_key(target)?,
                            NoticeRecord {
                                legacy_encoding: false,
                                accepted_at: now,
                                epoch: self.state.epoch,
                                burn_proof: None,
                                notice: Notice::Acknowledged {
                                    target,
                                    acknowledgments: acknowledgments.clone(),
                                },
                            },
                            None,
                            None,
                        )],
                        None,
                    )
                    .await?;
                }
                // The replacement itself keeps its own lifetime (§6.13).
                if !triggers.contains(&BurnTrigger::AfterAck) {
                    return Ok(Fired::waits(due));
                }
                return Ok(Fired {
                    acknowledgments: Some(acknowledgments),
                    ..Fired::now(
                        TriggerFacts::sequenced(target, BurnTrigger::AfterAck, now, generation),
                        BurnAuthorization::AcknowledgmentBased {
                            acknowledgments: digests,
                        },
                    )
                });
            }
        }
        Ok(Fired::waits(due))
    }

    /// A stale scan must leave the new durable deadline alone. Force another
    /// pass on this actor too, even if its cached deadline was much later.
    pub(super) fn require_scan_version(
        &mut self,
        version: (Generation, Option<u64>),
    ) -> BrokerResult<()> {
        if self.state.retention_version() != version {
            self.retention_next = Some(Timestamp::UNIX_EPOCH);
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        Ok(())
    }

    /// Keep the observation once, under the same fence as the eventual deletion.
    async fn report_hidden(
        &mut self,
        lease: SequencerLease,
        version: (Generation, Option<u64>),
        target: MessageRef,
        sender: DeviceId,
        now: Timestamp,
        delete_at: Timestamp,
    ) -> BrokerResult<()> {
        let key = crate::delivery_outcome::key(target.seq);
        // A handoff can revisit this position for every reader. Only skip a
        // completed observation. On a miss, recheck under the writer fence.
        if let Some(bytes) = self
            .shared
            .journals
            .primary
            .read_register(self.space, key)
            .await?
        {
            let history: crate::delivery_outcome::DeliveryHistory = decode(&bytes)?;
            if history.target == target && (history.burned || history.claim.is_some()) {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Delivery,
                    "retention observation already recorded",
                    seq = target.seq
                );
                return Ok(());
            }
        }
        let mut tx = self.begin(lease).await?;
        self.sync(&mut tx).await?;
        self.require_scan_version(version)?;
        let mut history = tx
            .get(StateTable::Registers, key)
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_else(|| crate::delivery_outcome::DeliveryHistory::new(target));
        if history.burned || history.claim.is_some() || history.target != target {
            return Ok(());
        }
        let signing = self.shared.keys.signing();
        let claim = Receipt::new(
            ReceiptKind::Burned,
            ReceiptSubject::Message(target),
            Issuer::Broker(rtk_proto::BrokerId::from_key(&signing.verifying_key())),
            now,
        )?
        .with_hidden_until(delete_at)?;
        let signed = Signed::sign(claim, signing)?;
        history.claim = Some((sender, signed.clone()));
        tx.put(StateTable::Registers, key, encode(&history)?)
            .await?;
        crate::reports::keep(&mut tx, sender, &[signed.clone().into()]).await?;
        tx.commit().await?;
        rtk_env::log::note!(
            Change,
            rtk_env::log::Step::Delivery,
            "message withheld under the retention floor",
            from = false,
            to = true,
            seq = target.seq
        );
        if let Some(owner) = self.roster.members.get(&sender) {
            let frame = Frame::wrap(
                0,
                &Receipts {
                    receipts: vec![signed],
                },
            )?;
            self.shared.hub.send(
                (owner.principal, owner.certificate.statement.device),
                &frame,
            );
        }
        Ok(())
    }

    /// A handoff checks only its requested rows; maintenance visits the full retained log.
    /// Both paths use the same sequenced burn decision and journal commit (PRD §8.5).
    /// During delivery, return positions retained under a floor as headers only.
    pub(super) async fn expire_content(
        &mut self,
        targets: Option<BTreeSet<Seq>>,
    ) -> BrokerResult<BTreeSet<Seq>> {
        let mut hidden = BTreeSet::new();
        if !self.exists() {
            return Ok(hidden);
        }
        let shared = self.shared.clone();
        let full_scan = targets.is_none();
        if full_scan && self.retention_next.is_none_or(|at| at > self.now()) {
            return Ok(hidden);
        }
        self.settle_notices().await?;
        // Maintenance publishes independently of the scan result. A targeted
        // handoff still needs notice publication before it can release content.
        self.notices_pending |= full_scan;
        // A storage fence can be shared by two actors. Snapshot the inputs
        // together, but never keep a writer while walking the retained log.
        let lease = self.fence().await?;
        let mut tx = self.begin(lease).await?;
        let version = self.sync(&mut tx).await?.retention_version();
        self.closure = tx
            .get(StateTable::Registers, crate::closure::key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        drop(tx);
        let now = self.now();
        let mut next_deadline = None;

        let mut from = Seq(1);
        let mut requested = targets;
        // Individual burns revalidate their inputs at journal commit too.
        'scan: loop {
            let page = match requested.as_mut() {
                Some(requested) => {
                    let Some(seq) = requested.pop_first() else {
                        break;
                    };
                    // A cursor page usually covers one contiguous run. Group
                    // only its neighbours so sparse handoffs stay bounded.
                    let mut limit = 1;
                    for next in requested.iter().take(127) {
                        if next.0 - seq.0 != limit as u64 {
                            break;
                        }
                        limit += 1;
                    }
                    let mut page = shared
                        .journals
                        .primary
                        .read_space_from(self.space, seq, limit)
                        .await?;
                    // The ordered scan omits burns and can overshoot this run.
                    // Retire covered gaps too, even if every target burned.
                    let through = page.last().map(|row| row.seq);
                    page.retain(|item| item.seq == seq || requested.contains(&item.seq));
                    while requested
                        .first()
                        .is_some_and(|next| through.is_none_or(|end| *next <= end))
                    {
                        requested.pop_first();
                    }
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
                if shared
                    .archive_for(self.space)
                    .is_some_and(|a| item.seq > a.through)
                {
                    break 'scan;
                }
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
                let sender = message.sender_slot.unwrap_or(header.sender_device);
                let target = MessageRef {
                    space: self.space,
                    seq: item.seq,
                    header_digest: message.header.digest()?,
                };
                let envelope =
                    retention_envelope(header, self.retention_policy, self.state.pending_floor);
                let mut copy = RecipientCopy::new(
                    target,
                    self.roster
                        .members
                        .get(&sender)
                        .map_or(PrincipalId::from_bytes([0; 16]), |member| member.principal),
                    record.accepted_at(),
                );
                let fired = self
                    .fired(target, &record, envelope.generation, now)
                    .await?;
                // Sequencing acknowledgment notices may have refreshed the actor.
                self.require_scan_version(version)?;
                let facts = fired
                    .event
                    .as_ref()
                    .map_or_else(TriggerFacts::default, |(facts, _)| *facts);
                let class =
                    rtk_retention::policy::timed_class(&self.policy.tightenings, item.seq, header);
                let decision = copy
                    .evaluate(&envelope, &class, now, facts)
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let authorization = match (decision.burn, fired.event) {
                    (BurnDecision::Delete(BurnCause::Ceiling), _) => BurnAuthorization::Ceiling {
                        // A rights-only publication carries the same envelope forward.
                        // A newcomer can verify the generation it joined under.
                        policy_generation: self.policy.generation,
                    },
                    (
                        BurnDecision::Delete(BurnCause::Trigger(
                            rtk_types::BurnTrigger::AtTime { .. }
                            | rtk_types::BurnTrigger::AfterDuration { .. },
                        )),
                        _,
                    ) => BurnAuthorization::TimeBased {
                        sequenced_at: record.accepted_at(),
                        fired_at: now,
                    },
                    (BurnDecision::Delete(_), Some((_, authorization))) => authorization,
                    (decision, _) => {
                        // A trigger that fired inside the floor deletes at the floor (§8.3).
                        let pending = match decision {
                            BurnDecision::Hide { cause, delete_at } => {
                                if !full_scan {
                                    hidden.insert(item.seq);
                                }
                                if shared.journals.mode() == crate::ServingMode::Serving
                                    && self.undisputed(item.seq).is_ok()
                                {
                                    self.report_hidden(
                                        lease, version, target, sender, now, delete_at,
                                    )
                                    .await?;
                                }
                                Some(cause)
                            }
                            _ => None,
                        };
                        let at = rtk_retention::policy::next_deadline(
                            &envelope,
                            &class,
                            record.accepted_at(),
                            None,
                            pending,
                        )
                        .map_err(|e| BrokerError::from_outcome(&e))?;
                        next_deadline = [next_deadline, at, fired.due].into_iter().flatten().min();
                        continue;
                    }
                };
                // Another history may hold something else from the gap on, and a restored server whose
                // evidence is incomplete decides nothing at all (§19): hold it back, so that nobody
                // reads it after its end and everything else goes on.
                if self.undisputed(item.seq).is_err()
                    || shared.journals.mode() != crate::ServingMode::Serving
                {
                    hidden.insert(item.seq);
                    continue;
                }
                let lease = self.decidable().await?;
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
                let mut tx = self.begin(lease).await?;
                let (inputs, mut history) =
                    crate::delivery_outcome::for_burn(&mut tx, target, self.state).await?;
                let ceiling = if matches!(
                    tombstone.statement.burn_authorization,
                    BurnAuthorization::Ceiling { .. }
                ) {
                    let deadline = envelope
                        .ceiling_at(record.accepted_at())
                        .map_err(|e| BrokerError::from_outcome(&e))?
                        .ok_or_else(|| BrokerError::refused(Outcome::Malformed))?;
                    let audience = match tx
                        .get(
                            StateTable::Registers,
                            crate::delivery_outcome::audience_key(item.seq),
                        )
                        .await?
                    {
                        Some(bytes) => decode(&bytes)?,
                        // Older messages have only the current membership and join positions.
                        None => crate::acknowledgment::principals(
                            &self.roster,
                            &crate::acknowledgment::audience(&record, item.seq, &self.roster),
                            sender,
                        ),
                    };
                    Some((deadline, audience))
                } else {
                    None
                };
                history.wake_denied = record.wake_denied();
                history.sign_burn(sender, header, now, shared.keys.signing(), ceiling)?;
                drop(tx);
                let slot = self.burn_slot(now);
                let earlier = self.unplaced().await?;
                // Another authorization may have come first.
                let acknowledgments = fired.acknowledgments.filter(|_| {
                    matches!(
                        tombstone.statement.burn_authorization,
                        BurnAuthorization::AcknowledgmentBased { .. }
                    )
                });
                let outcome = shared
                    .journals
                    .commit_burn(
                        lease,
                        &event,
                        crate::journal::AuthorityData {
                            delivery: Some(history),
                            burn_proof: Some(Box::new((tombstone, annotation))),
                            notice: slot,
                            sequenced_at: slot.is_none().then_some(now),
                            earlier,
                            acknowledgments,
                            ..Default::default()
                        },
                        message.link,
                        move |tx| inputs.validate(tx),
                    )
                    .await?;
                if matches!(outcome, rtk_store::AppendOutcome::Committed(_)) {
                    self.unpublished += u64::from(slot.is_some());
                    // Taking the lease may have cleared it since the scan began.
                    self.notices_pending = true;
                }
                self.state.stamp(now);
                self.burns.burn(item.seq);
            }
        }
        if full_scan {
            let mut tx = self.begin(lease).await?;
            self.sync(&mut tx).await?;
            self.require_scan_version(version)?;
            let key = crate::retention_policy::deadline_key();
            let value = encode(&next_deadline)?;
            if tx.get(StateTable::Registers, key).await?.as_ref() != Some(&value) {
                tx.put(StateTable::Registers, key, value).await?;
                tx.commit().await?;
            }
            self.retention_next = next_deadline;
        }
        if !full_scan {
            self.publish_notices().await?;
            self.require_scan_version(version)?;
        } else {
            shared
                .retention_retry_delay
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.space);
        }
        Ok(hidden)
    }
}
