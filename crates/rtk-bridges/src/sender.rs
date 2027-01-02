//! The recipient-owned notify sender (PRD §17.6 "Notify", §25 E3 notify-egress, §7.10, §10.6).
//!
//! Activity the recipient's own endpoint holds becomes pending digest items; a due digest
//! becomes one fixed-schema notice that is submitted as an SDK request and delivered through
//! the `EffectRunner`, so the disclosure intent and attempt record are durable before the
//! first byte reaches the platform. A fault in one registration is returned to the caller,
//! which isolates it from every other registration.
use crate::digest::{Accumulation, Activity, Batch, Flight, Retry};
use crate::error::mapped;
use crate::notice::{Event, LocalAliases, Locator};
use crate::outbound::{BoundaryChecks, Delivery, PlatformTransport};
use crate::registration::{Mode, Registration};
use crate::{Error, Result};
use rtk_delivery::{NotifyAuthorization, OutboundKind};
use rtk_proto::{AuthorityEvent, RegistrationKind};
use rtk_sdk::{BrokerClient, EffectOutcome, EffectRunner, Endpoint};
use rtk_types::{
    Generation, Kind, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, Timestamp,
};
use rtk_webhooks::workers::Workers;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

const WAIT: Duration = Duration::from_secs(30);
/// Most activity rows one pass will absorb; the cursor resumes where it stopped.
const SCAN_LIMIT: usize = 256;
/// What one pass did for one registration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// Activity newly held for the next notice.
    pub observed: usize,
    /// A notice was delivered and its activity released.
    pub delivered: bool,
    /// Why a due notice was not delivered: the typed outcome, kept for status surfaces.
    pub deferred: Option<Outcome>,
}

/// Notify gates re-evaluated at every attempt (PRD §17.6 N1, §12.1): current authority,
/// space policy and the recipient's posture, the registration's authority-journal status and
/// the burn gate of the message the notice is about. Content-bearing kinds are never allowed
/// through this boundary.
pub struct NoticeBoundary {
    pub endpoint: Endpoint,
    pub client: Arc<BrokerClient>,
}
impl BoundaryChecks for NoticeBoundary {
    async fn check(
        &self,
        registration: &Registration,
        message: MessageRef,
        kind: OutboundKind,
    ) -> Result<()> {
        use crate::trace::Gate;
        Gate::Boundary { kind, notice: true }.check(&registration.store, self.endpoint.now())?;
        let config = registration.config();
        self.endpoint
            .require_fresh_authority_in(config.space)
            .await
            .map_err(mapped)?;
        self.endpoint
            .check_notify_registration(config.space, config.platform.name().into())
            .await
            .map_err(mapped)?;
        let status: rtk_broker::wire::NotifyStatus = self
            .client
            .request(
                &rtk_broker::wire::NotifyGet {
                    space: config.space,
                    registration: config.id,
                },
                WAIT,
            )
            .await
            .map_err(mapped)?;
        Gate::Notice {
            removed: status.removed,
        }
        .check(&registration.store, self.endpoint.now())?;
        self.endpoint
            .authorize_egress_destination(config.space, registration.destination()?.id)
            .await
            .map_err(mapped)?;
        let flight = registration.flight().await?;
        Gate::Flight {
            matches: flight.as_ref().is_some_and(|f| f.source == message),
        }
        .check(&registration.store, self.endpoint.now())?;
        let flight = flight.ok_or(Error(Outcome::TargetMismatch))?;
        self.endpoint
            .check_notice_sources(
                flight.ids(),
                registration.config().mode.summary_interval().is_some(),
            )
            .await
            .map_err(mapped)
    }
}

/// `carrier` is a space the sender's endpoint created, normally its note-to-self space. The
/// sender authors, claims and journals its notice requests there, so a recipient who did not
/// create the activity space still acts under its own authority and the broker's policy for
/// the carrier, and no other member's space carries a request it could not authorize.
pub struct Sender<T> {
    endpoint: Endpoint,
    client: Arc<BrokerClient>,
    carrier: SpaceId,
    transport: T,
    workers: Workers,
    clock: Arc<dyn rtk_env::Clock>,
}
impl<T: PlatformTransport> Sender<T> {
    pub fn new(
        endpoint: Endpoint,
        client: Arc<BrokerClient>,
        carrier: SpaceId,
        transport: T,
        workers: Workers,
        clock: Arc<dyn rtk_env::Clock>,
    ) -> Self {
        Self {
            endpoint,
            client,
            carrier,
            transport,
            workers,
            clock,
        }
    }

    /// Observe, and deliver if a notice is due. Errors are for this registration only.
    pub async fn pass(&self, registration: &Registration, aliases: &LocalAliases) -> Result<Pass> {
        let Mode::Notify { opt_ins, .. } = registration.config().mode else {
            return Err(Outcome::PolicyDenied.into());
        };
        let now = self.clock.now();
        self.sync_removal(registration).await?;
        // Liveness: a removed, revoked or expired registration observes and sends nothing.
        drop(registration.admit(now).await?);
        let mut report = Pass {
            observed: self.collect(registration, opt_ins, now).await?,
            ..Default::default()
        };
        let retry = registration.retry().await?;
        if now < retry.until {
            report.deferred = retry.last;
            return Ok(report);
        }
        match registration.flight().await? {
            Some(flight) => {
                self.resume(registration, flight, now, report, aliases)
                    .await
            }
            None => self.flush(registration, aliases, now, report).await,
        }
    }

    /// The authority journal is the source of truth for removal (PRD §19). A removal seen
    /// there is applied locally before any queued work can proceed.
    async fn sync_removal(&self, registration: &Registration) -> Result<()> {
        let config = registration.config();
        let status: rtk_broker::wire::NotifyStatus = self
            .client
            .request(
                &rtk_broker::wire::NotifyGet {
                    space: config.space,
                    registration: config.id,
                },
                WAIT,
            )
            .await
            .map_err(mapped)?;
        if status.removed {
            registration
                .apply_authority(&AuthorityEvent::RegistrationRemoved {
                    space: config.space,
                    registration: config.id,
                    kind: RegistrationKind::Notify,
                })
                .await?;
        }
        Ok(())
    }

    fn event_for(
        kind: &Kind,
        mentioned: bool,
        replied: bool,
        opt_ins: crate::notice::OptIns,
    ) -> Option<Event> {
        match kind {
            Kind::Text
            | Kind::External
            | Kind::Result
            | Kind::Progress
            | Kind::Notice
            | Kind::DefectReport => Some(if mentioned && opt_ins.mention {
                Event::Mention
            } else if replied && opt_ins.reply {
                Event::Reply
            } else {
                Event::NewMessage
            }),
            Kind::Secret => Some(Event::Secret),
            Kind::Request => Some(Event::Request),
            Kind::ApprovalRequest => Some(Event::DecisionPending),
            _ => None,
        }
    }

    async fn authorization(
        &self,
        registration: &Registration,
        messages: &BTreeSet<MessageRef>,
        event: Event,
        opt_ins: crate::notice::OptIns,
    ) -> NotifyAuthorization {
        let config = registration.config();
        NotifyAuthorization {
            registration: Ok(()),
            space_policy: self
                .endpoint
                .check_notify_registration(config.space, config.platform.name().into())
                .await
                .map_err(|e| rtk_types::HasOutcome::outcome(&e)),
            event_opted_in: opt_ins.allows(event),
            burn: self
                .endpoint
                .check_notice_sources(
                    messages,
                    registration.config().mode.summary_interval().is_some(),
                )
                .await
                .map_err(|e| rtk_types::HasOutcome::outcome(&e)),
        }
    }

    /// Absorb activity after the cursor. The cursor advances only past rows handled, so an
    /// overloaded digest or a transient fault is retried rather than skipped.
    async fn collect(
        &self,
        registration: &Registration,
        opt_ins: crate::notice::OptIns,
        now: Timestamp,
    ) -> Result<usize> {
        let config = registration.config();
        let me = config.registrant;
        let space = config.space;
        let cursor = registration.cursor().await?;
        let rows = self
            .endpoint
            .deliverable_after(space, cursor, SCAN_LIMIT)
            .await
            .map_err(mapped)?;
        let mut observed = 0;
        let mut high = cursor;
        for row in rows {
            let message = row.message;
            let candidate = if row.commit {
                (row.joined > 0).then_some((Event::NewMember, None, false))
            } else if row.author == me
                || (row.kind == Kind::Request
                    && !row.view_limited
                    && config.mode.summary_interval().is_some())
            {
                // Periodic summaries count open work at the interval boundary.
                None
            } else if row.kind == Kind::Control {
                self.asks_for_decision(space, message, me)
                    .await?
                    .then_some((Event::DecisionPending, Some(row.author), false))
            } else {
                let (mentioned, replied) =
                    match self.endpoint.inbox_entry(message).await.map_err(mapped)? {
                        Some(entry) => (entry.mentioned, entry.replied_to),
                        None => (false, false),
                    };
                Self::event_for(&row.kind, mentioned, replied, opt_ins).map(|event| {
                    if row.view_limited {
                        (Event::NewMessage, None, true)
                    } else {
                        (event, Some(row.author), false)
                    }
                })
            };
            if let Some((event, sender, limited)) = candidate {
                match self
                    .absorb(
                        registration,
                        message,
                        event,
                        sender,
                        limited,
                        opt_ins,
                        now,
                        row.joined.max(1),
                    )
                    .await?
                {
                    // Save the handled prefix and let pass resume or flush the existing batch.
                    Accumulation::Full => break,
                    Accumulation::Added => observed += 1,
                    Accumulation::Unchanged => {}
                }
            }
            high = high.max(message.seq);
        }
        if high > cursor {
            registration.set_cursor(high).await?;
        }
        Ok(observed)
    }

    /// Whether in this control a bridge attached to the space proposes a typed operation for this
    /// principal to confirm (PRD §17.6): a decision that waits, like an approval someone asked for.
    async fn asks_for_decision(
        &self,
        space: SpaceId,
        message: MessageRef,
        me: PrincipalId,
    ) -> Result<bool> {
        let before = rtk_types::Seq(message.seq.0.saturating_sub(1));
        let said = crate::dialogue::read(&self.endpoint, space, before, 1).await?;
        let Some((record, Some(dialogue))) = said.into_iter().next() else {
            return Ok(false);
        };
        if record.message != message || dialogue.operation_for(me).is_none() {
            return Ok(false);
        }
        Ok(
            crate::principal::attachments(&self.endpoint, &self.client, space)
                .await?
                .into_iter()
                .any(|attachment| {
                    attachment.bridge == record.sender
                        && attachment.registration == dialogue.registration()
                }),
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn absorb(
        &self,
        registration: &Registration,
        message: MessageRef,
        event: Event,
        sender: Option<PrincipalId>,
        view_limited: bool,
        opt_ins: crate::notice::OptIns,
        now: Timestamp,
        count: u64,
    ) -> Result<Accumulation> {
        let Some(locator) = self.locator_for(registration, message, event).await? else {
            // Burned or hidden before it could be reported: nothing is sent about it.
            return Ok(Accumulation::Unchanged);
        };
        let authorization = self
            .authorization(registration, &BTreeSet::from([message]), event, opt_ins)
            .await;
        let activity = Activity {
            message,
            event,
            locator,
            sender,
            per_principal_burn: view_limited,
        };
        match registration
            .try_accumulate(activity, &authorization, now, count)
            .await
        {
            // Space policy forbids notify, the event is not opted in, or the recipient's
            // digest choice excludes it: no notice, not a fault.
            Err(Error(
                Outcome::PolicyDenied
                | Outcome::DeclinedByRecipientPolicy
                | Outcome::TargetBurned
                | Outcome::BurnedBeforeDelivery
                | Outcome::NotVisible,
            )) => Ok(Accumulation::Unchanged),
            result => result,
        }
    }

    async fn locator_for(
        &self,
        registration: &Registration,
        message: MessageRef,
        event: Event,
    ) -> Result<Option<Locator>> {
        let text = if event == Event::NewMember {
            self.endpoint
                .create_space_locator(registration.config().space)
                .await
        } else {
            self.endpoint.create_locator(message).await
        };
        match text.map_err(mapped) {
            Ok(text) => Locator::parse(text).map(Some).map_err(mapped),
            Err(Error(Outcome::NotVisible)) => {
                // A burn ahead of the log can hide the locator temporarily. The
                // outbound gate distinguishes that case from a final refusal.
                if self
                    .endpoint
                    .eligible_notice_sources(
                        vec![message],
                        registration.config().mode.summary_interval().is_some(),
                    )
                    .await
                    .map_err(mapped)?
                    .contains(&message)
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                Ok(None)
            }
            Err(Error(Outcome::TargetBurned | Outcome::BurnedBeforeDelivery)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn request_summary(
        &self,
        registration: &Registration,
        aliases: &LocalAliases,
        now: Timestamp,
    ) -> Result<Option<Batch>> {
        let Some(started) = registration.requests_due(now).await? else {
            return Ok(None);
        };
        let config = registration.config();
        let Mode::Notify { opt_ins, .. } = config.mode else {
            return Err(Outcome::PolicyDenied.into());
        };
        let ids = self
            .endpoint
            .open_notice_requests(config.space)
            .await
            .map_err(mapped)?;
        let Some(&source) = ids.last() else {
            registration.close_request_interval(now).await?;
            return Ok(None);
        };
        let locator = self
            .locator_for(registration, source, Event::Request)
            .await?
            .ok_or(Error(Outcome::NotVisible))?;
        let notice = crate::notice::Notice::build(
            aliases,
            config.space,
            Event::Request,
            ids.len() as u64,
            locator,
            None,
            opt_ins,
        )
        .map_err(mapped)?;
        Ok(Some(Batch {
            notice,
            source,
            ids,
            started,
            open_requests: true,
        }))
    }

    async fn flush(
        &self,
        registration: &Registration,
        aliases: &LocalAliases,
        now: Timestamp,
        mut report: Pass,
    ) -> Result<Pass> {
        let batch = if let Some(requests) = self.request_summary(registration, aliases, now).await?
        {
            requests
        } else {
            let eligible = self
                .endpoint
                .eligible_notice_sources(
                    registration.pending().await?,
                    registration.config().mode.summary_interval().is_some(),
                )
                .await
                .map_err(mapped)?;
            let Some(batch) = registration.digest(aliases, &eligible, now).await? else {
                return Ok(report);
            };
            batch
        };
        if now.saturating_since(batch.started) >= rtk_types::defaults::RETRY_HORIZON {
            // Only a proven unsent batch reaches flush. Never retire an uncertain flight here.
            registration.acknowledge_digest(batch, now).await?;
            registration
                .set_retry(Retry {
                    last: Some(Outcome::TimedOut),
                    ..Retry::default()
                })
                .await?;
            report.deferred = Some(Outcome::TimedOut);
            return Ok(report);
        }
        let request = fresh_request();
        registration.begin_flight(&batch, request, now).await?;
        let outcome = self
            .submit_and_run(registration, &batch, request, now)
            .await;
        self.settle(registration, outcome, now, &mut report).await?;
        Ok(report)
    }

    async fn authorize_batch(
        &self,
        registration: &Registration,
        batch: &Batch,
    ) -> NotifyAuthorization {
        let Mode::Notify { opt_ins, .. } = registration.config().mode else {
            unreachable!("checked by pass")
        };
        self.authorization(registration, batch.ids(), batch.notice.event(), opt_ins)
            .await
    }

    async fn submit_and_run(
        &self,
        registration: &Registration,
        batch: &Batch,
        request: RequestId,
        now: Timestamp,
    ) -> Result<EffectOutcome> {
        let config = registration.config();
        let authorization = self.authorize_batch(registration, batch).await;
        let delivery = Delivery::notice(
            registration,
            batch.notice.clone(),
            batch.source,
            &authorization,
            batch.started,
        )?
        .carried_in(self.carrier);
        delivery
            .submit(
                &self.endpoint,
                &self.client,
                self.carrier,
                config.registrant,
                config.platform,
                request,
                now,
            )
            .await?;
        let runner = EffectRunner::new(self.endpoint.clone());
        self.run(registration, &runner, &delivery, request).await
    }

    async fn run(
        &self,
        registration: &Registration,
        runner: &EffectRunner,
        delivery: &Delivery,
        request: RequestId,
    ) -> Result<EffectOutcome> {
        let boundary = NoticeBoundary {
            endpoint: self.endpoint.clone(),
            client: self.client.clone(),
        };
        delivery
            .run(
                registration,
                runner,
                &self.client,
                request,
                &self.transport,
                &boundary,
                &self.workers,
                self.clock.clone(),
            )
            .await
    }

    /// Reopen the one notice in flight (a crash, a restart, or an ambiguous earlier pass). The
    /// SDK's attempt log says where it stopped; nothing already sent is sent again.
    async fn resume(
        &self,
        registration: &Registration,
        flight: Flight,
        now: Timestamp,
        mut report: Pass,
        aliases: &LocalAliases,
    ) -> Result<Pass> {
        let runner = EffectRunner::new(self.endpoint.clone());
        let settled = Delivery::settled(
            registration,
            &runner,
            &self.client,
            self.carrier,
            flight.request,
            flight.source,
            crate::outbound::Part::Copy,
        )
        .await;
        if matches!(settled, Err(Error(Outcome::DurablyQueued))) {
            report.deferred = Some(Outcome::DurablyQueued);
            return Ok(report);
        }
        if let Some(standing) = settled? {
            if standing == rtk_sdk::EffectStanding::NotDone {
                registration.finish_flight(false, now).await?;
                return self.flush(registration, aliases, now, report).await;
            }
            if standing == rtk_sdk::EffectStanding::Done {
                self.delivered(registration, now, &mut report).await?;
            } else {
                self.back_off(registration, Outcome::Failed, now, &mut report)
                    .await?;
                registration.finish_flight(false, now).await?;
            }
            return Ok(report);
        }
        let outcome =
            match Delivery::restore_in(registration, &runner, self.carrier, flight.request).await {
                Ok(delivery) => {
                    let first = self
                        .run(registration, &runner, &delivery, flight.request)
                        .await;
                    if matches!(&first, Err(Error(Outcome::Fenced))) {
                        // Submitted and accepted, but the claim never landed.
                        runner
                            .claim(&self.client, self.carrier, flight.request, Generation(1))
                            .await
                            .map_err(mapped)?;
                        self.run(registration, &runner, &delivery, flight.request)
                            .await
                    } else {
                        first
                    }
                }
                Err(error) => Err(error),
            };
        self.settle(registration, outcome, now, &mut report).await?;
        Ok(report)
    }

    async fn delivered(
        &self,
        registration: &Registration,
        now: Timestamp,
        report: &mut Pass,
    ) -> Result<()> {
        registration.finish_flight(true, now).await?;
        registration.set_retry(Retry::default()).await?;
        report.delivered = true;
        Ok(())
    }

    async fn settle(
        &self,
        registration: &Registration,
        outcome: Result<EffectOutcome>,
        now: Timestamp,
        report: &mut Pass,
    ) -> Result<()> {
        match outcome {
            Ok(
                EffectOutcome::Done { .. }
                | EffectOutcome::DoneWithoutAnswer { .. }
                | EffectOutcome::Recovered { .. },
            ) => {
                self.delivered(registration, now, report).await?;
            }
            Ok(EffectOutcome::FailedDefinite { response, .. }) => {
                // Our own gates and the custody layer refuse with the typed outcome's
                // exact string; any other body is a platform rejection.
                let outcome = std::str::from_utf8(&response.body)
                    .ok()
                    .and_then(|body| body.parse::<Outcome>().ok())
                    .unwrap_or(Outcome::Failed);
                self.back_off(registration, outcome, now, report).await?;
                registration.finish_flight(false, now).await?;
            }
            Ok(EffectOutcome::Abandoned) => {
                // A reconciler resolved it as not done and gave up: release the flight and
                // let the activity form a new notice later.
                registration.finish_flight(false, now).await?;
            }
            Ok(EffectOutcome::OutcomeUnknown { reason }) => {
                // Never retried silently: the flight stays until the reconciler resolves it.
                report.deferred = Some(Outcome::OutcomeUnknown { reason });
            }
            Err(error) => {
                // The request may already hold an attempt record, or even have reached the
                // platform: the flight stays, and the next due pass resumes this very request
                // from its attempt log instead of building a second notice. Backoff keeps one
                // persistent fault from spinning.
                self.back_off(registration, error.0, now, report).await?;
            }
        }
        Ok(())
    }

    async fn back_off(
        &self,
        registration: &Registration,
        outcome: Outcome,
        now: Timestamp,
        report: &mut Pass,
    ) -> Result<()> {
        let previous = registration.retry().await?;
        let failures = previous.failures.saturating_add(1);
        let started = registration
            .flight()
            .await?
            .ok_or(Error(Outcome::NotFound))?
            .started;
        let policy = rtk_delivery::RetryPolicy::webhook(u32::MAX, u32::MAX).map_err(mapped)?;
        let until =
            match rtk_delivery::retry_after(policy, failures, now, started, &mut rtk_crypto::OsRng)
                .map_err(mapped)?
            {
                rtk_delivery::RetryDecision::RetryAt(due) => due,
                _ => started.saturating_add(policy.horizon),
            };
        registration
            .set_retry(Retry {
                failures,
                until,
                last: Some(outcome.clone()),
            })
            .await?;
        report.deferred = Some(outcome);
        Ok(())
    }
}

fn fresh_request() -> RequestId {
    let mut bytes = [0u8; 16];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut bytes);
    RequestId::from_bytes(bytes)
}
