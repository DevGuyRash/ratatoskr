//! Thin async driver of rtk-delivery's outbound machine. No effect transition is duplicated
//! here. The assembler owns independent journal commit/apply, sealed details, and the outbox.
//! If an attempt future is cancelled, recover from its journal record before another send;
//! cancellation never makes a journaled attempt retryable by itself.
use crate::{
    Error, Result,
    event::{EventId, FrozenEvent, PayloadKind},
    registration::{Kind, Registration, Stance},
    rotation::SigningKeys,
    signing::{MacAdapter, SignedWebhookHeaders},
    workers::Workers,
};
use rtk_crypto::{ComputePool, EffectKey, Rng, SigningKey};
use rtk_delivery::{
    AuthorizationDecision, EffectChecks, EffectClassification, EffectDeclaration,
    EgressAuthorization, JournalResult, OutboundKind, OutboundMachine, OutboundState,
    SignerBinding, authorize_egress, classify_operation,
};
use rtk_env::Clock;
use rtk_net::{HttpRequest, Limits, Network, SendProgress};
use rtk_proto::{
    ArgsCommitment, AttemptEvent, AttemptRecord, DisclosureIntent, EvidenceEvent, Signed,
};
use rtk_types::{
    AttemptId, DeviceId, E3Stance, EffectClass, Generation, Outcome, RegistrationId, RequestId,
    Seq, Timestamp,
};
use std::{
    collections::BTreeSet,
    future::{Future, poll_fn},
    sync::Arc,
    task::Poll,
};
use zeroize::Zeroizing;

pub const EGRESS_OP: &str = "webhook.egress";
/// Fresh, authenticated facts from the endpoint's policy/retention/fence projection.
pub struct Authorization {
    /// The authenticated policy projection evaluated `registration.config().selector` against
    /// this message, under the standing approval. Re-evaluate on every send/redrive.
    pub selector_matches: bool,
    pub egress: EgressAuthorization,
    pub checks: EffectChecks,
    pub approvals: BTreeSet<rtk_proto::ApprovalDigest>,
    pub host_operated_sink: bool,
}
/// Stable non-secret observation to seal as outcome details. A 2xx acknowledges receipt only.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Observation {
    pub status: Option<u16>,
    pub first_byte_written: bool,
    pub refusal: Option<Outcome>,
}
/// Real substitution boundary: the broker and endpoint have different stores and policy
/// projections. Implement `journal` using rtk-store's single commit/apply protocol; return
/// DurableApplied only after both the independent append and primary apply. `payload` must be
/// saved byte-for-byte in the private endpoint outbox before acknowledging the first attempt.
/// Its digest and sink metadata belong in that private journal/ledger, never clear at broker.
pub trait Host: Send + Sync {
    fn current(
        &self,
        registration: &Registration,
        event: &FrozenEvent,
        now: Timestamp,
    ) -> impl Future<Output = Result<Authorization>> + Send;
    fn journal(
        &self,
        event: &EvidenceEvent,
        job: Option<&DeliveryJob>,
        internal_exception: Option<&str>,
    ) -> impl Future<Output = JournalResult> + Send;
    fn seal_details(
        &self,
        event: &FrozenEvent,
        observation: &Observation,
    ) -> impl Future<Output = Result<Seq>> + Send;
    /// Persist scheduler metadata (state, original queued time, due time, failures, DLQ time),
    /// atomically publish supplied sealed controls/receipts, deduplicated by event ID and kind.
    fn save(
        &self,
        job: &DeliveryJob,
        receipt: Option<rtk_proto::ReceiptKind>,
        control: Option<rtk_proto::ControlPayload>,
    ) -> impl Future<Output = Result<()>> + Send;
}
/// Device signing material for journal records; distinct from the per-registration webhook key.
pub struct Executor {
    pub device: DeviceId,
    pub signer: Arc<SigningKey>,
    pub effect_key: Arc<EffectKey>,
}
impl Executor {
    fn binding(&self) -> SignerBinding {
        SignerBinding {
            device: self.device,
            key: self.signer.verifying_key(),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingOutcome {
    observation: Observation,
    withheld: bool,
    at: Timestamp,
    checks: EffectChecks,
    record: Option<rtk_proto::OutcomeRecord>,
}

pub struct DeliveryJob {
    registration: RegistrationId,
    generation: Generation,
    request: RequestId,
    signing_generation: Generation,
    event: FrozenEvent,
    machine: OutboundMachine,
    queued: Timestamp,
    pending_outcome: Option<PendingOutcome>,
    http_acknowledged: bool,
    skipped: Option<Outcome>,
}
impl DeliveryJob {
    pub fn new(
        registration: &Registration,
        event: FrozenEvent,
        request: RequestId,
        signing_generation: Generation,
        now: Timestamp,
    ) -> Result<Self> {
        let config = registration.config();
        let settings = registration.operational_defaults();
        let (limit, parameter) = match event.kind() {
            PayloadKind::Ping => (settings.ping_max_size, rtk_types::Param::PingMaxSize),
            PayloadKind::Egress => (
                settings.egress_event_max_size,
                rtk_types::Param::EgressEventMaxSize,
            ),
        };
        if event.bytes().len() as u64 > limit {
            return Err(Error::bound(parameter).with_skip(event.id().clone(), event.message()));
        }
        let (kind, effect) = match (config.kind, event.kind()) {
            (Kind::Egress, PayloadKind::Egress) => {
                let message = event
                    .message()
                    .ok_or_else(|| Error::malformed("egress message reference"))?;
                if event.id() != &EventId::egress(config.id, message, config.sink_generation)?
                    || message.space != config.space
                {
                    return Err(Error::policy("event registration binding"));
                }
                (
                    OutboundKind::EgressWebhook,
                    rtk_delivery::outbound_event_id(
                        config.id,
                        message,
                        request,
                        config.sink_generation,
                    )?,
                )
            }
            (Kind::Ping, PayloadKind::Ping) => {
                let step = rtk_codec::to_vec(&(config.id, event.id(), config.sink_generation))
                    .map_err(|_| Error::malformed("ping effect identity"))?;
                (
                    OutboundKind::Ping,
                    rtk_crypto::effect_id(&config.space, &request, &step),
                )
            }
            _ => return Err(Error::policy("webhook mechanism mismatch")),
        };
        let machine =
            OutboundMachine::new(kind, effect, request, classification(registration)?, now)?;
        Ok(Self {
            registration: config.id,
            generation: config.sink_generation,
            request,
            signing_generation,
            event,
            machine,
            queued: now,
            pending_outcome: None,
            http_acknowledged: false,
            skipped: None,
        })
    }
    /// Persist atomically in the private authenticated endpoint outbox; contains plaintext.
    pub fn snapshot(&self) -> Result<Zeroizing<Vec<u8>>> {
        let event = self.event.snapshot()?;
        let machine = self.machine.snapshot()?;
        rtk_codec::to_vec(&(
            self.registration,
            self.generation,
            self.request,
            self.signing_generation,
            event.as_slice(),
            machine,
            self.queued,
            &self.pending_outcome,
            self.http_acknowledged,
            &self.skipped,
        ))
        .map(Zeroizing::new)
        .map_err(|_| Error::malformed("job snapshot"))
    }
    /// Restore a trusted outbox checkpoint and the payload digest from authenticated storage.
    /// Replay newer independent journal records before use. A Calling job without a saved
    /// observation requires `recover`; it cannot resend through `attempt`. If no outcome was
    /// journaled but an observation was saved, resume that observation through `attempt`.
    /// A nonzero epoch requires `restore_with_epochs` and its independent reconciliation chain.
    pub fn restore(registration: &Registration, snapshot: &[u8], digest: [u8; 32]) -> Result<Self> {
        Self::restore_with_epochs(registration, snapshot, digest, &[])
    }
    /// Restore a checkpoint only after replaying the signed, authorized confirmed-not-done
    /// records through its epoch. Obtain the records from the independent journal, with signer
    /// bindings and reconciler decisions from the authority projection. Newer journaled
    /// outcomes use `recover`; newer reconciliations use `Dispatcher::reconcile` (deduplicated).
    #[expect(
        clippy::type_complexity,
        reason = "matches the fixed local snapshot tuple"
    )]
    pub fn restore_with_epochs(
        registration: &Registration,
        snapshot: &[u8],
        digest: [u8; 32],
        epochs: &[rtk_delivery::EpochResolution],
    ) -> Result<Self> {
        let max_event = usize::try_from(
            registration
                .operational_defaults()
                .egress_event_max_size
                .max(registration.operational_defaults().ping_max_size),
        )
        .map_err(|_| Error::bound(rtk_types::Param::EgressEventMaxSize))?;
        let (
            id,
            generation,
            request,
            signing_generation,
            bytes,
            machine,
            queued,
            pending_outcome,
            http_acknowledged,
            skipped,
        ): (
            RegistrationId,
            Generation,
            RequestId,
            Generation,
            Vec<u8>,
            Vec<u8>,
            Timestamp,
            Option<PendingOutcome>,
            bool,
            Option<Outcome>,
        ) = rtk_codec::from_slice_with_limits(
            snapshot,
            rtk_codec::Limits {
                // The outer legacy tuple encodes the private event as a sequence of u8
                // varints, so a byte can occupy two bytes. Keep old outboxes readable.
                max_size: max_event.saturating_mul(2).saturating_add(6 * 1024 * 1024),
                max_depth: 64,
                max_seq_len: max_event.saturating_add(16 * 1024).max(2 * 1024 * 1024),
            },
        )
        .map_err(|_| Error::malformed("job snapshot"))?;
        let bytes = Zeroizing::new(bytes);
        let event = FrozenEvent::restore_with_defaults(
            &bytes,
            digest,
            registration.operational_defaults(),
        )?;
        let mut job = Self::new(registration, event, request, signing_generation, queued)?;
        let machine = OutboundMachine::restore_with_epochs(&machine, epochs)?;
        if id != job.registration
            || generation != job.generation
            || machine.event_id() != job.machine.event_id()
            || machine.effect().classification() != job.machine.effect().classification()
        {
            return Err(Error::new(Outcome::HeaderMismatch, "job snapshot binding"));
        }
        job.machine = machine;
        job.pending_outcome = pending_outcome;
        job.http_acknowledged = http_acknowledged;
        job.skipped = skipped;
        Ok(job)
    }
    pub fn event(&self) -> &FrozenEvent {
        &self.event
    }
    pub fn machine(&self) -> &OutboundMachine {
        &self.machine
    }
    pub fn queued_at(&self) -> Timestamp {
        self.queued
    }
    pub fn registration(&self) -> RegistrationId {
        self.registration
    }
    pub fn signing_generation(&self) -> Generation {
        self.signing_generation
    }
    pub fn request(&self) -> RequestId {
        self.request
    }
    pub fn target(&self) -> (RegistrationId, Generation) {
        (self.registration, self.generation)
    }
    /// This tuple is what `args_commitment` binds, not a re-rendering of current policy.
    pub fn arguments(&self) -> (&EventId, [u8; 32]) {
        (self.event.id(), self.event.digest())
    }
    pub fn expire(&mut self, now: Timestamp) -> bool {
        self.machine.expire(now)
    }
    /// Restoration consumes authenticated journal evidence; never retry an incomplete append.
    /// Obtain `observation` from the authenticated sealed message at the outcome's details_seq.
    /// Without it a failed-definite outcome cannot prove a retryable pre-call failure.
    /// Successful recovery supersedes any saved observation, even without a journaled outcome.
    #[allow(clippy::too_many_arguments)]
    pub fn recover(
        &mut self,
        attempt: Signed<AttemptRecord>,
        outcome: Option<rtk_delivery::RecoveredOutcome>,
        binding: &SignerBinding,
        complete: bool,
        key: &EffectKey,
        observation: Option<&Observation>,
    ) -> Result<rtk_delivery::RecoveryAction> {
        let args = (self.event.id().clone(), self.event.digest());
        let target = self.target();
        let action = self.machine.recover_with_pre_call_failure(
            attempt,
            outcome,
            binding,
            EGRESS_OP,
            &args,
            &target,
            complete,
            key,
            observation.is_some_and(|o| !o.first_byte_written && o.status.is_none()),
        )?;
        self.pending_outcome = None;
        Ok(action)
    }
}
fn classification(registration: &Registration) -> Result<EffectClassification> {
    let config = registration.config();
    let (retry_horizon, redrive_horizon) =
        crate::registration::retention_horizons(registration.operational_defaults());
    let (class, stance, retention, lookup) = match &config.stance {
        _ if config.kind == Kind::Ping => (
            EffectClass::E3,
            E3Stance::AtLeastOnce,
            rtk_types::DurationMs::ZERO,
            false,
        ),
        Stance::AtMostOnce => (
            EffectClass::E3,
            E3Stance::AtMostOnce,
            rtk_types::DurationMs::ZERO,
            false,
        ),
        Stance::DuplicateTolerant => (
            EffectClass::E3,
            E3Stance::AtLeastOnce,
            rtk_types::DurationMs::ZERO,
            false,
        ),
        Stance::E2 {
            idempotency_window, ..
        } => (
            EffectClass::E2,
            E3Stance::AtMostOnce,
            *idempotency_window,
            true,
        ),
    };
    Ok(classify_operation(Some(EffectDeclaration {
        class: Some(class),
        stance,
        duplicate_tolerant: stance == E3Stance::AtLeastOnce,
        internal_transaction_dedup_fence: false,
        synchronous_durability: false,
        durable_external_keys: lookup,
        external_lookup: lookup,
        external_retention: retention,
        retry_horizon,
        redrive_horizon,
        clock_skew: registration.operational_defaults().signature_freshness,
    }))?)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dispatch {
    Waiting(Option<Timestamp>),
    Deferred(Outcome),
    Rejected(Outcome),
    DeadLettered,
    Finished(OutboundState),
}
pub struct Dispatcher {
    pub network: Network,
    pub workers: Workers,
    pub clock: Arc<dyn Clock>,
    pub compute: Arc<ComputePool>,
    pub trace: Arc<dyn rtk_env::TraceSink>,
}
impl Dispatcher {
    /// Trace input is the RCE tuple of `EgressAuthorization` fields in declaration order;
    /// decision is `(authorized | deferred | rejected, Option<Outcome>)`. Neither includes
    /// payloads, URLs, credentials or effect keys. The harness can replay `authorize_egress`.
    fn authorize(
        &self,
        auth: &EgressAuthorization,
        now: Timestamp,
    ) -> Result<AuthorizationDecision> {
        let input = rtk_codec::to_vec(&(
            &auth.registration,
            &auth.approval,
            auth.per_principal_burn,
            &auth.author_consent,
            &auth.authority,
            &auth.budget,
            &auth.burn,
            &auth.network,
        ))
        .map_err(|_| Error::malformed("authorization trace"))?;
        let decision = authorize_egress(auth);
        let encoded = match &decision {
            AuthorizationDecision::Authorized => ("authorized", None),
            AuthorizationDecision::Deferred(outcome) => ("deferred", Some(outcome)),
            AuthorizationDecision::Rejected(outcome) => ("rejected", Some(outcome)),
        };
        self.trace.record(rtk_env::TraceRecord::new(
            "webhook.egress.authorize",
            input,
            rtk_codec::to_vec(&encoded).map_err(|_| Error::malformed("authorization trace"))?,
            now,
        ));
        Ok(decision)
    }
    /// Performs one due attempt. Callers schedule `next_attempt_at` from their durable outbox;
    /// a failed sink holds only this pool's reservation and never the sequencer actor.
    #[allow(clippy::too_many_arguments)]
    pub async fn attempt(
        &self,
        job: &mut DeliveryJob,
        registration: &Registration,
        keys: &SigningKeys,
        executor: &Executor,
        host: &impl Host,
        mac: &impl MacAdapter,
        rng: &mut (impl Rng + ?Sized),
    ) -> Result<Dispatch> {
        let now = self.clock.now();
        self.bind(job, registration)?;
        if let Some(reason) = job.skipped.clone() {
            self.save_job(job, host).await?;
            return Ok(Dispatch::Rejected(reason));
        }
        if job.pending_outcome.is_some() {
            return self
                .finish_outcome(job, registration, executor, host, rng)
                .await;
        }
        if matches!(
            job.machine.state(),
            OutboundState::Acknowledged | OutboundState::DeadLettered
        ) {
            self.save_job(job, host).await?;
            return Ok(Dispatch::Finished(job.machine.state()));
        }
        if job.expire(now) {
            self.save_job(job, host).await?;
            return Ok(Dispatch::DeadLettered);
        }
        if job.machine.next_attempt_at().is_some_and(|due| due > now) {
            return Ok(Dispatch::Waiting(job.machine.next_attempt_at()));
        }
        let resuming = job.machine.state() == OutboundState::Journaled
            && job.machine.effect().state() == rtk_delivery::AttemptState::Journaled;
        if !resuming
            && !matches!(
                job.machine.state(),
                OutboundState::Queued | OutboundState::Deferred
            )
        {
            return Err(Error::policy("delivery not due"));
        }
        let mut auth = host.current(registration, &job.event, now).await?;
        self.registration_checks(registration, job, &mut auth, now);
        let decision = self.authorize(&auth.egress, now)?;
        let destination = crate::registration::https_with_defaults(
            &registration.config().sink_url,
            registration.operational_defaults(),
        )?;
        let reserved = if matches!(decision, AuthorizationDecision::Authorized) {
            Some(self.workers.acquire(
                registration.config().id,
                registration.config().registrant,
                now,
            )?)
        } else {
            None
        };
        // Preparation is provisional until the signed append exists. Cancellation or a
        // missing key/overloaded compute pool must leave an unjournaled job retryable.
        let mut prepared = job.machine.clone();
        if resuming {
            if let AuthorizationDecision::Deferred(outcome)
            | AuthorizationDecision::Rejected(outcome) = &decision
            {
                job.pending_outcome = Some(PendingOutcome {
                    observation: Observation {
                        status: None,
                        first_byte_written: false,
                        refusal: Some(outcome.clone()),
                    },
                    withheld: true,
                    at: now,
                    checks: auth.checks.clone(),
                    record: None,
                });
                return self
                    .finish_outcome(job, registration, executor, host, rng)
                    .await;
            }
        } else {
            prepared.authorize(decision.clone(), now)?;
        }
        match decision {
            AuthorizationDecision::Deferred(outcome) => {
                job.machine = prepared;
                self.save_job(job, host).await?;
                return Ok(Dispatch::Deferred(outcome));
            }
            AuthorizationDecision::Rejected(outcome) => {
                job.machine = prepared;
                if job.event.kind() == PayloadKind::Egress {
                    job.skipped = Some(outcome.clone());
                }
                self.save_job(job, host).await?;
                return Ok(Dispatch::Rejected(outcome));
            }
            AuthorizationDecision::Authorized => {}
        }
        let permit = reserved.ok_or_else(|| Error::malformed("worker reservation"))?;
        let signers = keys.signers(job.event.id(), job.signing_generation)?;
        if signers
            .iter()
            .any(|key| key.mode() != registration.config().signing_mode)
        {
            return Err(Error::policy("registration signing mode"));
        }
        if !resuming {
            let mut random = [0; 16];
            rng.fill_bytes(&mut random);
            let attempt_id = AttemptId::from_bytes(random);
            let (machine, event) = self
                .prepare(
                    job,
                    prepared,
                    registration,
                    executor,
                    &auth,
                    attempt_id,
                    now,
                )
                .await?;
            let dedup = event
                .dedup_key()
                .map_err(|_| Error::malformed("attempt dedup"))?;
            job.machine = machine;
            let journal = host
                .journal(&event, Some(job), registration.internal_exception())
                .await;
            job.machine.journal_result(dedup, journal)?;
        }
        rtk_env::failpoint!("webhook.after_journal")
            .map_err(|_| Error::new(Outcome::JournalUnavailable, "after journal failpoint"))?;
        // Poll the send future here rather than spawn it. On cancellation the connection closes,
        // the worker permit drops, and the machine remains Calling for evidence-based recovery.
        let fresh = host
            .current(registration, &job.event, self.clock.now())
            .await?;
        let started = self.clock.now();
        let mut current = fresh;
        self.registration_checks(registration, job, &mut current, started);
        let permit_to_call = match self.authorize(&current.egress, started)? {
            AuthorizationDecision::Authorized => job
                .machine
                .start(&executor.effect_key, &current.checks, started)
                .map_err(Error::from),
            AuthorizationDecision::Deferred(outcome) | AuthorizationDecision::Rejected(outcome) => {
                Err(Error::new(outcome, "authorization changed before send"))
            }
        };
        let call_permit = match permit_to_call {
            Ok(permit) => permit,
            Err(error) => {
                job.pending_outcome = Some(PendingOutcome {
                    observation: Observation {
                        status: None,
                        first_byte_written: false,
                        refusal: Some(error.outcome()),
                    },
                    withheld: true,
                    at: started,
                    checks: current.checks.clone(),
                    record: None,
                });
                return self
                    .finish_outcome(job, registration, executor, host, rng)
                    .await;
            }
        };
        // The durable Calling checkpoint closes the crash window before any request byte.
        self.save_job(job, host).await?;
        let progress = SendProgress::default();
        let limits = if job.event.kind() == PayloadKind::Ping {
            Limits::ping_with_defaults(registration.operational_defaults())?
        } else {
            Limits::webhook_with_defaults(registration.operational_defaults())?
        };
        let network_attempt = async {
            let connection = self
                .network
                .connect_https(destination.clone(), limits, progress.clone())
                .await?;
            if connection.internal_exception().map(|o| o.as_str())
                != registration.internal_exception()
            {
                return Err(Error::policy(
                    "internal destination exception changed; redeclare registration",
                ));
            }
            // Re-read authority and burn after connect/TLS, immediately before sending bytes.
            let mut fresh = host
                .current(registration, &job.event, self.clock.now())
                .await?;
            self.registration_checks(registration, job, &mut fresh, self.clock.now());
            match self.authorize(&fresh.egress, self.clock.now())? {
                AuthorizationDecision::Authorized => {}
                AuthorizationDecision::Deferred(outcome)
                | AuthorizationDecision::Rejected(outcome) => {
                    return Err(Error::new(outcome, "authorization changed before send"));
                }
            }
            fresh.checks.check(
                executor.device,
                current.checks.claim_generation,
                self.clock.now(),
            )?;
            let signer_refs: Vec<_> = signers.iter().map(AsRef::as_ref).collect();
            let headers = SignedWebhookHeaders::sign(
                &signer_refs,
                job.event.id().as_str(),
                self.clock.now(),
                job.event.bytes(),
                mac,
                &self.compute,
                Some(call_permit),
            )
            .await?;
            let mut request = HttpRequest::new(
                http::Method::POST,
                destination,
                Zeroizing::new(job.event.bytes().to_vec()),
            );
            headers.insert_into(&mut request.headers)?;
            request.headers.insert(
                "content-type",
                http::HeaderValue::from_static(job.event.content_type()),
            );
            let send = connection.send_http(request, limits);
            tokio::pin!(send);
            // Status is sufficient evidence of acknowledgment. A slow or excessive response body
            // must not turn an already observed 2xx into an ambiguous effect at the deadline.
            poll_fn(|cx| {
                let polled = send.as_mut().poll(cx);
                if let Some(status) = progress.response_status() {
                    return Poll::Ready(Ok(Some(status)));
                }
                match polled {
                    Poll::Ready(Ok(response)) => Poll::Ready(Ok(Some(response.status.as_u16()))),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(Error::from(error))),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        };
        let result: Result<Option<u16>> = tokio::time::timeout(
            std::time::Duration::from_millis(
                registration
                    .operational_defaults()
                    .webhook_attempt_deadline
                    .as_millis(),
            ),
            network_attempt,
        )
        .await
        .unwrap_or_else(|_| Err(Error::unknown("attempt deadline")));
        let observation = Observation {
            status: result
                .as_ref()
                .ok()
                .copied()
                .flatten()
                .or_else(|| progress.response_status()),
            first_byte_written: progress.first_byte_written(),
            refusal: result.as_ref().err().map(Error::outcome),
        };
        let now = self.clock.now();
        if observation.first_byte_written {
            job.machine.first_byte_written(now)?;
            rtk_env::failpoint!("webhook.after_first_byte")
                .map_err(|_| Error::unknown("after first byte failpoint"))?;
        }
        if let Some(status) = observation.status {
            permit.complete((200..300).contains(&status), now);
        } else if observation.first_byte_written
            || observation.refusal == Some(Outcome::TargetUnavailable)
        {
            permit.complete(false, now);
        }
        job.http_acknowledged |= observation.status.is_some_and(|s| (200..300).contains(&s));
        job.pending_outcome = Some(PendingOutcome {
            observation,
            withheld: false,
            at: now,
            checks: current.checks,
            record: None,
        });
        self.finish_outcome(job, registration, executor, host, rng)
            .await
    }

    async fn finish_outcome(
        &self,
        job: &mut DeliveryJob,
        registration: &Registration,
        executor: &Executor,
        host: &impl Host,
        mut rng: &mut (impl Rng + ?Sized),
    ) -> Result<Dispatch> {
        // Preserve the observed fact before any fallible sealing, signing or append. A retry
        // enters here, never the HTTP path, even if policy became unavailable after the send.
        self.save_job(job, host).await?;
        if job.machine.effect().pending_event().is_some() {
            self.retry_pending_journal(job, registration, host, rng)
                .await?;
            return Ok(Dispatch::Finished(job.machine.state()));
        }
        let pending = job
            .pending_outcome
            .as_mut()
            .ok_or_else(|| Error::policy("no observed outcome"))?;
        if pending.record.is_none() {
            let details = host.seal_details(&job.event, &pending.observation).await?;
            let record = if pending.withheld {
                job.machine.withhold(
                    pending
                        .observation
                        .refusal
                        .clone()
                        .ok_or_else(|| Error::malformed("withheld reason"))?,
                    details,
                    pending.at,
                )?
            } else {
                job.machine
                    .response(pending.observation.status, Some(details), pending.at)?
            };
            self.trace.record(rtk_env::TraceRecord::new(
                "webhook.outbound.response",
                rtk_codec::to_vec(&(&pending.observation, Some(details)))
                    .map_err(|_| Error::malformed("response trace"))?,
                rtk_codec::to_vec(&record).map_err(|_| Error::malformed("response trace"))?,
                pending.at,
            ));
            pending.record = Some(record);
        }
        let record = pending
            .record
            .clone()
            .ok_or_else(|| Error::malformed("missing outcome"))?;
        let now = self.clock.now();
        if pending
            .checks
            .check_fence(executor.device, record.claim_generation, now)
            .is_err()
        {
            // A local outage may outlast the cached lease. Refresh only the claim fence;
            // changed policy cannot erase a result already observed at the sink.
            let fresh = host.current(registration, &job.event, now).await?;
            fresh
                .checks
                .check_fence(executor.device, record.claim_generation, now)?;
            pending.checks = fresh.checks;
        }
        let checks = pending.checks.clone();
        // Sealing may allocate a fresh sequence on every call. Persist the chosen record
        // before its append so a restart can only re-sign the same statement and dedup key.
        self.save_job(job, host).await?;
        self.commit_outcome(job, registration, executor, host, record, &checks)
            .await?;
        job.pending_outcome = None;
        if job.machine.state() == OutboundState::Queued {
            job.machine
                .schedule_retry(registration.retry_policy(), self.clock.now(), &mut rng)?;
        }
        job.expire(self.clock.now());
        self.save_job(job, host).await?;
        Ok(Dispatch::Finished(job.machine.state()))
    }
    async fn save_job(&self, job: &DeliveryJob, host: &impl Host) -> Result<()> {
        let receipt = (job.machine.state() == OutboundState::Acknowledged && job.http_acknowledged)
            .then_some(rtk_proto::ReceiptKind::WebhookDelivered);
        let control = if job.machine.state() == OutboundState::DeadLettered {
            Some(crate::records::control(
                "webhook-dead-lettered",
                &crate::records::DeadLettered {
                    registration: job.registration,
                    event: job.event.id().clone(),
                    at: job
                        .machine
                        .dead_lettered_at()
                        .ok_or_else(|| Error::malformed("dead-letter timestamp"))?,
                    possible_duplicates: job.machine.effect().duplicate_count(),
                },
            )?)
        } else if let Some(reason) = &job.skipped {
            Some(
                crate::records::Skipped {
                    event: job.event.id().clone(),
                    message: job.event.message(),
                    reason: reason.clone(),
                }
                .control()?,
            )
        } else {
            None
        };
        host.save(job, receipt, control).await
    }
    fn bind(&self, job: &DeliveryJob, registration: &Registration) -> Result<()> {
        if job.registration != registration.config().id
            || job.generation != registration.config().sink_generation
        {
            return Err(Error::policy("registration changed"));
        }
        Ok(())
    }
    fn registration_checks(
        &self,
        registration: &Registration,
        job: &DeliveryJob,
        auth: &mut Authorization,
        now: Timestamp,
    ) {
        if let Err(error) = registration.may_deliver(now) {
            auth.egress.registration = Err(error.outcome());
        }
        if job.event.kind() == PayloadKind::Egress && !auth.selector_matches {
            auth.egress.authority = Err(Outcome::PolicyDenied);
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn prepare(
        &self,
        job: &DeliveryJob,
        mut machine: OutboundMachine,
        registration: &Registration,
        executor: &Executor,
        auth: &Authorization,
        id: AttemptId,
        now: Timestamp,
    ) -> Result<(OutboundMachine, EvidenceEvent)> {
        let signer = Arc::clone(&executor.signer);
        let effect_key = Arc::clone(&executor.effect_key);
        let args = (job.event.id().clone(), job.event.digest());
        let target = job.target();
        let effect = job.machine.event_id();
        let request = job.request;
        let class = job.machine.effect().classification().class();
        let device = executor.device;
        let generation = auth.checks.claim_generation;
        let ledger = job.event.ledger();
        let message = job.event.message();
        let host_operated = auth.host_operated_sink;
        let space = registration.config().space;
        let approvals = auth.approvals.clone();
        let binding = executor.binding();
        let checks = auth.checks.clone();
        let (machine, event) = self
            .compute
            .submit(move || -> Result<(OutboundMachine, EvidenceEvent)> {
                let record = AttemptRecord {
                    attempt_id: id,
                    effect_id: effect,
                    request_id: request,
                    claim_generation: generation,
                    effect_class: class,
                    executor: device,
                    time: now,
                    disclosure_ref: ledger,
                    args_commitment: ArgsCommitment(rtk_crypto::args_commitment(
                        &effect_key,
                        EGRESS_OP,
                        &args,
                        &target,
                        &effect,
                    )?),
                };
                let disclosure = match (ledger, message) {
                    (Some(ledger_id), Some(message)) => Some(
                        Signed::sign(
                            DisclosureIntent {
                                ledger_id,
                                attempt_id: id,
                                space,
                                object: rtk_proto::DisclosedObject::Message(message),
                                path: rtk_proto::DisclosurePath::Webhook,
                                recipient_class: rtk_proto::RecipientClass::NamedSink,
                                host_operated,
                                actor: device,
                                time: now,
                                expiry: None,
                            },
                            &signer,
                        )
                        .map_err(|_| Error::malformed("disclosure signing"))?,
                    ),
                    (None, None) => None,
                    _ => return Err(Error::malformed("disclosure references")),
                };
                let attempt = AttemptEvent::new(
                    Signed::sign(record, &signer)
                        .map_err(|_| Error::malformed("attempt signing"))?,
                    disclosure,
                    approvals,
                )
                .map_err(|_| Error::malformed("attempt record"))?;
                let event = machine.prepare(
                    attempt,
                    &binding,
                    &effect_key,
                    EGRESS_OP,
                    &args,
                    &target,
                    &checks,
                    now,
                )?;
                Ok((machine, event))
            })
            .map_err(|_| Error::overloaded("compute pool"))?
            .await
            .map_err(|_| Error::overloaded("compute pool"))??;
        Ok((machine, event))
    }

    async fn commit_outcome(
        &self,
        job: &mut DeliveryJob,
        registration: &Registration,
        executor: &Executor,
        host: &impl Host,
        record: rtk_proto::OutcomeRecord,
        checks: &EffectChecks,
    ) -> Result<()> {
        let signer = Arc::clone(&executor.signer);
        let binding = executor.binding();
        let checks = checks.clone();
        let now = self.clock.now();
        let mut machine = job.machine.clone();
        let (machine, event) = self
            .compute
            .submit(move || -> Result<_> {
                record
                    .validate()
                    .map_err(|_| Error::malformed("outcome record"))?;
                let signed = Signed::sign(record, &signer)
                    .map_err(|_| Error::malformed("outcome signature"))?;
                let event = machine.record_outcome(signed, &binding, &checks, now)?;
                Ok((machine, event))
            })
            .map_err(Error::from)?
            .await
            .map_err(Error::from)??;
        job.machine = machine;
        let key = event
            .dedup_key()
            .map_err(|_| Error::malformed("outcome identity"))?;
        let result = host
            .journal(&event, None, registration.internal_exception())
            .await;
        job.machine.journal_result(key, result)?;
        Ok(())
    }
    /// Retry an uncertain journal acknowledgment with exactly the same signed event/dedup key.
    /// A successfully resumed attempt is still Journaled; `attempt` then rechecks authorization
    /// before its first call. Never use this to resend an attempt already in Calling.
    pub async fn retry_pending_journal(
        &self,
        job: &mut DeliveryJob,
        registration: &Registration,
        host: &impl Host,
        mut rng: &mut (impl Rng + ?Sized),
    ) -> Result<OutboundState> {
        self.bind(job, registration)?;
        let event = job
            .machine
            .effect()
            .pending_event()
            .ok_or_else(|| Error::policy("no pending journal append"))?
            .clone();
        let key = event
            .dedup_key()
            .map_err(|_| Error::malformed("pending journal event"))?;
        let context = matches!(event, EvidenceEvent::Attempt(_)).then_some(&*job);
        let result = host
            .journal(&event, context, registration.internal_exception())
            .await;
        job.machine.journal_result(key, result)?;
        if matches!(
            event,
            EvidenceEvent::Outcome(_) | EvidenceEvent::Reconciliation(_)
        ) {
            job.pending_outcome = None;
        }
        if job.machine.state() == OutboundState::Queued {
            job.machine
                .schedule_retry(registration.retry_policy(), self.clock.now(), &mut rng)?;
        }
        self.save_job(job, host).await?;
        Ok(job.machine.state())
    }
    pub async fn redrive(
        &self,
        job: &mut DeliveryJob,
        registration: &Registration,
        host: &impl Host,
    ) -> Result<()> {
        self.bind(job, registration)?;
        let now = self.clock.now();
        let mut auth = host.current(registration, &job.event, now).await?;
        self.registration_checks(registration, job, &mut auth, now);
        let network = self
            .network
            .validate(
                crate::registration::https_with_defaults(
                    &registration.config().sink_url,
                    registration.operational_defaults(),
                )?,
                Limits::webhook_with_defaults(registration.operational_defaults())?,
            )
            .await;
        if let Err(error) = network {
            auth.egress.network = Err(rtk_types::HasOutcome::outcome(&error));
        }
        job.machine.redrive(
            rtk_delivery::RedriveMode::Manual,
            self.authorize(&auth.egress, now)?,
            classification(registration)?,
            now,
        )?;
        self.save_job(job, host).await
    }
    /// The sink lookup convention is a GET to the registered URL with `webhook-id`. A 200 body
    /// `{"webhook-id":id,"status":"acknowledged"}` is Found; `status:"not-found"` is
    /// NotFound. Every other response is Unknown. Applications with other provider formats
    /// translate them at their registered adapter, never guess completion from a bare 2xx.
    pub async fn lookup(
        &self,
        job: &mut DeliveryJob,
        registration: &Registration,
        executor: &Executor,
        host: &impl Host,
        rng: &mut dyn Rng,
    ) -> Result<()> {
        self.bind(job, registration)?;
        if job.expire(self.clock.now()) {
            self.save_job(job, host).await?;
            return Err(Error::new(Outcome::TimedOut, "lookup retry horizon"));
        }
        registration.may_deliver(self.clock.now())?;
        let Stance::E2 { lookup_url, .. } = &registration.config().stance else {
            return Err(Error::policy("not an E2 registration"));
        };
        let destination = crate::registration::https_with_defaults(
            lookup_url,
            registration.operational_defaults(),
        )?;
        let permit = self.workers.acquire(
            registration.config().id,
            registration.config().registrant,
            self.clock.now(),
        )?;
        let mut request =
            HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new()));
        request.headers.insert(
            "webhook-id",
            job.event
                .id()
                .as_str()
                .parse()
                .map_err(|_| Error::malformed("event id header"))?,
        );
        let response = self
            .network
            .send(
                request,
                Limits::webhook_with_defaults(registration.operational_defaults())?,
                SendProgress::default(),
            )
            .await;
        if let Some(healthy) = crate::workers::sink_health(&response) {
            permit.complete(healthy, self.clock.now());
        }
        let result = match &response {
            Ok(response) if response.status.is_success() => {
                let body: serde_json::Value = serde_json::from_slice(&response.body)
                    .map_err(|_| Error::malformed("lookup JSON"))?;
                if body.get("webhook-id").and_then(|v| v.as_str()) != Some(job.event.id().as_str())
                {
                    rtk_delivery::LookupResult::Unknown
                } else {
                    match body.get("status").and_then(|v| v.as_str()) {
                        Some("acknowledged") => rtk_delivery::LookupResult::Found,
                        Some("not-found") => rtk_delivery::LookupResult::NotFound,
                        _ => rtk_delivery::LookupResult::Unknown,
                    }
                }
            }
            _ => rtk_delivery::LookupResult::Unknown,
        };
        let now = self.clock.now();
        let auth = host.current(registration, &job.event, now).await?;
        let details = host
            .seal_details(
                &job.event,
                &Observation {
                    status: response.as_ref().ok().map(|r| r.status.as_u16()),
                    first_byte_written: response.as_ref().is_ok_and(|r| r.first_byte_written),
                    refusal: response.as_ref().err().map(rtk_types::HasOutcome::outcome),
                },
            )
            .await?;
        if result == rtk_delivery::LookupResult::Found {
            let outcome = job
                .machine
                .record_lookup(result, Some(details), &auth.checks, now)?;
            self.commit_outcome(job, registration, executor, host, outcome, &auth.checks)
                .await?;
        } else {
            job.machine
                .lookup_result(result, auth.checks.evidence_complete, now)?;
        }
        if job.machine.state() == OutboundState::Queued {
            job.machine
                .schedule_retry(registration.retry_policy(), now, rng)?;
        }
        self.save_job(job, host).await
    }
    pub async fn reconcile(
        &self,
        job: &mut DeliveryJob,
        record: Signed<rtk_proto::ReconciliationRecord>,
        binding: &SignerBinding,
        authorization: rtk_delivery::ReconcilerDecision,
        host: &impl Host,
    ) -> Result<()> {
        let event = job
            .machine
            .reconcile(record, binding, authorization, self.clock.now())?;
        let key = event
            .dedup_key()
            .map_err(|_| Error::malformed("reconciler record"))?;
        job.machine
            .journal_result(key, host.journal(&event, None, None).await)?;
        job.pending_outcome = None;
        self.save_job(job, host).await
    }
}
