//! The [`EffectRunner`] (§10.3, architecture §3.4): every E2/E3 boundary goes through it,
//! driving `rtk-delivery`'s effect machine journal-first:
//!
//! 1. sign the attempt record with the device key and keep it in the local attempt log;
//! 2. wait for the broker's durable journal acknowledgment (`journal-unavailable` or `fenced`
//!    means no call), then emit the sealed `attempt` control message into the space;
//! 3. call the external system with `ext_key` as its idempotency key;
//! 4. seal the outcome details as a space message, then append the coarse outcome record;
//! 5. send the request's `result` and wait for the broker to accept it.
//!
//! Each persistence boundary carries a failpoint (`executor.pb1` … `executor.pb5`). After a
//! crash at any of them, [`EffectRunner::run`] resumes from the local attempt log: an
//! unacknowledged append is resent with its deduplication key, a journaled attempt without an
//! outcome is recovered by the machine (E2: lookup by the same `ext_key`; E3 `at-most-once`:
//! `outcome-unknown`, handed to the reconciler), and a recorded outcome is completed.

use std::collections::BTreeSet;
use std::time::Duration;

use rtk_crypto::EffectKey;
use rtk_delivery::{
    AttemptState, EffectChecks, EffectDeclaration, EffectMachine, ExternalResult, JournalResult,
    LookupResult, RecoveryAction, SignerBinding, classify_operation,
};
use rtk_net::{Destination, HttpRequest, Limits, Network, SendProgress};
use rtk_proto::{
    AttemptEvent, AttemptRecord, ControlPayload, EvidenceEvent, ExtKey, OutcomeRecord, Payload,
    ResultPayload, ResultStatus, Signed,
};
use rtk_types::{
    AttemptId, DurationMs, EffectClass, EffectId, Generation, MessageRef, Outcome, RequestId, Seq,
    SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::client::BrokerClient;
use crate::endpoint::Endpoint;
use crate::error::{Result, SdkError};
use crate::ops::RequestRecord;
use crate::outbox::{Compose, OutboxId};
use crate::space;
use crate::store::kind;

/// What the deployment declares about an external system (§10.2): only a system that keeps
/// idempotency keys durably, offers lookup by key and retains keys longer than every retry
/// and redrive horizon is E2; anything else runs as E3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDeclaration {
    /// The system keeps idempotency keys durably.
    pub durable_external_keys: bool,
    /// The system answers outcome lookups by key.
    pub external_lookup: bool,
    /// How long it keeps a key.
    pub external_retention: DurationMs,
    /// Repeats are harmless (E3 `at-least-once` is allowed only then).
    pub duplicate_tolerant: bool,
}

/// The external system an effect calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectTarget {
    /// `POST` target, called with the `Idempotency-Key` header set to `ext_key`.
    pub effect_url: String,
    /// Lookup prefix: `GET <prefix><key>` answers 200 when the key was acted on, 404 when not.
    pub lookup_url: Option<String>,
    /// The deployment's declaration.
    pub declaration: ExternalDeclaration,
}

/// The external system's response, sealed as the outcome details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalResponse {
    /// The HTTP status, when one was received.
    pub status: Option<u16>,
    /// The body.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// How an effect ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectOutcome {
    /// It happened; the request's result is sequenced.
    Done {
        /// The external response.
        response: ExternalResponse,
        /// The sequenced result message.
        result: MessageRef,
    },
    /// A definite failure, recorded.
    FailedDefinite {
        /// The external response.
        response: ExternalResponse,
    },
    /// The outcome cannot be determined: `outcome-unknown`, handed to the reconciler. The
    /// effect is never retried silently.
    OutcomeUnknown,
}

/// The persisted local attempt log of one effect (§10.3 additional copies).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct AttemptLog {
    request: RequestId,
    space: SpaceId,
    thread: ThreadId,
    effect: EffectId,
    claim_generation: Generation,
    lease_expires: Timestamp,
    /// The attempt record of the current attempt and whether its append was acknowledged.
    record: Option<Signed<AttemptRecord>>,
    record_acked: bool,
    /// Every attempt ID used, in order.
    attempts: Vec<AttemptId>,
    /// The outcome record and whether its append was acknowledged.
    outcome: Option<Signed<OutcomeRecord>>,
    outcome_acked: bool,
    /// The observed external response.
    response: Option<ExternalResponse>,
    /// The sealed details message.
    details: Option<OutboxId>,
    /// The result message.
    result: Option<OutboxId>,
    /// Duplicates the external system reported.
    duplicates: u64,
}

/// Runs E2/E3 effects journal-first (§10.3).
pub struct EffectRunner {
    endpoint: Endpoint,
    network: Network,
    limits: Limits,
}

/// How long a claim's lease lasts once taken.
pub const CLAIM_LEASE: DurationMs = DurationMs::from_mins(10);
const WAIT: Duration = Duration::from_secs(30);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl EffectRunner {
    /// A runner for `endpoint`, calling external systems through `network`.
    pub fn new(endpoint: Endpoint, network: Network, limits: Limits) -> Self {
        EffectRunner {
            endpoint,
            network,
            limits,
        }
    }

    /// Claim a held request for execution at fencing generation `generation` (§14.2): the claim
    /// is a sequenced `progress` message whose header carries the `claim` state change, which the
    /// broker fences.
    pub async fn claim(
        &self,
        client: &BrokerClient,
        request: RequestId,
        generation: Generation,
    ) -> Result<()> {
        let held = self.request_record(request).await?;
        let thread = held.header.statement.thread;
        let id = self
            .endpoint
            .claim(held.space, thread, request, generation)
            .await?;
        client.wait_accepted(id, WAIT).await?;
        let now = self.endpoint.now();
        let effect = rtk_crypto::effect_id(&held.space, &request, b"");
        self.endpoint
            .run(move |ctx| {
                let existing: Option<AttemptLog> = ctx.tx.get(kind::ATTEMPT, request.as_bytes())?;
                let log = match existing {
                    Some(mut log) => {
                        log.claim_generation = generation;
                        log.lease_expires = now.saturating_add(CLAIM_LEASE);
                        log
                    }
                    None => AttemptLog {
                        request,
                        space: held.space,
                        thread,
                        effect,
                        claim_generation: generation,
                        lease_expires: now.saturating_add(CLAIM_LEASE),
                        record: None,
                        record_acked: false,
                        attempts: Vec::new(),
                        outcome: None,
                        outcome_acked: false,
                        response: None,
                        details: None,
                        result: None,
                        duplicates: 0,
                    },
                };
                ctx.tx.put(kind::ATTEMPT, request.as_bytes(), &log)
            })
            .await
    }

    async fn request_record(&self, request: RequestId) -> Result<RequestRecord> {
        self.endpoint
            .run(move |ctx| {
                ctx.tx
                    .get(kind::REQUEST, request.as_bytes())?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))
            })
            .await
    }

    async fn log(&self, request: RequestId) -> Result<AttemptLog> {
        self.endpoint
            .run(move |ctx| {
                ctx.tx
                    .get(kind::ATTEMPT, request.as_bytes())?
                    .ok_or(SdkError::Outcome(Outcome::Fenced))
            })
            .await
    }

    async fn save(&self, log: AttemptLog) -> Result<()> {
        self.endpoint
            .run(move |ctx| ctx.tx.put(kind::ATTEMPT, log.request.as_bytes(), &log))
            .await
    }

    async fn effect_key(&self, request: RequestId) -> Result<EffectKey> {
        let bytes = self
            .endpoint
            .run(move |ctx| {
                ctx.tx
                    .get_secret(kind::EFFECT_KEY, request.as_bytes())?
                    .ok_or(SdkError::Outcome(Outcome::Malformed))
            })
            .await?;
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
        Ok(EffectKey::from_bytes(bytes))
    }

    fn classification(
        &self,
        op: &str,
        target: &EffectTarget,
    ) -> Result<rtk_delivery::EffectClassification> {
        let descriptor = self.endpoint.inner.registry.resolve(op);
        Ok(classify_operation(Some(EffectDeclaration {
            class: Some(descriptor.effect_class),
            stance: descriptor.e3_stance,
            duplicate_tolerant: target.declaration.duplicate_tolerant,
            internal_transaction_dedup_fence: false,
            synchronous_durability: false,
            durable_external_keys: target.declaration.durable_external_keys,
            external_lookup: target.declaration.external_lookup,
            external_retention: target.declaration.external_retention,
            retry_horizon: rtk_types::defaults::RETRY_HORIZON,
            redrive_horizon: rtk_types::defaults::REDRIVE_WINDOW,
            clock_skew: DurationMs::from_mins(5),
        }))?)
    }

    /// The domain decisions in force at this boundary: authority is re-checked against the held
    /// request (its capability token at this moment), the burn state of the request, the claim
    /// fence and lease, the deadline, the restore and regression state.
    async fn checks(&self, held: &RequestRecord, log: &AttemptLog) -> Result<EffectChecks> {
        let message = held.annotation.statement.message_ref();
        let authority = self
            .endpoint
            .run(move |ctx| {
                let record = space::load(ctx.tx, message.space)?;
                Ok(crate::dispatch::revalidate(ctx, &record, message).map(|_| ()))
            })
            .await?;
        let resync = self.endpoint.resync_pending().await?;
        Ok(EffectChecks {
            authority: authority.clone(),
            budget: Ok(()),
            burn: match authority {
                Err(Outcome::TargetBurned | Outcome::NotVisible) => {
                    Err(Outcome::BurnedBeforeDelivery)
                }
                _ => Ok(()),
            },
            consent: Ok(()),
            current_holder: self.endpoint.device(),
            claim_generation: log.claim_generation,
            lease_expires: log.lease_expires,
            deadline: held.deadline,
            evidence_complete: !resync,
            broker_regressed: self.endpoint.broker_regressed(),
        })
    }

    async fn append(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        event: EvidenceEvent,
    ) -> Result<JournalResult> {
        match client.append_evidence(space, event).await {
            Ok(_) => Ok(JournalResult::DurableApplied),
            Err(SdkError::Outcome(Outcome::Fenced)) => Ok(JournalResult::Fenced),
            Err(SdkError::Outcome(Outcome::JournalUnavailable)) => Ok(JournalResult::Unavailable),
            Err(error) => Err(error),
        }
    }

    /// Run the effect of a held, claimed request, or resume it after a crash. Exactly the same
    /// call resumes: the local attempt log says where it stopped.
    pub async fn run(
        &self,
        client: &BrokerClient,
        request: RequestId,
        target: &EffectTarget,
    ) -> Result<EffectOutcome> {
        if self.endpoint.broker_regressed() {
            return Err(SdkError::Outcome(Outcome::BrokerRecordRegressed));
        }
        let held = self.request_record(request).await?;
        let mut log = self.log(request).await?;
        let effect_key = self.effect_key(request).await?;
        let classification = self.classification(&held.op, target)?;
        if !matches!(classification.class(), EffectClass::E2 | EffectClass::E3) {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        let binding = SignerBinding {
            device: self.endpoint.device(),
            key: self.endpoint.device_key(),
        };
        let mut machine = EffectMachine::new(log.effect, request, classification)?;
        let args = held.args.clone();
        let target_bytes = target.effect_url.clone();

        // A recorded outcome: finish its append and the result.
        if let Some(outcome) = log.outcome.clone() {
            if !log.outcome_acked {
                match self
                    .append(client, log.space, EvidenceEvent::Outcome(outcome.clone()))
                    .await?
                {
                    JournalResult::DurableApplied => {}
                    JournalResult::Fenced => return Err(SdkError::Outcome(Outcome::Fenced)),
                    JournalResult::Unavailable => {
                        return Err(SdkError::Outcome(Outcome::JournalUnavailable));
                    }
                }
                log.outcome_acked = true;
                self.save(log.clone()).await?;
            }
            if outcome.statement.status == rtk_proto::OutcomeStatus::FailedDefinite
                && outcome.statement.details_seq.is_none()
            {
                // The recorded failure happened before the call left: retry under the same key.
                log.record = None;
                log.record_acked = false;
                log.outcome = None;
                log.outcome_acked = false;
                self.save(log.clone()).await?;
                return self
                    .attempt(client, &held, log, machine, &effect_key, target)
                    .await;
            }
            return self.finish(client, &held, log, outcome).await;
        }

        // A journaled attempt whose append was not yet acknowledged: resend the same event.
        if let (Some(record), false) = (log.record.clone(), log.record_acked) {
            let event = AttemptEvent::new(record.clone(), None, BTreeSet::new())?;
            let checks = self.checks(&held, &log).await?;
            let prepared = machine.prepare(
                event,
                &binding,
                &effect_key,
                &held.op,
                &args,
                &target_bytes,
                &checks,
                self.endpoint.now(),
            )?;
            let dedup = prepared.dedup_key()?;
            let result = self.append(client, log.space, prepared).await?;
            machine.journal_result(dedup, result)?;
            log.record_acked = true;
            self.save(log.clone()).await?;
            self.emit_attempt_copy(&log, record).await?;
            rtk_env::failpoint!("executor.pb2")?;
            return self
                .call(client, &held, log, machine, &effect_key, target)
                .await;
        }

        // A journaled attempt without an outcome: this executor's own, or for a replacement
        // executor the prior executor's sealed attempt copies. The machine decides (§10.3
        // recovery, §10.4 takeover): E2 looks the outcome up by the same `ext_key`, E3
        // `at-most-once` is `outcome-unknown` for the reconciler, never re-executed.
        let mut prior = match log.record.clone() {
            Some(record) => vec![record],
            None => self.attempt_copies(log.effect).await?,
        };
        if !prior.is_empty() {
            prior.sort_by_key(|record| record.statement.time);
            let evidence_complete = !self.endpoint.resync_pending().await?;
            let mut action = RecoveryAction::Reconcile;
            for record in &prior {
                let signer = self.binding(record.statement.executor).await?;
                action = machine.recover(
                    record.clone(),
                    None,
                    &signer,
                    &held.op,
                    &args,
                    &target_bytes,
                    evidence_complete,
                    &effect_key,
                )?;
                if action == RecoveryAction::Contradicted {
                    break;
                }
            }
            if log.record.is_none() {
                // Taken over: the prior attempt is the one an outcome is recorded against.
                log.record = prior.last().cloned();
                log.record_acked = true;
                self.save(log.clone()).await?;
            }
            return match action {
                RecoveryAction::Lookup(ext_key) => {
                    self.lookup(client, &held, log, machine, ext_key, &effect_key, target)
                        .await
                }
                RecoveryAction::RetrySameKey => {
                    self.attempt(client, &held, log, machine, &effect_key, target)
                        .await
                }
                RecoveryAction::Reconcile | RecoveryAction::Contradicted => {
                    tracing::warn!(target: "rtk_sdk", "effect outcome unknown; handed to the reconciler");
                    Ok(EffectOutcome::OutcomeUnknown)
                }
                RecoveryAction::Complete => Err(SdkError::Invalid("complete without an outcome")),
            };
        }

        // Nothing journaled yet: a fresh attempt.
        self.attempt(client, &held, log, machine, &effect_key, target)
            .await
    }

    /// PB1–PB2: sign and journal a new attempt, then call.
    async fn attempt(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        mut log: AttemptLog,
        mut machine: EffectMachine,
        effect_key: &EffectKey,
        target: &EffectTarget,
    ) -> Result<EffectOutcome> {
        // Stale authority (or a restore not yet resynchronized) starts no new E2/E3 attempt.
        self.endpoint
            .run(|ctx| crate::facts::require_fresh_authority(ctx.tx, ctx.now))
            .await?;
        let checks = self.checks(held, &log).await?;
        let now = self.endpoint.now();
        let attempt_id =
            AttemptId::from_bytes(self.endpoint.run(|ctx| Ok(ctx.random::<16>())).await?);
        let args_commitment = rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
            effect_key,
            &held.op,
            &held.args,
            &target.effect_url,
            &log.effect,
        )?);
        let record = AttemptRecord {
            attempt_id,
            effect_id: log.effect,
            request_id: log.request,
            claim_generation: log.claim_generation,
            effect_class: machine.classification().class(),
            executor: self.endpoint.device(),
            time: now,
            disclosure_ref: None,
            args_commitment,
        };
        let signed = Signed::sign(record, self.endpoint.signing_key())?;
        let binding = SignerBinding {
            device: self.endpoint.device(),
            key: self.endpoint.device_key(),
        };
        let event = machine.prepare(
            AttemptEvent::new(signed.clone(), None, BTreeSet::new())?,
            &binding,
            effect_key,
            &held.op,
            &held.args,
            &target.effect_url,
            &checks,
            now,
        )?;
        log.record = Some(signed.clone());
        log.record_acked = false;
        log.attempts.push(attempt_id);
        self.save(log.clone()).await?;
        rtk_env::failpoint!("executor.pb1")?;
        let dedup = event.dedup_key()?;
        match self.append(client, log.space, event).await? {
            JournalResult::DurableApplied => {}
            other => {
                machine.journal_result(dedup, other)?;
            }
        }
        machine.journal_result(dedup, JournalResult::DurableApplied)?;
        log.record_acked = true;
        self.save(log.clone()).await?;
        self.emit_attempt_copy(&log, signed).await?;
        rtk_env::failpoint!("executor.pb2")?;
        self.call(client, held, log, machine, effect_key, target)
            .await
    }

    /// The sealed `attempt` control message in this executor's sender chain (§10.3).
    async fn emit_attempt_copy(
        &self,
        log: &AttemptLog,
        record: Signed<AttemptRecord>,
    ) -> Result<()> {
        self.endpoint
            .send(Compose::new(
                log.space,
                log.thread,
                Payload::Control(ControlPayload::Attempt(record)),
            ))
            .await?;
        Ok(())
    }

    /// PB3: the external call with `ext_key`, then the outcome.
    async fn call(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        log: AttemptLog,
        mut machine: EffectMachine,
        effect_key: &EffectKey,
        target: &EffectTarget,
    ) -> Result<EffectOutcome> {
        let checks = self.checks(held, &log).await?;
        let permit = machine.start_call(effect_key, &checks, self.endpoint.now())?;
        let destination = Destination::parse(&target.effect_url)?;
        let mut request = HttpRequest::new(
            http::Method::POST,
            destination,
            Zeroizing::new(held.args.clone()),
        );
        request.headers.insert(
            "idempotency-key",
            http::HeaderValue::from_str(&hex(&permit.ext_key.0))
                .map_err(|_| SdkError::Invalid("idempotency key"))?,
        );
        let progress = SendProgress::default();
        let response = self
            .network
            .send(request, self.limits, progress.clone())
            .await;
        rtk_env::failpoint!("executor.pb3")?;
        let (result, observed) = match response {
            Ok(response) if response.status.is_success() => {
                if response
                    .headers
                    .get("idempotent-replayed")
                    .is_some_and(|v| v == "true")
                {
                    tracing::info!(target: "rtk_sdk", "external system replayed a retained outcome");
                }
                (
                    ExternalResult::Done,
                    ExternalResponse {
                        status: Some(response.status.as_u16()),
                        body: response.body.to_vec(),
                    },
                )
            }
            Ok(response) => (
                ExternalResult::Ambiguous,
                ExternalResponse {
                    status: Some(response.status.as_u16()),
                    body: response.body.to_vec(),
                },
            ),
            Err(error) if error.is_pre_send() => (
                ExternalResult::PreCallFailure,
                ExternalResponse {
                    status: None,
                    body: Vec::new(),
                },
            ),
            Err(error) => (
                ExternalResult::Ambiguous,
                ExternalResponse {
                    status: error.response_status,
                    body: Vec::new(),
                },
            ),
        };
        self.record(client, held, log, machine, result, observed)
            .await
    }

    /// E2 recovery: look the outcome up by the same `ext_key`.
    #[allow(clippy::too_many_arguments)]
    async fn lookup(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        log: AttemptLog,
        mut machine: EffectMachine,
        ext_key: ExtKey,
        effect_key: &EffectKey,
        target: &EffectTarget,
    ) -> Result<EffectOutcome> {
        let prefix = target
            .lookup_url
            .as_ref()
            .ok_or(SdkError::Outcome(Outcome::CapabilityAbsent))?;
        let destination = Destination::parse(&format!("{prefix}{}", hex(&ext_key.0)))?;
        let request = HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new()));
        let response = self
            .network
            .send(request, self.limits, SendProgress::default())
            .await;
        let (result, body) = match response {
            Ok(response) if response.status.is_success() => {
                (LookupResult::Found, response.body.to_vec())
            }
            Ok(response) if response.status == http::StatusCode::NOT_FOUND => {
                (LookupResult::NotFound, Vec::new())
            }
            _ => (LookupResult::Unknown, Vec::new()),
        };
        let now = self.endpoint.now();
        match result {
            LookupResult::Found => {
                let response = ExternalResponse {
                    status: Some(200),
                    body,
                };
                let attempt = log
                    .record
                    .as_ref()
                    .map(|r| r.statement.attempt_id)
                    .ok_or(SdkError::Invalid("lookup without an attempt"))?;
                let details = self.seal_details(client, &log, attempt, &response).await?;
                let checks = self.checks(held, &log).await?;
                let outcome =
                    machine.record_lookup(LookupResult::Found, Some(details), &checks, now)?;
                self.append_outcome(client, held, log, machine, outcome, response)
                    .await
            }
            LookupResult::NotFound => {
                if machine.lookup_result(LookupResult::NotFound, true, now)?
                    == AttemptState::RetryReady
                {
                    // Not done and still within the key's retention: retry under the same key.
                    self.attempt(client, held, log, machine, effect_key, target)
                        .await
                } else {
                    Ok(EffectOutcome::OutcomeUnknown)
                }
            }
            LookupResult::Unknown => Ok(EffectOutcome::OutcomeUnknown),
        }
    }

    async fn seal_details(
        &self,
        client: &BrokerClient,
        log: &AttemptLog,
        attempt_id: AttemptId,
        response: &ExternalResponse,
    ) -> Result<Seq> {
        let id = self
            .endpoint
            .send(Compose::new(
                log.space,
                log.thread,
                Payload::Control(ControlPayload::OutcomeDetails {
                    attempt_id,
                    details: rtk_codec::to_vec(response)?,
                }),
            ))
            .await?;
        client.wait_accepted(id, WAIT).await
    }

    /// PB4: the sealed details, then the coarse outcome record, journal-first.
    async fn record(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        log: AttemptLog,
        mut machine: EffectMachine,
        result: ExternalResult,
        response: ExternalResponse,
    ) -> Result<EffectOutcome> {
        let attempt = log
            .record
            .as_ref()
            .map(|r| r.statement.attempt_id)
            .ok_or(SdkError::Invalid("outcome without an attempt"))?;
        let details = if result == ExternalResult::PreCallFailure {
            None
        } else {
            Some(self.seal_details(client, &log, attempt, &response).await?)
        };
        let outcome = machine.observe(result, details, self.endpoint.now())?;
        self.append_outcome(client, held, log, machine, outcome, response)
            .await
    }

    async fn append_outcome(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        mut log: AttemptLog,
        mut machine: EffectMachine,
        outcome: OutcomeRecord,
        response: ExternalResponse,
    ) -> Result<EffectOutcome> {
        let signed = Signed::sign(outcome, self.endpoint.signing_key())?;
        let binding = SignerBinding {
            device: self.endpoint.device(),
            key: self.endpoint.device_key(),
        };
        let checks = self.checks(held, &log).await?;
        let event =
            machine.record_outcome(signed.clone(), &binding, &checks, self.endpoint.now())?;
        log.outcome = Some(signed.clone());
        log.outcome_acked = false;
        log.response = Some(response);
        self.save(log.clone()).await?;
        let dedup = event.dedup_key()?;
        let journaled = self.append(client, log.space, event).await?;
        let state = machine.journal_result(dedup, journaled)?;
        log.outcome_acked = true;
        self.save(log.clone()).await?;
        rtk_env::failpoint!("executor.pb4")?;
        if state == AttemptState::RetryReady {
            // A failure before the call left the executor is not ambiguous: the next run
            // retries under the same key.
            return Err(SdkError::Outcome(Outcome::TargetUnavailable));
        }
        self.finish(client, held, log, signed).await
    }

    /// PB5: send the request's result and wait for the broker to accept it.
    async fn finish(
        &self,
        client: &BrokerClient,
        held: &RequestRecord,
        mut log: AttemptLog,
        outcome: Signed<OutcomeRecord>,
    ) -> Result<EffectOutcome> {
        let response = log.response.clone().unwrap_or(ExternalResponse {
            status: None,
            body: Vec::new(),
        });
        match outcome.statement.status {
            rtk_proto::OutcomeStatus::Done => {}
            rtk_proto::OutcomeStatus::FailedDefinite => {
                return Ok(EffectOutcome::FailedDefinite { response });
            }
            rtk_proto::OutcomeStatus::Unknown => return Ok(EffectOutcome::OutcomeUnknown),
        }
        let id = match log.result {
            Some(id) => id,
            None => {
                let id = self
                    .endpoint
                    .send(Compose::new(
                        held.space,
                        log.thread,
                        Payload::Result(ResultPayload {
                            request: log.request,
                            status: ResultStatus::Completed,
                            output: response.body.clone(),
                        }),
                    ))
                    .await?;
                log.result = Some(id);
                self.save(log.clone()).await?;
                id
            }
        };
        rtk_env::failpoint!("executor.pb5")?;
        client.wait_accepted(id, WAIT).await?;
        let result = self.endpoint.sent_ref(id).await?;
        Ok(EffectOutcome::Done { response, result })
    }

    /// The signer binding of an executor device: this device, or a device whose key the
    /// recorded device-set chain of its principal certifies.
    async fn binding(&self, executor: rtk_types::DeviceId) -> Result<SignerBinding> {
        if executor == self.endpoint.device() {
            return Ok(SignerBinding {
                device: executor,
                key: self.endpoint.device_key(),
            });
        }
        self.endpoint
            .run(move |ctx| {
                let principal = crate::facts::principal_of(ctx.tx, executor)
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                Ok(SignerBinding {
                    device: executor,
                    key: crate::facts::device_key(ctx.tx, ctx.now, principal, executor)?,
                })
            })
            .await
    }

    /// The sealed attempt copies of `effect` this endpoint received (§10.3), each verified under
    /// its executor's certified device key; an unverifiable copy is ignored.
    async fn attempt_copies(&self, effect: EffectId) -> Result<Vec<Signed<AttemptRecord>>> {
        let copies: Vec<Signed<AttemptRecord>> = self
            .endpoint
            .run(move |ctx| {
                let all: Vec<(Vec<u8>, Signed<AttemptRecord>)> =
                    ctx.tx.scan(kind::ATTEMPT_COPY, &[])?;
                Ok(all
                    .into_iter()
                    .map(|(_, record)| record)
                    .filter(|record| record.statement.effect_id == effect)
                    .collect())
            })
            .await?;
        let mut verified = Vec::new();
        for copy in copies {
            let Ok(signer) = self.binding(copy.statement.executor).await else {
                continue;
            };
            if copy.verify(&signer.key).is_ok() {
                verified.push(copy);
            }
        }
        Ok(verified)
    }

    /// Every attempt this endpoint knows for the request's effect: its local attempt log and
    /// the sealed attempt copies other executors sent into the space (§10.3).
    pub async fn known_attempts(&self, request: RequestId) -> Result<Vec<AttemptId>> {
        let held = self.request_record(request).await?;
        let effect = rtk_crypto::effect_id(&held.space, &request, b"");
        let mut known: Vec<AttemptId> = self
            .attempt_copies(effect)
            .await?
            .into_iter()
            .map(|record| record.statement.attempt_id)
            .collect();
        if let Ok(log) = self.log(request).await {
            known.extend(log.attempts);
        }
        known.sort();
        known.dedup();
        Ok(known)
    }

    /// Duplicates the external system reported for this effect.
    pub async fn duplicates(&self, request: RequestId) -> Result<u64> {
        Ok(self.log(request).await?.duplicates)
    }

    /// The local attempt log's attempt IDs for this effect, oldest first.
    pub async fn attempts(&self, request: RequestId) -> Result<Vec<AttemptId>> {
        Ok(self.log(request).await?.attempts)
    }
}
