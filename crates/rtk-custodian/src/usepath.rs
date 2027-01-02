//! `secret.use` (§7.11 "use request", the eight-step pipeline, architecture §3.4).
//!
//! 0 path class → 1 handle live → 2 policy → 3 authority → 4 journal (E2/E3) → 5 spend →
//! 6 perform → 7 return → 8 record. Steps 0–5 are `rtk_secrets::machine::UseState::admit`, run
//! against the committed state under the commit lock, with the passport's nonce tombstone, the
//! count debit, the leakage reservation and the attempt binding persisted in one anchored
//! commit **before** anything is sent. A refusal persists the tombstone and its use-ledger
//! record and spends nothing. An E2/E3 use must carry the endpoint's journaled `attempt_id` and
//! `ext_key`; the custodian binds the use to the key, so a retry after a crash on either side
//! (the same attempt, or a later attempt of the same effect epoch) resumes that binding without
//! a new spend: a finished use answers with its stored result, an E2 call that may have started
//! is made again with the same `ext_key`, a call that failed before sending is made again, and
//! an E3 call that may have started is `outcome-unknown`, never made again.
use crate::adapter::{
    BoundAdapter, Finish, Plan, PlanInput, Projection, StepResult, schema::outside,
};
use crate::cells::{channel, charge_sources, release_id};
use crate::commit::Txn;
use crate::custodian::Custodian;
use crate::envelope;
use crate::error::{Error, Result};
use crate::protocol::{ReserveProgress, ReserveProofItem, UseAnswer, UseCall};
use crate::scrub::Scrubber;
use crate::state::{
    AttemptBinding, AttemptStage, CellRecord, HandleRecord, LedgerEvent, Preflight, UseLedgerEntry,
};
use crate::value::SecretValue;
use rtk_proto::{ExternalClass, ReserveRequest, Signed, UseEffect, UseRequest, UseResult};
use rtk_secrets::budget::{BudgetMode, SpendStamp, epoch_count_command};
use rtk_secrets::custody::DecryptionFormat;
use rtk_secrets::machine::{AdapterAdmission, AdmittedUse, UseContext};
use rtk_secrets::passport::{CellAttestation, PassportBook};
use rtk_secrets::policy::{Destination, PolicyVerification, UseClause, UseForm};
use rtk_secrets::release::ObservationClass;
use rtk_secrets::{CellId, SliceId};
use rtk_types::{AttemptId, EffectClass, MraClass, Outcome, Timestamp, UseClass};
use std::sync::Arc;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// Parameters of one use decode under these limits (rtk-secrets applies the same).
const PARAM_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 64 * 1024,
    max_depth: 12,
    max_seq_len: 1024,
};

/// The adapter work a use was admitted for.
pub(crate) struct Prepared {
    scope: crate::LedgerScope,
    ready: Option<crate::cells::ReadyCell>,
    #[cfg(feature = "egress-proxy")]
    contained: Option<crate::sidecar::ContainedPlan>,
    model_reservation: Option<crate::model::ModelReservation>,
    pub(crate) adapter: Option<Arc<dyn BoundAdapter>>,
    pub(crate) operation: Option<&'static crate::adapter::OperationManifest>,
    pub(crate) params: crate::adapter::ParamMap,
    /// The document the operation consumes, bound by `content_sha256`.
    pub(crate) content: Option<Vec<u8>>,
    pub(crate) plan: Option<Plan>,
    pub(crate) plan_error: Option<Error>,
    pub(crate) clause: UseClause,
    pub(crate) domain: String,
    pub(crate) decryption: Option<(DecryptionFormat, bool, bool)>,
    /// The request whose change of authority a person said yes to, where it makes one, and the
    /// digest of that change.
    change: Option<((rtk_types::SpaceId, rtk_types::RequestId), [u8; 32])>,
    pub(crate) opened: Option<SecretValue>,
    pub(crate) plaintext: Option<zeroize::Zeroizing<Vec<u8>>>,
    pub(crate) network_allowed: bool,
    pub(crate) revocation_as_of: Timestamp,
    /// The time the plan was made at. What finishes it says the same time as what it signed.
    planned_at: Timestamp,
    /// Set once the destination may have been asked: from then on only what it answered, or a
    /// request that provably never left, is a definite failure.
    calling: Arc<std::sync::atomic::AtomicBool>,
}

impl Prepared {
    /// Whether the use only reads: made again, it changes nothing anywhere.
    fn reads(&self) -> bool {
        self.operation
            .is_some_and(|op| op.effect == EffectClass::E1 && op.safe_idempotent)
    }

    /// The failure of a call of this use. Nobody has to find out what became of a read that was
    /// sent and not answered: it is made again.
    pub(crate) fn failure(&self, received: &Received, effect: &UseEffect, error: Error) -> Error {
        if !self.reads() {
            received.failure(effect, error)
        } else if matches!(error.outcome, Outcome::OutcomeUnknown { .. }) {
            Error::new(Outcome::TargetUnavailable, crate::net::READ_UNANSWERED)
        } else {
            error
        }
    }
}

/// What admission decided.
enum Admitted {
    /// Eligible for a fresh guest. Only the passport nonce was consumed.
    Start,
    /// A reserve-only preflight found this use's winner or its bound attempt already held here.
    Ready,
    Reserved,
    /// Proceed with the use.
    Use(Box<AdmittedUse>, Option<Bound>),
    /// Resume a bound E2/E3 use without a new spend.
    Resume(UseClass, Bound, Box<AttemptBinding>),
    /// Answer from the stored result of a finished attempt, released under this class, charged or
    /// not.
    Answer(Box<UseAnswer>, UseClass, bool),
    /// A sequenced preflight passed: reserve at the space's register first.
    Reserve(ReserveRequest),
}

/// The journaled effect an E2/E3 use is bound to: its external key and the presenting attempt.
#[derive(Clone, Copy)]
pub(crate) struct Bound {
    key: [u8; 32],
    attempt: AttemptId,
    refused: bool,
}

/// How long after its scheduled emission an open release may take to commit before a delivery
/// queued behind it gives up.
const BARRIER_SETTLES: std::time::Duration = std::time::Duration::from_secs(2);

fn bound(request: &UseRequest) -> Option<Bound> {
    match request.effect {
        UseEffect::Journaled {
            attempt_id,
            ext_key,
            ..
        } => Some(Bound {
            key: ext_key.0,
            attempt: attempt_id,
            refused: false,
        }),
        UseEffect::Internal => None,
    }
}

// External bindings survive a fresh passport. An internal reservation belongs to its nonce.
fn debit_key(request: &UseRequest) -> Result<[u8; 32]> {
    match bound(request) {
        Some(effect) => Ok(rtk_crypto::sha256(&effect.key)),
        None => passport_id(request),
    }
}

fn passport_id(request: &UseRequest) -> Result<[u8; 32]> {
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
        &request.cell_key,
        &request.nonce,
    ))?))
}

impl Txn<'_> {
    /// A retryable admission may outlive its owner. Once its generation
    /// ends, close it in the same transaction without refunding the ordinal.
    pub(crate) fn close_ended_debits(
        &mut self,
        custodian: &Custodian,
        state: &crate::state::State,
    ) -> Result<()> {
        for (key, entry) in &state.open_uses {
            if self.open_use(key).is_none() {
                continue;
            }
            if self.handle(&entry.handle).is_some_and(|record| {
                !record.revoked
                    && record.envelope.is_some()
                    && entry
                        .scope
                        .is_some_and(|scope| scope.generation == record.state.held_generation())
            }) {
                continue;
            }
            if entry.attempt.is_none() {
                // An internal reservation has no executing owner yet. An
                // admitted internal call still owns its own completion.
                if self.preflight(key).is_some_and(|p| p.internal.is_some()) {
                    self.remove_preflight(*key);
                    self.finalize_debit(
                        custodian,
                        *key,
                        Some(Outcome::SecretUseDenied { reason: None }),
                        false,
                    )?;
                }
                continue;
            }
            let Some((external, binding)) = state.attempts.iter().find(|(external, binding)| {
                binding.handle == entry.handle && rtk_crypto::sha256(*external) == *key
            }) else {
                continue;
            };
            // An admitted call still running owns its own final result.
            if custodian
                .inner
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(external)
            {
                continue;
            }
            let outcome = match binding.stage {
                AttemptStage::Journaled => Outcome::SecretUseDenied { reason: None },
                _ => Outcome::OutcomeUnknown { reason: None },
            };
            self.finalize_debit(custodian, *key, Some(outcome), false)?;
        }
        Ok(())
    }

    fn finalize_debit(
        &mut self,
        custodian: &Custodian,
        key: [u8; 32],
        outcome: Option<Outcome>,
        echo: bool,
    ) -> Result<Signed<UseLedgerEntry>> {
        let mut entry = self
            .open_use(&key)
            .cloned()
            .ok_or_else(|| Error::denied("missing use debit"))?;
        entry.outcome = outcome;
        entry.echo_detected = echo;
        let signed = self.record(&custodian.inner.keys, entry)?;
        // Failed verification probes are reported in aggregate by the gate.
        if !signed.statement.use_name.ends_with(":verify")
            && let Some(scope) = signed.statement.scope
        {
            self.put_unposted(signed.statement.seq, scope.principal);
        }
        self.remove_open_use(key);
        Ok(signed)
    }
}

fn refused(outcome: Outcome, ledger: Option<Signed<UseLedgerEntry>>) -> UseAnswer {
    UseAnswer {
        result: UseResult::Refused(outcome),
        ledger,
        reserve: None,
        retry_ready: false,
        before_call: false,
    }
}

fn transport_failure(
    error: Error,
    ledger: Signed<UseLedgerEntry>,
    bound: Option<Bound>,
) -> UseAnswer {
    let retry_ready = bound.is_some_and(|b| matches!(b.failed(&error), AttemptStage::RetryReady));
    UseAnswer {
        retry_ready,
        ..refused(error.outcome, Some(ledger))
    }
}

fn destination_label(destination: &Destination) -> String {
    match destination {
        Destination::Origin { origin, .. } => origin.clone(),
        Destination::Executable { digest, .. } => {
            format!(
                "executable sha256:{}",
                data_encoding::HEXLOWER.encode(digest)
            )
        }
    }
}

fn request_digest(
    request: &UseRequest,
    content: Option<&[u8]>,
    policy: [u8; 32],
) -> Result<[u8; 32]> {
    let content = content.map(rtk_crypto::sha256);
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.secret.use-binding",
        &(
            &request.handle,
            &request.use_name,
            &request.parameters,
            content,
            policy,
        ),
    )?)
}

/// [`request_digest`] of a request that changes who may do what: what the person said yes to. An SDK
/// adds something of its own to each attempt of it, and a repeated one is still the same use.
fn change_digest(request: &UseRequest, change: [u8; 32], policy: [u8; 32]) -> Result<[u8; 32]> {
    let mut parameters: crate::adapter::ParamMap =
        rtk_codec::from_slice_with_limits(&request.parameters, PARAM_LIMITS)
            .map_err(|_| outside())?;
    parameters.remove("content_sha256");
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.secret.change-binding",
        &(
            &request.handle,
            &request.use_name,
            &parameters,
            change,
            policy,
        ),
    )?)
}

impl Custodian {
    /// Recover spent uses before accepting requests. A journaled but unsent call
    /// can still resume. An interrupted E3 call must never be sent again.
    pub(crate) async fn settle_open_uses(&self) -> Result<()> {
        self.transact(|txn, durable| {
            if durable.state.open_uses.is_empty() {
                return Ok(());
            }
            let mut unfinished: std::collections::BTreeSet<_> =
                durable.state.open_uses.keys().copied().collect();
            for (key, binding) in &durable.state.attempts {
                let debit = rtk_crypto::sha256(key);
                if !unfinished.contains(&debit) {
                    continue;
                }
                if binding.release.is_none()
                    && (matches!(
                        binding.stage,
                        AttemptStage::Journaled | AttemptStage::RetryReady
                    ) || (binding.class == ExternalClass::E2
                        && matches!(binding.stage, AttemptStage::Calling)))
                {
                    unfinished.remove(&debit);
                    continue;
                }
                if matches!(binding.stage, AttemptStage::Calling)
                    && let Some(current) = txn.attempt_mut(key)
                {
                    current.stage = AttemptStage::OutcomeUnknown;
                }
            }
            for key in unfinished {
                if txn.preflight(&key).is_some_and(|p| p.internal.is_some()) {
                    continue;
                }
                txn.finalize_debit(
                    self,
                    key,
                    Some(Outcome::OutcomeUnknown { reason: None }),
                    false,
                )?;
            }
            txn.close_ended_debits(self, &durable.state)
        })
        .await
    }

    /// `secret.use`. Every refusal is a typed answer; nothing here returns the value.
    pub async fn use_secret(&self, call: UseCall) -> UseAnswer {
        self.submit_use(call, None).await
    }

    /// A local gate stays on this use's connection for the readiness check.
    /// The original passport, cell and admission locks never leave this task.
    pub async fn use_with_gate(
        &self,
        call: UseCall,
        gate: oneshot::Sender<crate::cells::GateReply>,
    ) -> UseAnswer {
        self.submit_use(call, Some(gate)).await
    }

    async fn submit_use(
        &self,
        call: UseCall,
        gate: Option<oneshot::Sender<crate::cells::GateReply>>,
    ) -> UseAnswer {
        let (send, receive) = oneshot::channel();
        {
            let mut tasks = self
                .inner
                .use_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while tasks.try_join_next().is_some() {}
            if tasks.len() >= crate::serve::MAX_CONNECTIONS {
                return refused(Outcome::Overloaded, None);
            }
            let custodian = self.clone();
            // A spawned use does not inherit the caller's per-poll diagnostics scope.
            let context = rtk_env::log::Context::current().sealed();
            tasks.spawn(context.scope(async move {
                let answer = custodian.use_owned(call, gate).await;
                let _ = send.send(answer);
            }));
        }
        receive
            .await
            .unwrap_or_else(|_| refused(Outcome::OutcomeUnknown { reason: None }, None))
    }

    pub(crate) async fn use_owned(
        &self,
        mut call: UseCall,
        gate: Option<oneshot::Sender<crate::cells::GateReply>>,
    ) -> UseAnswer {
        match Box::pin(self.use_inner(&mut call, false, gate)).await {
            Ok(Some(answer)) => answer,
            Ok(None) => refused(Outcome::Malformed, None),
            Err(e) if matches!(e.outcome, Outcome::OutcomeUnknown { .. }) => {
                self.in_doubt(e, &call.passport.statement).await
            }
            Err(e) => {
                tracing::debug!(outcome = %e.outcome, reason = e.reason, "secret use refused");
                let ledger = self
                    .record_refusal(&call.passport, e.outcome.clone(), false)
                    .await
                    .ok()
                    .flatten();
                refused(e.outcome, ledger)
            }
        }
    }

    /// While the installed verifiers are out, an earlier write of this custodian waits for them,
    /// and every use stops there. That is in doubt only for the use that the write is about. Any
    /// other never began, and its caller hears so (P8).
    async fn in_doubt(&self, error: Error, request: &UseRequest) -> UseAnswer {
        if error.reason == crate::commit::AWAITING_VERIFIERS {
            let durable = self.inner.durable.lock().await;
            let never_began = match self.inner.store.head(false).await {
                Ok(Some(head)) => durable.never_began(
                    self.keys(),
                    head,
                    request,
                    bound(request).map(|bound| bound.key),
                ),
                _ => Ok(false),
            };
            if matches!(never_began, Ok(true)) {
                return UseAnswer {
                    before_call: true,
                    ..refused(Outcome::SecretBudgetUnreachable, None)
                };
            }
        }
        refused(error.outcome, None)
    }

    pub(crate) async fn record_denial(
        &self,
        passport: &Signed<UseRequest>,
    ) -> Result<Signed<UseLedgerEntry>> {
        let request = &passport.statement;
        if !request.parameters.is_empty() || request.effect != UseEffect::Internal {
            return Err(Error::malformed(
                "a refusal cannot carry an effect or parameters",
            ));
        }
        self.record_refusal(passport, outside().outcome, true)
            .await?
            .ok_or_else(|| Error::denied("refused use has no authenticated caller or handle"))
    }

    async fn record_refusal(
        &self,
        passport: &Signed<UseRequest>,
        outcome: Outcome,
        gate_refused: bool,
    ) -> Result<Option<Signed<UseLedgerEntry>>> {
        let request = &passport.statement;
        if passport.verify(&request.cell_key).is_err() {
            return Ok(None);
        }
        self.transact(|txn, durable| {
            let Some(cell) = durable
                .state
                .cells
                .values()
                .find(|cell| cell.key == request.cell_key && !cell.destroyed)
            else {
                return Ok(None);
            };
            if gate_refused {
                let now = self.now();
                txn.passports_mut().redeem(
                    passport,
                    &attestation(cell, now),
                    cell.principal,
                    request.request_id,
                    now,
                )?;
            }
            let Some(record) = txn.handle(&request.handle) else {
                return Ok(None);
            };
            if gate_refused
                && (record.space != request.space
                    || !record
                        .bundle
                        .policy
                        .recipients
                        .iter()
                        .any(|r| r.principal == cell.principal))
            {
                return Err(Error::denied("refusal for another recipient or space"));
            }
            let mut entry = record.refusal(
                cell.principal,
                request.on_behalf_of,
                &request.use_name,
                outcome.clone(),
                self.now(),
            );
            entry.attempt = bound(request).map(|b| b.attempt);
            let signed = txn.record(&self.inner.keys, entry)?;
            if gate_refused {
                txn.put_unposted(signed.statement.seq, cell.principal);
            }
            Ok(Some(signed))
        })
        .await
    }

    async fn before_start(&self, call: &UseCall, outcome: Outcome) -> Result<Option<UseAnswer>> {
        let ledger = self
            .record_refusal(&call.passport, outcome.clone(), false)
            .await?;
        Ok(Some(UseAnswer {
            before_call: true,
            ..refused(outcome, ledger)
        }))
    }

    /// A sequenced use's every check without the use (§7.11 `sequenced`): `None` when this
    /// use's winner or its bound attempt is already held here, otherwise the use's answer — a
    /// refusal, or `reserve` once the passport waits for its spend-register winner. Nothing is
    /// performed; the use that follows rechecks everything.
    pub async fn preflight_reserve(&self, mut call: UseCall) -> Result<Option<UseAnswer>> {
        match Box::pin(self.use_inner(&mut call, true, None)).await {
            Ok(answer) => Ok(answer),
            Err(e) if matches!(e.outcome, Outcome::OutcomeUnknown { .. }) => {
                Ok(Some(self.in_doubt(e, &call.passport.statement).await))
            }
            Err(e) => {
                let ledger = self
                    .record_refusal(&call.passport, e.outcome.clone(), false)
                    .await
                    .ok()
                    .flatten();
                Ok(Some(refused(e.outcome, ledger)))
            }
        }
    }

    /// The use's answer; `None` only for a reserve-only preflight that needs no reservation.
    async fn use_inner(
        &self,
        call: &mut UseCall,
        reserve_only: bool,
        mut gate: Option<oneshot::Sender<crate::cells::GateReply>>,
    ) -> Result<Option<UseAnswer>> {
        let request = call.passport.statement.clone();
        // A sequenced count's authority is this custodian's own verified replay of the space;
        // no signed winner from anyone else is accepted (§6.13: the broker takes no part).
        if call.register.is_some() {
            return Err(Error::denied("a caller-supplied register winner"));
        }
        let _in_flight = if let Some(bound) = bound(&request) {
            Some(
                crate::settle::InFlight::hold(&self.inner, bound.key)
                    .map_err(|_| Error::from(Outcome::Overloaded))?,
            )
        } else {
            None
        };
        let now = self.now();
        let content = call.content.as_ref().map(|c| c.as_slice());
        let (record, cell_id, principal) = self
            .read(|state, _| {
                let record = state
                    .handles
                    .get(&request.handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
                self.check_feed(&record, now)?;
                let (cell_id, principal) = state
                    .cells
                    .iter()
                    .find(|(_, c)| c.key == request.cell_key)
                    .map(|(id, cell)| (*id, cell.principal))
                    .ok_or_else(|| Error::denied("passport cell is not attested here"))?;
                Ok((record, cell_id, principal))
            })
            .await?;
        let mut prepared = self
            .prepare_use(&record, principal, &request, content, &call.facts, now)
            .await?;
        let deadline = tokio::time::Instant::now() + crate::cells::START_BUDGET;
        let _place = if prepared.clause.form.is_veiled() {
            let Ok(place) = self.inner.veiled.places.try_acquire() else {
                return self.before_start(call, Outcome::Overloaded).await;
            };
            Some(place)
        } else {
            None
        };
        // One cell has one ordered release channel. Queue its charged uses before
        // admission so a live release barrier is never reported as a policy refusal.
        let needs_release = record.bundle.policy.high_value
            || record.bundle.policy.require_charged
            || prepared.clause.charged
            || prepared.clause.form.is_veiled()
            || prepared.operation.is_some_and(|op| op.predicate.is_some())
            || prepared
                .adapter
                .as_ref()
                .is_some_and(|adapter| adapter.manifest().id == "assertion-exchange");
        let cell_lock = if needs_release {
            let mut cells = self
                .inner
                .cell_uses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cells.retain(|_, value| value.strong_count() != 0);
            let key = request.cell_key.to_bytes();
            Some(match cells.get(&key).and_then(std::sync::Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(tokio::sync::Mutex::new(()));
                    cells.insert(key, Arc::downgrade(&lock));
                    lock
                }
            })
        } else {
            None
        };
        let _cell_use = match &cell_lock {
            Some(lock) if prepared.clause.form.is_veiled() => {
                let Ok(guard) = tokio::time::timeout_at(deadline, lock.lock()).await else {
                    return self.before_start(call, Outcome::CapabilityAbsent).await;
                };
                Some(guard)
            }
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let mut now = self.now();
        let mut reserved = false;
        // The use task owns the permit through the scheduled release, even
        // when the program exits early or the caller stops waiting.
        let mut _core = None;
        let admitted = loop {
            let admission = self
                .admit_use(
                    call,
                    &request,
                    content,
                    &prepared,
                    record.version,
                    cell_id,
                    now,
                    reserve_only,
                )
                .await?;
            if matches!(admission, Admitted::Reserved) && !reserved {
                reserved = true;
                continue;
            }
            if !matches!(admission, Admitted::Start) {
                break admission;
            }
            let Destination::Executable { digest, .. } = &prepared.clause.destination else {
                return Err(Error::denied("veiled use needs an executable destination"));
            };
            // A one-message transport cannot authorize a real guest. Only
            // the in-process test stand-in can run without a live gate.
            if gate.is_none()
                && !matches!(self.inner.cells.status(), crate::TCellStatus::TestBackend)
            {
                return self.before_start(call, Outcome::CapabilityAbsent).await;
            }
            let Some((ready, permit)) = self
                .inner
                .cells
                .start(digest, &self.inner.veiled, deadline)
                .await
            else {
                return self.before_start(call, Outcome::CapabilityAbsent).await;
            };
            if let Some(gate) = gate.take() {
                match ready.refresh(gate).await {
                    Ok(facts) => {
                        prepared.revocation_as_of = facts.revocation_as_of;
                        call.facts = facts;
                    }
                    Err(outcome) => {
                        drop((ready, permit));
                        return self.before_start(call, outcome).await;
                    }
                }
            }
            _core = Some(permit);
            prepared.ready = Some(ready);
            now = self.now();
        };
        match admitted {
            Admitted::Reserved => Err(Error::unknown("internal admission changed")),
            Admitted::Start => Err(Error::denied("cell not started")),
            Admitted::Ready => Ok(None),
            Admitted::Answer(answer, class, charged) => {
                if let UseResult::Done { output, .. } = &answer.result {
                    let provenance = output_provenance(class, &record, charged, output);
                    self.deliver_into_cell(cell_id, &record, provenance).await?;
                }
                // A charged predicate refused for capacity was never sent; the constant `sealed`
                // answer still comes at the probe's scheduled time (Appendix G AT-G4).
                if let (Some(predicate), UseResult::Refused(Outcome::SecretBudgetExhausted)) = (
                    prepared.operation.and_then(|op| op.predicate),
                    &answer.result,
                ) {
                    tokio::time::sleep(std::time::Duration::from_millis(predicate.delay_ms)).await;
                }
                Ok(Some(*answer))
            }
            Admitted::Reserve(reserve) => Ok(Some(UseAnswer {
                result: UseResult::Refused(Outcome::SecretBudgetUnreachable),
                ledger: None,
                reserve: Some(reserve),
                retry_ready: false,
                before_call: true,
            })),
            // An earlier call of this attempt may have reached the destination.
            Admitted::Resume(class, bound, binding) => self
                .resume_attempt(
                    &record, &request, prepared, cell_id, class, bound, *binding, now,
                )
                .await
                .map(Some)
                .map_err(|error| Error::unknown(error.reason)),
            Admitted::Use(admitted, attempt) => {
                let calling = prepared.calling.clone();
                let result = self
                    .perform_use(
                        &record, &request, prepared, cell_id, *admitted, attempt, now,
                    )
                    .await
                    .map(Some)
                    // What fails here is this custodian's own record of the use, such as a store that
                    // another holder took over. It says nothing of what the destination did.
                    .map_err(|error| {
                        if calling.load(std::sync::atomic::Ordering::Acquire) {
                            Error::unknown(error.reason)
                        } else {
                            error
                        }
                    });
                match result {
                    Ok(answer) => Ok(answer),
                    Err(error) => {
                        // Only the admitted owner can close this debit. A failed
                        // authentication of a retry must never consume it.
                        let signed = self
                            .transact(|txn, _| {
                                txn.finalize_debit(
                                    self,
                                    debit_key(&request)?,
                                    Some(error.outcome.clone()),
                                    false,
                                )
                            })
                            .await;
                        // Fencing may prevent even the record of this failure.
                        // Preserve the original uncertainty for the caller.
                        Ok(Some(refused(error.outcome, signed.ok())))
                    }
                }
            }
        }
    }

    /// Steps before admission that need no lock: the clause, the adapter's typed plan (an
    /// operation or parameter outside the schema fails its grammar), the content binding, the
    /// decryption pre-check, and the destination against the network policy.
    async fn prepare_use(
        &self,
        record: &HandleRecord,
        principal: rtk_types::PrincipalId,
        request: &UseRequest,
        content: Option<&[u8]>,
        facts: &crate::protocol::GateFacts,
        now: Timestamp,
    ) -> Result<Prepared> {
        let policy = &record.bundle.policy;
        let clause = policy.clause(&request.use_name)?.clone();
        self.check_bridge_uses(std::slice::from_ref(&clause))?;
        let params: crate::adapter::ParamMap =
            rtk_codec::from_slice_with_limits(&request.parameters, PARAM_LIMITS)
                .map_err(|_| outside())?;
        let mut prepared = Prepared {
            scope: record.scope(principal),
            ready: None,
            #[cfg(feature = "egress-proxy")]
            contained: None,
            model_reservation: facts.model_reservation.clone(),
            adapter: None,
            operation: None,
            params,
            content: None,
            plan: None,
            plan_error: None,
            change: None,
            domain: String::new(),
            decryption: None,
            opened: None,
            plaintext: None,
            network_allowed: true,
            revocation_as_of: facts.revocation_as_of,
            clause,
            planned_at: now,
            calling: Default::default(),
        };
        if matches!(prepared.clause.form, UseForm::Contained { .. }) {
            #[cfg(feature = "egress-proxy")]
            {
                let parsed = content
                    .filter(|bytes| {
                        crate::adapter::schema::content_digest(&prepared.params)
                            .is_ok_and(|hash| hash == rtk_crypto::sha256(bytes))
                    })
                    .ok_or_else(outside)
                    .and_then(|bytes| {
                        crate::sidecar::ContainedPlan::decode(bytes, &prepared.clause)
                    });
                match parsed {
                    Ok(plan) => {
                        prepared.network_allowed =
                            self.destination_allowed(&plan.request.origin).await;
                        prepared.contained = Some(plan);
                    }
                    Err(error) => prepared.plan_error = Some(error),
                }
            }
            #[cfg(not(feature = "egress-proxy"))]
            {
                prepared.plan_error = Some(Outcome::CapabilityAbsent.into());
            }
            return Ok(prepared);
        }
        let UseForm::Bound {
            adapter,
            operation,
            domain,
        } = &prepared.clause.form
        else {
            return Ok(prepared);
        };
        let Some(bound) = self.inner.adapters.get(adapter).cloned() else {
            return Ok(prepared);
        };
        prepared.domain = domain.clone();
        let manifest = bound.manifest();
        if domain != manifest.domain {
            prepared.plan_error = Some(outside());
        }
        #[cfg(feature = "adapter-llm")]
        if matches!(manifest.id, "openai" | "anthropic") {
            if let Some(reservation) = prepared.model_reservation.as_ref() {
                if let Err(error) = reservation.verify(request, &prepared.params) {
                    prepared.plan_error = Some(error);
                }
            } else {
                prepared.plan_error = Some(Outcome::BudgetDenied.into());
            }
        }
        let Ok(op) = manifest.operation(operation) else {
            prepared.adapter = Some(bound);
            return Ok(prepared);
        };
        prepared.operation = Some(op);
        let content_ok = match (op.content_max, content) {
            (None, None) => true,
            (Some(max), Some(bytes)) => {
                bytes.len() as u64 <= max
                    && crate::adapter::schema::content_digest(&prepared.params)
                        .is_ok_and(|d| d == rtk_crypto::sha256(bytes))
            }
            _ => false,
        };
        let (ext_key, fence) = match request.effect {
            UseEffect::Journaled {
                ext_key,
                claim_generation,
                ..
            } => (Some(ext_key), claim_generation),
            UseEffect::Internal => (None, None),
        };
        if content_ok && prepared.plan_error.is_none() {
            prepared.content = content.map(<[u8]>::to_vec);
            let input = PlanInput {
                model_reservation: prepared.model_reservation.as_ref(),
                operation: op,
                params: &prepared.params,
                content,
                clause: &prepared.clause,
                domain,
                caller: rtk_types::PrincipalId::from_bytes([0; 16]),
                now,
                expires: policy.expires,
                ext_key,
                fence,
            };
            let planner = bound.clone();
            let params = input.params.clone();
            let content = input.content.map(<[u8]>::to_vec);
            let clause = input.clause.clone();
            let domain = input.domain.to_owned();
            let expires = input.expires;
            let model_reservation = input.model_reservation.cloned();
            let planned = self
                .compute(move || {
                    planner.plan(&PlanInput {
                        model_reservation: model_reservation.as_ref(),
                        operation: op,
                        params: &params,
                        content: content.as_deref(),
                        clause: &clause,
                        domain: &domain,
                        caller: rtk_types::PrincipalId::from_bytes([0; 16]),
                        now,
                        expires,
                        ext_key,
                        fence,
                    })
                })
                .await?;
            match planned {
                #[cfg(feature = "adapter-platform")]
                Ok(Plan::Platform(mut plan)) => {
                    plan.serve(crate::adapter::platform::minted::Parent {
                        handle: policy.handle,
                        generation: policy.generation,
                        lineage: record.lineage,
                        policy: policy.digest()?,
                    });
                    prepared.plan = Some(Plan::Platform(plan));
                }
                Ok(plan) => prepared.plan = Some(plan),
                Err(error) => prepared.plan_error = Some(error),
            }
        }
        // A request that changes who may do what runs on a person's word about it, and on no other.
        #[cfg(feature = "adapter-aws")]
        if let Some(Plan::Aws(plan)) = &prepared.plan
            && let Some(change) = &plan.change
        {
            match self
                .change_ceremony(
                    change,
                    record,
                    principal,
                    request,
                    &destination_label(&prepared.clause.destination),
                    facts.confirmed.as_deref(),
                    now,
                )
                .await
            {
                Ok(()) => {
                    prepared.change =
                        Some(((request.space, request.request_id), change.digest()?));
                }
                Err(error) => {
                    prepared.plan = None;
                    prepared.plan_error = Some(error);
                }
            }
        }
        // A person decides about each token before anything is spent on it.
        #[cfg(feature = "adapter-cloud")]
        if let Some(Plan::Assertion(plan)) = &mut prepared.plan {
            match self
                .issuance_ceremony(plan, record, principal, &prepared.clause, now)
                .await
            {
                Ok(confirmed) => plan.ceremony = Some(confirmed),
                Err(error) => prepared.plan_error = Some(error),
            }
        }
        if let (Some(Plan::Decrypt(ciphertext)), Some(envelope)) =
            (&prepared.plan, &record.envelope)
        {
            let value = self.open_envelope(envelope.clone(), policy.clone()).await?;
            let ciphertext = ciphertext.clone();
            let domain = domain.clone();
            let (value, outcome, plain) = self
                .compute(move || {
                    let (outcome, plain) =
                        crate::adapter::decrypt_check(manifest, &value, &ciphertext, &domain);
                    (value, outcome, plain)
                })
                .await?;
            prepared.decryption = Some(outcome);
            prepared.plaintext = plain;
            prepared.opened = Some(value);
        }
        if prepared.plan.as_ref().is_some_and(Plan::uses_network)
            && let Destination::Origin { origin, .. } = &prepared.clause.destination
        {
            prepared.network_allowed = self.destination_allowed(origin).await;
        }
        #[cfg(feature = "adapter-http")]
        if prepared.plan.is_some()
            && prepared.network_allowed
            && manifest.id == "shlink"
            && matches!(prepared.params.get("hosting"), Some(rtk_secrets::policy::Parameter::Text(mode)) if mode=="shared-operator")
            && let Destination::Origin {
                origin,
                identity_pin,
            } = &prepared.clause.destination
        {
            let listed = match (
                self.network(Some(*identity_pin)),
                rtk_net::Origin::parse(origin),
            ) {
                (Some(network), Ok(origin)) => {
                    rtk_links::shortener::listed(&network, &origin).await
                }
                _ => false,
            };
            if !listed {
                prepared.plan = None;
                prepared.plan_error = Some(Error::new(
                    Outcome::SecretUseDenied {
                        reason: Some(rtk_types::SecretUseDeniedReason::UnlistedShlink),
                    },
                    "Shlink version unavailable or unlisted for shared use",
                ));
            }
        }
        prepared.adapter = Some(bound);
        Ok(prepared)
    }

    /// Open this custodian's envelope on the compute pool.
    pub(crate) async fn open_envelope(
        &self,
        envelope: rtk_proto::SecretEnvelope,
        policy: rtk_secrets::policy::UsePolicy,
    ) -> Result<SecretValue> {
        // A worker must not own Inner (and therefore its own ComputePool); that would make
        // final cancellation drop/join the pool from one of the pool's worker threads.
        let keys = self.inner.keys.clone();
        let envelope = self.current_envelope(envelope, &policy).await?;
        self.compute(move || envelope::open(&keys, &envelope, &policy))
            .await?
    }

    /// `envelope`, or the one held here in its place for the same policy: a rotation of this
    /// custodian's key sealed the value again, while a caller may still have the envelope as it
    /// was delivered (§4.5).
    pub(crate) async fn current_envelope(
        &self,
        envelope: rtk_proto::SecretEnvelope,
        policy: &rtk_secrets::policy::UsePolicy,
    ) -> Result<rtk_proto::SecretEnvelope> {
        if !self
            .inner
            .keys
            .earlier_keys()
            .contains(&envelope.custodian_key)
        {
            return Ok(envelope);
        }
        let original = rtk_crypto::sha256(&rtk_codec::to_vec(&envelope)?);
        self.read(|state, _| {
            if let Some(held) = state.deferred.get(&policy.handle)
                && held.policy == *policy
                && held.original == original
            {
                return Ok(Some(held.envelope.clone()));
            }
            Ok(state
                .handles
                .get(&policy.handle)
                .filter(|held| held.bundle.policy == *policy)
                .and_then(|held| held.envelope.clone()))
        })
        .await?
        .ok_or_else(|| {
            Error::new(
                Outcome::DecryptFailed,
                "sealed to a key this custodian rotated away from",
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn admit_use(
        &self,
        call: &UseCall,
        request: &UseRequest,
        content: Option<&[u8]>,
        prepared: &Prepared,
        version: rtk_secrets::VersionId,
        cell_id: CellId,
        now: Timestamp,
        reserve_only: bool,
    ) -> Result<Admitted> {
        let default_custody = self.custody();
        let withheld = self.conformance_withheld();
        let veiled_available = self.inner.cells.veiled_available();
        let gate_minted = self.inner.bounds.gate_minted_authority_lifetime();
        let keys = &self.inner.keys;
        let passport_key = passport_id(request)?;
        let passport_digest = reserve_passport_digest(&call.passport)?;
        self.transact(|txn, durable| {
            let record = txn
                .handle(&request.handle)
                .cloned()
                .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
            self.check_feed(&record, self.now())?;
            if prepared.ready.is_some() && record.version != version {
                return Err(Error::denied("secret changed during cell startup"));
            }
            let count_epoch = txn.meta().count_epoch;
            let command = epoch_count_command(request, count_epoch)?;
            // The winner this custodian proved for exactly this use's command, if any.
            let register = record
                .spend
                .as_ref()
                .and_then(|log| log.winner(&command))
                .cloned();
            if reserve_only {
                if record.bundle.policy.budget.mode != BudgetMode::Sequenced {
                    return Err(Error::policy("reserve preflight needs a sequenced budget"));
                }
                if register.is_some()
                    || bound(request).is_some_and(|effect| txn.attempt(&effect.key).is_some())
                {
                    return Ok(Admitted::Ready);
                }
            }
            // A version this custodian registered must still be live: activated, not retired,
            // its lineage not frozen (CI-3′, R-IND′).
            if txn.registry().version(record.version).is_some() {
                txn.registry().usable(record.version, now)?;
            }
            let cell = txn
                .cell(&cell_id)
                .cloned()
                .ok_or_else(|| Error::denied("passport cell no longer exists"))?;
            if prepared.scope != record.scope(cell.principal) {
                return Err(Outcome::EpochStale.into());
            }
            let attestation = attestation(&cell, now);
            let custody = if cell.isolated
                && !withheld
                && cell.kind == crate::state::CellKind::Execution
                && !cell.destroyed
                && now < cell.valid_until
            {
                rtk_secrets::custody::Custody {
                    class: rtk_types::CustodianClass::Sc2,
                    basis: rtk_secrets::custody::ClassBasis::Declared,
                }
            } else {
                default_custody
            };
            let preflighted = txn.preflight(&passport_key).cloned();
            let internal = if self.installed() && matches!(request.effect, UseEffect::Internal) {
                Some(rtk_proto::tagged_digest(
                    "ratatoskr.secret.internal-call/1",
                    call,
                )?)
            } else {
                None
            };
            let mut scratch = PassportBook::default();
            let mut real = txn.passports().clone();
            // A sequenced preflight or this same call before boot already consumed
            // the nonce. Recheck the signed passport and current attestation either way.
            let redeemed = prepared.ready.is_some()
                || preflighted.as_ref().is_some_and(|p| {
                    p.handle == request.handle
                        && p.command == command
                        && p.passport == passport_digest
                        && p.internal.is_none_or(|digest| Some(digest) == internal)
                });
            let book = if redeemed { &mut scratch } else { &mut real };
            let passport = book.redeem(
                &call.passport,
                &attestation,
                cell.principal,
                request.request_id,
                now,
            )?;
            *txn.passports_mut() = real;
            let signers = record.signers();
            let verification = PolicyVerification {
                caller_is_agent: call.facts.caller_is_agent,
                relay_signers: &signers,
                now,
                caller: cell.principal,
                holder: request.cell_key.to_bytes(),
                space: request.space,
                relay: false,
                revoked: &call.facts.revoked,
                revocation_as_of: call.facts.revocation_as_of,
            };
            let (credential, root) =
                record.credential(call.token.clone(), cell.principal, &call.facts.revoked)?;
            let verified = credential.verify(root, &verification)?;
            if verified.policy() != &record.bundle.policy {
                return Err(Error::denied("token names another policy"));
            }
            let policy = verified.policy();
            let digest = match prepared.change {
                Some((_, change)) => change_digest(request, change, policy.digest()?)?,
                None => request_digest(request, content, policy.digest()?)?,
            };
            let reflection = txn.reflection().clone();
            let twin = record.twin.and_then(|_| txn.twin(&request.handle).cloned());
            if let Some(pair) = &record.bundle.pair
                && pair.proof.statement.second == request.handle
            {
                return Err(Error::denied("a companion cannot be used alone"));
            }
            let paired = prepared.clause.class == UseClass::Mediated(MraClass::Mra2);
            if paired {
                let issuer = record
                    .bundle
                    .pair
                    .as_ref()
                    .map(|p| p.proof.statement.issuer.as_str());
                if !self.twin_reviewed(&prepared.clause, issuer) {
                    return Err(Outcome::CapabilityAbsent.into());
                }
                if policy.require_charged
                    || prepared.clause.charged
                    || (policy.high_value && twin.as_ref().is_some_and(|g| g.fallback()))
                {
                    return Err(Error::denied("no reviewed charged twin projection"));
                }
                if issuer.is_none()
                    || !twin.as_ref().is_some_and(|gate| {
                        gate.matches(&prepared.clause, record.lineage, policy.creator)
                    })
                {
                    return Err(Outcome::TwinNotIndependent.into());
                }
            }
            let adapter_admission = prepared.adapter.as_ref().map(|adapter| {
                let reviewed = paired || self.inner.adapters.reviewed(adapter.manifest());
                let mut admitted = admission(
                    adapter.as_ref(),
                    reviewed,
                    prepared,
                    &reflection,
                    twin.as_ref(),
                );
                admitted.issuer_can_mint_twin =
                    paired || self.twin_reviewed(&prepared.clause, None);
                admitted
            });
            let grant = match &call.facts.grant {
                Some(g) => Some(g.verify(
                    record.bundle.root.as_ref().unwrap_or(&record.bundle.policy),
                    now,
                )?),
                None => None,
            };
            #[cfg(feature = "adapter-cloud")]
            if matches!(&prepared.plan, Some(Plan::Assertion(plan)) if plan.ceremony.is_none()) {
                // Refused before the use is counted: nobody decided about this token.
                return Err(prepared.plan_error.as_ref().map_or_else(
                    || Outcome::CeremonyRequired.into(),
                    |error| Error::new(error.outcome.clone(), error.reason),
                ));
            }
            let me = keys.named_in(policy);
            let count_slice = policy
                .budget
                .slices
                .iter()
                .find(|s| s.custodian == me)
                .map_or(SliceId([0; 16]), |s| s.id);
            let operation_effect = if matches!(prepared.clause.form, UseForm::Contained { .. }) {
                // Unrestricted HTTP may act even on GET; E3 is the undeclared-effect default.
                EffectClass::E3
            } else {
                prepared.operation.map_or(EffectClass::E1, |op| op.effect)
            };
            let mut observed_capabilities = self.held_capabilities(&durable.state, &record);
            observed_capabilities.policy_mints |= prepared
                .adapter
                .as_ref()
                .is_some_and(|a| a.manifest().id == "assertion-exchange");
            if prepared.operation.is_some_and(|op| {
                matches!(
                    op.output,
                    Some(
                        rtk_secrets::custody::CryptoOutput::PublicSignature
                            | rtk_secrets::custody::CryptoOutput::AttachedSignature
                    )
                )
            }) {
                observed_capabilities.recognized_kind =
                    Some(if policy.evidence.kind == rtk_types::SecretKind::SshKey {
                        rtk_types::SecretKind::SshKey
                    } else {
                        rtk_types::SecretKind::SigningKey
                    });
            }
            // Checked here once and by nobody else: the caller's right, the stops, the approvals
            // and the attempt's place in the journal (`evidence.rs`).
            self.admit_caller(
                &record,
                crate::evidence::Needed::Use,
                cell.principal,
                &call.facts,
                now,
            )?;
            let resumed = bound(request).is_some_and(|effect| txn.attempt(&effect.key).is_some());
            let journaled = self.journaled(&record, call, cell.principal, resumed, now)?;
            let context = UseContext {
                observed_capabilities: &observed_capabilities,
                operation_effect,
                custody,
                enforcement: call.facts.enforcement,
                custodian: me,
                ledger_owner: keys.ledger_owner(),
                destination: &prepared.clause.destination,
                network_policy_allowed: prepared.network_allowed,
                adapter: adapter_admission.as_ref(),
                contained: {
                    #[cfg(feature = "egress-proxy")]
                    {
                        prepared.contained.as_ref().map(|plan| plan.admission())
                    }
                    #[cfg(not(feature = "egress-proxy"))]
                    {
                        None
                    }
                },
                surface_reviewed: self.inner.adapters.reviews().surface(&prepared.clause),
                decryption: prepared.decryption,
                authority_allowed: true,
                approvals_satisfied: true,
                andon_clear: true,
                journal_acknowledged: journaled,
                revocation_as_of: call.facts.revocation_as_of,
                grant: grant.as_ref(),
                veiled_cell_available: veiled_available,
                count_slice,
                register: register.as_ref(),
                count_epoch,
                leak_slice: record.leak_slice,
                release: release_id(&request.cell_key, &request.nonce)?,
                gate_minted_lifetime: gate_minted,
            };
            let charged_restored = txn.meta().restored_at.is_some();
            let comparisons_closed = comparisons_ended(txn, record.lineage);
            let mut ledger = txn
                .registry()
                .ledgers()
                .get(&record.lineage)
                .cloned()
                .ok_or_else(|| Error::denied("lineage ledger missing"))?;
            let mut state = record.state.clone();
            // E2/E3: a use already bound to this effect's key resumes; it never spends again.
            // The caller proved itself with a fresh passport and a current token above.
            if let Some(bound) = bound(request)
                && let Some(mut binding) = txn.attempt(&bound.key).cloned()
            {
                if binding.handle != request.handle
                    || binding.use_name != request.use_name
                    || binding.request != digest
                    || binding.caller != cell.principal
                {
                    return Err(Error::denied("external key is bound to another use"));
                }
                #[cfg(feature = "test-support")]
                let asked = self.asked(|| {
                    use rtk_secrets::trace::{Input, Step};
                    Input::of_use(Step::Retry, &state, &verified, &passport, &context, &ledger)
                });
                let retry = state.check_retry(&verified, &passport, &context, &ledger, now);
                #[cfg(feature = "test-support")]
                self.answered(asked, &retry, &state, Some(&ledger), now)?;
                if let Err(error) = retry {
                    let signed = txn.record(
                        keys,
                        UseLedgerEntry {
                            receipt: None,
                            readers: crate::state::ledger_readers(&record.bundle.policy),
                            scope: Some(prepared.scope),
                            seq: 0,
                            use_class: Some(prepared.clause.class),
                            handle: request.handle,
                            event: LedgerEvent::Use,
                            use_name: request.use_name.clone(),
                            destination: destination_label(&prepared.clause.destination),
                            stamp: None,
                            at: now,
                            outcome: Some(error.outcome.clone()),
                            reveal_equivalent: prepared.clause.class
                                == UseClass::Mediated(MraClass::Mra4),
                            echo_detected: false,
                            attempt: Some(bound.attempt),
                            on_behalf_of: request.on_behalf_of,
                        },
                    )?;
                    return Ok(Admitted::Answer(
                        Box::new(refused(error.outcome, Some(signed))),
                        prepared.clause.class,
                        false,
                    ));
                }
                let class = context.adapter.map_or(prepared.clause.class, |adapter| {
                    adapter.effective_class(&prepared.clause, record.lineage, policy.creator)
                });
                #[cfg(feature = "adapter-platform")]
                let repeatable = binding.attempt != bound.attempt
                    && binding.release.is_none()
                    && matches!(&prepared.plan,Some(Plan::Platform(p)) if p.duplicate_tolerant());
                #[cfg(not(feature = "adapter-platform"))]
                let repeatable = false;
                let repeatable = repeatable
                    || binding.attempt != bound.attempt
                        && binding.release.is_none()
                        && prepared.operation.is_some_and(|operation| {
                            crate::adapter::repeats(operation, &prepared.params)
                        })
                    // A read took no effect, whether it was answered or not.
                    || binding.release.is_none() && prepared.reads();
                binding.attempt = bound.attempt;
                if let Some(release) = binding.release {
                    // An interrupted charged call never recomputes an observation. Startup
                    // settles open releases; otherwise the reservation stays charged and the
                    // effect must be reconciled through the endpoint's EffectRunner.
                    binding.stage = match txn.releases().stored(release) {
                        Some(output) => AttemptStage::Done {
                            output: output.to_vec(),
                            echo_detected: false,
                        },
                        None => AttemptStage::OutcomeUnknown,
                    };
                }
                let answer = match &binding.stage {
                    AttemptStage::OutcomeUnknown | AttemptStage::Calling if repeatable => {
                        // Besides a read, only a distinct, journaled endpoint attempt can repeat an
                        // explicitly duplicate-tolerant bridge/notify use. The delivery crate owns its
                        // stance and the SDK counts duplicates; this is not an adapter retry.
                        binding.stage = AttemptStage::RetryReady;
                        None
                    }
                    AttemptStage::Done {
                        output,
                        echo_detected,
                    } => Some(UseAnswer {
                        result: UseResult::Done {
                            output: output.clone(),
                            echo_detected: *echo_detected,
                            ledger_ordinal: ordinal(binding.stamp),
                        },
                        ledger: None,
                        reserve: None,
                        retry_ready: false,
                        before_call: false,
                    }),
                    AttemptStage::FailedDefinite { outcome }
                    | AttemptStage::UseRefused { outcome } => Some(refused(outcome.clone(), None)),
                    AttemptStage::ExchangeRetired
                    | AttemptStage::ExchangeRevoked
                    | AttemptStage::OutcomeUnknown => {
                        Some(refused(Outcome::OutcomeUnknown { reason: None }, None))
                    }
                    AttemptStage::Calling if binding.class == ExternalClass::E3 => {
                        binding.stage = AttemptStage::OutcomeUnknown;
                        Some(refused(Outcome::OutcomeUnknown { reason: None }, None))
                    }
                    AttemptStage::Calling | AttemptStage::Journaled | AttemptStage::RetryReady => {
                        // E2's durable idempotency key permits another conditional claim.
                        binding.stage = AttemptStage::RetryReady;
                        None
                    }
                };
                txn.put_attempt(bound.key, binding.clone());
                return Ok(match answer {
                    Some(answer) => {
                        Admitted::Answer(Box::new(answer), class, binding.release.is_some())
                    }
                    None => Admitted::Resume(class, bound, Box::new(binding)),
                });
            }

            if let Some((change, _)) = prepared.change
                && (bound(request).is_none() || txn.changed(change))
            {
                return Err(Error::new(
                    Outcome::CeremonyRequired,
                    "the yes to this change was given for another call",
                ));
            }

            let reserve = internal.filter(|_| {
                !reserve_only && preflighted.as_ref().and_then(|p| p.internal).is_none()
            });
            #[cfg(feature = "test-support")]
            let asked = self.asked(|| {
                use rtk_secrets::trace::{Input, Step};
                let step = match reserve {
                    Some(_) => Step::Reserve,
                    None => Step::Admit,
                };
                Input::of_use(step, &state, &verified, &passport, &context, &ledger)
            });
            let decision = if reserve.is_some() {
                state.reserve_internal(&verified, &passport, &context, &mut ledger, now)
            } else {
                state.admit(&verified, &passport, &context, &mut ledger, now)
            };
            #[cfg(feature = "test-support")]
            self.answered(asked, &decision, &state, Some(&ledger), now)?;
            let decision = decision.map_err(|error| {
                if (error.outcome == outside().outcome
                    || error.reason == "contained request evidence missing")
                    && let Some(planning) = &prepared.plan_error
                {
                    return rtk_secrets::Error::new(planning.outcome.clone(), planning.reason);
                }
                error
            });
            let decision = decision.and_then(|admitted| {
                use rtk_secrets::custody::{CryptoOutput, OutputDisposition};
                if prepared.operation.is_some_and(|op| {
                    matches!(
                        op.output,
                        Some(CryptoOutput::PublicSignature | CryptoOutput::PublicDecryption)
                    )
                }) && admitted.output() != Some(OutputDisposition::ReturnPublic)
                {
                    return Err(rtk_secrets::Error::new(
                        Outcome::SecretUseDenied { reason: None },
                        "Tier-L cryptographic output stays at the gate",
                    ));
                }
                if admitted.charged() && !prepared.clause.form.is_veiled() {
                    let required = prepared
                        .operation
                        .ok_or_else(|| {
                            rtk_secrets::Error::new(
                                Outcome::BoundViolated {
                                    parameter: rtk_types::Param::QL,
                                },
                                "charged projection exceeds its declared alphabet",
                            )
                        })?
                        .charged_alphabet()
                        .map_err(|e| rtk_secrets::Error::new(e.outcome, e.reason))?;
                    if admitted.response_alphabet().factor() < required.factor() {
                        return Err(rtk_secrets::Error::new(
                            Outcome::BoundViolated {
                                parameter: rtk_types::Param::QL,
                            },
                            "charged projection exceeds its declared alphabet",
                        ));
                    }
                }
                if charged_restored && admitted.charged() {
                    // A restored custodian cannot show its leakage ledger complete.
                    Err(rtk_secrets::Error::new(
                        Outcome::BoundViolated {
                            parameter: rtk_types::Param::QL,
                        },
                        "restored custodian: leakage ledger unverifiable",
                    ))
                } else if comparisons_closed && admitted.candidate_comparisons() > 0 {
                    // After a detected restore the restored count admits comparisons that may
                    // already have been made: they ended with the restore.
                    Err(rtk_secrets::Error::new(
                        Outcome::BoundViolated {
                            parameter: rtk_types::Param::NTry,
                        },
                        "comparisons ended",
                    ))
                } else {
                    Ok(admitted)
                }
            });
            // What this answer would add to the cell, and what the cell supplies toward the
            // destination, are settled before anything is sent (CI-1′).
            let mut supplied = None;
            let decision = decision.and_then(|admitted| {
                if prepared.clause.form.is_veiled() {
                    return Ok(admitted);
                }
                let mut ledgers =
                    std::collections::BTreeMap::from([(record.lineage, ledger.clone())]);
                let releases = txn.releases();
                let sources = charge_sources(releases, cell_id, record.lineage, me)
                    .map_err(|e| rtk_secrets::Error::new(e.outcome, e.reason))?;
                for id in sources.keys().filter(|id| **id != record.lineage) {
                    if let Some(held) = txn.registry().ledgers().get(id) {
                        ledgers.insert(*id, held.clone());
                    }
                }
                releases.check_delivery(
                    cell_id,
                    cell.fence,
                    record.lineage,
                    output_provenance(admitted.class(), admitted.charged()),
                    &ledgers,
                    &sources,
                )?;
                if matches!(prepared.clause.destination, Destination::Origin { .. }) {
                    releases.supply(
                        cell_id,
                        cell.fence,
                        admitted.release(),
                        prepared.clause.supplied(),
                        &sources,
                        &mut ledgers,
                    )?;
                }
                supplied = Some(ledgers);
                Ok(admitted)
            });
            match decision {
                // Unreachable: without its winner a sequenced use stops at its spend.
                Ok(_) if reserve_only => Err(Error::denied("reserve preflight admitted a use")),
                // Keep the tentative count and release reservation local until the
                // guest is ready. Never boot for a refusal, retry or register preflight.
                Ok(_) if prepared.clause.form.is_veiled() && prepared.ready.is_none() => {
                    Ok(Admitted::Start)
                }
                Ok(admitted) => {
                    if let Some(preflight) = &preflighted
                        && preflight.handle == request.handle
                    {
                        txn.remove_preflight(passport_key);
                    }
                    let lineage = record.lineage;
                    if let Some(r) = txn.handle_mut(&request.handle) {
                        r.state = state;
                    }
                    let changed = supplied
                        .unwrap_or_else(|| std::collections::BTreeMap::from([(lineage, ledger)]));
                    txn.registry_mut().ledgers_mut().extend(changed);
                    let bound = bound(request);
                    if let (Some(bound), UseEffect::Journaled { class, .. }) =
                        (bound, request.effect)
                    {
                        txn.put_attempt(
                            bound.key,
                            AttemptBinding {
                                release: admitted.charged().then_some(admitted.release()),
                                handle: request.handle,
                                use_name: request.use_name.clone(),
                                caller: cell.principal,
                                class,
                                attempt: bound.attempt,
                                request: digest,
                                stamp: admitted.count(),
                                stage: AttemptStage::Journaled,
                                settlement_url: None,
                                issued_versions: Vec::new(),
                                settlement_client: None,
                                pair: None,
                                change: prepared.change.map(|(change, _)| change),
                                created: None,
                            },
                        );
                    }
                    txn.put_open_use(
                        debit_key(request)?,
                        UseLedgerEntry {
                            receipt: None,
                            readers: crate::state::ledger_readers(&record.bundle.policy),
                            scope: Some(prepared.scope),
                            seq: 0,
                            use_class: Some(prepared.clause.class),
                            handle: request.handle,
                            event: LedgerEvent::Use,
                            use_name: request.use_name.clone(),
                            destination: destination_label(&prepared.clause.destination),
                            stamp: Some(admitted.count()),
                            at: now,
                            outcome: None,
                            reveal_equivalent: admitted.reveal_equivalent(),
                            echo_detected: false,
                            attempt: bound.map(|a| a.attempt),
                            on_behalf_of: request.on_behalf_of,
                        },
                    );
                    if let Some(digest) = reserve {
                        txn.put_preflight(
                            passport_key,
                            Preflight {
                                internal: Some(digest),
                                cell: Some(cell_id),
                                passport: passport_digest,
                                handle: request.handle,
                                command,
                                at: now,
                            },
                        );
                        return Ok(Admitted::Reserved);
                    }
                    Ok(Admitted::Use(Box::new(admitted), bound))
                }
                Err(e)
                    if e.outcome == Outcome::SecretBudgetUnreachable
                        && register.is_none()
                        && policy.budget.mode == BudgetMode::Sequenced =>
                {
                    // Every preceding check passed: the gate may now reserve at the register, for
                    // exactly this passport in this cell.
                    txn.put_preflight(
                        passport_key,
                        Preflight {
                            internal: None,
                            cell: Some(cell_id),
                            passport: passport_digest,
                            handle: request.handle,
                            command,
                            at: now,
                        },
                    );
                    Ok(Admitted::Reserve(ReserveRequest {
                        space: request.space,
                        register: rtk_secrets::sealed_register::register_name(request.handle),
                        handle: request.handle,
                        slot: 0,
                        uses: 1,
                        if_seq: None,
                    }))
                }
                Err(e) => {
                    let entry = UseLedgerEntry {
                        receipt: None,
                        readers: crate::state::ledger_readers(&record.bundle.policy),
                        scope: Some(prepared.scope),
                        seq: 0,
                        use_class: Some(prepared.clause.class),
                        handle: request.handle,
                        event: LedgerEvent::Use,
                        use_name: request.use_name.clone(),
                        destination: destination_label(&prepared.clause.destination),
                        stamp: None,
                        at: now,
                        outcome: Some(e.outcome.clone()),
                        reveal_equivalent: false,
                        echo_detected: false,
                        attempt: bound(request).map(|b| b.attempt),
                        on_behalf_of: request.on_behalf_of,
                    };
                    let signed = txn.record(keys, entry)?;
                    // A fresh admission refusal: no attempt was bound to this key, and
                    // nothing was sent for it.
                    Ok(Admitted::Answer(
                        Box::new(UseAnswer {
                            before_call: true,
                            ..refused(e.outcome, Some(signed))
                        }),
                        prepared.clause.class,
                        false,
                    ))
                }
            }
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn perform_use(
        &self,
        record: &HandleRecord,
        request: &UseRequest,
        mut prepared: Prepared,
        cell_id: CellId,
        admitted: AdmittedUse,
        mut attempt: Option<Bound>,
        now: Timestamp,
    ) -> Result<UseAnswer> {
        rtk_env::failpoint!("custodian.use.after_admit")?;
        let value = match prepared.opened.take() {
            Some(value) => value,
            None => {
                let envelope = record
                    .envelope
                    .clone()
                    .ok_or_else(|| Error::denied("secret burned here"))?;
                self.open_envelope(envelope, record.bundle.policy.clone())
                    .await?
            }
        };
        let class = admitted.class();
        // Veiled local execution: provision the value into a fresh L cell and release one
        // charged C1 symbol (T-CELL).
        if prepared.clause.form.is_veiled() {
            let Destination::Executable { arguments, .. } = &prepared.clause.destination else {
                return Err(Error::denied("veiled use needs an executable destination"));
            };
            let ready = prepared
                .ready
                .take()
                .ok_or_else(|| Error::denied("cell not started"))?;
            let symbols = admitted.response_alphabet().factor();
            let channel = channel(
                ObservationClass::C1Declassified,
                symbols,
                now,
                ready.budget_ms,
            )?;
            let placement = crate::cells::Placement::of(&prepared.clause.form);
            let observable = self
                .veiled_run(
                    record,
                    &admitted,
                    channel,
                    ready.run(&value, placement, arguments, symbols),
                )
                .await?;
            return self
                .finish_use(
                    record,
                    request,
                    &admitted,
                    attempt,
                    Release::Ready(observable.to_vec(), false),
                )
                .await;
        }
        #[cfg(feature = "egress-proxy")]
        if prepared.contained.is_some() {
            let release = self
                .release_use(
                    record,
                    request,
                    &prepared,
                    cell_id,
                    class,
                    &mut attempt,
                    value,
                )
                .await?;
            return self
                .finish_use(record, request, &admitted, attempt, release)
                .await;
        }

        let adapter = prepared
            .adapter
            .clone()
            .ok_or_else(|| Error::denied("adapter absent"))?;
        let op = prepared.operation.ok_or_else(outside)?;
        #[cfg(feature = "adapter-cloud")]
        if let Some(Plan::Assertion(plan)) = &prepared.plan {
            let channel = channel(
                ObservationClass::C3IssuancePhase,
                admitted.response_alphabet().factor(),
                now,
                20_000,
            )?;
            let observable = self
                .charged_release(cell_id, &admitted, channel, record.lineage, async {
                    if self
                        .mark_calling(attempt.as_ref(), &prepared)
                        .await
                        .is_err()
                    {
                        return 1;
                    }
                    let run = Box::pin(self.execute_assertion(
                        plan,
                        record,
                        &admitted,
                        &value,
                        attempt.map(|bound| bound.key),
                    ));
                    let phase =
                        match tokio::time::timeout(std::time::Duration::from_millis(19_500), run)
                            .await
                        {
                            Ok(Ok(phase)) => phase,
                            _ => rtk_secrets::issuance::Phase::Pending,
                        };
                    let phase = match phase {
                        rtk_secrets::issuance::Phase::Ready => "ready",
                        rtk_secrets::issuance::Phase::Pending => "pending",
                        rtk_secrets::issuance::Phase::Rejected => "rejected",
                        rtk_secrets::issuance::Phase::IssuanceAborted => "issuance-aborted",
                    };
                    crate::adapter::schema::assertion_exchange::project(
                        "exchange",
                        &serde_json::json!({"phase":phase}),
                    )
                    .and_then(|p| op.encode_charged(&p))
                    .unwrap_or(1)
                })
                .await?;
            return self
                .finish_use(
                    record,
                    request,
                    &admitted,
                    attempt,
                    Release::Ready(observable.to_vec(), false),
                )
                .await;
        }
        if let Some(predicate) = op.predicate {
            // A deliberately admitted charged credential predicate (C2): the request is sent
            // only after its full charge is reserved; an exhausted ledger refused admission.
            let channel = channel(
                ObservationClass::C2Predicate,
                admitted.response_alphabet().factor(),
                now,
                predicate.delay_ms,
            )?;
            let deadline = predicate.delay_ms.saturating_sub(50);
            let received = Received::new(Check::Scrub);
            let observable = self
                .charged_release(cell_id, &admitted, channel, record.lineage, async {
                    let run = self.execute(
                        adapter.as_ref(),
                        &prepared,
                        request,
                        record,
                        &value,
                        &received,
                    );
                    match tokio::time::timeout(std::time::Duration::from_millis(deadline), run)
                        .await
                    {
                        Ok(Ok(projection)) => u64::from(matches!(
                            projection.get(predicate.field),
                            Some(crate::adapter::ProjectedValue::Boolean(true))
                        )),
                        _ => 0,
                    }
                })
                .await?;
            return self
                .finish_use(
                    record,
                    request,
                    &admitted,
                    attempt,
                    Release::Ready(observable.to_vec(), false),
                )
                .await;
        }
        if admitted.charged() {
            let channel = channel(
                ObservationClass::C4TimingOrCompletion,
                admitted.response_alphabet().factor(),
                now,
                20_000,
            )?;
            let received = Received::new(Check::Scrub);
            let observable = self
                .charged_release(cell_id, &admitted, channel, record.lineage, async {
                    if self
                        .mark_calling(attempt.as_ref(), &prepared)
                        .await
                        .is_err()
                    {
                        return 1;
                    }
                    let run = self.execute(
                        adapter.as_ref(),
                        &prepared,
                        request,
                        record,
                        &value,
                        &received,
                    );
                    match tokio::time::timeout(std::time::Duration::from_millis(19_950), run).await
                    {
                        Ok(Ok(projection)) => op.encode_charged(&projection).unwrap_or(1),
                        _ => 1,
                    }
                })
                .await?;
            return self
                .finish_use(
                    record,
                    request,
                    &admitted,
                    attempt,
                    Release::Ready(observable.to_vec(), false),
                )
                .await;
        }
        let release = self
            .release_use(
                record,
                request,
                &prepared,
                cell_id,
                class,
                &mut attempt,
                value,
            )
            .await?;
        self.finish_use(record, request, &admitted, attempt, release)
            .await
    }

    /// What an uncharged use releases, on its first call and whenever it resumes: a contained
    /// answer, the fields a twin confirmed, or a projection without the fields that a mismatch or
    /// a review dropped. How the call failed is part of the release; an error is this custodian's
    /// own.
    #[allow(clippy::too_many_arguments)]
    async fn release_use(
        &self,
        record: &HandleRecord,
        request: &UseRequest,
        prepared: &Prepared,
        cell_id: CellId,
        class: UseClass,
        attempt: &mut Option<Bound>,
        value: SecretValue,
    ) -> Result<Release> {
        #[cfg(feature = "egress-proxy")]
        if let Some(plan) = &prepared.contained {
            let whole = self.release_check(record, prepared).await? == Check::Whole;
            self.mark_calling(attempt.as_ref(), prepared).await?;
            let release = self
                .execute_contained(
                    plan,
                    &prepared.clause.destination,
                    &value,
                    request.handle,
                    whole,
                )
                .await;
            let delivered = match &release {
                // A refused answer delivers nothing. Its own refusal and echo are recorded.
                Ok(Release::Refused(..)) | Err(_) => Ok(()),
                Ok(_) => {
                    self.deliver_into_cell(
                        cell_id,
                        record,
                        rtk_secrets::release::Provenance::Contained,
                    )
                    .await
                }
            };
            let release = release.unwrap_or_else(Release::failed);
            return Ok(match delivered {
                Ok(()) => release,
                Err(error) => release.refused(Error::unknown(error.reason)),
            });
        }
        let policy = &record.bundle.policy;
        if twin_gated(class, record) {
            let release = self.twin_read(record, request, prepared, value).await?;
            let Release::Ready(output, _) = &release else {
                return Ok(release);
            };
            let provenance = output_provenance(class, record, false, output);
            return Ok(
                match self.deliver_into_cell(cell_id, record, provenance).await {
                    Ok(()) => release,
                    Err(error) => release.refused(error),
                },
            );
        }
        // A mismatch left this read nothing to release. Only whether it succeeds would show, and
        // that may be what differed: it is not made.
        let nothing_left = self
            .read(|state, _| {
                Ok(state.twins.get(&request.handle).is_some_and(|gate| {
                    gate.nothing_left()
                        && gate.matches(&prepared.clause, record.lineage, policy.creator)
                }))
            })
            .await?;
        if nothing_left {
            return Ok(Release::Ready(crate::protocol::SEALED.to_vec(), false));
        }
        let adapter = prepared
            .adapter
            .as_ref()
            .ok_or_else(|| Error::denied("adapter absent"))?;
        let check = self.release_check(record, prepared).await?;
        let scrubber = release_scrubber(&value, policy.evidence.kind, prepared.plan.as_ref())?;
        if check == Check::Whole && !scrubber.comparable() {
            return Ok(Release::failed(crate::scrub::incomparable()));
        }
        self.mark_calling(attempt.as_ref(), prepared).await?;
        let received =
            Received::for_release(check, &value, policy.evidence.kind, prepared.plan.as_ref())?;
        let projection = self
            .execute(
                adapter.as_ref(),
                prepared,
                request,
                record,
                &value,
                &received,
            )
            .await;
        if let Some(bound) = attempt {
            bound.refused = received.refused();
        }
        let mut delivered = Ok(());
        let output = match projection {
            Ok(projection) => {
                // Fields a persistent twin mismatch dropped for this secret never leave,
                // including through the MRA-3 fallback the quarantine leaves the read at. Nor
                // do the ones a review dropped for the whole adapter.
                let dropped = self
                    .read(|state, _| {
                        let mut dropped = state
                            .twins
                            .get(&request.handle)
                            .map(|gate| gate.dropped().clone())
                            .unwrap_or_default();
                        if let UseForm::Bound { adapter, .. } = &prepared.clause.form {
                            dropped.extend(state.reflection.dropped(adapter).cloned());
                        }
                        Ok(dropped)
                    })
                    .await?;
                let output = projection.release(|name| !dropped.contains(name));
                let provenance = output_provenance(class, record, false, &output);
                delivered = self.deliver_into_cell(cell_id, record, provenance).await;
                Ok(output)
            }
            Err(error) => Err(prepared.failure(&received, &request.effect, error)),
        };
        let release = released_projection(scrubber, output, received, request)
            .unwrap_or_else(Release::failed);
        Ok(match delivered {
            Ok(()) => release,
            // The destination took a journaled use: only its answer cannot enter the
            // cell. A read that is refused here can simply be made again.
            Err(error) => release.refused(match request.effect {
                UseEffect::Journaled { .. } if !prepared.reads() => Error::unknown(error.reason),
                _ => error,
            }),
        })
    }

    /// Run the adapter's plan to its output with the credential placed by the custodian.
    /// What the destination returns is scrubbed, or kept for a Tier L release's check, as
    /// `received` says.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute(
        &self,
        adapter: &dyn BoundAdapter,
        prepared: &Prepared,
        request: &UseRequest,
        record: &HandleRecord,
        value: &SecretValue,
        received: &Received,
    ) -> Result<Projection> {
        let op = prepared.operation.ok_or_else(outside)?;
        let (ext_key, fence) = match request.effect {
            UseEffect::Journaled {
                ext_key,
                claim_generation,
                ..
            } => (Some(ext_key), claim_generation),
            UseEffect::Internal => (None, None),
        };
        let input = PlanInput {
            model_reservation: prepared.model_reservation.as_ref(),
            operation: op,
            params: &prepared.params,
            content: prepared.content.as_deref(),
            clause: &prepared.clause,
            domain: &prepared.domain,
            caller: rtk_types::PrincipalId::from_bytes([0; 16]),
            now: prepared.planned_at,
            expires: record.bundle.policy.expires,
            ext_key,
            fence,
        };
        let mut plan = prepared.plan.clone().ok_or_else(outside)?;
        for _ in 0..3 {
            let finish = match &plan {
                #[cfg(feature = "adapter-platform")]
                Plan::Platform(plan) => {
                    // In place, the platforms' calls outgrow a worker thread's stack.
                    return Box::pin(self.execute_platform(
                        plan,
                        &prepared.clause.destination,
                        value,
                        request.handle,
                        record.bundle.policy.generation,
                        received,
                    ))
                    .await;
                }
                #[cfg(feature = "adapter-cloud")]
                Plan::Assertion(_) => return Err(outside()),
                #[cfg(feature = "adapter-postgres")]
                Plan::Postgres(postgres) => {
                    return self
                        .execute_postgres(postgres, &prepared.clause.destination, value)
                        .await;
                }
                #[cfg(feature = "adapter-ssh")]
                Plan::Ssh(ssh) => {
                    return self
                        .execute_ssh(ssh, &prepared.clause.destination, value, received)
                        .await;
                }
                #[cfg(feature = "adapter-pkcs11")]
                Plan::Device(device) => {
                    let policy = &record.bundle.policy;
                    return self
                        .execute_device(
                            device,
                            &prepared.clause.destination,
                            (policy.handle, policy.generation),
                            value,
                        )
                        .await;
                }
                #[cfg(feature = "adapter-git")]
                Plan::Git(git) => {
                    return self
                        .execute_git(git, &prepared.clause.destination, value, received)
                        .await;
                }
                #[cfg(feature = "adapter-aws")]
                Plan::Aws(aws) => {
                    return self
                        .execute_aws(aws.clone(), &prepared.clause.destination, value, received)
                        .await;
                }
                Plan::Http(http) => {
                    let send = self.send_http(
                        adapter.manifest(),
                        &prepared.clause.destination,
                        http,
                        value,
                        received,
                    );
                    let (status, body) = match request.effect {
                        UseEffect::Journaled {
                            attempt_id,
                            ext_key,
                            ..
                        } if prepared.model_reservation.is_some() => {
                            self.inner
                                .generations
                                .run(attempt_id, ext_key, send)
                                .await?
                        }
                        _ => send.await?,
                    };
                    adapter.finish(
                        &input,
                        StepResult::Http {
                            status,
                            body: &body,
                        },
                    )?
                }
                Plan::Sign(message) => {
                    let manifest = adapter.manifest();
                    let value = SecretValue::new(zeroize::Zeroizing::new(value.expose().to_vec()));
                    let domain = if manifest.id == "sshsig" {
                        match prepared.params.get("namespace") {
                            Some(rtk_secrets::policy::Parameter::Text(namespace)) => {
                                namespace.clone()
                            }
                            _ => return Err(outside()),
                        }
                    } else {
                        prepared.domain.clone()
                    };
                    let message = message.clone();
                    let signature = self
                        .compute(move || crate::adapter::sign(manifest, &value, &domain, &message))
                        .await??;
                    adapter.finish(&input, StepResult::Signature(&signature))?
                }
                Plan::VerifyMac {
                    message,
                    tags,
                    text,
                } => {
                    let value = SecretValue::new(zeroize::Zeroizing::new(value.expose().to_vec()));
                    let (message, tags, text) = (message.clone(), tags.clone(), *text);
                    let verdict = self
                        .compute(move || crate::adapter::verify_mac(&value, &message, &tags, text))
                        .await?;
                    adapter.finish(&input, StepResult::MacVerdict(verdict))?
                }
                Plan::Decrypt(ciphertext) => {
                    let plain = match &prepared.plaintext {
                        Some(plain) => plain.clone(),
                        None => {
                            let manifest = adapter.manifest();
                            let value =
                                SecretValue::new(zeroize::Zeroizing::new(value.expose().to_vec()));
                            let (ciphertext, domain) =
                                (ciphertext.clone(), prepared.domain.clone());
                            self.compute(move || {
                                crate::adapter::decrypt(manifest, &value, &ciphertext, &domain)
                            })
                            .await??
                        }
                    };
                    adapter.finish(&input, StepResult::Plaintext(&plain))?
                }
            };
            match finish {
                Finish::Output(projection) => return Ok(projection),
                Finish::Http(next) => plan = Plan::Http(next),
            }
        }
        Err(Error::failed("adapter plan did not finish"))
    }

    async fn mark_calling(&self, attempt: Option<&Bound>, prepared: &Prepared) -> Result<()> {
        let Some(attempt) = attempt else {
            return Ok(());
        };
        // A use waits for this in several places, and each would hold it in full.
        Box::pin(self.transact(|txn, _| {
            let binding = txn
                .attempt_mut(&attempt.key)
                .ok_or_else(|| Error::denied("attempt missing"))?;
            if binding.attempt != attempt.attempt
                || !matches!(
                    binding.stage,
                    AttemptStage::Journaled | AttemptStage::RetryReady
                )
            {
                return Err(Outcome::Overloaded.into());
            }
            binding.stage = AttemptStage::Calling;
            Ok(())
        }))
        .await?;
        prepared
            .calling
            .store(true, std::sync::atomic::Ordering::Release);
        rtk_env::failpoint!("custodian.use.after_calling")?;
        Ok(())
    }

    /// Λ (CI-1′): a non-certified mediated output returned into a cell adds the lineage to the
    /// cell's label, refused with `cell-would-seal` when the lineage cannot cover the cell's
    /// declared release need.
    /// What waits longer than the open release's own schedule and [`BARRIER_SETTLES`] is not
    /// delivered. The effect stands, and its caller learns that the answer is missing.
    async fn deliver_into_cell(
        &self,
        cell: CellId,
        record: &HandleRecord,
        provenance: rtk_secrets::release::Provenance,
    ) -> Result<()> {
        let lineage = record.lineage;
        let me = self.inner.keys.ledger_owner();
        // A delivery during a cell's open release transaction waits for its commit (CI-4′:
        // nothing enters the cell between reserve and commit).
        let scheduled = self
            .read(|state, _| {
                Ok(state
                    .open_releases
                    .values()
                    .filter(|open| open.cell == cell)
                    .filter_map(|open| open.channel.emits_at(0).ok())
                    .max())
            })
            .await?
            .map_or(rtk_types::DurationMs::ZERO, |at| {
                at.saturating_since(self.now())
            });
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_millis(scheduled.as_millis())
            + BARRIER_SETTLES;
        loop {
            let delivered = self
                .transact(|txn, _| {
                    let fence = txn
                        .cell(&cell)
                        .ok_or_else(|| Error::new(Outcome::NotFound, "unknown cell"))?
                        .fence;
                    let (releases, ledgers) = txn.releases_and_ledgers();
                    let sources = charge_sources(releases, cell, lineage, me)?;
                    let delivery =
                        releases.deliver(cell, fence, lineage, provenance, ledgers, &sources)?;
                    Ok(delivery != rtk_secrets::release::Delivery::Queued)
                })
                .await?;
            if delivered {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Err(Error::new(
            Outcome::Overloaded,
            "cell release barrier did not clear",
        ))
    }

    async fn finish_use(
        &self,
        record: &HandleRecord,
        request: &UseRequest,
        admitted: &AdmittedUse,
        attempt: Option<Bound>,
        release: Release,
    ) -> Result<UseAnswer> {
        rtk_env::failpoint!("custodian.use.after_call")?;
        let stamp = admitted.count();
        let (signed, output, echo) = self
            .transact(|txn, _| {
                let (output, echo) = self.decide_release(txn, record, admitted.class(), &release);
                if let Some(attempt) = attempt
                    && let Some(binding) = txn.attempt_mut(&attempt.key)
                {
                    binding.stage = stage(&output, echo, attempt);
                }
                if echo && let Some(r) = txn.handle_mut(&record.bundle.policy.handle) {
                    r.state.record_echo();
                    r.echoes += 1;
                }
                if output.is_ok()
                    && request.effect == UseEffect::Internal
                    && let Some(mut reads) = txn
                        .handle(&request.handle)
                        .filter(|held| held.version == record.version)
                        .map(|held| held.reads.clone())
                    && crate::probe::remember(&mut reads, request)
                    && let Some(held) = txn.handle_mut(&request.handle)
                {
                    held.reads = reads;
                }
                let signed = txn.finalize_debit(
                    self,
                    debit_key(request)?,
                    output.as_ref().err().map(|e| e.outcome.clone()),
                    echo,
                )?;
                if signed.statement.use_name.ends_with(":verify")
                    && output.as_ref().is_ok_and(|bytes| {
                        serde_json::from_slice::<serde_json::Value>(bytes)
                            .is_ok_and(|v| v["valid"] == true)
                    })
                    && let Some(scope) = signed.statement.scope
                {
                    txn.put_unposted(signed.statement.seq, scope.principal);
                }
                Ok((signed, output, echo))
            })
            .await?;
        Ok(match output {
            Ok(output) => UseAnswer {
                result: UseResult::Done {
                    output,
                    echo_detected: echo,
                    ledger_ordinal: ordinal(stamp),
                },
                ledger: Some(signed),
                reserve: None,
                retry_ready: false,
                before_call: false,
            },
            Err(error) => transport_failure(error, signed, attempt),
        })
    }

    /// What `release` comes to, in the transaction that records it: a compared read only while
    /// its pair still stands.
    fn decide_release(
        &self,
        txn: &mut Txn<'_>,
        record: &HandleRecord,
        class: UseClass,
        release: &Release,
    ) -> (Result<Vec<u8>>, bool) {
        let (mut output, echo) = release.decide(txn, record.lineage);
        if output.is_ok()
            && class == UseClass::Mediated(MraClass::Mra2)
            && let Err(error) = self.check_pair_release(txn, record)
        {
            output = Err(error);
        }
        (output, echo)
    }

    /// Resume a bound use: E2 calls again with the same external key (the external system
    /// deduplicates), a read asks again, and a use admitted but never sent, or refused before
    /// sending, calls now. `class` is what the current admission found: a mismatch since the first
    /// call, or a pair that stands again, counts for this one.
    #[allow(clippy::too_many_arguments)]
    async fn resume_attempt(
        &self,
        record: &HandleRecord,
        request: &UseRequest,
        prepared: Prepared,
        cell: CellId,
        class: UseClass,
        bound: Bound,
        binding: AttemptBinding,
        now: Timestamp,
    ) -> Result<UseAnswer> {
        let envelope = record
            .envelope
            .clone()
            .ok_or_else(|| Error::denied("secret burned here"))?;
        let value = self
            .open_envelope(envelope, record.bundle.policy.clone())
            .await?;
        let mut attempt = Some(bound);
        let release = self
            .release_use(record, request, &prepared, cell, class, &mut attempt, value)
            .await?;
        let bound = attempt.unwrap_or(bound);
        let keys = &self.inner.keys;
        let (signed, output, echo) = self
            .transact(|txn, _| {
                let (output, echo) = self.decide_release(txn, record, class, &release);
                if let Some(b) = txn.attempt_mut(&bound.key) {
                    b.stage = stage(&output, echo, bound);
                }
                if echo && let Some(r) = txn.handle_mut(&request.handle) {
                    r.state.record_echo();
                    r.echoes += 1;
                }
                let key = debit_key(request)?;
                let signed = if txn.open_use(&key).is_some() {
                    txn.finalize_debit(
                        self,
                        key,
                        output.as_ref().err().map(|e| e.outcome.clone()),
                        echo,
                    )?
                } else {
                    // Retrying an already recorded failure never debits again.
                    let retry = txn.record(
                        keys,
                        UseLedgerEntry {
                            receipt: None,
                            readers: crate::state::ledger_readers(&record.bundle.policy),
                            scope: Some(prepared.scope),
                            seq: 0,
                            use_class: Some(prepared.clause.class),
                            handle: request.handle,
                            event: LedgerEvent::Use,
                            use_name: request.use_name.clone(),
                            destination: destination_label(&prepared.clause.destination),
                            stamp: None,
                            at: now,
                            outcome: output.as_ref().err().map(|error| error.outcome.clone()),
                            reveal_equivalent: prepared.clause.class
                                == UseClass::Mediated(MraClass::Mra4),
                            echo_detected: echo,
                            attempt: Some(bound.attempt),
                            on_behalf_of: request.on_behalf_of,
                        },
                    )?;
                    txn.put_unposted(retry.statement.seq, prepared.scope.principal);
                    retry
                };
                Ok((signed, output, echo))
            })
            .await?;
        Ok(match output {
            Ok(output) => UseAnswer {
                result: UseResult::Done {
                    output,
                    echo_detected: echo,
                    ledger_ordinal: ordinal(binding.stamp),
                },
                ledger: Some(signed),
                reserve: None,
                retry_ready: false,
                before_call: false,
            },
            Err(error) => transport_failure(error, signed, Some(bound)),
        })
    }

    /// How a use's release is checked against the value (§7.11 scrubbing, Tier L): against a
    /// Tier L value as a whole whatever the clause's class, unless the release comes from a
    /// public alphabet and carries no candidate; scrubbed otherwise. Admission counted the whole
    /// check against N_try and the rate (`rtk_secrets::machine`, the same rule).
    async fn release_check(&self, record: &HandleRecord, prepared: &Prepared) -> Result<Check> {
        let lineage = record.lineage;
        let tier_l = self
            .read(move |state, _| {
                Ok(state
                    .registry
                    .ledgers()
                    .get(&lineage)
                    .is_some_and(|ledger| ledger.tier() == rtk_secrets::ledger::Tier::L))
            })
            .await?;
        let closed = prepared.operation.is_some_and(|op| op.closed_release());
        Ok(match (tier_l, closed) {
            (false, _) => Check::Scrub,
            (true, false) => Check::Whole,
            (true, true) => Check::Unchecked,
        })
    }

    /// Whether the policy's origin passes the operator's network policy now.
    async fn destination_allowed(&self, origin: &str) -> bool {
        let Some(network) = self.network(None) else {
            return false;
        };
        let Ok(destination) = rtk_net::Destination::parse(origin) else {
            return false;
        };
        let (protocol, port) = (destination.protocol(), destination.port());
        match network
            .validate(destination, rtk_net::Limits::default())
            .await
        {
            Ok(_) => true,
            Err(error) => {
                if error.kind == rtk_net::ErrorKind::PortDenied {
                    crate::net::note_closed_port(rtk_env::log::Step::Custodian, protocol, port);
                }
                false
            }
        }
    }
}

/// What a use releases (§7.11 step 7).
pub(crate) enum Release {
    /// Bytes released as they are, and whether scrubbing found the value in them.
    Ready(Vec<u8>, bool),
    /// A Tier L reveal-equivalent release, checked once and as a whole in the transaction that
    /// releases it (§7.11 Tier L).
    Whole(WholeRelease),
    /// A release refused by a failure after what it came from was received, such as a delivery
    /// into the cell that failed: it is still decided, so a match is recorded and, toward a
    /// Tier L value, ends the comparisons, but the use is refused with the failure whatever its
    /// check finds.
    Refused(Box<Release>, Error),
}

/// A Tier L release before its check. Its check, already admitted against N_try with its use,
/// is made only when it is released, in the transaction that records it: one release at a time
/// per deployment, so the first match ends the lineage's comparisons before any other result
/// shows, and every release after it is withheld without being compared. Nothing before that
/// check depends on the value: the adapter scrubbed nothing, so a failure to project or encode
/// what it received is decided there too.
pub(crate) struct WholeRelease {
    pub(crate) scrubber: Scrubber,
    /// The session's placeholder, which is never part of a match.
    pub(crate) opaque: Vec<u8>,
    /// What is checked: what the destination returned, as received, and what is released.
    pub(crate) checked: Vec<Zeroizing<Vec<u8>>>,
    /// Released when nothing matched: the release, or the failure that refuses it.
    pub(crate) released: Result<Vec<u8>>,
    /// Released instead, as a whole: the handle in place of the release.
    pub(crate) withheld: Vec<u8>,
}

impl Release {
    /// This release, refused by `error`, a failure after what it came from was received.
    pub(crate) fn refused(self, error: Error) -> Self {
        Self::Refused(Box::new(self), error)
    }

    /// A use that failed with nothing received.
    fn failed(error: Error) -> Self {
        Self::Ready(Vec::new(), false).refused(error)
    }

    /// What is released and whether it held the value, or the failure that refuses it, decided
    /// inside the transaction that records the release. Once the lineage's comparisons ended,
    /// a Tier L release is withheld, and a failure refuses, uncompared. Otherwise everything
    /// checked is one comparison, made with the same work wherever and whether it matches; a
    /// match replaces the release or the failure by the handle and ends the comparisons, in
    /// this same transaction.
    pub(crate) fn decide(
        &self,
        txn: &mut Txn<'_>,
        lineage: rtk_types::LineageId,
    ) -> (Result<Vec<u8>>, bool) {
        let whole = match self {
            Self::Ready(output, echo) => return (Ok(output.clone()), *echo),
            Self::Whole(whole) => whole,
            Self::Refused(release, error) => {
                let (_, echo) = release.decide(txn, lineage);
                return (Err(error.clone()), echo);
            }
        };
        if comparisons_ended(txn, lineage) {
            let withheld = whole.released.as_ref().map(|_| whole.withheld.clone());
            return (withheld.map_err(Clone::clone), false);
        }
        let checked: Vec<&[u8]> = whole.checked.iter().map(|part| part.as_slice()).collect();
        if whole.scrubber.found_whole(&checked, &whole.opaque) {
            end_comparisons(txn, lineage);
            return (Ok(whole.withheld.clone()), true);
        }
        (whole.released.clone(), false)
    }
}

/// The attempt stage a decided release leaves: done with what it released, or after the
/// failure that refused it.
impl Bound {
    fn failed(self, error: &Error) -> AttemptStage {
        let result = crate::net::external_result(error);
        if self.refused && matches!(result, rtk_delivery::ExternalResult::FailedDefinite) {
            AttemptStage::UseRefused {
                outcome: error.outcome.clone(),
            }
        } else {
            AttemptStage::after(result, error.outcome.clone())
        }
    }
}

fn stage(output: &Result<Vec<u8>>, echo: bool, bound: Bound) -> AttemptStage {
    match output {
        Ok(output) => AttemptStage::Done {
            output: output.clone(),
            echo_detected: echo,
        },
        Err(error) => bound.failed(error),
    }
}

/// How a use's release is checked against the value (§7.11 scrubbing, Tier L).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Tier H and M: every match is scrubbed as it is received, and from the release.
    Scrub,
    /// Tier L, a release that can carry a candidate: what is received is kept as it is for the
    /// release's one whole check ([`WholeRelease`]).
    Whole,
    /// Tier L, a release from a public alphabet: it carries no candidate, and nothing is
    /// compared with the value.
    Unchecked,
}

/// What a use's adapter receives from its destination (§7.11 step 7). Ordinarily it is
/// scrubbed as it arrives, and any match noted. Toward a Tier L release ([`Check::Whole`])
/// nothing is scrubbed: every reply is kept as it is received, before it is validated, parsed,
/// reduced to the fields an adapter reads or followed by another request, for the release's
/// one check, so nothing shows of the value before that check, neither in a release nor in a
/// failure.
pub(crate) struct Received {
    check: Check,
    /// Toward a Tier H or M release: what every reply is looked at with as it arrives.
    scanner: Option<Scrubber>,
    kept: std::sync::Mutex<Vec<Zeroizing<Vec<u8>>>>,
    echo: std::sync::atomic::AtomicBool,
    /// A request was sent that may have taken effect: nothing received since proves otherwise.
    taken: std::sync::atomic::AtomicBool,
    refused: std::sync::atomic::AtomicBool,
    /// The last request was answered, even if its answer was then refused or broke off.
    answered: std::sync::atomic::AtomicBool,
}

impl Received {
    /// What an adapter receives toward a release checked as `check` says.
    pub(crate) fn new(check: Check) -> Self {
        Self {
            check,
            scanner: None,
            kept: Default::default(),
            echo: std::sync::atomic::AtomicBool::new(false),
            taken: std::sync::atomic::AtomicBool::new(false),
            refused: Default::default(),
            answered: Default::default(),
        }
    }

    /// The destination began to answer the last request.
    pub(crate) fn answer(&self) {
        self.answered
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn answered(&self) -> bool {
        self.answered.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether what was sent so far may have taken effect at the destination (§10.2).
    pub(crate) fn taken(&self) -> bool {
        self.taken.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A request is about to leave, and may take effect from now on. Returns what
    /// [`Self::taken`] said before it, for [`Self::untaken`].
    pub(crate) fn sending(&self) -> bool {
        self.refused
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.answered
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.taken.swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    /// Only an explicit refusal with no earlier unresolved write proves non-delivery.
    pub(crate) fn refusal(&self, earlier: bool) {
        self.untaken(earlier);
        self.refused
            .store(!earlier, std::sync::atomic::Ordering::SeqCst);
    }

    fn refused(&self) -> bool {
        self.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The last request provably did nothing: it never left, or the destination refused it. What
    /// was sent before it stands as it did, `earlier`.
    pub(crate) fn untaken(&self, earlier: bool) {
        self.taken
            .store(earlier, std::sync::atomic::Ordering::SeqCst);
    }

    /// The failure of a use whose effect is `effect`. Once a request may have taken effect, a
    /// reply that the adapter rejects, or anything else that fails, is no proof that it did not:
    /// a journaled effect is then `outcome-unknown` (§10.2, §10.3).
    fn failure(&self, effect: &UseEffect, error: Error) -> Error {
        match effect {
            UseEffect::Journaled { .. } if self.taken() => Error::unknown(error.reason),
            _ => error,
        }
    }

    /// What an adapter receives toward a use's release, checked as `check` says. Toward a Tier H
    /// or M release every reply received is also looked at for the value as it arrives, so that
    /// a reply the adapter rejects, and the failure that follows, still record an echo (§7.11
    /// scrubbing: every match is recorded).
    pub(crate) fn for_release(
        check: Check,
        value: &SecretValue,
        kind: rtk_types::SecretKind,
        plan: Option<&Plan>,
    ) -> Result<Self> {
        let mut received = Self::new(check);
        if check == Check::Scrub {
            received.scanner = Some(release_scrubber(value, kind, plan)?);
        }
        Ok(received)
    }

    /// Whether what is received is kept for a Tier L release's whole check.
    pub(crate) fn keeps(&self) -> bool {
        self.check == Check::Whole
    }

    /// `data` with every match of `scrubber` replaced by `replacement`, any match noted. Toward
    /// a Tier L release `data` as it is: what it came from was kept when it was received.
    pub(crate) fn scrub(&self, scrubber: &Scrubber, data: &[u8], replacement: &[u8]) -> Vec<u8> {
        if self.check != Check::Scrub {
            return data.to_vec();
        }
        let (clean, found) = scrubber.scrub(data, replacement);
        self.echo
            .fetch_or(found, std::sync::atomic::Ordering::SeqCst);
        clean
    }

    /// Keep `data`, as received, for a Tier L release's whole check. Toward a Tier H or M
    /// release, note whether it holds the value, and keep nothing.
    pub(crate) fn keep(&self, data: &[u8]) {
        if self.keeps() {
            self.kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Zeroizing::new(data.to_vec()));
        } else if self.scanner.as_ref().is_some_and(|s| s.found(data)) {
            self.echo.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Keep a reply's every header name and value and its body, as [`Self::keep`] does.
    pub(crate) fn keep_reply(&self, headers: &::http::HeaderMap, body: &[u8]) {
        for (name, value) in headers {
            self.keep(name.as_str().as_bytes());
            self.keep(value.as_bytes());
        }
        self.keep(body);
    }

    /// Whether scrubbing or a scan found the value in what was received.
    pub(crate) fn echo(&self) -> bool {
        self.echo.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Everything kept.
    pub(crate) fn into_kept(self) -> Vec<Zeroizing<Vec<u8>>> {
        self.kept
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What a use's release is checked for (§7.11 scrubbing): the value and its common encodings,
/// and a structured credential's components on their own, as its adapter scrubs them.
fn release_scrubber(
    value: &SecretValue,
    kind: rtk_types::SecretKind,
    plan: Option<&Plan>,
) -> Result<Scrubber> {
    let scrubber = Scrubber::for_kind(value.expose(), kind);
    Ok(match plan {
        #[cfg(feature = "adapter-aws")]
        Some(Plan::Aws(_)) => {
            let mut scrubber = scrubber;
            crate::adapter::aws::extend_scrubber(&mut scrubber, value)?;
            scrubber
        }
        #[cfg(feature = "adapter-git")]
        Some(Plan::Git(_)) if kind != rtk_types::SecretKind::Login => {
            let mut scrubber = scrubber;
            scrubber.extend_password(value.expose());
            scrubber
        }
        _ => scrubber,
    })
}

/// An adapter's result as its use releases it (§7.11 step 7, scrubbing). Toward a Tier L value
/// ([`Check::Whole`]) it is checked as a whole when it is released, with everything received,
/// and a failure is decided there too. A Tier L release from a public alphabet is released as it
/// is. Otherwise every match of the value is replaced by the handle, and a failure, `output` as
/// [`Prepared::failure`] tells it, releases nothing.
fn released_projection(
    scrubber: Scrubber,
    output: Result<Vec<u8>>,
    received: Received,
    request: &UseRequest,
) -> Result<Release> {
    let handle = request.handle.to_string();
    match received.check {
        Check::Scrub => {
            return Ok(match output {
                Ok(output) => {
                    let output = received.scrub(&scrubber, &output, handle.as_bytes());
                    Release::Ready(output, received.echo())
                }
                // A failure releases nothing, but what it came from may hold the value: that is
                // recorded, and the use is still refused with the failure.
                Err(error) => Release::Ready(Vec::new(), received.echo()).refused(error),
            });
        }
        Check::Unchecked => return Ok(Release::Ready(output?, false)),
        Check::Whole => {}
    }
    let mut checked = received.into_kept();
    if let Ok(output) = &output {
        checked.push(Zeroizing::new(output.clone()));
    }
    Ok(Release::Whole(WholeRelease {
        scrubber,
        opaque: Vec::new(),
        checked,
        released: output,
        withheld: handle.into_bytes(),
    }))
}

/// Whether a Tier L lineage's comparisons ended: a release matched, or this custodian detected
/// a restore, after which what N_try spent is unknown for every lineage (§7.11 Tier L; the
/// bounds table's N_try per lineage lifetime). The restore's mark is durable and never cleared.
pub(crate) fn comparisons_ended(txn: &Txn<'_>, lineage: rtk_types::LineageId) -> bool {
    let restored = txn.meta().restored_at.is_some();
    txn.registry()
        .ledgers()
        .get(&lineage)
        .is_some_and(|ledger| {
            ledger.candidate_comparisons_ended()
                || restored && ledger.tier() == rtk_secrets::ledger::Tier::L
        })
}

/// End a Tier L lineage's comparisons in the transaction that shows why: a release that
/// matched (§7.11 Tier L, N_try).
pub(crate) fn end_comparisons(txn: &mut Txn<'_>, lineage: rtk_types::LineageId) {
    if let Some(mut ledger) = txn.registry().ledgers().get(&lineage).cloned()
        && ledger.tier() == rtk_secrets::ledger::Tier::L
        && !ledger.candidate_comparisons_ended()
    {
        ledger.end_candidate_comparisons();
        txn.registry_mut().ledgers_mut().insert(lineage, ledger);
    }
}

fn attestation(cell: &CellRecord, now: Timestamp) -> CellAttestation {
    CellAttestation {
        caller: cell.principal,
        key: cell.key,
        attestation_digest: rtk_crypto::sha256(&cell.attestation),
        valid_until: cell.valid_until,
        verified: !cell.destroyed && now < cell.valid_until,
    }
}

/// The ledger position of a spend: the slice ordinal or the register slot.
pub(crate) fn ordinal(stamp: SpendStamp) -> u64 {
    match stamp {
        SpendStamp::Uncounted => 0,
        SpendStamp::Partitioned { ordinal, .. } => ordinal,
        SpendStamp::Sequenced { slot, .. } => slot,
    }
}

/// The reviewed adapter facts admission reads (never from the cell).
fn admission<'a>(
    adapter: &'a dyn BoundAdapter,
    reviewed: bool,
    prepared: &Prepared,
    reflection: &'a rtk_secrets::twin::ReflectionBook,
    twin: Option<&'a rtk_secrets::twin::TwinGate>,
) -> AdapterAdmission<'a> {
    let manifest = adapter.manifest();
    let op = prepared.operation;
    let grammar_valid = op.is_some_and(|o| {
        prepared.plan.is_some()
            && (prepared.clause.class == UseClass::Mediated(o.class)
                || o.class == MraClass::Mra2
                    && prepared.clause.class == UseClass::Mediated(MraClass::Mra3)
                || prepared.clause.class == UseClass::Mediated(MraClass::Mra4))
            && (manifest.id == "sshsig" || prepared.domain == manifest.domain)
    });
    let parameters_safe = op.is_some_and(|o| o.params.iter().filter(|p| p.fixed).all(|spec| {
        matches!((prepared.clause.parameters.get(spec.name), prepared.params.get(spec.name)),
            (Some(rtk_secrets::policy::ParameterRule::Enumeration(allowed)), Some(rtk_secrets::policy::Parameter::Text(actual)))
                if allowed.len() == 1 && allowed.contains(actual))
    })) && prepared.params.values().all(|p| match p {
        rtk_secrets::policy::Parameter::Text(s) => !s.starts_with("secret:"),
        _ => true,
    });
    let mut admission =
        crate::adapter::admission_metadata(manifest, &prepared.clause, reviewed, reflection, twin);
    admission.grammar_valid = grammar_valid;
    admission.parameters_safe = parameters_safe;
    admission
}

/// Whether a use of this effective class is compared with its twin.
fn twin_gated(class: UseClass, record: &HandleRecord) -> bool {
    class == UseClass::Mediated(MraClass::Mra2) && record.twin.is_some()
}

/// What the cell that `output` enters learns of the value with it, released under `class`.
fn output_provenance(
    class: UseClass,
    record: &HandleRecord,
    charged: bool,
    output: &[u8],
) -> rtk_secrets::release::Provenance {
    use rtk_secrets::release::Provenance;
    // That a pair was answered differently is one bit, charged to both lineages.
    if charged || output == crate::protocol::SEALED {
        Provenance::ChargedProjection
    } else if class == UseClass::Mediated(MraClass::Mra1) {
        Provenance::KeyBound
    } else if class == UseClass::Mediated(MraClass::Mra4) {
        Provenance::Contained
    } else if twin_gated(class, record) {
        Provenance::TwinMatched
    } else {
        Provenance::UncertifiedMediated
    }
}

/// Binds a reservation to the exact signed passport whose preflight passed every check.
fn reserve_passport_digest(passport: &Signed<UseRequest>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.custodian.reserve-passport/1",
        passport,
    )?)
}

/// The preflight record of a signed passport, keyed as admission keys it.
fn reserve_preflight_key(passport: &Signed<UseRequest>) -> Result<[u8; 32]> {
    passport
        .verify(&passport.statement.cell_key)
        .map_err(|_| Error::new(Outcome::SignatureInvalid, "reserve passport"))?;
    passport_id(&passport.statement)
}

/// A reservation step proceeds only for the exact passport, in its live cell, whose sequenced
/// preflight passed every check here within the revocation-freshness bound, on a live secret.
/// Returns the use's count command at the custodian's restoration epoch.
fn check_reserve_preflight(
    record: &HandleRecord,
    preflight: Option<&Preflight>,
    cell: Option<&CellRecord>,
    passport: &Signed<UseRequest>,
    epoch: u64,
    now: Timestamp,
) -> Result<[u8; 32]> {
    let command = epoch_count_command(&passport.statement, epoch)?;
    let digest = reserve_passport_digest(passport)?;
    let policy = &record.bundle.policy;
    if policy.budget.mode != BudgetMode::Sequenced
        || record.revoked
        || record.envelope.is_none()
        || now >= policy.expires
        || record.space != passport.statement.space
        || !cell.is_some_and(|cell| {
            !cell.destroyed && now < cell.valid_until && cell.key == passport.statement.cell_key
        })
        || !preflight.is_some_and(|p| {
            p.handle == policy.handle
                && p.command == command
                && p.passport == digest
                && now >= p.at
                && now.saturating_since(p.at) <= policy.revocation_freshness
        })
    {
        return Err(Error::denied(
            "a reservation needs this exact passport's current preflight",
        ));
    }
    if record
        .spend
        .as_ref()
        .is_some_and(|log| log.policy_digest() != policy.digest().unwrap_or_default())
    {
        return Err(Error::new(Outcome::EpochStale, "reserve policy changed"));
    }
    Ok(command)
}

pub(crate) fn reserve_progress(record: &HandleRecord, command: &[u8; 32]) -> ReserveProgress {
    let log = record.spend.as_ref();
    ReserveProgress {
        through: log.map_or(rtk_types::Seq(0), |log| log.through()),
        winner: log
            .and_then(|log| log.winner(command))
            .map(|winner| winner.stamp()),
    }
}

impl Custodian {
    /// How far this custodian has verified the creating space, and the slot an exact
    /// preflighted passport's use won, if it has won.
    pub async fn reserve_status(&self, passport: &Signed<UseRequest>) -> Result<ReserveProgress> {
        let now = self.now();
        let key = reserve_preflight_key(passport)?;
        self.read(|state, _| {
            let record = state
                .handles
                .get(&passport.statement.handle)
                .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
            self.check_feed(record, self.now())?;
            let preflight = state.preflights.get(&key);
            let cell = preflight
                .and_then(|p| p.cell)
                .and_then(|id| state.cells.get(&id));
            let command = check_reserve_preflight(
                record,
                preflight,
                cell,
                passport,
                state.meta.count_epoch,
                now,
            )?;
            Ok(reserve_progress(record, &command))
        })
        .await
    }

    /// Sign the reservation of the next slot for an exact preflighted passport, against the
    /// prefix this custodian verified (§7.11 `sequenced`). The endpoint publishes it sealed; only
    /// this custodian's replay decides whether it won.
    pub async fn prepare_reserve(
        &self,
        passport: &Signed<UseRequest>,
    ) -> Result<Signed<rtk_secrets::sealed_register::SpendProposal>> {
        let now = self.now();
        let key = reserve_preflight_key(passport)?;
        let proposal = self
            .read(|state, _| {
                let record = state
                    .handles
                    .get(&passport.statement.handle)
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
                self.check_feed(record, self.now())?;
                let preflight = state.preflights.get(&key);
                let cell = preflight
                    .and_then(|p| p.cell)
                    .and_then(|id| state.cells.get(&id));
                let command = check_reserve_preflight(
                    record,
                    preflight,
                    cell,
                    passport,
                    state.meta.count_epoch,
                    now,
                )?;
                let me = self.inner.keys.named_in(&record.bundle.policy);
                Ok(record.register()?.proposal(me, command, 1)?)
            })
            .await?;
        Ok(Signed::sign(proposal, self.inner.keys.device())?)
    }

    /// Rebuild only from signed, gap-free pages of the original space.
    /// The anchored projection is separate from the usage ledger. Neither
    /// a caller-supplied cutoff nor loss of a page can replenish that ledger.
    pub async fn recover_spend(
        &self,
        cut: &crate::protocol::SpendCut,
        items: &[ReserveProofItem],
    ) -> Result<crate::protocol::SpendReview> {
        self.transact(|txn, durable| {
            let mut record = txn.handle(&cut.handle).cloned().ok_or(Outcome::NotFound)?;
            let policy = &record.bundle.policy;
            if record.space != cut.source
                || cut.source == cut.destination
                || cut.anchor.0 == 0
                || self.inner.keys.local_recipient(policy)?.principal != cut.principal
            {
                return Err(Outcome::NotFound.into());
            }
            let mut projection = match record.projection.take() {
                Some((prior, log)) if &prior == cut => log,
                _ => rtk_secrets::sealed_register::SealedSpendLog::new(cut.source, policy)?,
            };
            if !items.is_empty() {
                let sequencer = record.sequencer.ok_or(Outcome::SecretBudgetUnreachable)?;
                let mut custodians = record.signers();
                custodians.insert(
                    self.inner.keys.named_in(policy),
                    self.inner.keys.statement_key(),
                );
                let page: Vec<_> = items.iter().map(ReserveProofItem::borrowed).collect();
                projection.replay_page(policy, &sequencer, &custodians, cut.anchor, &page)?;
            }
            let through = projection.through();
            let complete = through == cut.anchor;
            let unknown = if complete {
                record.register()?.excluded(&projection)?
            } else {
                Vec::new()
            };
            // The open debit is committed before any outside call. Closing
            // moves it to the ledger. Never infer an attempt by timestamp,
            // slot number alone or a match on another policy generation.
            let mut attempts = std::collections::BTreeSet::new();
            if !unknown.is_empty() {
                let state = &durable.state;
                for entry in state
                    .open_uses
                    .values()
                    .chain(state.ledger.values().map(|e| &e.statement))
                {
                    if entry.handle == cut.handle
                        && entry.event == LedgerEvent::Use
                        && entry.scope.is_some_and(|scope| {
                            scope.space == cut.source
                                && scope.generation == policy.generation
                                && scope.principal == cut.principal
                        })
                        && let Some(SpendStamp::Sequenced { seq, .. }) = entry.stamp
                        && unknown.binary_search(&seq).is_ok()
                        && let Some(attempt) = entry.attempt
                    {
                        attempts.insert((seq, attempt));
                    }
                }
            }
            let remaining = complete.then(|| projection.remaining());
            if !items.is_empty() {
                record.projection = Some((cut.clone(), projection));
                txn.put_handle(cut.handle, record);
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Custodian,
                    "verified a page of the retired spend register",
                    space = cut.source,
                    through = through.0,
                    complete = complete
                );
            }
            Ok(crate::protocol::SpendReview {
                through,
                remaining,
                unknown,
                attempts: attempts.into_iter().collect(),
            })
        })
        .await
    }

    /// Verify and apply the next page of the creating space: every message after this
    /// custodian's progress, gap-free and sequencer-signed, with the opening of every `state`
    /// message. A page that fails verification changes nothing. Messages this custodian already
    /// verified, for another use of the same secret, are skipped.
    pub async fn replay_reserve(
        &self,
        passport: &Signed<UseRequest>,
        terminal: rtk_types::Seq,
        items: &[ReserveProofItem],
    ) -> Result<ReserveProgress> {
        let now = self.now();
        let key = reserve_preflight_key(passport)?;
        self.transact(|txn, _| {
            let mut record = txn
                .handle(&passport.statement.handle)
                .cloned()
                .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
            self.check_feed(&record, self.now())?;
            let preflight = txn.preflight(&key);
            let cell = preflight.and_then(|p| p.cell).and_then(|id| txn.cell(&id));
            let command = check_reserve_preflight(
                &record,
                preflight,
                cell,
                passport,
                txn.meta().count_epoch,
                now,
            )?;
            if self.advance_register(&mut record, terminal, items)? {
                txn.put_handle(passport.statement.handle, record.clone());
            }
            Ok(reserve_progress(&record, &command))
        })
        .await
    }
}

impl HandleRecord {
    pub(crate) fn refusal(
        &self,
        principal: rtk_types::PrincipalId,
        on_behalf_of: Option<rtk_types::PrincipalId>,
        name: &str,
        outcome: Outcome,
        now: Timestamp,
    ) -> UseLedgerEntry {
        let clause = self.bundle.policy.clause(name).ok();
        UseLedgerEntry {
            receipt: None,
            readers: crate::state::ledger_readers(&self.bundle.policy),
            scope: Some(self.scope(principal)),
            seq: 0,
            use_class: clause.map(|clause| clause.class),
            handle: self.bundle.policy.handle,
            event: LedgerEvent::Use,
            use_name: clause.map_or("unknown-use", |c| c.name.as_str()).to_owned(),
            destination: clause
                .map(|c| destination_label(&c.destination))
                .unwrap_or_default(),
            stamp: None,
            at: now,
            outcome: Some(outcome),
            reveal_equivalent: clause
                .is_some_and(|c| c.class == UseClass::Mediated(MraClass::Mra4)),
            echo_detected: false,
            attempt: None,
            on_behalf_of,
        }
    }
    /// The spend register as this custodian verified it so far, or an unread one.
    pub(crate) fn register(&self) -> Result<rtk_secrets::sealed_register::SealedSpendLog> {
        Ok(match &self.spend {
            Some(log) => log.clone(),
            None => {
                rtk_secrets::sealed_register::SealedSpendLog::new(self.space, &self.bundle.policy)?
            }
        })
    }
}
