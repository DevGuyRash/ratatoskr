//! Harness-local replay inputs for §15.4 machine probes. Shipped drivers cannot depend on
//! these dev-crate DTOs; see README for the shared-schema handoff. Private material comes from
//! the authorized local request store through `ReplaySecrets`; they never enter TraceRecord.
mod runtime;
use crate::{
    Error, TraceFailure,
    store::{RestoreInput, restore_decision},
};
use rtk_crypto::{EffectKey, VerifyingKey};
pub use rtk_delivery::{Acceptance, SequencerDecision, trace::Input as RuntimeInput};
use rtk_delivery::{
    AttemptState, Claim, ClaimCoordinator, EffectChecks, EffectClassification, EffectDeclaration,
    EffectMachine, ExternalResult, JournalResult, LookupResult, QuorumStatus, RecoveredOutcome,
    RecoveryAction, SendKey, SendRequest, Sequencer, SequencerConfig, SignerBinding,
    StoredAcceptance, classify_operation,
};
use rtk_env::TraceRecord;
use rtk_proto::{
    AttemptEvent, AttemptRecord, DedupKey, EvidenceEvent, ExtKey, OutcomeRecord, OutcomeStatus,
    Signed,
};
use rtk_types::*;
pub use runtime::check_runtime_trace;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Policy decisions made by other domains, recorded without their private policy documents.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checks {
    pub claim: Claim,
    pub authority: Option<Outcome>,
    pub budget: Option<Outcome>,
    pub burn: Option<Outcome>,
    pub consent: Option<Outcome>,
    pub deadline: Timestamp,
    pub evidence_complete: bool,
    pub broker_regressed: bool,
}
impl Checks {
    pub fn allowed(claim: Claim, deadline: Timestamp) -> Self {
        Self {
            claim,
            authority: None,
            budget: None,
            burn: None,
            consent: None,
            deadline,
            evidence_complete: true,
            broker_regressed: false,
        }
    }
    fn machine(&self) -> EffectChecks {
        let result = |o: &Option<Outcome>| o.clone().map_or(Ok(()), Err);
        EffectChecks {
            authority: result(&self.authority),
            budget: result(&self.budget),
            burn: result(&self.burn),
            consent: result(&self.consent),
            current_holder: self.claim.holder,
            claim_generation: self.claim.claim_generation,
            lease_expires: self.claim.lease_expires_at,
            deadline: self.deadline,
            evidence_complete: self.evidence_complete,
            broker_regressed: self.broker_regressed,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Binding {
    pub device: DeviceId,
    pub key: VerifyingKey,
}
impl Binding {
    fn machine(&self) -> SignerBinding {
        SignerBinding {
            device: self.device,
            key: self.key,
        }
    }
}

/// Every classification fact must be recorded, including the provider's retention contract.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Contract {
    pub class: EffectClass,
    pub stance: E3Stance,
    pub duplicate_tolerant: bool,
    pub internal_transaction_dedup_fence: bool,
    pub synchronous_durability: bool,
    pub durable_external_keys: bool,
    pub external_lookup: bool,
    pub external_retention: DurationMs,
    pub retry_horizon: DurationMs,
    pub redrive_horizon: DurationMs,
    pub clock_skew: DurationMs,
}
impl Contract {
    pub fn classification(self) -> Result<EffectClassification, Error> {
        Ok(classify_operation(Some(EffectDeclaration {
            class: Some(self.class),
            stance: self.stance,
            duplicate_tolerant: self.duplicate_tolerant,
            internal_transaction_dedup_fence: self.internal_transaction_dedup_fence,
            synchronous_durability: self.synchronous_durability,
            durable_external_keys: self.durable_external_keys,
            external_lookup: self.external_lookup,
            external_retention: self.external_retention,
            retry_horizon: self.retry_horizon,
            redrive_horizon: self.redrive_horizon,
            clock_skew: self.clock_skew,
        }))?)
    }
    pub fn rehearsal(class: EffectClass, stance: E3Stance) -> Self {
        Self {
            class,
            stance,
            duplicate_tolerant: stance == E3Stance::AtLeastOnce,
            internal_transaction_dedup_fence: true,
            synchronous_durability: true,
            durable_external_keys: true,
            external_lookup: true,
            external_retention: rtk_types::defaults::DEDUP_RETENTION,
            retry_horizon: DurationMs::from_days(1),
            redrive_horizon: DurationMs::from_days(7),
            clock_skew: DurationMs::from_secs(30),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EffectInput {
    Init {
        request: RequestId,
        contract: Contract,
    },
    Prepare {
        event: AttemptEvent,
        binding: Binding,
        checks: Checks,
    },
    Journal {
        dedup: DedupKey,
        refusal: Option<Outcome>,
    },
    Start {
        checks: Checks,
    },
    Observe {
        status: OutcomeStatus,
        pre_call_failure: bool,
        details: Option<Seq>,
    },
    RecordOutcome {
        record: Signed<OutcomeRecord>,
        binding: Binding,
        checks: Checks,
    },
    Recover {
        record: Signed<AttemptRecord>,
        outcome: Option<(Signed<OutcomeRecord>, Binding)>,
        binding: Binding,
        complete: bool,
    },
    Gap,
    Lookup {
        found: Option<bool>,
        complete: bool,
    },
    RecordLookup {
        found: Option<bool>,
        details: Option<Seq>,
        checks: Checks,
    },
    Duplicate,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ClaimInput {
    Init {
        last: Generation,
        claim: Option<Claim>,
        eligible: BTreeSet<DeviceId>,
        declined: BTreeSet<DeviceId>,
        quorum: bool,
    },
    Acquire {
        holder: DeviceId,
        lease: DurationMs,
    },
    Check {
        holder: DeviceId,
        generation: Generation,
    },
    Decline {
        holder: DeviceId,
        generation: Generation,
    },
    Quorum(bool),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSend {
    pub key: SendKey,
    pub accepted: Acceptance,
    pub scheduled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SequencerInput {
    Init {
        space: SpaceId,
        generation: Generation,
        holder: DeviceId,
        next: Seq,
        config: SequencerConfig,
        rows: Vec<StoredSend>,
        quorum: bool,
    },
    Accept(SendRequest),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WakeInput {
    pub sender: PrincipalId,
    pub recipient: PrincipalId,
    pub request: rtk_wake::WakeRequest,
    pub right_ceiling: WakeLevel,
    pub interrupt: bool,
    pub right_targets: BTreeSet<PrincipalId>,
    pub valid_from: Option<Seq>,
    pub valid_until: Option<Seq>,
    pub consent: WakeLevel,
    pub quiet: WakeLevel,
    pub message_seq: Option<Seq>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Input {
    Reset,
    Effect {
        effect: EffectId,
        input: Box<EffectInput>,
    },
    Claim {
        request: RequestId,
        input: ClaimInput,
    },
    Sequencer(SequencerInput),
    Copy {
        copy: rtk_retention::copy::RecipientCopy,
        envelope: rtk_retention::policy::Envelope,
        class: rtk_proto::HeaderBurnClass,
        deliver: bool,
    },
    WakeInit {
        capacity: u32,
        window: DurationMs,
        coalesce: DurationMs,
    },
    Wake(WakeInput),
    Labels(rtk_labels::LabelInputs),
    Restore(Box<RestoreInput>),
}
impl Input {
    pub fn machine(&self) -> &'static str {
        match self {
            Self::Reset => "rtk.trace.reset",
            Self::Effect { .. } => "delivery.effect",
            Self::Claim { .. } => "delivery.claim",
            Self::Sequencer(_) => "delivery.sequencer",
            Self::Copy { .. } => "retention.copy",
            Self::WakeInit { .. } | Self::Wake(_) => "wake.grant",
            Self::Labels(_) => "labels.evaluate",
            Self::Restore(_) => "store.restore",
        }
    }
}

/// Concrete machine decisions in a trace. Only inputs are decoded; expected decision bytes
/// are compared to a fresh evaluation, so a recorded answer cannot authorize itself.
#[derive(Clone, Debug, Serialize)]
pub enum Decision {
    Unit,
    Refused(Outcome),
    Event(EvidenceEvent),
    State(AttemptState),
    Recovery(RecoveryAction),
    Permit {
        attempt: AttemptId,
        key: ExtKey,
        generation: Generation,
    },
    OutcomeRecord(OutcomeRecord),
    Claim(Claim),
    Sequenced {
        acceptance: Option<Acceptance>,
        duplicate: bool,
        outcome: Outcome,
    },
    Copy {
        copy: rtk_retention::copy::RecipientCopy,
        stop_retries: bool,
        sender_outcome: Option<Outcome>,
        refusal: Option<Outcome>,
    },
    Wake(rtk_wake::WakeGrant),
    Label(rtk_labels::LabelDecision),
    Restore {
        serving: bool,
        failures: Vec<(String, String)>,
        gaps: Vec<(RequestId, Outcome)>,
    },
}

/// Stable trace encoding; Debug formatting is never part of replay bytes.
pub(crate) fn restore_result(decision: rtk_store::RestoreDecision) -> Decision {
    match decision {
        rtk_store::RestoreDecision::Serve => Decision::Restore {
            serving: true,
            failures: vec![],
            gaps: vec![],
        },
        rtk_store::RestoreDecision::FailClosed {
            failures,
            evidence_gaps,
        } => Decision::Restore {
            serving: false,
            failures: failures
                .into_iter()
                .map(|(kind, why)| {
                    (
                        kind.name().into(),
                        match why {
                            rtk_store::RestoreFailure::Unavailable
                            | rtk_store::RestoreFailure::UnavailableObject(_) => "unavailable",
                            rtk_store::RestoreFailure::MissingRecovery(_) => "missing-recovery",
                            rtk_store::RestoreFailure::HashChainGap => "hash-chain-gap",
                            rtk_store::RestoreFailure::Forged(_) => "forged",
                            rtk_store::RestoreFailure::BehindWitness => "behind-witness",
                            rtk_store::RestoreFailure::LocalOnly => "local-only",
                        }
                        .into(),
                    )
                })
                .collect(),
            gaps: evidence_gaps
                .into_iter()
                .map(|g| (g.request_id, g.outcome))
                .collect(),
        },
    }
}

// Type erasure here serves the real replay boundary: production prepare/recover accept arbitrary
// Serialize arguments. Retaining their original Rust types preserves the exact RCE commitment.
trait PrivateEffect {
    fn key(&self) -> &EffectKey;
    fn apply(
        &self,
        machine: &mut EffectMachine,
        input: &EffectInput,
        at: Timestamp,
    ) -> Result<Decision, Error>;
}
struct Material<A, T> {
    key: EffectKey,
    op: String,
    args: A,
    target: T,
}
impl<A: Serialize, T: Serialize> PrivateEffect for Material<A, T> {
    fn key(&self) -> &EffectKey {
        &self.key
    }
    fn apply(
        &self,
        m: &mut EffectMachine,
        input: &EffectInput,
        at: Timestamp,
    ) -> Result<Decision, Error> {
        Ok(match input {
            EffectInput::Prepare {
                event,
                binding,
                checks,
            } => Decision::Event(m.prepare(
                event.clone(),
                &binding.machine(),
                &self.key,
                &self.op,
                &self.args,
                &self.target,
                &checks.machine(),
                at,
            )?),
            EffectInput::Recover {
                record,
                outcome,
                binding,
                complete,
            } => Decision::Recovery(m.recover(
                record.clone(),
                outcome.as_ref().map(|(r, b)| RecoveredOutcome {
                    record: r.clone(),
                    binding: b.machine(),
                }),
                &binding.machine(),
                &self.op,
                &self.args,
                &self.target,
                *complete,
                &self.key,
            )?),
            _ => return Err(Error::Malformed),
        })
    }
}
/// Private, in-process inputs for effect replay. No Debug, Display or serialization. A real
/// driver reconstructs this from its authorized sealed request; never put it in a trace file.
#[derive(Default)]
pub struct ReplaySecrets {
    effects: BTreeMap<EffectId, Box<dyn PrivateEffect>>,
}
impl ReplaySecrets {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert_effect<A: Serialize + 'static, T: Serialize + 'static>(
        &mut self,
        effect: EffectId,
        key: EffectKey,
        op: String,
        args: A,
        target: T,
    ) -> Result<(), Error> {
        if self.effects.contains_key(&effect) {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        self.effects.insert(
            effect,
            Box::new(Material {
                key,
                op,
                args,
                target,
            }),
        );
        Ok(())
    }
    fn get(&self, effect: &EffectId) -> Result<&dyn PrivateEffect, Error> {
        self.effects.get(effect).map(|x| &**x).ok_or(Error::Trace {
            index: 0,
            kind: TraceFailure::Material,
        })
    }
}
struct Wakes {
    budgets: rtk_wake::WakeBudgetLedger,
    coalescer: rtk_wake::WakeCoalescer,
    cycles: rtk_wake::WakeCycleDetector,
}
#[derive(Default)]
struct Machines {
    effects: BTreeMap<EffectId, EffectMachine>,
    claims: BTreeMap<RequestId, ClaimCoordinator>,
    sequencers: BTreeMap<SpaceId, Sequencer>,
    wake: Option<Wakes>,
}
impl Machines {
    fn step(
        &mut self,
        input: &Input,
        at: Timestamp,
        private: &ReplaySecrets,
    ) -> Result<Decision, Error> {
        let result = self.evaluate(input, at, private);
        match result {
            Err(Error::Refused(o)) => Ok(Decision::Refused(o)),
            other => other,
        }
    }
    fn evaluate(
        &mut self,
        input: &Input,
        at: Timestamp,
        private: &ReplaySecrets,
    ) -> Result<Decision, Error> {
        Ok(match input {
            Input::Reset => {
                *self = Self::default();
                Decision::Unit
            }
            Input::Effect { effect, input }
                if matches!(input.as_ref(), EffectInput::Init { .. }) =>
            {
                let EffectInput::Init { request, contract } = input.as_ref() else {
                    return Err(Error::Malformed);
                };
                self.effects.insert(
                    *effect,
                    EffectMachine::new(*effect, *request, contract.classification()?)?,
                );
                Decision::Unit
            }
            Input::Effect { effect, input } => {
                let m = self.effects.get_mut(effect).ok_or(Error::Malformed)?;
                let input = input.as_ref();
                match input {
                    EffectInput::Init { .. } => return Err(Error::Malformed),
                    EffectInput::Prepare { .. } | EffectInput::Recover { .. } => {
                        private.get(effect)?.apply(m, input, at)?
                    }
                    EffectInput::Journal { dedup, refusal } => {
                        let result = match refusal {
                            None => JournalResult::DurableApplied,
                            Some(Outcome::Fenced) => JournalResult::Fenced,
                            Some(
                                Outcome::JournalUnavailable
                                | Outcome::OutcomeUnknown { reason: None },
                            ) => JournalResult::Unavailable,
                            _ => return Err(Error::Malformed),
                        };
                        Decision::State(m.journal_result(*dedup, result)?)
                    }
                    EffectInput::Start { checks } => {
                        let p = m.start_call(private.get(effect)?.key(), &checks.machine(), at)?;
                        Decision::Permit {
                            attempt: p.attempt_id,
                            key: p.ext_key,
                            generation: p.claim_generation,
                        }
                    }
                    EffectInput::Observe {
                        status,
                        pre_call_failure,
                        details,
                    } => {
                        let result = match (status, pre_call_failure) {
                            (OutcomeStatus::Done, false) => ExternalResult::Done,
                            (OutcomeStatus::FailedDefinite, false) => {
                                ExternalResult::FailedDefinite
                            }
                            (OutcomeStatus::FailedDefinite, true) => ExternalResult::PreCallFailure,
                            (OutcomeStatus::Unknown, false) => ExternalResult::Ambiguous,
                            _ => return Err(Error::Malformed),
                        };
                        Decision::OutcomeRecord(m.observe(result, *details, at)?)
                    }
                    EffectInput::RecordOutcome {
                        record,
                        binding,
                        checks,
                    } => Decision::Event(m.record_outcome(
                        record.clone(),
                        &binding.machine(),
                        &checks.machine(),
                        at,
                    )?),
                    EffectInput::Gap => {
                        Decision::Recovery(m.mark_evidence_gap(private.get(effect)?.key()))
                    }
                    EffectInput::Lookup { found, complete } => {
                        Decision::State(m.lookup_result(lookup(*found), *complete, at)?)
                    }
                    EffectInput::RecordLookup {
                        found,
                        details,
                        checks,
                    } => Decision::OutcomeRecord(m.record_lookup(
                        lookup(*found),
                        *details,
                        &checks.machine(),
                        at,
                    )?),
                    EffectInput::Duplicate => {
                        m.report_duplicate();
                        Decision::State(m.state())
                    }
                }
            }
            Input::Claim { request, input } => match input {
                ClaimInput::Init {
                    last,
                    claim,
                    eligible,
                    declined,
                    quorum,
                } => {
                    let mut c = ClaimCoordinator::from_stored(
                        *request,
                        *last,
                        *claim,
                        eligible.clone(),
                        declined.clone(),
                    )?;
                    c.set_quorum(quorum_status(*quorum));
                    self.claims.insert(*request, c);
                    Decision::Unit
                }
                other => {
                    let c = self.claims.get_mut(request).ok_or(Error::Malformed)?;
                    match other {
                        ClaimInput::Acquire { holder, lease } => {
                            Decision::Claim(c.acquire(*holder, at, *lease)?)
                        }
                        ClaimInput::Check { holder, generation } => {
                            c.check(*holder, *generation, at)?;
                            Decision::Unit
                        }
                        ClaimInput::Decline { holder, generation } => {
                            Decision::Refused(c.decline(*holder, *generation, at)?)
                        }
                        ClaimInput::Quorum(q) => {
                            c.set_quorum(quorum_status(*q));
                            Decision::Unit
                        }
                        _ => return Err(Error::Malformed),
                    }
                }
            },
            Input::Sequencer(SequencerInput::Init {
                space,
                generation,
                holder,
                next,
                config,
                rows,
                quorum,
            }) => {
                let mut s = Sequencer::from_stored(
                    *space,
                    *generation,
                    *holder,
                    *next,
                    *config,
                    rows.iter()
                        .map(|r| StoredAcceptance {
                            key: r.key,
                            accepted: r.accepted,
                            scheduled: r.scheduled,
                        })
                        .collect(),
                )?;
                s.set_quorum(quorum_status(*quorum));
                self.sequencers.insert(*space, s);
                Decision::Unit
            }
            Input::Sequencer(SequencerInput::Accept(request)) => {
                let s = self
                    .sequencers
                    .get_mut(&request.space)
                    .ok_or(Error::Malformed)?;
                let d = s.accept(at, request.clone())?;
                s.commit(request.clone(), &d)?;
                let (acceptance, duplicate) = match d {
                    SequencerDecision::Accepted(a) => (Some(a), false),
                    SequencerDecision::Deduplicated(a) => (Some(a), true),
                    SequencerDecision::Overloaded { .. } => (None, false),
                };
                Decision::Sequenced {
                    acceptance,
                    duplicate,
                    outcome: d.outcome(),
                }
            }
            Input::Copy {
                copy,
                envelope,
                class,
                deliver,
            } => {
                let mut copy = copy.clone();
                let facts = rtk_retention::policy::TriggerFacts::default();
                let d = if *deliver {
                    copy.deliver(envelope, class, at, facts)?
                } else {
                    copy.evaluate(envelope, class, at, facts)?
                };
                Decision::Copy {
                    copy,
                    stop_retries: d.stop_retries,
                    sender_outcome: d.sender_outcome,
                    refusal: d.refusal,
                }
            }
            Input::WakeInit {
                capacity,
                window,
                coalesce,
            } => {
                self.wake = Some(Wakes {
                    budgets: rtk_wake::WakeBudgetLedger::new(
                        rtk_wake::WakeBudget::new(*capacity, *window),
                        rtk_wake::WakeBudget::new(*capacity, *window),
                    ),
                    coalescer: rtk_wake::WakeCoalescer::new(*coalesce),
                    cycles: rtk_wake::WakeCycleDetector::new(*window, 1024, 10),
                });
                Decision::Unit
            }
            Input::Wake(i) => {
                let w = self.wake.as_mut().ok_or(Error::Malformed)?;
                let rights = rtk_wake::WakeRights {
                    ceiling: i.right_ceiling,
                    interrupt: i.interrupt,
                    multicast: false,
                    targets: rtk_wake::WakeTargetScope::AllowList(i.right_targets.clone()),
                    sender_limit: None,
                    sender_duration: None,
                    borrowed: Default::default(),
                    valid_from: i.valid_from,
                    valid_until: i.valid_until,
                };
                w.cycles.attempt(at, i.sender, i.recipient);
                let grant = rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
                    now: at,
                    sender: i.sender,
                    recipient: i.recipient,
                    request: &i.request,
                    rights: &rights,
                    consent_ceiling: i.consent,
                    quiet_hours_ceiling: i.quiet,
                    budgets: &mut w.budgets,
                    coalescer: &mut w.coalescer,
                    group: None,
                    role: None,
                    message_seq: i.message_seq,
                    cycles: &w.cycles,
                })?;
                if grant.granted != WakeLevel::None {
                    let _ = w.cycles.record_edge(at, i.sender, i.recipient);
                }
                Decision::Wake(grant)
            }
            Input::Labels(i) => Decision::Label(rtk_labels::labels::evaluate(i, at)),
            Input::Restore(i) => restore_result(restore_decision(i.as_ref())?),
        })
    }
}
fn quorum_status(q: bool) -> QuorumStatus {
    if q {
        QuorumStatus::Established
    } else {
        QuorumStatus::Lost
    }
}
fn lookup(v: Option<bool>) -> LookupResult {
    match v {
        Some(true) => LookupResult::Found,
        Some(false) => LookupResult::NotFound,
        None => LookupResult::Unknown,
    }
}

/// Harness driver. These DTOs are not a production recording API; tier rules prohibit
/// shipped broker/SDK dependencies on this crate.
#[derive(Default)]
pub struct TraceDriver {
    machines: Machines,
    records: Vec<TraceRecord>,
}
impl TraceDriver {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn apply(
        &mut self,
        input: Input,
        at: Timestamp,
        private: &ReplaySecrets,
    ) -> Result<Decision, Error> {
        let decision = self.machines.step(&input, at, private)?;
        self.records.push(TraceRecord::new(
            input.machine(),
            rtk_codec::to_vec(&input)?,
            rtk_codec::to_vec(&decision)?,
            at,
        ));
        Ok(decision)
    }
    pub fn effect(&self, id: EffectId) -> Option<&EffectMachine> {
        self.machines.effects.get(&id)
    }
    pub fn records(&self) -> &[TraceRecord] {
        &self.records
    }
    pub fn into_records(self) -> Vec<TraceRecord> {
        self.records
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceCheck {
    pub records: usize,
    pub digest: [u8; 32],
}
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: rtk_proto::MAX_FRAME_LEN,
    max_depth: 48,
    max_seq_len: 65_536,
};
/// Check every record, in order, and stop at the first divergence. This checks decisions,
/// not authenticity or trace completeness: drivers must also retain their signed runtime evidence.
pub fn check_trace(records: &[TraceRecord], private: &ReplaySecrets) -> Result<TraceCheck, Error> {
    if records.is_empty() {
        return Err(Error::Trace {
            index: 0,
            kind: TraceFailure::Missing,
        });
    }
    let mut machines = Machines::default();
    for (index, record) in records.iter().enumerate() {
        let fail = |kind| Error::Trace { index, kind };
        if record.input.len() > LIMITS.max_size || record.decision.len() > LIMITS.max_size {
            return Err(fail(TraceFailure::Input));
        }
        if !record.digest_matches() {
            return Err(fail(TraceFailure::Digest));
        }
        let input: Input = rtk_codec::from_slice_with_limits(&record.input, LIMITS)
            .map_err(|_| fail(TraceFailure::Input))?;
        if record.machine != input.machine() {
            return Err(fail(TraceFailure::Machine));
        }
        let decision = machines.step(&input, record.at, private).map_err(|e| {
            fail(
                if matches!(
                    e,
                    Error::Trace {
                        kind: TraceFailure::Material,
                        ..
                    }
                ) {
                    TraceFailure::Material
                } else {
                    TraceFailure::Input
                },
            )
        })?;
        if rtk_codec::to_vec(&decision)? != record.decision {
            return Err(fail(TraceFailure::Decision));
        }
    }
    Ok(TraceCheck {
        records: records.len(),
        digest: trace_digest(records)?,
    })
}
/// Chained digest bounds auxiliary memory and includes machine names, time, inputs and decisions.
pub fn trace_digest(records: &[TraceRecord]) -> Result<[u8; 32], Error> {
    let mut hash = rtk_crypto::sha256(b"ratatoskr.rehearsal.trace/1");
    for record in records {
        let bytes = rtk_codec::to_vec(&(
            hash,
            &record.machine,
            record.input_digest,
            &record.input,
            &record.decision,
            record.at,
        ))?;
        hash = rtk_crypto::sha256(&bytes);
    }
    Ok(hash)
}
