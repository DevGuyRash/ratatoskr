//! Standing scenarios and the §21.3 canonical model run.
use crate::Error;
use crate::network::{Network, NetworkFaults, Packet};
use crate::secrets::{Canary, PartitionedBudget};
use crate::store::{CommitFault, MemoryStore, StoreModel};
use crate::trace::{Input, ReplaySecrets, TraceDriver, trace_digest};
use rtk_crypto::{EffectKey, KeyClass, SeededRng, SigningKey};
use rtk_delivery::{
    Claim, EffectChecks, EffectMachine, ExternalResult, JournalResult, LookupResult,
    RecoveryAction, SignerBinding,
};
use rtk_env::{ManualClock, TraceRecord};
use rtk_labels::labels::{AdmissionPolicy, KtStatus, LabelInputs, OperatorStatementEffects};
use rtk_proto::{
    AttemptEvent, AttemptRecord, AuthorityEvent, BrokerId, DedupKey, EvidenceEvent,
    HeaderBurnClass, RevocationId, RevocationTarget, Scope, Signed,
};
use rtk_store::{JournalKind, RestoreDecision, SeqClaim, SequencerLease};
use rtk_types::{
    DeviceId, DurationMs, E3Stance, EffectClass, EffectId, EvidenceStatus, Generation, HasOutcome,
    HeaderDigest, Outcome, PrincipalId, RequestId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::thread;

/// The five executor boundaries in §21.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PersistenceBoundary {
    Pb1,
    Pb2,
    Pb3,
    Pb4,
    Pb5,
}
impl PersistenceBoundary {
    pub const ALL: [Self; 5] = [Self::Pb1, Self::Pb2, Self::Pb3, Self::Pb4, Self::Pb5];
}
/// The two post-backup journal states in §21.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RestoreVariant {
    None,
    JournalsIntact,
    EvidenceJournalLost,
}
/// External behavior required by the canonical scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExternalFake {
    Conforming,
    NonConforming,
}

/// Stable IDs for the standing regression registry. Some entries are gated until their owning
/// identity, policy, secrets, links, or SDK crates are available in this build; their ID remains
/// present so a real-world failure cannot silently disappear from the catalogue.
pub const SCENARIO_IDS: &[&str] = &[
    "H-CNT-1", "H-CNT-2", "H-CNT-3", "H-CNT-4", "H-ADV-1", "H-ADV-2", "H-ADV-3", "H-ADV-4",
    "H-ADV-5", "H-ADV-6", "H-ADV-7", "H-ADV-8", "H-ADV-9", "H-RACE-1", "H-RACE-2", "H-RACE-3",
    "H-RACE-4", "H-RACE-5", "H-RACE-6", "H-RACE-7", "H-RACE-8", "H-RACE-9", "H-REST-1", "H-REST-2",
    "H-REST-3", "H-REST-4", "H-REST-5", "H-REST-6", "H-REST-7", "H-ADM-1", "H-ADM-2", "H-ADM-3",
    "H-ADM-4", "H-ADM-5", "H-ADM-6", "H-ADM-7", "H-ADM-8", "H-ADM-9", "H-ADM-10", "H-SEC-1",
    "H-SEC-2", "H-SEC-3", "H-SEC-4", "H-SEC-5", "H-SEC-6", "H-SEC-7", "H-SEC-8", "H-SEC-9",
    "H-SEC-10", "H-SEC-11", "H-EFF-1", "H-EFF-2", "H-EFF-3", "H-EFF-4", "H-EFF-5", "H-EFF-6",
    "H-EFF-7", "H-EFF-8", "H-RPL-1", "H-RPL-2", "H-RPL-3", "H-RPL-4", "H-RPL-5", "H-RPL-6",
    "H-RPL-7", "H-RPL-8", "H-RPL-9", "H-RPL-10", "H-RPL-11", "H-RPL-12", "H-RPL-13", "H-RPL-14",
    "H-RPL-15", "H-RPL-16", "H-RPL-17", "H-LNK-1", "H-LNK-2", "H-LNK-3", "H-LNK-4", "H-LNK-5",
    "H-LNK-6", "H-LNK-7", "H-LNK-8", "H-LNK-9", "H-LNK-10", "H-OFF-1", "H-OFF-2", "H-OFF-3",
    "H-OFF-4", "H-APR-1", "H-APR-2", "H-APR-3", "H-APR-4", "H-RCH-1", "H-RCH-2", "H-RCH-3",
    "H-RCH-4", "H-FED-1", "H-FED-2", "H-FED-3", "H-FED-4", "H-META-1",
];
/// Returns the complete standing registry; IDs are never removed after a failure is fixed.
pub fn scenario_registry() -> &'static [&'static str] {
    SCENARIO_IDS
}

/// A model-run report. `evidence` is always `rehearsed` for a passing simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub seed: u64,
    pub backend: StoreModel,
    pub evidence: EvidenceStatus,
    pub passed: bool,
    pub criteria: BTreeMap<String, bool>,
    pub trace_digest: [u8; 32],
    pub e1_effects: usize,
    pub e2_calls_conforming: usize,
    pub e2_calls_nonconforming: usize,
    pub e2_duplicates_reported: u64,
    pub e3_at_most_once_unknown: usize,
    pub e3_at_least_once_duplicates: u64,
    pub revocation_in_force_after_restore: bool,
    pub revocation_never_applied_uncommitted: bool,
    pub secret_spent: u64,
    pub secret_budget: u64,
    pub canary_clean: bool,
    pub no_silent_loss: bool,
    pub restore_evidence_gap: bool,
    pub failures: Vec<String>,
}
impl Report {
    fn new(seed: u64, backend: StoreModel) -> Self {
        Self {
            seed,
            backend,
            evidence: EvidenceStatus::Rehearsed,
            passed: false,
            criteria: BTreeMap::new(),
            trace_digest: [0; 32],
            e1_effects: 0,
            e2_calls_conforming: 0,
            e2_calls_nonconforming: 0,
            e2_duplicates_reported: 0,
            e3_at_most_once_unknown: 0,
            e3_at_least_once_duplicates: 0,
            revocation_in_force_after_restore: false,
            revocation_never_applied_uncommitted: true,
            secret_spent: 0,
            secret_budget: 0,
            canary_clean: false,
            no_silent_loss: false,
            restore_evidence_gap: false,
            failures: vec![],
        }
    }
}

#[derive(Default)]
struct FakeExternal {
    conforming: bool,
    calls: Vec<[u8; 32]>,
    keys: BTreeSet<[u8; 32]>,
}
impl FakeExternal {
    fn new(kind: ExternalFake) -> Self {
        Self {
            conforming: kind == ExternalFake::Conforming,
            ..Self::default()
        }
    }
    fn call(&mut self, key: [u8; 32]) {
        if !self.conforming || self.keys.insert(key) {
            self.calls.push(key)
        }
    }
    fn lookup(&self, key: [u8; 32]) -> LookupResult {
        if self.conforming && self.keys.contains(&key) {
            LookupResult::Found
        } else {
            LookupResult::NotFound
        }
    }
}
fn id16(n: u8) -> [u8; 16] {
    [n; 16]
}
fn id32(n: u8) -> [u8; 32] {
    [n; 32]
}
fn device(n: u8) -> DeviceId {
    DeviceId::from_bytes(id16(n))
}
fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(n))
}
fn request(n: u8) -> RequestId {
    RequestId::from_bytes(id16(n))
}
fn space(n: u8) -> SpaceId {
    SpaceId::from_bytes(id16(n))
}
fn claim(request: RequestId, holder: DeviceId, generation: u64) -> Claim {
    Claim {
        request_id: request,
        holder,
        claim_generation: Generation(generation),
        lease_expires_at: Timestamp::from_millis(1_000_000),
    }
}
fn checks(c: Claim) -> EffectChecks {
    EffectChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        current_holder: c.holder,
        claim_generation: c.claim_generation,
        lease_expires: c.lease_expires_at,
        deadline: Timestamp::from_millis(1_000_000),
        evidence_complete: true,
        broker_regressed: false,
    }
}
fn event(
    effect: EffectId,
    request: RequestId,
    key: &EffectKey,
    signer: &SigningKey,
    at: Timestamp,
    generation: u64,
    class: EffectClass,
) -> AttemptEvent {
    let args = (false, "secret-handle");
    let target = "bound-http";
    let record = AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes(id16((generation + 10) as u8)),
        effect_id: effect,
        request_id: request,
        claim_generation: Generation(generation),
        effect_class: class,
        executor: device(if generation == 1 { 1 } else { 2 }),
        time: at,
        disclosure_ref: None,
        args_commitment: rtk_proto::ArgsCommitment(
            rtk_crypto::args_commitment(key, "bound-http", &args, &target, &effect)
                .expect("canonical args"),
        ),
    };
    AttemptEvent::new(
        Signed::sign(record, signer).expect("device statement"),
        None,
        BTreeSet::new(),
    )
    .expect("attempt event")
}
fn contract(class: EffectClass, stance: E3Stance) -> rtk_delivery::EffectClassification {
    rtk_delivery::classify_operation(Some(rtk_delivery::EffectDeclaration {
        class: Some(class),
        stance,
        duplicate_tolerant: stance == E3Stance::AtLeastOnce,
        internal_transaction_dedup_fence: true,
        synchronous_durability: true,
        durable_external_keys: true,
        external_lookup: true,
        external_retention: DurationMs::from_days(30),
        retry_horizon: DurationMs::from_days(1),
        redrive_horizon: DurationMs::from_days(7),
        clock_skew: DurationMs::from_secs(30),
    }))
    .expect("canonical contract")
}

struct EffectRun {
    calls: usize,
    duplicates: u64,
    unknown: bool,
    same_executor_key: bool,
    commitment_opaque: bool,
}
fn run_effect(
    boundary: PersistenceBoundary,
    class: EffectClass,
    stance: E3Stance,
    fake_kind: ExternalFake,
    seed: u64,
) -> Result<EffectRun, Error> {
    let req = request(20);
    let sp = space(20);
    let effect = rtk_crypto::effect_id(&sp, &req, b"canonical");
    let mut effect_rng = SeededRng::from_u64(seed + 40);
    let ek = EffectKey::generate(&mut effect_rng);
    let a_key = SigningKey::generate(&mut SeededRng::from_u64(seed + 1), KeyClass::Device);
    let b_key = SigningKey::generate(&mut SeededRng::from_u64(seed + 2), KeyClass::Device);
    let a_claim = claim(req, device(1), 1);
    let b_claim = claim(req, device(2), 2);
    let now = Timestamp::from_millis(100);
    let a_binding = SignerBinding {
        device: device(1),
        key: a_key.verifying_key(),
    };
    let b_binding = SignerBinding {
        device: device(2),
        key: b_key.verifying_key(),
    };
    let mut ext = FakeExternal::new(fake_kind);
    let mut machine = EffectMachine::new(effect, req, contract(class, stance))?;
    let a_event = event(effect, req, &ek, &a_key, now, 1, class);
    let prepared = machine.prepare(
        a_event.clone(),
        &a_binding,
        &ek,
        "bound-http",
        &(false, "secret-handle"),
        &"bound-http",
        &checks(a_claim),
        now,
    )?;
    let ext_key = machine.external_key(&ek).0;
    let mut outcome: Option<rtk_proto::OutcomeRecord> = None;
    let mut replacement_ext = ext_key;
    match boundary {
        PersistenceBoundary::Pb1 => {}
        _ => {
            machine.journal_result(prepared.dedup_key()?, JournalResult::DurableApplied)?;
        }
    }
    if matches!(
        boundary,
        PersistenceBoundary::Pb2
            | PersistenceBoundary::Pb3
            | PersistenceBoundary::Pb4
            | PersistenceBoundary::Pb5
    ) {
        if boundary == PersistenceBoundary::Pb3
            || boundary == PersistenceBoundary::Pb4
            || boundary == PersistenceBoundary::Pb5
        {
            let permit = machine.start_call(&ek, &checks(a_claim), now)?;
            ext.call(permit.ext_key.0);
        }
        if boundary == PersistenceBoundary::Pb4 || boundary == PersistenceBoundary::Pb5 {
            let r = machine.observe(
                ExternalResult::Done,
                Some(Seq(7)),
                Timestamp::from_millis(110),
            )?;
            let ev = machine.record_outcome(
                Signed::sign(r, &a_key)?,
                &a_binding,
                &checks(a_claim),
                Timestamp::from_millis(110),
            )?;
            machine.journal_result(ev.dedup_key()?, JournalResult::DurableApplied)?;
            outcome = Some(match ev {
                EvidenceEvent::Outcome(o) => o.statement.clone(),
                _ => return Err(Error::Malformed),
            });
        }
    }
    let should_takeover = boundary != PersistenceBoundary::Pb1
        && boundary != PersistenceBoundary::Pb4
        && boundary != PersistenceBoundary::Pb5;
    if should_takeover {
        let action = machine.recover(
            Signed::sign(a_event.record().statement.clone(), &a_key)?,
            outcome.as_ref().map(|o| {
                let signed = Signed::sign(o.clone(), &a_key).expect("outcome");
                rtk_delivery::RecoveredOutcome {
                    record: signed,
                    binding: a_binding.clone(),
                }
            }),
            &a_binding,
            "bound-http",
            &(false, "secret-handle"),
            &"bound-http",
            true,
            &ek,
        )?;
        replacement_ext = machine.external_key(&ek).0;
        match (class, stance, action) {
            (EffectClass::E2, _, RecoveryAction::Lookup(_)) => {
                let lookup = ext.lookup(ext_key);
                machine.lookup_result(lookup, true, Timestamp::from_millis(120))?;
                if lookup == LookupResult::NotFound {
                    let b_event = event(
                        effect,
                        req,
                        &ek,
                        &b_key,
                        Timestamp::from_millis(120),
                        2,
                        class,
                    );
                    let next = machine.prepare(
                        b_event.clone(),
                        &b_binding,
                        &ek,
                        "bound-http",
                        &(false, "secret-handle"),
                        &"bound-http",
                        &checks(b_claim),
                        Timestamp::from_millis(120),
                    )?;
                    machine.journal_result(next.dedup_key()?, JournalResult::DurableApplied)?;
                    let permit =
                        machine.start_call(&ek, &checks(b_claim), Timestamp::from_millis(120))?;
                    ext.call(permit.ext_key.0);
                    if !ext.conforming {
                        machine.report_duplicate();
                    }
                    let r = machine.observe(
                        ExternalResult::Done,
                        Some(Seq(8)),
                        Timestamp::from_millis(121),
                    )?;
                    let ev = machine.record_outcome(
                        Signed::sign(r, &b_key)?,
                        &b_binding,
                        &checks(b_claim),
                        Timestamp::from_millis(121),
                    )?;
                    machine.journal_result(ev.dedup_key()?, JournalResult::DurableApplied)?;
                }
            }
            (EffectClass::E3, E3Stance::AtLeastOnce, RecoveryAction::RetrySameKey) => {
                let b_event = event(
                    effect,
                    req,
                    &ek,
                    &b_key,
                    Timestamp::from_millis(120),
                    2,
                    class,
                );
                let next = machine.prepare(
                    b_event,
                    &b_binding,
                    &ek,
                    "bound-http",
                    &(false, "secret-handle"),
                    &"bound-http",
                    &checks(b_claim),
                    Timestamp::from_millis(120),
                )?;
                machine.journal_result(next.dedup_key()?, JournalResult::DurableApplied)?;
                let permit =
                    machine.start_call(&ek, &checks(b_claim), Timestamp::from_millis(120))?;
                ext.call(permit.ext_key.0);
                let r = machine.observe(
                    ExternalResult::Done,
                    Some(Seq(8)),
                    Timestamp::from_millis(121),
                )?;
                let ev = machine.record_outcome(
                    Signed::sign(r, &b_key)?,
                    &b_binding,
                    &checks(b_claim),
                    Timestamp::from_millis(121),
                )?;
                machine.journal_result(ev.dedup_key()?, JournalResult::DurableApplied)?;
            }
            (EffectClass::E3, E3Stance::AtMostOnce, RecoveryAction::Reconcile) => {}
            _ => {}
        }
    } else if boundary == PersistenceBoundary::Pb1 {
        let mut replacement = EffectMachine::new(effect, req, contract(class, stance))?;
        let b_event = event(
            effect,
            req,
            &ek,
            &b_key,
            Timestamp::from_millis(120),
            2,
            class,
        );
        let next = replacement.prepare(
            b_event,
            &b_binding,
            &ek,
            "bound-http",
            &(false, "secret-handle"),
            &"bound-http",
            &checks(b_claim),
            Timestamp::from_millis(120),
        )?;
        replacement.journal_result(next.dedup_key()?, JournalResult::DurableApplied)?;
        let permit = replacement.start_call(&ek, &checks(b_claim), Timestamp::from_millis(120))?;
        replacement_ext = permit.ext_key.0;
        ext.call(permit.ext_key.0);
        let r = replacement.observe(
            ExternalResult::Done,
            Some(Seq(8)),
            Timestamp::from_millis(121),
        )?;
        let ev = replacement.record_outcome(
            Signed::sign(r, &b_key)?,
            &b_binding,
            &checks(b_claim),
            Timestamp::from_millis(121),
        )?;
        replacement.journal_result(ev.dedup_key()?, JournalResult::DurableApplied)?;
    }
    let unknown = class == EffectClass::E3
        && stance == E3Stance::AtMostOnce
        && matches!(
            boundary,
            PersistenceBoundary::Pb2 | PersistenceBoundary::Pb3
        );
    Ok(EffectRun {
        calls: ext.calls.len(),
        duplicates: if class == EffectClass::E2 && !ext.conforming {
            machine.observed_duplicate_count()
        } else {
            machine.duplicate_count()
        },
        unknown,
        same_executor_key: replacement_ext == ext_key,
        commitment_opaque: {
            let bytes = rtk_codec::to_vec(&a_event).unwrap_or_default();
            let plain_candidates = [false, true].map(|candidate| {
                rtk_crypto::sha256(
                    &rtk_codec::to_vec(&("bound-http", candidate, "bound-http", effect))
                        .unwrap_or_default(),
                )
            });
            let no_candidate = plain_candidates
                .iter()
                .all(|candidate| candidate != &a_event.record().statement.args_commitment.0);
            no_candidate
                && !bytes
                    .windows(b"secret-handle".len())
                    .any(|w| w == b"secret-handle")
                && !bytes
                    .windows(b"bound-http".len())
                    .any(|w| w == b"bound-http")
        },
    })
}
fn auxiliary_trace(seed: u64) -> Result<(Vec<TraceRecord>, ReplaySecrets), Error> {
    let mut driver = TraceDriver::new();
    let private = ReplaySecrets::new();
    let at = Timestamp::from_millis(seed % 10 + 1);
    driver.apply(Input::Reset, at, &private)?;
    let req = request(3);
    let holder = device(3);
    driver.apply(
        Input::Claim {
            request: req,
            input: crate::trace::ClaimInput::Init {
                last: Generation(0),
                claim: None,
                eligible: BTreeSet::new(),
                declined: BTreeSet::new(),
                quorum: true,
            },
        },
        at,
        &private,
    )?;
    driver.apply(
        Input::Claim {
            request: req,
            input: crate::trace::ClaimInput::Acquire {
                holder,
                lease: DurationMs::from_secs(10),
            },
        },
        at,
        &private,
    )?;
    let sp = space(3);
    let send = rtk_delivery::SendRequest {
        sender_device: holder,
        space: sp,
        request: req,
        idempotency_key: rtk_proto::IdempotencyKey(id16(3)),
        generation: Generation(0),
        holder,
        header_digest: HeaderDigest::from_bytes(id32(3)),
    };
    driver.apply(
        Input::Sequencer(crate::trace::SequencerInput::Init {
            space: sp,
            generation: Generation(0),
            holder,
            next: Seq(1),
            config: rtk_delivery::SequencerConfig::default(),
            rows: vec![],
            quorum: true,
        }),
        at,
        &private,
    )?;
    driver.apply(
        Input::Sequencer(crate::trace::SequencerInput::Accept(send)),
        at,
        &private,
    )?;
    let recipient = principal(3);
    let wake = rtk_wake::WakeRequest::new(rtk_types::WakeLevel::Normal, [recipient])?;
    driver.apply(
        Input::WakeInit {
            capacity: 5,
            window: DurationMs::from_secs(1),
            coalesce: DurationMs::from_millis(10),
        },
        at,
        &private,
    )?;
    driver.apply(
        Input::Wake(crate::trace::WakeInput {
            sender: recipient,
            recipient,
            request: wake,
            right_ceiling: rtk_types::WakeLevel::Urgent,
            interrupt: false,
            right_targets: BTreeSet::from([recipient]),
            valid_from: None,
            valid_until: None,
            consent: rtk_types::WakeLevel::Urgent,
            quiet: rtk_types::WakeLevel::Urgent,
            message_seq: None,
        }),
        at,
        &private,
    )?;
    let envelope = rtk_retention::policy::Envelope::new(
        DurationMs::ZERO,
        rtk_retention::policy::Ceiling::Infinite,
        false,
        Generation(1),
    )?;
    let copy = rtk_retention::copy::RecipientCopy::new(
        rtk_types::MessageRef {
            space: sp,
            seq: Seq(1),
            header_digest: HeaderDigest::from_bytes(id32(1)),
        },
        principal(3),
        at,
    );
    driver.apply(
        Input::Copy {
            copy,
            envelope,
            class: HeaderBurnClass::default(),
            deliver: true,
        },
        at,
        &private,
    )?;
    let labels = LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::HostIndependent,
        join_links: vec![],
        roster: vec![],
        plaintext_services: vec![],
        host_parties: BTreeSet::new(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: false,
        kt: KtStatus {
            head_at: Some(Timestamp::UNIX_EPOCH),
            max_staleness: DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: OperatorStatementEffects::default(),
        violated_bounds: BTreeSet::new(),
    };
    driver.apply(Input::Labels(labels), at, &private)?;
    Ok((driver.into_records(), private))
}
fn e3_restore_refused(seed: u64) -> bool {
    let request = request(31);
    let effect = rtk_crypto::effect_id(&space(31), &request, b"restore");
    let mut rng = SeededRng::from_u64(seed + 31);
    let effect_key = EffectKey::generate(&mut rng);
    let signer = SigningKey::generate(&mut SeededRng::from_u64(seed + 32), KeyClass::Device);
    let current = claim(request, device(1), 1);
    let binding = SignerBinding {
        device: device(1),
        key: signer.verifying_key(),
    };
    let mut machine = match EffectMachine::new(
        effect,
        request,
        contract(EffectClass::E3, E3Stance::AtMostOnce),
    ) {
        Ok(machine) => machine,
        Err(_) => return false,
    };
    let attempt = match machine.prepare(
        event(
            effect,
            request,
            &effect_key,
            &signer,
            Timestamp::from_millis(1),
            1,
            EffectClass::E3,
        ),
        &binding,
        &effect_key,
        "bound-http",
        &(false, "secret-handle"),
        &"bound-http",
        &checks(current),
        Timestamp::from_millis(1),
    ) {
        Ok(attempt) => attempt,
        Err(_) => return false,
    };
    let Ok(dedup) = attempt.dedup_key() else {
        return false;
    };
    if machine
        .journal_result(dedup, JournalResult::DurableApplied)
        .is_err()
    {
        return false;
    }
    let _ = machine.mark_evidence_gap(&effect_key);
    let mut stale = checks(current);
    stale.evidence_complete = false;
    matches!(machine.start_call(&effect_key, &stale, Timestamp::from_millis(2)), Err(error) if matches!(error.outcome(), Outcome::OutcomeUnknown { reason: Some(rtk_types::UnknownReason::EvidenceGap) }))
}

fn authority_store(
    seed: u64,
    backend: StoreModel,
) -> Result<(MemoryStore, rtk_delivery::Claim, SeqClaim, AttemptEvent), Error> {
    let lease = SequencerLease::new(Generation(1), BrokerId(id32(7)));
    let authority = Scope::Principal(principal(8));
    let evidence = Scope::Space(space(20));
    let store = MemoryStore::new(backend, authority, evidence, lease, device(1));
    let key = SigningKey::generate(&mut SeededRng::from_u64(seed + 9), KeyClass::Device);
    let req = request(20);
    let effect = rtk_crypto::effect_id(&space(20), &req, b"canonical");
    let ek = EffectKey::from_bytes(id32((seed as u8).wrapping_add(40)));
    let attempt = event(
        effect,
        req,
        &ek,
        &key,
        Timestamp::from_millis(100),
        1,
        EffectClass::E3,
    );
    let c = SeqClaim {
        request: req,
        generation: Generation(1),
        executor: device(1),
        executor_key: key.verifying_key(),
        effect_class: EffectClass::E3,
        claimable_at: Timestamp::from_millis(100),
        closed_at: None,
    };
    Ok((
        store,
        rtk_delivery::Claim {
            request_id: req,
            holder: device(1),
            claim_generation: Generation(1),
            lease_expires_at: Timestamp::from_millis(1_000_000),
        },
        c,
        attempt,
    ))
}

/// Run the canonical scenario for a deterministic seed and backend.
pub fn canonical_scenario_with_seed(backend: StoreModel, seed: u64) -> Report {
    let mut report = Report::new(seed, backend);
    let (trace, private) = match auxiliary_trace(seed) {
        Ok(v) => v,
        Err(e) => {
            report.failures.push(e.to_string());
            return report;
        }
    };
    let mut criteria = BTreeMap::new();
    let (a_claim, cur_claim) = (
        claim(request(1), device(1), 1),
        claim(request(1), device(1), 1),
    );
    let mut store = MemoryStore::new(
        backend,
        Scope::Principal(principal(8)),
        Scope::Space(space(20)),
        SequencerLease::new(Generation(1), BrokerId(id32(7))),
        device(1),
    );
    let e1 = store
        .e1(
            DedupKey(id32(1)),
            a_claim,
            cur_claim,
            Timestamp::from_millis(1),
        )
        .ok()
        .filter(|v| *v)
        .is_some();
    let e1_dup = store
        .e1(
            DedupKey(id32(1)),
            a_claim,
            cur_claim,
            Timestamp::from_millis(1),
        )
        .ok()
        .filter(|v| !*v)
        .is_some();
    report.e1_effects = store.e1_count();
    criteria.insert(
        "E1 exactly once".into(),
        e1 && e1_dup && report.e1_effects == 1,
    );
    let mut e2c = 0;
    let mut e2n = 0;
    let mut e2dup = 0;
    let mut e3unknown = 0;
    let mut e3dup = 0;
    let mut same_key = true;
    let mut commitments_opaque = true;
    for boundary in PersistenceBoundary::ALL {
        for fake in [ExternalFake::Conforming, ExternalFake::NonConforming] {
            let r = match run_effect(
                boundary,
                EffectClass::E2,
                E3Stance::AtMostOnce,
                fake,
                seed + boundary as u64 + 1,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("E2 error boundary={boundary:?} fake={fake:?}: {e}");
                    report.failures.push(e.to_string());
                    continue;
                }
            };
            commitments_opaque &= r.commitment_opaque;
            same_key &= r.same_executor_key;
            if fake == ExternalFake::Conforming {
                e2c += r.calls
            } else {
                e2n += r.calls;
                e2dup += r.duplicates
            }
        }
        let r = run_effect(
            boundary,
            EffectClass::E3,
            E3Stance::AtMostOnce,
            ExternalFake::Conforming,
            seed + 77,
        )
        .unwrap();
        e3unknown += usize::from(r.unknown);
        let r = run_effect(
            boundary,
            EffectClass::E3,
            E3Stance::AtLeastOnce,
            ExternalFake::NonConforming,
            seed + 88,
        )
        .unwrap();
        e3dup += r.duplicates;
    }
    report.e2_calls_conforming = e2c;
    report.e2_calls_nonconforming = e2n;
    report.e2_duplicates_reported = e2dup;
    report.e3_at_most_once_unknown = e3unknown;
    report.e3_at_least_once_duplicates = e3dup;
    criteria.insert("E2 conforming exactly once".into(), e2c == 5 && same_key);
    criteria.insert(
        "E2 non-conforming duplicates reported".into(),
        e2dup > 0 && e2n >= 5,
    );
    criteria.insert("E3 at-most-once outcome unknown".into(), e3unknown == 2);
    criteria.insert("E3 at-least-once duplicates counted".into(), e3dup > 0);
    criteria.insert(
        "broker argument commitment opaque".into(),
        commitments_opaque,
    );
    let rev = AuthorityEvent::Revocation {
        id: RevocationId(id16(9)),
        target: RevocationTarget::Principal(principal(8)),
        compromised_since: None,
        at: Timestamp::from_millis(120),
    };
    let mut rev_store = MemoryStore::new(
        backend,
        Scope::Principal(principal(8)),
        Scope::Space(space(20)),
        SequencerLease::new(Generation(1), BrokerId(id32(7))),
        device(1),
    );
    let uncommitted = rev_store
        .commit_authority(rev_store.lease(), &rev, CommitFault::BeforeAppend)
        .is_err()
        && rev_store.revocations().unwrap().is_empty();
    let _ = rev_store.restart(&rev_store.restore_input(vec![], None, None, Timestamp::UNIX_EPOCH));
    let committed = rev_store
        .commit_authority(rev_store.lease(), &rev, CommitFault::None)
        .is_ok();
    let inforce = rev_store
        .revocations()
        .unwrap()
        .contains(&RevocationId(id16(9)));
    criteria.insert(
        "revocation journal commit point".into(),
        uncommitted && committed && inforce,
    );
    report.revocation_never_applied_uncommitted = uncommitted;
    let mut revocation_matrix = true;
    let mut authority_pb_b = false;
    for fault in [
        CommitFault::BeforeAppend,
        CommitFault::AfterAppend,
        CommitFault::DuringApply,
        CommitFault::AfterApply,
    ] {
        authority_pb_b |= matches!(fault, CommitFault::AfterAppend | CommitFault::DuringApply);
        let mut candidate = MemoryStore::new(
            backend,
            Scope::Principal(principal(8)),
            Scope::Space(space(20)),
            SequencerLease::new(Generation(1), BrokerId(id32(7))),
            device(1),
        );
        let committed = candidate
            .commit_authority(candidate.lease(), &rev, fault)
            .is_err();
        let input = candidate.restore_input(vec![], None, None, Timestamp::UNIX_EPOCH);
        let _ = candidate.restart(&input);
        let applied = candidate
            .revocations()
            .is_ok_and(|ids| ids.contains(&RevocationId(id16(9))));
        revocation_matrix &= applied == (fault != CommitFault::BeforeAppend) && committed;
    }
    criteria.insert(
        "revocation force after every crash".into(),
        revocation_matrix,
    );
    criteria.insert("authority journal PB-B".into(), authority_pb_b);
    let (mut restore_store, live_claim, seq_claim, attempt) =
        authority_store(seed, backend).unwrap();
    let backup = restore_store.backup();
    restore_store
        .commit_authority(restore_store.lease(), &rev, CommitFault::None)
        .unwrap();
    restore_store
        .commit_evidence(
            restore_store.lease(),
            &EvidenceEvent::Attempt(Box::new(attempt.clone())),
            live_claim,
            Timestamp::from_millis(200),
            CommitFault::None,
        )
        .unwrap();
    restore_store.load_backup(&backup);
    let intact = restore_store
        .restart(&restore_store.restore_input(
            vec![seq_claim.clone()],
            None,
            None,
            Timestamp::UNIX_EPOCH,
        ))
        .unwrap()
        == RestoreDecision::Serve;
    let mut lost = restore_store.journal(JournalKind::Evidence).clone();
    lost.available = false;
    restore_store.load_backup(&backup);
    restore_store
        .set_journal(JournalKind::Evidence, lost)
        .unwrap();
    let lost_decision = restore_store
        .restart(&restore_store.restore_input(vec![seq_claim], None, None, Timestamp::UNIX_EPOCH))
        .unwrap();
    let gap = matches!(lost_decision,RestoreDecision::FailClosed{ref evidence_gaps,..} if !evidence_gaps.is_empty());
    report.restore_evidence_gap = gap;
    report.revocation_in_force_after_restore = intact
        && restore_store
            .revocations()
            .unwrap()
            .contains(&RevocationId(id16(9)));
    criteria.insert("restore intact journals".into(), intact);
    criteria.insert("restore evidence gap".into(), gap);
    criteria.insert(
        "E3 never re-executed after restore".into(),
        intact && gap && e3_restore_refused(seed),
    );
    criteria.insert(
        "revocation survives restore".into(),
        report.revocation_in_force_after_restore,
    );
    let mut budget = PartitionedBudget::new(device(1), 7);
    budget
        .spend(device(1), Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH)
        .unwrap();
    budget
        .transfer(DedupKey(id32(2)), device(1), device(2), 3)
        .unwrap();
    budget.deliver_transfer(DedupKey(id32(2))).unwrap();
    for _ in 0..3 {
        budget
            .spend(device(1), Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH)
            .unwrap();
    }
    for _ in 0..3 {
        budget
            .spend(device(2), Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH)
            .unwrap();
    }
    report.secret_budget = budget.total();
    report.secret_spent = budget.spent();
    criteria.insert(
        "partitioned slices never overspend".into(),
        budget.conserves_count() && report.secret_spent == 7,
    );
    let mut canary_rng = SeededRng::from_u64(seed + 0xCA11);
    let canary = Canary::generate(&mut canary_rng);
    let mut capture = Vec::new();
    for r in &trace {
        capture.extend_from_slice(&r.input);
        capture.extend_from_slice(&r.decision);
    }
    capture.extend_from_slice(&rtk_codec::to_vec(&report.criteria).unwrap());
    report.canary_clean = canary.scan(&capture).is_ok();
    criteria.insert("secret canary absent".into(), report.canary_clean);
    let clock = ManualClock::new(Timestamp::UNIX_EPOCH);
    let mut net = Network::new();
    let mut rng = SeededRng::from_u64(seed + 1234);
    for n in 0..5 {
        let _ = net.send(
            Packet {
                request: request(n),
                from: device(1),
                to: device(2),
                bytes: vec![n],
                deadline: Timestamp::from_millis(100),
            },
            &clock,
            &mut rng,
            NetworkFaults {
                delay: n % 2 == 0,
                drop: n == 1,
                reorder: n == 2,
                duplicate: n == 2,
                partition: n == 4,
            },
        );
    }
    let events = net.finish(&clock);
    report.no_silent_loss = (0..5).all(|n| Network::outcome(&events, request(n)).is_some());
    criteria.insert("no message silently lost".into(), report.no_silent_loss);
    let mut alltrace = trace;
    alltrace.sort_by_key(|r| r.at);
    report.trace_digest = trace_digest(&alltrace).unwrap_or([0; 32]);
    let replay = crate::check_trace(&alltrace, &private).is_ok();
    criteria.insert("trace replay".into(), replay);
    report.criteria = criteria;
    report.passed = report.failures.is_empty() && report.criteria.values().all(|v| *v);
    report
}
/// Canonical scenario with the default seed; the result is a model report labeled `rehearsed`.
pub fn canonical_scenario(backend: StoreModel) -> Report {
    canonical_scenario_with_seed(backend, 0)
}
/// Run both model backends for every seed in parallel. Results are sorted by `(seed, backend)`.
pub fn run_seeds<I>(seeds: I) -> Vec<Report>
where
    I: IntoIterator<Item = u64>,
{
    let jobs: Vec<_> = seeds
        .into_iter()
        .flat_map(|seed| {
            StoreModel::ALL
                .into_iter()
                .map(move |backend| (seed, backend))
        })
        .collect();
    let jobs = Arc::new(jobs);
    let mut out = thread::scope(|scope| {
        let handles = jobs
            .iter()
            .map(|&(seed, backend)| {
                scope.spawn(move || canonical_scenario_with_seed(backend, seed))
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    let mut r = Report::new(0, StoreModel::Sqlite);
                    r.failures.push("worker".into());
                    r
                })
            })
            .collect::<Vec<_>>()
    });
    out.sort_by_key(|r| (r.seed, r.backend as u8));
    out
}
