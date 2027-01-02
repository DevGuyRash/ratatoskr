//! Additional standing scenarios driving merged machines.
mod access;
mod admission;
mod approvals;
mod authority;
mod bridge;
mod controllers;
mod exports;
mod external_binding;
pub(crate) mod files;
mod links;
mod membership;
mod mls;
pub(crate) use mls::exercise_pair;
mod offline;
mod origin;
mod outbound;
mod pairs;
pub(crate) mod platforms;
mod preflight;
mod recovery;
mod relay;
mod retention;
mod secrecy;
mod spending;
mod surfaces;
mod swap;
mod trust;
mod webhooks;
use rtk_labels::labels::{AdmissionPolicy, KtStatus, LabelInputs, OperatorStatementEffects};
use rtk_types::{DurationMs, Timestamp};
pub(crate) fn label_input(now: Timestamp) -> LabelInputs {
    LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::HostIndependent,
        join_links: vec![],
        roster: vec![],
        plaintext_services: vec![],
        host_parties: Default::default(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: false,
        kt: KtStatus {
            head_at: Some(now),
            max_staleness: DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: OperatorStatementEffects::default(),
        violated_bounds: Default::default(),
        profile: Default::default(),
    }
}

use crate::Error;
use rtk_crypto::{EffectKey, KeyClass, SeededRng, SigningKey};
use rtk_proto::{HeaderBurnClass, Issuer, Receipt, ReceiptKind, ReceiptSubject, Signed};
use rtk_types::{
    AttemptId, BurnClass, BurnTrigger, ConfidentialityLabel, DeviceId, E3Stance, EffectClass,
    EffectId, Generation, HasOutcome, HeaderDigest, MessageRef, Outcome, PrincipalId, RequestId,
    Seq, SpaceId, WakeLevel,
};
use std::collections::{BTreeMap, BTreeSet};
type Checks = Vec<(String, bool)>;
pub(crate) type Results = BTreeMap<&'static str, Checks>;
fn p(n: u64) -> PrincipalId {
    PrincipalId::from_bytes((n as u128).to_be_bytes())
}
fn d(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}
fn space() -> SpaceId {
    SpaceId::from_bytes([1; 16])
}
fn request() -> RequestId {
    RequestId::from_bytes([1; 16])
}
fn message() -> MessageRef {
    MessageRef {
        space: space(),
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([1; 32]),
    }
}
fn check(name: &str, value: bool) -> (String, bool) {
    (name.into(), value)
}
fn freshness_limit(param: rtk_types::Param) -> Result<DurationMs, Error> {
    use rtk_types::defaults::{Bound, Value};
    match param.spec().bound {
        Bound::AtMost(Value::Duration(limit)) => Ok(limit),
        _ => Err(Error::Malformed),
    }
}
fn refused<T, E: HasOutcome>(result: Result<T, E>, outcome: Outcome) -> bool {
    result.is_err_and(|e| e.outcome() == outcome)
}

/// The scenarios that the links, offline, recovery and webhook parts add checks to. These drive
/// real services over loopback sockets, outside the deterministic domain (§15.4).
pub(crate) fn served(id: &str) -> bool {
    [
        "H-ADV-4", "H-APR-4", "H-EFF-6", "H-LNK-1", "H-LNK-2", "H-LNK-3", "H-LNK-5", "H-LNK-6",
        "H-LNK-7", "H-LNK-9", "H-OFF-1", "H-OFF-2", "H-OFF-4", "H-RACE-6", "H-RCH-1", "H-REST-1",
        "H-REST-6", "H-REST-7", "H-RPL-15", "H-SEC-11",
    ]
    .contains(&id)
}

pub(crate) fn run(seed: u64, services: bool) -> Result<Results, Error> {
    let mut results = Results::new();
    let now = Timestamp::from_millis(1000 + seed % 1000);
    let mut rng = SeededRng::from_u64(seed);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let broker_key = SigningKey::generate(&mut rng, KeyClass::Broker);
    admission::run(&mut results, &device_key, now)?;
    authority::run(&mut results, &mut rng, &device_key, now)?;
    // Claims, partitions, stale holders and all-declined anycast.
    let mut claims =
        rtk_delivery::ClaimCoordinator::anycast(request(), BTreeSet::from([d(1), d(2)]))?;
    claims.set_quorum(rtk_delivery::QuorumStatus::Established);
    let first = claims.acquire(d(1), now, DurationMs::from_millis(1))?;
    let later = now.saturating_add(DurationMs::from_millis(1));
    let second = claims.acquire(d(2), later, DurationMs::from_secs(1))?;
    results.insert(
        "H-RACE-4",
        vec![
            check(
                "late result is fenced",
                refused(
                    claims.check(d(1), first.claim_generation, later),
                    Outcome::Fenced,
                ),
            ),
            check(
                "takeover advances generation",
                second.claim_generation > first.claim_generation,
            ),
        ],
    );
    claims.set_quorum(rtk_delivery::QuorumStatus::Lost);
    results.insert(
        "H-CNT-2",
        vec![check(
            "minority cannot renew a live claim",
            refused(
                claims.renew(
                    d(2),
                    second.claim_generation,
                    later,
                    DurationMs::from_secs(1),
                ),
                Outcome::Fenced,
            ),
        )],
    );
    let mut anycast =
        rtk_delivery::ClaimCoordinator::anycast(request(), BTreeSet::from([d(1), d(2)]))?;
    anycast.set_quorum(rtk_delivery::QuorumStatus::Established);
    let mut declines = true;
    for device in [d(1), d(2)] {
        let c = anycast.acquire(device, now, DurationMs::from_secs(1))?;
        declines &=
            anycast.decline(device, c.claim_generation, now)? == Outcome::DeclinedByExecutor;
    }
    results.insert(
        "H-RPL-16",
        vec![
            check("all declines remain visible", declines),
            check(
                "no willing executor",
                refused(
                    anycast.acquire(d(1), now, DurationMs::from_secs(1)),
                    Outcome::NoWillingExecutor,
                ),
            ),
        ],
    );
    let mut register = rtk_delivery::Register::new("plan");
    register.write(Seq(1), vec![1], None)?;
    register.write(Seq(2), vec![2], Some(Seq(1)))?;
    let conflict = refused(
        register.write(Seq(3), vec![3], Some(Seq(1))),
        Outcome::CasConflict,
    );
    results.insert(
        "H-RACE-8",
        vec![check(
            "same if_seq has one winner",
            conflict && register.current().is_some_and(|v| v.value == [2]),
        )],
    );
    let unauthorized = register.apply(
        Seq(3),
        rtk_proto::RegisterWrite {
            register: "plan".into(),
            value: vec![3],
            if_seq: None,
        },
        Err(Outcome::PolicyDenied),
    );
    register.burn(Seq(2))?;
    let fallback = register.current().is_some_and(|v| v.seq == Seq(1));
    results.insert(
        "H-RPL-8",
        vec![
            check(
                "unauthorized write void",
                refused(unauthorized, Outcome::PolicyDenied),
            ),
            check(
                "burn fallback and no rematerialization",
                fallback && refused(register.write(Seq(2), vec![2], None), Outcome::CasConflict),
            ),
        ],
    );
    let mut spend = rtk_delivery::SpendRegister::new(1);
    spend.reserve(Seq(1), Seq(0), 1, rtk_delivery::CustodianRole::Recipient)?;
    let conflict = refused(
        spend.reserve(Seq(2), Seq(0), 1, rtk_delivery::CustodianRole::Recipient),
        Outcome::CasConflict,
    );
    let exhausted = refused(
        spend.reserve(Seq(2), Seq(1), 1, rtk_delivery::CustodianRole::Recipient),
        Outcome::SecretBudgetExhausted,
    );
    results.insert(
        "H-RACE-7",
        vec![check(
            "sequenced last slot has one winner",
            conflict && exhausted && spend.total() == 1,
        )],
    );
    // Burn versus delivery and ceiling expiry, through the actual copy machine.
    let class = HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AtTime { at: later }]),
        hide_until_floor: false,
    };
    let envelope = rtk_retention::policy::Envelope::new(
        DurationMs::ZERO,
        rtk_retention::policy::Ceiling::Finite(DurationMs::from_secs(10)),
        true,
        Generation(1),
    )?;
    let mut late = rtk_retention::copy::RecipientCopy::new(message(), p(1), now);
    let denied = late.deliver(&envelope, &class, later, Default::default())?;
    let mut early = rtk_retention::copy::RecipientCopy::new(message(), p(1), now);
    let delivered = early.deliver(&envelope, &class, now, Default::default())?;
    let burned = early.evaluate(&envelope, &class, later, Default::default())?;
    results.entry("H-CNT-3").or_default().push(check(
        "at-time burn follows the injected trigger even across a one millisecond skew",
        delivered.refusal.is_none()
            && denied.refusal == Some(Outcome::BurnedBeforeDelivery)
            && early.is_deleted(),
    ));
    results.insert(
        "H-RACE-1",
        vec![
            check(
                "burn before delivery",
                denied.refusal == Some(Outcome::BurnedBeforeDelivery),
            ),
            check(
                "delivered then burned stops retry",
                delivered.refusal.is_none() && burned.stop_retries && early.is_deleted(),
            ),
        ],
    );
    let class = HeaderBurnClass::default();
    let mut unacked = rtk_retention::copy::RecipientCopy::new(message(), p(1), now);
    let delivered = unacked.deliver(&envelope, &class, now, Default::default())?;
    results.insert(
        "H-EFF-3",
        vec![check(
            "ceiling deletes unacknowledged copy",
            delivered.refusal.is_none()
                && unacked
                    .evaluate(
                        &envelope,
                        &class,
                        now.saturating_add(DurationMs::from_secs(10)),
                        Default::default(),
                    )?
                    .sender_outcome
                    == Some(Outcome::ExpiredUnacknowledged),
        )],
    );
    let class = HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    };
    let mut reads = rtk_retention::copy::ReadClaims::new(message(), p(1), &class)?;
    reads.claim(d(1))?;
    let receipt = Signed::sign(
        Receipt::new(
            ReceiptKind::DispatchAttempted,
            ReceiptSubject::Message(message()),
            Issuer::Device(d(1)),
            now,
        )?,
        &device_key,
    )?;
    let roster = BTreeMap::from([(
        d(1),
        rtk_retention::integrity::DeviceAuthority {
            principal: p(1),
            key: device_key.verifying_key(),
        },
    )]);
    reads.record_attempt(&receipt, &roster)?;
    let mut restored = reads.clone();
    results.insert(
        "H-EFF-2",
        vec![
            check(
                "crash is view-consumed-unconfirmed",
                restored.recover_unconfirmed() == Some(Outcome::ViewConsumedUnconfirmed),
            ),
            check(
                "second model dispatch refused",
                restored.record_attempt(&receipt, &roster).is_err(),
            ),
        ],
    );
    results
        .entry("H-EFF-2")
        .or_default()
        .extend(files::file_scenario_on(seed, crate::canonical::sqlite()?)?);
    // Label inputs are the authenticated facts a driver must supply, not mocked decisions.
    let mut labels = label_input(now);
    let strong =
        rtk_labels::labels::evaluate(&labels, now).label == ConfidentialityLabel::HostConfidential;
    labels.kt.independent_witnesses = 1;
    let few =
        rtk_labels::labels::evaluate(&labels, now).label != ConfidentialityLabel::HostConfidential;
    labels.kt.independent_witnesses = 2;
    labels.kt.head_at = None;
    let missing =
        rtk_labels::labels::evaluate(&labels, now).label != ConfidentialityLabel::HostConfidential;
    results.insert(
        "H-ADM-9",
        vec![check(
            "witness freshness and independence required",
            strong && few && missing,
        )],
    );
    labels = label_input(now);
    labels.join_links.push(rtk_labels::labels::JoinPath {
        approve_on_redeem: false,
        expires_at: later,
    });
    results.insert(
        "H-ADM-3",
        vec![check(
            "bearer admission cannot earn host-confidential",
            rtk_labels::labels::evaluate(&labels, now).label == ConfidentialityLabel::OpenSealed,
        )],
    );
    labels = label_input(now);
    labels.kt.max_staleness = DurationMs::from_hours(48);
    results.insert(
        "H-ADM-10",
        vec![check(
            "violated bounds suppress label",
            rtk_labels::labels::evaluate(&labels, now)
                .presentable_label()
                .is_none(),
        )],
    );
    results.entry("H-ADM-10").or_default().push(check(
        "invalid staleness yields typed operation refusal",
        rtk_types::Param::KtMaxStaleness.check(rtk_types::defaults::Value::Duration(
            DurationMs::from_hours(48),
        )) == Err(Outcome::BoundViolated {
            parameter: rtk_types::Param::KtMaxStaleness,
        }),
    ));
    let mut history = rtk_labels::LabelHistory::new();
    labels = label_input(now);
    history.advance(
        rtk_labels::labels::Position {
            epoch: rtk_labels::Epoch(1),
            seq: Seq(1),
        },
        Generation(1),
        &labels,
        now,
    )?;
    let denied = history.check_disclosure(true, Generation(1)).is_err();
    labels.host_readable_exports_enabled = true;
    history.advance(
        rtk_labels::labels::Position {
            epoch: rtk_labels::Epoch(2),
            seq: Seq(2),
        },
        Generation(2),
        &labels,
        later,
    )?;
    results.insert(
        "H-ADM-5",
        vec![check(
            "host-readable disclosure requires label transition",
            denied
                && history.check_disclosure(true, Generation(2)).is_ok()
                && history
                    .current()
                    .is_some_and(|h| h.decision.label != ConfidentialityLabel::HostConfidential),
        )],
    );
    // Real wake storm, coalescing, global budget and activation limit under virtual time.
    let mut budgets = rtk_wake::WakeBudgetLedger::new(
        rtk_wake::WakeBudget::new(32, DurationMs::from_secs(1)),
        rtk_wake::WakeBudget::new(32, DurationMs::from_secs(1)),
    );
    let mut coalescer = rtk_wake::WakeCoalescer::new(DurationMs::from_secs(1));
    let cycles = rtk_wake::WakeCycleDetector::new(DurationMs::from_secs(1), 1024, 8);
    let rights = rtk_wake::WakeRights {
        ceiling: WakeLevel::Urgent,
        interrupt: false,
        multicast: false,
        targets: rtk_wake::WakeTargetScope::Any,
        sender_limit: None,
        sender_duration: None,
        borrowed: Default::default(),
        valid_from: None,
        valid_until: None,
    };
    let mut activations = rtk_wake::ActivationLimiter::new(8);
    let mut granted = 0;
    let mut active = 0;
    let mut overloaded = 0;
    let mut coalesced = 0;
    let mut limited = 0;
    for n in 0..500 {
        let recipient = p(n + 2);
        let request = rtk_wake::WakeRequest::new(WakeLevel::Normal, [recipient])?;
        let mut send = || {
            rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
                now,
                sender: p(1),
                recipient,
                request: &request,
                rights: &rights,
                consent_ceiling: WakeLevel::Normal,
                quiet_hours_ceiling: WakeLevel::Normal,
                budgets: &mut budgets,
                coalescer: &mut coalescer,
                group: None,
                role: None,
                message_seq: None,
                cycles: &cycles,
            })
        };
        let grant = send()?;
        if grant.granted == WakeLevel::Normal {
            granted += 1;
            let repeated = send()?;
            if repeated.coalesced
                && repeated.granted == WakeLevel::None
                && repeated.coalesced_level == Some(WakeLevel::Normal)
            {
                coalesced += 1;
            }
            match activations.try_start() {
                Ok(()) => active += 1,
                Err(e) if e.outcome() == Outcome::Overloaded => overloaded += 1,
                Err(e) => return Err(e.into()),
            }
        } else if grant.reason == Some(rtk_types::WakeReason::RateLimit) && !grant.coalesced {
            limited += 1;
        }
    }
    let mut recycled = true;
    for _ in 0..active {
        activations.finish();
        recycled &= activations.try_start().is_ok()
            && refused(activations.try_start(), Outcome::Overloaded);
    }
    results.insert(
        "H-CNT-4",
        vec![
            check(
                "500-agent storm obeys wake budget",
                granted == 32 && limited == 468,
            ),
            check(
                "repeat wakes coalesce without consuming new grants",
                coalesced == 32,
            ),
            check(
                "activation cap returns typed overload",
                active == 8 && overloaded == 24,
            ),
            check(
                "each completed activation releases exactly one slot",
                recycled,
            ),
        ],
    );
    let request = rtk_wake::WakeRequest::new(WakeLevel::Urgent, [p(2)])?;
    let grant = rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
        now,
        sender: p(1),
        recipient: p(2),
        request: &request,
        rights: &rights,
        consent_ceiling: WakeLevel::None,
        quiet_hours_ceiling: WakeLevel::Urgent,
        budgets: &mut budgets,
        coalescer: &mut coalescer,
        group: None,
        role: None,
        message_seq: None,
        cycles: &cycles,
    })?;
    results.insert(
        "H-RPL-9",
        vec![check(
            "consent ceiling uses exact denial",
            grant.outcome()
                == Some(Outcome::WakeDenied {
                    reason: Some(rtk_types::WakeReason::RecipientPolicy),
                }),
        )],
    );
    let mut fresh_budgets = rtk_wake::WakeBudgetLedger::new(
        rtk_wake::WakeBudget::new(32, DurationMs::from_secs(1)),
        rtk_wake::WakeBudget::new(32, DurationMs::from_secs(1)),
    );
    let downgraded = rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
        now,
        sender: p(1),
        recipient: p(2),
        request: &request,
        rights: &rights,
        consent_ceiling: WakeLevel::Normal,
        quiet_hours_ceiling: WakeLevel::Urgent,
        budgets: &mut fresh_budgets,
        coalescer: &mut rtk_wake::WakeCoalescer::new(DurationMs::ZERO),
        group: None,
        role: None,
        message_seq: None,
        cycles: &cycles,
    })?;
    results.entry("H-RPL-9").or_default().push(check(
        "consent downgrade is visible",
        downgraded.granted == WakeLevel::Normal
            && matches!(downgraded.outcome(), Some(Outcome::WakeDowngraded { .. })),
    ));
    access::reply_chain(&mut results)?;
    // Membership consumes the witnessed lookup inside trust::run.
    let (anchor, kt) = trust::run(&mut results, &mut rng, now, &rights)?;
    effect_cases(&mut results, &mut rng, now, &device_key, anchor)?;
    let notice = retention::run(&mut results, &mut rng, now, &rights, &cycles)?;
    approvals::run(&mut results, &mut rng, now)?;
    access::run(&mut results, &mut rng, now)?;
    surfaces::run(&mut results, &mut rng)?;
    external_binding::run(&mut results, &mut rng)?;
    // Last, so that leaving them out changes no draw of the parts above.
    if !services {
        return Ok(results);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Worker)?
        .block_on(async {
            let pool = std::sync::Arc::new(
                rtk_crypto::ComputePool::new(
                    std::num::NonZeroUsize::MIN,
                    std::num::NonZeroUsize::MIN,
                )
                .map_err(|_| Error::Worker)?,
            );
            Box::pin(links::run(
                &mut results,
                &mut rng,
                &device_key,
                &broker_key,
                now,
                pool.clone(),
                &notice,
            ))
            .await?;
            offline::run(
                &mut results,
                &mut rng,
                now,
                &broker_key,
                kt,
                pool.clone(),
                notice,
            )
            .await?;
            recovery::storage(&mut results).await?;
            webhooks::run(&mut results, &mut rng, &device_key, now, &pool).await
        })?;
    Ok(results)
}

fn effect_cases(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    key: &SigningKey,
    anchor: rtk_delivery::Anchor,
) -> Result<(), Error> {
    use rtk_delivery::{
        AttemptState, EffectMachine, ExternalResult, JournalResult, ReconcilerDecision,
        RecoveryAction,
    };
    use rtk_proto::{
        ArgsCommitment, AttemptEvent, AttemptRecord, ReconciliationRecord, Resolution,
    };
    let ek = EffectKey::generate(rng);
    let id = EffectId::from_bytes([1; 32]);
    let attempt_id = AttemptId::from_bytes([1; 16]);
    let record = Signed::sign(
        AttemptRecord {
            attempt_id,
            effect_id: id,
            request_id: request(),
            claim_generation: Generation(1),
            effect_class: EffectClass::E3,
            executor: d(1),
            time: now,
            disclosure_ref: None,
            args_commitment: ArgsCommitment(rtk_crypto::args_commitment(
                &ek,
                "suite",
                &false,
                &space(),
                &id,
            )?),
        },
        key,
    )?;
    let binding = rtk_delivery::SignerBinding {
        device: d(1),
        key: key.verifying_key(),
    };
    let checks = rtk_delivery::EffectChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        current_holder: d(1),
        claim_generation: Generation(1),
        lease_expires: now.saturating_add(DurationMs::from_secs(60)),
        deadline: now.saturating_add(DurationMs::from_secs(60)),
        evidence_complete: true,
        broker_regressed: false,
    };
    swap::run(results, rng, now, key, &checks)?;
    let make = || {
        EffectMachine::new(
            id,
            request(),
            crate::trace::Contract::rehearsal(EffectClass::E3, E3Stance::AtMostOnce)
                .classification()
                .map_err(|e| rtk_delivery::DeliveryError::Outcome(e.outcome()))?,
        )
    };
    let mut machine = make()?;
    let event = machine.prepare(
        AttemptEvent::new(record.clone(), None, BTreeSet::new())?,
        &binding,
        &ek,
        "suite",
        &false,
        &space(),
        &checks,
        now,
    )?;
    let unavailable = refused(
        machine.journal_result(event.dedup_key()?, JournalResult::Unavailable),
        Outcome::JournalUnavailable,
    );
    results.insert(
        "H-OFF-2",
        vec![check(
            "signed request cannot bypass offline journal",
            unavailable && machine.start_call(&ek, &checks, now).is_err(),
        )],
    );
    let mut intent = record.statement.clone();
    intent.effect_class = EffectClass::E2;
    let mut e2 = EffectMachine::new(
        id,
        request(),
        crate::trace::Contract::rehearsal(EffectClass::E2, E3Stance::AtMostOnce)
            .classification()
            .map_err(|e| Error::Refused(e.outcome()))?,
    )?;
    let pending = e2.prepare(
        AttemptEvent::new(Signed::sign(intent, key)?, None, BTreeSet::new())?,
        &binding,
        &ek,
        "suite",
        &false,
        &space(),
        &checks,
        now,
    )?;
    results.entry("H-OFF-2").or_default().push(check(
        "E2 cannot start while its authoritative journal is offline",
        refused(
            e2.journal_result(pending.dedup_key()?, JournalResult::Unavailable),
            Outcome::JournalUnavailable,
        ) && e2.start_call(&ek, &checks, now).is_err(),
    ));
    machine.journal_result(event.dedup_key()?, JournalResult::DurableApplied)?;
    let mut discarded = machine.clone();
    results.entry("H-FED-1").or_default().push(check(
        "post-anchor E3 is outcome-unknown and refuses an actual retry",
        discarded.reconcile_succession(Seq(3), anchor, &ek) == Some(RecoveryAction::Reconcile)
            && discarded.state() == AttemptState::OutcomeUnknown
            && refused(
                discarded.start_call(&ek, &checks, now),
                Outcome::OutcomeUnknown {
                    reason: Some(rtk_types::UnknownReason::EvidenceGap),
                },
            )
            && machine.reconcile_succession(Seq(1), anchor, &ek).is_none(),
    ));
    machine.start_call(&ek, &checks, now)?;
    let outcome = machine.observe(ExternalResult::Ambiguous, Some(Seq(2)), now)?;
    let event = machine.record_outcome(Signed::sign(outcome, key)?, &binding, &checks, now)?;
    machine.journal_result(event.dedup_key()?, JournalResult::DurableApplied)?;
    let refused_retry = machine.start_call(&ek, &checks, now).is_err();
    let mut resolved = true;
    for resolution in [
        Resolution::ConfirmedDone,
        Resolution::ConfirmedNotDone,
        Resolution::Abandoned,
    ] {
        let mut candidate = machine.clone();
        let signed = Signed::sign(
            ReconciliationRecord {
                attempt_id,
                effect_id: id,
                request_id: request(),
                resolution,
                reconciler: d(1),
                time: now,
                ceremony: None,
                next_attempt_epoch: (resolution == Resolution::ConfirmedNotDone).then_some(1),
            },
            key,
        )?;
        resolved &= refused(
            candidate.reconcile(
                signed.clone(),
                &binding,
                ReconcilerDecision::NotAuthorized,
                now,
            ),
            Outcome::PolicyDenied,
        );
        let event = candidate.reconcile(signed, &binding, ReconcilerDecision::Authorized, now)?;
        resolved &= candidate.attempt_epoch() == 0;
        candidate.journal_result(event.dedup_key()?, JournalResult::DurableApplied)?;
        resolved &= match resolution {
            Resolution::ConfirmedDone => candidate.state() == AttemptState::Done,
            Resolution::ConfirmedNotDone => {
                candidate.attempt_epoch() == 1
                    && candidate.external_key(&ek) != machine.external_key(&ek)
            }
            Resolution::Abandoned => candidate.state() == AttemptState::Abandoned,
        };
    }
    results.insert(
        "H-EFF-1",
        vec![check(
            "ambiguity requires deliberate authorized reconciliation",
            refused_retry && resolved,
        )],
    );
    let mut swapped = make()?;
    let action = swapped.recover(record, None, &binding, "suite", &true, &space(), true, &ek)?;
    results.insert(
        "H-ADV-6",
        vec![check(
            "substitution contradicts and never calls",
            action == RecoveryAction::Contradicted
                && swapped.contradicted()
                && swapped.start_call(&ek, &checks, now).is_err(),
        )],
    );
    let mut e1 = crate::trace::Contract::rehearsal(EffectClass::E1, E3Stance::AtMostOnce);
    e1.synchronous_durability = false;
    results.insert(
        "H-REST-6",
        vec![check(
            "asynchronous failover cannot claim E1",
            refused(e1.classification(), Outcome::CapabilityAbsent),
        )],
    );
    Ok(())
}
