mod common;
use common::*;
use rtk_delivery::*;
use rtk_proto::Signed;
use rtk_types::*;
use std::collections::BTreeSet;

#[test]
fn pb1_to_pb5_recovery_uses_only_durable_evidence_for_each_effect_contract() {
    for (class, stance) in [
        (EffectClass::E2, E3Stance::AtMostOnce),
        (EffectClass::E3, E3Stance::AtMostOnce),
        (EffectClass::E3, E3Stance::AtLeastOnce),
    ] {
        for pb in 1..=5 {
            let key = signer(1);
            let replacement_key = signer(2);
            let ek = EffectKey::from_bytes([1; 32]);
            let contract = contract(class, stance);
            let mut original = EffectMachine::new(effect(1), r(1), contract).unwrap();
            let mut journal = Vec::new();
            let mut calls = Vec::new();
            let event = original
                .prepare(
                    attempt(&key, a(1), class, false, BTreeSet::new()),
                    &binding(&key, d(1)),
                    &ek,
                    "op",
                    &[1u8],
                    &r(1),
                    &checks(),
                    t(1),
                )
                .unwrap();
            // PB1: no append. PB2: the attempt is durable, but its acknowledgement is lost.
            if pb >= 2 {
                journal.push(event.clone());
            }
            // PB3: the attempt was acknowledged; no external call has happened yet.
            if pb >= 3 {
                original
                    .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                    .unwrap();
            }
            // PB4: the sink acted, but there is no durable outcome.
            if pb >= 4 {
                calls.push(original.start_call(&ek, &checks(), t(1)).unwrap().ext_key);
                let record = Signed::sign(
                    original
                        .observe(ExternalResult::Done, Some(Seq(2)), t(2))
                        .unwrap(),
                    &key,
                )
                .unwrap();
                let outcome = original
                    .record_outcome(record, &binding(&key, d(1)), &checks(), t(2))
                    .unwrap();
                // PB5: the outcome is durable; the crash precedes its local acknowledgement.
                if pb == 5 {
                    journal.push(outcome);
                }
            }
            assert_eq!(
                journal.len(),
                match pb {
                    1 => 0,
                    5 => 2,
                    _ => 1,
                }
            );
            assert_eq!(calls.len(), usize::from(pb >= 4));

            let mut current = checks();
            current.current_holder = d(2);
            current.claim_generation = Generation(2);
            if pb == 3 {
                assert_eq!(
                    original
                        .start_call(&ek, &current, t(3))
                        .unwrap_err()
                        .outcome(),
                    Outcome::Fenced
                );
            }
            let mut replacement = EffectMachine::new(effect(1), r(1), contract).unwrap();
            let attempt_record = journal.iter().find_map(|event| match event {
                EvidenceEvent::Attempt(a) => Some(a.record().clone()),
                _ => None,
            });
            let outcome = journal.iter().find_map(|event| match event {
                EvidenceEvent::Outcome(record) => Some(RecoveredOutcome {
                    pre_call_failure: false,
                    record: record.clone(),
                    binding: binding(&key, d(1)),
                }),
                _ => None,
            });
            if let Some(record) = attempt_record {
                let action = replacement
                    .recover(
                        record,
                        outcome,
                        &binding(&key, d(1)),
                        "op",
                        &[1u8],
                        &r(1),
                        true,
                        &ek,
                    )
                    .unwrap();
                if pb == 5 {
                    assert_eq!(action, RecoveryAction::Complete);
                    assert_eq!(replacement.state(), AttemptState::Done);
                    assert!(replacement.start_call(&ek, &current, t(3)).is_err());
                    continue;
                }
                if class == EffectClass::E3 && stance == E3Stance::AtMostOnce {
                    assert_eq!(action, RecoveryAction::Reconcile);
                    assert_eq!(replacement.state(), AttemptState::OutcomeUnknown);
                    assert!(replacement.start_call(&ek, &current, t(3)).is_err());
                    continue;
                }
                if class == EffectClass::E2 {
                    assert_eq!(
                        action,
                        RecoveryAction::Lookup(replacement.external_key(&ek))
                    );
                    if !calls.is_empty() {
                        let found = replacement
                            .record_lookup(LookupResult::Found, Some(Seq(3)), &current, t(3))
                            .unwrap();
                        let event = replacement
                            .record_outcome(
                                Signed::sign(found, &replacement_key).unwrap(),
                                &binding(&replacement_key, d(2)),
                                &current,
                                t(3),
                            )
                            .unwrap();
                        replacement
                            .journal_result(
                                event.dedup_key().unwrap(),
                                JournalResult::DurableApplied,
                            )
                            .unwrap();
                        assert_eq!(replacement.state(), AttemptState::Done);
                        assert_eq!(calls.len(), 1);
                        continue;
                    }
                    assert_eq!(
                        replacement
                            .lookup_result(LookupResult::NotFound, true, t(3))
                            .unwrap(),
                        AttemptState::RetryReady
                    );
                } else {
                    assert_eq!(action, RecoveryAction::RetrySameKey);
                    assert_eq!(replacement.duplicate_count(), 1);
                }
            } else {
                assert_eq!(pb, 1);
                assert_eq!(replacement.state(), AttemptState::NoAttempt);
            }

            let mut record = attempt(&replacement_key, a(2), class, false, BTreeSet::new())
                .record()
                .statement
                .clone();
            record.executor = d(2);
            record.claim_generation = Generation(2);
            record.time = t(3);
            let event = replacement
                .prepare(
                    AttemptEvent::new(
                        Signed::sign(record, &replacement_key).unwrap(),
                        None,
                        BTreeSet::new(),
                    )
                    .unwrap(),
                    &binding(&replacement_key, d(2)),
                    &ek,
                    "op",
                    &[1u8],
                    &r(1),
                    &current,
                    t(3),
                )
                .unwrap();
            replacement
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap();
            let permit = replacement.start_call(&ek, &current, t(3)).unwrap();
            assert_eq!(permit.ext_key, original.external_key(&ek));
            if !calls.is_empty() {
                replacement.report_duplicate();
            }
            calls.push(permit.ext_key);
            let record = replacement
                .observe(ExternalResult::Done, Some(Seq(4)), t(4))
                .unwrap();
            let event = replacement
                .record_outcome(
                    Signed::sign(record, &replacement_key).unwrap(),
                    &binding(&replacement_key, d(2)),
                    &current,
                    t(4),
                )
                .unwrap();
            replacement
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap();
            assert_eq!(replacement.state(), AttemptState::Done);
            let duplicated = pb == 4 && class == EffectClass::E3 && stance == E3Stance::AtLeastOnce;
            assert_eq!(calls.len(), if duplicated { 2 } else { 1 });
            assert_eq!(
                replacement.observed_duplicate_count(),
                u64::from(duplicated)
            );
        }
    }
}

#[test]
fn restored_epoch_replay_keeps_the_first_e2_attempt_retention_origin() {
    let key = signer(1);
    let ek = EffectKey::from_bytes([1; 32]);
    let mut declaration = declaration(EffectClass::E2, E3Stance::AtMostOnce);
    declaration.external_retention = DurationMs::from_days(9);
    let mut restored = EffectMachine::new(
        effect(1),
        r(1),
        classify_operation(Some(declaration)).unwrap(),
    )
    .unwrap();
    // The journal first contains a committed negative reconciliation for the preceding epoch.
    restored
        .restore_epochs(&[EpochResolution {
            record: Signed::sign(
                ReconciliationRecord {
                    attempt_id: a(1),
                    effect_id: effect(1),
                    request_id: r(1),
                    resolution: Resolution::ConfirmedNotDone,
                    reconciler: d(1),
                    time: t(0),
                    next_attempt_epoch: Some(1),
                },
                &key,
            )
            .unwrap(),
            binding: binding(&key, d(1)),
            decision: ReconcilerDecision::Authorized,
        }])
        .unwrap();
    let expected_key = rtk_proto::ExtKey(ext_key(&ek, &effect(1), 1));
    // Replay both attempts in the restored epoch, at day 0 and day 5, before doing any lookup.
    for (id, at) in [
        (a(2), t(1)),
        (a(3), t(1).saturating_add(DurationMs::from_days(5))),
    ] {
        let mut record = attempt(&key, id, EffectClass::E2, false, BTreeSet::new())
            .record()
            .statement
            .clone();
        record.time = at;
        assert_eq!(
            restored
                .recover(
                    Signed::sign(record, &key).unwrap(),
                    None,
                    &binding(&key, d(1)),
                    "op",
                    &[1u8],
                    &r(1),
                    true,
                    &ek,
                )
                .unwrap(),
            RecoveryAction::Lookup(expected_key)
        );
    }
    let end = t(1).saturating_add(declaration.external_retention);
    assert_eq!(
        restored
            .clone()
            .lookup_result(LookupResult::NotFound, true, t(end.as_millis() - 1))
            .unwrap(),
        AttemptState::RetryReady
    );
    for now in [end, t(1).saturating_add(DurationMs::from_days(10))] {
        assert_eq!(
            restored
                .lookup_result(LookupResult::NotFound, true, now)
                .unwrap(),
            AttemptState::LookingUp
        );
        assert_eq!(
            restored
                .start_call(&ek, &checks(), now)
                .unwrap_err()
                .outcome(),
            Outcome::OutcomeUnknown { reason: None }
        );
    }
}

#[test]
fn outcomes_remain_recordable_after_policy_burn_budget_and_deadline_change() {
    for lookup in [false, true] {
        let class = if lookup {
            EffectClass::E2
        } else {
            EffectClass::E3
        };
        let (mut machine, key, ek) = start_machine(class, E3Stance::AtMostOnce);
        machine.start_call(&ek, &checks(), t(1)).unwrap();
        if lookup {
            record_result(&mut machine, &key, ExternalResult::Ambiguous);
        }
        let mut changed = checks();
        changed.authority = Err(Outcome::PolicyDenied);
        changed.budget = Err(Outcome::BudgetDenied);
        changed.burn = Err(Outcome::BurnedBeforeDelivery);
        changed.consent = Err(Outcome::DeclinedByRecipientPolicy);
        changed.evidence_complete = false;
        changed.broker_regressed = true;
        changed.deadline = t(2);
        let record = if lookup {
            machine
                .record_lookup(LookupResult::Found, Some(Seq(3)), &changed, t(3))
                .unwrap()
        } else {
            machine
                .observe(ExternalResult::Done, Some(Seq(3)), t(3))
                .unwrap()
        };
        let signed = Signed::sign(record, &key).unwrap();
        let mut stale_fence = changed.clone();
        stale_fence.claim_generation = Generation(2);
        assert_eq!(
            machine
                .record_outcome(signed.clone(), &binding(&key, d(1)), &stale_fence, t(3))
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        let event = machine
            .record_outcome(signed, &binding(&key, d(1)), &changed, t(3))
            .unwrap();
        assert_eq!(
            machine
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap(),
            AttemptState::Done
        );
    }
}

#[test]
fn withheld_attempt_retries_only_after_its_outcome_is_durable_and_policy_recovers() {
    let (mut machine, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
    let attempt_record = machine.record().unwrap().clone();
    let mut changed = checks();
    changed.burn = Err(Outcome::BurnedBeforeDelivery);
    assert_eq!(
        machine
            .start_call(&ek, &changed, t(2))
            .unwrap_err()
            .outcome(),
        Outcome::BurnedBeforeDelivery
    );
    let record = Signed::sign(
        machine
            .withhold(Outcome::BurnedBeforeDelivery, Seq(2), t(2))
            .unwrap(),
        &key,
    )
    .unwrap();
    assert!(machine.start_call(&ek, &checks(), t(2)).is_err());
    let event = machine
        .record_outcome(record.clone(), &binding(&key, d(1)), &changed, t(2))
        .unwrap();
    machine
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    let mut restored = EffectMachine::new(effect(1), r(1), machine.classification()).unwrap();
    assert_eq!(
        restored
            .recover(
                attempt_record,
                Some(RecoveredOutcome {
                    pre_call_failure: true,
                    record,
                    binding: binding(&key, d(1))
                }),
                &binding(&key, d(1)),
                "op",
                &[1u8],
                &r(1),
                true,
                &ek
            )
            .unwrap(),
        RecoveryAction::RetrySameKey
    );
    for mut m in [machine, restored] {
        let retry = attempt(&key, a(2), EffectClass::E3, false, BTreeSet::new());
        assert_eq!(
            m.prepare(
                retry.clone(),
                &binding(&key, d(1)),
                &ek,
                "op",
                &[1u8],
                &r(1),
                &changed,
                t(3)
            )
            .unwrap_err()
            .outcome(),
            Outcome::BurnedBeforeDelivery
        );
        let event = m
            .prepare(
                retry,
                &binding(&key, d(1)),
                &ek,
                "op",
                &[1u8],
                &r(1),
                &checks(),
                t(3),
            )
            .unwrap();
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        assert_eq!(
            m.start_call(&ek, &checks(), t(3)).unwrap().ext_key,
            rtk_proto::ExtKey(ext_key(&ek, &effect(1), 0))
        );
    }
}
