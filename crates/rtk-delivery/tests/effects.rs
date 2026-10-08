mod common;
use common::*;
use rtk_delivery::*;
use rtk_proto::{ReconciliationRecord, Signed};
use rtk_types::*;
use std::collections::BTreeSet;
#[test]
fn classify_checks_real_commit_and_external_contracts() {
    assert_eq!(classify_operation(None).unwrap().class(), EffectClass::E3);
    let mut c = declaration(EffectClass::E1, E3Stance::AtMostOnce);
    c.synchronous_durability = false;
    assert_eq!(
        classify_operation(Some(c)).unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    c = declaration(EffectClass::E2, E3Stance::AtMostOnce);
    c.external_lookup = false;
    assert_eq!(
        classify_operation(Some(c)).unwrap().class(),
        EffectClass::E3
    );
    c = declaration(EffectClass::E2, E3Stance::AtMostOnce);
    c.external_retention = DurationMs::from_days(8);
    assert_eq!(
        classify_operation(Some(c)).unwrap().class(),
        EffectClass::E3
    );
    c = declaration(EffectClass::E3, E3Stance::AtLeastOnce);
    c.duplicate_tolerant = false;
    assert_eq!(
        classify_operation(Some(c)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}
#[test]
fn journal_first_requires_matching_durable_ack_and_no_repeated_call() {
    let key = signer(1);
    let ek = EffectKey::from_bytes([1; 32]);
    let mut machine = EffectMachine::new(
        effect(1),
        r(1),
        contract(EffectClass::E3, E3Stance::AtMostOnce),
    )
    .unwrap();
    assert!(machine.start_call(&ek, &checks(), t(1)).is_err());
    let event = machine
        .prepare(
            attempt(&key, a(1), EffectClass::E3, true, BTreeSet::new()),
            &binding(&key, d(1)),
            &ek,
            "op",
            &[1u8],
            &r(1),
            &checks(),
            t(1),
        )
        .unwrap();
    assert!(matches!(&event,EvidenceEvent::Attempt(a) if a.disclosure().is_some()));
    for result in [JournalResult::Unavailable, JournalResult::Fenced] {
        assert!(
            machine
                .journal_result(event.dedup_key().unwrap(), result)
                .is_err()
        );
        assert!(machine.start_call(&ek, &checks(), t(1)).is_err());
    }
    machine
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    assert!(
        machine
            .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .is_err()
    );
    machine.start_call(&ek, &checks(), t(1)).unwrap();
    assert!(machine.start_call(&ek, &checks(), t(1)).is_err());
    record_result(&mut machine, &key, ExternalResult::Ambiguous);
    assert_eq!(machine.state(), AttemptState::OutcomeUnknown);
    assert!(
        machine
            .prepare(
                attempt(&key, a(2), EffectClass::E3, false, BTreeSet::new()),
                &binding(&key, d(1)),
                &ek,
                "op",
                &[1u8],
                &r(1),
                &checks(),
                t(2)
            )
            .is_err()
    );
}
#[test]
fn stale_holder_and_every_domain_denial_withhold_calls() {
    for outcome in [
        Outcome::PolicyDenied,
        Outcome::BudgetDenied,
        Outcome::BurnedBeforeDelivery,
        Outcome::DeclinedByRecipientPolicy,
        Outcome::PolicyInputStale,
    ] {
        let (mut machine, _, key) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
        let mut c = checks();
        c.authority = Err(outcome.clone());
        assert_eq!(
            machine.start_call(&key, &c, t(1)).unwrap_err().outcome(),
            outcome
        );
    }
    let (mut machine, _, key) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
    let mut c = checks();
    c.claim_generation = Generation(2);
    assert_eq!(
        machine.start_call(&key, &c, t(1)).unwrap_err().outcome(),
        Outcome::Fenced
    );
}
#[test]
fn outcome_is_not_complete_until_its_own_append_is_durable() {
    let (mut machine, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
    machine.start_call(&ek, &checks(), t(1)).unwrap();
    let record = machine
        .observe(ExternalResult::Done, Some(Seq(4)), t(2))
        .unwrap();
    assert_eq!(machine.state(), AttemptState::OutcomePending);
    let event = machine
        .record_outcome(
            Signed::sign(record, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(2),
        )
        .unwrap();
    assert_eq!(
        machine
            .journal_result(event.dedup_key().unwrap(), JournalResult::Unavailable)
            .unwrap_err()
            .outcome(),
        Outcome::JournalUnavailable
    );
    machine
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    assert_eq!(machine.state(), AttemptState::Done);
}
#[test]
fn pb1_to_pb5_crash_matrix_never_reexecutes_ambiguous_e3() {
    for pb in 1..=5 {
        let (mut original, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
        let recorded = original.record().unwrap().clone();
        if pb >= 3 {
            original.start_call(&ek, &checks(), t(1)).unwrap();
        }
        let outcome = if pb >= 4 {
            let record = original
                .observe(ExternalResult::Done, Some(Seq(2)), t(2))
                .unwrap();
            Some(RecoveredOutcome {
                record: Signed::sign(record, &key).unwrap(),
                binding: binding(&key, d(1)),
            })
        } else {
            None
        };
        let mut replacement = EffectMachine::new(
            effect(1),
            r(1),
            contract(EffectClass::E3, E3Stance::AtMostOnce),
        )
        .unwrap();
        let action = replacement
            .recover(
                recorded,
                outcome,
                &binding(&key, d(1)),
                "op",
                &[1u8],
                &r(1),
                true,
                &ek,
            )
            .unwrap();
        if pb >= 4 {
            assert_eq!(action, RecoveryAction::Complete)
        } else {
            assert_eq!(action, RecoveryAction::Reconcile)
        }
        assert!(replacement.start_call(&ek, &checks(), t(3)).is_err());
    }
}
#[test]
fn e2_lookup_and_at_least_once_keep_key_and_report_duplicates() {
    for (class, stance) in [
        (EffectClass::E2, E3Stance::AtMostOnce),
        (EffectClass::E3, E3Stance::AtLeastOnce),
    ] {
        let (mut machine, key, ek) = start_machine(class, stance);
        let first = machine.start_call(&ek, &checks(), t(1)).unwrap();
        record_result(&mut machine, &key, ExternalResult::Ambiguous);
        if class == EffectClass::E2 {
            assert_eq!(machine.state(), AttemptState::LookingUp);
            machine
                .lookup_result(LookupResult::NotFound, true, t(3))
                .unwrap();
        } else {
            assert_eq!(machine.duplicate_count(), 1);
        }
        let next = machine
            .prepare(
                attempt(&key, a(2), class, false, BTreeSet::new()),
                &binding(&key, d(1)),
                &ek,
                "op",
                &[1u8],
                &r(1),
                &checks(),
                t(3),
            )
            .unwrap();
        machine
            .journal_result(next.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        let second = machine.start_call(&ek, &checks(), t(3)).unwrap();
        assert_eq!(first.ext_key, second.ext_key);
        machine.report_duplicate();
        assert_eq!(machine.observed_duplicate_count(), 1);
    }
}
#[test]
fn reconciler_resolutions_are_authorized_and_epoch_advances_on_append_only() {
    for resolution in [
        Resolution::ConfirmedDone,
        Resolution::ConfirmedNotDone,
        Resolution::Abandoned,
    ] {
        let (mut machine, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
        let old = machine.external_key(&ek);
        machine.start_call(&ek, &checks(), t(1)).unwrap();
        record_result(&mut machine, &key, ExternalResult::Ambiguous);
        let r = Signed::sign(
            ReconciliationRecord {
                attempt_id: a(1),
                effect_id: effect(1),
                request_id: r(1),
                resolution,
                reconciler: d(1),
                time: t(3),
                next_attempt_epoch: (resolution == Resolution::ConfirmedNotDone).then_some(1),
            },
            &key,
        )
        .unwrap();
        assert!(
            machine
                .reconcile(
                    r.clone(),
                    &SignerBinding {
                        device: d(2),
                        key: key.verifying_key(),
                    },
                    ReconcilerDecision::Authorized,
                    t(3)
                )
                .is_err()
        );
        assert!(
            machine
                .reconcile(
                    r.clone(),
                    &binding(&key, d(1)),
                    ReconcilerDecision::NotAuthorized,
                    t(3)
                )
                .is_err()
        );
        let event = machine
            .reconcile(
                r,
                &binding(&key, d(1)),
                ReconcilerDecision::Authorized,
                t(3),
            )
            .unwrap();
        assert_eq!(machine.attempt_epoch(), 0);
        machine
            .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        if resolution == Resolution::ConfirmedNotDone {
            assert_eq!(machine.attempt_epoch(), 1);
            assert_ne!(old, machine.external_key(&ek));
        } else {
            assert_eq!(machine.attempt_epoch(), 0);
        }
    }
}
#[test]
fn invalid_signature_commitment_and_evidence_gap_never_grant_execution() {
    let (machine, key, ek) = start_machine(EffectClass::E3, E3Stance::AtLeastOnce);
    let record = machine.record().unwrap().clone();
    let mut replacement = machine.clone();
    assert!(
        replacement
            .recover(
                record.clone(),
                None,
                &binding(&signer(2), d(1)),
                "op",
                &[1u8],
                &r(1),
                true,
                &ek
            )
            .is_err()
    );
    assert_eq!(
        replacement
            .recover(
                record.clone(),
                None,
                &binding(&key, d(1)),
                "op",
                &[2u8],
                &r(1),
                true,
                &ek
            )
            .unwrap(),
        RecoveryAction::Contradicted
    );
    assert!(replacement.contradicted());
    assert!(
        replacement
            .recover(
                record.clone(),
                None,
                &SignerBinding {
                    device: d(2),
                    key: key.verifying_key(),
                },
                "op",
                &[1u8],
                &r(1),
                true,
                &ek
            )
            .is_err()
    );
    let mut gap = machine.clone();
    assert_eq!(
        gap.recover(
            record,
            None,
            &binding(&key, d(1)),
            "op",
            &[1u8],
            &r(1),
            false,
            &ek
        )
        .unwrap(),
        RecoveryAction::Reconcile
    );
    assert!(gap.has_evidence_gap());
    assert!(gap.start_call(&ek, &checks(), t(3)).is_err());
    let (mut e2, _, key) = start_machine(EffectClass::E2, E3Stance::AtMostOnce);
    assert!(matches!(
        e2.mark_evidence_gap(&key),
        RecoveryAction::Lookup(_)
    ));
    assert_eq!(
        e2.lookup_result(LookupResult::NotFound, false, t(3))
            .unwrap(),
        AttemptState::LookingUp
    );
}
#[test]
fn contradicted_effect_can_be_deliberately_retried_after_durable_reconciliation() {
    let (original, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
    let mut restored = EffectMachine::new(effect(1), r(1), original.classification()).unwrap();
    assert_eq!(
        restored
            .recover(
                original.record().unwrap().clone(),
                None,
                &binding(&key, d(1)),
                "op",
                &[2u8],
                &r(1),
                true,
                &ek
            )
            .unwrap(),
        RecoveryAction::Contradicted
    );
    let record = Signed::sign(
        ReconciliationRecord {
            attempt_id: a(1),
            effect_id: effect(1),
            request_id: r(1),
            resolution: Resolution::ConfirmedNotDone,
            reconciler: d(1),
            time: t(3),
            next_attempt_epoch: Some(1),
        },
        &key,
    )
    .unwrap();
    let event = restored
        .reconcile(
            record,
            &binding(&key, d(1)),
            ReconcilerDecision::Authorized,
            t(3),
        )
        .unwrap();
    let mut record = attempt(&key, a(2), EffectClass::E3, false, BTreeSet::new())
        .record()
        .statement
        .clone();
    record.args_commitment =
        ArgsCommitment(args_commitment(&ek, "op", &[2u8], &r(1), &effect(1)).unwrap());
    let retry =
        AttemptEvent::new(Signed::sign(record, &key).unwrap(), None, BTreeSet::new()).unwrap();
    assert!(
        restored
            .prepare(
                retry.clone(),
                &binding(&key, d(1)),
                &ek,
                "op",
                &[2u8],
                &r(1),
                &checks(),
                t(4)
            )
            .is_err()
    );
    restored
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    let event = restored
        .prepare(
            retry,
            &binding(&key, d(1)),
            &ek,
            "op",
            &[2u8],
            &r(1),
            &checks(),
            t(4),
        )
        .unwrap();
    restored
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    let permit = restored.start_call(&ek, &checks(), t(4)).unwrap();
    assert_eq!(
        permit.ext_key,
        rtk_proto::ExtKey(ext_key(&ek, &effect(1), 1))
    );
    assert_ne!(permit.ext_key, original.external_key(&ek));
}

#[test]
fn pre_call_and_definite_failure_records_recover_the_same_live_state() {
    for result in [
        ExternalResult::PreCallFailure,
        ExternalResult::FailedDefinite,
    ] {
        let (mut live, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
        let attempt = live.record().unwrap().clone();
        live.start_call(&ek, &checks(), t(1)).unwrap();
        let details = (result != ExternalResult::PreCallFailure).then_some(Seq(2));
        let invalid_details = if details.is_some() {
            None
        } else {
            Some(Seq(2))
        };
        assert_eq!(
            live.observe(result, invalid_details, t(2))
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
        assert_eq!(live.state(), AttemptState::Calling);
        let outcome = Signed::sign(live.observe(result, details, t(2)).unwrap(), &key).unwrap();
        let event = live
            .record_outcome(outcome.clone(), &binding(&key, d(1)), &checks(), t(2))
            .unwrap();
        live.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        let mut restored = EffectMachine::new(effect(1), r(1), live.classification()).unwrap();
        let action = restored
            .recover(
                attempt,
                Some(RecoveredOutcome {
                    record: outcome,
                    binding: binding(&key, d(1)),
                }),
                &binding(&key, d(1)),
                "op",
                &[1u8],
                &r(1),
                true,
                &ek,
            )
            .unwrap();
        assert_eq!(restored.state(), live.state());
        assert_eq!(
            action,
            if result == ExternalResult::PreCallFailure {
                RecoveryAction::RetrySameKey
            } else {
                RecoveryAction::Complete
            }
        );
    }
}

#[test]
fn pre_call_failure_can_retry_after_its_outcome_append() {
    let (mut machine, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
    machine.start_call(&ek, &checks(), t(1)).unwrap();
    record_result(&mut machine, &key, ExternalResult::PreCallFailure);
    assert_eq!(machine.state(), AttemptState::RetryReady);
}

#[test]
fn restored_epoch_and_replacement_lookup_outcome_keep_logical_key() {
    let original = signer(1);
    let replacement_key = signer(2);
    let ek = EffectKey::from_bytes([1; 32]);
    let resolution = Signed::sign(
        ReconciliationRecord {
            attempt_id: a(1),
            effect_id: effect(1),
            request_id: r(1),
            resolution: Resolution::ConfirmedNotDone,
            reconciler: d(1),
            time: t(1),
            next_attempt_epoch: Some(1),
        },
        &original,
    )
    .unwrap();
    let mut rejected = EffectMachine::new(
        effect(1),
        r(1),
        contract(EffectClass::E2, E3Stance::AtMostOnce),
    )
    .unwrap();
    assert!(
        rejected
            .restore_epochs(&[EpochResolution {
                record: resolution.clone(),
                binding: binding(&original, d(1)),
                decision: ReconcilerDecision::NotAuthorized,
            }])
            .is_err()
    );
    let mut restored = EffectMachine::new(
        effect(1),
        r(1),
        contract(EffectClass::E2, E3Stance::AtMostOnce),
    )
    .unwrap();
    restored
        .restore_epochs(&[EpochResolution {
            record: resolution,
            binding: binding(&original, d(1)),
            decision: ReconcilerDecision::Authorized,
        }])
        .unwrap();
    assert_eq!(restored.attempt_epoch(), 1);
    let record = attempt(&original, a(2), EffectClass::E2, false, BTreeSet::new())
        .record()
        .clone();
    assert_eq!(
        derive_attempt_commitment(&ek, "op", &[1u8], &r(1), &effect(1)).unwrap(),
        record.statement.args_commitment
    );
    let action = restored
        .recover(
            record.clone(),
            None,
            &binding(&original, d(1)),
            "op",
            &[1u8],
            &r(1),
            true,
            &ek,
        )
        .unwrap();
    assert_eq!(
        action,
        RecoveryAction::Lookup(rtk_proto::ExtKey(ext_key(&ek, &effect(1), 1)))
    );
    let mut c = checks();
    c.current_holder = d(2);
    c.claim_generation = Generation(2);
    let late = t(2).saturating_add(defaults::DEDUP_RETENTION);
    let found = restored
        .record_lookup(LookupResult::Found, Some(Seq(5)), &c, late)
        .unwrap();
    let signed = Signed::sign(found, &replacement_key).unwrap();
    let event = restored
        .record_outcome(signed.clone(), &binding(&replacement_key, d(2)), &c, late)
        .unwrap();
    restored
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    assert_eq!(restored.state(), AttemptState::Done);
    assert_eq!(
        restored
            .recover(
                record,
                Some(RecoveredOutcome {
                    record: signed,
                    binding: binding(&replacement_key, d(2))
                }),
                &binding(&original, d(1)),
                "op",
                &[1u8],
                &r(1),
                true,
                &ek
            )
            .unwrap(),
        RecoveryAction::Complete
    );
}
#[test]
fn e2_negative_lookup_uses_declared_retention_from_the_first_attempt() {
    for days in [9, 40] {
        let key = signer(1);
        let ek = EffectKey::from_bytes([1; 32]);
        let mut declaration = declaration(EffectClass::E2, E3Stance::AtMostOnce);
        declaration.external_retention = DurationMs::from_days(days);
        let contract = classify_operation(Some(declaration)).unwrap();
        let mut machine = EffectMachine::new(effect(1), r(1), contract).unwrap();
        let mut records = Vec::new();
        for (id, now) in [
            (a(1), t(1)),
            (a(2), t(1).saturating_add(DurationMs::from_days(1))),
        ] {
            if id == a(2) {
                assert_eq!(
                    machine
                        .lookup_result(LookupResult::NotFound, true, now)
                        .unwrap(),
                    AttemptState::RetryReady
                );
            }
            let mut record = attempt(&key, id, EffectClass::E2, false, BTreeSet::new())
                .record()
                .statement
                .clone();
            record.time = now;
            let signed = Signed::sign(record, &key).unwrap();
            records.push(signed.clone());
            let event = machine
                .prepare(
                    AttemptEvent::new(signed, None, BTreeSet::new()).unwrap(),
                    &binding(&key, d(1)),
                    &ek,
                    "op",
                    &[1u8],
                    &r(1),
                    &checks(),
                    now,
                )
                .unwrap();
            machine
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap();
            machine.start_call(&ek, &checks(), now).unwrap();
            let outcome = machine
                .observe(ExternalResult::Ambiguous, Some(Seq(2)), now)
                .unwrap();
            let event = machine
                .record_outcome(
                    Signed::sign(outcome, &key).unwrap(),
                    &binding(&key, d(1)),
                    &checks(),
                    now,
                )
                .unwrap();
            machine
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap();
        }
        let mut restored = EffectMachine::new(effect(1), r(1), contract).unwrap();
        // The driver replays the complete journal in order, retaining the first attempt's time.
        for record in records {
            restored
                .recover(
                    record,
                    None,
                    &binding(&key, d(1)),
                    "op",
                    &[1u8],
                    &r(1),
                    true,
                    &ek,
                )
                .unwrap();
        }
        let end = t(1).saturating_add(declaration.external_retention);
        let before_end = t(end.as_millis() - 1);
        let mut delayed = machine.clone();
        delayed
            .lookup_result(LookupResult::NotFound, true, before_end)
            .unwrap();
        let event = delayed
            .prepare(
                attempt(&key, a(3), EffectClass::E2, false, BTreeSet::new()),
                &binding(&key, d(1)),
                &ek,
                "op",
                &[1u8],
                &r(1),
                &checks(),
                before_end,
            )
            .unwrap();
        delayed
            .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        assert_eq!(
            delayed
                .start_call(&ek, &checks(), end)
                .unwrap_err()
                .outcome(),
            Outcome::ExpiredUndelivered
        );
        for mut m in [machine, restored] {
            assert_eq!(
                m.clone()
                    .lookup_result(LookupResult::NotFound, true, t(end.as_millis() - 1))
                    .unwrap(),
                AttemptState::RetryReady
            );
            for now in [end, end.saturating_add(DurationMs::from_days(1))] {
                assert_eq!(
                    m.lookup_result(LookupResult::NotFound, true, now).unwrap(),
                    AttemptState::LookingUp
                );
                assert!(m.start_call(&ek, &checks(), now).is_err());
            }
            let record = m
                .record_lookup(LookupResult::Found, Some(Seq(3)), &checks(), end)
                .unwrap();
            let event = m
                .record_outcome(
                    Signed::sign(record, &key).unwrap(),
                    &binding(&key, d(1)),
                    &checks(),
                    end,
                )
                .unwrap();
            assert_eq!(
                m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                    .unwrap(),
                AttemptState::Done
            );
        }
    }
    let ek = EffectKey::from_bytes([1; 32]);
    let mut missing = EffectMachine::new(
        effect(1),
        r(1),
        contract(EffectClass::E2, E3Stance::AtMostOnce),
    )
    .unwrap();
    missing.mark_evidence_gap(&ek);
    assert_eq!(
        missing
            .lookup_result(LookupResult::NotFound, true, t(3))
            .unwrap(),
        AttemptState::LookingUp
    );
}

#[test]
fn decisions_and_evidence_replay_to_identical_canonical_bytes() {
    fn replay() -> Vec<u8> {
        let (mut m, key, ek) = start_machine(EffectClass::E3, E3Stance::AtMostOnce);
        m.start_call(&ek, &checks(), t(1)).unwrap();
        let record = m.observe(ExternalResult::Done, Some(Seq(3)), t(2)).unwrap();
        let event = m
            .record_outcome(
                Signed::sign(record, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(2),
            )
            .unwrap();
        let state = m
            .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        rtk_codec::to_vec(&(state, event)).unwrap()
    }
    assert_eq!(replay(), replay());
}

#[test]
fn undeclared_effect_and_retention_overflow_have_their_own_outcomes() {
    let mut d = declaration(EffectClass::E3, E3Stance::AtLeastOnce);
    d.class = None;
    d.duplicate_tolerant = false;
    assert_eq!(
        classify_operation(Some(d)).unwrap().stance(),
        E3Stance::AtMostOnce
    );
    let mut d = declaration(EffectClass::E2, E3Stance::AtMostOnce);
    d.retry_horizon = DurationMs::from_millis(u64::MAX);
    assert_eq!(
        classify_operation(Some(d)).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::DedupRetention
        }
    );
}
