mod common;
use common::*;
use rtk_crypto::SeededRng;
use rtk_delivery::*;
use rtk_proto::Signed;
use rtk_types::*;
use std::collections::BTreeSet;
fn auth() -> EgressAuthorization {
    EgressAuthorization {
        registration: Ok(()),
        approval: Ok(()),
        per_principal_burn: false,
        author_consent: Ok(()),
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        network: Ok(()),
    }
}

#[test]
fn outbound_event_id_uses_the_shared_effect_derivation() {
    let registration = RegistrationId::from_bytes([1; 16]);
    let message = m(2);
    let request = r(3);
    let generation = Generation(4);
    let actual = outbound_event_id(registration, message, request, generation).unwrap();
    assert_eq!(
        actual,
        outbound_event_id(registration, message, r(5), generation).unwrap()
    );
    assert_ne!(
        actual,
        outbound_event_id(registration, message, request, Generation(5)).unwrap()
    );
    let step = rtk_codec::to_vec(&(registration, message, generation)).unwrap();
    assert_eq!(
        actual,
        rtk_crypto::effect_id(&message.space, &RequestId::from_bytes([0; 16]), &step)
    );
}

#[test]
fn outbound_kind_rejects_a_mismatched_stance() {
    assert_eq!(
        OutboundMachine::new(
            OutboundKind::BridgeEmail,
            effect(1),
            r(1),
            contract(EffectClass::E3, E3Stance::AtLeastOnce),
            t(1),
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
}
fn machine(
    class: EffectClass,
    stance: E3Stance,
) -> (OutboundMachine, rtk_crypto::SigningKey, EffectKey) {
    let kind = if stance == E3Stance::AtLeastOnce {
        OutboundKind::BridgeChat
    } else {
        OutboundKind::EgressWebhook
    };
    machine_of_kind(kind, class, stance)
}
fn machine_of_kind(
    kind: OutboundKind,
    class: EffectClass,
    stance: E3Stance,
) -> (OutboundMachine, rtk_crypto::SigningKey, EffectKey) {
    let key = signer(1);
    let effect_key = EffectKey::from_bytes([1; 32]);
    let mut m = OutboundMachine::new(kind, effect(1), r(1), contract(class, stance), t(1)).unwrap();
    m.authorize(authorize_egress(&auth()), t(1)).unwrap();
    let e = m
        .prepare(
            attempt(&key, a(1), class, true, BTreeSet::new()),
            &binding(&key, d(1)),
            &effect_key,
            "op",
            &[1u8],
            &r(1),
            &checks(),
            t(1),
        )
        .unwrap();
    m.journal_result(e.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    (m, key, effect_key)
}
#[test]
fn explicit_egress_and_chat_stances_govern_ambiguous_delivery() {
    for (kind, stance, expected) in [
        (
            OutboundKind::EgressWebhook,
            E3Stance::AtLeastOnce,
            OutboundState::Queued,
        ),
        (
            OutboundKind::BridgeChat,
            E3Stance::AtMostOnce,
            OutboundState::OutcomeUnknown,
        ),
    ] {
        let (mut m, key, ek) = machine_of_kind(kind, EffectClass::E3, stance);
        let first = m.start(&ek, &checks(), t(1)).unwrap();
        m.first_byte_written(t(2)).unwrap();
        let record = m.response(None, Some(Seq(3)), t(3)).unwrap();
        let event = m
            .record_outcome(
                Signed::sign(record, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(3),
            )
            .unwrap();
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        assert_eq!(m.state(), expected);
        assert_eq!(m.event_id(), effect(1));
        if stance == E3Stance::AtLeastOnce {
            m.authorize(authorize_egress(&auth()), t(4)).unwrap();
            let event = m
                .prepare(
                    attempt(&key, a(2), EffectClass::E3, true, BTreeSet::new()),
                    &binding(&key, d(1)),
                    &ek,
                    "op",
                    &[1u8],
                    &r(1),
                    &checks(),
                    t(4),
                )
                .unwrap();
            m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap();
            assert_eq!(
                m.start(&ek, &checks(), t(4)).unwrap().ext_key,
                first.ext_key
            );
            assert_eq!(m.effect().duplicate_count(), 1);
        } else {
            assert_eq!(
                m.authorize(authorize_egress(&auth()), t(4))
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyDenied
            );
        }
    }
    let mut undeclared = declaration(EffectClass::E3, E3Stance::AtLeastOnce);
    undeclared.duplicate_tolerant = false;
    assert_eq!(
        classify_operation(Some(undeclared)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}
#[test]
fn egress_authorization_checks_all_domains_and_defers_stale_inputs() {
    let mut denied = auth();
    denied.network = Err(Outcome::PolicyDenied);
    assert_eq!(
        authorize_egress(&denied),
        AuthorizationDecision::Deferred(Outcome::PolicyDenied)
    );
    denied.burn = Err(Outcome::TargetBurned);
    assert_eq!(
        authorize_egress(&denied),
        AuthorizationDecision::Rejected(Outcome::TargetBurned)
    );
    for i in 0..7 {
        let mut a = auth();
        match i {
            0 => a.registration = Err(Outcome::PolicyDenied),
            1 => a.approval = Err(Outcome::PolicyDenied),
            2 => a.per_principal_burn = true,
            3 => a.author_consent = Err(Outcome::DeclinedByRecipientPolicy),
            4 => a.authority = Err(Outcome::PolicyDenied),
            5 => a.budget = Err(Outcome::BudgetDenied),
            _ => a.burn = Err(Outcome::BurnedBeforeDelivery),
        }
        assert!(matches!(
            authorize_egress(&a),
            AuthorizationDecision::Rejected(_)
        ));
    }
    let mut a = auth();
    a.author_consent = Err(Outcome::PolicyStaleSyncRequired);
    assert_eq!(
        authorize_egress(&a),
        AuthorizationDecision::Deferred(Outcome::PolicyStaleSyncRequired)
    );
}
#[test]
fn http_statuses_and_first_byte_boundary_preserve_at_most_once() {
    for status in [200, 401, 499, 503, 408, 425, 429, 302] {
        let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
        m.start(&ek, &checks(), t(1)).unwrap();
        m.first_byte_written(t(2)).unwrap();
        let outcome = m.response(Some(status), Some(Seq(3)), t(3)).unwrap();
        let e = m
            .record_outcome(
                Signed::sign(outcome, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(3),
            )
            .unwrap();
        m.journal_result(e.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        assert_eq!(
            m.state(),
            match status {
                200 => OutboundState::Acknowledged,
                401 | 499 => OutboundState::Rejected,
                _ => OutboundState::OutcomeUnknown,
            }
        );
        assert!(m.start(&ek, &checks(), t(4)).is_err());
    }
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    let out = m.response(None, Some(Seq(2)), t(2)).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(out, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(2),
        )
        .unwrap();
    assert_eq!(
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap(),
        OutboundState::Queued
    );

    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    m.first_byte_written(t(1).saturating_add(defaults::WEBHOOK_CONNECT_DEADLINE))
        .unwrap();
    assert_eq!(m.state(), OutboundState::Started);
    let late = t(1)
        .saturating_add(defaults::WEBHOOK_ATTEMPT_DEADLINE)
        .saturating_add(DurationMs::from_secs(1));
    let out = m.response(None, Some(Seq(3)), late).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(out, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            late,
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    assert_eq!(m.state(), OutboundState::OutcomeUnknown);
}

#[test]
fn received_status_proves_the_call_started_without_a_byte_callback() {
    for (status, expected) in [
        (200, OutboundState::Acknowledged),
        (404, OutboundState::Rejected),
        (503, OutboundState::OutcomeUnknown),
    ] {
        let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
        let attempt = m.effect().record().unwrap().clone();
        m.start(&ek, &checks(), t(1)).unwrap();
        let record =
            Signed::sign(m.response(Some(status), Some(Seq(3)), t(3)).unwrap(), &key).unwrap();
        let event = m
            .record_outcome(record.clone(), &binding(&key, d(1)), &checks(), t(3))
            .unwrap();
        assert_eq!(
            m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap(),
            expected
        );
        let mut restored = OutboundMachine::new(
            OutboundKind::EgressWebhook,
            effect(1),
            r(1),
            m.effect().classification(),
            t(1),
        )
        .unwrap();
        restored
            .recover(
                attempt,
                Some(RecoveredOutcome {
                    record,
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
        assert_eq!(restored.state(), expected);
    }
}

#[test]
fn received_status_without_details_cannot_become_a_pre_call_failure() {
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    assert_eq!(
        m.response(Some(404), None, t(2)).unwrap_err().outcome(),
        Outcome::Malformed
    );
    assert_eq!(m.state(), OutboundState::Started);
    let record = m.response(None, Some(Seq(3)), t(3)).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(record, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(3),
        )
        .unwrap();
    assert_eq!(
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap(),
        OutboundState::OutcomeUnknown
    );
}

#[test]
fn response_without_start_does_not_wedge_a_journaled_retry() {
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    let outcome = m.response(None, Some(Seq(2)), t(2)).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(outcome, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(2),
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    m.authorize(AuthorizationDecision::Authorized, t(3))
        .unwrap();
    let event = m
        .prepare(
            attempt(&key, a(2), EffectClass::E3, true, BTreeSet::new()),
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

    for status in [Some(200), None] {
        assert_eq!(
            m.response(status, Some(Seq(3)), t(4))
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
        assert_eq!(m.state(), OutboundState::Journaled);
        assert_eq!(m.effect().state(), AttemptState::Journaled);
    }
    for withhold in [false, true] {
        let mut retry = m.clone();
        let outcome = if withhold {
            retry.withhold(Outcome::PolicyDenied, Seq(5), t(5)).unwrap()
        } else {
            let permit = retry.start(&ek, &checks(), t(5)).unwrap();
            assert_eq!(permit.attempt_id, a(2));
            retry.response(Some(200), Some(Seq(4)), t(6)).unwrap()
        };
        let event = retry
            .record_outcome(
                Signed::sign(outcome, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(6),
            )
            .unwrap();
        assert_eq!(
            retry
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap(),
            if withhold {
                OutboundState::Queued
            } else {
                OutboundState::Acknowledged
            }
        );
    }
}

#[test]
fn expiry_does_not_dead_letter_an_in_flight_call() {
    let (mut m, _key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    assert!(!m.expire(t(1).saturating_add(defaults::RETRY_HORIZON)));
    assert_eq!(m.state(), OutboundState::Journaled);
}

#[test]
fn authorized_expiry_waits_only_for_a_pending_attempt_append() {
    for pending in [false, true] {
        let key = signer(1);
        let mut m = OutboundMachine::new(
            OutboundKind::EgressWebhook,
            effect(1),
            r(1),
            contract(EffectClass::E3, E3Stance::AtMostOnce),
            t(1),
        )
        .unwrap();
        m.authorize(AuthorizationDecision::Authorized, t(1))
            .unwrap();
        if pending {
            m.prepare(
                attempt(&key, a(1), EffectClass::E3, true, BTreeSet::new()),
                &binding(&key, d(1)),
                &EffectKey::from_bytes([1; 32]),
                "op",
                &[1u8],
                &r(1),
                &checks(),
                t(1),
            )
            .unwrap();
        }
        let now = t(1).saturating_add(defaults::RETRY_HORIZON);
        assert_eq!(m.expire(now), !pending);
        assert_eq!(
            m.state(),
            if pending {
                OutboundState::Authorized
            } else {
                OutboundState::DeadLettered
            }
        );
        if !pending {
            m.redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                m.effect().classification(),
                now,
            )
            .unwrap();
            assert_eq!(m.state(), OutboundState::Queued);
        }
    }
}

#[test]
fn retry_quarantine_cannot_renew_the_manual_redrive_window() {
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    let mut rng = SeededRng::from_u64(1);
    let first_dlq = t(2);
    let redrive = first_dlq.saturating_add(DurationMs::from_days(6));
    for (id, now) in [(a(1), first_dlq), (a(2), redrive)] {
        if id == a(2) {
            m.redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                m.effect().classification(),
                now,
            )
            .unwrap();
            m.authorize(AuthorizationDecision::Authorized, now).unwrap();
            let event = m
                .prepare(
                    attempt(&key, id, EffectClass::E3, true, BTreeSet::new()),
                    &binding(&key, d(1)),
                    &ek,
                    "op",
                    &[1u8],
                    &r(1),
                    &checks(),
                    now,
                )
                .unwrap();
            m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap();
        }
        let record = m.withhold(Outcome::PolicyInputStale, Seq(5), now).unwrap();
        let event = m
            .record_outcome(
                Signed::sign(record, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                now,
            )
            .unwrap();
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        assert_eq!(
            m.schedule_retry(RetryPolicy::webhook(1, 1).unwrap(), now, &mut rng)
                .unwrap(),
            RetryDecision::Quarantine
        );
        assert_eq!(m.state(), OutboundState::Quarantined);
        assert_eq!(
            m.quarantine(),
            Some(&OutboundQuarantineEntry {
                event_id: effect(1),
                failed_attempts: m.failures(),
                quarantined_at: now,
            })
        );
        assert_eq!(
            m.authorize(AuthorizationDecision::Authorized, now)
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(
            m.redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                m.effect().classification(),
                now
            )
            .unwrap_err()
            .outcome(),
            Outcome::PolicyDenied
        );
        let restored = OutboundMachine::restore(&m.snapshot().unwrap()).unwrap();
        assert_eq!(restored.state(), OutboundState::Quarantined);
        assert_eq!(restored.quarantine(), m.quarantine());
        m.dead_letter_quarantine(now).unwrap();
    }
    for now in [
        first_dlq.saturating_add(defaults::REDRIVE_WINDOW),
        first_dlq.saturating_add(DurationMs::from_days(12)),
    ] {
        assert_eq!(
            m.redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                m.effect().classification(),
                now
            )
            .unwrap_err()
            .outcome(),
            Outcome::TimedOut
        );
    }
}

#[test]
fn dead_letter_reconciliation_exposes_terminal_results() {
    for resolution in [
        Resolution::ConfirmedDone,
        Resolution::Abandoned,
        Resolution::ConfirmedNotDone,
    ] {
        let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
        m.start(&ek, &checks(), t(1)).unwrap();
        m.first_byte_written(t(2)).unwrap();
        let record = m.response(None, Some(Seq(3)), t(3)).unwrap();
        let event = m
            .record_outcome(
                Signed::sign(record, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(3),
            )
            .unwrap();
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        let now = t(1).saturating_add(defaults::RETRY_HORIZON);
        assert!(m.expire(now));
        let event = m
            .reconcile(
                Signed::sign(
                    ReconciliationRecord {
                        attempt_id: a(1),
                        effect_id: effect(1),
                        request_id: r(1),
                        resolution,
                        reconciler: d(1),
                        time: now,
                        ceremony: None,
                        next_attempt_epoch: (resolution == Resolution::ConfirmedNotDone)
                            .then_some(1),
                    },
                    &key,
                )
                .unwrap(),
                &binding(&key, d(1)),
                ReconcilerDecision::Authorized,
                now,
            )
            .unwrap();
        assert_eq!(m.state(), OutboundState::DeadLettered);
        let expected = match resolution {
            Resolution::ConfirmedDone => OutboundState::Acknowledged,
            Resolution::Abandoned => OutboundState::Abandoned,
            Resolution::ConfirmedNotDone => OutboundState::DeadLettered,
        };
        assert_eq!(
            m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap(),
            expected
        );
        assert_eq!(m.state(), expected);
        if resolution == Resolution::ConfirmedNotDone {
            m.redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                m.effect().classification(),
                now,
            )
            .unwrap();
        }
    }
}

#[test]
fn outbound_retry_exposes_failures_and_next_attempt() {
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtLeastOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    let outcome = m.response(None, Some(Seq(2)), t(2)).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(outcome, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(2),
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    assert_eq!(m.failures(), 1);
    let mut rng = SeededRng::from_u64(7);
    let decision = m
        .schedule_retry(RetryPolicy::webhook(10, 10).unwrap(), t(2), &mut rng)
        .unwrap();
    assert!(matches!(decision, RetryDecision::RetryAt(_)));
    let due = m.next_attempt_at().unwrap();
    assert!(due > t(2));
    let before = m.snapshot().unwrap();
    assert_eq!(
        m.authorize(AuthorizationDecision::Authorized, t(due.as_millis() - 1))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(m.snapshot().unwrap(), before);
    assert_eq!(
        m.authorize(AuthorizationDecision::Authorized, due).unwrap(),
        OutboundState::Authorized
    );
}

#[test]
fn restored_holds_survive_recovery_lookup_and_late_journal_acknowledgements() {
    for held in [OutboundState::Quarantined, OutboundState::DeadLettered] {
        let (mut m, key, ek) = machine(EffectClass::E2, E3Stance::AtMostOnce);
        let record = m.withhold(Outcome::PolicyInputStale, Seq(2), t(2)).unwrap();
        let event = m
            .record_outcome(
                Signed::sign(record, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(2),
            )
            .unwrap();
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        m.schedule_retry(
            RetryPolicy::webhook(5, 1).unwrap(),
            t(2),
            &mut SeededRng::from_u64(1),
        )
        .unwrap();
        if held == OutboundState::DeadLettered {
            m.dead_letter_quarantine(t(2)).unwrap();
            let before = m.snapshot().unwrap();
            assert_eq!(
                m.dead_letter_quarantine(t(2)).unwrap_err().outcome(),
                Outcome::PolicyDenied
            );
            assert_eq!(m.snapshot().unwrap(), before);
        }
        let mut m = OutboundMachine::restore(&m.snapshot().unwrap()).unwrap();
        let attempt = attempt(&key, a(1), EffectClass::E2, true, BTreeSet::new());
        assert!(matches!(
            m.recover(
                attempt.record().clone(),
                None,
                &binding(&key, d(1)),
                "op",
                &[1u8],
                &r(1),
                true,
                &ek
            )
            .unwrap(),
            RecoveryAction::Lookup(_)
        ));
        assert_eq!(m.state(), held);
        let mut negative = m.clone();
        assert_eq!(
            negative
                .lookup_result(LookupResult::NotFound, true, t(3))
                .unwrap(),
            held
        );
        assert_eq!(negative.effect().state(), AttemptState::RetryReady);
        assert_eq!(negative.state(), held);

        let mut reconciled = m.clone();
        let event = reconciled
            .reconcile(
                Signed::sign(
                    ReconciliationRecord {
                        attempt_id: a(1),
                        effect_id: effect(1),
                        request_id: r(1),
                        resolution: Resolution::ConfirmedNotDone,
                        reconciler: d(1),
                        time: t(3),
                        ceremony: None,
                        next_attempt_epoch: Some(1),
                    },
                    &key,
                )
                .unwrap(),
                &binding(&key, d(1)),
                ReconcilerDecision::Authorized,
                t(3),
            )
            .unwrap();
        assert_eq!(
            reconciled
                .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap(),
            held
        );
        assert_eq!(reconciled.state(), held);
        assert_eq!(reconciled.effect().state(), AttemptState::RetryReady);

        let record = m
            .record_lookup(LookupResult::Found, Some(Seq(3)), &checks(), t(3))
            .unwrap();
        assert_eq!(m.state(), held);
        let event = m
            .record_outcome(
                Signed::sign(record, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(3),
            )
            .unwrap();
        assert_eq!(m.state(), held);
        // A durable positive result is terminal evidence, not permission to retry held work.
        assert_eq!(
            m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
                .unwrap(),
            OutboundState::Acknowledged
        );
    }
    let mut queued = OutboundMachine::new(
        OutboundKind::EgressWebhook,
        effect(1),
        r(1),
        contract(EffectClass::E2, E3Stance::AtMostOnce),
        t(1),
    )
    .unwrap();
    let before = queued.snapshot().unwrap();
    assert_eq!(
        queued.dead_letter_quarantine(t(1)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(queued.snapshot().unwrap(), before);
}

#[test]
fn moving_quarantine_to_dlq_preserves_recovered_unknown_effects() {
    let (mut m, key, ek) = machine(EffectClass::E2, E3Stance::AtMostOnce);
    let record = m.withhold(Outcome::PolicyInputStale, Seq(2), t(2)).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(record, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(2),
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    m.schedule_retry(
        RetryPolicy::webhook(5, 1).unwrap(),
        t(2),
        &mut SeededRng::from_u64(1),
    )
    .unwrap();
    m.recover(
        attempt(&key, a(1), EffectClass::E2, true, BTreeSet::new())
            .record()
            .clone(),
        None,
        &binding(&key, d(1)),
        "op",
        &[1u8],
        &r(1),
        true,
        &ek,
    )
    .unwrap();
    m.dead_letter_quarantine(t(3)).unwrap();
    let before = m.snapshot().unwrap();
    assert_eq!(
        m.redrive(
            RedriveMode::Manual,
            AuthorizationDecision::Authorized,
            m.effect().classification(),
            t(3)
        )
        .unwrap_err()
        .outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(m.snapshot().unwrap(), before);
    m.lookup_result(LookupResult::NotFound, true, t(3)).unwrap();
    m.redrive(
        RedriveMode::Manual,
        AuthorizationDecision::Authorized,
        m.effect().classification(),
        t(3),
    )
    .unwrap();
    assert_eq!(m.state(), OutboundState::Queued);
}

#[test]
fn quarantined_outbound_redrive_expires_seven_days_after_quarantine() {
    let (mut m, key, _) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    let quarantined_at = t(2);
    let record = m
        .withhold(Outcome::PolicyInputStale, Seq(2), quarantined_at)
        .unwrap();
    let event = m
        .record_outcome(
            Signed::sign(record, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            quarantined_at,
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    m.schedule_retry(
        RetryPolicy::webhook(5, 1).unwrap(),
        quarantined_at,
        &mut SeededRng::from_u64(1),
    )
    .unwrap();
    let before = m.snapshot().unwrap();
    assert_eq!(
        m.dead_letter_quarantine(t(1)).unwrap_err().outcome(),
        Outcome::Malformed
    );
    assert_eq!(m.snapshot().unwrap(), before);
    for days in [6, 7, 400] {
        let mut m = OutboundMachine::restore(&m.snapshot().unwrap()).unwrap();
        let transferred_at = quarantined_at.saturating_add(DurationMs::from_days(days));
        m.dead_letter_quarantine(transferred_at).unwrap();
        assert_eq!(m.dead_lettered_at(), Some(quarantined_at));
        let result = m.redrive(
            RedriveMode::Manual,
            AuthorizationDecision::Authorized,
            m.effect().classification(),
            transferred_at,
        );
        if days < 7 {
            result.unwrap();
            assert_eq!(m.state(), OutboundState::Queued);
        } else {
            assert_eq!(result.unwrap_err().outcome(), Outcome::TimedOut);
        }
    }
}
#[test]
fn e2_and_duplicate_tolerant_variants_keep_event_id() {
    for (class, stance) in [
        (EffectClass::E2, E3Stance::AtMostOnce),
        (EffectClass::E3, E3Stance::AtLeastOnce),
    ] {
        let (mut m, key, ek) = machine(class, stance);
        let id = m.event_id();
        m.start(&ek, &checks(), t(1)).unwrap();
        m.first_byte_written(t(2)).unwrap();
        let o = m.response(None, Some(Seq(3)), t(3)).unwrap();
        let e = m
            .record_outcome(
                Signed::sign(o, &key).unwrap(),
                &binding(&key, d(1)),
                &checks(),
                t(3),
            )
            .unwrap();
        m.journal_result(e.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
        if class == EffectClass::E2 {
            assert_eq!(m.effect().state(), AttemptState::LookingUp);
            m.lookup_result(LookupResult::NotFound, true, t(3)).unwrap();
        }
        assert_eq!(m.state(), OutboundState::Queued);
        assert_eq!(m.event_id(), id);
    }
}
#[test]
fn redrive_window_and_unknown_e3_cannot_bypass_reconciler() {
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    m.first_byte_written(t(2)).unwrap();
    let o = m.response(None, Some(Seq(3)), t(3)).unwrap();
    let e = m
        .record_outcome(
            Signed::sign(o, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(3),
        )
        .unwrap();
    m.journal_result(e.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    let dead = t(1).saturating_add(defaults::RETRY_HORIZON);
    assert!(m.expire(dead));
    assert_eq!(
        m.redrive(
            RedriveMode::Manual,
            AuthorizationDecision::Authorized,
            contract(EffectClass::E3, E3Stance::AtMostOnce),
            dead
        )
        .unwrap_err()
        .outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    let late = dead.saturating_add(DurationMs::from_days(8));
    assert_eq!(
        m.redrive(
            RedriveMode::Manual,
            AuthorizationDecision::Authorized,
            contract(EffectClass::E3, E3Stance::AtMostOnce),
            late
        )
        .unwrap_err()
        .outcome(),
        Outcome::TimedOut
    );
}
#[test]
fn dead_letter_redrive_refuses_automatic_burn_authority_budget_and_consent() {
    let class = contract(EffectClass::E3, E3Stance::AtMostOnce);
    let mut machine =
        OutboundMachine::new(OutboundKind::EgressWebhook, effect(1), r(1), class, t(1)).unwrap();
    let now = t(1).saturating_add(defaults::RETRY_HORIZON);
    assert!(machine.expire(now));
    let before = machine.snapshot().unwrap();
    assert_eq!(
        machine
            .redrive(
                RedriveMode::Automatic,
                AuthorizationDecision::Authorized,
                class,
                now
            )
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    for (index, outcome) in [
        Outcome::BurnedBeforeDelivery,
        Outcome::PolicyDenied,
        Outcome::BudgetDenied,
        Outcome::DeclinedByRecipientPolicy,
        Outcome::PolicyStaleSyncRequired,
    ]
    .into_iter()
    .enumerate()
    {
        let mut authorization = auth();
        match index {
            0 => authorization.burn = Err(outcome.clone()),
            1 => authorization.authority = Err(outcome.clone()),
            2 => authorization.budget = Err(outcome.clone()),
            3 => authorization.author_consent = Err(outcome.clone()),
            _ => authorization.burn = Err(outcome.clone()),
        }
        assert_eq!(
            machine
                .redrive(
                    RedriveMode::Manual,
                    authorize_egress(&authorization),
                    class,
                    now
                )
                .unwrap_err()
                .outcome(),
            outcome
        );
        assert_eq!(machine.snapshot().unwrap(), before);
    }
    assert_eq!(
        machine
            .redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                contract(EffectClass::E2, E3Stance::AtMostOnce),
                now
            )
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    machine
        .redrive(RedriveMode::Manual, authorize_egress(&auth()), class, now)
        .unwrap();
    assert_eq!(machine.event_id(), effect(1));
    assert_eq!(machine.state(), OutboundState::Queued);
}

proptest::proptest! {
    #[test]
    fn outbound_checkpoint_parser_is_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = OutboundMachine::restore(&bytes);
    }
}
#[test]
fn bridge_g1_to_g6_and_notify_hold_content_until_ledger_commit() {
    let gates = BridgeAuthorization {
        attachment: Ok(()),
        approval: Ok(()),
        operator_declared: true,
        direct_space: false,
        secret: false,
        per_principal_burn: false,
        consent: Ok(()),
        burn: Ok(()),
        authority: Ok(()),
        network: Ok(()),
        relay_header_protection: true,
    };
    assert_eq!(bridge_route(&gates, false), BridgeRoute::Content);
    for i in 0..6 {
        let mut a = gates.clone();
        match i {
            0 => a.operator_declared = false,
            1 => a.secret = true,
            2 => a.consent = Err(Outcome::PolicyStaleSyncRequired),
            3 => a.burn = Err(Outcome::BurnedBeforeDelivery),
            4 => a.authority = Err(Outcome::PolicyDenied),
            _ => a.network = Err(Outcome::PolicyDenied),
        }
        assert_ne!(bridge_route(&a, false), BridgeRoute::Content);
    }
    let key = signer(1);
    let mut m = OutboundMachine::new(
        OutboundKind::NotifyNotice,
        effect(1),
        r(1),
        contract(EffectClass::E3, E3Stance::AtLeastOnce),
        t(1),
    )
    .unwrap();
    m.authorize(AuthorizationDecision::Authorized, t(1))
        .unwrap();
    assert!(
        m.prepare(
            attempt(&key, a(1), EffectClass::E3, false, BTreeSet::new()),
            &binding(&key, d(1)),
            &EffectKey::from_bytes([1; 32]),
            "op",
            &[1u8],
            &r(1),
            &checks(),
            t(1)
        )
        .is_err()
    );
    assert!(m.first_byte_written(t(1)).is_err());
    assert_eq!(
        OutboundKind::BridgeChat.default_stance(),
        E3Stance::AtLeastOnce
    );
    assert_eq!(
        OutboundKind::BridgeEmail.default_stance(),
        E3Stance::AtMostOnce
    );
    assert_eq!(
        OutboundKind::BurnDeletion.default_stance(),
        E3Stance::AtLeastOnce
    );
}

#[test]
fn manual_redrive_cannot_extend_the_original_dedup_horizon() {
    let contract = contract(EffectClass::E3, E3Stance::AtMostOnce);
    let mut m =
        OutboundMachine::new(OutboundKind::EgressWebhook, effect(1), r(1), contract, t(1)).unwrap();
    let dlq = t(1).saturating_add(defaults::RETRY_HORIZON);
    assert!(m.expire(dlq));
    let redrive = dlq.saturating_add(DurationMs::from_days(6));
    m.redrive(
        RedriveMode::Manual,
        AuthorizationDecision::Authorized,
        contract,
        redrive,
    )
    .unwrap();
    let end = dlq.saturating_add(defaults::REDRIVE_WINDOW);
    assert!(m.expire(end));
    assert!(
        m.redrive(
            RedriveMode::Manual,
            AuthorizationDecision::Authorized,
            contract,
            end
        )
        .is_err()
    );
}

#[test]
fn reconciled_not_done_keeps_ledger_not_occurred_until_new_attempt() {
    let (mut m, key, ek) = machine(EffectClass::E3, E3Stance::AtMostOnce);
    m.start(&ek, &checks(), t(1)).unwrap();
    m.first_byte_written(t(2)).unwrap();
    let o = m.response(None, Some(Seq(3)), t(3)).unwrap();
    let event = m
        .record_outcome(
            Signed::sign(o, &key).unwrap(),
            &binding(&key, d(1)),
            &checks(),
            t(3),
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    let resolution = Signed::sign(
        ReconciliationRecord {
            attempt_id: a(1),
            effect_id: effect(1),
            request_id: r(1),
            resolution: Resolution::ConfirmedNotDone,
            reconciler: d(1),
            time: t(4),
            ceremony: None,
            next_attempt_epoch: Some(1),
        },
        &key,
    )
    .unwrap();
    let event = m
        .reconcile(
            resolution.clone(),
            &binding(&key, d(1)),
            ReconcilerDecision::Authorized,
            t(4),
        )
        .unwrap();
    m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    assert_eq!(
        m.disclosure_state(),
        Some(rtk_proto::DisclosureState::NotOccurred)
    );
    let snapshot = m.snapshot().unwrap();
    assert!(
        OutboundMachine::restore(&snapshot).is_err(),
        "a checkpoint alone cannot restore epoch 1"
    );
    let proof = EpochResolution {
        record: resolution.clone(),
        binding: binding(&key, d(1)),
        decision: ReconcilerDecision::Authorized,
    };
    let restored =
        OutboundMachine::restore_with_epochs(&snapshot, std::slice::from_ref(&proof)).unwrap();
    assert_eq!(restored.effect().attempt_epoch(), 1);
    assert_eq!(
        restored.effect().external_key(&ek),
        m.effect().external_key(&ek)
    );
    assert_eq!(restored.disclosure_state(), m.disclosure_state());
    let mut denied = proof.clone();
    denied.decision = ReconcilerDecision::NotAuthorized;
    assert_eq!(
        OutboundMachine::restore_with_epochs(&snapshot, &[denied])
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut other = resolution.statement.clone();
    other.request_id = r(2);
    let mut wrong = proof.clone();
    wrong.record = Signed::sign(other, &key).unwrap();
    assert_eq!(
        OutboundMachine::restore_with_epochs(&snapshot, &[wrong])
            .unwrap_err()
            .outcome(),
        Outcome::HeaderMismatch
    );
    let mut forged = proof;
    forged.record = Signed::sign(resolution.statement, &signer(2)).unwrap();
    assert_eq!(
        OutboundMachine::restore_with_epochs(&snapshot, &[forged])
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
}

/// A right that is gone ends a delivery at once, also while its author's decision is out of date.
#[test]
fn a_definite_refusal_decides_over_what_is_only_stale() {
    let stale = EgressAuthorization {
        author_consent: Err(Outcome::PolicyStaleSyncRequired),
        network: Err(Outcome::PolicyInputStale),
        ..auth()
    };
    assert_eq!(
        authorize_egress(&stale),
        AuthorizationDecision::Deferred(Outcome::PolicyStaleSyncRequired)
    );
    let gone = EgressAuthorization {
        authority: Err(Outcome::PolicyDenied),
        ..stale
    };
    assert_eq!(
        authorize_egress(&gone),
        AuthorizationDecision::Rejected(Outcome::PolicyDenied)
    );
}
