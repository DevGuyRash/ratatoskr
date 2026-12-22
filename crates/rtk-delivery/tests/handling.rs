mod common;
use common::*;
use rtk_crypto::SeededRng;
use rtk_delivery::*;
use rtk_types::*;

fn delivery(class: EffectClass, request: Option<RequestId>, message: MessageRef) -> DeliveryItem {
    DeliveryItem {
        message,
        request,
        effect: contract(class, E3Stance::AtMostOnce),
        deadline: t(1_000_000),
    }
}
fn allowed(item: &DeliveryItem) -> DeliveryChecks {
    DeliveryChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        effect: Ok(item.effect),
    }
}

#[test]
fn a_burn_is_reported_before_other_delivery_denials() {
    let item = delivery(EffectClass::E1, None, m(1));
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    let mut checks = allowed(&item);
    checks.authority = Err(Outcome::PolicyDenied);
    checks.budget = Err(Outcome::BudgetDenied);
    checks.burn = Err(Outcome::BurnedBeforeDelivery);
    assert_eq!(
        queue.begin(m(1), &checks, t(1)).unwrap_err().outcome(),
        Outcome::BurnedBeforeDelivery
    );
    queue
        .dead_letter(m(1), Outcome::PolicyDenied, t(1))
        .unwrap();
    assert_eq!(
        queue
            .redrive(m(1), RedriveMode::Manual, &checks, t(2))
            .unwrap_err()
            .outcome(),
        Outcome::BurnedBeforeDelivery
    );
}

#[test]
fn poison_is_quarantined_with_evidence_and_does_not_block_later_messages() {
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 10).unwrap();
    let poison = delivery(EffectClass::E1, Some(r(1)), m(1));
    let next = delivery(EffectClass::E1, None, m(2));
    queue.enqueue(poison.clone(), t(1)).unwrap();
    queue.enqueue(next.clone(), t(1)).unwrap();
    let mut rng = SeededRng::from_u64(9);
    assert_eq!(queue.next_ready(t(1)), Some(m(1)));
    queue.begin(m(1), &allowed(&poison), t(1)).unwrap();
    let RetryDecision::RetryAt(due) = queue
        .failed(m(1), Outcome::TargetUnavailable, t(2), &mut rng)
        .unwrap()
    else {
        panic!("first handling failure must retry");
    };
    assert_eq!(
        queue
            .begin(m(1), &allowed(&poison), t(2))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    queue.begin(m(1), &allowed(&poison), due).unwrap();
    assert_eq!(
        queue
            .failed(m(1), Outcome::TargetUnavailable, due, &mut rng)
            .unwrap(),
        RetryDecision::Quarantine
    );
    assert_eq!(
        queue.entry(m(1)).unwrap().state(),
        DeliveryState::Quarantined
    );
    assert_eq!(
        queue.entry(m(1)).unwrap().quarantine(),
        Some(&QuarantineEntry {
            message: m(1),
            request: Some(r(1)),
            failed_attempts: 2,
            quarantined_at: due,
            reason: Outcome::TargetUnavailable,
        })
    );
    assert!(queue.entry(m(1)).unwrap().dead_letter().is_none());
    assert_eq!(queue.next_ready(due), Some(m(2)));
    assert_eq!(
        queue
            .begin(m(1), &allowed(&poison), due)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    queue.begin(m(2), &allowed(&next), due).unwrap();
    queue.handled(m(2)).unwrap();
    assert_eq!(queue.next_ready(due), None);
    assert_eq!(queue.entry(m(2)).unwrap().state(), DeliveryState::Handled);
    assert_eq!(queue.entry(m(2)).unwrap().outcome(), None);
}

#[test]
fn refused_head_can_be_deferred_or_dead_lettered_without_starving_the_queue() {
    for permanent in [false, true] {
        let head = delivery(EffectClass::E1, None, m(1));
        let next = delivery(EffectClass::E1, None, m(2));
        let policy = RetryPolicy::webhook(5, 2).unwrap();
        let mut queue = DeliveryQueue::new(policy, 2).unwrap();
        queue.enqueue(head.clone(), t(1)).unwrap();
        queue.enqueue(next.clone(), t(1)).unwrap();
        let mut denied = allowed(&head);
        let reason = if permanent {
            Outcome::PolicyDenied
        } else {
            Outcome::PolicyStaleSyncRequired
        };
        denied.consent = Err(reason.clone());
        assert_eq!(queue.next_ready(t(1)), Some(m(1)));
        assert_eq!(
            queue.begin(m(1), &denied, t(1)).unwrap_err().outcome(),
            reason
        );
        if permanent {
            queue.dead_letter(m(1), reason, t(1)).unwrap();
        } else {
            queue.defer(m(1), t(10), t(1)).unwrap();
        }
        let rows = [
            queue.entry(m(1)).unwrap().clone(),
            queue.entry(m(2)).unwrap().clone(),
        ];
        let mut queue = DeliveryQueue::from_stored(policy, 2, rows).unwrap();
        for tick in 1..10 {
            assert_eq!(queue.next_ready(t(tick)), Some(m(2)));
        }
        queue.begin(m(2), &allowed(&next), t(9)).unwrap();
        assert_eq!(
            queue.defer(m(2), t(10), t(9)).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        queue.handled(m(2)).unwrap();
        assert_eq!(queue.next_ready(t(9)), None);
        if !permanent {
            assert_eq!(queue.next_ready(t(10)), Some(m(1)));
            queue.begin(m(1), &allowed(&head), t(10)).unwrap();
            queue.handled(m(1)).unwrap();
        }
        assert_eq!(queue.next_ready(t(10)), None);
    }
}

#[test]
fn deferral_requires_a_future_time_inside_the_existing_deadlines() {
    let mut item = delivery(EffectClass::E1, None, m(1));
    item.deadline = t(10);
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 1).unwrap();
    queue.enqueue(item, t(1)).unwrap();
    let before = queue.entry(m(1)).unwrap().clone();
    for (until, now, outcome) in [
        (t(5), t(0), Outcome::Malformed),
        (t(1), t(1), Outcome::Malformed),
        (t(10), t(1), Outcome::TimedOut),
        (t(11), t(10), Outcome::TimedOut),
    ] {
        assert_eq!(
            queue.defer(m(1), until, now).unwrap_err().outcome(),
            outcome
        );
        assert_eq!(queue.entry(m(1)), Some(&before));
    }

    let item = delivery(EffectClass::E1, None, m(2));
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    queue.begin(m(2), &allowed(&item), t(1)).unwrap();
    let RetryDecision::RetryAt(next) = queue
        .failed(
            m(2),
            Outcome::TargetUnavailable,
            t(2),
            &mut SeededRng::from_u64(9),
        )
        .unwrap()
    else {
        panic!("expected a scheduled retry");
    };
    let early = t(next.as_millis() - 1);
    assert!(early > t(2));
    let before = queue.entry(m(2)).unwrap().clone();
    assert_eq!(
        queue.defer(m(2), early, t(2)).unwrap_err().outcome(),
        Outcome::Malformed
    );
    assert_eq!(queue.entry(m(2)), Some(&before));
    queue.defer(m(2), next, t(2)).unwrap();
}

#[test]
fn message_and_request_dead_letters_recheck_every_domain_without_mutating_on_denial() {
    for request in [None, Some(r(1))] {
        let item = delivery(EffectClass::E3, request, m(1));
        let mut queue = DeliveryQueue::new(RetryPolicy::webhook(1, 3).unwrap(), 2).unwrap();
        queue.enqueue(item.clone(), t(1)).unwrap();
        queue.begin(m(1), &allowed(&item), t(1)).unwrap();
        assert_eq!(
            queue
                .failed(
                    m(1),
                    Outcome::TargetUnavailable,
                    t(2),
                    &mut SeededRng::from_u64(1)
                )
                .unwrap(),
            RetryDecision::DeadLetter
        );
        let entry = queue.entry(m(1)).unwrap().dead_letter().unwrap();
        assert_eq!(
            (
                entry.message,
                entry.request,
                entry.effect,
                entry.reason.clone(),
                entry.dead_lettered_at
            ),
            (m(1), request, item.effect, Outcome::TargetUnavailable, t(2))
        );
        let before = rtk_codec::to_vec(queue.entry(m(1)).unwrap()).unwrap();
        for (index, outcome) in [
            Outcome::PolicyDenied,
            Outcome::BudgetDenied,
            Outcome::BurnedBeforeDelivery,
            Outcome::DeclinedByRecipientPolicy,
            Outcome::OutcomeUnknown { reason: None },
        ]
        .into_iter()
        .enumerate()
        {
            let mut checks = allowed(&item);
            match index {
                0 => checks.authority = Err(outcome.clone()),
                1 => checks.budget = Err(outcome.clone()),
                2 => checks.burn = Err(outcome.clone()),
                3 => checks.consent = Err(outcome.clone()),
                _ => checks.effect = Err(outcome.clone()),
            }
            assert_eq!(
                queue
                    .redrive(m(1), RedriveMode::Manual, &checks, t(3))
                    .unwrap_err()
                    .outcome(),
                outcome
            );
            assert_eq!(
                rtk_codec::to_vec(queue.entry(m(1)).unwrap()).unwrap(),
                before
            );
        }
        assert_eq!(
            queue
                .redrive(m(1), RedriveMode::Automatic, &allowed(&item), t(3))
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        let mut changed = allowed(&item);
        changed.effect = Ok(contract(EffectClass::E2, E3Stance::AtMostOnce));
        assert_eq!(
            queue
                .redrive(m(1), RedriveMode::Manual, &changed, t(3))
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        queue
            .redrive(m(1), RedriveMode::Manual, &allowed(&item), t(3))
            .unwrap();
        assert_eq!(queue.next_ready(t(3)), Some(m(1)));
        let mut burned = allowed(&item);
        burned.burn = Err(Outcome::BurnedBeforeDelivery);
        assert_eq!(
            queue.begin(m(1), &burned, t(3)).unwrap_err().outcome(),
            Outcome::BurnedBeforeDelivery
        );
        queue.begin(m(1), &allowed(&item), t(3)).unwrap();
        queue.handled(m(1)).unwrap();
        assert_eq!(queue.entry(m(1)).unwrap().state(), DeliveryState::Handled);
    }
}

#[test]
fn quarantine_requires_explicit_dead_lettering_before_checked_redrive() {
    let item = delivery(EffectClass::E1, None, m(1));
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(2, 1).unwrap(), 2).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    queue.begin(m(1), &allowed(&item), t(1)).unwrap();
    queue
        .failed(m(1), Outcome::Malformed, t(2), &mut SeededRng::from_u64(1))
        .unwrap();
    assert_eq!(
        queue
            .redrive(m(1), RedriveMode::Manual, &allowed(&item), t(3))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    queue.dead_letter(m(1), Outcome::Malformed, t(3)).unwrap();
    assert!(queue.entry(m(1)).unwrap().quarantine().is_some());
    queue
        .redrive(m(1), RedriveMode::Automatic, &allowed(&item), t(4))
        .unwrap();
    queue.begin(m(1), &allowed(&item), t(4)).unwrap();
    queue.handled(m(1)).unwrap();
}

#[test]
fn request_deadline_and_retry_horizon_stop_waiting_without_reporting_a_burn() {
    let mut item = delivery(EffectClass::E1, Some(r(1)), m(1));
    item.deadline = t(10);
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(10, 10).unwrap(), 2).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    assert_eq!(queue.next_ready(t(10)), None);
    assert_eq!(
        queue.entry(m(1)).unwrap().outcome().unwrap().to_string(),
        "timed-out (state unknown)"
    );
    assert_eq!(
        queue
            .redrive(m(1), RedriveMode::Manual, &allowed(&item), t(10))
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    let mut second = delivery(EffectClass::E1, None, m(2));
    second.deadline = t(u64::MAX);
    queue.enqueue(second, t(1)).unwrap();
    assert_eq!(
        queue.next_ready(t(1).saturating_add(defaults::RETRY_HORIZON)),
        None
    );
    assert_eq!(
        queue.entry(m(2)).unwrap().state(),
        DeliveryState::DeadLettered
    );
}

#[test]
fn handling_queue_is_bounded_and_replay_preserves_retry_and_holding_records() {
    fn replay() -> Vec<u8> {
        let item = delivery(EffectClass::E1, None, m(1));
        let mut queue = DeliveryQueue::new(RetryPolicy::webhook(4, 2).unwrap(), 1).unwrap();
        queue.enqueue(item.clone(), t(1)).unwrap();
        assert_eq!(
            queue.enqueue(item.clone(), t(1)).unwrap_err().outcome(),
            Outcome::CasConflict
        );
        assert_eq!(
            queue
                .enqueue(delivery(EffectClass::E1, None, m(2)), t(1))
                .unwrap_err()
                .outcome(),
            Outcome::Overloaded
        );
        let mut rng = SeededRng::from_u64(27);
        queue.begin(m(1), &allowed(&item), t(1)).unwrap();
        let RetryDecision::RetryAt(due) = queue
            .failed(m(1), Outcome::Malformed, t(2), &mut rng)
            .unwrap()
        else {
            panic!("retry");
        };
        let mut trace = rtk_codec::to_vec(queue.entry(m(1)).unwrap()).unwrap();
        let stored: DeliveryEntry = rtk_codec::from_slice(&trace).unwrap();
        let mut queue =
            DeliveryQueue::from_stored(RetryPolicy::webhook(4, 2).unwrap(), 1, [stored]).unwrap();
        queue.begin(m(1), &allowed(&item), due).unwrap();
        queue
            .failed(m(1), Outcome::Malformed, due, &mut rng)
            .unwrap();
        trace.extend(rtk_codec::to_vec(queue.entry(m(1)).unwrap()).unwrap());
        trace
    }
    assert_eq!(replay(), replay());
}

#[test]
fn recorded_burns_never_redrive_and_request_outcomes_remain_typed() {
    for reason in [
        Outcome::BurnedBeforeDelivery,
        Outcome::ExpiredUndelivered,
        Outcome::OutcomeUnknown { reason: None },
    ] {
        let item = delivery(EffectClass::E3, Some(r(1)), m(1));
        let mut queue = DeliveryQueue::new(RetryPolicy::webhook(10, 10).unwrap(), 2).unwrap();
        queue.enqueue(item.clone(), t(1)).unwrap();
        queue.begin(m(1), &allowed(&item), t(1)).unwrap();
        assert_eq!(
            queue
                .failed(
                    m(1),
                    reason.clone(),
                    item.deadline,
                    &mut SeededRng::from_u64(1)
                )
                .unwrap(),
            RetryDecision::DeadLetter
        );
        assert_eq!(queue.entry(m(1)).unwrap().outcome(), Some(&reason));
        assert_eq!(queue.next_ready(item.deadline), None);
        let mut request =
            RequestLifecycle::submit(r(1), Generation(1), t(1), item.deadline).unwrap();
        let letter = queue.entry(m(1)).unwrap().dead_letter().unwrap();
        request.record_outcome(letter.reason.clone()).unwrap();
        request
            .apply(
                LifecycleEvent::OperationalClose {
                    at: item.deadline,
                    reason: CloseReason::DeadLettered,
                },
                Ok(()),
            )
            .unwrap();
        assert_eq!(request.outcome_at(item.deadline), Some(reason.clone()));
        assert_eq!(request.state(), RequestState::OperationallyClosed);
        if !matches!(reason, Outcome::OutcomeUnknown { .. }) {
            assert_eq!(
                queue
                    .redrive(m(1), RedriveMode::Manual, &allowed(&item), item.deadline)
                    .unwrap_err()
                    .outcome(),
                reason
            );
        }
    }
}

#[test]
fn a_hung_handler_reports_its_deadline_without_permitting_a_second_attempt() {
    let mut item = delivery(EffectClass::E3, Some(r(1)), m(1));
    item.deadline = t(10);
    let policy = RetryPolicy::webhook(10, 10).unwrap();
    let mut queue = DeliveryQueue::new(policy, 2).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    queue.begin(m(1), &allowed(&item), t(2)).unwrap();
    let mut queue =
        DeliveryQueue::from_stored(policy, 2, [queue.entry(m(1)).unwrap().clone()]).unwrap();
    assert_eq!(queue.next_ready(t(10)), None);
    assert_eq!(
        queue.entry(m(1)).unwrap().outcome(),
        Some(&Outcome::TimedOut)
    );
    assert_eq!(queue.entry(m(1)).unwrap().state(), DeliveryState::Handling);
    assert_eq!(
        queue
            .begin(m(1), &allowed(&item), t(10))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        queue
            .redrive(m(1), RedriveMode::Manual, &allowed(&item), t(10))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    queue
        .failed(
            m(1),
            Outcome::OutcomeUnknown { reason: None },
            t(11),
            &mut SeededRng::from_u64(1),
        )
        .unwrap();
    assert_eq!(
        queue.entry(m(1)).unwrap().outcome(),
        Some(&Outcome::OutcomeUnknown { reason: None })
    );
}

#[test]
fn redrive_restarts_retries_but_keeps_the_first_seven_day_window() {
    let policy = RetryPolicy::webhook(1, u32::MAX).unwrap();
    let mut item = delivery(EffectClass::E1, None, m(1));
    item.deadline = t(u64::MAX);
    let mut queue = DeliveryQueue::new(policy, 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    queue.begin(m(1), &allowed(&item), t(1)).unwrap();
    let first_dlq = t(2);
    let mut rng = SeededRng::from_u64(1);
    assert_eq!(
        queue
            .failed(m(1), Outcome::TargetUnavailable, first_dlq, &mut rng)
            .unwrap(),
        RetryDecision::DeadLetter
    );
    let day6 = first_dlq.saturating_add(DurationMs::from_days(6));
    queue
        .redrive(m(1), RedriveMode::Manual, &allowed(&item), day6)
        .unwrap();
    queue.begin(m(1), &allowed(&item), day6).unwrap();
    assert_eq!(
        queue
            .failed(m(1), Outcome::TargetUnavailable, day6, &mut rng)
            .unwrap(),
        RetryDecision::DeadLetter
    );
    assert_eq!(
        queue
            .entry(m(1))
            .unwrap()
            .dead_letter()
            .unwrap()
            .dead_lettered_at,
        first_dlq
    );
    assert_eq!(queue.entry(m(1)).unwrap().failed_attempts(), 2);
    let before = queue.entry(m(1)).unwrap().clone();
    for days in [7, 8] {
        let now = first_dlq.saturating_add(DurationMs::from_days(days));
        assert_eq!(
            queue
                .redrive(m(1), RedriveMode::Manual, &allowed(&item), now)
                .unwrap_err()
                .outcome(),
            Outcome::TimedOut
        );
        assert_eq!(queue.entry(m(1)), Some(&before));
    }
    // The DLQ window, not the restarted retry horizon, ends this pending redrive.
    let end = first_dlq.saturating_add(defaults::REDRIVE_WINDOW);
    queue
        .redrive(
            m(1),
            RedriveMode::Manual,
            &allowed(&item),
            t(end.as_millis() - 1),
        )
        .unwrap();
    assert_eq!(
        queue
            .begin(m(1), &allowed(&item), end)
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    assert_eq!(queue.next_ready(end), None);
    assert_eq!(
        queue.entry(m(1)).unwrap().outcome(),
        Some(&Outcome::TimedOut)
    );
}

#[test]
fn a_horizon_expired_row_can_be_redriven_with_a_new_retry_horizon() {
    let policy = RetryPolicy::webhook(5, 2).unwrap();
    let mut item = delivery(EffectClass::E1, None, m(1));
    item.deadline = t(u64::MAX);
    let mut queue = DeliveryQueue::new(policy, 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    let end = t(1).saturating_add(policy.horizon);
    assert_eq!(
        queue
            .begin(m(1), &allowed(&item), end)
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    assert_eq!(queue.next_ready(end), None);
    queue
        .redrive(m(1), RedriveMode::Manual, &allowed(&item), end)
        .unwrap();
    queue.begin(m(1), &allowed(&item), end).unwrap();
    queue.handled(m(1)).unwrap();
}

#[test]
fn expired_admission_and_begin_return_timeout_without_mutating() {
    for now in [t(10), t(11)] {
        let mut item = delivery(EffectClass::E1, None, m(1));
        item.deadline = t(10);
        let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 1).unwrap();
        assert_eq!(
            queue.enqueue(item.clone(), now).unwrap_err().outcome(),
            Outcome::TimedOut
        );
        assert!(queue.entry(m(1)).is_none());
        queue.enqueue(item.clone(), t(1)).unwrap();
        let before = queue.entry(m(1)).unwrap().clone();
        assert_eq!(
            queue
                .begin(m(1), &allowed(&item), now)
                .unwrap_err()
                .outcome(),
            Outcome::TimedOut
        );
        assert_eq!(queue.entry(m(1)), Some(&before));
    }
}

#[test]
fn failure_before_the_handling_start_is_refused_without_mutating() {
    let item = delivery(EffectClass::E1, None, m(1));
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    queue.begin(m(1), &allowed(&item), t(10)).unwrap();
    let before = queue.entry(m(1)).unwrap().clone();
    assert_eq!(
        queue
            .failed(
                m(1),
                Outcome::TargetUnavailable,
                t(9),
                &mut SeededRng::from_u64(1)
            )
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(queue.entry(m(1)), Some(&before));
}

#[test]
fn only_held_or_finished_rows_can_retire_and_only_waiting_or_quarantined_rows_can_dead_letter() {
    for state in [
        DeliveryState::Scheduled,
        DeliveryState::Handling,
        DeliveryState::RetryPending,
        DeliveryState::Handled,
        DeliveryState::Quarantined,
        DeliveryState::DeadLettered,
    ] {
        let item = delivery(EffectClass::E1, None, m(1));
        let poison = if state == DeliveryState::Quarantined {
            1
        } else {
            5
        };
        let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, poison).unwrap(), 1).unwrap();
        queue.enqueue(item.clone(), t(1)).unwrap();
        if state == DeliveryState::DeadLettered {
            queue
                .dead_letter(m(1), Outcome::PolicyDenied, t(1))
                .unwrap();
        } else if state != DeliveryState::Scheduled {
            queue.begin(m(1), &allowed(&item), t(1)).unwrap();
            if state == DeliveryState::Handled {
                queue.handled(m(1)).unwrap();
            } else if matches!(
                state,
                DeliveryState::RetryPending | DeliveryState::Quarantined
            ) {
                queue
                    .failed(
                        m(1),
                        Outcome::TargetUnavailable,
                        t(2),
                        &mut SeededRng::from_u64(1),
                    )
                    .unwrap();
            }
        }
        assert_eq!(queue.entry(m(1)).unwrap().state(), state);
        let before = queue.entry(m(1)).unwrap().clone();
        if matches!(
            state,
            DeliveryState::Handling | DeliveryState::Handled | DeliveryState::DeadLettered
        ) {
            assert_eq!(
                queue
                    .dead_letter(m(1), Outcome::PolicyDenied, t(3))
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyDenied
            );
            assert_eq!(queue.entry(m(1)), Some(&before));
        }
        if matches!(
            state,
            DeliveryState::Scheduled | DeliveryState::Handling | DeliveryState::RetryPending
        ) {
            assert_eq!(
                queue.retire(m(1)).unwrap_err().outcome(),
                Outcome::PolicyDenied
            );
            assert_eq!(queue.entry(m(1)), Some(&before));
        } else {
            assert_eq!(queue.retire(m(1)).unwrap(), before);
            assert!(queue.entry(m(1)).is_none());
            assert_eq!(queue.retire(m(1)).unwrap_err().outcome(), Outcome::NotFound);
            queue
                .enqueue(delivery(EffectClass::E1, None, m(2)), t(3))
                .unwrap();
        }
    }
}

#[test]
fn stored_rows_cannot_duplicate_a_message_or_exceed_capacity() {
    let policy = RetryPolicy::webhook(5, 2).unwrap();
    let mut queue = DeliveryQueue::new(policy, 2).unwrap();
    queue
        .enqueue(delivery(EffectClass::E1, None, m(1)), t(1))
        .unwrap();
    queue
        .enqueue(delivery(EffectClass::E1, None, m(2)), t(1))
        .unwrap();
    let first = queue.entry(m(1)).unwrap().clone();
    let second = queue.entry(m(2)).unwrap().clone();
    assert_eq!(
        DeliveryQueue::from_stored(policy, 2, [first.clone(), first.clone()])
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(
        DeliveryQueue::from_stored(policy, 1, [first, second])
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
}

#[test]
fn redrive_preserves_the_poison_failure_count() {
    let item = delivery(EffectClass::E1, None, m(1));
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 1).unwrap(), 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    let mut rng = SeededRng::from_u64(1);
    for (now, failures) in [(t(2), 1), (t(3), 2)] {
        queue.begin(m(1), &allowed(&item), now).unwrap();
        assert_eq!(
            queue
                .failed(m(1), Outcome::Malformed, now, &mut rng)
                .unwrap(),
            RetryDecision::Quarantine
        );
        assert_eq!(
            queue
                .entry(m(1))
                .unwrap()
                .quarantine()
                .unwrap()
                .failed_attempts,
            failures
        );
        queue.dead_letter(m(1), Outcome::Malformed, now).unwrap();
        queue
            .redrive(m(1), RedriveMode::Manual, &allowed(&item), now)
            .unwrap();
    }
}

#[test]
fn unknown_effect_redrive_requires_the_drivers_current_recovery_decision() {
    let item = delivery(EffectClass::E3, Some(r(1)), m(1));
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 2).unwrap(), 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    queue.begin(m(1), &allowed(&item), t(1)).unwrap();
    let unknown = Outcome::OutcomeUnknown { reason: None };
    queue
        .failed(m(1), unknown.clone(), t(2), &mut SeededRng::from_u64(1))
        .unwrap();
    let before = queue.entry(m(1)).unwrap().clone();
    let mut unresolved = allowed(&item);
    unresolved.effect = Err(unknown.clone());
    assert_eq!(
        queue
            .redrive(m(1), RedriveMode::Manual, &unresolved, t(3))
            .unwrap_err()
            .outcome(),
        unknown
    );
    assert_eq!(queue.entry(m(1)), Some(&before));
    // The driver supplies Ok only after the separate effect machine authorizes recovery.
    queue
        .redrive(m(1), RedriveMode::Manual, &allowed(&item), t(3))
        .unwrap();
    assert_eq!(
        queue.begin(m(1), &unresolved, t(3)).unwrap_err().outcome(),
        unknown
    );
    queue.begin(m(1), &allowed(&item), t(3)).unwrap();
}

#[test]
fn quarantined_message_redrive_expires_seven_days_after_quarantine() {
    for days in [6, 7, 400] {
        let mut item = delivery(EffectClass::E1, None, m(1));
        item.deadline = t(u64::MAX);
        let policy = RetryPolicy::webhook(5, 1).unwrap();
        let mut queue = DeliveryQueue::new(policy, 1).unwrap();
        queue.enqueue(item.clone(), t(1)).unwrap();
        queue.begin(m(1), &allowed(&item), t(1)).unwrap();
        let quarantined_at = t(10);
        queue
            .failed(
                m(1),
                Outcome::Malformed,
                quarantined_at,
                &mut SeededRng::from_u64(1),
            )
            .unwrap();
        let mut queue =
            DeliveryQueue::from_stored(policy, 1, [queue.entry(m(1)).unwrap().clone()]).unwrap();
        let before = queue.entry(m(1)).unwrap().clone();
        assert_eq!(
            queue
                .dead_letter(m(1), Outcome::Malformed, t(9))
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
        assert_eq!(queue.entry(m(1)), Some(&before));
        let transferred_at = quarantined_at.saturating_add(DurationMs::from_days(days));
        assert_eq!(queue.next_ready(transferred_at), None);
        queue
            .dead_letter(m(1), Outcome::Malformed, transferred_at)
            .unwrap();
        assert_eq!(
            queue
                .entry(m(1))
                .unwrap()
                .dead_letter()
                .unwrap()
                .dead_lettered_at,
            quarantined_at
        );
        let result = queue.redrive(m(1), RedriveMode::Manual, &allowed(&item), transferred_at);
        if days < 7 {
            result.unwrap();
            queue.begin(m(1), &allowed(&item), transferred_at).unwrap();
        } else {
            assert_eq!(result.unwrap_err().outcome(), Outcome::TimedOut);
        }
    }
}

#[test]
fn a_requarantine_after_redrive_keeps_the_first_dlq_time() {
    let mut item = delivery(EffectClass::E1, None, m(1));
    item.deadline = t(u64::MAX);
    let mut queue = DeliveryQueue::new(RetryPolicy::webhook(5, 1).unwrap(), 1).unwrap();
    queue.enqueue(item.clone(), t(1)).unwrap();
    let first = t(2);
    queue
        .dead_letter(m(1), Outcome::TargetUnavailable, first)
        .unwrap();
    queue
        .redrive(m(1), RedriveMode::Manual, &allowed(&item), t(3))
        .unwrap();
    queue.begin(m(1), &allowed(&item), t(3)).unwrap();
    assert_eq!(
        queue
            .failed(
                m(1),
                Outcome::TargetUnavailable,
                t(4),
                &mut SeededRng::from_u64(1)
            )
            .unwrap(),
        RetryDecision::Quarantine
    );
    queue
        .dead_letter(m(1), Outcome::TargetUnavailable, t(5))
        .unwrap();
    let held = queue.entry(m(1)).unwrap().clone();
    assert_eq!(held.dead_letter().unwrap().dead_lettered_at, first);
    let end = first.saturating_add(DurationMs::from_days(7));
    assert_eq!(
        queue
            .redrive(m(1), RedriveMode::Manual, &allowed(&item), end)
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    assert_eq!(queue.entry(m(1)), Some(&held));
}
