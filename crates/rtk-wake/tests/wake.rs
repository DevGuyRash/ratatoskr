use rtk_types::{
    DurationMs, HasOutcome, HeaderDigest, Outcome, PrincipalId, Seq, Timestamp, WakeLevel,
    WakeReason,
};
use rtk_wake::*;
use std::collections::BTreeSet;
static NO_CYCLES: WakeCycleDetector = WakeCycleDetector::new(
    DurationMs::from_secs(120),
    4096,
    rtk_types::defaults::MAX_AUTO_REPLY_DEPTH,
);

fn principal(n: u128) -> PrincipalId {
    PrincipalId::from_bytes(n.to_le_bytes())
}
fn digest(n: u8) -> HeaderDigest {
    HeaderDigest::from_bytes([n; 32])
}
fn time(n: u64) -> Timestamp {
    Timestamp::from_millis(n)
}
fn budget(n: u32) -> WakeBudget {
    WakeBudget::new(n, DurationMs::from_secs(60))
}
fn rights(level: WakeLevel) -> WakeRights {
    WakeRights {
        ceiling: level.min(WakeLevel::Urgent),
        interrupt: level == WakeLevel::Interrupt,
        multicast: false,
        targets: WakeTargetScope::Any,
        sender_limit: None,
        sender_duration: None,
        borrowed: Default::default(),
        valid_from: None,
        valid_until: None,
    }
}
fn grant_input<'a>(
    request: &'a WakeRequest,
    rights: &'a WakeRights,
    budgets: &'a mut WakeBudgetLedger,
    coalescer: &'a mut WakeCoalescer,
) -> WakeGrantInput<'a> {
    WakeGrantInput {
        now: time(1),
        sender: principal(1),
        recipient: principal(2),
        request,
        rights,
        consent_ceiling: WakeLevel::Interrupt,
        quiet_hours_ceiling: WakeLevel::Interrupt,
        budgets,
        coalescer,
        group: None,
        role: None,
        message_seq: Some(Seq(1)),
        cycles: &NO_CYCLES,
    }
}
fn dispatch_input<'a>(request: &'a WakeRequest, rights: &'a WakeRights) -> DispatchInput<'a> {
    DispatchInput {
        message_id: digest(1),
        request,
        target: principal(2),
        sender: principal(1),
        cycles: &NO_CYCLES,
        broker_grant: Some(WakeLevel::Interrupt),
        consent_ceiling: WakeLevel::Interrupt,
        local_policy_ceiling: WakeLevel::Interrupt,
        role_proof: rights,
        message_seq: Some(Seq(1)),
        validation: MessageValidation {
            signature_valid: true,
            sender_admitted: true,
            header_honest: true,
        },
        gate: DispatchGate::Ready,
        flags: NotificationFlags {
            mentioned: true,
            replied_to: true,
        },
        now: time(1),
        interrupt_deadline: time(100),
        expires_at: time(60_000),
    }
}

#[test]
fn requests_enforce_shape_audience_and_explicit_fanout() {
    assert_eq!(
        WakeRequest::new(WakeLevel::None, [principal(2)]),
        Err(WakeError::InvalidHeader)
    );
    assert_eq!(
        WakeRequest::new(WakeLevel::Normal, []),
        Err(WakeError::InvalidHeader)
    );
    let request = WakeRequest::new(WakeLevel::Normal, [principal(2)]).unwrap();
    assert_eq!(request.wake_requested(), WakeLevel::Normal);
    assert_eq!(request.wake_targets(), &BTreeSet::from([principal(2)]));
    assert_eq!(
        request.validate_audience(&BTreeSet::new()),
        Err(WakeError::InvalidHeader)
    );
    assert_eq!(
        request.validate_audience(&BTreeSet::from([principal(2)])),
        Ok(())
    );
    let oversized = WakeRequest::new(
        WakeLevel::Normal,
        (0..=MAX_WAKE_TARGETS as u128).map(principal),
    )
    .unwrap_err();
    assert_eq!(oversized, WakeError::Overloaded);
    assert_eq!(oversized.outcome().to_string(), "overloaded");
}

#[test]
fn none_and_non_target_messages_deliver_flags_and_deduplicate() {
    let rights = rights(WakeLevel::Interrupt);
    for request in [
        WakeRequest::none(),
        WakeRequest::new(WakeLevel::Urgent, [principal(3)]).unwrap(),
    ] {
        let mut endpoint = EndpointWakeState::new(budget(1), 1024);
        let input = dispatch_input(&request, &rights);
        let flags = input.flags;
        assert_eq!(
            dispatch_wake(&mut endpoint, input),
            Ok(DispatchDecision::InboxOnly { flags })
        );
        assert_eq!(
            dispatch_wake(&mut endpoint, dispatch_input(&request, &rights)),
            Ok(DispatchDecision::Duplicate)
        );
        assert_eq!(
            notification_level(WakeLevel::None, flags),
            NotificationLevel::Flag
        );
        let mut unflagged = dispatch_input(&request, &rights);
        unflagged.message_id = digest(2);
        unflagged.flags = NotificationFlags::default();
        let DispatchDecision::InboxOnly { flags } =
            dispatch_wake(&mut endpoint, unflagged).unwrap()
        else {
            panic!("an unflagged no-wake delivery must only enter the inbox")
        };
        assert_eq!(
            notification_level(WakeLevel::None, flags),
            NotificationLevel::Delivered
        );
    }
}

#[test]
fn validation_precedes_dedup_and_burn_discards_flags_while_hold_keeps_them() {
    let request = WakeRequest::none();
    let rights = WakeRights::none();
    let mut endpoint = EndpointWakeState::new(budget(1), 1024);
    let mut input = dispatch_input(&request, &rights);
    input.validation.header_honest = false;
    assert_eq!(
        dispatch_wake(&mut endpoint, input).unwrap_err().outcome(),
        Outcome::HeaderMismatch
    );
    let mut input = dispatch_input(&request, &rights);
    input.validation.signature_valid = false;
    assert_eq!(
        dispatch_wake(&mut endpoint, input).unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    let mut input = dispatch_input(&request, &rights);
    input.validation.sender_admitted = false;
    assert_eq!(
        dispatch_wake(&mut endpoint, input).unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    let mut input = dispatch_input(&request, &rights);
    input.gate = DispatchGate::Burned;
    assert_eq!(
        dispatch_wake(&mut endpoint, input),
        Ok(DispatchDecision::Discarded {
            outcome: Outcome::BurnedBeforeDelivery,
        })
    );
    let mut input = dispatch_input(&request, &rights);
    input.message_id = digest(2);
    input.gate = DispatchGate::Held;
    let flags = input.flags;
    assert_eq!(
        dispatch_wake(&mut endpoint, input),
        Ok(DispatchDecision::Held { flags })
    );
}

#[test]
fn broker_no_right_and_recipient_policy_receipts_reach_inbox_without_a_run() {
    let request = WakeRequest::new(WakeLevel::Urgent, [principal(2)]).unwrap();
    for (role_level, consent, quiet, expected) in [
        (
            WakeLevel::None,
            WakeLevel::Urgent,
            WakeLevel::Urgent,
            "delivered, wake-denied: no-right",
        ),
        (
            WakeLevel::Urgent,
            WakeLevel::None,
            WakeLevel::Urgent,
            "delivered, wake-denied: recipient-policy",
        ),
        (
            WakeLevel::Urgent,
            WakeLevel::Urgent,
            WakeLevel::None,
            "delivered, wake-denied: recipient-policy",
        ),
    ] {
        let role = rights(role_level);
        let mut budgets = WakeBudgetLedger::new(budget(1), budget(1));
        let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
        let mut input = grant_input(&request, &role, &mut budgets, &mut coalescer);
        input.consent_ceiling = consent;
        input.quiet_hours_ceiling = quiet;
        let grant = grant_wake(input).unwrap();
        assert_eq!(grant.receipt_reason().as_deref(), Some(expected));
        let mut endpoint = EndpointWakeState::new(budget(1), 1024);
        let mut input = dispatch_input(&request, &role);
        input.broker_grant = Some(grant.granted);
        let flags = input.flags;
        assert_eq!(
            dispatch_wake(&mut endpoint, input),
            Ok(DispatchDecision::InboxOnly { flags })
        );
    }
}

#[test]
fn consent_and_hostile_grants_cannot_raise_rights_or_start_unverified_dispatch() {
    let request = WakeRequest::new(WakeLevel::Interrupt, [principal(2)]).unwrap();
    for role_level in [WakeLevel::None, WakeLevel::Normal, WakeLevel::Urgent] {
        let role = rights(role_level);
        for granted in [None, Some(WakeLevel::Interrupt)] {
            let mut endpoint = EndpointWakeState::new(budget(1), 1024);
            let mut input = dispatch_input(&request, &role);
            input.broker_grant = granted;
            let flags = input.flags;
            let result = dispatch_wake(&mut endpoint, input).unwrap();
            if granted.is_none() || role_level == WakeLevel::None {
                assert_eq!(result, DispatchDecision::InboxOnly { flags });
            } else {
                assert_eq!(
                    result,
                    DispatchDecision::Wake {
                        level: role_level,
                        flags
                    }
                );
                let DispatchDecision::Wake { level, flags } = result else {
                    panic!("an authorized wake must carry its effective level")
                };
                assert_eq!(
                    notification_level(level, flags),
                    NotificationLevel::Wake(role_level)
                );
            }
        }
    }
}

#[test]
fn interrupt_has_separate_authority_and_carries_its_deadline() {
    let request = WakeRequest::new(WakeLevel::Interrupt, [principal(2)]).unwrap();
    let mut role = rights(WakeLevel::Normal);
    role.interrupt = true;
    for consent in [WakeLevel::Normal, WakeLevel::Interrupt] {
        let mut endpoint = EndpointWakeState::new(budget(1), 1024);
        let mut input = dispatch_input(&request, &role);
        input.consent_ceiling = consent;
        if consent == WakeLevel::Normal {
            input.interrupt_deadline = input.now;
        }
        let flags = input.flags;
        let expected = if consent == WakeLevel::Interrupt {
            DispatchDecision::Interrupt {
                deadline: time(100),
                flags,
            }
        } else {
            DispatchDecision::Wake {
                level: WakeLevel::Normal,
                flags,
            }
        };
        assert_eq!(dispatch_wake(&mut endpoint, input), Ok(expected));
    }
}

#[test]
fn expired_interrupt_deadlines_do_not_dispatch_or_consume_dedup_capacity() {
    let request = WakeRequest::new(WakeLevel::Interrupt, [principal(2)]).unwrap();
    let role = rights(WakeLevel::Interrupt);
    for deadline in [time(5), time(100)] {
        let mut endpoint = EndpointWakeState::new(budget(1), 1);
        let mut input = dispatch_input(&request, &role);
        input.now = time(100);
        input.interrupt_deadline = deadline;
        assert_eq!(
            dispatch_wake(&mut endpoint, input),
            Err(WakeError::InvalidHeader)
        );
        let mut retry = dispatch_input(&request, &role);
        retry.now = time(100);
        retry.interrupt_deadline = time(101);
        let flags = retry.flags;
        assert_eq!(
            dispatch_wake(&mut endpoint, retry),
            Ok(DispatchDecision::Interrupt {
                deadline: time(101),
                flags,
            })
        );
        let mut replay = dispatch_input(&request, &role);
        replay.now = time(102);
        replay.interrupt_deadline = time(101);
        assert_eq!(
            dispatch_wake(&mut endpoint, replay),
            Ok(DispatchDecision::Duplicate)
        );
    }
}

#[test]
fn stale_loose_role_is_rejected_after_tightening_at_broker_and_endpoint() {
    let request = WakeRequest::new(WakeLevel::Urgent, [principal(2)]).unwrap();
    let mut old = rights(WakeLevel::Urgent);
    old.valid_until = Some(Seq(56));
    let mut new = rights(WakeLevel::Normal);
    new.valid_from = Some(Seq(57));
    for (role, seq, level) in [
        (&old, 56, WakeLevel::Urgent),
        (&old, 57, WakeLevel::None),
        (&new, 57, WakeLevel::Normal),
        (&new, 56, WakeLevel::None),
    ] {
        let mut budgets = WakeBudgetLedger::new(budget(1), budget(1));
        let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
        let mut input = grant_input(&request, role, &mut budgets, &mut coalescer);
        input.message_seq = Some(Seq(seq));
        assert_eq!(grant_wake(input).unwrap().granted, level);
        assert_eq!(
            minimum_dispatch_level(
                WakeLevel::Urgent,
                Some(WakeLevel::Interrupt),
                WakeLevel::Interrupt,
                WakeLevel::Interrupt,
                role,
                principal(2),
                Some(Seq(seq))
            ),
            level
        );
    }
}

#[test]
fn every_sender_and_recipient_gets_a_budget_and_zero_windows_deny() {
    let mut ledger = WakeBudgetLedger::new(budget(1), budget(1));
    assert!(ledger.try_consume(time(0), principal(1), principal(2), None, None));
    assert!(!ledger.try_consume(time(1), principal(1), principal(3), None, None));
    assert!(!ledger.try_consume(time(1), principal(3), principal(2), None, None));
    assert!(ledger.try_consume(time(60_000), principal(1), principal(2), None, None));
    assert!(!WakeBudgetLedger::default().try_consume(
        time(1),
        principal(1),
        principal(2),
        None,
        None
    ));
    let mut zero = WakeBudget::new(1, DurationMs::ZERO);
    for now in 0..100 {
        assert!(!zero.try_take(time(now), 1));
    }
}

#[test]
fn coalescing_preserves_priority_and_budget_exhaustion_does_not_destroy_cover() {
    let role = rights(WakeLevel::Interrupt);
    let mut budgets = WakeBudgetLedger::new(budget(1), budget(2));
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
    let normal = WakeRequest::new(WakeLevel::Normal, [principal(2)]).unwrap();
    let interrupt = WakeRequest::new(WakeLevel::Interrupt, [principal(2)]).unwrap();
    let first = grant_wake(grant_input(&normal, &role, &mut budgets, &mut coalescer)).unwrap();
    assert_eq!(first.granted, WakeLevel::Normal);
    let second = grant_wake(grant_input(&normal, &role, &mut budgets, &mut coalescer)).unwrap();
    assert!(second.coalesced);
    assert_eq!(
        second.granted,
        WakeLevel::None,
        "coalescing must not cause another endpoint run"
    );
    assert_eq!(second.coalesced_level, Some(WakeLevel::Normal));
    assert_eq!(
        second.outcome(),
        Some(Outcome::WakeDowngraded {
            reason: Some(WakeReason::RateLimit)
        })
    );
    let denied = grant_wake(grant_input(&interrupt, &role, &mut budgets, &mut coalescer)).unwrap();
    assert_eq!(denied.granted, WakeLevel::None);
    assert!(!denied.coalesced);
    let still_covered =
        grant_wake(grant_input(&normal, &role, &mut budgets, &mut coalescer)).unwrap();
    assert!(still_covered.coalesced);
    let mut input = grant_input(&interrupt, &role, &mut budgets, &mut coalescer);
    input.sender = principal(3);
    assert_eq!(grant_wake(input).unwrap().granted, WakeLevel::Interrupt);
    // A second interrupt must pass its own budget even in the same window.
    let repeated =
        grant_wake(grant_input(&interrupt, &role, &mut budgets, &mut coalescer)).unwrap();
    assert!(!repeated.coalesced);
    assert_eq!(repeated.granted, WakeLevel::None);
    let mut input = grant_input(&normal, &role, &mut budgets, &mut coalescer);
    input.now = time(1_001);
    assert_eq!(
        grant_wake(input).unwrap().receipt_reason().as_deref(),
        Some("delivered, wake-downgraded: rate-limit")
    );
}

#[test]
fn anycast_requires_a_claimant_and_multicast_is_bounded() {
    let members = [principal(2), principal(3)];
    let mut role = rights(WakeLevel::Normal);
    for claimant in [None, Some(principal(9))] {
        assert_eq!(
            resolve_role_wake(&members, claimant, false, &role, 2),
            Err(WakeError::NoWillingExecutor)
        );
    }
    assert_eq!(
        resolve_role_wake(&members, Some(principal(3)), false, &role, 2),
        Ok(vec![principal(3)])
    );
    assert_eq!(
        resolve_role_wake(&members, None, true, &role, 2),
        Err(WakeError::MulticastRightRequired)
    );
    role.multicast = true;
    assert_eq!(
        resolve_role_wake(&members, None, true, &role, 1),
        Err(WakeError::Overloaded)
    );
    assert_eq!(
        resolve_role_wake(&members, None, true, &role, 2),
        Ok(members.to_vec())
    );
}

#[test]
fn role_fanout_respects_the_decode_ceiling_before_building_a_request() {
    let mut role = rights(WakeLevel::Normal);
    role.multicast = true;
    let mut members: Vec<_> = (0..=MAX_WAKE_TARGETS as u128).map(principal).collect();
    let error = resolve_role_wake(&members, None, true, &role, MAX_WAKE_TARGETS + 1).unwrap_err();
    assert_eq!(error.outcome().to_string(), "overloaded");

    members.pop();
    let targets = resolve_role_wake(&members, None, true, &role, MAX_WAKE_TARGETS).unwrap();
    let request = WakeRequest::new(WakeLevel::Normal, targets).unwrap();
    assert_eq!(request.wake_targets().len(), MAX_WAKE_TARGETS);
    let mut budgets = WakeBudgetLedger::new(budget(1), budget(1));
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
    assert_eq!(
        grant_wake(grant_input(&request, &role, &mut budgets, &mut coalescer))
            .unwrap()
            .granted,
        WakeLevel::Normal
    );
}

#[test]
fn pings_fetch_without_activating_and_slots_are_released() {
    let mut pings = PingLimiter::new(budget(1));
    assert_eq!(pings.admit(time(1)), PingDecision::Fetch);
    assert_eq!(pings.admit(time(2)), PingDecision::RateLimited);
    let mut slots = ActivationLimiter::new(1);
    assert_eq!(slots.try_start(), Ok(()));
    assert_eq!(
        slots.try_start().unwrap_err().outcome(),
        Outcome::Overloaded
    );
    slots.finish();
    assert_eq!(slots.try_start(), Ok(()));
}

#[test]
fn loop_quarantine_is_enforced_by_broker_and_endpoint_without_holding_other_members() {
    let mut cycles = WakeCycleDetector::default();
    for _ in 0..rtk_types::defaults::MAX_AUTO_REPLY_DEPTH {
        cycles
            .record_edge(time(1), principal(1), principal(2))
            .unwrap();
        cycles
            .record_edge(time(1), principal(2), principal(1))
            .unwrap();
    }
    let role = rights(WakeLevel::Urgent);
    let mut budgets = WakeBudgetLedger::new(budget(10), budget(10));
    let mut coalescer = WakeCoalescer::new(DurationMs::ZERO);
    for (sender, target, quarantined) in [(1, 2, true), (2, 3, true), (3, 4, false)] {
        let request = WakeRequest::new(WakeLevel::Urgent, [principal(target)]).unwrap();
        let mut input = grant_input(&request, &role, &mut budgets, &mut coalescer);
        input.cycles = &cycles;
        input.sender = principal(sender);
        input.recipient = principal(target);
        assert_eq!(
            grant_wake(input).unwrap().granted,
            if quarantined {
                WakeLevel::None
            } else {
                WakeLevel::Urgent
            }
        );
        let mut endpoint = EndpointWakeState::new(budget(1), 1024);
        let mut input = dispatch_input(&request, &role);
        input.cycles = &cycles;
        input.sender = principal(sender);
        input.target = principal(target);
        let result = dispatch_wake(&mut endpoint, input).unwrap();
        assert_eq!(matches!(result, DispatchDecision::Held { .. }), quarantined);
        assert_eq!(
            matches!(result, DispatchDecision::Wake { .. }),
            !quarantined
        );
    }
}

#[test]
fn a_burn_deletes_flags_and_frees_nonexpiring_dedup_capacity() {
    let request = WakeRequest::none();
    let role = WakeRights::none();
    let mut endpoint = EndpointWakeState::new(budget(1), 1);
    let mut first = dispatch_input(&request, &role);
    first.expires_at = time(u64::MAX);
    assert!(matches!(
        dispatch_wake(&mut endpoint, first),
        Ok(DispatchDecision::InboxOnly { .. })
    ));
    let mut second = dispatch_input(&request, &role);
    second.message_id = digest(2);
    assert_eq!(
        dispatch_wake(&mut endpoint, second),
        Err(WakeError::Overloaded)
    );
    let mut replay = dispatch_input(&request, &role);
    replay.now = time(60_001);
    replay.expires_at = time(u64::MAX);
    assert_eq!(
        dispatch_wake(&mut endpoint, replay),
        Ok(DispatchDecision::Duplicate)
    );
    let mut input = dispatch_input(&request, &role);
    input.now = time(60_001);
    input.expires_at = time(u64::MAX);
    input.gate = DispatchGate::Burned;
    assert_eq!(
        dispatch_wake(&mut endpoint, input),
        Ok(DispatchDecision::Discarded {
            outcome: Outcome::BurnedBeforeDelivery,
        })
    );
    let mut second = dispatch_input(&request, &role);
    second.message_id = digest(2);
    second.now = time(60_001);
    second.expires_at = time(u64::MAX);
    assert!(matches!(
        dispatch_wake(&mut endpoint, second),
        Ok(DispatchDecision::InboxOnly { .. })
    ));
    let mut burned_replay = dispatch_input(&request, &role);
    burned_replay.now = time(60_002);
    burned_replay.expires_at = time(u64::MAX);
    burned_replay.gate = DispatchGate::Burned;
    assert_eq!(
        dispatch_wake(&mut endpoint, burned_replay),
        Ok(DispatchDecision::Discarded {
            outcome: Outcome::BurnedBeforeDelivery,
        })
    );
}

#[test]
fn held_messages_can_be_dispatched_after_the_gate_opens() {
    let request = WakeRequest::new(WakeLevel::Normal, [principal(2)]).unwrap();
    let role = rights(WakeLevel::Normal);
    let mut endpoint = EndpointWakeState::new(budget(1), 1024);
    let mut input = dispatch_input(&request, &role);
    input.gate = DispatchGate::Held;
    assert!(matches!(
        dispatch_wake(&mut endpoint, input),
        Ok(DispatchDecision::Held { .. })
    ));
    assert!(matches!(
        dispatch_wake(&mut endpoint, dispatch_input(&request, &role)),
        Ok(DispatchDecision::Wake { .. })
    ));
}

#[test]
fn dedup_capacity_recovers_only_after_verified_expiry_and_replays_stay_expired() {
    let request = WakeRequest::new(WakeLevel::Normal, [principal(2)]).unwrap();
    let role = rights(WakeLevel::Normal);
    let mut endpoint = EndpointWakeState::new(budget(1), 1);
    let mut first = dispatch_input(&request, &role);
    first.expires_at = time(10);
    assert!(matches!(
        dispatch_wake(&mut endpoint, first),
        Ok(DispatchDecision::Wake { .. })
    ));
    let mut second = dispatch_input(&request, &role);
    second.message_id = digest(2);
    assert_eq!(
        dispatch_wake(&mut endpoint, second),
        Err(WakeError::Overloaded)
    );
    let mut replay = dispatch_input(&request, &role);
    replay.expires_at = time(10);
    assert_eq!(
        dispatch_wake(&mut endpoint, replay),
        Ok(DispatchDecision::Duplicate)
    );
    let mut second = dispatch_input(&request, &role);
    second.message_id = digest(2);
    second.now = time(10);
    assert!(matches!(
        dispatch_wake(&mut endpoint, second),
        Ok(DispatchDecision::Wake { .. })
    ));
    let mut expired = dispatch_input(&request, &role);
    expired.now = time(11);
    expired.expires_at = time(10);
    assert_eq!(
        dispatch_wake(&mut endpoint, expired),
        Ok(DispatchDecision::Discarded {
            outcome: Outcome::ExpiredUndelivered,
        })
    );
}

#[test]
fn hierarchical_budget_failure_does_not_spend_other_buckets() {
    let group = rtk_types::SpaceId::from_bytes([1; 16]);
    let role = RoleId::new("reviewers").unwrap();
    let mut ledger = WakeBudgetLedger::new(budget(2), budget(2));
    ledger.set_group(group, budget(1));
    ledger.set_role(role.clone(), budget(0));
    assert!(!ledger.try_consume(
        time(1),
        principal(1),
        principal(2),
        Some(group),
        Some(&role)
    ));
    ledger.set_role(role.clone(), budget(1));
    assert!(ledger.try_consume(
        time(1),
        principal(1),
        principal(2),
        Some(group),
        Some(&role)
    ));
    assert!(!ledger.try_consume(
        time(1),
        principal(1),
        principal(2),
        Some(group),
        Some(&role)
    ));
    assert!(ledger.try_consume(time(1), principal(1), principal(2), None, None));
    assert!(!ledger.try_consume(time(1), principal(1), principal(2), None, None));
}

#[test]
fn w4_routes_five_hundred_distinct_agents_through_grants_dispatch_and_activation_limits() {
    let role = rights(WakeLevel::Normal);
    let mut budgets = WakeBudgetLedger::new(budget(400), budget(1));
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
    let mut activations = ActivationLimiter::new(8);
    let mut granted = 0;
    let mut coalesced = 0;
    let mut rate_limited = 0;
    let mut started = 0;
    let mut overloaded = 0;
    for target in (2..502).map(principal) {
        let request = WakeRequest::new(WakeLevel::Normal, [target]).unwrap();
        let mut endpoint = EndpointWakeState::new(budget(1), 2);
        for message in 1..=2 {
            let mut input = grant_input(&request, &role, &mut budgets, &mut coalescer);
            input.recipient = target;
            let grant = grant_wake(input).unwrap();
            if grant.coalesced {
                coalesced += 1;
            } else if grant.granted == WakeLevel::Normal {
                granted += 1;
            } else {
                rate_limited += 1;
                assert_eq!(
                    grant.receipt_reason().as_deref(),
                    Some("delivered, wake-downgraded: rate-limit")
                );
            }
            let mut input = dispatch_input(&request, &role);
            input.target = target;
            input.message_id = digest(message);
            input.broker_grant = Some(grant.granted);
            match dispatch_wake(&mut endpoint, input).unwrap() {
                DispatchDecision::Wake { .. } => match activations.try_start() {
                    Ok(()) => started += 1,
                    Err(error) => {
                        assert_eq!(error.outcome(), Outcome::Overloaded);
                        overloaded += 1;
                    }
                },
                DispatchDecision::InboxOnly { flags } => {
                    assert!(flags.mentioned && flags.replied_to)
                }
                unexpected => panic!("unexpected storm dispatch: {unexpected:?}"),
            }
        }
    }
    assert_eq!(
        (granted, coalesced, rate_limited, started, overloaded),
        (400, 400, 200, 8, 392)
    );
    activations.finish();
    assert_eq!(activations.try_start(), Ok(()));
}

#[test]
fn quiet_hours_follow_the_recipients_clock_and_pass_midnight() {
    use rtk_wake::quiet_hours_ceiling;
    let at = |hour: u64, minute: u64| {
        rtk_types::Timestamp::from_millis(((20_000 * 24 + hour) * 60 + minute) * 60_000)
    };
    let hours = |from: u16, until: u16, utc_offset_minutes: i16| rtk_types::QuietHours {
        from_minute: from,
        until_minute: until,
        utc_offset_minutes,
        ceiling: WakeLevel::Urgent,
    };
    let open = WakeLevel::Interrupt;
    // 22:00 to 07:00 in UTC-7 is 05:00 to 14:00 UTC.
    let night = hours(22 * 60, 7 * 60, -420);
    for (now, expected) in [
        (at(4, 59), open),
        (at(5, 0), WakeLevel::Urgent),
        (at(13, 59), WakeLevel::Urgent),
        (at(14, 0), open),
    ] {
        assert_eq!(quiet_hours_ceiling(Some(&night), now), expected, "{now:?}");
    }
    // The same day's stretch, east of UTC.
    let noon = hours(12 * 60, 13 * 60, 330);
    assert_eq!(quiet_hours_ceiling(Some(&noon), at(6, 29)), open);
    assert_eq!(
        quiet_hours_ceiling(Some(&noon), at(6, 30)),
        WakeLevel::Urgent
    );
    assert_eq!(quiet_hours_ceiling(Some(&noon), at(7, 30)), open);
    assert_eq!(quiet_hours_ceiling(None, at(6, 30)), open);
    assert!(!hours(60, 60, 0).is_valid() && !hours(0, 1440, 0).is_valid());
    assert!(night.is_valid() && !hours(0, 60, 900).is_valid());

    // Longer, or stricter, or the same hours on another clock tighten; anything else does not.
    let tightens = |old: Option<&_>, new: Option<&_>| rtk_wake::quiet_hours_tighten(old, new);
    let longer = hours(21 * 60, 8 * 60, -420);
    let stricter = rtk_types::QuietHours {
        ceiling: WakeLevel::None,
        ..night
    };
    let same = hours(5 * 60, 14 * 60, 0);
    for new in [&night, &longer, &stricter, &same] {
        assert!(tightens(Some(&night), Some(new)), "{new:?}");
        assert!(tightens(None, Some(new)), "{new:?}");
    }
    assert!(tightens(None, None));
    let shifted = hours(23 * 60, 8 * 60, -420);
    for new in [None, Some(&shifted), Some(&noon)] {
        assert!(!tightens(Some(&night), new), "{new:?}");
    }
    assert!(!tightens(Some(&stricter), Some(&longer)));
}

#[test]
fn a_role_cap_counts_prior_grants_across_edits_and_checkpoint_restore() {
    let mut ledger = WakeBudgetLedger::new(budget(3), budget(3));
    let mut coalescer = WakeCoalescer::new(DurationMs::ZERO);
    let mut proof = rights(WakeLevel::Normal);
    let request = WakeRequest::new(WakeLevel::Normal, [principal(2)]).unwrap();
    let grant =
        |ledger: &mut WakeBudgetLedger, coalescer: &mut WakeCoalescer, proof: &WakeRights, at| {
            let mut input = grant_input(&request, proof, ledger, coalescer);
            input.now = time(at);
            grant_wake(input).unwrap()
        };
    assert_eq!(
        grant(&mut ledger, &mut coalescer, &proof, 1).granted,
        WakeLevel::Normal
    );
    let history = WakeHistory::capture(&ledger, &coalescer, &NO_CYCLES, time(2));
    let (mut ledger, mut coalescer, _) = history.restore(budget(3), budget(3), DurationMs::ZERO);
    proof.sender_limit = Some(1);
    assert_eq!(
        grant(&mut ledger, &mut coalescer, &proof, 3).reason,
        Some(WakeReason::RateLimit)
    );
    proof.sender_limit = Some(2);
    assert_eq!(
        grant(&mut ledger, &mut coalescer, &proof, 4).granted,
        WakeLevel::Normal
    );
    proof.sender_limit = Some(1);
    assert_eq!(
        grant(&mut ledger, &mut coalescer, &proof, 60_001).granted,
        WakeLevel::Normal
    );
}

#[test]
fn role_limits_at_dispatch_are_local_to_a_space_and_cannot_raise_operator_limits() {
    let mut ledger = WakeBudgetLedger::new(budget(2), budget(4));
    let mut windows = std::collections::BTreeMap::new();
    let mut dispatch = |space, limit| {
        let window = DispatchWindow::select(
            time(10),
            time(0),
            DurationMs::from_secs(30),
            windows.get(&space).copied(),
        )
        .unwrap();
        let mut role = rights(WakeLevel::Normal);
        role.sender_limit = limit;
        DispatchWindow::limit_dispatch(Some(window), &mut role, false);
        if role.ceiling == WakeLevel::None
            || !ledger.try_consume(time(10), principal(1), principal(2), None, None)
        {
            return false;
        }
        windows.insert(space, window.charged());
        true
    };
    assert!(dispatch(1, None));
    assert!(!dispatch(1, Some(1)));
    assert!(dispatch(2, Some(1)));
    assert!(!dispatch(2, Some(10)));
}

#[test]
fn independent_interrupt_does_not_raise_a_budget_limited_urgent_join() {
    let mut budgets = WakeBudgetLedger::new(budget(5), budget(5));
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(2));
    let urgent = WakeRequest::new(WakeLevel::Urgent, [principal(2)]).unwrap();
    let mut role = rights(WakeLevel::Interrupt);
    let mut first = grant_input(&urgent, &role, &mut budgets, &mut coalescer);
    first.sender = principal(3);
    assert_eq!(grant_wake(first).unwrap().granted, WakeLevel::Urgent);
    role.borrowed.insert(
        WakeLevel::Urgent,
        WakeSources {
            direct: false,
            loans: vec![WakeLoan {
                id: WakeLoanId([1; 32]),
                bounds: WakeBounds {
                    maximum: Some(0),
                    ..Default::default()
                },
                expiry: time(100_000),
            }],
        },
    );
    let joined = grant_wake(grant_input(&urgent, &role, &mut budgets, &mut coalescer)).unwrap();
    assert_eq!(joined.coalesced_level, Some(WakeLevel::Normal));
    let interrupt = WakeRequest::new(WakeLevel::Interrupt, [principal(2)]).unwrap();
    let mut input = grant_input(&interrupt, &role, &mut budgets, &mut coalescer);
    input.consent_ceiling = WakeLevel::Urgent;
    let grant = grant_wake(input).unwrap();
    assert_eq!(grant.granted, WakeLevel::Normal);
    assert_eq!(grant.reason, Some(WakeReason::RecipientPolicy));
    DispatchWindow::limit_dispatch(None, &mut role, false);
    for (request, consent) in [
        (&urgent, WakeLevel::Interrupt),
        (&interrupt, WakeLevel::Urgent),
    ] {
        let mut endpoint = EndpointWakeState::new(budget(1), 1024);
        let mut input = dispatch_input(request, &role);
        input.consent_ceiling = consent;
        assert!(matches!(
            dispatch_wake(&mut endpoint, input),
            Ok(DispatchDecision::Wake {
                level: WakeLevel::Normal,
                ..
            })
        ));
    }
    let mut endpoint = EndpointWakeState::new(budget(1), 1024);
    assert!(matches!(
        dispatch_wake(&mut endpoint, dispatch_input(&interrupt, &role)),
        Ok(DispatchDecision::Interrupt { .. })
    ));
}

#[test]
fn role_charges_follow_nonoverlapping_grant_windows_even_out_of_order() {
    let interval = |at, start, next| {
        DispatchWindow::select(time(at), time(start), DurationMs::from_secs(30), next)
    };
    let later = interval(30_001, 30_000, None).unwrap().charged();
    let earlier = interval(1, 0, Some(later)).unwrap();
    assert_eq!(earlier.end(), time(30_000));
    assert_eq!(interval(34_000, 30_000, Some(later)), Some(later));
    let extended = interval(34_000, 31_000, Some(later)).unwrap();
    assert_eq!(extended.start(), later.start());
    assert_eq!(extended.end(), time(61_000));
    assert_eq!(interval(35_000, 30_000, Some(extended)), Some(extended));
    assert!(interval(34_000, 0, None).is_none());
}
