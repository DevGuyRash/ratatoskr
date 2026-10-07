use rtk_types::{
    DurationMs, Generation, HeaderDigest, Kind, Outcome, PrincipalId, Seq, Timestamp, UseClass,
    WakeLevel, WakeReason, WakeTier,
};
use rtk_wake::*;
use std::collections::BTreeSet;

fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}

fn digest(n: u8) -> HeaderDigest {
    HeaderDigest::from_bytes([n; 32])
}

fn rights(level: WakeLevel) -> WakeRights {
    WakeRights {
        ceiling: level,
        interrupt: level == WakeLevel::Interrupt,
        multicast: false,
        targets: WakeTargetScope::Any,
        effective_at: None,
    }
}

#[test]
fn send_mode_keeps_requested_and_targets_separate() {
    let recipient = principal(2);
    let request = WakeRequest::new(WakeLevel::Urgent, [recipient]).unwrap();
    assert_eq!(request.wake_requested, WakeLevel::Urgent);
    assert_eq!(request.wake_targets, BTreeSet::from([recipient]));
    assert!(WakeRequest::new(WakeLevel::None, [recipient]).is_err());
    assert!(WakeRequest::new(WakeLevel::Normal, []).is_err());
    let audience = BTreeSet::from([recipient]);
    request.validate_audience(&audience).unwrap();
}

#[test]
fn broker_grant_is_capped_by_role_consent_and_budget_with_typed_receipts() {
    let sender = principal(1);
    let recipient = principal(2);
    let request = WakeRequest::new(WakeLevel::Urgent, [recipient]).unwrap();
    let mut budgets = WakeBudgetLedger::default();
    budgets.set_sender(sender, WakeBudget::new(1, DurationMs::from_secs(60)));
    budgets.set_recipient(recipient, WakeBudget::new(1, DurationMs::from_secs(60)));
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
    let grant = grant_wake(
        Timestamp::from_millis(1),
        sender,
        recipient,
        &request,
        &rights(WakeLevel::Normal),
        WakeLevel::Urgent,
        WakeLevel::Urgent,
        &mut budgets,
        &mut coalescer,
        None,
        None,
    )
    .unwrap();
    assert_eq!(grant.granted, WakeLevel::Normal);
    assert_eq!(grant.reason, Some(WakeReason::NoRight));
    assert_eq!(
        grant.outcome(),
        Some(Outcome::WakeDowngraded {
            reason: Some(WakeReason::NoRight)
        })
    );

    coalescer.clear(recipient);
    let limited = grant_wake(
        Timestamp::from_millis(2),
        sender,
        recipient,
        &request,
        &rights(WakeLevel::Urgent),
        WakeLevel::Urgent,
        WakeLevel::Urgent,
        &mut budgets,
        &mut coalescer,
        None,
        None,
    )
    .unwrap();
    assert_eq!(limited.granted, WakeLevel::None);
    assert_eq!(
        limited.outcome(),
        Some(Outcome::WakeDowngraded {
            reason: Some(WakeReason::RateLimit)
        })
    );
    assert_eq!(
        limited.receipt_reason().as_deref(),
        Some("delivered, wake-downgraded: rate-limit")
    );
}

#[test]
fn endpoint_minimum_rejects_unverified_grants_and_hostile_overgrant() {
    let recipient = principal(2);
    let role_proof = rights(WakeLevel::Normal);
    assert_eq!(
        minimum_dispatch_level(
            WakeLevel::Urgent,
            BrokerWakeGrant::authenticated(WakeLevel::Interrupt),
            WakeLevel::Interrupt,
            WakeLevel::Interrupt,
            &role_proof,
            recipient,
            None,
        ),
        WakeLevel::Normal
    );
    assert_eq!(
        minimum_dispatch_level(
            WakeLevel::Urgent,
            BrokerWakeGrant::unverified(),
            WakeLevel::Urgent,
            WakeLevel::Urgent,
            &rights(WakeLevel::Urgent),
            recipient,
            None,
        ),
        WakeLevel::None
    );

    let mut state = EndpointWakeState::new(WakeBudget::new(1, DurationMs::from_secs(1)));
    let input = DispatchInput::new(
        digest(7),
        WakeRequestView::new(
            WakeRequest::new(WakeLevel::Urgent, [recipient]).unwrap(),
            recipient,
        ),
        BrokerWakeGrant::authenticated(WakeLevel::Urgent),
        WakeLevel::Urgent,
        WakeLevel::Urgent,
        &role_proof,
        None,
        MessageValidation {
            signature_valid: true,
            sender_admitted: true,
            header_honest: true,
        },
        DispatchGate::Ready,
        NotificationFlags::default(),
        Timestamp::from_millis(5),
        None,
    );
    assert!(matches!(
        dispatch_wake(&mut state, input),
        Ok(DispatchDecision::Wake {
            level: WakeLevel::Normal,
            ..
        })
    ));
    let replay = DispatchInput::new(
        digest(7),
        WakeRequestView::new(
            WakeRequest::new(WakeLevel::Urgent, [recipient]).unwrap(),
            recipient,
        ),
        BrokerWakeGrant::authenticated(WakeLevel::Urgent),
        WakeLevel::Urgent,
        WakeLevel::Urgent,
        &role_proof,
        None,
        MessageValidation {
            signature_valid: true,
            sender_admitted: true,
            header_honest: true,
        },
        DispatchGate::Ready,
        NotificationFlags::default(),
        Timestamp::from_millis(5),
        None,
    );
    assert_eq!(
        dispatch_wake(&mut state, replay).unwrap(),
        DispatchDecision::Duplicate
    );
}

#[test]
fn role_tightening_applies_at_the_sequenced_message_boundary() {
    let recipient = principal(2);
    let mut tightened = rights(WakeLevel::Normal);
    tightened.effective_at = Some(Seq(57));
    assert_eq!(
        minimum_dispatch_level(
            WakeLevel::Urgent,
            BrokerWakeGrant::authenticated(WakeLevel::Urgent),
            WakeLevel::Urgent,
            WakeLevel::Urgent,
            &tightened,
            recipient,
            Some(Seq(57)),
        ),
        WakeLevel::Normal
    );
    assert_eq!(
        minimum_dispatch_level(
            WakeLevel::Urgent,
            BrokerWakeGrant::authenticated(WakeLevel::Urgent),
            WakeLevel::Urgent,
            WakeLevel::Urgent,
            &tightened,
            recipient,
            Some(Seq(56)),
        ),
        WakeLevel::None
    );
}

#[test]
fn coalescing_and_role_addressing_bound_fanout() {
    let recipient = principal(2);
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(10));
    assert_eq!(
        coalescer.observe(Timestamp::from_millis(1), recipient),
        CoalesceResult::NewWake
    );
    assert_eq!(
        coalescer.observe(Timestamp::from_millis(2), recipient),
        CoalesceResult::Coalesced { message_count: 2 }
    );
    let members = [principal(2), principal(3), principal(4)];
    let mut multicast = rights(WakeLevel::Normal);
    multicast.multicast = true;
    assert_eq!(
        resolve_role_wake(&members, None, false, &multicast, 2)
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        resolve_role_wake(&members, None, true, &multicast, 2),
        Err(WakeError::Overloaded)
    ));
    assert!(matches!(
        resolve_role_wake(&members, None, true, &rights(WakeLevel::Normal), 3),
        Err(WakeError::MulticastRightRequired)
    ));
}

#[test]
fn quorum_hop_and_cycle_decisions_are_deterministic() {
    let a = principal(1);
    let b = principal(2);
    let c = principal(3);
    let mut quorum = QuorumWake::new(2, [a, b, c], Timestamp::from_millis(10)).unwrap();
    quorum.record_receipt(a);
    quorum.record_claim(a);
    assert_eq!(
        quorum.evaluate(Timestamp::from_millis(5)),
        QuorumDecision::Pending
    );
    quorum.record_claim(b);
    assert_eq!(
        quorum.outcome(Timestamp::from_millis(5)),
        Some(Outcome::Fired)
    );
    let mut expired = QuorumWake::new(2, [a, b], Timestamp::from_millis(10)).unwrap();
    expired.record_receipt(a);
    assert_eq!(
        expired.outcome(Timestamp::from_millis(10)),
        Some(Outcome::ExpiredUnmet)
    );
    assert!(validate_hop_count(None, 0, 8).is_ok());
    assert!(validate_hop_count(Some(1), 3, 8).is_err());

    let mut cycles = WakeCycleDetector::default();
    assert_eq!(cycles.record_edge(a, b), CycleDecision::Allowed);
    assert_eq!(cycles.record_edge(b, c), CycleDecision::Allowed);
    let CycleDecision::Quarantine(participants) = cycles.record_edge(c, a) else {
        panic!("cycle not found")
    };
    assert_eq!(participants, BTreeSet::from([a, b, c]));
    assert!(!cycles.is_quarantined(principal(9)));
    let mut bridge = BridgeEchoGuard::default();
    bridge.remember("event-1");
    assert!(bridge.is_self_echo("event-1"));
    assert!(!bridge.is_self_echo("event-2"));
}

#[test]
fn pings_only_fetch_and_activation_is_bounded() {
    let mut pings = PingLimiter::new(WakeBudget::new(1, DurationMs::from_secs(60)));
    assert_eq!(pings.admit(Timestamp::from_millis(1)), PingDecision::Fetch);
    assert_eq!(
        pings.admit(Timestamp::from_millis(2)),
        PingDecision::RateLimited
    );
    let mut limiter = ActivationLimiter::new(1);
    assert_eq!(limiter.try_start(), ActivationDecision::Launch);
    assert_eq!(limiter.try_start(), ActivationDecision::Overloaded);
    assert_eq!(
        activation_decision(
            AgentActivation {
                dormant_capable: true,
                dormant: true,
                tier: WakeTier::D
            },
            &mut limiter
        ),
        Err(WakeError::Overloaded)
    );
    limiter.finish();
    assert_eq!(
        activation_decision(
            AgentActivation {
                dormant_capable: true,
                dormant: true,
                tier: WakeTier::D
            },
            &mut limiter
        ),
        Ok(Some(ActivationDecision::Launch))
    );
}

#[test]
fn wake_tiers_are_static_data_and_polling_file_drop_do_not_wake() {
    assert!(wake_tier_info(WakeTier::A).semantic_wake);
    assert_eq!(wake_tier_info(WakeTier::C).receipt, Some("written-to-pty"));
    assert!(wake_tier_info(WakeTier::D).launches_run);
    assert!(!wake_tier_info(WakeTier::E).semantic_wake);
    assert!(!wake_tier_info(WakeTier::F).semantic_wake);
}

#[test]
fn w4_storm_stays_bounded_and_excess_is_overloaded() {
    let mut hygiene = WakeHygiene::new(
        DurationMs::from_secs(1),
        WakeBudget::new(500, DurationMs::from_secs(1)),
        WakeBudget::new(500, DurationMs::from_secs(1)),
        8,
        16,
    );
    for _ in 0..8 {
        assert_eq!(hygiene.activate(), Ok(ActivationDecision::Launch));
    }
    assert_eq!(hygiene.activate(), Err(WakeError::Overloaded));
    let members: Vec<_> = (0..500).map(|n| principal((n % 250) as u8)).collect();
    let mut multicast = rights(WakeLevel::Normal);
    multicast.multicast = true;
    assert_eq!(
        resolve_role_wake(&members, None, true, &multicast, hygiene.fanout_cap),
        Err(WakeError::Overloaded)
    );
}

#[test]
fn mention_flags_and_notification_levels_do_not_spend_wake_budget() {
    let target = principal(2);
    let mut limiter = MentionRateLimiter::new(WakeBudget::new(1, DurationMs::from_secs(60)));
    let request = MentionRequest {
        target: MentionTarget::Principal(target),
        subscribed: true,
        recipient_policy_allows: true,
        mention_all_right: false,
        multicast_right: false,
        wake_requested: WakeLevel::Urgent,
        claimant: None,
    };
    let resolution =
        resolve_mention(Timestamp::from_millis(1), &request, &mut limiter, 10).unwrap();
    assert_eq!(resolution.status, MentionStatus::Valid);
    assert_eq!(resolution.flag_targets, vec![target]);
    assert!(resolution.wake_targets.is_empty());
    let muted = MentionRequest {
        recipient_policy_allows: false,
        ..request.clone()
    };
    let muted_resolution =
        resolve_mention(Timestamp::from_millis(2), &muted, &mut limiter, 10).unwrap();
    assert_eq!(
        muted_resolution.status,
        MentionStatus::NotNotifiedRecipientPolicy
    );
    let role_request = MentionRequest {
        target: MentionTarget::Role {
            role: "reviewers".into(),
            membership_epoch: Generation(57),
            members: vec![target, principal(3)],
        },
        subscribed: true,
        recipient_policy_allows: true,
        mention_all_right: false,
        multicast_right: false,
        wake_requested: WakeLevel::Normal,
        claimant: Some(principal(3)),
    };
    let role = resolve_mention(Timestamp::from_millis(3), &role_request, &mut limiter, 10).unwrap();
    assert_eq!(role.wake_targets, vec![principal(3)]);
    assert_eq!(role.role_membership_epoch, Some(Generation(57)));
    let mut mention_limiter =
        MentionRateLimiter::new(WakeBudget::new(1, DurationMs::from_secs(60)));
    let group_request = MentionRequest {
        target: MentionTarget::Group(vec![target]),
        subscribed: true,
        recipient_policy_allows: true,
        mention_all_right: true,
        multicast_right: true,
        wake_requested: WakeLevel::None,
        claimant: None,
    };
    assert!(
        resolve_mention(
            Timestamp::from_millis(1),
            &group_request,
            &mut mention_limiter,
            10
        )
        .is_ok()
    );
    assert_eq!(
        resolve_mention(
            Timestamp::from_millis(2),
            &group_request,
            &mut mention_limiter,
            10
        ),
        Err(WakeError::RateLimited)
    );
    let flag = notification_effect(NotificationLevel::Flag(FlagKind::Mentioned));
    assert!(!flag.broker_involved);
    assert!(!flag.wake_budget_spent);
    assert!(!flag.starts_model_run);
    let wake = notification_effect(NotificationLevel::Wake(WakeLevel::Normal));
    assert!(wake.broker_involved && wake.wake_budget_spent && wake.starts_model_run);
    assert_eq!(
        notification_level(WakeLevel::None, true, false),
        NotificationLevel::Flag(FlagKind::Mentioned)
    );
    assert_eq!(
        notification_level(WakeLevel::None, true, true),
        NotificationLevel::Flag(FlagKind::MentionedAndRepliedTo)
    );
}

#[test]
fn inbox_file_drop_and_defect_report_paths_are_write_protected() {
    assert!(authorize_inbox_write(InboxWriteSource::BrokerSigned, true).is_ok());
    assert!(authorize_inbox_write(InboxWriteSource::UntrustedLocal, true).is_err());
    let handle = rtk_types::SecretHandleId::from_bytes([8; 16]);
    assert_eq!(
        file_drop_write(true, false, Some(handle)).unwrap(),
        FileDropContent::SecretHandle(handle)
    );
    assert_eq!(
        file_drop_write(true, true, Some(handle)).unwrap_err(),
        WakeError::SecretValueInFileDrop
    );
    let mut watcher = ErrorWatcher::new(2);
    let report = DefectReport {
        owner_role: "owner".into(),
        target: "wake".into(),
        steps_to_reproduce: "send".into(),
        observed: "none".into(),
        expected: "wake".into(),
        severity: "high".into(),
    };
    assert!(watcher.observe("fp", report.clone()).unwrap().is_some());
    assert!(watcher.observe("fp", report).unwrap().is_some());
    assert_eq!(
        Kind::DefectReport,
        DefectReport {
            owner_role: "owner".into(),
            target: "wake".into(),
            steps_to_reproduce: "send".into(),
            observed: "none".into(),
            expected: "wake".into(),
            severity: "high".into()
        }
        .kind()
    );
}

#[test]
fn briefing_exposes_handles_and_use_classes_only() {
    let handle = rtk_types::SecretHandleId::from_bytes([9; 16]);
    let briefing = ActivationBriefing {
        unread_messages: vec![],
        active_notices: vec![],
        open_requests: vec![],
        followed_registers: vec![],
        secret_handles: vec![BriefingSecretHandle {
            id: handle,
            use_classes: vec![UseClass::Veiled],
        }],
        inherited_constraints: vec![],
        flags: NotificationFlags {
            mentioned: true,
            replied_to: false,
        },
    };
    assert_eq!(briefing.secret_handles[0].id, handle);
    assert_eq!(
        briefing.flags.deleted_on_burn(),
        NotificationFlags::default()
    );
    let _ = (Generation(1), Seq(1));
}
