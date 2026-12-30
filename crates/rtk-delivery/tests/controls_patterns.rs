mod common;
use common::*;
use rtk_delivery::*;
use rtk_proto::{AndonControl, AndonScope, NoticePayload};
use rtk_types::*;
use std::collections::BTreeSet;
fn lineage(floor: TrustFloor) -> TaintLineage {
    TaintLineage {
        derived_from: BTreeSet::new(),
        trust_floor: floor,
        retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1))).unwrap(),
        burn: BurnClass::new([BurnTrigger::OnOperationalClose]),
    }
}
#[test]
fn cancellation_propagates_and_force_close_records_unknown_work() {
    let mut tree = CancellationTree::default();
    tree.add(r(1), None).unwrap();
    tree.add(r(2), Some(r(1))).unwrap();
    tree.add(r(3), Some(r(2))).unwrap();
    assert_eq!(tree.cancel(r(1), Ok(())).unwrap().len(), 3);
    assert!(tree.check_boundary(r(3)).is_err());
    assert!(tree.add(r(4), Some(r(3))).is_err());
    tree.add_cleanup(
        r(2),
        CleanupStep {
            request: r(2),
            deadline: t(1),
            completed_at: None,
        },
    )
    .unwrap();
    let c = tree.cancellation_mut(r(1)).unwrap();
    c.acknowledge().unwrap();
    c.stop().unwrap();
    c.cleanup(t(2)).unwrap();
    assert_eq!(c.state(), CancellationState::CleanedUp);
    let child = tree.cancellation_mut(r(2)).unwrap();
    child.record_unknown_attempt(a(1)).unwrap();
    assert!(child.force_close(Err(Outcome::PolicyDenied), t(2)).is_err());
    let record = child.force_close(Ok(()), t(2)).unwrap();
    assert!(record.unknown_attempts.contains(&a(1)));
}
#[test]
fn cancellation_projection_retires_only_closed_leaves_and_reclaims_capacity() {
    let mut tree = CancellationTree::default();
    for n in 0u128..65_536 {
        tree.add(RequestId::from_bytes(n.to_be_bytes()), None)
            .unwrap();
    }
    assert_eq!(
        tree.add(r(1), None).unwrap_err().outcome(),
        Outcome::Overloaded
    );
    let id = RequestId::from_bytes(0u128.to_be_bytes());
    let mut request = RequestLifecycle::submit(id, Generation(1), t(0), t(100)).unwrap();
    assert_eq!(
        tree.retire(&request).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    request
        .apply(
            LifecycleEvent::OperationalClose {
                reason: CloseReason::Cancelled,
                at: t(1),
            },
            Ok(()),
        )
        .unwrap();
    request
        .tick(t(1).saturating_add(DurationMs::from_days(45)))
        .unwrap();
    tree.retire(&request).unwrap();
    assert_eq!(
        tree.check_boundary(id).unwrap_err().outcome(),
        Outcome::NotFound
    );
    tree.add(r(1), None).unwrap();

    let mut tree = CancellationTree::default();
    tree.add(id, None).unwrap();
    tree.add(r(1), Some(id)).unwrap();
    assert_eq!(
        tree.retire(&request).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    tree.cancel(id, Ok(())).unwrap();
    let mut child = RequestLifecycle::submit(r(1), Generation(1), t(0), t(100)).unwrap();
    child
        .apply(
            LifecycleEvent::OperationalClose {
                reason: CloseReason::Cancelled,
                at: t(1),
            },
            Ok(()),
        )
        .unwrap();
    child
        .tick(t(1).saturating_add(DurationMs::from_days(45)))
        .unwrap();
    assert_eq!(
        tree.retire(&child).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    tree.cancellation_mut(r(1))
        .unwrap()
        .force_close(Ok(()), t(2))
        .unwrap();
    tree.retire(&child).unwrap();
    assert_eq!(
        tree.check_boundary(id).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    tree.cancellation_mut(id)
        .unwrap()
        .force_close(Ok(()), t(2))
        .unwrap();
    tree.retire(&request).unwrap();
}

#[test]
fn retired_cancellation_ids_remain_rejected_by_request_admission() {
    for force_close in [false, true] {
        let mut requests = RequestBook::default();
        let mut tree = CancellationTree::default();
        requests
            .insert(RequestLifecycle::submit(r(1), Generation(1), t(0), t(100)).unwrap())
            .and_then(|()| tree.add(r(1), None))
            .unwrap();
        tree.cancel(r(1), Ok(())).unwrap();
        let cancellation = tree.cancellation_mut(r(1)).unwrap();
        if force_close {
            cancellation.force_close(Ok(()), t(1)).unwrap();
        } else {
            cancellation.acknowledge().unwrap();
            cancellation.stop().unwrap();
            cancellation.cleanup(t(2)).unwrap();
        }
        let request = requests.get_mut(r(1)).unwrap();
        request
            .apply(
                LifecycleEvent::OperationalClose {
                    reason: CloseReason::Cancelled,
                    at: t(1),
                },
                Ok(()),
            )
            .unwrap();
        let now = t(1).saturating_add(DurationMs::from_days(45));
        request.tick(now).unwrap();
        tree.retire(request).unwrap();

        let deadline = now.saturating_add(DurationMs::from_days(1));
        assert_eq!(
            requests
                .insert(RequestLifecycle::submit(r(1), Generation(2), now, deadline).unwrap())
                .and_then(|()| tree.add(r(1), None))
                .unwrap_err()
                .outcome(),
            Outcome::CasConflict
        );
        assert_eq!(
            requests.get(r(1)).unwrap().state(),
            RequestState::DisputeClosed
        );
        assert_eq!(
            tree.check_boundary(r(1)).unwrap_err().outcome(),
            Outcome::NotFound
        );
        requests
            .insert(RequestLifecycle::submit(r(2), Generation(1), now, deadline).unwrap())
            .and_then(|()| tree.add(r(2), None))
            .unwrap();
        tree.check_boundary(r(2)).unwrap();
    }
}

#[test]
fn andon_pause_and_stop_are_mandatory_and_scoped() {
    let target = ExecutionScope {
        space: s(1),
        thread: ThreadId::from_bytes([1; 16]),
        principal: p(1),
    };
    let mut andon = Andon::default();
    andon
        .set(
            s(1),
            AndonScope::Space,
            AndonControl::PauseDispatch,
            true,
            Ok(()),
        )
        .unwrap();
    assert!(!andon.allows_dispatch(target));
    assert!(andon.allows_execution(target));
    assert!(andon.check_secret_use(target).is_err());
    andon
        .set(
            s(1),
            AndonScope::Principal(p(1)),
            AndonControl::StopExecution,
            true,
            Ok(()),
        )
        .unwrap();
    assert!(!andon.allows_execution(target));
    assert!(andon.allows_execution(ExecutionScope {
        space: s(2),
        ..target
    }));
}
#[test]
fn interrupt_requires_right_consent_and_safe_point_report_before_deadline() {
    assert!(
        CooperativeInterrupt::notify(Some(r(1)), t(10), t(1), false, Ok(()), WakeTier::A).is_err()
    );
    assert!(
        CooperativeInterrupt::notify(Some(r(1)), t(10), t(1), true, Ok(()), WakeTier::C).is_err()
    );
    let mut i =
        CooperativeInterrupt::notify(Some(r(1)), t(10), t(1), true, Ok(()), WakeTier::A).unwrap();
    i.acknowledge(t(2)).unwrap();
    i.safe_point(t(3)).unwrap();
    assert_eq!(i.state(), InterruptState::SafePointReached);
    let mut i =
        CooperativeInterrupt::notify(Some(r(1)), t(10), t(1), true, Ok(()), WakeTier::A).unwrap();
    assert_eq!(i.tick(t(10)), Some(Outcome::TimedOut));
}
#[test]
fn notices_pins_supersession_burn_and_briefing_active_set() {
    let mut board = NoticeBoard::default();
    let notice = |id, expiry| Notice {
        id: m(id),
        payload: NoticePayload {
            safety: false,
            text: "notice".into(),
            scope: "all".into(),
            expiry: t(expiry),
            supersedes: None,
        },
        author: p(1),
        pin: true,
        burn: BurnClass::none(),
        retention: RetentionClass::default(),
    };
    board.add(notice(1, 100), true, false, t(1)).unwrap();
    let mut newer = notice(2, 50);
    newer.payload.supersedes = Some(m(1));
    board.add(newer, true, false, t(2)).unwrap();
    let scopes = BTreeSet::from(["all".into()]);
    assert_eq!(board.active(t(3), s(1), &scopes).count(), 1);
    assert_eq!(board.active(t(50), s(1), &scopes).count(), 0);
    board.add(notice(3, 100), true, false, t(3)).unwrap();
    assert!(board.cancel(m(3), p(2), false).is_err());
    board.cancel(m(3), p(2), true).unwrap();
    board.burn(m(2));
    assert_eq!(board.active(t(3), s(1), &scopes).count(), 0);
}
#[test]
fn expired_notices_release_capacity_without_reviving_superseded_notices() {
    let mut board = NoticeBoard::default();
    let notice = |id, expiry| Notice {
        id: m(id),
        payload: NoticePayload {
            safety: false,
            text: "notice".into(),
            scope: "all".into(),
            expiry: t(expiry),
            supersedes: None,
        },
        author: p(1),
        pin: false,
        burn: BurnClass::none(),
        retention: RetentionClass::default(),
    };
    for id in 1..=65_536 {
        board.add(notice(id, 10), true, false, t(1)).unwrap();
    }
    assert_eq!(
        board
            .add(notice(65_537, 20), true, false, t(9))
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    board.add(notice(65_537, 20), true, false, t(10)).unwrap();
    assert_eq!(
        board
            .active(t(10), s(1), &BTreeSet::from(["all".into()]))
            .count(),
        1
    );
    assert_eq!(
        board.cancel(m(1), p(1), false).unwrap_err().outcome(),
        Outcome::NotFound
    );
    board.add(notice(65_538, 100), true, false, t(10)).unwrap();
    let mut newer = notice(65_539, 20);
    newer.payload.supersedes = Some(m(65_538));
    board.add(newer, true, false, t(10)).unwrap();
    board.add(notice(65_540, 30), true, false, t(20)).unwrap();
    assert_eq!(
        board
            .active(t(20), s(1), &BTreeSet::from(["all".into()]))
            .map(|n| n.id)
            .collect::<Vec<_>>(),
        vec![m(65_540)]
    );
}

#[test]
fn taint_summary_and_fork_crosspost_keep_sources_and_strictest_classes() {
    let sources = vec![
        (m(1), lineage(TrustFloor::External)),
        (m(2), lineage(TrustFloor::MemberVerified)),
    ];
    let derived = derive_summary(
        &sources,
        SummaryMembership::DeclaredMember,
        SummaryProducer::MemberAgent,
        Confidentiality::Sealed,
    )
    .unwrap();
    assert_eq!(derived.trust_floor, TrustFloor::External);
    assert_eq!(derived.derived_from.len(), 2);
    assert!(!derived.burn.is_none());
    assert!(
        derive_summary(
            &sources,
            SummaryMembership::DeclaredMember,
            SummaryProducer::Broker,
            Confidentiality::Sealed,
        )
        .is_err()
    );
    let mut input = DerivationInput {
        source_space: s(1),
        target_space: s(2),
        source_label: ConfidentialityLabel::HostConfidential,
        target_label: ConfidentialityLabel::Transparent,
        source_visibility: Discoverability::Private,
        target_visibility: Discoverability::Listed,
        source_locked: false,
        outside_group: false,
        secret_object: false,
        target_retention: RetentionClass::default(),
        sources,
        consent: Ok(()),
        burn: Ok(()),
        declassify: Ok(()),
    };
    assert!(cross_post_decision(&input).is_err());
    input.source_label = ConfidentialityLabel::Sealed;
    input.secret_object = true;
    assert!(cross_post_decision(&input).is_err());
    input.secret_object = false;
    let plan = fork_decision(&input).unwrap();
    assert!(plan.requires_declassification());
    assert!(
        plan.clone()
            .ledger_committed(Err(Outcome::JournalUnavailable))
            .is_err()
    );
    let copy = plan.ledger_committed(Ok(())).unwrap();
    assert_eq!(copy.lineage.derived_from.len(), 2);
    input.source_space = s(3);
    assert_eq!(
        cross_post_decision(&input).unwrap_err().outcome(),
        Outcome::Malformed
    );
}
#[test]
fn floor_rotates_and_commit_reveal_exposes_last_revealer_abort() {
    let mut floor = FloorControl::new();
    floor.request(p(1));
    floor.grant(p(1), t(10), t(1), Ok(())).unwrap();
    assert!(floor.allows(p(1), t(2)));
    assert!(!floor.allows(p(2), t(2)));
    assert!(!floor.allows(p(1), t(10)));
    floor.tick(t(10));
    assert_eq!(floor.state(), FloorState::RevokedOnTimeout);
    let nonce = [3; 32];
    let mut round = CommitRevealRound::new(BTreeSet::from([p(1), p(2)]), t(10), t(20)).unwrap();
    round
        .add_commitment(p(1), commit(b"answer", &nonce), t(1))
        .unwrap();
    assert!(round.begin_reveal(t(2)).is_err());
    round
        .add_commitment(p(2), commit(b"other", &nonce), t(2))
        .unwrap();
    round.begin_reveal(t(2)).unwrap();
    assert_eq!(
        round
            .open(p(1), b"bad".to_vec(), &nonce, t(3))
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    round.open(p(1), b"answer".to_vec(), &nonce, t(3)).unwrap();
    assert_eq!(
        round
            .open(p(2), b"other".to_vec(), &nonce, t(20))
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(round.close(t(20)).unwrap(), BTreeSet::from([p(2)]));
}
#[test]
fn causal_reference_waits_or_reports_missing_and_burned() {
    assert!(!wait_for(t(1), t(10), Dependency::Pending).unwrap());
    assert!(wait_for(t(2), t(10), Dependency::Arrived).unwrap());
    assert_eq!(
        wait_for(t(10), t(10), Dependency::Pending)
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    assert_eq!(
        wait_for(t(1), t(10), Dependency::Burned)
            .unwrap_err()
            .outcome(),
        Outcome::DependencyBurned
    );
    assert!(wait_for(t(1), t(10), Dependency::Unknown).is_err());
}
#[test]
fn inherited_constraints_and_durable_workflow_resume_after_reconciliation() {
    let mut chain = DelegationChain::root();
    for constraint in ["a", "b", "c"] {
        chain.attenuate([Constraint(constraint.into())]);
    }
    assert_eq!(chain.effective().len(), 3);
    assert!(chain.validate_child(&InheritedConstraints::new()).is_err());
    let mut flow = Workflow::new(vec![
        WorkflowStep {
            request: r(1),
            effect_class: EffectClass::E3,
            compensation: Some(r(3)),
            dependencies: BTreeSet::new(),
        },
        WorkflowStep {
            request: r(2),
            effect_class: EffectClass::E1,
            compensation: None,
            dependencies: BTreeSet::from([r(1)]),
        },
        WorkflowStep {
            request: r(3),
            effect_class: EffectClass::E1,
            compensation: None,
            dependencies: BTreeSet::new(),
        },
    ])
    .unwrap();
    let mut claims = ClaimCoordinator::new(r(1));
    claims.set_quorum(QuorumStatus::Established);
    let claim = claims
        .acquire(d(1), t(1), DurationMs::from_secs(10))
        .unwrap();
    flow.begin(r(1), Ok(()), &claims, d(1), claim.claim_generation, t(1))
        .unwrap();
    let mut replacement = flow.clone();
    let replacement_claim = claims
        .acquire(d(2), t(20_000), DurationMs::from_secs(10))
        .unwrap();
    replacement
        .resume(
            r(1),
            Ok(()),
            &claims,
            d(2),
            replacement_claim.claim_generation,
            t(20_000),
        )
        .unwrap();
    flow.finish(r(1), Some(Outcome::OutcomeUnknown { reason: None }))
        .unwrap();
    let mut replacement = flow.clone();
    assert!(!replacement.ready(r(2)));
    replacement
        .reconciled(r(1), Resolution::ConfirmedDone)
        .unwrap();
    assert!(replacement.ready(r(2)));
}

#[test]
fn workflow_compensation_waits_for_reconciliation_and_never_runs_as_forward_work() {
    use rtk_delivery::{ClaimCoordinator, QuorumStatus, Workflow, WorkflowStep, WorkflowStepState};
    use rtk_types::{DeviceId, DurationMs, EffectClass, Timestamp};
    let first = rtk_types::RequestId::from_bytes([81; 16]);
    let next = rtk_types::RequestId::from_bytes([82; 16]);
    let undo = rtk_types::RequestId::from_bytes([83; 16]);
    let device = DeviceId::from_bytes([84; 16]);
    let now = Timestamp::from_millis(1);
    let steps = vec![
        WorkflowStep {
            request: first,
            effect_class: EffectClass::E3,
            compensation: Some(undo),
            dependencies: Default::default(),
        },
        WorkflowStep {
            request: next,
            effect_class: EffectClass::E1,
            compensation: None,
            dependencies: [first].into(),
        },
        WorkflowStep {
            request: undo,
            effect_class: EffectClass::E1,
            compensation: None,
            dependencies: [first].into(),
        },
    ];
    for resolution in [
        rtk_proto::Resolution::ConfirmedDone,
        rtk_proto::Resolution::ConfirmedNotDone,
    ] {
        let mut graph = Workflow::new(steps.clone()).unwrap();
        assert!(
            !graph.ready(undo),
            "a declared compensation is not forward work"
        );
        let mut claim = ClaimCoordinator::new(first);
        claim.set_quorum(QuorumStatus::Established);
        let lease = claim
            .acquire(device, now, DurationMs::from_secs(30))
            .unwrap();
        graph
            .begin(first, Ok(()), &claim, device, lease.claim_generation, now)
            .unwrap();
        assert_eq!(graph.cancel(first).unwrap(), vec![first, next]);
        assert_eq!(graph.state(first), Some(WorkflowStepState::OutcomeUnknown));
        assert!(
            !graph.ready(undo),
            "an executing external effect may have happened; resolve it first"
        );
        graph.reconciled(first, resolution).unwrap();
        if resolution == rtk_proto::Resolution::ConfirmedNotDone {
            assert_eq!(graph.state(first), Some(WorkflowStepState::Cancelled));
            assert!(!graph.ready(undo));
        } else {
            assert!(graph.ready(undo));
            let mut claim = ClaimCoordinator::new(undo);
            claim.set_quorum(QuorumStatus::Established);
            let lease = claim
                .acquire(device, now, DurationMs::from_secs(30))
                .unwrap();
            graph
                .begin(undo, Ok(()), &claim, device, lease.claim_generation, now)
                .unwrap();
            graph.finish(undo, None).unwrap();
            graph.compensated(first).unwrap();
            assert_eq!(graph.state(first), Some(WorkflowStepState::Compensated));
            graph.cancel(first).unwrap();
            assert_eq!(
                graph.state(first),
                Some(WorkflowStepState::Compensated),
                "a repeated cancellation cannot schedule compensation twice"
            );
        }
        assert!(!graph.ready(next));
    }
}
