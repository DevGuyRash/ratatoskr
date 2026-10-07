use rtk_crypto::{EffectKey, SeededRng};
use rtk_delivery::*;
use rtk_proto::{ApprovalDecision, ApprovalDigest, IdempotencyKey, Resolution};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, E3Stance, EffectClass, Generation, HasOutcome, HeaderDigest,
    MessageRef, Outcome, PrincipalId, RequestId, RetentionClass, Seq, SpaceId, Timestamp,
    WakeLevel,
};

// The tier-0 IDs intentionally expose `from_bytes` rather than a random constructor.
fn device(value: u8) -> DeviceId {
    DeviceId::from_bytes([value; 16])
}
fn principal(value: u8) -> PrincipalId {
    PrincipalId::from_bytes([value; 16])
}
fn space(value: u8) -> SpaceId {
    SpaceId::from_bytes([value; 16])
}
fn request(value: u8) -> RequestId {
    RequestId::from_bytes([value; 16])
}
fn header(value: u8) -> HeaderDigest {
    HeaderDigest::from_bytes([value; 32])
}
fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

#[test]
fn sequencer_deduplicates_scoped_sends_and_fences_old_holders() {
    let s = space(1);
    let d = device(2);
    let mut sequencer = Sequencer::new(
        s,
        Generation(1),
        d,
        SequencerConfig {
            queue_limit: 1,
            retry_after: DurationMs::from_secs(2),
            catch_up_threshold: 1,
        },
    );
    let input = SendRequest {
        sender_device: d,
        space: s,
        request: request(3),
        idempotency_key: IdempotencyKey([4; 16]),
        generation: Generation(1),
        holder: d,
        header_digest: header(5),
    };
    let first = sequencer.accept(at(10), input.clone()).unwrap();
    assert!(matches!(first, SequencerDecision::Accepted(_)));
    assert!(matches!(
        sequencer.accept(at(11), input.clone()),
        Ok(SequencerDecision::Deduplicated(_))
    ));
    let other = SendRequest {
        idempotency_key: IdempotencyKey([6; 16]),
        ..input
    };
    assert!(matches!(
        sequencer.accept(at(12), other.clone()).unwrap(),
        SequencerDecision::Overloaded {
            retry_after: DurationMs { .. },
            ..
        }
    ));
    assert_eq!(
        sequencer.advance_generation(Generation(2), device(7)),
        Ok(())
    );
    let stale = SendRequest {
        generation: Generation(1),
        holder: d,
        ..other
    };
    assert_eq!(
        sequencer.accept(at(13), stale).unwrap_err().outcome(),
        Outcome::Fenced
    );
}

#[test]
fn ancestry_and_request_lifecycle_apply_exact_windows() {
    let s = space(1);
    let root = request(2);
    let root_digest = rtk_proto::AncestryDigest::root(&s, &root);
    validate_ancestry(&s, &root, None, root_digest, 0, true, 8).unwrap();
    let child = request(3);
    let child_digest = rtk_proto::AncestryDigest::child(&root_digest, &child);
    validate_ancestry(
        &s,
        &child,
        Some(ParentAncestry {
            request: root,
            digest: root_digest,
            hop_count: 0,
        }),
        child_digest,
        1,
        false,
        8,
    )
    .unwrap();
    let mut lifecycle = RequestLifecycle::submit(root, at(0), at(1_000)).unwrap();
    assert_eq!(
        lifecycle
            .apply(LifecycleEvent::OperationalClose {
                reason: CloseReason::Completed,
                at: at(2)
            })
            .unwrap(),
        RequestState::OperationallyClosed
    );
    assert_eq!(
        lifecycle
            .apply(LifecycleEvent::Accept {
                evidence: AcceptanceEvidence {
                    reference: "proof".into()
                },
                at: at(3)
            })
            .unwrap(),
        RequestState::Accepted
    );
    let dispute_end = at(3).saturating_add(DISPUTE_WINDOW);
    lifecycle
        .tick(dispute_end.saturating_add(DurationMs::from_millis(1)))
        .unwrap();
    assert_eq!(lifecycle.state, RequestState::DisputeClosed);
    let timed = RequestLifecycle::submit(request(9), at(0), at(1)).unwrap();
    assert_eq!(timed.outcome_at(at(1)), Some(Outcome::TimedOut));
}

#[test]
fn claims_fence_stale_holders() {
    let mut claims = ClaimCoordinator::new(request(1));
    let a = claims
        .acquire(device(1), at(0), DurationMs::from_secs(1))
        .unwrap();
    assert_eq!(claims.check(device(1), a.claim_generation, at(500)), Ok(()));
    let b = claims
        .acquire(device(2), at(2_000), DurationMs::from_secs(1))
        .unwrap();
    assert!(b.claim_generation > a.claim_generation);
    assert_eq!(
        claims
            .check(device(1), a.claim_generation, at(2_001))
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(
        claims.check(device(2), b.claim_generation, at(2_001)),
        Ok(())
    );
}

#[test]
fn effect_machine_enforces_journal_first_and_e3_reconciliation() {
    let mut rng = SeededRng::from_u64(7);
    let key = EffectKey::generate(&mut rng);
    let sid = space(4);
    let rid = request(5);
    let effect = effect_id(&sid, &rid, b"step");
    let other = EffectKey::from_bytes(*key.expose_secret());
    assert_eq!(ext_key(&key, &effect, 0), ext_key(&other, &effect, 0));
    let commitment = derive_attempt_commitment(&key, "post", &true, &"sink", &effect).unwrap();
    let mut machine = EffectMachine::new(effect, rid, EffectClass::E3, E3Stance::AtMostOnce);
    let (_, denied) = machine
        .journal_attempt(
            AttemptId::from_bytes([1; 16]),
            device(1),
            Generation(1),
            at(0),
            commitment,
            true,
            JournalResult::Unavailable,
        )
        .unwrap();
    assert_eq!(denied, EffectDecision::NoCall(Outcome::JournalUnavailable));
    let (_, allowed) = machine
        .journal_attempt(
            AttemptId::from_bytes([1; 16]),
            device(1),
            Generation(1),
            at(1),
            commitment,
            true,
            JournalResult::Acknowledged,
        )
        .unwrap();
    assert_eq!(allowed, EffectDecision::CallAllowed);
    machine.call_started().unwrap();
    assert_eq!(
        machine.external_result(ExternalResult::Ambiguous).unwrap(),
        EffectDecision::NoCall(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(
        machine.reconcile(Resolution::ConfirmedNotDone).unwrap(),
        ReconcileDecision::Rerun { attempt_epoch: 1 }
    );
}

#[test]
fn classification_downgrades_short_e2_and_requires_duplicate_tolerance() {
    let short = OperationDescriptor::e2(
        "x",
        DurationMs::from_days(1),
        DurationMs::from_days(1),
        DurationMs::from_days(7),
    );
    assert_eq!(
        classify_operation(Some(&short)).unwrap(),
        EffectClassification::E3(E3Stance::AtMostOnce)
    );
    let bad = OperationDescriptor::e3(
        "x",
        E3Stance::AtLeastOnce,
        false,
        DurationMs::from_secs(1),
        DurationMs::from_secs(1),
    );
    assert_eq!(
        classify_operation(Some(&bad)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        classify_operation(None).unwrap(),
        EffectClassification::E3(E3Stance::AtMostOnce)
    );
}

#[test]
fn retry_uses_injected_rng_and_quarantines_then_dead_letters() {
    let policy = RetryPolicy {
        max_attempts: 2,
        poison_after: 3,
        ..RetryPolicy::default()
    };
    let mut rng = SeededRng::from_u64(11);
    assert!(matches!(
        retry_after(policy, 0, at(0), at(0), &mut rng).unwrap(),
        RetryDecision::RetryAt(_)
    ));
    assert_eq!(
        retry_after(policy, 3, at(0), at(0), &mut rng).unwrap(),
        RetryDecision::Quarantine
    );
    let expired = RetryPolicy {
        max_attempts: 2,
        poison_after: 100,
        horizon: DurationMs::from_secs(1),
        ..policy
    };
    assert_eq!(
        retry_after(expired, 1, at(2_000), at(0), &mut rng).unwrap(),
        RetryDecision::DeadLetter
    );
}

#[test]
fn register_cas_and_burn_fallback_are_sequenced() {
    let mut register = Register::new("status");
    register.write(Seq(1), b"one".to_vec(), None).unwrap();
    assert_eq!(
        register
            .write(Seq(2), b"bad".to_vec(), Some(Seq(0)))
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    register
        .write(Seq(2), b"two".to_vec(), Some(Seq(1)))
        .unwrap();
    register.burn(Seq(2)).unwrap();
    assert_eq!(register.current().unwrap().value, b"one");
}

#[test]
fn budget_reserves_max_and_keeps_ambiguous_cost_pending() {
    let prices = PriceTable {
        version: 1,
        input_price: 2,
        output_price: 3,
    };
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(10),
            max_output: Some(5),
            tool_cost: 4,
        },
        prices,
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    assert_eq!(cost.amount, 39);
    let mut ledger = BudgetLedger::new(
        "agent",
        BudgetMode::Strict,
        CredentialControl::Controlled,
        Some(100),
        Some(1),
    );
    ledger.reserve("r", "call", cost, at(0)).unwrap();
    assert_eq!(
        ledger
            .reserve("r2", "call", cost, at(0))
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    ledger.settle_ambiguous("r").unwrap();
    assert_eq!(
        ledger.reservation("r").unwrap().state,
        ReservationState::Disputed
    );
    ledger.reconcile("r", 10).unwrap();
    assert_eq!(ledger.reservation("r").unwrap().settled, 10);
}

#[test]
fn wake_grants_never_raise_and_endpoint_rechecks_role() {
    let grant = grant_wake(WakeGrantInput {
        requested: WakeLevel::Urgent,
        role_ceiling: WakeLevel::Urgent,
        consent_ceiling: WakeLevel::Normal,
        has_wake_right: true,
        has_interrupt_right: false,
        budget_available: true,
    })
    .unwrap();
    assert_eq!(grant.granted, WakeLevel::Normal);
    assert_eq!(
        grant.receipt_outcome(),
        Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RecipientPolicy)
        })
    );
    assert_eq!(
        endpoint_dispatch(
            WakeGrantInput {
                requested: WakeLevel::Urgent,
                role_ceiling: WakeLevel::Normal,
                consent_ceiling: WakeLevel::Urgent,
                has_wake_right: true,
                has_interrupt_right: false,
                budget_available: true
            },
            WakeLevel::Interrupt
        )
        .unwrap(),
        WakeLevel::Normal
    );
}

#[test]
fn egress_boundary_and_bridge_gates_are_fail_closed() {
    let registration = rtk_types::RegistrationId::from_bytes([8; 16]);
    let mut egress =
        EgressMachine::new(registration, [9; 32], EffectClass::E3, E3Stance::AtMostOnce);
    assert_eq!(
        egress.authorize(true, true, true, true, false, true, at(0)),
        AuthorizationDecision::Authorized
    );
    egress.journal_acknowledged().unwrap();
    egress.first_byte_written().unwrap();
    assert_eq!(
        egress.response(Some(503), true).unwrap(),
        EffectDecision::NoCall(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(
        bridge_gates(true, true, true, false, true, true)
            .unwrap_err()
            .outcome(),
        Outcome::BurnedBeforeDelivery
    );
}

#[test]
fn succession_requires_quorum_and_equivocation_is_detected() {
    let st = SuccessionStatement {
        space: space(1),
        new_holder: device(2),
        generation: Generation(2),
        anchor: Anchor {
            seq: Seq(3),
            hash: [4; 32],
        },
        eligible_signers: vec![principal(1), principal(2), principal(3)],
        signatures: vec![principal(1), principal(2)],
        quorum: 2,
    };
    st.verify(Generation(1), space(1)).unwrap();
    let mut detector = EquivocationDetector::default();
    detector.observe(Generation(1), Seq(1), [1; 32]).unwrap();
    assert_eq!(
        detector
            .observe(Generation(1), Seq(1), [2; 32])
            .unwrap_err()
            .outcome(),
        Outcome::Unknown
    );
    assert!(!Partition { has_quorum: false }.can_claim_or_grant());
}

#[test]
fn approvals_are_immutable_distinct_principals_and_reactions_have_no_authority() {
    let digest = ApprovalDigest([1; 32]);
    let mut book = ApprovalBook::default();
    let common = |principal| ApprovalEntry {
        digest,
        request_id: request(1),
        request_generation: Generation(1),
        op_id: "op".into(),
        args_digest: [2; 32],
        scope_digest: [3; 32],
        principal,
        decision: ApprovalDecision::Approve,
        not_before: at(0),
        expiry: at(100),
        consumed: false,
        revoked: false,
    };
    book.add(common(principal(1)));
    book.add(ApprovalEntry {
        digest: ApprovalDigest([2; 32]),
        ..common(principal(2))
    });
    assert!(book.threshold_met(at(1), request(1), Generation(1), "op", [2; 32], [3; 32], 2));
    book.consume(
        digest,
        at(1),
        request(1),
        Generation(1),
        "op",
        [2; 32],
        [3; 32],
    )
    .unwrap();
    assert!(!reaction_has_authority());
}

#[test]
fn cancellation_andon_notice_taint_and_derived_patterns_are_monotone() {
    let mut cancel = Cancellation::new(request(1));
    cancel.acknowledge().unwrap();
    cancel.stop().unwrap();
    cancel.cleanup().unwrap();
    let mut andon = Andon::default();
    andon.set(
        AndonTarget::Space,
        rtk_proto::AndonControl::PauseDispatch,
        true,
    );
    assert!(!andon.allows_dispatch(AndonTarget::Principal(principal(1))));
    let retention =
        RetentionClass::new(DurationMs::from_secs(1), Some(DurationMs::from_days(1))).unwrap();
    let source = MessageRef {
        space: space(1),
        seq: Seq(1),
        header_digest: header(1),
    };
    let summary = derive_summary([(source, retention, rtk_types::BurnClass::none())]).unwrap();
    assert!(summary.sources.contains(&source));
    assert!(matches!(
        cross_post_decision(
            rtk_types::Confidentiality::Sealed,
            rtk_types::Confidentiality::Transparent,
            true,
            false,
            false
        ),
        DerivationDecision::Refused(Outcome::PolicyDenied)
    ));
}

#[test]
fn delegation_constraints_and_workflow_unknown_block_dependents() {
    let mut chain = DelegationChain::root();
    let inherited = chain.attenuate([Constraint("space:s1".into())]);
    let mut child = inherited.clone();
    child.add([Constraint("budget:small".into())]);
    chain.validate_child(&child).unwrap();
    let mut dropped = InheritedConstraints::new();
    dropped.add([Constraint("budget:small".into())]);
    assert_eq!(
        chain.validate_child(&dropped).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );

    let mut workflow = Workflow::default();
    workflow
        .add_step(
            WorkflowStep {
                id: "a".into(),
                effect_class: EffectClass::E3,
                compensation: Some("undo-a".into()),
                request: request(1),
                state: WorkflowStepState::Pending,
            },
            [],
        )
        .unwrap();
    workflow
        .add_step(
            WorkflowStep {
                id: "b".into(),
                effect_class: EffectClass::E1,
                compensation: None,
                request: request(2),
                state: WorkflowStepState::Pending,
            },
            ["a".into()],
        )
        .unwrap();
    workflow.begin("a", true).unwrap();
    workflow
        .finish("a", Some(Outcome::OutcomeUnknown { reason: None }))
        .unwrap();
    assert_eq!(
        workflow.step("b").unwrap().state,
        WorkflowStepState::Blocked
    );
}

#[test]
fn evidence_journal_is_durable_deduplicated_and_restore_gated() {
    let scope = rtk_proto::Scope::Space(space(1));
    let mut journal = EvidenceJournal::new(scope, Generation(1), device(1));
    let event = rtk_proto::EvidenceEvent::ApprovalConsumption(rtk_proto::ApprovalConsumption {
        approval: ApprovalDigest([7; 32]),
        request_id: request(1),
        consumer: device(1),
        time: at(0),
    });
    let first = journal.append(Generation(1), device(1), &event).unwrap();
    assert!(matches!(first, JournalAppend::Committed(_)));
    assert!(matches!(
        journal.append(Generation(1), device(1), &event).unwrap(),
        JournalAppend::Deduplicated(_)
    ));
    journal.set_available(false);
    assert_eq!(
        journal
            .append(Generation(1), device(1), &event)
            .unwrap_err()
            .outcome(),
        Outcome::JournalUnavailable
    );
    assert_eq!(
        journal.restore_effect(true).unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
}

#[test]
fn commit_reveal_marks_non_openers_withheld() {
    let nonce = [8; 32];
    let mut round = CommitRevealRound::new(at(10), at(20)).unwrap();
    round
        .add_commitment(principal(1), commit(b"yes", &nonce), at(1))
        .unwrap();
    round.add_commitment(principal(2), [9; 32], at(2)).unwrap();
    round.begin_reveal(at(10)).unwrap();
    round
        .open(principal(1), b"yes".to_vec(), &nonce, at(11))
        .unwrap();
    round.close(at(20)).unwrap();
    assert_eq!(round.phase, RevealPhase::Closed);
    assert!(round.commitments.get(&principal(1)).unwrap().verified);
    assert!(round.commitments.get(&principal(2)).unwrap().withheld);
}
