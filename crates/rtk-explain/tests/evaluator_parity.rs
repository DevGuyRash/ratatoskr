mod common;
use common::*;
use proptest::prelude::*;
use rtk_delivery::*;
use rtk_explain::preflight::*;
use rtk_policy::{LinkRequest, LinkVerdict, RetrievalMode};
use rtk_proto::*;
use rtk_types::*;

fn link() -> LinkRequest {
    LinkRequest {
        level: LinkLevel::L1,
        reader: ReachClass::R3,
        expiry: Some(Timestamp::from_millis(9_000)),
        now: now(),
        author_allows: true,
        ..Default::default()
    }
}
fn gate(result: std::result::Result<(), Outcome>) -> Decision {
    result.map_or_else(Decision::Refused, |()| Decision::Allowed)
}
fn approval_input(a: &Action) -> ApprovalInput {
    ApprovalInput {
        context: ApprovalContext {
            space: a.operation.space.unwrap(),
            policy_generation: Generation(1),
            op: a.operation.op.clone(),
            args: a.operation.args.clone(),
            scope: ApprovalScope::Resolved(vec![]),
            request: RequestId::from_bytes([1; 16]),
            request_generation: Generation(1),
            named_approvers: [principal(2)].into(),
            threshold: 1,
            authority: Ok(()),
            human_required: false,
        },
        candidates: vec![],
        policy_context: rtk_policy::ApprovalContext {
            distinct_approvers: 0,
            approval_policy_generation: 1,
            current_policy_generation: 1,
        },
        decision_digest: [1; 32],
    }
}

fn signed_approver(input: &ApprovalInput, signer: PrincipalId, seed: u64) -> ApprovalCandidate {
    let mut rng = rtk_crypto::SeededRng::from_u64(seed);
    let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let c = &input.context;
    let approval = Approval {
        space_id: c.space,
        policy_generation: c.policy_generation,
        op_id: c.op.clone(),
        op_digest: operation_digest(&c.op, &c.args).unwrap(),
        args_digest: args_digest(&c.args).unwrap(),
        scope_digest: c.scope.digest().unwrap(),
        request_id: c.request,
        request_generation: c.request_generation,
        approver_principal: signer,
        decision: rtk_proto::ApprovalDecision::Approve,
        not_before: now(),
        expiry: Timestamp::from_millis(9000),
    };
    ApprovalCandidate {
        approval: Signed::sign(approval, &key).unwrap(),
        key: key.verifying_key(),
        principal: signer,
        bridge_asserted: false,
        standing_fresh: true,
        ceremony_confirmed: true,
        separation: ControllerSeparation::Cc2,
        human: true,
    }
}

#[test]
fn space_human_approval_refusals_survive_registry_threshold_checks() {
    let mut s = snapshot();
    let mut a = action();
    a.operation.op = "test.approved".into();
    a.recipients.clear();
    a.kind = ActionKind::Operation;
    s.registry
        .register(
            rtk_policy::OperationDescriptor::new(
                "test.approved",
                "test/1",
                [],
                OpClass::Act,
                EffectClass::E1,
                E3Stance::AtMostOnce,
                true,
                false,
            )
            .unwrap(),
        )
        .unwrap();
    let mut input = approval_input(&a);
    input.context.human_required = true;
    input.context.threshold = 2;
    input.context.named_approvers.insert(principal(3));
    input.candidates = vec![
        signed_approver(&input, principal(2), 80),
        signed_approver(&input, principal(3), 81),
    ];
    for expected in [Outcome::CeremonyRequired, Outcome::SeparationRequired] {
        input.candidates[0].ceremony_confirmed = expected != Outcome::CeremonyRequired;
        input.candidates[0].separation = if expected == Outcome::SeparationRequired {
            ControllerSeparation::Cc3
        } else {
            ControllerSeparation::Cc2
        };
        let execution = s
            .approvals
            .evaluate(&input.context, &input.candidates, s.now)
            .unwrap_err()
            .outcome();
        assert_eq!(execution, expected);
        a.approval = Some(input.clone());
        assert_eq!(
            evaluate(&s, &a).effect.approval,
            Decision::Refused(expected)
        );
    }
    input.candidates[0].separation = ControllerSeparation::Cc2;
    a.approval = Some(input.clone());
    let report = evaluate(&s, &a);
    assert_eq!(report.effect.required_approvers, 2);
    assert!(report.effect.ceremony_required);
    assert_eq!(report.decision, Decision::Allowed);
    // Multiple signing devices for one principal never satisfy a two-principal threshold.
    input.candidates[1] = signed_approver(&input, principal(2), 82);
    a.approval = Some(input);
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::PolicyDenied)
    );
}
#[test]
fn link_creation_refusals_match_reader_capability_and_driver_contract() {
    for (request, expected) in [
        (
            LinkRequest {
                reader: ReachClass::R0,
                ..link()
            },
            Outcome::UnsupportedForReachClass,
        ),
        (
            LinkRequest {
                level: LinkLevel::L2,
                reader: ReachClass::R1,
                ..link()
            },
            Outcome::UnsupportedForReachClass,
        ),
        (
            LinkRequest {
                level: LinkLevel::L3,
                reader: ReachClass::R1,
                gateway: None,
                ..link()
            },
            Outcome::PolicyDenied,
        ),
        (
            LinkRequest {
                level: LinkLevel::L3,
                holder_bound: true,
                ..link()
            },
            Outcome::PolicyDenied,
        ),
        (
            LinkRequest {
                creator_present: false,
                ..link()
            },
            Outcome::PolicyDenied,
        ),
        (
            LinkRequest {
                retrieval: RetrievalMode::Once,
                get_only_reader: true,
                ..link()
            },
            Outcome::UnsupportedForReachClass,
        ),
        (
            LinkRequest {
                creator_capability_expires: Some(now()),
                ..link()
            },
            Outcome::PolicyDenied,
        ),
    ] {
        let mut a = action();
        a.kind = ActionKind::Link(request);
        let report = evaluate(&snapshot(), &a);
        assert_eq!(report.decision, Decision::Refused(expected));
    }
}

#[test]
fn link_expiry_is_checked_at_the_named_snapshot_time() {
    let mut s = snapshot();
    let mut a = action();
    a.kind = ActionKind::Link(link());
    s.now = Timestamp::from_millis(10_000);
    let mut execution_request = link();
    execution_request.now = s.now;
    let expected = rtk_policy::evaluate_link(&s.registry, &execution_request)
        .unwrap_err()
        .outcome();
    assert_eq!(evaluate(&s, &a).action, Decision::Refused(expected));
}
#[test]
fn space_approval_requirement_is_not_ignored_by_an_ordinary_operation() {
    let s = snapshot();
    let mut a = action();
    a.approval = Some(approval_input(&a));
    assert!(
        s.approvals
            .evaluate(&a.approval.as_ref().unwrap().context, &[], s.now)
            .is_err()
    );
    let report = evaluate(&s, &a);
    assert_eq!(report.decision, Decision::Refused(Outcome::PolicyDenied));
    assert_eq!(report.effect.required_approvers, 1);
}

#[test]
fn outbound_pending_and_placeholder_routes_retain_their_meaning() {
    let s = snapshot();
    let mut a = action();
    a.kind = ActionKind::Webhook(EgressAuthorization {
        registration: Ok(()),
        approval: Ok(()),
        per_principal_burn: false,
        author_consent: Err(Outcome::PolicyStaleSyncRequired),
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        network: Ok(()),
    });
    let report = evaluate(&s, &a);
    assert_eq!(
        serde_json::to_value(&report.decision).unwrap(),
        serde_json::json!({"deferred": "policy-stale: sync required"})
    );
    a.kind = ActionKind::Bridge {
        authorization: BridgeAuthorization {
            attachment: Ok(()),
            approval: Ok(()),
            operator_declared: true,
            direct_space: false,
            secret: true,
            per_principal_burn: false,
            consent: Ok(()),
            burn: Ok(()),
            authority: Ok(()),
            network: Ok(()),
            relay_header_protection: true,
        },
        relay_sealed: false,
    };
    assert_eq!(
        serde_json::to_value(evaluate(&s, &a).decision).unwrap(),
        serde_json::json!({"placeholder": "policy-denied"})
    );
}

proptest! {
    #[test]
    fn link_rule_parity(flags in any::<[bool; 9]>()) {
        let s = snapshot();
        let request = LinkRequest { contains_secret: flags[0], contains_view_once: flags[1], secret_in_query: flags[2],
            credential_in_path: flags[3], passphrase_only: flags[4], passphrase_outside_identity: flags[5],
            through_shortener: flags[6], consuming_get: flags[7], action_link: flags[8], ..link() };
        let execution = rtk_policy::evaluate_link(&s.registry, &request);
        let mut a = action();
        a.kind = ActionKind::Link(request);
        let r = evaluate(&s, &a);
        let expected = match execution {
            Ok(ref d) => { prop_assert_eq!(&d.verdict, &LinkVerdict::SafeOnOpeningPath); Decision::Allowed },
            Err(e) => Decision::Refused(e.outcome()),
        };
        prop_assert_eq!(r.decision, expected);
    }

    #[test]
    fn outbound_decision_parity(domain in 0u8..3, failed in 0u8..10, stale in any::<bool>()) {
        let s = snapshot();
        let mut a = action();
        let outcome = if stale { Outcome::PolicyStaleSyncRequired } else { Outcome::PolicyDenied };
        let check = |n| if failed == n { Err(outcome.clone()) } else { Ok(()) };
        let expected = match domain {
            0 => {
                let input = EgressAuthorization { registration: check(0), approval: check(1), per_principal_burn: failed == 2,
                    author_consent: check(3), authority: check(4), budget: check(5), burn: check(6), network: check(7) };
                let result = authorize_egress(&input);
                a.kind = ActionKind::Webhook(input);
                match result { AuthorizationDecision::Authorized => Decision::Allowed,
                    AuthorizationDecision::Deferred(o) => Decision::Deferred(o), AuthorizationDecision::Rejected(o) => Decision::Refused(o) }
            },
            1 => {
                let input = BridgeAuthorization { attachment: check(0), approval: check(1), operator_declared: failed != 2,
                    direct_space: failed == 3, secret: failed == 4, per_principal_burn: failed == 5, consent: check(6),
                    burn: check(7), authority: check(8), network: Ok(()), relay_header_protection: failed != 9 };
                let result = bridge_route(&input, true);
                a.kind = ActionKind::Bridge { authorization: input, relay_sealed: true };
                match result { BridgeRoute::Content => Decision::Allowed, BridgeRoute::NotBridged(o) => Decision::Refused(o), BridgeRoute::Placeholder(o) => Decision::Placeholder(o) }
            },
            _ => {
                let input = NotifyAuthorization { registration: check(0), space_policy: check(1), event_opted_in: failed != 2, burn: check(3) };
                let result = authorize_notify(&input).map_err(|e| e.outcome());
                a.kind = ActionKind::Notify(input);
                gate(result)
            }
        };
        let before = format!("{s:?}").into_bytes();
        prop_assert_eq!(evaluate(&s, &a).decision, expected);
        prop_assert_eq!(before, format!("{s:?}").into_bytes());
    }
}

#[test]
fn signed_template_preview_and_tampering_match_execution() {
    let s = snapshot();
    let mut a = action();
    let mut rng = rtk_crypto::SeededRng::from_u64(14);
    let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::ReleaseSigner);
    let template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team)
        .sign(&key)
        .unwrap();
    let rights = [rtk_policy::Right::new("send").unwrap()].into();
    let controller = rtk_policy::ControllerProfile {
        key_count: 2,
        separation: ControllerSeparation::Cc2,
    };
    a.kind = ActionKind::Template {
        document: Box::new(template.clone()),
        publisher_key: key.verifying_key(),
        rights,
        controller,
    };
    let report = evaluate(&s, &a);
    assert_eq!(report.decision, Decision::Allowed);
    assert_eq!(
        report.template.unwrap(),
        template
            .load(&key.verifying_key(), s.now)
            .unwrap()
            .preview()
    );
    if let ActionKind::Template { document, .. } = &mut a.kind {
        document.policy.confidentiality = Confidentiality::Transparent;
    }
    let ActionKind::Template { document, .. } = &a.kind else {
        panic!()
    };
    let refused = document
        .load(&key.verifying_key(), s.now)
        .unwrap_err()
        .outcome();
    assert_eq!(evaluate(&s, &a).decision, Decision::Refused(refused));
}

#[test]
fn label_evaluator_bound_failures_also_name_unavailable_guarantees() {
    let mut s = snapshot();
    s.labels.inputs.kt.required_witnesses = 1;
    let report = evaluate(&s, &action());
    assert!(
        report
            .labels
            .decision
            .unavailable_bounds
            .contains(&Param::KtWitnessK)
    );
    assert!(
        report
            .unavailable_guarantees
            .iter()
            .any(|r| r.as_ref().is_ok_and(|v| v
                .unavailable
                .as_ref()
                .and_then(|u| u.outcome.as_ref())
                == Some(&Outcome::BoundViolated {
                    parameter: Param::KtWitnessK
                })))
    );
}

proptest! {
    #[test]
    fn claims_and_budget_reservations_match_execution_without_consuming(quorum in any::<bool>(), budget_capacity in 0u64..100, cost_units in 1u64..100) {
        let mut s = snapshot();
        let mut a = action();
        let request = RequestId::from_bytes([1;16]);
        let holder = DeviceId::from_bytes([2;16]);
        let mut claim = ClaimCoordinator::new(request);
        claim.set_quorum(if quorum { QuorumStatus::Established } else { QuorumStatus::Lost });
        let lease = DurationMs::from_secs(30);
        let expected = gate(claim.clone().acquire(holder, s.now, lease).map(|_| ()).map_err(|e| e.outcome()));
        s.claims.insert(request, claim);
        a.kind = ActionKind::Claim { request, holder, lease };
        let before = format!("{s:?}").into_bytes();
        prop_assert_eq!(evaluate(&s, &a).decision, expected);
        prop_assert_eq!(before, format!("{s:?}").into_bytes());
        let ledger = BudgetId([1;16]);
        let budget = BudgetLedger::new(ledger, BudgetMode::Strict, CredentialControl::Controlled, budget_capacity, 1);
        let maximum = defensible_maximum(CostInput { max_input: Some(0), max_output: Some(cost_units), provider_output_cap: true, tool_cost: Some(0) },
            Some(PriceTable { version: Generation(1), input_price: 1, output_price: 1 }), BudgetMode::Strict).unwrap().unwrap();
        let attempt = AttemptId::from_bytes([2;16]);
        let effect = EffectId::from_bytes([3;32]);
        let expected = gate(budget.clone().reserve(attempt, effect, maximum, Ok(()), s.now).map(|_| ()).map_err(|e| e.outcome()));
        s.budgets.insert(ledger, budget);
        a.kind = ActionKind::ReserveBudget { ledger, attempt, effect, maximum };
        let before = format!("{s:?}").into_bytes();
        prop_assert_eq!(evaluate(&s, &a).decision, expected);
        prop_assert_eq!(before, format!("{s:?}").into_bytes());
        prop_assert!(s.budgets[&ledger].reservation(attempt).is_none());
        prop_assert!(matches!(s.claims[&request].state(), ClaimState::Unclaimed));
    }
}

#[test]
fn pairing_uses_the_builds_exact_identity_refusal() {
    let mut a = action();
    a.kind = ActionKind::Pairing;
    assert_eq!(
        evaluate(&snapshot(), &a).decision,
        Decision::Refused(rtk_identity::pairing().unwrap_err().outcome())
    );
}

#[test]
fn approval_preflight_never_consumes_and_preserves_expiry_and_ceremony_refusals() {
    let mut s = snapshot();
    let mut a = action();
    let mut input = approval_input(&a);
    let mut rng = rtk_crypto::SeededRng::from_u64(98);
    let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let c = &input.context;
    let approval = Approval {
        space_id: c.space,
        policy_generation: c.policy_generation,
        op_id: c.op.clone(),
        op_digest: operation_digest(&c.op, &c.args).unwrap(),
        args_digest: args_digest(&c.args).unwrap(),
        scope_digest: c.scope.digest().unwrap(),
        request_id: c.request,
        request_generation: c.request_generation,
        approver_principal: principal(2),
        decision: rtk_proto::ApprovalDecision::Approve,
        not_before: now(),
        expiry: Timestamp::from_millis(9000),
    };
    let signed = Signed::sign(approval, &key).unwrap();
    let digest = signed.digest().unwrap();
    input.candidates.push(ApprovalCandidate {
        approval: signed,
        key: key.verifying_key(),
        principal: principal(2),
        bridge_asserted: false,
        standing_fresh: true,
        ceremony_confirmed: true,
        separation: ControllerSeparation::Cc2,
        human: true,
    });
    // The action binds the signed operation, regardless of a caller-supplied context.
    input.context.op = "wrong.operation".into();
    input.context.args = vec![7];
    a.approval = Some(input);
    let before = format!("{s:?}").into_bytes();
    assert_eq!(evaluate(&s, &a).decision, Decision::Allowed);
    assert!(!s.approvals.consumed(digest));
    assert_eq!(before, format!("{s:?}").into_bytes());
    s.now = Timestamp::from_millis(9000);
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::PolicyDenied)
    );
    s.now = now();
    let input = a.approval.as_mut().unwrap();
    input.context.human_required = true;
    input.candidates[0].ceremony_confirmed = false;
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::CeremonyRequired)
    );
    let input = a.approval.as_mut().unwrap();
    input.candidates[0].ceremony_confirmed = true;
    input.candidates[0].separation = ControllerSeparation::Cc3;
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::SeparationRequired)
    );
}

fn admission() -> rtk_identity::AdmissionRequest {
    use rtk_identity::{
        AdmissionRight, CommitterAdmission, DeviceSet, KtAdmissionEvidence, MembershipLock,
        SpaceLabel, VerifiedJoinConsent,
    };
    let mut rng = rtk_crypto::SeededRng::from_u64(124);
    let first_key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let first = DeviceId::from_bytes([1; 16]);
    let candidate = DeviceId::from_bytes([2; 16]);
    let space = SpaceId::from_bytes([1; 16]);
    let certificate = |device, device_key| DeviceCertificate {
        device,
        principal: principal(2),
        device_key,
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(first),
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let signed_first =
        Signed::sign(certificate(first, first_key.verifying_key()), &first_key).unwrap();
    let set =
        DeviceSet::from_initial(signed_first.clone(), &first_key.verifying_key(), None).unwrap();
    let candidate_cert = certificate(candidate, key.verifying_key());
    let signed_candidate = Signed::sign(candidate_cert.clone(), &first_key).unwrap();
    let mut candidate_set = set.clone();
    let evidence = rtk_identity::DeviceProof::direct(&signed_candidate, &key).unwrap();
    candidate_set
        .admit_certificate(
            signed_candidate.clone(),
            &first_key.verifying_key(),
            &evidence,
            now(),
        )
        .unwrap();
    let package = KeyPackageRef([3; 32]);
    let consent = rtk_identity::sign_join_consent(
        JoinConsent {
            space,
            key_package_ref: package,
            inviter_principal: principal(1),
            expiry: Timestamp::from_millis(9000),
            redemption: None,
        },
        &key,
    )
    .unwrap();
    let consent = VerifiedJoinConsent::verify(
        &consent,
        &candidate_cert,
        space,
        package,
        principal(1),
        now(),
    )
    .unwrap();
    let committer = Signed::sign(
        CommitterAdmission {
            space,
            candidate_principal: principal(2),
            committer_principal: principal(2),
            committer: first,
            right: AdmissionRight::Invite,
            key_package_ref: package,
            policy_generation: 1,
        },
        &first_key,
    )
    .unwrap();
    rtk_identity::AdmissionRequest {
        certificate: signed_candidate,
        certificate_signer: first_key.verifying_key(),
        device_set: candidate_set,
        kt: KtAdmissionEvidence {
            device: candidate,
            device_key: key.verifying_key(),
            head_at: now(),
            witness_operators: vec!["first".into(), "second".into()],
            host_operator: None,
            identity_authority_operator: None,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer,
        policy_generation: 1,
        committer_device_set: set,
        committer_certificate: signed_first,
        committer_device_key: first_key.verifying_key(),
        label: SpaceLabel::HostConfidential,
        lock: MembershipLock::Pair {
            first: principal(1),
            second: principal(2),
        },
        space,
        key_package_ref: package,
        inviter_principal: principal(1),
        join_consent: Some(consent),
        sequenced_at: now(),
    }
}
#[test]
fn admission_checks_a_through_f_and_success_use_identity_evaluator() {
    let mut s = snapshot();
    let policy = rtk_identity::EndpointAdmissionPolicy {
        space: SpaceId::from_bytes([1; 16]),
        generation: 1,
        members: [(DeviceId::from_bytes([1; 16]), principal(2))].into(),
        invite_holders: [principal(2)].into(),
        admit_holders: Default::default(),
        approved_joins: Default::default(),
        auto_admit: Default::default(),
    };
    s.admission_policy = Some(policy.clone());
    let valid = admission();
    assert!(rtk_identity::validate_add_commit(&valid, &policy, s.now).is_ok());
    for failure in 0..7 {
        let mut request = valid.clone();
        match failure {
            0 => request.certificate.signature = rtk_crypto::Signature::from_bytes(&[0; 64]),
            1 => request.kt.witness_operators.clear(),
            2 => request.committer.signature = rtk_crypto::Signature::from_bytes(&[0; 64]),
            3 => request.join_consent = None,
            4 => request.lock = rtk_identity::MembershipLock::Solo(principal(7)),
            5 => request.witness_k = 1,
            _ => {}
        }
        let expected = gate(
            rtk_identity::validate_add_commit(&request, &policy, s.now)
                .map(|_| ())
                .map_err(|e| e.outcome()),
        );
        let mut a = action();
        a.kind = ActionKind::Admission(Box::new(request));
        let before = format!("{s:?}").into_bytes();
        assert_eq!(evaluate(&s, &a).decision, expected);
        assert_eq!(before, format!("{s:?}").into_bytes());
    }
    let mut a = action();
    a.kind = ActionKind::Admission(Box::new(valid));
    s.admission_policy.as_mut().unwrap().invite_holders.clear();
    assert_eq!(
        evaluate(&s, &a).decision,
        Decision::Refused(Outcome::NotAdmitted)
    );
    s.admission_policy = None;
    assert_eq!(
        evaluate(&s, &a).decision,
        Decision::Unknown(NotEvaluatedReason::MissingAdmissionSnapshot)
    );
}

#[test]
fn a_ceremony_without_an_approval_threshold_still_requires_human_input() {
    let mut s = snapshot();
    let mut a = action();
    a.operation = rtk_policy::OperationRequest::new("test.ceremony", vec![]);
    a.operation.space = Some(SpaceId::from_bytes([1; 16]));
    a.recipients.clear();
    a.kind = ActionKind::Operation;
    s.registry
        .register(
            rtk_policy::OperationDescriptor::new(
                "test.ceremony",
                "test/1",
                [],
                OpClass::Act,
                EffectClass::E3,
                E3Stance::AtMostOnce,
                false,
                true,
            )
            .unwrap(),
        )
        .unwrap();
    let report = evaluate(&s, &a);
    assert_eq!(report.effect.approval_requirement.threshold, 0);
    assert_eq!(
        report.effect.approval,
        Decision::Refused(Outcome::CeremonyRequired)
    );
    assert_eq!(
        report.decision,
        Decision::Refused(Outcome::CeremonyRequired)
    );
}

#[test]
fn registry_ceremony_separation_objection_and_stale_approval_gates_are_preserved() {
    let mut s = snapshot();
    let mut a = action();
    a.operation = rtk_policy::OperationRequest::new("test.critical", vec![]);
    a.operation.space = Some(SpaceId::from_bytes([1; 16]));
    a.recipients.clear();
    a.kind = ActionKind::Operation;
    s.registry
        .register(
            rtk_policy::OperationDescriptor::new(
                "test.critical",
                "test/1",
                [],
                OpClass::Act,
                EffectClass::E3,
                E3Stance::AtMostOnce,
                true,
                true,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::CeremonyRequired)
    );
    let mut input = approval_input(&a);
    assert!(!input.context.human_required);
    let mut candidate = signed_approver(&input, principal(2), 92);
    candidate.ceremony_confirmed = false;
    input.candidates.push(candidate);
    a.approval = Some(input);
    let report = evaluate(&s, &a);
    assert!(report.effect.ceremony_required);
    assert_eq!(
        report.effect.approval,
        Decision::Refused(Outcome::CeremonyRequired)
    );
    assert_eq!(
        report.decision,
        Decision::Refused(Outcome::CeremonyRequired)
    );
    a.approval.as_mut().unwrap().candidates[0].ceremony_confirmed = true;
    assert_eq!(evaluate(&s, &a).decision, Decision::Allowed);
    s.authority.approval_profile.ceremony_completed = false;
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::CeremonyRequired)
    );
    s.authority.approval_profile.separation = ControllerSeparation::Cc3;
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::SeparationRequired)
    );
    s.authority.approval_profile.separation = ControllerSeparation::Cc2;
    s.authority.approval_profile.ceremony_completed = true;
    s.authority.approval_profile.controller_keys = 1;
    let report = evaluate(&s, &a);
    assert!(report.effect.approval_requirement.high_risk);
    assert!(report.effect.ceremony_required);
    assert!(
        serde_json::to_value(&report.effect.approval)
            .unwrap()
            .get("objection-window")
            .is_some()
    );
    a.approval
        .as_mut()
        .unwrap()
        .policy_context
        .current_policy_generation = 2;
    assert_eq!(
        evaluate(&s, &a).effect.approval,
        Decision::Refused(Outcome::PolicyInputStale)
    );
}

proptest! {
    #[test]
    fn effect_class_and_stance_match_execution(class in 0u8..3, strong_internal in any::<bool>(), durable_keys in any::<bool>(), lookup in any::<bool>(), retention_days in 0u64..40, at_least_once in any::<bool>(), duplicate_tolerant in any::<bool>()) {
        let mut s = snapshot();
        let mut a = action();
        a.operation = rtk_policy::OperationRequest::new("test.effect", vec![]);
        a.recipients.clear();
        a.kind = ActionKind::Operation;
        let class = [EffectClass::E1, EffectClass::E2, EffectClass::E3][usize::from(class)];
        let stance = if at_least_once { E3Stance::AtLeastOnce } else { E3Stance::AtMostOnce };
        let mut descriptor = rtk_policy::OperationDescriptor::new("test.effect", "test/1", [], OpClass::Act, class, stance, false, false).unwrap();
        descriptor.external_retention_window = Some(DurationMs::from_days(retention_days));
        a.effect.internal_transaction_dedup_fence = strong_internal;
        a.effect.durable_external_keys = durable_keys;
        a.effect.external_lookup = lookup;
        a.effect.duplicate_tolerant = duplicate_tolerant;
        let mut execution_input = a.effect;
        execution_input.class = Some(descriptor.effect_class);
        execution_input.stance = descriptor.e3_stance;
        execution_input.external_retention = descriptor.external_retention_window.unwrap();
        let expected = classify_operation(Some(execution_input)).map_err(|e| e.outcome());
        s.registry.register(descriptor).unwrap();
        let report = evaluate(&s, &a);
        prop_assert_eq!(&report.effect.classification, &expected);
        prop_assert_eq!(report.decision, gate(expected.map(|_| ())));
    }
}
