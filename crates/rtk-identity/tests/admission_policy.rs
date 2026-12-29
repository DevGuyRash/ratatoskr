use proptest::prelude::*;
use rtk_identity::*;
use rtk_types::{DeviceId, HasOutcome, PrincipalId, ProposalId, SpaceId};

fn admission_fixture() -> (AdmissionRequest, EndpointAdmissionPolicy, SigningKey) {
    use rtk_types::{ClientClass, DurationMs, KeyCustody, Timestamp};
    let (mut policy, mut claim, package) = policy();
    claim.right = AdmissionRight::Invite;
    policy.invite_holders.insert(claim.committer_principal);
    let mut rng = rtk_crypto::SeededRng::from_u64(903);
    let committer = SigningKey::generate(&mut rng, KeyClass::Device);
    let candidate = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = DeviceId::from_bytes([9; 16]);
    let cert = |principal, device, key: &SigningKey| {
        Signed::sign(
            DeviceCertificate {
                principal,
                device,
                device_key: key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: Timestamp::from_millis(1),
            },
            key,
        )
        .unwrap()
    };
    let certificate = cert(claim.candidate_principal, device, &candidate);
    let committer_certificate = cert(claim.committer_principal, claim.committer, &committer);
    let consent = sign_join_consent(
        JoinConsent {
            space: policy.space,
            key_package_ref: package,
            inviter_principal: claim.committer_principal,
            expiry: Timestamp::from_millis(1000),
            redemption: None,
        },
        &candidate,
    )
    .unwrap();
    let request = AdmissionRequest {
        device_set: DeviceSet::from_initial(certificate.clone(), &candidate.verifying_key(), None)
            .unwrap(),
        certificate_signer: candidate.verifying_key(),
        kt: KtAdmissionEvidence {
            device,
            device_key: candidate.verifying_key(),
            head_at: Timestamp::from_millis(2),
            witness_operators: vec!["one".into(), "two".into()],
            host_operator: None,
            identity_authority_operator: None,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer: Signed::sign(claim.clone(), &committer).unwrap(),
        policy_generation: 7,
        committer_device_set: DeviceSet::from_initial(
            committer_certificate.clone(),
            &committer.verifying_key(),
            None,
        )
        .unwrap(),
        committer_certificate,
        committer_device_key: committer.verifying_key(),
        label: SpaceLabel::HostConfidential,
        lock: MembershipLock::None,
        space: policy.space,
        key_package_ref: package,
        inviter_principal: claim.committer_principal,
        join_consent: Some(
            VerifiedJoinConsent::verify(
                &consent,
                &certificate.statement,
                policy.space,
                package,
                claim.committer_principal,
                Timestamp::from_millis(2),
            )
            .unwrap(),
        ),
        sequenced_at: Timestamp::from_millis(2),
        certificate,
    };
    (request, policy, committer)
}

#[test]
fn platform_only_user_has_no_leaf_in_an_unlinked_bridged_pair() {
    use rtk_types::Timestamp;
    let (mut request, policy, _) = admission_fixture();
    let bridge = request.committer.statement.committer_principal;
    let counterpart = request.certificate.statement.principal;
    request.lock = MembershipLock::UnlinkedBridgedPair {
        bridge,
        counterpart,
    };
    assert!(request.lock.permits(bridge));
    assert!(request.lock.permits(counterpart));
    assert!(!request.lock.permits(PrincipalId::from_bytes([99; 16])));
    assert!(validate_add_commit(&request, &policy, Timestamp::from_millis(3)).is_ok());
    for lock in [
        MembershipLock::UnlinkedBridgedPair {
            bridge,
            counterpart: PrincipalId::from_bytes([99; 16]),
        },
        MembershipLock::UnlinkedBridgedPair {
            bridge,
            counterpart: bridge,
        },
        // The legacy three-principal contract is unchanged.
        MembershipLock::BridgedPair {
            parties: [bridge, counterpart].into(),
        },
    ] {
        request.lock = lock;
        assert_eq!(
            validate_add_commit(&request, &policy, Timestamp::from_millis(3)),
            Err(IdentityError::AdmissionRejected {
                check: AdmissionCheck::MembershipCriteria
            })
        );
    }
}

#[test]
fn p2_admission_uses_role_facts_at_sequencing_and_distinguishes_missing_policy() {
    use rtk_types::{HasOutcome, Timestamp};
    let (mut request, mut policy, key) = admission_fixture();
    policy.generation = 8; // An unrelated policy edit was sequenced before the Add.
    let before = (request.clone(), policy.clone());
    assert!(validate_add_commit(&request, &policy, Timestamp::from_millis(3)).is_ok());
    assert_eq!((request.clone(), policy.clone()), before);
    policy.invite_holders.clear();
    let before = (request.clone(), policy.clone());
    let error = validate_add_commit(&request, &policy, Timestamp::from_millis(3)).unwrap_err();
    assert_eq!(
        error,
        IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight
        }
    );
    assert_eq!(error.outcome().to_string(), "not-admitted");
    assert_eq!((request.clone(), policy.clone()), before);
    policy.generation = 7;
    request.policy_generation = 8;
    request.committer.statement.policy_generation = 8;
    request.committer = Signed::sign(request.committer.statement, &key).unwrap();
    let before = (request.clone(), policy.clone());
    let error = validate_add_commit(&request, &policy, Timestamp::from_millis(3)).unwrap_err();
    assert_eq!(error.outcome().to_string(), "policy-input-stale");
    assert_eq!((request, policy), before);
}

fn policy() -> (EndpointAdmissionPolicy, CommitterAdmission, KeyPackageRef) {
    let space = SpaceId::from_bytes([1; 16]);
    let principal = PrincipalId::from_bytes([2; 16]);
    let device = DeviceId::from_bytes([3; 16]);
    (
        EndpointAdmissionPolicy {
            space,
            generation: 7,
            members: [(device, principal)].into_iter().collect(),
            invite_holders: Default::default(),
            admit_holders: [principal].into_iter().collect(),
            approved_joins: Default::default(),
            auto_admit: Default::default(),
        },
        CommitterAdmission {
            space,
            candidate_principal: PrincipalId::from_bytes([4; 16]),
            committer_principal: principal,
            committer: device,
            right: AdmissionRight::Admit,
            key_package_ref: KeyPackageRef([5; 32]),
            policy_generation: 7,
        },
        KeyPackageRef([5; 32]),
    )
}

#[test]
fn approval_to_admit_a_newcomer_does_not_authorize_leaf_replacement() {
    let (mut request, mut policy, key) = admission_fixture();
    let candidate = &request.certificate.statement;
    policy.members.insert(candidate.device, candidate.principal);
    policy
        .approved_joins
        .insert((candidate.principal, request.key_package_ref.0));
    let now = rtk_types::Timestamp::from_millis(3);
    validate_add_commit(&request, &policy, now).unwrap();
    request.committer.statement.right = AdmissionRight::Admit;
    request.committer = Signed::sign(request.committer.statement, &key).unwrap();
    assert!(matches!(
        validate_add_commit(&request, &policy, now),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight
        })
    ));
}

#[test]
fn admit_and_auto_admit_require_exact_local_approval_and_current_membership() {
    let (mut policy, mut claim, package) = policy();
    assert!(!policy.permits(&claim, package, 7));
    policy
        .approved_joins
        .insert((claim.candidate_principal, package.0));
    assert!(policy.permits(&claim, package, 7));
    assert!(!policy.permits(&claim, KeyPackageRef([6; 32]), 7));
    claim.right = AdmissionRight::AutoAdmit;
    assert!(!policy.permits(&claim, package, 7));
    policy
        .auto_admit
        .insert((claim.committer, claim.candidate_principal, package.0));
    assert!(policy.permits(&claim, package, 7));
    policy.members.clear();
    assert!(!policy.permits(&claim, package, 7));
    claim.candidate_principal = claim.committer_principal;
    policy
        .auto_admit
        .insert((claim.committer, claim.candidate_principal, package.0));
    assert!(policy.permits(&claim, package, 7));
    claim.committer = DeviceId::from_bytes([99; 16]);
    assert!(!policy.permits(&claim, package, 7));
}

#[test]
fn an_agent_can_clear_only_the_expansion_its_current_policy_allowed() {
    let space = SpaceId::from_bytes([1; 16]);
    let proposal = ProposalId::from_bytes([8; 16]);
    let old = SendSnapshot {
        membership_generation: 1,
        destination_generation: 1,
    };
    let current = SendSnapshot {
        membership_generation: 2,
        destination_generation: 3,
    };
    assert_eq!(
        pre_send_check(old, current, ExpansionPolicy::Hold),
        PreSendDecision::Paused
    );
    let mut approval = AgentExpansionApproval {
        space,
        snapshot: current,
        policy_generation: 4,
        decision: rtk_proto::ConsentDecision::Allow,
    };
    let acknowledged =
        confirm_expansion_by_policy(PrincipalKind::Agent, proposal, space, current, 4, &approval)
            .unwrap();
    assert_eq!(
        pre_send_check(acknowledged, current, ExpansionPolicy::Hold),
        PreSendDecision::Send
    );
    assert_eq!(
        confirm_expansion_by_policy(PrincipalKind::Agent, proposal, space, current, 5, &approval),
        Err(IdentityError::PolicyInputStale)
    );
    assert_eq!(
        confirm_expansion_by_policy(
            PrincipalKind::Agent,
            proposal,
            space,
            SendSnapshot {
                membership_generation: 3,
                ..current
            },
            4,
            &approval
        ),
        Err(IdentityError::PolicyInputStale)
    );
    for decision in [
        rtk_proto::ConsentDecision::Ask,
        rtk_proto::ConsentDecision::Deny,
    ] {
        approval.decision = decision;
        assert_eq!(
            confirm_expansion_by_policy(
                PrincipalKind::Agent,
                proposal,
                space,
                current,
                4,
                &approval
            ),
            Err(if decision == rtk_proto::ConsentDecision::Ask {
                IdentityError::CeremonyRequired { proposal }
            } else {
                IdentityError::PolicyDenied
            })
        );
        assert_eq!(
            pre_send_check(old, current, ExpansionPolicy::Hold),
            PreSendDecision::Paused
        );
    }
    approval.decision = rtk_proto::ConsentDecision::Allow;
    for kind in [
        PrincipalKind::Human,
        PrincipalKind::Service,
        PrincipalKind::ExtensionHost,
    ] {
        assert_eq!(
            confirm_expansion_by_policy(kind, proposal, space, current, 4, &approval)
                .unwrap_err()
                .outcome()
                .to_string(),
            "ceremony-required"
        );
        assert_eq!(
            pre_send_check(old, current, ExpansionPolicy::Hold),
            PreSendDecision::Paused
        );
    }
    let before = approval;
    assert_eq!(
        confirm_expansion_by_policy(
            PrincipalKind::Agent,
            proposal,
            SpaceId::from_bytes([9; 16]),
            current,
            4,
            &approval
        )
        .unwrap_err()
        .outcome()
        .to_string(),
        "policy-input-stale"
    );
    assert_eq!(approval, before);
    assert_eq!(
        pre_send_check(old, current, ExpansionPolicy::Hold),
        PreSendDecision::Paused
    );
}

proptest! {
    #[test]
    fn broker_claims_cannot_mint_endpoint_rights(candidate in any::<[u8;16]>(), package in any::<[u8;32]>(), right in 0u8..3) {
        let (mut policy, mut claim, _) = policy();
        policy.admit_holders.clear();
        claim.candidate_principal = PrincipalId::from_bytes(candidate);
        claim.right = match right { 0 => AdmissionRight::Invite, 1 => AdmissionRight::Admit, _ => AdmissionRight::AutoAdmit };
        claim.key_package_ref = KeyPackageRef(package);
        claim.policy_generation = policy.generation;
        prop_assert!(!policy.permits(&claim, KeyPackageRef(package), policy.generation));
    }
    #[test]
    fn replayed_policy_generations_never_reinstate_a_right(generation in any::<u64>()) {
        let (mut policy, mut claim, package) = policy();
        claim.right = AdmissionRight::Invite;
        policy.invite_holders.insert(claim.committer_principal);
        prop_assert_eq!(policy.permits(&claim, package, generation), generation == policy.generation);
    }
}

#[test]
fn sealing_requires_the_exact_certified_key_at_a_fresh_independent_head() {
    use rtk_types::{ClientClass, CustodianClass, DurationMs, KeyCustody, Timestamp};
    let at = Timestamp::from_millis;
    let mut rng = rtk_crypto::SeededRng::from_u64(803);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device_id = DeviceId::from_bytes([3; 16]);
    let device = Signed::sign(
        DeviceCertificate {
            principal: PrincipalId::from_bytes([2; 16]),
            device: device_id,
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(device_id),
            issued_at: at(1),
        },
        &key,
    )
    .unwrap();
    let devices = DeviceSet::from_initial(device.clone(), &key.verifying_key(), None).unwrap();
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: device_id,
            custodian_key: rtk_crypto::X25519Public::from_bytes([8; 32]),
            custodian_class: CustodianClass::Sc2,
            issued_at: at(2),
        },
        &key,
    )
    .unwrap();
    let evidence = KtCustodianEvidence {
        certificate_digest: custodian_certificate_digest(&certificate).unwrap(),
        device: KtAdmissionEvidence {
            device: device_id,
            device_key: key.verifying_key(),
            head_at: at(3),
            witness_operators: vec!["one".into(), "two".into()],
            host_operator: None,
            identity_authority_operator: None,
        },
    };
    let check = |proof: Option<&KtCustodianEvidence>, now| {
        authorize_custodian_sealing(
            &certificate,
            &devices,
            &device,
            &key.verifying_key(),
            proof,
            at(now),
            DurationMs::from_millis(10),
            2,
        )
    };
    assert_eq!(
        check(Some(&evidence), 4).unwrap().certificate(),
        &certificate.statement
    );
    assert_eq!(check(None, 4), Err(IdentityError::PolicyInputStale));
    assert_eq!(
        check(Some(&evidence), 14),
        Err(IdentityError::PolicyInputStale)
    );
    for guard in 0..3 {
        let mut invalid = evidence.clone();
        match guard {
            0 => invalid.device.device = DeviceId::from_bytes([99; 16]),
            1 => {
                invalid.device.device_key =
                    SigningKey::generate(&mut rng, KeyClass::Device).verifying_key()
            }
            _ => invalid.device.head_at = at(1),
        }
        let before = (devices.clone(), certificate.clone(), invalid.clone());
        assert_eq!(
            check(Some(&invalid), 4).unwrap_err().outcome().to_string(),
            "policy-input-stale"
        );
        assert_eq!((devices.clone(), certificate.clone(), invalid), before);
    }
    let mut substituted = evidence.clone();
    substituted.certificate_digest = [0; 32];
    assert_eq!(
        check(Some(&substituted), 4),
        Err(IdentityError::PolicyInputStale)
    );
    let mut host = evidence.clone();
    host.device.host_operator = Some("ONE".into());
    assert_eq!(check(Some(&host), 4), Err(IdentityError::PolicyInputStale));
    let mut wrong_device = device.statement.clone();
    wrong_device.device = DeviceId::from_bytes([9; 16]);
    assert!(verify_custodian_key_certificate(&certificate, &wrong_device).is_err());
}

#[test]
fn invitation_and_admission_need_membership_in_the_same_policy_space() {
    use rtk_types::{HasOutcome, Timestamp};
    for right in [
        AdmissionRight::Invite,
        AdmissionRight::Admit,
        AdmissionRight::AutoAdmit,
    ] {
        for foreign_space in [false, true] {
            let (mut request, mut policy, key) = admission_fixture();
            request.committer.statement.right = right;
            request.committer = Signed::sign(request.committer.statement, &key).unwrap();
            let claim = &request.committer.statement;
            policy
                .approved_joins
                .insert((claim.candidate_principal, request.key_package_ref.0));
            policy.auto_admit.insert((
                claim.committer,
                claim.candidate_principal,
                request.key_package_ref.0,
            ));
            assert!(validate_add_commit(&request, &policy, Timestamp::from_millis(3)).is_ok());
            if foreign_space {
                policy.space = SpaceId::from_bytes([99; 16]);
            } else {
                policy.members.clear();
            }
            let before = (request.clone(), policy.clone());
            let error =
                validate_add_commit(&request, &policy, Timestamp::from_millis(3)).unwrap_err();
            assert_eq!(
                error,
                IdentityError::AdmissionRejected {
                    check: AdmissionCheck::CommitterRight
                }
            );
            assert_eq!(error.outcome().to_string(), "not-admitted");
            assert_eq!((request, policy), before);
        }
    }
}
