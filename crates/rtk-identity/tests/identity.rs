use proptest::prelude::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Public};
use rtk_identity::*;
use rtk_proto::{
    Admitter, ControllerSetChange, ControllerStatement, ControllerStatementBody, JoinConsent,
    KeyMaterial, Signed,
};
use rtk_types::{
    ClientClass, CustodianClass, DurationMs, HasOutcome, KeyCustody, PrincipalId, SpaceId,
    Timestamp,
};

fn ids(byte: u8) -> (PrincipalId, rtk_types::DeviceId, SpaceId) {
    (
        PrincipalId::from_bytes([byte; 16]),
        rtk_types::DeviceId::from_bytes([byte.wrapping_add(1); 16]),
        SpaceId::from_bytes([byte.wrapping_add(2); 16]),
    )
}

fn device_cert(
    principal: PrincipalId,
    device: rtk_types::DeviceId,
    key: &SigningKey,
    admitted_by: Admitter,
) -> DeviceCertificate {
    DeviceCertificate {
        device,
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by,
        issued_at: Timestamp::from_millis(1),
    }
}

#[test]
fn enrollment_ticket_is_single_use_and_requires_pop() {
    let mut rng = SeededRng::from_u64(7);
    let (principal, device, _) = ids(3);
    let org = rtk_types::OrgId::from_bytes([8; 16]);
    let (mut ticket, token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(principal),
        org,
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(&ticket, &token, device, &device_key).unwrap();
    let claim = ticket
        .redeem(&token, &proof, Timestamp::from_millis(101))
        .unwrap();
    assert_eq!(claim.device, device);
    assert!(
        ticket
            .redeem(&token, &proof, Timestamp::from_millis(102))
            .is_err()
    );

    let (mut expired, expired_token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(principal),
        org,
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let expired_proof =
        EnrollmentProof::sign(&expired, &expired_token, device, &device_key).unwrap();
    assert!(
        expired
            .redeem(
                &expired_token,
                &expired_proof,
                Timestamp::from_millis(86_400_000 + 3_600_000)
            )
            .is_err()
    );
}

#[test]
fn device_set_accepts_member_or_recovery_only_and_keeps_history() {
    let mut rng = SeededRng::from_u64(9);
    let (principal, first_id, _) = ids(10);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = device_cert(principal, first_id, &first_key, Admitter::Device(first_id));
    let signed_first = Signed::sign(first, &first_key).unwrap();
    let mut set = DeviceSet::from_initial(signed_first, &first_key.verifying_key(), None).unwrap();

    let second_id = rtk_types::DeviceId::from_bytes([12; 16]);
    let second_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let second = device_cert(
        principal,
        second_id,
        &second_key,
        Admitter::Device(first_id),
    );
    let signed_second = Signed::sign(second, &first_key).unwrap();
    set.admit_certificate(signed_second, &first_key.verifying_key())
        .unwrap();
    assert_eq!(set.active_devices().count(), 2);

    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let third_id = rtk_types::DeviceId::from_bytes([13; 16]);
    let third = device_cert(
        principal,
        third_id,
        &third_key(),
        Admitter::Device(third_id),
    );
    let signed_third = Signed::sign(third, &outsider).unwrap();
    assert!(
        set.admit_certificate(signed_third, &outsider.verifying_key())
            .is_err()
    );

    let removal = DeviceSetRemoval {
        principal,
        device: second_id,
        removed_at: Timestamp::from_millis(3),
    };
    let signed_removal = Signed::sign(removal, &first_key).unwrap();
    set.remove(signed_removal, &first_key.verifying_key())
        .unwrap();
    assert!(!set.device(second_id).unwrap().is_active());
    assert_eq!(set.entries().len(), 3);
}

fn third_key() -> SigningKey {
    let mut rng = SeededRng::from_u64(99);
    SigningKey::generate(&mut rng, KeyClass::Device)
}

#[test]
fn join_consent_is_a_private_gate_before_commit() {
    let mut rng = SeededRng::from_u64(11);
    let (_, invitee_device, space) = ids(20);
    let inviter = PrincipalId::from_bytes([21; 16]);
    let invitee_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let key_package = KeyPackageRef([22; 32]);
    let consent = JoinConsent {
        space,
        key_package_ref: key_package,
        inviter_principal: inviter,
        expiry: Timestamp::from_millis(3_600_000),
    };
    let signed = sign_join_consent(consent, &invitee_key).unwrap();
    let verified = VerifiedJoinConsent::verify(
        &signed,
        &invitee_key.verifying_key(),
        space,
        key_package,
        inviter,
        Timestamp::from_millis(1),
    )
    .unwrap();
    assert!(
        JoinState::Invited
            .commit(Timestamp::from_millis(2))
            .is_err()
    );
    let state = JoinState::Invited
        .allow(verified, Timestamp::from_millis(2))
        .unwrap()
        .commit(Timestamp::from_millis(3))
        .unwrap()
        .accept_commit()
        .unwrap();
    assert_eq!(state.process_welcome(true).unwrap(), JoinState::Joined);
    let _ = invitee_device;
}

#[test]
fn admission_checks_fail_closed_in_order_and_never_derive_keys() {
    let mut rng = SeededRng::from_u64(13);
    let (principal, device, space) = ids(30);
    let inviter = PrincipalId::from_bytes([31; 16]);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let consent = JoinConsent {
        space,
        key_package_ref: KeyPackageRef([32; 32]),
        inviter_principal: inviter,
        expiry: Timestamp::from_millis(7_200_000),
    };
    let signed = sign_join_consent(consent, &key).unwrap();
    let verified = VerifiedJoinConsent::verify(
        &signed,
        &key.verifying_key(),
        space,
        KeyPackageRef([32; 32]),
        inviter,
        Timestamp::from_millis(10),
    )
    .unwrap();
    let certificate = device_cert(principal, device, &key, Admitter::Device(device));
    let base = AdmissionRequest {
        certificate,
        certificate_chain_valid: true,
        kt: KtAdmissionEvidence {
            device_in_set: true,
            head_at: Timestamp::from_millis(9),
            witness_operators: vec!["w1".to_owned(), "w2".to_owned()],
            host_witness: false,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer_can_admit: true,
        label: SpaceLabel::HostConfidential,
        lock: MembershipLock::Pair {
            first: principal,
            second: inviter,
        },
        key_custody: KeyCustody::PrincipalHeld,
        space,
        key_package_ref: KeyPackageRef([32; 32]),
        inviter_principal: inviter,
        join_consent: Some(verified),
    };
    let accepted = validate_add_commit(&base, Timestamp::from_millis(11)).unwrap();
    assert!(accepted.before_key_derivation);

    let mut missing = base.clone();
    missing.join_consent = None;
    assert_eq!(
        validate_add_commit(&missing, Timestamp::from_millis(11))
            .unwrap_err()
            .check,
        AdmissionCheck::JoinConsent
    );
    let mut stale = base.clone();
    stale.kt.head_at = Timestamp::UNIX_EPOCH;
    stale.kt_max_staleness = DurationMs::from_millis(1);
    assert_eq!(
        validate_add_commit(&stale, Timestamp::from_millis(11))
            .unwrap_err()
            .check,
        AdmissionCheck::KeyTransparency
    );
    let mut host = base;
    host.certificate.client_class = ClientClass::HostTrusting;
    assert_eq!(
        validate_add_commit(&host, Timestamp::from_millis(11))
            .unwrap_err()
            .check,
        AdmissionCheck::ClientClass
    );
}

#[test]
fn handles_normalize_and_retire_without_leaking_collision() {
    let org = HandleNamespace::new("org.example", true).unwrap();
    let _ = org;
    let mut ns = HandleNamespace::new("org.example", true).unwrap();
    let principal = PrincipalId::from_bytes([40; 16]);
    ns.issue("ALICE@org.example", principal).unwrap();
    assert_eq!(
        normalize_handle("Ａlice@org.example").unwrap().local,
        "alice"
    );
    assert_eq!(
        ns.issue("аlice@org.example", PrincipalId::from_bytes([41; 16]))
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::HandleUnavailable
    );
    ns.retire("alice@org.example", Some(principal)).unwrap();
    assert_eq!(
        ns.resolve("alice@org.example", Timestamp::from_millis(1)),
        HandleResolution::Retired { forward: None }
    );
    assert!(
        ns.issue("alice@org.example", PrincipalId::from_bytes([42; 16]))
            .is_err()
    );
}

#[test]
fn controller_change_waits_for_window_and_vetoes() {
    let mut rng = SeededRng::from_u64(15);
    let c1 = SigningKey::generate(&mut rng, KeyClass::Controller);
    let c2 = SigningKey::generate(&mut rng, KeyClass::Controller);
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(c1.verifying_key()),
            KeyMaterial::Ed25519(c2.verifying_key()),
        ],
        1,
        2,
    )
    .unwrap();
    let principal = PrincipalId::from_bytes([50; 16]);
    let statement = ControllerStatement {
        principal,
        body: ControllerStatementBody::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::ReplaceKey {
                old: KeyMaterial::Ed25519(c2.verifying_key()).id().unwrap(),
                new: KeyMaterial::Ed25519(
                    SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
                ),
            },
            proposed_at: Timestamp::from_millis(0),
        },
        signed_at: Timestamp::from_millis(0),
    };
    let signed = SignedControllerStatement::sign_ed25519(statement, &[&c1]).unwrap();
    let pending = evaluate_controller_change(
        &set,
        &signed,
        Timestamp::from_millis(3_600_000),
        DurationMs::from_hours(72),
        false,
    )
    .unwrap();
    assert!(matches!(pending, ControllerEvaluation::Pending(_)));
    let vetoed = evaluate_controller_change(
        &set,
        &signed,
        Timestamp::from_millis(3_600_000),
        DurationMs::from_hours(72),
        true,
    )
    .unwrap();
    assert_eq!(vetoed, ControllerEvaluation::Vetoed);
    let applied = evaluate_controller_change(
        &set,
        &signed,
        Timestamp::from_millis(73 * 3_600_000),
        DurationMs::from_hours(72),
        false,
    )
    .unwrap();
    assert!(matches!(applied, ControllerEvaluation::Applied(_)));
}

#[test]
fn recovery_codes_rotate_and_pairing_is_gated() {
    let mut rng = SeededRng::from_u64(17);
    let code = RecoveryCode::generate(&mut rng);
    let mut codes = RecoveryCodeStore::default();
    let first = codes.consume(&code).unwrap();
    assert_eq!(first.generation, 1);
    assert!(codes.consume(&code).is_err());
    assert!(!pairing_capability_offered());
    assert_eq!(
        pairing().unwrap_err().outcome(),
        rtk_types::Outcome::CapabilityAbsent
    );
}

#[test]
fn safe_rejoin_and_workspace_copy_fail_closed() {
    let input = SafeRejoinInput {
        local_generation: 2,
        broker_generation: 4,
        hardware_counter: Some(5),
        unexplained_epoch_gap: false,
        broker_older_than_checkpoint: false,
        key_revoked_or_suspect: true,
    };
    assert_eq!(
        safe_rejoin_decision(input).unwrap(),
        SafeRejoinDecision::ReadmissionRequired
    );
    let identity = WorkspaceIdentity {
        device: rtk_types::DeviceId::from_bytes([60; 16]),
        machine_binding: [1; 32],
        state_counter: 3,
        secret_handles: Vec::new(),
    };
    assert!(identity.load([2; 32], 3).is_err());
    assert!(identity.load([1; 32], 2).is_err());
}

#[test]
fn org_chain_and_custodian_certificate_require_the_right_issuers() {
    let mut rng = SeededRng::from_u64(21);
    let org = rtk_types::OrgId::from_bytes([70; 16]);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let ia_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let mut root = OrgRoot::new(org, root_key.verifying_key());
    let ia = IdentityAuthorityKeyCertificate::sign(
        org,
        ia_key.verifying_key(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &root_key,
    )
    .unwrap();
    let (principal, device, _) = ids(71);
    let credential = PrincipalCredential {
        principal_id: principal,
        kind: PrincipalKind::Human,
        org,
        handle: None,
        controller_set: None,
        issued_at: Timestamp::from_millis(2),
        expiry: Timestamp::from_millis(900),
    };
    let signed_credential = Signed::sign(credential, &ia_key).unwrap();
    verify_principal_credential(&signed_credential, &ia, &root, Timestamp::from_millis(3)).unwrap();

    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let certificate = device_cert(principal, device, &device_key, Admitter::Device(device));
    let custodian = CustodianKeyCertificate {
        device,
        custodian_key: X25519Public::from_bytes([72; 32]),
        custodian_class: CustodianClass::Sc2,
        issued_at: Timestamp::from_millis(4),
    };
    let signed_custodian = Signed::sign(custodian, &device_key).unwrap();
    verify_custodian_key_certificate(&signed_custodian, &certificate).unwrap();

    let replacement = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let signer = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let rotation = SignedOrgRootRotation::sign(
        org,
        &root_key,
        replacement.verifying_key(),
        &[&signer],
        1,
        Timestamp::from_millis(10),
    )
    .unwrap();
    root.apply_rotation(&rotation, Timestamp::from_millis(11))
        .unwrap();
    assert_eq!(root.key(), replacement.verifying_key());
}

#[test]
fn human_enrollment_and_linking_require_acknowledgment_and_out_of_band_sas() {
    let mut rng = SeededRng::from_u64(22);
    let (principal, device, _) = ids(80);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let code = RecoveryCode::generate(&mut rng);
    let (plan, _) = prepare_human_enrollment(
        principal,
        device,
        controller.verifying_key(),
        true,
        true,
        code,
    )
    .unwrap();
    assert!(plan.acknowledged);
    assert!(
        validate_device_link(&DeviceLinkRequest {
            approving_device: device,
            new_device: rtk_types::DeviceId::from_bytes([81; 16]),
            expected_sas: "red fox".into(),
            presented_sas: "red fox".into(),
            out_of_band: true,
            ceremony_confirmed: true,
        })
        .is_ok()
    );
    assert!(
        validate_device_link(&DeviceLinkRequest {
            approving_device: device,
            new_device: rtk_types::DeviceId::from_bytes([82; 16]),
            expected_sas: "red fox".into(),
            presented_sas: "blue fox".into(),
            out_of_band: true,
            ceremony_confirmed: true,
        })
        .is_err()
    );
}

proptest! {
    #[test]
    fn handle_normalization_never_panics(input in any::<String>()) {
        let _ = normalize_handle(&input);
    }
}
