use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::*;
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial, Proposal,
    Signed, rendered_digest,
};
use rtk_types::{ClientClass, DurationMs, HasOutcome, KeyCustody, PrincipalId, SpaceId, Timestamp};

fn ids(seed: u8) -> (PrincipalId, rtk_types::DeviceId, SpaceId) {
    (
        PrincipalId::from_bytes([seed; 16]),
        rtk_types::DeviceId::from_bytes([seed.wrapping_add(1); 16]),
        SpaceId::from_bytes([seed.wrapping_add(2); 16]),
    )
}

fn certificate(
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
fn device_set_requires_an_enrolled_admitter_and_records_the_signer() {
    let mut rng = SeededRng::from_u64(1);
    let (principal, first_id, _) = ids(1);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = certificate(principal, first_id, &first_key, Admitter::Device(first_id));
    let mut set = DeviceSet::from_initial(
        Signed::sign(first, &first_key).unwrap(),
        &first_key.verifying_key(),
        None,
    )
    .unwrap();
    let second_id = rtk_types::DeviceId::from_bytes([3; 16]);
    let second_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let second = certificate(
        principal,
        second_id,
        &second_key,
        Admitter::Device(first_id),
    );
    let signed = Signed::sign(second, &first_key).unwrap();
    set.admit_certificate(signed, &first_key.verifying_key())
        .unwrap();
    assert_eq!(set.active_devices().count(), 2);

    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let third_id = rtk_types::DeviceId::from_bytes([4; 16]);
    let third = certificate(principal, third_id, &outsider, Admitter::Device(third_id));
    let signed = Signed::sign(third, &outsider).unwrap();
    assert!(
        set.admit_certificate(signed, &outsider.verifying_key())
            .is_err()
    );

    let removal = DeviceSetRemoval {
        principal,
        device: second_id,
        removed_at: Timestamp::from_millis(3),
    };
    set.remove(
        Signed::sign(removal, &first_key).unwrap(),
        &first_key.verifying_key(),
    )
    .unwrap();
    assert!(!set.device(second_id).unwrap().is_active());
    assert!(matches!(set.entries()[2].admitted_by, Admitter::Device(id) if id == first_id));
}

#[test]
fn admission_verifies_certificate_kt_committer_and_invitee_consent() {
    let mut rng = SeededRng::from_u64(2);
    let (principal, first_id, space) = ids(10);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = certificate(principal, first_id, &first_key, Admitter::Device(first_id));
    let signed_first = Signed::sign(first, &first_key).unwrap();
    let set =
        DeviceSet::from_initial(signed_first.clone(), &first_key.verifying_key(), None).unwrap();

    let candidate_id = rtk_types::DeviceId::from_bytes([12; 16]);
    let candidate_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let candidate = certificate(
        principal,
        candidate_id,
        &candidate_key,
        Admitter::Device(first_id),
    );
    let signed_candidate = Signed::sign(candidate.clone(), &first_key).unwrap();
    let key_package_ref = KeyPackageRef([32; 32]);
    let inviter = PrincipalId::from_bytes([31; 16]);
    let consent = sign_join_consent(
        JoinConsent {
            space,
            key_package_ref,
            inviter_principal: inviter,
            expiry: Timestamp::from_millis(7_200_000),
        },
        &candidate_key,
    )
    .unwrap();
    let verified = VerifiedJoinConsent::verify(
        &consent,
        &candidate,
        space,
        key_package_ref,
        inviter,
        Timestamp::from_millis(10),
    )
    .unwrap();
    let broker = SigningKey::generate(&mut rng, KeyClass::Broker);
    let authorization = Signed::sign(
        CommitterAdmission {
            space,
            candidate_principal: principal,
            committer_principal: principal,
            committer: first_id,
            right: AdmissionRight::Invite,
        },
        &broker,
    )
    .unwrap();
    let request = AdmissionRequest {
        certificate: signed_candidate,
        certificate_signer: first_key.verifying_key(),
        device_set: set.clone(),
        kt: KtAdmissionEvidence {
            device: candidate_id,
            device_key: candidate_key.verifying_key(),
            head_at: Timestamp::from_millis(9),
            witness_operators: vec!["Acme".into(), "Other".into()],
            host_operator: None,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer: authorization,
        committer_signer: broker.verifying_key(),
        committer_device_set: set.clone(),
        committer_certificate: signed_first,
        committer_device_key: first_key.verifying_key(),
        label: SpaceLabel::HostConfidential,
        lock: MembershipLock::Pair {
            first: principal,
            second: inviter,
        },
        space,
        key_package_ref,
        inviter_principal: inviter,
        join_consent: Some(verified),
    };
    let accepted = validate_add_commit(&request, Timestamp::from_millis(11)).unwrap();
    assert_eq!(accepted.device(), candidate_id);

    let mut forged = request.clone();
    forged.join_consent = None;
    assert!(matches!(
        validate_add_commit(&forged, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent
        })
    ));
    let mut mismatched_kt = request;
    mismatched_kt.kt.device = first_id;
    assert!(matches!(
        validate_add_commit(&mismatched_kt, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::KeyTransparency
        })
    ));
}

#[test]
fn one_key_controller_changes_use_sequencing_time_and_never_trust_signed_time() {
    let mut rng = SeededRng::from_u64(3);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let replacement = SigningKey::generate(&mut rng, KeyClass::Controller);
    let set = rtk_proto::ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let principal = PrincipalId::from_bytes([50; 16]);
    let statement = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::ReplaceKey {
                    old: KeyMaterial::Ed25519(controller.verifying_key())
                        .id()
                        .unwrap(),
                    new: KeyMaterial::Ed25519(replacement.verifying_key()),
                },
                proposed_at: Timestamp::UNIX_EPOCH,
            },
            signed_at: Timestamp::UNIX_EPOCH,
        },
        &[&controller],
    )
    .unwrap();
    let pending = evaluate_controller_change(
        &set,
        &statement,
        principal,
        Timestamp::from_millis(1),
        Timestamp::from_millis(1),
        DurationMs::from_hours(72),
        &[],
        None,
        None,
        None,
        &[],
        &[],
    )
    .unwrap();
    assert!(matches!(pending, ControllerEvaluation::Pending(_)));
    let applied = evaluate_controller_change(
        &set,
        &statement,
        principal,
        Timestamp::from_millis(72 * 3_600_000 + 2),
        Timestamp::from_millis(1),
        DurationMs::from_hours(72),
        &[],
        None,
        None,
        None,
        &[],
        &[],
    )
    .unwrap();
    assert!(matches!(applied, ControllerEvaluation::Applied(_)));
    let history = vec![
        ControllerSetHistory {
            sequenced_at: Timestamp::from_millis(1),
            set: set.clone(),
        },
        ControllerSetHistory {
            sequenced_at: Timestamp::from_millis(2),
            set: match applied {
                ControllerEvaluation::Applied(ref changed) => changed.clone(),
                _ => unreachable!(),
            },
        },
    ];
    assert_eq!(
        revert_suspect_range(&history, Timestamp::from_millis(2)),
        Some(set)
    );
}

#[test]
fn root_rotation_requires_pinned_authority_and_monotone_generation() {
    let mut rng = SeededRng::from_u64(4);
    let org = rtk_types::OrgId::from_bytes([70; 16]);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let mut root = OrgRoot::new(org, root_key.verifying_key());
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        authority_key.verifying_key(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &root_key,
    )
    .unwrap();
    root.pin_identity_authority(authority, Timestamp::from_millis(2))
        .unwrap();
    let replacement = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let rotation = SignedOrgRootRotation::sign(
        org,
        &root_key,
        replacement.verifying_key(),
        &[&authority_key],
        1,
        1,
        Timestamp::from_millis(10),
    )
    .unwrap();
    root.apply_rotation(&rotation, Timestamp::from_millis(11))
        .unwrap();
    assert_eq!(root.generation(), 1);
    assert!(
        root.apply_rotation(&rotation, Timestamp::from_millis(12))
            .is_err()
    );
    let compromise = Signed::sign(
        RootCompromiseStatement {
            org,
            root: replacement.verifying_key(),
            compromised_since: Timestamp::from_millis(20),
        },
        &replacement,
    )
    .unwrap();
    root.apply_compromise(&compromise).unwrap();
    assert!(root.is_compromised());
}

#[test]
fn org_enrollment_is_pinned_and_refused_for_human_principals() {
    let mut rng = SeededRng::from_u64(11);
    let org = rtk_types::OrgId::from_bytes([140; 16]);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        authority_key.verifying_key(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &root_key,
    )
    .unwrap();
    let root = OrgRoot::new(org, root_key.verifying_key());
    let principal = PrincipalId::from_bytes([141; 16]);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let cert = certificate(
        principal,
        rtk_types::DeviceId::from_bytes([142; 16]),
        &device_key,
        Admitter::OrgEnrollment(org),
    );
    let signed = Signed::sign(cert, &authority_key).unwrap();
    let mut set = DeviceSet::from_initial_org(
        signed.clone(),
        &authority,
        &root,
        Timestamp::from_millis(2),
        PrincipalKind::Agent,
        None,
    )
    .unwrap();
    assert!(
        set.admit_certificate(signed.clone(), &authority_key.verifying_key())
            .is_err()
    );
    assert!(
        DeviceSet::from_initial_org(
            signed,
            &authority,
            &root,
            Timestamp::from_millis(2),
            PrincipalKind::Human,
            None,
        )
        .is_err()
    );
}

#[test]
fn recovery_codes_are_enrolled_single_use_and_rotate() {
    let mut rng = SeededRng::from_u64(5);
    let code = RecoveryCode::generate(&mut rng);
    let mut store = RecoveryCodeStore::default();
    assert_eq!(store.enroll(&code).generation, 0);
    let wrong = RecoveryCode::generate(&mut rng);
    assert!(store.consume(&wrong, &mut rng).is_err());
    let (signer, next) = store.consume(&code, &mut rng).unwrap();
    assert_eq!(signer.generation, 1);
    assert_ne!(signer.id, code.signer_id());
    assert!(store.consume(&code, &mut rng).is_err());
    let (next_signer, _next_next) = store.consume(&next, &mut rng).unwrap();
    assert_eq!(next_signer.generation, 2);
}

#[test]
fn safe_rejoin_distinguishes_restored_from_broker_regression() {
    assert_eq!(
        safe_rejoin_decision(SafeRejoinInput {
            local_generation: 10,
            broker_generation: 5,
            hardware_counter: Some(10),
            checkpoint_generation: None,
            local_epoch: 1,
            broker_epoch: 1,
            queued_handshakes: 0,
            key_status: KeyAdmissionStatus::Active,
        })
        .unwrap(),
        SafeRejoinDecision::BrokerRegressed
    );
    assert_eq!(
        safe_rejoin_decision(SafeRejoinInput {
            local_generation: 5,
            broker_generation: 10,
            hardware_counter: Some(11),
            checkpoint_generation: None,
            local_epoch: 1,
            broker_epoch: 1,
            queued_handshakes: 0,
            key_status: KeyAdmissionStatus::Revoked,
        })
        .unwrap(),
        SafeRejoinDecision::ReadmissionRequired
    );
}

#[test]
fn handles_are_bounded_org_pinned_and_never_reused() {
    let mut rng = SeededRng::from_u64(6);
    let org = rtk_types::OrgId::from_bytes([80; 16]);
    let root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let root = OrgRoot::new(org, root.verifying_key());
    let mut namespace = HandleNamespace::new("org.example", &root).unwrap();
    let principal = PrincipalId::from_bytes([40; 16]);
    namespace.issue("ALICE@org.example", principal).unwrap();
    assert!(normalize_handle(&format!("{}@org.example", "a".repeat(257))).is_err());
    assert!(normalize_handle("a@b@org.example").is_err());
    namespace.retire("alice@org.example").unwrap();
    assert_eq!(
        namespace.resolve("alice@org.example", Timestamp::from_millis(1)),
        HandleResolution::Retired { forward: None }
    );
    assert!(
        namespace
            .issue("alice@org.example", PrincipalId::from_bytes([41; 16]))
            .is_err()
    );
}

#[test]
fn workspace_resolution_is_pure_and_role_matrix_refuses_wrong_roles() {
    let cwd = std::path::Path::new("/tmp/project/src");
    let paths = vec![std::path::PathBuf::from("/tmp/project/.ratatoskr/identity")];
    assert_eq!(resolve_identity_path(cwd, &paths), Some(paths[0].clone()));
    assert!(!role_allowed(
        MaterialKind::Passkey,
        KeyRole::IdentityAttestation
    ));
    assert!(role_allowed(
        MaterialKind::OpaqueRecord,
        KeyRole::WebSessionSignIn
    ));
    assert!(!role_allowed(
        MaterialKind::OpaqueRecord,
        KeyRole::BrokerLogin
    ));
    assert!(!role_allowed(MaterialKind::HardwareModule, KeyRole::Wrap));
    let identity = WorkspaceIdentity {
        device: rtk_types::DeviceId::from_bytes([150; 16]),
        machine_binding: [1; 32],
        state_counter: 10,
        secret_handles: Vec::new(),
    };
    assert!(identity.load([1; 32], 5).unwrap().restored);
}

#[test]
fn pairing_is_the_exact_build_gate() {
    assert_eq!(
        pairing().unwrap_err().outcome(),
        rtk_types::Outcome::CapabilityAbsent
    );
}

#[test]
fn ticket_pop_is_verified_and_single_use() {
    let mut rng = SeededRng::from_u64(7);
    let (principal, device, _) = ids(90);
    let (mut ticket, token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(principal),
        rtk_types::OrgId::from_bytes([91; 16]),
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(&ticket, &token, device, &device_key).unwrap();
    assert!(
        ticket
            .redeem(&token, &proof, Timestamp::from_millis(101))
            .is_ok()
    );
    assert!(
        ticket
            .redeem(&token, &proof, Timestamp::from_millis(102))
            .is_err()
    );
}

#[test]
fn device_rotation_is_signed_by_the_current_device_and_updates_the_set() {
    let mut rng = SeededRng::from_u64(8);
    let (principal, device, _) = ids(100);
    let old = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = certificate(principal, device, &old, Admitter::Device(device));
    let mut set = DeviceSet::from_initial(
        Signed::sign(first, &old).unwrap(),
        &old.verifying_key(),
        None,
    )
    .unwrap();
    let new = SigningKey::generate(&mut rng, KeyClass::Device);
    let rotation =
        DeviceKeyRotation::sign(device, &old, new.verifying_key(), Timestamp::from_millis(2))
            .unwrap();
    set.apply_device_key_rotation(rotation).unwrap();
    assert_eq!(
        set.device(device).unwrap().certificate().device_key,
        new.verifying_key()
    );

    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let forged = DeviceKeyRotation::sign(
        device,
        &outsider,
        old.verifying_key(),
        Timestamp::from_millis(3),
    )
    .unwrap();
    assert!(set.apply_device_key_rotation(forged).is_err());
}

#[test]
fn recovery_veto_is_signed_and_expires_with_the_window() {
    let mut rng = SeededRng::from_u64(9);
    let (principal, device, _) = ids(110);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(device),
        None,
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(100),
        DurationMs::from_hours(24),
    )
    .unwrap();
    let veto = Signed::sign(
        RecoveryVeto {
            principal,
            event: event.digest().unwrap(),
        },
        &device_key,
    )
    .unwrap();
    assert_eq!(
        evaluate_recovery(
            event.clone(),
            Timestamp::from_millis(101),
            Some((&veto, &device_key.verifying_key()))
        )
        .unwrap(),
        RecoveryDecision::Vetoed
    );
    assert!(matches!(
        evaluate_recovery(
            event,
            Timestamp::from_millis(100 + 24 * 3_600_000 + 1),
            Some((&veto, &device_key.verifying_key()))
        ),
        Ok(RecoveryDecision::Applied(_))
    ));
}

#[test]
fn revocation_effects_follow_the_canonical_target_scope() {
    let principal = PrincipalId::from_bytes([120; 16]);
    let external = RevocationRecord {
        id: rtk_proto::RevocationId::from_bytes([1; 16]),
        target: RevocationTarget::ExternalBinding {
            principal,
            key: rtk_proto::ControllerKeyId::from_bytes([2; 32]),
        },
        sequenced_at: Timestamp::from_millis(10),
        compromised_since: None,
        journal_position: Some(rtk_types::Seq(7)),
    };
    let effects = revocation_effects(&external).unwrap();
    assert!(!effects.end_sessions && !effects.remove_from_spaces && !effects.revoke_custodian);
    let uncommitted = RevocationRecord {
        journal_position: None,
        ..external
    };
    assert!(revocation_effects(&uncommitted).is_err());
}

#[test]
fn attestation_requires_real_signatures_and_role_binding_state_is_monotone() {
    let mut rng = SeededRng::from_u64(10);
    let principal = PrincipalId::from_bytes([130; 16]);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut rng, KeyClass::Controller);
    let key = KeyMaterial::Ed25519(external.verifying_key());
    let attestation = IdentityAttestation::sign_ed25519(
        principal,
        key.clone(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &controller,
        &external,
        None,
    )
    .unwrap();
    attestation
        .verify_ed25519(&controller.verifying_key(), &external.verifying_key())
        .unwrap();
    let mut binding = ExternalRoleBinding::new_verified_ed25519(
        principal,
        BindingRole::Controller,
        attestation,
        &controller.verifying_key(),
        &external.verifying_key(),
        Timestamp::from_millis(2),
        None,
    )
    .unwrap();
    binding.revoke(
        Timestamp::from_millis(500),
        Some(Timestamp::from_millis(200)),
    );
    binding.revoke(Timestamp::from_millis(200), None);
    assert_eq!(
        binding.state(
            Timestamp::from_millis(300),
            DurationMs::from_hours(1),
            Timestamp::from_millis(300)
        ),
        BindingState::Suspect
    );
}

#[test]
fn pre_send_hold_and_recovery_authority_are_explicit() {
    assert_eq!(
        pre_send_check(
            SendSnapshot {
                membership_generation: 1,
                destination_generation: 1
            },
            CurrentExpansion {
                membership_generation: 2,
                destination_generation: 1
            },
            ExpansionPolicy::Hold,
        ),
        PreSendDecision::Paused
    );
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([151; 16]),
        class: CeremonyClass::DestinationGrowth,
        principal: PrincipalId::from_bytes([152; 16]),
        decision: Vec::new(),
        created_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    assert!(matches!(
        confirm_expansion(
            PreSendDecision::Paused,
            proposal.id,
            None,
        ),
        Err(IdentityError::CeremonyRequired { proposal: id }) if id == proposal.id
    ));
    assert!(
        authorize_recovery(
            RecoveryLossCase::ReplaceDevice,
            RecoveryAuthority::SurvivingDevice(rtk_types::DeviceId::from_bytes([1; 16]))
        )
        .is_ok()
    );
    assert!(
        authorize_recovery(RecoveryLossCase::Reissue, RecoveryAuthority::RecoverySigner).is_err()
    );
}

#[test]
fn human_enrollment_requires_a_signed_first_device_ceremony() {
    let mut rng = SeededRng::from_u64(12);
    let (principal, first_device, _) = ids(160);
    let working = SigningKey::generate(&mut rng, KeyClass::Controller);
    let recovery_controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let ceremony_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([161; 16]),
        class: CeremonyClass::FirstDeviceEnrollment,
        principal,
        decision: Vec::new(),
        created_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    let rendered = "I acknowledge recovery-code loss";
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::FirstDeviceEnrollment,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, rendered).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: first_device,
            confirmed_at: Timestamp::from_millis(2),
        },
        &ceremony_key,
    )
    .unwrap();
    let code = RecoveryCode::generate(&mut rng);
    let (plan, _) = prepare_human_enrollment(
        principal,
        first_device,
        working.verifying_key(),
        recovery_controller.verifying_key(),
        Some(RecoveryMethod::AdditionalMethod),
        code,
        &proposal,
        &confirmation,
        &ceremony_key.verifying_key(),
        rendered,
    )
    .unwrap();
    assert_eq!(plan.controller_set.keys().len(), 2);
}
