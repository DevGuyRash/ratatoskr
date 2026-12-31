use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, ControllerKeyId,
    Proposal, rendered_digest,
};
use rtk_types::{
    ClientClass, ControllerSeparation, DeviceId, DurationMs, KeyCustody, PrincipalId, ProposalId,
    Timestamp,
};
fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

#[test]
fn controller_cards_expose_exact_one_key_text_and_named_f1_roles() {
    let mut rng = SeededRng::from_u64(809);
    let keys: [ControllerKeyInfo; 3] = std::array::from_fn(|_| ControllerKeyInfo {
        key: KeyMaterial::Ed25519(
            SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
        ),
        separation: ControllerSeparation::Cc1,
        on_agent_host: false,
    });
    let single = ControllerSet::new(1, vec![keys[0].key.clone()], 1, 1).unwrap();
    assert_eq!(
        ControllerCard::from_set(&single).marking.unwrap().text(),
        "Controller takeover: one key. Whoever obtains this key can replace the controller permanently after 72 hours."
    );
    let org =
        named_org_managed_controllers(keys[0].clone(), keys[1].clone(), keys[2].clone()).unwrap();
    assert_eq!(org.approval_service, keys[0].key.id().unwrap());
    assert_eq!(org.accountable_operator, keys[1].key.id().unwrap());
    assert_eq!(org.offline_recovery, keys[2].key.id().unwrap());
    assert_eq!(
        (
            org.set.keys().len(),
            org.routine_use_threshold,
            org.high_risk_use_threshold,
            org.set.change_threshold()
        ),
        (3, 1, 2, 2)
    );
    assert_eq!(ControllerCard::from_set(&org.set).marking, None);
    let event = recovery_event(
        PrincipalId::from_bytes([1; 16]),
        RecoveryEventKind::IdentityReissued,
        None,
        None,
        at(1),
        at(2),
        DurationMs::from_hours(72),
    )
    .unwrap();
    assert_eq!(
        event.principal_marking().unwrap().text(),
        "reissued — no continuity"
    );
    assert_eq!(
        IdentityError::MachineBindingMismatch
            .workspace_remedy()
            .unwrap()
            .command(),
        "rtk enroll --new-device"
    );
}

#[test]
fn a_sole_fido_recovery_method_needs_a_ceremony_bound_to_its_exact_loss_scope() {
    let mut rng = SeededRng::from_u64(810);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let id = DeviceId::from_bytes([2; 16]);
    let principal = PrincipalId::from_bytes([1; 16]);
    let devices = DeviceSet::from_initial(
        Signed::sign(
            DeviceCertificate {
                principal,
                device: id,
                device_key: key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(id),
                issued_at: at(1),
            },
            &key,
        )
        .unwrap(),
        &key.verifying_key(),
        None,
    )
    .unwrap();
    let enrollment = FidoRecoveryEnrollment {
        principal,
        credential: ControllerKeyId::from_bytes([3; 32]),
        unrecoverable: [
            UnrecoverableAsset::Identity,
            UnrecoverableAsset::EncryptedBackup,
        ]
        .into_iter()
        .collect(),
    };
    let mut inventory = RecoveryMethodInventory {
        principal,
        methods: [enrollment.credential].into_iter().collect(),
    };
    let proposal = Proposal {
        id: ProposalId::from_bytes([4; 16]),
        class: CeremonyClass::ExternalKeyBinding,
        principal,
        decision: rtk_codec::to_vec(&enrollment).unwrap(),
        created_at: at(2),
        expiry: at(100),
    };
    assert_eq!(
        validate_fido_recovery_enrollment(
            &enrollment,
            &inventory,
            &proposal,
            None,
            &devices,
            at(3)
        ),
        Err(IdentityError::CeremonyRequired {
            proposal: proposal.id
        })
    );
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            rendered: rendered_digest(&proposal, &enrollment.rendered()).unwrap(),
            decision: CeremonyDecision::Confirm,
            device: id,
            channel: CeremonyChannel::HardwareAuthenticator,
            confirmed_at: at(3),
        },
        &key,
    )
    .unwrap();
    assert_eq!(
        validate_fido_recovery_enrollment(
            &enrollment,
            &inventory,
            &proposal,
            Some(&confirmation),
            &devices,
            at(3)
        ),
        Ok(FidoRecoveryDecision::SoleMethodAcknowledged)
    );
    for separation in [false, true] {
        let mut bad = confirmation.statement.clone();
        if separation {
            bad.channel = CeremonyChannel::SharedShell;
        } else {
            bad.rendered = rendered_digest(&proposal, "different loss scope").unwrap();
        }
        let bad = Signed::sign(bad, &key).unwrap();
        let before = (devices.clone(), inventory.clone(), enrollment.clone());
        let error = validate_fido_recovery_enrollment(
            &enrollment,
            &inventory,
            &proposal,
            Some(&bad),
            &devices,
            at(3),
        )
        .unwrap_err();
        assert_eq!(
            rtk_types::HasOutcome::outcome(&error).to_string(),
            if separation {
                "separation-required"
            } else {
                "policy-denied"
            }
        );
        assert_eq!(
            (devices.clone(), inventory.clone(), enrollment.clone()),
            before
        );
    }
    let mut altered = enrollment.clone();
    altered
        .unrecoverable
        .remove(&UnrecoverableAsset::EncryptedBackup);
    assert_eq!(
        validate_fido_recovery_enrollment(
            &altered,
            &inventory,
            &proposal,
            Some(&confirmation),
            &devices,
            at(3)
        ),
        Err(IdentityError::PolicyDenied)
    );
    altered = enrollment.clone();
    altered.credential = ControllerKeyId::from_bytes([7; 32]);
    // The inventory containing only the original method now provides a genuine second method.
    assert_eq!(
        validate_fido_recovery_enrollment(&altered, &inventory, &proposal, None, &devices, at(3)),
        Ok(FidoRecoveryDecision::SecondMethodAvailable)
    );
    let mut bad = confirmation.clone();
    bad.signature = Signature::from_bytes(&[0; 64]);
    assert_eq!(
        validate_fido_recovery_enrollment(
            &enrollment,
            &inventory,
            &proposal,
            Some(&bad),
            &devices,
            at(3)
        ),
        Err(IdentityError::SignatureInvalid)
    );
    assert_eq!(
        validate_fido_recovery_enrollment(
            &enrollment,
            &inventory,
            &proposal,
            Some(&confirmation),
            &devices,
            at(100)
        ),
        Err(IdentityError::PolicyDenied)
    );
    inventory
        .methods
        .insert(ControllerKeyId::from_bytes([8; 32]));
    assert_eq!(
        validate_fido_recovery_enrollment(
            &enrollment,
            &inventory,
            &proposal,
            None,
            &devices,
            at(3)
        ),
        Ok(FidoRecoveryDecision::SecondMethodAvailable)
    );
}

#[test]
fn a_fast_recovery_signer_never_shortens_the_time_to_object() {
    let event = |lead| {
        recovery_event(
            PrincipalId::from_bytes([1; 16]),
            RecoveryEventKind::IdentityReissued,
            None,
            None,
            at(lead),
            at(0),
            DurationMs::from_hours(72),
        )
    };
    assert_eq!(
        event(60_000).unwrap().window_ends(),
        at(60_000 + 72 * 3_600_000)
    );
    assert!(event(60_001).is_err());
}
