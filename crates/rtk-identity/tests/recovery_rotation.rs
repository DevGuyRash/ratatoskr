use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_types::{ClientClass, DeviceId, KeyCustody, PrincipalId, Timestamp};

#[test]
fn recovery_code_refuses_device_and_controller_statement_classes() {
    let code = RecoveryCode::from_bytes(&[70; 16]).unwrap();
    let principal = PrincipalId::from_bytes([40; 16]);
    let device = DeviceId::from_bytes([41; 16]);
    let removal = DeviceSetRemoval {
        ground: None,
        principal,
        device,
        removed_at: Timestamp::from_millis(1),
    };
    assert_eq!(
        code.sign(&removal).unwrap_err(),
        IdentityError::PolicyDenied
    );
    let controller = ControllerStatement {
        principal,
        signed_at: Timestamp::from_millis(1),
        body: rtk_proto::ControllerStatementBody::Veto { change: [0; 32] },
    };
    assert_eq!(
        code.sign(&controller).unwrap_err(),
        IdentityError::PolicyDenied
    );
    let allowed = DeviceSetRecoveryRemoval {
        role: None,
        principal,
        device,
        removed_at: Timestamp::from_millis(1),
    };
    let signed = Signed {
        signature: code.sign(&allowed).unwrap(),
        statement: allowed,
    };
    assert!(signed.verify(&code.verifying_key()).is_ok());
}

fn signed_rotation(
    principal: PrincipalId,
    next: &RecoveryCode,
    time: u64,
    old: &RecoveryCode,
    device: &SigningKey,
) -> (Signed<RecoveryKeyRotation>, Signature) {
    let statement = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: Some(Box::new(next.bind_backup_key(principal).unwrap())),
        principal,
        new_key: next.verifying_key(),
        rotated_at: Timestamp::from_millis(time),
        old_key: None,
    };
    let approval = device
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &statement)
        .unwrap();
    (
        Signed {
            signature: old.sign(&statement).unwrap(),
            statement,
        },
        approval,
    )
}

#[test]
fn recovery_rotation_requires_both_current_signers_and_refuses_replay_and_reuse() {
    use rtk_types::HasOutcome;
    let mut rng = SeededRng::from_u64(705);
    let principal = PrincipalId::from_bytes([42; 16]);
    let device = DeviceId::from_bytes([43; 16]);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let old = RecoveryCode::generate(&mut rng);
    let next = RecoveryCode::generate(&mut rng);
    let later = RecoveryCode::generate(&mut rng);
    let certificate = Signed::sign(
        DeviceCertificate {
            principal,
            device,
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(device),
            issued_at: Timestamp::from_millis(1),
        },
        &key,
    )
    .unwrap();
    let mut set =
        DeviceSet::from_initial(certificate, &key.verifying_key(), Some(old.verifying_key()))
            .unwrap();
    let (signed, approval) = signed_rotation(principal, &next, 10, &old, &key);
    // Both parties approved the rotation, but the binding came from another
    // code, or the new code named another principal.
    for binding in [
        old.bind_backup_key(principal).unwrap(),
        next.bind_backup_key(PrincipalId::from_bytes([99; 16]))
            .unwrap(),
    ] {
        let mut wrong = signed.clone();
        wrong.statement.backup_key = Some(Box::new(binding));
        wrong.signature = old.sign(&wrong.statement).unwrap();
        let approved = key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &wrong.statement)
            .unwrap();
        assert_eq!(
            set.rotate_recovery_key(wrong, approved, &key.verifying_key()),
            Err(IdentityError::SignatureInvalid)
        );
        assert_eq!(set.recovery_key(), Some(old.verifying_key()));
    }
    for (recovery_sig, device_sig) in [
        (Signature::from_bytes(&[0; 64]), approval),
        (signed.signature, Signature::from_bytes(&[0; 64])),
    ] {
        let before = set.clone();
        let invalid = Signed {
            statement: signed.statement.clone(),
            signature: recovery_sig,
        };
        assert_eq!(
            set.rotate_recovery_key(invalid, device_sig, &key.verifying_key())
                .unwrap_err()
                .outcome()
                .to_string(),
            "signature-invalid"
        );
        assert_eq!(set, before);
    }
    let before = set.clone();
    let (_, foreign_approval) = signed_rotation(principal, &next, 10, &old, &outsider);
    assert_eq!(
        set.rotate_recovery_key(signed.clone(), foreign_approval, &outsider.verifying_key())
            .unwrap_err()
            .outcome()
            .to_string(),
        "not-admitted"
    );
    assert_eq!(set, before);
    // Device-key continuity must use the current key, never a retired device signer.
    set.apply_device_key_rotation(
        DeviceKeyRotation::sign(
            principal,
            device,
            &key,
            &outsider,
            Timestamp::from_millis(2),
        )
        .unwrap(),
    )
    .unwrap();
    let before = set.clone();
    assert_eq!(
        set.rotate_recovery_key(signed.clone(), approval, &key.verifying_key())
            .unwrap_err()
            .outcome()
            .to_string(),
        "not-admitted"
    );
    assert_eq!(set, before);
    set.rotate_recovery_key(signed.clone(), foreign_approval, &outsider.verifying_key())
        .unwrap();
    assert_eq!(set.recovery_key(), Some(next.verifying_key()));
    for (target, time, signing_code, outcome) in [
        (&next, 10, &old, "not-admitted"), // replay
        (&later, 10, &next, "not-admitted"),
        (&later, 9, &next, "not-admitted"),
        (&old, 20, &next, "not-admitted"), // retired verifier cannot return
        (&later, 20, &old, "signature-invalid"), // retired signer cannot authorize
    ] {
        let (signed, approval) = signed_rotation(principal, target, time, signing_code, &outsider);
        let before = set.clone();
        assert_eq!(
            set.rotate_recovery_key(signed, approval, &outsider.verifying_key())
                .unwrap_err()
                .outcome()
                .to_string(),
            outcome
        );
        assert_eq!(set, before);
    }
    // With the predecessor in both signatures a corrected clock is harmless.
    let (mut signed, _) = signed_rotation(principal, &later, 9, &next, &outsider);
    signed.statement.old_key = Some(next.verifying_key());
    signed.signature = next.sign(&signed.statement).unwrap();
    let approval = outsider
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &signed.statement)
        .unwrap();
    set.rotate_recovery_key(signed, approval, &outsider.verifying_key())
        .unwrap();
    assert_eq!(set.recovery_key(), Some(later.verifying_key()));
    set.remove(
        Signed::sign(
            DeviceSetRemoval {
                ground: None,
                principal,
                device,
                removed_at: Timestamp::from_millis(21),
            },
            &outsider,
        )
        .unwrap(),
        &outsider.verifying_key(),
    )
    .unwrap();
    let fresh = RecoveryCode::generate(&mut rng);
    let (signed, approval) = signed_rotation(principal, &fresh, 30, &later, &outsider);
    let before = set.clone();
    assert_eq!(
        set.rotate_recovery_key(signed, approval, &outsider.verifying_key())
            .unwrap_err()
            .outcome()
            .to_string(),
        "not-admitted"
    );
    assert_eq!(set, before);
}

#[test]
fn recovery_code_admits_a_device_then_rotates_with_its_cosignature() {
    use rtk_types::HasOutcome;
    let mut rng = SeededRng::from_u64(906);
    let principal = PrincipalId::from_bytes([42; 16]);
    let lost_device = DeviceId::from_bytes([43; 16]);
    let lost = SigningKey::generate(&mut rng, KeyClass::Device);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let old = RecoveryCode::generate(&mut rng);
    let mut codes = RecoveryCodeStore::default();
    codes.enroll(&old);
    let initial = Signed::sign(
        DeviceCertificate {
            principal,
            device: lost_device,
            device_key: lost.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(lost_device),
            issued_at: Timestamp::from_millis(1),
        },
        &lost,
    )
    .unwrap();
    let mut set =
        DeviceSet::from_initial(initial, &lost.verifying_key(), Some(old.verifying_key())).unwrap();
    let removal = DeviceSetRecoveryRemoval {
        role: None,
        principal,
        device: lost_device,
        removed_at: Timestamp::from_millis(2),
    };
    set.remove_by_recovery(
        Signed {
            signature: old.sign(&removal).unwrap(),
            statement: removal,
        },
        &old.verifying_key(),
    )
    .unwrap();
    assert_eq!(set.active_devices().count(), 0);
    let candidate = DeviceCertificate {
        principal,
        device: DeviceId::from_bytes([44; 16]),
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: Timestamp::from_millis(3),
    };
    let issued = Signed {
        signature: old.sign(&candidate).unwrap(),
        statement: candidate.clone(),
    };
    let evidence = rtk_identity::DeviceProof::direct(&issued, &key).unwrap();
    set.admit_certificate(
        issued,
        &old.verifying_key(),
        &evidence,
        Timestamp::from_millis(3),
    )
    .unwrap();
    let (signer, next) = codes.consume(&old, &mut rng).unwrap();
    let (rotation, approval) = signed_rotation(principal, &next, 4, &old, &key);
    set.rotate_recovery_key(rotation, approval, &key.verifying_key())
        .unwrap();
    assert_eq!(set.recovery_key(), Some(signer.key));
    assert_eq!(
        codes
            .consume(&old, &mut rng)
            .err()
            .unwrap()
            .outcome()
            .to_string(),
        "not-admitted"
    );
    let before = set.clone();
    let candidate = DeviceCertificate {
        device: DeviceId::from_bytes([45; 16]),
        issued_at: Timestamp::from_millis(5),
        ..candidate
    };
    let issued = Signed {
        signature: old.sign(&candidate).unwrap(),
        statement: candidate,
    };
    let evidence = rtk_identity::DeviceProof::direct(&issued, &key).unwrap();
    assert_eq!(
        set.admit_certificate(
            issued,
            &old.verifying_key(),
            &evidence,
            Timestamp::from_millis(5)
        )
        .unwrap_err()
        .outcome()
        .to_string(),
        "not-admitted"
    );
    assert_eq!(set, before);
}

#[test]
fn order_review_predecessor_free_rotation_retains_its_wire_bytes() {
    #[derive(serde::Serialize)]
    struct Original {
        principal: PrincipalId,
        new_key: VerifyingKey,
        rotated_at: Timestamp,
    }
    let mut rng = SeededRng::from_u64(31_120);
    let original = Original {
        principal: PrincipalId::from_bytes([42; 16]),
        new_key: RecoveryCode::generate(&mut rng).verifying_key(),
        rotated_at: Timestamp::from_millis(110),
    };
    let bytes = rtk_codec::to_vec(&original).unwrap();
    let read: RecoveryKeyRotation = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(read.old_key, None);
    assert_eq!(read.new_key, original.new_key);
    assert_eq!(read.principal, original.principal);
    assert_eq!(read.rotated_at, original.rotated_at);
    assert_eq!(rtk_codec::to_vec(&read).unwrap(), bytes);
}
