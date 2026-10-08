use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_types::{ClientClass, DeviceId, KeyCustody, PrincipalId, Timestamp};

#[test]
fn recovery_code_refuses_device_and_controller_statement_classes() {
    let code = RecoveryCode::from_bytes(&[70; 16]).unwrap();
    let principal = PrincipalId::from_bytes([40; 16]);
    let device = DeviceId::from_bytes([41; 16]);
    let removal = DeviceSetRemoval {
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

#[test]
fn recovery_rotation_rejects_replay_regression_reuse_and_unadmitted_signers() {
    let mut rng = SeededRng::from_u64(705);
    let principal = PrincipalId::from_bytes([42; 16]);
    let device = DeviceId::from_bytes([43; 16]);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let old = RecoveryCode::generate(&mut rng);
    let first = RecoveryCode::generate(&mut rng);
    let second = RecoveryCode::generate(&mut rng);
    let third = RecoveryCode::generate(&mut rng);
    let initial = Signed::sign(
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
        DeviceSet::from_initial(initial, &key.verifying_key(), Some(old.verifying_key())).unwrap();
    let rotate = |code: &RecoveryCode, time, signer: &SigningKey| {
        Signed::sign(
            RecoveryKeyRotation {
                principal,
                new_key: code.verifying_key(),
                rotated_at: Timestamp::from_millis(time),
            },
            signer,
        )
        .unwrap()
    };
    assert_eq!(
        set.rotate_recovery_key(rotate(&first, 10, &outsider), &outsider.verifying_key())
            .unwrap_err(),
        IdentityError::NotAdmitted
    );
    set.rotate_recovery_key(rotate(&first, 10, &key), &key.verifying_key())
        .unwrap();
    set.rotate_recovery_key(rotate(&second, 20, &key), &key.verifying_key())
        .unwrap();
    for rotation in [
        rotate(&first, 10, &key),
        rotate(&third, 20, &key),
        rotate(&third, 19, &key),
        rotate(&first, 30, &key),
        rotate(&old, 30, &key),
        rotate(&second, 30, &key),
    ] {
        let before = set.clone();
        assert_eq!(
            set.rotate_recovery_key(rotation, &key.verifying_key())
                .unwrap_err(),
            IdentityError::DeviceSetConflict
        );
        assert_eq!(set, before);
    }
    let candidate = DeviceCertificate {
        principal,
        device: DeviceId::from_bytes([44; 16]),
        device_key: outsider.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: Timestamp::from_millis(21),
    };
    let stale = Signed {
        statement: candidate.clone(),
        signature: first.sign(&candidate).unwrap(),
    };
    assert_eq!(
        set.admit_certificate(stale, &first.verifying_key(), Timestamp::from_millis(21))
            .unwrap_err(),
        IdentityError::NotAdmitted
    );
    let current = Signed {
        statement: candidate.clone(),
        signature: second.sign(&candidate).unwrap(),
    };
    set.admit_certificate(current, &second.verifying_key(), Timestamp::from_millis(21))
        .unwrap();
    assert_eq!(set.recovery_key(), Some(second.verifying_key()));
}
