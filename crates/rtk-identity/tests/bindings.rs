use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_proto::{ControllerStatementBody, RoleBinding};
use rtk_types::{DurationMs, PrincipalId, Timestamp};

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
fn principal() -> PrincipalId {
    PrincipalId::from_bytes([50; 16])
}
fn authorize(
    key: KeyMaterial,
    start: u64,
    expiry: u64,
    controller: &SigningKey,
) -> SignedControllerStatement {
    SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal(),
            signed_at: at(start),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key,
                validity_start: at(start),
                expiry: at(expiry),
                status_sources: vec![],
            }),
        },
        &[controller],
    )
    .unwrap()
}

#[test]
fn renewal_requires_exact_signed_interval_and_a_still_live_binding() {
    let mut rng = SeededRng::from_u64(706);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut rng, KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let attest = |start, expiry| {
        IdentityAttestation::sign_ed25519(
            principal(),
            key.clone(),
            at(start),
            at(expiry),
            &controller,
            &external,
            None,
        )
        .unwrap()
    };
    let binding = ExternalRoleBinding::new_verified_ed25519(
        principal(),
        BindingRole::Controller,
        attest(1, 1000),
        &set,
        &[],
        &authorize(key.clone(), 1, 1000, &controller),
        &external.verifying_key(),
        at(2),
        None,
        at(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    // N24: each failed renewal preserves the entire binding, including its authority.
    let other = SigningKey::generate(&mut rng, KeyClass::Controller);
    for (renew_start, signed_start, identity, material, signer) in [
        (
            500,
            500,
            PrincipalId::from_bytes([99; 16]),
            key.clone(),
            &external,
        ),
        (
            500,
            500,
            principal(),
            KeyMaterial::ExternalEd25519(other.verifying_key()),
            &other,
        ),
        (1000, 1000, principal(), key.clone(), &external),
        (499, 500, principal(), key.clone(), &external),
    ] {
        let attestation = IdentityAttestation::sign_ed25519(
            identity,
            material.clone(),
            at(signed_start),
            at(2000),
            &controller,
            signer,
            None,
        )
        .unwrap();
        let mut authorization = authorize(material, signed_start, 2000, &controller);
        authorization.statement.principal = identity;
        authorization =
            SignedControllerStatement::sign_ed25519(authorization.statement, &[&controller])
                .unwrap();
        let mut unchanged = binding.clone();
        assert_eq!(
            unchanged.renew(
                at(renew_start),
                at(2000),
                attestation,
                &set,
                &[],
                &authorization,
                None,
                at(600),
                None,
                at(600),
                DurationMs::from_hours(1),
                None,
                None,
            ),
            Err(IdentityError::PolicyDenied)
        );
        assert_eq!(unchanged, binding);
    }
    let authorization = authorize(key.clone(), 500, 2000, &controller);
    let mut extended = binding.clone();
    assert_eq!(
        extended.renew(
            at(500),
            at(3000),
            attest(500, 2000),
            &set,
            &[],
            &authorization,
            None,
            at(600),
            None,
            at(600),
            DurationMs::from_hours(1),
            None,
            None,
        ),
        Err(IdentityError::PolicyDenied)
    );
    assert_eq!(extended, binding);
    for now in [1000, 1001] {
        assert_eq!(
            extended.renew(
                at(500),
                at(2000),
                attest(500, 2000),
                &set,
                &[],
                &authorization,
                None,
                at(now),
                None,
                at(now),
                DurationMs::from_hours(1),
                None,
                None,
            ),
            Err(IdentityError::PolicyDenied)
        );
        assert_eq!(extended, binding);
    }
    extended
        .renew(
            at(500),
            at(2000),
            attest(500, 2000),
            &set,
            &[],
            &authorization,
            None,
            at(600),
            None,
            at(600),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap();
    assert_eq!(extended.expiry(), at(2000));
    for (start, expiry) in [(499, 2000), (500, 1999)] {
        let before = extended.clone();
        let error = extended
            .renew(
                at(start),
                at(expiry),
                attest(start, expiry),
                &set,
                &[],
                &authorize(key.clone(), start, expiry, &controller),
                None,
                at(600),
                None,
                at(600),
                DurationMs::from_hours(1),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(
            rtk_types::HasOutcome::outcome(&error).to_string(),
            "policy-denied"
        );
        assert_eq!(extended, before);
    }
    // Different source lists for the same signed interval must not race/roll back each other.
    let mut competing = authorization.statement.clone();
    if let ControllerStatementBody::RoleBinding(binding) = &mut competing.body {
        binding.status_sources = vec!["https://other.example/status".into()];
    }
    let competing = SignedControllerStatement::sign_ed25519(competing, &[&controller]).unwrap();
    let before = extended.clone();
    assert_eq!(
        extended.renew(
            at(500),
            at(2000),
            attest(500, 2000),
            &set,
            &[],
            &competing,
            None,
            at(601),
            None,
            at(601),
            DurationMs::from_hours(1),
            None,
            None,
        ),
        Err(IdentityError::PolicyDenied)
    );
    assert_eq!(extended, before);
    let mut revoked = binding.clone();
    let revocation = revoked.revocation_statement(None).unwrap();
    revoked
        .revoke_by_controllers(
            &revocation,
            &[(
                KeyMaterial::Ed25519(controller.verifying_key())
                    .id()
                    .unwrap(),
                ControllerSignature::Ed25519(
                    controller.sign(BINDING_REVOCATION, &revocation).unwrap(),
                ),
            )],
            &set,
            &[],
            at(400),
            at(400),
            at(400),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    let before = revoked.clone();
    assert_eq!(
        revoked.renew(
            at(500),
            at(2000),
            attest(500, 2000),
            &set,
            &[],
            &authorization,
            None,
            at(600),
            None,
            at(600),
            DurationMs::from_hours(1),
            None,
            None,
        ),
        Err(IdentityError::PolicyDenied)
    );
    assert_eq!(revoked, before);
}

#[test]
fn role_binding_can_be_authorized_by_an_active_device_and_current_recovery_signer() {
    let mut rng = SeededRng::from_u64(707);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let other_controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut rng, KeyClass::Controller);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let recovery = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
    let wrong_device = SigningKey::generate(&mut rng, KeyClass::Device);
    let wrong_recovery = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
    let id = rtk_types::DeviceId::from_bytes([52; 16]);
    let devices = DeviceSet::from_initial(
        Signed::sign(
            DeviceCertificate {
                principal: principal(),
                device: id,
                device_key: device.verifying_key(),
                client_class: rtk_types::ClientClass::Native,
                key_custody: rtk_types::KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(id),
                issued_at: at(1),
            },
            &device,
        )
        .unwrap(),
        &device.verifying_key(),
        Some(recovery.verifying_key()),
    )
    .unwrap();
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(controller.verifying_key()),
            KeyMaterial::Ed25519(other_controller.verifying_key()),
        ],
        1,
        2,
    )
    .unwrap();
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let attestation = IdentityAttestation::sign_ed25519(
        principal(),
        key.clone(),
        at(1),
        at(1000),
        &controller,
        &external,
        None,
    )
    .unwrap();
    let authorization = authorize(key, 1, 1000, &controller);
    assert_eq!(
        ExternalRoleBinding::new_verified_ed25519(
            principal(),
            BindingRole::Controller,
            attestation.clone(),
            &set,
            &[],
            &authorization,
            &external.verifying_key(),
            at(2),
            None,
            at(2),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap_err(),
        IdentityError::PolicyDenied
    );
    let device_signature = device
        .sign(DEVICE_ROLE_BINDING_AUTHORIZATION, &authorization.statement)
        .unwrap();
    let recovery_signature = recovery
        .sign(
            RECOVERY_ROLE_BINDING_AUTHORIZATION,
            &authorization.statement,
        )
        .unwrap();
    let binding = ExternalRoleBinding::new_verified_by_device_and_recovery(
        attestation.clone(),
        &set,
        &[],
        &authorization.statement,
        &devices,
        &device_signature,
        &recovery_signature,
        None,
        at(2),
        at(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    assert_eq!(binding.principal(), principal());
    assert_eq!(binding.role(), BindingRole::Controller);
    for (device_sig, recovery_sig) in [
        (
            wrong_device
                .sign(DEVICE_ROLE_BINDING_AUTHORIZATION, &authorization.statement)
                .unwrap(),
            recovery_signature,
        ),
        (
            device_signature,
            wrong_recovery
                .sign(
                    RECOVERY_ROLE_BINDING_AUTHORIZATION,
                    &authorization.statement,
                )
                .unwrap(),
        ),
    ] {
        assert_eq!(
            ExternalRoleBinding::new_verified_by_device_and_recovery(
                attestation.clone(),
                &set,
                &[],
                &authorization.statement,
                &devices,
                &device_sig,
                &recovery_sig,
                None,
                at(2),
                at(2),
                DurationMs::from_hours(1),
                None,
                None,
            )
            .unwrap_err(),
            IdentityError::SignatureInvalid
        );
    }
    let mut changed = authorization.statement.clone();
    let ControllerStatementBody::RoleBinding(role) = &mut changed.body else {
        unreachable!()
    };
    role.role = BindingRole::RecoverySigner;
    assert_eq!(
        ExternalRoleBinding::new_verified_by_device_and_recovery(
            attestation.clone(),
            &set,
            &[],
            &changed,
            &devices,
            &device_signature,
            &recovery_signature,
            None,
            at(2),
            at(2),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap_err(),
        IdentityError::SignatureInvalid
    );
    assert_eq!(
        ExternalRoleBinding::new_verified_by_device_and_recovery(
            attestation,
            &set,
            &[],
            &authorization.statement,
            &devices,
            &device_signature,
            &recovery_signature,
            None,
            at(100),
            at(2),
            DurationMs::from_millis(1),
            None,
            None,
        )
        .unwrap_err(),
        IdentityError::PolicyInputStale
    );
}
