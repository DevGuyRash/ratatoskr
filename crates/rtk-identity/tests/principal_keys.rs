use proptest::prelude::*;
use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_types::{ClientClass, DeviceId, KeyCustody, OrgId, PrincipalId, Timestamp};
fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

struct Fixture {
    principal: Principal,
    device: SigningKey,
    key: PrincipalSigningKey,
    next: PrincipalSigningKey,
    state: PrincipalKeyState,
    issuer: SigningKey,
    authority: IdentityAuthorityKeyCertificate,
    root: OrgRoot,
}
fn fixture() -> Fixture {
    let mut rng = SeededRng::from_u64(806);
    let id = PrincipalId::from_bytes([1; 16]);
    let org = OrgId::from_bytes([2; 16]);
    let device_id = DeviceId::from_bytes([3; 16]);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let issuer = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        issuer.verifying_key(),
        at(1),
        at(1000),
        &root_key,
    )
    .unwrap();
    let certificate = Signed::sign(
        DeviceCertificate {
            principal: id,
            device: device_id,
            device_key: device.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(device_id),
            issued_at: at(1),
        },
        &device,
    )
    .unwrap();
    let devices = DeviceSet::from_initial(certificate, &device.verifying_key(), None).unwrap();
    let principal = Principal::from_verified(
        &Signed::sign(
            PrincipalCredential {
                principal_id: id,
                org,
                kind: PrincipalKind::Human,
                handle: None,
                controller_set: None,
                issued_at: at(1),
                expiry: at(1000),
            },
            &issuer,
        )
        .unwrap(),
        &authority,
        &root,
        at(2),
        devices,
    )
    .unwrap();
    let key = PrincipalSigningKey::generate(&mut rng);
    let next = PrincipalSigningKey::generate(&mut rng);
    let certificate = Signed::sign(
        PrincipalKeyCertificate {
            principal: id,
            org,
            key: key.public_key(),
            issued_at: at(2),
            expiry: at(900),
        },
        &issuer,
    )
    .unwrap();
    let state =
        PrincipalKeyState::from_certificate(&certificate, &principal, &authority, &root, at(2))
            .unwrap();
    let mut swapped = certificate.clone();
    swapped.statement.key = next.public_key();
    assert_eq!(
        PrincipalKeyState::from_certificate(&swapped, &principal, &authority, &root, at(2)),
        Err(IdentityError::SignatureInvalid)
    );
    Fixture {
        principal,
        device,
        key,
        next,
        state,
        issuer,
        authority,
        root,
    }
}
fn signed(f: &Fixture) -> SignedPrincipalKeyRotation {
    let statement = PrincipalKeyRotation {
        principal: f.principal.id(),
        old_key: f.key.public_key(),
        new_key: f.next.public_key(),
        generation: 1,
        approving_device: DeviceId::from_bytes([3; 16]),
    };
    SignedPrincipalKeyRotation {
        principal_signature: f.key.sign_rotation(&statement).unwrap(),
        device_signature: f
            .device
            .sign(PRINCIPAL_KEY_DEVICE_APPROVAL, &statement)
            .unwrap(),
        statement,
    }
}

#[test]
fn principal_rotation_requires_old_principal_and_current_device_and_rejects_replay() {
    let mut f = fixture();
    let rotation = signed(&f);
    for missing_device in [true, false] {
        let mut missing = rotation.clone();
        if missing_device {
            missing.device_signature = Signature::from_bytes(&[0; 64]);
        } else {
            missing.principal_signature = Signature::from_bytes(&[0; 64]);
        }
        let before = f.state.clone();
        assert_eq!(
            f.state.apply_rotation(&missing, &f.principal, at(3), at(3)),
            Err(IdentityError::SignatureInvalid)
        );
        assert_eq!(f.state, before);
    }
    let mut foreign = rotation.clone();
    foreign.statement.approving_device = DeviceId::from_bytes([9; 16]);
    foreign.principal_signature = f.key.sign_rotation(&foreign.statement).unwrap();
    foreign.device_signature = f
        .device
        .sign(PRINCIPAL_KEY_DEVICE_APPROVAL, &foreign.statement)
        .unwrap();
    assert_eq!(
        f.state.apply_rotation(&foreign, &f.principal, at(3), at(3)),
        Err(IdentityError::NotAdmitted)
    );
    f.state
        .apply_rotation(&rotation, &f.principal, at(3), at(3))
        .unwrap();
    assert_eq!(f.state.key(), f.next.public_key());
    assert_eq!(f.state.generation(), 1);
    assert_eq!(
        f.state
            .apply_rotation(&rotation, &f.principal, at(4), at(4)),
        Err(IdentityError::DeviceSetConflict)
    );
    let backward = PrincipalKeyRotation {
        old_key: f.next.public_key(),
        new_key: f.key.public_key(),
        generation: 2,
        ..rotation.statement
    };
    let backward = SignedPrincipalKeyRotation {
        principal_signature: f.next.sign_rotation(&backward).unwrap(),
        device_signature: f
            .device
            .sign(PRINCIPAL_KEY_DEVICE_APPROVAL, &backward)
            .unwrap(),
        statement: backward,
    };
    assert_eq!(
        f.state
            .apply_rotation(&backward, &f.principal, at(4), at(4)),
        Err(IdentityError::DeviceSetConflict)
    );
}

proptest! {
    #[test]
    fn untrusted_principal_rotation_cannot_change_state(index in 0usize..64, delta in 1u8..=255) {
        let mut f = fixture();
        let before = f.state.clone();
        let mut rotation = signed(&f);
        let mut signature = rotation.device_signature.to_bytes();
        signature[index] ^= delta;
        rotation.device_signature = Signature::from_bytes(&signature);
        prop_assert!(f.state.apply_rotation(&rotation, &f.principal, at(3), at(3)).is_err());
        prop_assert_eq!(f.state, before);
    }
}

#[test]
fn principal_rotation_cannot_use_a_retired_device_signing_key() {
    let mut f = fixture();
    let mut rotation = signed(&f);
    let mut rng = SeededRng::from_u64(812);
    let replacement = SigningKey::generate(&mut rng, KeyClass::Device);
    let mut devices = f.principal.devices().clone();
    devices
        .apply_device_key_rotation(
            DeviceKeyRotation::sign(
                rotation.statement.approving_device,
                &f.device,
                replacement.verifying_key(),
                at(3),
            )
            .unwrap(),
        )
        .unwrap();
    let principal = Principal::from_verified(
        &Signed::sign(f.principal.credential().clone(), &f.issuer).unwrap(),
        &f.authority,
        &f.root,
        at(4),
        devices,
    )
    .unwrap();
    assert_eq!(
        f.state.apply_rotation(&rotation, &principal, at(4), at(4)),
        Err(IdentityError::SignatureInvalid)
    );
    rotation.device_signature = replacement
        .sign(PRINCIPAL_KEY_DEVICE_APPROVAL, &rotation.statement)
        .unwrap();
    f.state
        .apply_rotation(&rotation, &principal, at(4), at(4))
        .unwrap();
    assert_eq!(f.state.key(), f.next.public_key());
}
