use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_types::{
    ClientClass, DeviceId, DurationMs, HasOutcome, KeyCustody, OrgId, PrincipalId, Timestamp,
};
fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
fn identity(seed: u8, domain: &str) -> (Principal, SigningKey, OrgRoot) {
    let mut rng = SeededRng::from_u64(u64::from(seed));
    let org = OrgId::from_bytes([seed; 16]);
    let id = PrincipalId::from_bytes([seed; 16]);
    let device_id = DeviceId::from_bytes([seed; 16]);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let issuer = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let mut root = OrgRoot::new(org, root_key.verifying_key());
    assert!(HandleNamespace::new(domain, &root).is_err());
    let namespace = Signed::sign(
        OrgNamespace {
            org,
            domain: domain.into(),
            root_generation: 0,
        },
        &root_key,
    )
    .unwrap();
    let mut bad = namespace.clone();
    bad.statement.org = OrgId::from_bytes([0; 16]);
    assert_eq!(
        root.pin_namespace(&bad),
        Err(IdentityError::SignatureInvalid)
    );
    let bad = Signed::sign(bad.statement, &root_key).unwrap();
    let before = root.clone();
    assert_eq!(
        root.pin_namespace(&bad).unwrap_err().outcome().to_string(),
        "policy-denied"
    );
    assert_eq!(root, before);
    root.pin_namespace(&namespace).unwrap();
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        issuer.verifying_key(),
        at(1),
        at(10_000_000_000),
        &root_key,
    )
    .unwrap();
    let devices = DeviceSet::from_initial(
        Signed::sign(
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
        .unwrap(),
        &device.verifying_key(),
        None,
    )
    .unwrap();
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let credential = PrincipalCredential {
        agent_of: None,
        may_add_agents: false,
        recovery_receipts: Vec::new(),
        external_roles: Vec::new(),
        enrollment_passkey: None,
        reissued: false,
        home_nonce: None,
        principal_id: id,
        org,
        kind: PrincipalKind::Human,
        handle: Some(format!("alice@{domain}")),
        controller_set: Some(set),
        objection_windows: Default::default(),
        issued_at: at(1),
        expiry: at(10_000_000_000),
    };
    let mut foreign = credential.clone();
    foreign.handle = Some("alice@unrelated.example".into());
    assert_eq!(
        verify_principal_credential(
            &Signed::sign(foreign, &issuer).unwrap(),
            &authority,
            &root,
            at(2)
        ),
        Err(IdentityError::PolicyDenied)
    );
    let principal = Principal::from_verified(
        &Signed::sign(credential, &issuer).unwrap(),
        &authority,
        &root,
        at(2),
        devices,
    )
    .unwrap();
    (principal, controller, root)
}

#[test]
fn handles_bind_the_root_and_return_exact_collision_retired_and_unknown_outcomes() {
    let (principal, _, root) = identity(41, "org.example");
    assert!(HandleNamespace::new("foreign.example", &root).is_err());
    for status in 0..3 {
        let mut namespace = HandleNamespace::new("org.example", &root).unwrap();
        if status == 0 {
            namespace.reserve("alice@org.example").unwrap();
        } else {
            namespace
                .issue("ALICE@org.example", principal.id())
                .unwrap();
        }
        if status == 2 {
            namespace.retire("alice@org.example").unwrap();
        }
        assert_eq!(
            normalize_handle("alice@org.example").unwrap().skeleton,
            normalize_handle("аlice@org.example").unwrap().skeleton
        );
        let collision = namespace
            .issue("аlice@org.example", PrincipalId::from_bytes([99; 16]))
            .unwrap_err();
        assert_eq!(collision.outcome().to_string(), "handle-unavailable");
        assert_eq!(collision.to_string(), "handle-unavailable");
        assert_eq!(
            namespace.issue("name@foreign.example", principal.id()),
            Err(IdentityError::PolicyDenied)
        );
        assert_eq!(
            namespace.rename(
                "missing@org.example",
                "new@org.example",
                principal.id(),
                RenameInitiator::PrincipalController
            ),
            Err(IdentityError::NotAdmitted)
        );
        if status == 2 {
            assert_eq!(
                namespace
                    .resolve("alice@org.example", at(2))
                    .outcome()
                    .unwrap()
                    .to_string(),
                "handle-retired"
            );
            assert_eq!(
                namespace.rename(
                    "alice@org.example",
                    "new@org.example",
                    principal.id(),
                    RenameInitiator::PrincipalController
                ),
                Err(IdentityError::HandleRetired)
            );
        }
        if status == 0 {
            let before = namespace.resolve("alice@org.example", at(2));
            assert_eq!(
                namespace
                    .rename(
                        "alice@org.example",
                        "new@org.example",
                        principal.id(),
                        RenameInitiator::PrincipalController
                    )
                    .unwrap_err()
                    .outcome()
                    .to_string(),
                "not-admitted"
            );
            assert_eq!(namespace.resolve("alice@org.example", at(2)), before);
            assert_eq!(
                namespace.resolve("new@org.example", at(2)),
                HandleResolution::NotFound
            );
            assert_eq!(
                namespace.issue("alice@org.example", principal.id()),
                Err(IdentityError::HandleUnavailable)
            );
            assert_eq!(
                namespace.resolve("alice@org.example", at(2)),
                namespace.resolve("unissued@org.example", at(2))
            );
        }
    }
}

#[test]
fn successor_is_two_way_informational_and_forward_deadlines_cannot_be_replayed_longer() {
    let (from, old_controller, root) = identity(42, "old.example");
    let (to, new_controller, _) = identity(43, "new.example");
    let statement = SuccessorAttestation {
        from_principal: from.id(),
        from_org: from.org(),
        from_handle: "alice@old.example".into(),
        to_principal: to.id(),
        to_org: to.org(),
        to_handle: "alice@new.example".into(),
        issued_at: at(2),
        expiry: at(1000),
        forward_until: Some(at(500)),
    };
    let signed =
        SignedSuccessorAttestation::sign_ed25519(statement, &[&old_controller], &[&new_controller])
            .unwrap();
    let verify = |signed: &SignedSuccessorAttestation, now| {
        signed.verify(
            &from,
            &to,
            &[],
            &[],
            at(now),
            at(now),
            DurationMs::from_hours(1),
            None,
        )
    };
    let verified = verify(&signed, 3).unwrap();
    let mut partial = signed.clone();
    let mut old = from.credential().clone();
    let external = SigningKey::generate(&mut SeededRng::from_u64(155), KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    old.controller_set = Some(
        ControllerSet::new(
            1,
            vec![
                KeyMaterial::Ed25519(old_controller.verifying_key()),
                key.clone(),
            ],
            2,
            2,
        )
        .unwrap(),
    );
    let complete = |proof: &SignedSuccessorAttestation, live| {
        proof.complete_at_heads(
            &old,
            to.credential(),
            at(3),
            |p, id| live && p == from.id() && id == key.id().unwrap(),
            None,
        )
    };
    assert!(!complete(&partial, true).unwrap());
    assert_eq!(
        partial.signing_bytes(from.id()).unwrap(),
        rtk_crypto::signed_bytes(SUCCESSOR_FROM, &signed.statement).unwrap()
    );
    for _ in 0..2 {
        partial
            .contribute(
                from.id(),
                &key,
                rtk_proto::ControllerSignature::Ed25519(
                    external.sign(SUCCESSOR_FROM, &signed.statement).unwrap(),
                ),
                None,
            )
            .unwrap();
        assert!(complete(&partial, true).unwrap());
        assert!(complete(&partial, false).is_err());
    }
    partial
        .contribute(
            from.id(),
            &key,
            rtk_proto::ControllerSignature::Ed25519(
                external.sign(SUCCESSOR_TO, &signed.statement).unwrap(),
            ),
            None,
        )
        .unwrap();
    assert!(complete(&partial, true).is_err());
    let mut one_direction = signed.clone();
    one_direction.to_signatures.clear();
    assert_eq!(verify(&one_direction, 3), Err(IdentityError::PolicyDenied));
    one_direction.to_signatures = signed.from_signatures.clone();
    assert_eq!(verify(&one_direction, 3), Err(IdentityError::PolicyDenied));
    let mut changed = signed.clone();
    changed.statement.to_principal = from.id();
    assert_eq!(verify(&changed, 3), Err(IdentityError::PolicyDenied));
    let mut too_long = signed.statement.clone();
    too_long.forward_until = Some(
        too_long
            .issued_at
            .saturating_add(DurationMs::from_days(90))
            .saturating_add(DurationMs::from_millis(1)),
    );
    too_long.expiry = too_long
        .forward_until
        .unwrap()
        .saturating_add(DurationMs::from_millis(1));
    let too_long =
        SignedSuccessorAttestation::sign_ed25519(too_long, &[&old_controller], &[&new_controller])
            .unwrap();
    let before = (from.clone(), to.clone());
    assert_eq!(
        verify(&too_long, 3).unwrap_err().outcome().to_string(),
        "policy-denied"
    );
    assert_eq!((from.clone(), to.clone()), before);
    assert_eq!(from.devices().active_devices().count(), 1);
    assert_eq!(to.devices().active_devices().count(), 1);
    let mut namespace = HandleNamespace::new("old.example", &root).unwrap();
    namespace.issue("alice@old.example", from.id()).unwrap();
    namespace.retire("alice@old.example").unwrap();
    let before = namespace.resolve("alice@old.example", at(3));
    assert_eq!(
        namespace
            .publish_successor_forward("alice@old.example", &verified, at(4))
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    assert_eq!(namespace.resolve("alice@old.example", at(3)), before);
    let mut other = HandleNamespace::new("old.example", &root).unwrap();
    other
        .issue("alice@old.example", PrincipalId::from_bytes([99; 16]))
        .unwrap();
    other.retire("alice@old.example").unwrap();
    let before = other.resolve("alice@old.example", at(3));
    assert_eq!(
        other
            .publish_successor_forward("alice@old.example", &verified, at(3))
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    assert_eq!(other.resolve("alice@old.example", at(3)), before);
    namespace
        .publish_successor_forward("alice@old.example", &verified, at(3))
        .unwrap();
    let HandleResolution::Retired {
        forward: Some(forward),
    } = namespace.resolve("alice@old.example", at(4))
    else {
        panic!("missing forward")
    };
    assert_eq!(forward.principal, to.id());
    assert_eq!(forward.org, "new.example");
    assert_eq!(forward.until, at(500));
    let later = verify(&signed, 499).unwrap();
    namespace
        .publish_successor_forward("alice@old.example", &later, at(499))
        .unwrap();
    assert_eq!(
        namespace.resolve("alice@old.example", at(500)),
        HandleResolution::Retired { forward: None }
    );
    let expired = verify(&signed, 501).unwrap();
    assert_eq!(
        namespace.publish_successor_forward("alice@old.example", &expired, at(501)),
        Err(IdentityError::PolicyDenied)
    );
}
