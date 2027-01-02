use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_types::{
    ControllerSeparation, DeviceId, DurationMs, HasOutcome, OrgId, PrincipalId, Timestamp,
};

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

#[test]
fn credentials_require_a_pinned_root_valid_signature_and_current_interval() {
    let mut rng = SeededRng::from_u64(801);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let unknown = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let issuer = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let org = OrgId::from_bytes([1; 16]);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        issuer.verifying_key(),
        at(1),
        at(1000),
        &root_key,
    )
    .unwrap();
    let credential = Signed::sign(
        PrincipalCredential {
            agent_of: None,
            may_add_agents: false,
            recovery_receipts: Vec::new(),
            external_roles: Vec::new(),
            enrollment_passkey: None,
            reissued: false,
            home_nonce: None,
            principal_id: PrincipalId::from_bytes([2; 16]),
            org,
            kind: PrincipalKind::Human,
            handle: None,
            controller_set: None,
            objection_windows: Default::default(),
            issued_at: at(2),
            expiry: at(100),
        },
        &issuer,
    )
    .unwrap();
    assert!(verify_principal_credential(&credential, &authority, &root, at(50)).is_ok());
    let mut tampered = credential.clone();
    tampered.statement.handle = Some("mallory@org.example".into());
    assert_eq!(
        verify_principal_credential(&tampered, &authority, &root, at(50)),
        Err(IdentityError::SignatureInvalid)
    );
    assert_eq!(
        verify_principal_credential(&credential, &authority, &root, at(100)),
        Err(IdentityError::NotAdmitted)
    );
    assert_eq!(
        verify_principal_credential(
            &credential,
            &authority,
            &OrgRoot::new(org, unknown.verifying_key()),
            at(50)
        )
        .unwrap_err()
        .outcome()
        .to_string(),
        "signature-invalid"
    );
}

#[test]
fn copied_workspace_and_every_named_wrong_material_role_are_refused() {
    let identity = WorkspaceIdentity {
        device: DeviceId::from_bytes([3; 16]),
        machine_binding: [4; 32],
        state_counter: 9,
        secret_handles: vec![],
    };
    let error = identity.load([5; 32], 9).unwrap_err();
    assert_eq!(error, IdentityError::MachineBindingMismatch);
    assert_eq!(error.outcome().to_string(), "policy-denied");
    assert!(!identity.load([4; 32], 9).unwrap().restored);
    assert!(identity.load([4; 32], 8).unwrap().restored);
    for material in [
        MaterialKind::Passkey,
        MaterialKind::Fido2,
        MaterialKind::OpenPgp,
        MaterialKind::Ssh,
    ] {
        assert_eq!(
            require_role(material, KeyRole::Device),
            Err(IdentityError::PolicyDenied)
        );
    }
    assert_eq!(
        require_role(MaterialKind::OpenPgp, KeyRole::OrgRoot),
        Err(IdentityError::PolicyDenied)
    );
    assert_eq!(
        require_role(MaterialKind::Passphrase, KeyRole::BrokerLogin),
        Err(IdentityError::PolicyDenied)
    );
}

#[test]
fn org_default_has_three_distinct_external_keys_and_exact_thresholds() {
    let mut rng = SeededRng::from_u64(802);
    let keys = std::array::from_fn(|_| ControllerKeyInfo {
        key: KeyMaterial::Ed25519(
            SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
        ),
        separation: ControllerSeparation::Cc1,
        on_agent_host: false,
    });
    let set = default_org_managed_set(keys).unwrap();
    assert_eq!(set.keys().len(), 3);
    assert_eq!(set.use_threshold(), 1);
    assert_eq!(set.change_threshold(), 2);
}

#[test]
fn recovery_loss_cases_emit_the_prd_member_texts() {
    for (kind, expected) in [
        (
            RecoveryEventKind::RecoveredWithRecoveryKey,
            "Alice recovered using a recovery key. No device survived.",
        ),
        (
            RecoveryEventKind::IdentityReissued,
            "Alice's identity was re-issued by Example. There is no cryptographic continuity.",
        ),
        (
            RecoveryEventKind::ControllerSetReestablished,
            "Alice's controller set was re-established by Example after a contested change.",
        ),
    ] {
        let event = recovery_event(
            PrincipalId::from_bytes([2; 16]),
            kind,
            None,
            Some(OrgId::from_bytes([1; 16])),
            at(1),
            at(2),
            DurationMs::from_hours(72),
        )
        .unwrap();
        assert_eq!(
            member_visible_text_named(&event, "Alice", Some("Example")),
            expected
        );
    }
}
