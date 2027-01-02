use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_types::{ClientClass, DeviceId, KeyCustody, OrgId, PrincipalId, Timestamp};

#[test]
fn org_enrolled_device_set_cannot_be_relabelled_by_another_org_credential() {
    let mut rng = SeededRng::from_u64(703);
    let principal = PrincipalId::from_bytes([30; 16]);
    let org = OrgId::from_bytes([31; 16]);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        authority_key.verifying_key(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &root_key,
    )
    .unwrap();
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = Signed::sign(
        DeviceCertificate {
            principal,
            device: DeviceId::from_bytes([32; 16]),
            device_key: device_key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::OrgEnrollment(org),
            issued_at: Timestamp::from_millis(1),
        },
        &authority_key,
    )
    .unwrap();
    let devices = DeviceSet::from_initial_org(
        device,
        &authority,
        &root,
        Timestamp::from_millis(2),
        PrincipalKind::Agent,
        None,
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
        principal_id: principal,
        org,
        kind: PrincipalKind::Agent,
        handle: None,
        controller_set: None,
        objection_windows: Default::default(),
        issued_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    assert!(
        Principal::from_verified(
            &Signed::sign(credential.clone(), &authority_key).unwrap(),
            &authority,
            &root,
            Timestamp::from_millis(2),
            devices.clone()
        )
        .is_ok()
    );
    let foreign_org = OrgId::from_bytes([33; 16]);
    let reissued = Principal::from_reissued(
        PrincipalId::from_bytes([99; 16]),
        &Signed::sign(credential.clone(), &authority_key).unwrap(),
        &authority,
        &root,
        Timestamp::from_millis(2),
        devices.clone(),
    )
    .unwrap();
    assert_eq!(
        reissued.marking().unwrap().text(),
        "reissued — no continuity"
    );
    assert_eq!(
        Principal::from_reissued(
            principal,
            &Signed::sign(credential.clone(), &authority_key).unwrap(),
            &authority,
            &root,
            Timestamp::from_millis(2),
            devices.clone()
        )
        .unwrap_err(),
        IdentityError::PolicyDenied
    );
    let foreign_root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let foreign_authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let foreign_root = OrgRoot::new(foreign_org, foreign_root_key.verifying_key());
    let foreign_authority = IdentityAuthorityKeyCertificate::sign(
        foreign_org,
        foreign_authority_key.verifying_key(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &foreign_root_key,
    )
    .unwrap();
    let foreign_credential = Signed::sign(
        PrincipalCredential {
            org: foreign_org,
            ..credential
        },
        &foreign_authority_key,
    )
    .unwrap();
    assert_eq!(
        Principal::from_verified(
            &foreign_credential,
            &foreign_authority,
            &foreign_root,
            Timestamp::from_millis(2),
            devices
        )
        .unwrap_err(),
        IdentityError::PolicyDenied
    );
}

#[test]
fn repeated_compromise_statements_never_shrink_the_suspect_range() {
    let mut rng = SeededRng::from_u64(704);
    let org = OrgId::from_bytes([34; 16]);
    let key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let mut root = OrgRoot::new(org, key.verifying_key());
    for (reported, earliest) in [(10, 10), (500, 10), (5, 5), (10, 5)] {
        let signed = Signed::sign(
            RootCompromiseStatement {
                org,
                root: key.verifying_key(),
                compromised_since: Timestamp::from_millis(reported),
            },
            &key,
        )
        .unwrap();
        root.apply_compromise(&signed).unwrap();
        assert_eq!(
            root.compromised_since(),
            Some(Timestamp::from_millis(earliest))
        );
        assert!(root.statement_is_suspect(Timestamp::from_millis(10)));
        assert!(!root.statement_is_suspect(Timestamp::from_millis(earliest - 1)));
    }
}

#[test]
fn sponsored_enrollment_binds_the_signed_first_device_without_admitting_its_sponsor() {
    let mut rng = SeededRng::from_u64(704);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let sponsor = SigningKey::generate(&mut rng, KeyClass::Device);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let org = OrgId::from_bytes([31; 16]);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let now = Timestamp::from_millis(10);
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        authority_key.verifying_key(),
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(20),
        &root_key,
    )
    .unwrap();
    let approver = DeviceId::from_bytes([32; 16]);
    let device = DeviceId::from_bytes([33; 16]);
    let first = Signed::sign(
        DeviceCertificate {
            principal: PrincipalId::from_bytes([30; 16]),
            device,
            device_key: device_key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(approver),
            issued_at: now,
        },
        &sponsor,
    )
    .unwrap();
    let proof = Signed::sign(
        rtk_proto::SponsoredAdmission::new(
            org,
            PrincipalKind::Agent,
            sponsor.verifying_key(),
            now,
            &first,
        )
        .unwrap(),
        &authority_key,
    )
    .unwrap();
    let start = |certificate, kind| {
        DeviceSet::from_sponsored(certificate, &proof, &authority, &root, kind, None)
    };
    let mut set = start(first.clone(), PrincipalKind::Agent).unwrap();
    assert_eq!(set.active_devices().collect::<Vec<_>>(), vec![device]);
    assert!(set.device(approver).is_none());
    assert!(start(first.clone(), PrincipalKind::Human).is_err());
    // An agent approval cannot be relabeled as a service approval.
    assert!(start(first.clone(), PrincipalKind::Service).is_err());
    // A clock that ran ahead dated the approval, and the authority's certificate was made again
    // since, for an earlier time.
    let corrected = IdentityAuthorityKeyCertificate::sign(
        org,
        authority_key.verifying_key(),
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(5),
        &root_key,
    )
    .unwrap();
    assert!(
        DeviceSet::from_sponsored(
            first.clone(),
            &proof,
            &corrected,
            &root,
            PrincipalKind::Agent,
            None
        )
        .is_ok()
    );
    let mut another = first.statement;
    another.device = DeviceId::from_bytes([34; 16]);
    let another_key = SigningKey::generate(&mut rng, KeyClass::Device);
    another.device_key = another_key.verifying_key();
    let second = Signed::sign(another.clone(), &sponsor).unwrap();
    assert!(start(second.clone(), PrincipalKind::Agent).is_err());
    let evidence = rtk_identity::DeviceProof::direct(&second, &another_key).unwrap();
    assert_eq!(
        set.admit_certificate(second, &sponsor.verifying_key(), &evidence, now)
            .unwrap_err(),
        IdentityError::NotAdmitted
    );
    another.admitted_by = Admitter::Device(device);
    let issued = Signed::sign(another, &device_key).unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&issued, &another_key).unwrap();
    set.admit_certificate(issued, &device_key.verifying_key(), &evidence, now)
        .unwrap();
    assert_eq!(set.active_devices().count(), 2);
}
