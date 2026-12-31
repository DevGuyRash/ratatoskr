mod common;
use common::*;
use rtk_mls::*;
use rtk_proto::{JoinConsent, Signed};
use rtk_types::*;
use std::{cell::Cell, collections::BTreeSet};

#[test]
fn consent_is_bound_and_rechecked_before_any_welcome_processing() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let wrong = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    let kp = bob.key_package(&w);
    let consent = bob.consent(&w, &kp, space(), alice.certificate.principal);
    for changed in 0..5 {
        let mut body = consent.statement().clone();
        match changed {
            0 => body.space = SpaceId::from_bytes([99; 16]),
            1 => body.inviter_principal = wrong.certificate.principal,
            2 => body.key_package_ref.0[0] ^= 1,
            3 => body.expiry = w.now,
            _ => {}
        }
        let signed = if changed == 4 {
            wrong.signer.sign_statement(body.clone()).unwrap()
        } else {
            bob.signer.sign_statement(body.clone()).unwrap()
        };
        assert!(matches!(
            VerifiedJoinConsent::verify(
                signed,
                &kp,
                space(),
                alice.certificate.principal,
                &w.validation()
            ),
            Err(Error::JoinConsent)
        ));
    }
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let denied = group.add_member(
        &p,
        &alice.signer,
        &header,
        &consent,
        &w.validation(),
        |_| Err(Error::Refused(Outcome::PolicyInputStale)),
    );
    assert_eq!(denied.err().unwrap().outcome(), Outcome::PolicyInputStale);
    assert_eq!(group.info(&p, &w.validation()).unwrap().epoch, 0);
    let messages = group
        .add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        Group::welcome_recipient(&messages.welcome).unwrap(),
        kp.reference()
    );
    assert!(Group::welcome_recipient(&messages.commit).is_err());
    group
        .merge_pending(
            &p,
            &alice.signer,
            std::slice::from_ref(&messages.consent),
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    tx.commit();
    let calls = Cell::new(0);
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    assert!(matches!(
        Group::join(
            &p,
            &messages.welcome,
            &consent,
            &GroupPolicy::default(),
            &w.validation(),
            |_| {
                calls.set(calls.get() + 1);
                Err(Error::Refused(Outcome::DeclinedByRecipientPolicy))
            }
        ),
        Err(Error::Refused(Outcome::DeclinedByRecipientPolicy))
    ));
    assert_eq!(calls.get(), 1);
    // Even without rollback, the KeyPackage was untouched on manifest denial.
    Group::join(
        &p,
        &messages.welcome,
        &consent,
        &GroupPolicy::default(),
        &w.validation(),
        |_| Ok(()),
    )
    .unwrap();
    tx.commit();
    assert_eq!(bob.info(&w, group).epoch, 1);
    assert_eq!(
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes(),
        bob.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
}

#[test]
fn welcome_validation_failure_rolls_back_key_package_consumption() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    let kp = bob.key_package(&w);
    let consent = bob.consent(&w, &kp, space(), alice.certificate.principal);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let messages = group
        .add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    group
        .merge_pending(
            &p,
            &alice.signer,
            std::slice::from_ref(&messages.consent),
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    tx.commit();
    let forged = |_: &rtk_proto::DeviceCertificate| Err(Error::Credential);
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        let validation = Validation {
            verify_certificate: &forged,
            ..w.validation()
        };
        assert!(matches!(
            Group::join(
                &p,
                &messages.welcome,
                &consent,
                &GroupPolicy::default(),
                &validation,
                |_| Ok(())
            ),
            Err(Error::Credential)
        ));
    }
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    Group::join(
        &p,
        &messages.welcome,
        &consent,
        &GroupPolicy::default(),
        &w.validation(),
        |_| Ok(()),
    )
    .unwrap();
    tx.commit();
    assert_eq!(bob.info(&w, group).members.len(), 2);
}

#[test]
fn pairs_solo_and_bridged_membership_locks() {
    let w = World::new();
    let mut alice = w.device(1);
    let bob = w.device(2);
    let mut outsider = w.device(3);
    let pair = MembershipLock::Pair(alice.certificate.principal, bob.certificate.principal);
    let group = alice.create(
        &w,
        space(),
        GroupPolicy {
            membership: pair.clone(),
            ..Default::default()
        },
    );
    let kp = outsider.key_package(&w);
    let consent = outsider.consent(&w, &kp, space(), alice.certificate.principal);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(matches!(
        group.add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(())
        ),
        Err(Error::MembershipLock)
    ));
    drop(tx);
    let operated = w.device_for(
        4,
        bob.certificate.principal,
        KeyCustody::OperatedBy("bridge operator".parse().unwrap()),
    );
    assert!(pair.check(&operated.certificate).is_err());
    assert!(
        MembershipLock::Solo(alice.certificate.principal)
            .check(&bob.certificate)
            .is_err()
    );
    assert!(
        MembershipLock::Solo(alice.certificate.principal)
            .check(&alice.certificate)
            .is_ok()
    );
    let another = w.device_for(5, alice.certificate.principal, KeyCustody::PrincipalHeld);
    assert!(pair.check(&another.certificate).is_ok());
    let bridge = MembershipLock::BridgedPair {
        bridge: operated.certificate.principal,
        platform: "matrix".into(),
        platform_user: "@user:example.org".into(),
        linked_principal: Some(alice.certificate.principal),
        counterpart: outsider.certificate.principal,
    };
    for cert in [
        &operated.certificate,
        &alice.certificate,
        &outsider.certificate,
    ] {
        bridge.check(cert).unwrap();
    }
    assert!(bridge.check(&w.device(9).certificate).is_err());
    let mut unlocked = alice.info(&w, group).policy;
    unlocked.membership = MembershipLock::Unlocked;
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(matches!(
        group.update_policy(&p, &alice.signer, &header, &unlocked, &w.validation()),
        Err(Error::PolicyChanged)
    ));
}

#[test]
fn requirements_and_profiles_never_fall_back() {
    let w = World::new();
    let mut alice = w.device(1);
    let missing: CapabilityId = "unknown.required".parse().unwrap();
    let withdrawn: CapabilityId = "secret.s2".parse().unwrap();
    for (cap, expected) in [
        (
            missing.clone(),
            Outcome::UnsupportedRequirement { id: missing },
        ),
        (
            withdrawn.clone(),
            Outcome::CapabilityWithdrawn { id: withdrawn },
        ),
    ] {
        let tx = alice.store.transaction();
        let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        let error = Group::create(
            &p,
            space(),
            &alice.signer,
            &alice.certificate,
            GroupPolicy {
                required: BTreeSet::from([cap]),
                ..Default::default()
            },
            &w.validation(),
        )
        .err()
        .unwrap();
        assert_eq!(error.outcome(), expected);
    }
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let error = Group::create(
        &p,
        space(),
        &alice.signer,
        &alice.certificate,
        GroupPolicy {
            profile: Profile::LongTermConfidential,
            ..Default::default()
        },
        &w.validation(),
    )
    .err()
    .unwrap();
    assert!(matches!(error, Error::UnsupportedProfile(_)));
    assert_eq!(error.to_string(), "unsupported-requirement");
    assert_eq!(error.outcome().to_string(), "unsupported-requirement");
    assert!(matches!(
        Group::from_space(space()).info(&p, &w.validation()),
        Err(Error::GroupNotFound)
    ));
}

#[test]
fn injected_time_rejects_expired_key_packages_and_consent() {
    let w = World::new();
    let mut bob = w.device(2);
    let kp = bob.key_package(&w);
    let encoded = kp.encode().unwrap();
    let later = Validation {
        now: w.now.saturating_add(DurationMs::from_days(85)),
        ..w.validation()
    };
    let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
    assert!(matches!(
        KeyPackage::decode(&encoded, &p, &later),
        Err(Error::KeyPackageLifetime)
    ));
    let consent = Signed {
        statement: JoinConsent {
            space: space(),
            key_package_ref: kp.reference(),
            inviter_principal: PrincipalId::from_bytes([1; 16]),
            expiry: w.now,
            redemption: None,
        },
        signature: rtk_crypto::Signature::from_bytes(&[0; 64]),
    };
    assert!(
        VerifiedJoinConsent::verify(
            consent,
            &kp,
            space(),
            PrincipalId::from_bytes([1; 16]),
            &w.validation()
        )
        .is_err()
    );
}

#[test]
fn a_certificate_dated_by_a_clock_that_ran_ahead_is_accepted() {
    // Its signer vouches for the device, whatever its clock said. A principal keeps the certificate
    // of its first device for good, so a refusal would shut it out until that day.
    for seconds in [30, 61, 40 * 24 * 3600] {
        let w = World::new();
        let mut device = w.device(1);
        let mut certificate = device.certificate.clone();
        certificate.issued_at = w.now.saturating_add(DurationMs::from_secs(seconds));
        w.certificates.borrow_mut().insert(
            certificate.device,
            rtk_proto::Signed::sign(certificate.clone(), &w.recovery).unwrap(),
        );
        let tx = device.store.transaction();
        let p = Provider::new(&w.crypto, &mut device.rng, &tx);
        let package = KeyPackage::generate(
            &p,
            &device.signer,
            &certificate,
            DurationMs::from_days(1),
            &w.validation(),
        );
        let group = Group::create(
            &p,
            space(),
            &device.signer,
            &certificate,
            GroupPolicy::default(),
            &w.validation(),
        );
        assert!(package.is_ok());
        assert!(group.is_ok());
    }
}

#[test]
fn mandatory_security_capabilities_cannot_be_omitted_from_leaves() {
    let w = World::new();
    let mut device = w.device(1);
    let missing: CapabilityId = "core.signature-binding".parse().unwrap();
    let mut supported = w.supported.clone();
    supported.remove(&missing);
    let v = Validation {
        supported: &supported,
        ..w.validation()
    };
    let tx = device.store.transaction();
    let p = Provider::new(&w.crypto, &mut device.rng, &tx);
    let result = KeyPackage::generate(
        &p,
        &device.signer,
        &device.certificate,
        DurationMs::from_days(1),
        &v,
    );
    assert_eq!(
        result
            .err()
            .expect("mandatory security cannot be negotiated away")
            .outcome(),
        Outcome::UnsupportedRequirement { id: missing }
    );
}

#[test]
fn invitee_missing_a_space_requirement_gets_exact_refusal_before_welcome() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let required: CapabilityId = "register".parse().unwrap();
    let group = alice.create(
        &w,
        space(),
        GroupPolicy {
            required: [required.clone()].into(),
            ..Default::default()
        },
    );
    let mut supported = w.supported.clone();
    supported.remove(&required);
    let v = Validation {
        supported: &supported,
        ..w.validation()
    };
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    let kp = KeyPackage::generate(
        &p,
        &bob.signer,
        &bob.certificate,
        DurationMs::from_days(1),
        &v,
    )
    .unwrap();
    tx.commit();
    let consent = bob.consent(&w, &kp, space(), alice.certificate.principal);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let error = group
        .add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(()),
        )
        .err()
        .unwrap();
    assert_eq!(
        error.outcome(),
        Outcome::UnsupportedRequirement { id: required }
    );
    assert_eq!(group.info(&p, &w.validation()).unwrap().epoch, 0);
}

#[test]
fn excessive_key_package_lifetime_is_refused_locally() {
    let w = World::new();
    let mut device = w.device(1);
    let tx = device.store.transaction();
    let p = Provider::new(&w.crypto, &mut device.rng, &tx);
    assert!(matches!(
        KeyPackage::generate(
            &p,
            &device.signer,
            &device.certificate,
            DurationMs::from_days(100),
            &w.validation()
        ),
        Err(Error::Malformed)
    ));
}

#[test]
fn receiving_members_reverify_join_consent_at_merge() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let kp = carol.key_package(&w);
    let consent = carol.consent(&w, &kp, space(), alice.certificate.principal);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let messages = group
        .add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    group
        .merge_pending(
            &p,
            &alice.signer,
            std::slice::from_ref(&messages.consent),
            &w.validation(),
            |summary| summary.verify_join_consents(std::slice::from_ref(&messages.consent), w.now),
        )
        .unwrap();
    tx.commit();
    for wrong in 0..3 {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        let Processed::Commit(staged) = group
            .process(&p, &messages.commit, &header, &w.validation())
            .unwrap()
        else {
            panic!()
        };
        let forged = alice
            .signer
            .sign_statement(messages.consent.statement.clone())
            .unwrap();
        let (proofs, now) = match wrong {
            0 => (vec![], w.now),
            1 => (vec![forged], w.now),
            _ => (
                vec![messages.consent.clone()],
                messages.consent.statement.expiry,
            ),
        };
        let merge_validation = Validation {
            now,
            ..w.validation()
        };
        assert!(matches!(
            group.merge(&p, *staged, &proofs, &merge_validation, |_| Ok(())),
            Err(Error::JoinConsent)
        ));
    }
    assert_eq!(bob.info(&w, group).epoch, 1);
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    let Processed::Commit(staged) = group
        .process(&p, &messages.commit, &header, &w.validation())
        .unwrap()
    else {
        panic!()
    };
    group
        .merge(
            &p,
            *staged,
            std::slice::from_ref(&messages.consent),
            &w.validation(),
            |summary| summary.verify_join_consents(std::slice::from_ref(&messages.consent), w.now),
        )
        .unwrap();
    tx.commit();
    assert_eq!(bob.info(&w, group).epoch, 2);
}

#[test]
fn duplicate_device_id_with_a_different_signed_key_cannot_get_a_welcome() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    // An independently signed replacement certificate does not authorize a second leaf
    // with the same device ID; the existing leaf must be removed first.
    bob.signer = DeviceSigner::from_seed(zeroize::Zeroizing::new([69; 32]));
    bob.certificate.device_key = bob.signer.verifying_key().unwrap();
    w.certificates.borrow_mut().insert(
        bob.certificate.device,
        Signed::sign(bob.certificate.clone(), &w.recovery).unwrap(),
    );
    let kp = bob.key_package(&w);
    let consent = bob.consent(&w, &kp, space(), alice.certificate.principal);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(matches!(
        group.add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(())
        ),
        Err(Error::Credential)
    ));
    assert_eq!(group.info(&p, &w.validation()).unwrap().epoch, 1);
}

#[test]
fn two_principals_can_use_the_same_device_number() {
    let mut world = World::new();
    let mut alice = world.device(1);
    let mut bob = world.device(2);
    bob.certificate.device = alice.certificate.device;
    let issued = [&alice, &bob]
        .map(|device| Signed::sign(device.certificate.clone(), &world.recovery).unwrap());
    let authority = world.recovery.verifying_key();
    world.verify = Box::new(move |cert| {
        if issued
            .iter()
            .any(|signed| signed.verify(&authority).is_ok_and(|held| held == cert))
        {
            Ok(())
        } else {
            Err(Error::Credential)
        }
    });
    let group = alice.create(&world, space(), GroupPolicy::default());
    invite(&world, group, &mut alice, &mut bob);
    let (header, message) = bob.encrypt(&world, group, b"from the other principal");
    assert_eq!(
        alice
            .decrypt(&world, group, &header, &message)
            .plaintext
            .as_slice(),
        b"from the other principal"
    );
}
