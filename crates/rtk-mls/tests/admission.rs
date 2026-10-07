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
        &kp,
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
            &kp,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &w.validation(), |_| Ok(()))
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
        *alice.export(&w, group, ExporterPurpose::SFrame),
        *bob.export(&w, group, ExporterPurpose::SFrame)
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
            &kp,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &w.validation(), |_| Ok(()))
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
            &kp,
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
    assert!(matches!(error, Error::UnsupportedProfile));
    assert_eq!(error.to_string(), "unsupported-requirement");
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
        now: w.now.saturating_add(DurationMs::from_days(2)),
        ..w.validation()
    };
    let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
    assert!(matches!(
        KeyPackage::decode(&encoded, &p, &later),
        Err(Error::JoinConsent)
    ));
    let consent = Signed {
        statement: JoinConsent {
            space: space(),
            key_package_ref: kp.reference(),
            inviter_principal: PrincipalId::from_bytes([1; 16]),
            expiry: w.now,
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
