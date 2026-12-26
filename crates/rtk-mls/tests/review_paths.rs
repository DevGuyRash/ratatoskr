mod common;
use common::*;
use rtk_mls::*;
use rtk_proto::Signed;
use rtk_types::*;

#[test]
fn future_ciphertext_waits_for_commits_and_then_decrypts() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let update = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    let (app_header, app) = alice.encrypt(&w, group, b"after catch-up");
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert_eq!(
            group
                .process(&p, &app, &app_header, &w.validation())
                .err()
                .unwrap()
                .outcome(),
            Outcome::PolicyInputStale
        );
    }
    bob.process_commit(&w, group, &update, &header, &[]);
    assert_eq!(
        bob.decrypt(&w, group, &app_header, &app)
            .plaintext
            .as_slice(),
        b"after catch-up"
    );
}

#[test]
fn signed_support_does_not_meet_a_proof_requirement() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let id: CapabilityId = "register".parse().unwrap();
    let old = GroupPolicy {
        required: [id.clone()].into(),
        ..Default::default()
    };
    let group = alice.create(&w, space(), old.clone());
    invite(&w, group, &mut alice, &mut bob);
    let mut next = old.clone();
    next.required_proven.insert(id.clone());
    let encoded = next.encode().unwrap();
    assert_ne!(encoded, old.encode().unwrap());
    assert_eq!(GroupPolicy::decode(&encoded).unwrap(), next);
    let header = alice.header(space());
    {
        let tx = alice.store.transaction();
        let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        let error = group
            .update_policy(&p, &alice.signer, &header, &next, &w.validation())
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::UnsupportedRequirement { id });
    }
    assert_eq!(alice.info(&w, group).policy, old);
}

#[test]
fn policy_update_is_visible_to_the_sender_and_receiver_before_merge() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let old = GroupPolicy::default();
    let group = alice.create(&w, space(), old.clone());
    invite(&w, group, &mut alice, &mut bob);
    let next = GroupPolicy {
        history: HistoryPolicy::ReShare,
        witness_keys: vec![w.recovery.verifying_key()],
        ..old.clone()
    };
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .update_policy(&p, &alice.signer, &header, &next, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |summary| {
            assert_eq!(summary.previous_policy, old);
            assert_eq!(summary.policy, next);
            Ok(())
        })
        .unwrap();
    tx.commit();
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    let Processed::Commit(staged) = group
        .process(&p, &commit, &header, &w.validation())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(staged.summary().previous_policy, old);
    assert_eq!(staged.summary().policy, next);
    group
        .merge(&p, *staged, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    assert_eq!(bob.info(&w, group).policy, next);
    let (header, wire) = bob.encrypt(&w, group, b"policy accepted");
    assert_eq!(
        alice
            .decrypt(&w, group, &header, &wire)
            .plaintext
            .as_slice(),
        b"policy accepted"
    );
}

#[test]
fn discarded_and_superseded_commits_do_not_advance_the_wrong_state() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let header = alice.header(space());
    let before = alice.export(&w, group, ExporterPurpose::SFrame);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group.discard_pending(&p).unwrap();
    assert!(matches!(
        group.merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(())),
        Err(Error::StaleCommit)
    ));
    tx.commit();
    assert_eq!(
        before.as_bytes(),
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
    let (app_header, app) = alice.encrypt(&w, group, b"discarded update");
    bob.decrypt(&w, group, &app_header, &app);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    let bob_header = bob.header(space());
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    let Processed::Commit(staged) = group
        .process(&p, &commit, &header, &w.validation())
        .unwrap()
    else {
        panic!()
    };
    group
        .self_update(&p, &bob.signer, &bob_header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &bob.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    assert!(matches!(
        group.merge(&p, *staged, &[], &w.validation(), |_| Ok(())),
        Err(Error::StaleCommit)
    ));
    drop(tx);
    bob.process_commit(&w, group, &commit, &header, &[]);
    assert_eq!(
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes(),
        bob.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
}

#[test]
fn welcome_policy_and_ciphersuite_must_match_the_invitation() {
    use openmls::prelude::{self as mls, tls_codec::Deserialize as _};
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
    let mut wrong_suite = messages.welcome.clone();
    // TLS envelope: uint16 version, uint16 wire-format, uint16 Welcome ciphersuite.
    wrong_suite[4..6].copy_from_slice(&3_u16.to_be_bytes());
    let mls::MlsMessageBodyIn::Welcome(decoded) =
        mls::MlsMessageIn::tls_deserialize_exact(&wrong_suite)
            .unwrap()
            .extract()
    else {
        panic!()
    };
    assert_eq!(u16::from(decoded.ciphersuite()), 3);
    for (welcome, expected, outcome) in [
        (
            &messages.welcome,
            GroupPolicy {
                required_proven: ["register".parse().unwrap()].into(),
                ..Default::default()
            },
            Outcome::UnsupportedRequirement {
                id: "register".parse().unwrap(),
            },
        ),
        (
            &messages.welcome,
            GroupPolicy {
                history: HistoryPolicy::ReShare,
                ..Default::default()
            },
            Outcome::PolicyDenied,
        ),
        (&wrong_suite, GroupPolicy::default(), Outcome::PolicyDenied),
    ] {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert_eq!(
            Group::join(
                &p,
                welcome,
                &consent,
                &expected,
                &w.validation(),
                |_| Ok(())
            )
            .unwrap_err()
            .outcome(),
            outcome
        );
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
    assert_eq!(bob.info(&w, group).epoch, 1);
}

#[test]
fn creating_a_group_requires_the_selected_suite_in_the_signed_registry() {
    let w = World::new();
    let mut alice = w.device(1);
    let key = rtk_crypto::SigningKey::generate(&mut alice.rng, rtk_crypto::KeyClass::ReleaseSigner);
    let registry = Signed::sign(
        ProfileRegistry {
            generation: Generation(1),
            suites: vec![],
        },
        &key,
    )
    .unwrap();
    let profiles = ApprovedProfiles::verify(&[registry], &[key.verifying_key()], 1, None).unwrap();
    let v = Validation {
        profiles: &profiles,
        ..w.validation()
    };
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(matches!(
        Group::create(
            &p,
            space(),
            &alice.signer,
            &alice.certificate,
            GroupPolicy::default(),
            &v
        ),
        Err(Error::UnsupportedProfile(Profile::Standard))
    ));
    assert!(matches!(
        Group::from_space(space()).info(&p, &w.validation()),
        Err(Error::GroupNotFound)
    ));
}
#[test]
fn bridged_pair_lock_accepts_only_the_recorded_parties_in_real_groups() {
    let mut w = World::new();
    let required: CapabilityId = "space.bridged-pair".parse().unwrap();
    let mut bridge = w.device_for(
        1,
        PrincipalId::from_bytes([1; 16]),
        KeyCustody::OperatedBy("bridge".parse().unwrap()),
    );
    let mut linked = w.device(2);
    let mut counterpart = w.device(3);
    let mut outsider = w.device(4);
    let group = bridge.create(
        &w,
        space(),
        GroupPolicy {
            required: [required.clone()].into(),
            membership: MembershipLock::BridgedPair {
                bridge: bridge.certificate.principal,
                platform: "matrix".into(),
                platform_user: "@person:example.org".into(),
                linked_principal: Some(linked.certificate.principal),
                counterpart: counterpart.certificate.principal,
            },
            ..Default::default()
        },
    );
    // An otherwise eligible party whose signed leaf lacks the mechanism cannot join.
    assert!(w.supported.remove(&required));
    let kp = linked.key_package(&w);
    w.supported.insert(required.clone());
    let consent = linked.consent(&w, &kp, space(), bridge.certificate.principal);
    let header = bridge.header(space());
    {
        let tx = bridge.store.transaction();
        let p = Provider::new(&w.crypto, &mut bridge.rng, &tx);
        let error = group
            .add_member(
                &p,
                &bridge.signer,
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
    }
    invite(&w, group, &mut bridge, &mut linked);
    let (commit, header, consent) = invite(&w, group, &mut bridge, &mut counterpart);
    linked.process_commit(&w, group, &commit, &header, &[consent]);
    let (header, wire) = counterpart.encrypt(&w, group, b"three locked parties");
    linked.decrypt(&w, group, &header, &wire);
    let kp = outsider.key_package(&w);
    let consent = outsider.consent(&w, &kp, space(), bridge.certificate.principal);
    let header = bridge.header(space());
    let tx = bridge.store.transaction();
    let p = Provider::new(&w.crypto, &mut bridge.rng, &tx);
    assert!(matches!(
        group.add_member(
            &p,
            &bridge.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(())
        ),
        Err(Error::MembershipLock)
    ));
}

#[test]
fn staged_removal_cannot_be_merged_into_another_members_store() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (commit, header, consent) = invite(&w, group, &mut alice, &mut carol);
    bob.process_commit(&w, group, &commit, &header, &[consent]);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let removal = group
        .remove_member(
            &p,
            &alice.signer,
            &header,
            carol.certificate.device,
            &w.validation(),
        )
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    let bob_tx = bob.store.transaction();
    let bob_provider = Provider::new(&w.crypto, &mut bob.rng, &bob_tx);
    let carol_tx = carol.store.transaction();
    let carol_provider = Provider::new(&w.crypto, &mut carol.rng, &carol_tx);
    let Processed::Commit(staged) = group
        .process(&bob_provider, &removal, &header, &w.validation())
        .unwrap()
    else {
        panic!()
    };
    assert!(!staged.summary().self_removed);
    // Same space and base authenticator do not make Bob's derived secrets Carol's.
    assert!(matches!(
        group.merge(&carol_provider, *staged, &[], &w.validation(), |_| Ok(())),
        Err(Error::StaleCommit)
    ));
    drop(carol_tx);
    drop(bob_tx);
    assert_eq!(carol.info(&w, group).epoch, 2);
    bob.process_commit(&w, group, &removal, &header, &[]);
    assert!(
        carol
            .process_commit(&w, group, &removal, &header, &[])
            .self_removed
    );
    assert!(!carol.info(&w, group).active);
}
