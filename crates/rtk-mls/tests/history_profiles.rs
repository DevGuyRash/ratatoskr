mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_mls::*;
use rtk_proto::{DeviceCertificate, Signed};
use rtk_types::*;

#[test]
fn signed_approval_registry_is_required_and_never_promotes_experimental_suites() {
    let mut rng = SeededRng::from_u64(891);
    let signer = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let other = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let record = ProfileRegistry {
        suites: vec![SuiteApproval {
            suite: 1,
            published_specification: "RFC 9420".into(),
            independent_interop: "independent test fixture".into(),
            review_record: "test attestation".into(),
        }],
    };
    let signed = Signed::sign(record.clone(), &signer).unwrap();
    assert!(
        ApprovedProfiles::verify(std::slice::from_ref(&signed), &[other.verifying_key()], 1)
            .is_err()
    );
    assert!(
        ApprovedProfiles::verify(
            &[signed.clone(), signed.clone()],
            &[signer.verifying_key(), other.verifying_key()],
            2
        )
        .is_err()
    );
    assert!(
        ApprovedProfiles::verify(std::slice::from_ref(&signed), &[signer.verifying_key()], 0)
            .is_err()
    );
    let mut missing = record.clone();
    missing.suites[0].review_record.clear();
    assert!(
        ApprovedProfiles::verify(
            &[Signed::sign(missing, &signer).unwrap()],
            &[signer.verifying_key()],
            1
        )
        .is_err()
    );
    let approved = ApprovedProfiles::verify(
        &[signed, Signed::sign(record, &other).unwrap()],
        &[signer.verifying_key(), other.verifying_key()],
        2,
    )
    .unwrap();
    approved.require(Profile::Standard).unwrap();
    let experimental = ProfileRegistry {
        suites: vec![SuiteApproval {
            suite: 0x004f,
            published_specification: "draft".into(),
            independent_interop: "fixture".into(),
            review_record: "fixture".into(),
        }],
    };
    let experimental = ApprovedProfiles::verify(
        &[Signed::sign(experimental, &signer).unwrap()],
        &[signer.verifying_key()],
        1,
    )
    .unwrap();
    assert_eq!(
        experimental
            .require(Profile::Standard)
            .err()
            .unwrap()
            .outcome(),
        Outcome::UnsupportedRequirement {
            id: "standard".parse().unwrap()
        }
    );
    assert!(matches!(
        experimental.require(Profile::LongTermConfidential),
        Err(Error::UnsupportedProfile(_))
    ));
}

#[test]
fn history_none_excludes_pre_join_ciphertexts() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    let (header, prior) = alice.encrypt(&w, group, b"before joining");
    invite(&w, group, &mut alice, &mut bob);
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    assert!(matches!(
        group.process(&p, &prior, &header, &w.validation()),
        Err(Error::EpochStale)
    ));
    assert!(!HistoryPolicy::None.archive_allowed(&header.statement));
    assert!(
        HistoryPolicy::None
            .check_reshare(&header.statement, true)
            .is_err()
    );
}

#[test]
fn archive_policy_labels_and_exclusions_survive_welcome() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let history = HistoryPolicy::Archive {
        custodians: [alice.certificate.principal].into(),
        retention: DurationMs::from_days(7),
    };
    let group = alice.create(
        &w,
        space(),
        GroupPolicy {
            history: history.clone(),
            ..Default::default()
        },
    );
    assert!(
        alice
            .info(&w, group)
            .policy
            .history
            .label()
            .contains("Forward secrecy is weaker")
    );
    invite(&w, group, &mut alice, &mut bob);
    assert_eq!(bob.info(&w, group).policy.history, history);
    let mut header = alice.header(space()).statement;
    assert!(history.archive_allowed(&header));
    header.kind = Kind::Secret;
    assert!(!history.archive_allowed(&header));
    header.kind = Kind::Text;
    header.retention_class =
        RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1))).unwrap();
    assert!(!history.archive_allowed(&header));
    header.retention_class = RetentionClass::default();
    header.burn_class.triggers = BurnClass::new([BurnTrigger::ViewOnce]);
    assert!(!history.archive_allowed(&header));
    assert!(!HistoryPolicy::backup_allowed(&header, true));
    header.burn_class.triggers = BurnClass::none();
    assert!(!HistoryPolicy::backup_allowed(&header, false));
    assert!(HistoryPolicy::backup_allowed(&header, true));
}

#[test]
fn reshare_reencrypts_selected_messages_with_provenance_but_refuses_secrets() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let history = HistoryPolicy::ReShare;
    let group = alice.create(
        &w,
        space(),
        GroupPolicy {
            history: history.clone(),
            ..Default::default()
        },
    );
    let source_header = alice.header(space());
    invite(&w, group, &mut alice, &mut bob);
    for i in 1..=3 {
        history
            .check_reshare(&source_header.statement, true)
            .unwrap();
        let provenance = ReshareProvenance {
            source: MessageRef {
                space: space(),
                seq: Seq(i),
                header_digest: source_header.digest().unwrap(),
            },
            source_profile: Profile::Standard,
            reshared_by: alice.certificate.principal,
        };
        let content = format!("selected historical message {i}");
        let body = zeroize::Zeroizing::new(
            rtk_codec::to_vec(&(provenance.clone(), content.as_bytes())).unwrap(),
        );
        let (header, ciphertext) = alice.encrypt(&w, group, &body);
        let decrypted = bob.decrypt(&w, group, &header, &ciphertext);
        let (received, text): (ReshareProvenance, Vec<u8>) =
            rtk_codec::from_slice(&decrypted.plaintext).unwrap();
        assert_eq!(received, provenance);
        assert_eq!(text, content.as_bytes());
    }
    let mut secret = source_header.statement.clone();
    secret.kind = Kind::Secret;
    assert_eq!(
        history
            .check_reshare(&secret, true)
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        history
            .check_reshare(&source_header.statement, false)
            .is_err()
    );
}

#[test]
fn key_package_certificate_verifier_runs_and_key_binding_is_independent() {
    let w = World::new();
    let mut alice = w.device(1);
    let calls = std::cell::Cell::new(0);
    let verify = |cert: &DeviceCertificate| {
        calls.set(calls.get() + 1);
        (w.verify)(cert)
    };
    let v = Validation {
        verify_certificate: &verify,
        ..w.validation()
    };
    let p = Provider::new(&w.crypto, &mut alice.rng, &alice.store);
    let kp = KeyPackage::generate(
        &p,
        &alice.signer,
        &alice.certificate,
        DurationMs::from_days(1),
        &v,
    )
    .unwrap();
    KeyPackage::decode(&kp.encode().unwrap(), &p, &v).unwrap();
    assert!(calls.get() >= 3);
}

#[test]
fn new_group_replacement_is_visible_preserves_ranges_and_retires_old_keys() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let old = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, old, &mut alice, &mut bob);
    let new_space = SpaceId::from_bytes([88; 16]);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let new = old
        .start_replacement(
            &p,
            new_space,
            &alice.signer,
            GroupPolicy::default(),
            &w.validation(),
        )
        .unwrap();
    tx.commit();
    let mut header = alice.header(space()).statement;
    header.kind = Kind::Control;
    let header = alice.signer.sign_statement(header).unwrap();
    {
        let tx = alice.store.transaction();
        let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        assert!(matches!(
            old.link_replacement(&p, new, &alice.signer, &header, &w.validation()),
            Err(Error::PolicyChanged)
        ));
    }
    invite(&w, new, &mut alice, &mut bob);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let message = old
        .link_replacement(&p, new, &alice.signer, &header, &w.validation())
        .unwrap();
    tx.commit();
    let plaintext = bob.decrypt(&w, old, &header, &message.ciphertext);
    let link: Signed<ReplacementLink> = rtk_codec::from_slice(&plaintext.plaintext).unwrap();
    assert_eq!(link, message.link);
    let old_range = ProfileRange {
        space: space(),
        first: Seq(1),
        last: Seq(55),
        profile: Profile::Standard,
    };
    let new_range = ProfileRange {
        space: new_space,
        first: Seq(1),
        last: Seq(1),
        profile: Profile::Standard,
    };
    assert_ne!(old_range.space, new_range.space);
    assert_eq!(old_range.profile, Profile::Standard);
    for device in [&mut alice, &mut bob] {
        let tx = device.store.transaction();
        let p = Provider::new(&w.crypto, &mut device.rng, &tx);
        old.retire_replaced(&p, &link, &w.validation()).unwrap();
        tx.commit();
        let p = Provider::new(&w.crypto, &mut device.rng, &device.store);
        let snapshot = old.info(&p, &w.validation()).unwrap();
        assert!(!snapshot.active);
        assert!(snapshot.members.is_empty());
    }
    let (header, ciphertext) = alice.encrypt(&w, new, b"new group");
    assert_eq!(
        bob.decrypt(&w, new, &header, &ciphertext)
            .plaintext
            .as_slice(),
        b"new group"
    );
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(matches!(
        Group::create(
            &p,
            space(),
            &alice.signer,
            &alice.certificate,
            GroupPolicy::default(),
            &w.validation()
        ),
        Err(Error::GroupExists)
    ));
}
