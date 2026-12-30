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
        generation: Generation(1),
        suites: vec![SuiteApproval {
            suite: 1,
            published_specification: "RFC 9420".into(),
            independent_interop: "independent test fixture".into(),
            review_record: "test attestation".into(),
        }],
    };
    let signed = Signed::sign(record.clone(), &signer).unwrap();
    assert!(
        ApprovedProfiles::verify(
            std::slice::from_ref(&signed),
            &[other.verifying_key()],
            1,
            None
        )
        .is_err()
    );
    assert!(
        ApprovedProfiles::verify(
            &[signed.clone(), signed.clone()],
            &[signer.verifying_key(), other.verifying_key()],
            2,
            None
        )
        .is_err()
    );
    assert!(
        ApprovedProfiles::verify(
            std::slice::from_ref(&signed),
            &[signer.verifying_key()],
            0,
            None
        )
        .is_err()
    );
    let mut missing = record.clone();
    missing.suites[0].review_record.clear();
    assert!(
        ApprovedProfiles::verify(
            &[Signed::sign(missing, &signer).unwrap()],
            &[signer.verifying_key()],
            1,
            None
        )
        .is_err()
    );
    let approved = ApprovedProfiles::verify(
        &[signed, Signed::sign(record, &other).unwrap()],
        &[signer.verifying_key(), other.verifying_key()],
        2,
        None,
    )
    .unwrap();
    approved.require(Profile::Standard).unwrap();
    let experimental = ProfileRegistry {
        generation: Generation(1),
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
        None,
    )
    .unwrap();
    assert_eq!(
        experimental
            .require(Profile::Standard)
            .err()
            .unwrap()
            .outcome(),
        Outcome::UnsupportedRequirementUnqualified
    );
    assert!(matches!(
        experimental.require(Profile::LongTermConfidential),
        Err(Error::UnsupportedProfile(_))
    ));
}

/// PRD §7.2: nobody tested the suite of `standard` against an independent implementation or reviewed
/// it. The build says so and invents no record.
#[test]
fn the_builds_own_registry_names_the_records_it_lacks() {
    let own = ApprovedProfiles::of_this_build();
    own.require(Profile::Standard).unwrap();
    assert_eq!(
        own.missing(Profile::Standard),
        [
            "test against an independent implementation",
            "independent review"
        ]
    );
    assert!(matches!(
        own.require(Profile::LongTermConfidential),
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
    // Bypass the wrapper's epoch check: the independently joined library state has no
    // key for the pre-join ciphertext, even when processing it directly.
    use mls::tls_codec::Deserialize as _;
    use openmls::prelude::{self as mls, OpenMlsProvider};
    let mut raw = mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes()))
        .unwrap()
        .unwrap();
    let message = mls::MlsMessageIn::tls_deserialize_exact(&prior)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    assert!(matches!(
        raw.process_message(&p, message),
        Err(mls::ProcessMessageError::ValidationError(
            mls::ValidationError::UnableToDecrypt(_)
        ))
    ));
    assert!(!HistoryPolicy::None.archive_allowed(&header.statement));
    assert!(
        HistoryPolicy::None
            .check_reshare(&header.statement)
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
            .weaker_forward_secrecy()
    );
    invite(&w, group, &mut alice, &mut bob);
    assert_eq!(bob.info(&w, group).policy.history, history);
    let mut header = alice.header(space()).statement;
    assert!(history.archive_allowed(&header));
    for kind in [Kind::Secret, Kind::Control] {
        header.kind = kind;
        assert!(!history.archive_allowed(&header));
    }
    header.kind = Kind::Text;
    header.retention_class =
        RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1))).unwrap();
    assert!(!history.archive_allowed(&header));
    header.retention_class = RetentionClass::default();
    header.burn_class.triggers = BurnClass::new([BurnTrigger::ViewOnce]);
    assert!(!history.archive_allowed(&header));
}

#[test]
fn reshare_policy_survives_welcome_and_refuses_secret_history() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(
        &w,
        space(),
        GroupPolicy {
            history: HistoryPolicy::ReShare,
            ..Default::default()
        },
    );
    invite(&w, group, &mut alice, &mut bob);
    let history = bob.info(&w, group).policy.history;
    assert_eq!(history, HistoryPolicy::ReShare);
    let mut header = alice.header(space()).statement;
    history.check_reshare(&header).unwrap();
    header.kind = Kind::Secret;
    assert_eq!(
        history.check_reshare(&header).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn key_package_refuses_an_invalid_certificate() {
    let w = World::new();
    let mut alice = w.device(1);
    let kp = alice.key_package(&w);
    let deny = |_: &DeviceCertificate| Err(Error::Credential);
    let v = Validation {
        verify_certificate: &deny,
        ..w.validation()
    };
    let p = Provider::new(&w.crypto, &mut alice.rng, &alice.store);
    assert!(matches!(
        KeyPackage::decode(&kp.encode().unwrap(), &p, &v),
        Err(Error::Credential)
    ));
}

#[test]
fn new_group_replacement_is_visible_and_retires_old_keys() {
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
    // PCS may advance the replacement before the old-group link is delivered.
    let update_header = alice.header(new_space);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let update = new
        .self_update(&p, &alice.signer, &update_header, &w.validation())
        .unwrap();
    new.merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    bob.process_commit(&w, new, &update, &update_header, &[]);
    // A correctly signed but false roster digest is still rejected.
    let mut tampered = link.statement.clone();
    tampered.roster_digest[0] ^= 1;
    let tampered = alice.signer.sign_statement(tampered).unwrap();
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(matches!(
            old.retire_replaced(&p, &tampered, &header, &w.validation()),
            Err(Error::PolicyChanged)
        ));
    }
    for device in [&mut alice, &mut bob] {
        let tx = device.store.transaction();
        let p = Provider::new(&w.crypto, &mut device.rng, &tx);
        old.retire_replaced(&p, &link, &header, &w.validation())
            .unwrap();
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

#[test]
fn signed_registry_generations_cannot_restore_a_withdrawn_suite() {
    let mut rng = SeededRng::from_u64(42);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let original = ProfileRegistry {
        generation: Generation(1),
        suites: vec![SuiteApproval {
            suite: 1,
            published_specification: "RFC 9420".into(),
            independent_interop: "fixture".into(),
            review_record: "fixture".into(),
        }],
    };
    let original = Signed::sign(original, &key).unwrap();
    let pins = [key.verifying_key()];
    let accepted =
        ApprovedProfiles::verify(std::slice::from_ref(&original), &pins, 1, None).unwrap();
    let withdrawn = Signed::sign(
        ProfileRegistry {
            generation: Generation(2),
            suites: vec![],
        },
        &key,
    )
    .unwrap();
    let current =
        ApprovedProfiles::verify(std::slice::from_ref(&withdrawn), &pins, 1, Some(&accepted))
            .unwrap();
    assert_eq!(current.generation(), Generation(2));
    assert!(current.require(Profile::Standard).is_err());
    assert_eq!(
        ApprovedProfiles::verify(std::slice::from_ref(&original), &pins, 1, Some(&current))
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let mut conflict = original.statement.clone();
    conflict.generation = Generation(2);
    let conflict = Signed::sign(conflict, &key).unwrap();
    assert!(matches!(
        ApprovedProfiles::verify(&[conflict], &pins, 1, Some(&current)),
        Err(Error::Credential)
    ));
    ApprovedProfiles::verify(&[withdrawn], &pins, 1, Some(&current)).unwrap();
}
