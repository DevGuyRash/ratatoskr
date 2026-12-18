mod common;
use common::*;
use rtk_mls::*;
use rtk_types::{HasOutcome, Outcome};

#[test]
fn three_members_aad_removal_exporters_and_epoch_stale() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (commit, header, consent) = invite(&w, group, &mut bob, &mut carol);
    let summary = alice.process_commit(&w, group, &commit, &header, std::slice::from_ref(&consent));
    assert_eq!(summary.adds.len(), 1);
    assert_eq!(alice.info(&w, group).epoch, 2);
    assert_eq!(alice.info(&w, group).members.len(), 3);
    let (header, message) = alice.encrypt(&w, group, b"real MLS payload");
    assert_eq!(
        Envelope::decode(&message).unwrap().aad,
        header.aad().unwrap()
    );
    assert_eq!(
        bob.decrypt(&w, group, &header, &message)
            .plaintext
            .as_slice(),
        b"real MLS payload"
    );
    assert_eq!(
        carol.decrypt(&w, group, &header, &message).aad,
        header.aad().unwrap()
    );
    let old = alice.export(&w, group, ExporterPurpose::SFrame);
    assert_eq!(
        old.as_bytes(),
        bob.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
    assert_eq!(
        old.as_bytes(),
        carol.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
    assert_ne!(
        old.as_bytes(),
        alice.export(&w, group, ExporterPurpose::Locator).as_bytes()
    );
    let (stale_header, stale) = alice.encrypt(&w, group, b"old epoch");
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    assert!(
        !bob.process_commit(&w, group, &commit, &header, &[])
            .updates
            .is_empty()
    );
    carol.process_commit(&w, group, &commit, &header, &[]);
    assert_ne!(
        old.as_bytes(),
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    assert_eq!(
        group
            .process(&p, &stale, &stale_header, &w.validation())
            .err()
            .unwrap()
            .outcome(),
        Outcome::EpochStale
    );
    drop(tx);
    // Revocation/staleness of a standing member must not block the removal commit or
    // processing it at the remaining endpoints. Admission verification is for new leaves.
    w.certificates.borrow_mut().remove(&bob.certificate.device);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .remove_member(
            &p,
            &alice.signer,
            &header,
            bob.certificate.device,
            &w.validation(),
        )
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    assert!(
        bob.process_commit(&w, group, &commit, &header, &[])
            .self_removed
    );
    carol.process_commit(&w, group, &commit, &header, &[]);
    assert!(!bob.info(&w, group).active);
    let labels: Vec<String> = bob
        .store
        .keys()
        .into_iter()
        .filter_map(|key| {
            serde_json::from_slice::<Vec<serde_json::Value>>(&key)
                .ok()
                .and_then(|parts| parts.get(2)?.as_str().map(str::to_owned))
        })
        .collect();
    assert_eq!(labels, vec!["local-state"]);
    let (new_header, new_message) = alice.encrypt(&w, group, b"after remove");
    let bob_header = bob.header(space());
    let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
    assert!(matches!(
        group.encrypt(&p, &bob.signer, &bob_header, b"retired", &w.validation()),
        Err(Error::Inactive)
    ));
    assert!(matches!(
        group.self_update(&p, &bob.signer, &bob_header, &w.validation()),
        Err(Error::Inactive)
    ));
    assert!(matches!(
        group.export_secret(&p, ExporterPurpose::SFrame, b"retired", &w.validation()),
        Err(Error::Inactive)
    ));
    assert!(matches!(
        group.process(&p, &new_message, &new_header, &w.validation()),
        Err(Error::Inactive)
    ));
    assert_eq!(
        carol
            .decrypt(&w, group, &new_header, &new_message)
            .plaintext
            .as_slice(),
        b"after remove"
    );
    assert_eq!(
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes(),
        carol.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
}

#[test]
fn rollback_then_reload_restores_ratchets_and_pending_commit() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (header, message) = alice.encrypt(&w, group, b"retry me after rollback");
    let mut tampered = message.clone();
    *tampered.last_mut().unwrap() ^= 1;
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(
            group
                .process(&p, &tampered, &header, &w.validation())
                .is_err()
        );
    }
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(matches!(
            group.process(&p, &message, &header, &w.validation()),
            Ok(Processed::Application(_))
        ));
    }
    assert_eq!(
        bob.decrypt(&w, group, &header, &message)
            .plaintext
            .as_slice(),
        b"retry me after rollback"
    );
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    assert!(
        group
            .process(&p, &message, &header, &w.validation())
            .is_err()
    );
    drop(tx);
    let header = alice.header(space());
    let epoch = alice.info(&w, group).epoch;
    {
        let tx = alice.store.transaction();
        let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        group
            .self_update(&p, &alice.signer, &header, &w.validation())
            .unwrap();
        group
            .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
            .unwrap();
    }
    assert_eq!(alice.info(&w, group).epoch, epoch);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        let Processed::Commit(staged) = group
            .process(&p, &commit, &header, &w.validation())
            .unwrap()
        else {
            panic!()
        };
        assert!(matches!(
            group.merge(&p, *staged, &[], &w.validation(), |_| Err(Error::Refused(
                Outcome::NotAdmitted
            ))),
            Err(Error::Refused(Outcome::NotAdmitted))
        ));
    }
    assert_eq!(bob.info(&w, group).epoch, epoch);
    bob.process_commit(&w, group, &commit, &header, &[]);
    assert_eq!(
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes(),
        bob.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
}

#[test]
fn adopted_key_store_retains_neither_consumed_message_keys_nor_past_epoch_secrets() {
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls::prelude::{self as mls, OpenMlsProvider};
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (header, message) = alice.encrypt(&w, group, b"one use key");
    bob.decrypt(&w, group, &header, &message);
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        let mut raw =
            mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes()))
                .unwrap()
                .unwrap();
        let parsed = mls::MlsMessageIn::tls_deserialize_exact(&message)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        assert!(raw.process_message(&p, parsed).is_err());
    }
    let (_, unused_old) = alice.encrypt(&w, group, b"unread old epoch message");
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    bob.process_commit(&w, group, &commit, &header, &[]);
    let mut epoch_key_records = 0;
    for key in bob.store.keys() {
        let address: serde_json::Value = serde_json::from_slice(&key).unwrap();
        if address[2] == "epoch-keys" {
            epoch_key_records += 1;
            assert_eq!(address[3][1].as_u64(), Some(2));
        }
        if address[2] == "message" {
            let bytes = zeroize::Zeroizing::new(bob.store.get(&key).unwrap().unwrap());
            let stored: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(stored["past_epoch_trees"].as_array().unwrap().is_empty());
        }
    }
    assert_eq!(epoch_key_records, 1);
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    let mut raw = mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes()))
        .unwrap()
        .unwrap();
    assert!(
        raw.get_past_resumption_psk(mls::GroupEpoch::from(1))
            .is_none()
    );
    let parsed = mls::MlsMessageIn::tls_deserialize_exact(&unused_old)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    assert!(matches!(
        raw.process_message(&p, parsed),
        Err(mls::ProcessMessageError::ValidationError(
            mls::ValidationError::UnableToDecrypt(_)
        ))
    ));
}

#[test]
fn stale_admission_inputs_do_not_stop_existing_members_or_removal() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let kp = carol.key_package(&w);
    let consent = carol.consent(&w, &kp, space(), alice.certificate.principal);
    let stale = |_: &rtk_proto::DeviceCertificate| Err(Error::Refused(Outcome::PolicyInputStale));
    let v = Validation {
        verify_certificate: &stale,
        ..w.validation()
    };
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert_eq!(group.info(&p, &v).unwrap().members.len(), 2);
    group
        .encrypt(&p, &alice.signer, &header, b"still live", &v)
        .unwrap();
    group
        .export_secret(&p, ExporterPurpose::SFrame, b"call", &v)
        .unwrap();
    assert_eq!(
        group
            .add_member(&p, &alice.signer, &header, &consent, &v, |_| Ok(()))
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyInputStale
    );
    drop(tx);
    // The failed admission requires rollback, so obtain a committed message separately.
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let wire = group
        .encrypt(&p, &alice.signer, &header, b"still live", &v)
        .unwrap();
    tx.commit();
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    assert!(matches!(
        group.process(&p, &wire, &header, &v),
        Ok(Processed::Application(_))
    ));
    tx.commit();
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .remove_member(&p, &alice.signer, &header, bob.certificate.device, &v)
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &v, |_| Ok(()))
        .unwrap();
    tx.commit();
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    let Processed::Commit(staged) = group.process(&p, &commit, &header, &v).unwrap() else {
        panic!()
    };
    group.merge(&p, *staged, &[], &v, |_| Ok(())).unwrap();
    tx.commit();
    assert!(!bob.info(&w, group).active);
}

#[test]
fn retiring_a_group_also_deletes_an_unsequenced_update() {
    let w = World::new();
    let mut alice = w.device(1);
    let group = alice.create(&w, space(), GroupPolicy::default());
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group.retire(&p).unwrap();
    assert!(!group.info(&p, &w.validation()).unwrap().active);
    tx.commit();
    let keys = alice.store.keys();
    assert_eq!(keys.len(), 1);
    let key: serde_json::Value = serde_json::from_slice(&keys[0]).unwrap();
    assert_eq!(key[2].as_str(), Some("local-state"));
}

/// §4.5: a device rotates the key of its own leaf. The commit is signed with its current key and
/// installs its certificate naming the new key, admitted by the device itself; a certificate that
/// changes anything else is refused. Members see the new key in the leaf, and from then on the
/// device encrypts with the new key, not the old one.
#[test]
fn a_device_rotates_its_leaf_key_with_a_commit_its_current_key_signs() {
    let mut w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let next = DeviceSigner::generate(&mut rtk_crypto::SeededRng::from_u64(77)).unwrap();
    let rotated = rtk_proto::DeviceCertificate {
        device_key: next.verifying_key().unwrap(),
        admitted_by: rtk_proto::Admitter::Device(alice.certificate.device),
        ..alice.certificate.clone()
    };
    // The application authenticates the rotated certificate (the SDK: against the device set
    // the rotation was applied to); every other certificate as before.
    let saved = w.certificates.clone();
    let recovery = w.recovery.verifying_key();
    let accepted = rotated.clone();
    w.verify = Box::new(move |cert| {
        if *cert == accepted {
            return Ok(());
        }
        let store = saved.borrow();
        let signed = store.get(&cert.device).ok_or(Error::Credential)?;
        if signed.statement != *cert {
            return Err(Error::Credential);
        }
        signed.verify(&recovery).map_err(|_| Error::Credential)?;
        Ok(())
    });
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);

    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let widened = rtk_proto::DeviceCertificate {
        client_class: rtk_types::ClientClass::HostTrusting,
        ..rotated.clone()
    };
    assert_eq!(
        group
            .rotate_signer(&p, &alice.signer, &next, &widened, &header, &w.validation())
            .err()
            .unwrap()
            .outcome(),
        Error::Credential.outcome()
    );
    let commit = group
        .rotate_signer(&p, &alice.signer, &next, &rotated, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    let summary = bob.process_commit(&w, group, &commit, &header, &[]);
    assert_eq!(summary.updates, vec![rotated.clone()]);
    let at_bob = bob.info(&w, group);
    assert!(at_bob.members.contains(&rotated));
    assert!(!at_bob.members.contains(&alice.certificate));

    // The old key no longer acts in the group; the new one does.
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(
        group
            .encrypt(&p, &alice.signer, &header, b"old key", &w.validation())
            .is_err()
    );
    drop(tx);
    alice.signer = next;
    let (header, message) = alice.encrypt(&w, group, b"with the new key");
    assert_eq!(
        bob.decrypt(&w, group, &header, &message)
            .plaintext
            .as_slice(),
        b"with the new key"
    );
}
