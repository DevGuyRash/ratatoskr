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
    let (commit, header) = invite(&w, group, &mut bob, &mut carol);
    let summary = alice.process_commit(&w, group, &commit, &header);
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
    assert_eq!(*old, *bob.export(&w, group, ExporterPurpose::SFrame));
    assert_eq!(*old, *carol.export(&w, group, ExporterPurpose::SFrame));
    assert_ne!(*old, *alice.export(&w, group, ExporterPurpose::Locator));
    let (stale_header, stale) = alice.encrypt(&w, group, b"old epoch");
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    assert!(
        !bob.process_commit(&w, group, &commit, &header)
            .updates
            .is_empty()
    );
    carol.process_commit(&w, group, &commit, &header);
    assert_ne!(*old, *alice.export(&w, group, ExporterPurpose::SFrame));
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
        .merge_pending(&p, &alice.signer, &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    assert!(bob.process_commit(&w, group, &commit, &header).self_removed);
    carol.process_commit(&w, group, &commit, &header);
    assert!(!bob.info(&w, group).active);
    let (new_header, new_message) = alice.encrypt(&w, group, b"after remove");
    let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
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
        *alice.export(&w, group, ExporterPurpose::SFrame),
        *carol.export(&w, group, ExporterPurpose::SFrame)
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
            .merge_pending(&p, &alice.signer, &w.validation(), |_| Ok(()))
            .unwrap();
    }
    assert_eq!(alice.info(&w, group).epoch, epoch);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let commit = group
        .self_update(&p, &alice.signer, &header, &w.validation())
        .unwrap();
    group
        .merge_pending(&p, &alice.signer, &w.validation(), |_| Ok(()))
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
            group.merge(&p, *staged, &w.validation(), |_| Err(Error::Refused(
                Outcome::NotAdmitted
            ))),
            Err(Error::Refused(Outcome::NotAdmitted))
        ));
    }
    assert_eq!(bob.info(&w, group).epoch, epoch);
    bob.process_commit(&w, group, &commit, &header);
    assert_eq!(
        *alice.export(&w, group, ExporterPurpose::SFrame),
        *bob.export(&w, group, ExporterPurpose::SFrame)
    );
}
