mod common;
use common::*;
use rtk_mls::*;
use rtk_types::{HasOutcome, Outcome};
use std::cell::Cell;

struct FailWrites<'a> {
    kv: &'a dyn MlsKv,
    after: Option<usize>,
    writes: Cell<usize>,
}
impl FailWrites<'_> {
    fn write(&self) -> Result<(), KvError> {
        let n = self.writes.get();
        self.writes.set(n + 1);
        if self.after.is_some_and(|limit| n >= limit) {
            Err(KvError::Unavailable)
        } else {
            Ok(())
        }
    }
}
impl MlsKv for FailWrites<'_> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        self.kv.get(k)
    }
    fn put(&self, k: &[u8], v: &[u8]) -> Result<(), KvError> {
        self.write()?;
        self.kv.put(k, v)
    }
    fn delete(&self, k: &[u8]) -> Result<(), KvError> {
        self.write()?;
        self.kv.delete(k)
    }
}

#[test]
fn receive_storage_failure_is_not_an_authentication_refusal() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (header, wire) = alice.encrypt(&w, group, b"retry after storage error");
    {
        let tx = bob.store.transaction();
        let fault = FailWrites {
            kv: &tx,
            after: Some(0),
            writes: Cell::new(0),
        };
        let p = Provider::new(&w.crypto, &mut bob.rng, &fault);
        let error = group
            .process(&p, &wire, &header, &w.validation())
            .err()
            .unwrap();
        assert_eq!(error.outcome(), Outcome::Failed);
        assert!(fault.writes.get() > 0);
    }
    assert_eq!(
        bob.decrypt(&w, group, &header, &wire).plaintext.as_slice(),
        b"retry after storage error"
    );
}

#[test]
fn every_partial_update_write_rolls_back_with_endpoint_transaction() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let header = alice.header(space());
    let before = alice.export(&w, group, ExporterPurpose::SFrame);
    let count;
    {
        let tx = alice.store.transaction();
        let fault = FailWrites {
            kv: &tx,
            after: None,
            writes: Cell::new(0),
        };
        let p = Provider::new(&w.crypto, &mut alice.rng, &fault);
        group
            .self_update(&p, &alice.signer, &header, &w.validation())
            .unwrap();
        group
            .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
            .unwrap();
        count = fault.writes.get();
    }
    assert!(count > 0);
    for after in 0..count {
        {
            let tx = alice.store.transaction();
            let fault = FailWrites {
                kv: &tx,
                after: Some(after),
                writes: Cell::new(0),
            };
            let p = Provider::new(&w.crypto, &mut alice.rng, &fault);
            let result = group
                .self_update(&p, &alice.signer, &header, &w.validation())
                .and_then(|_| {
                    group.merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
                });
            assert!(result.is_err(), "write failure at {after} must abort");
        }
        assert_eq!(alice.info(&w, group).epoch, 1);
        assert_eq!(
            before.as_bytes(),
            alice.export(&w, group, ExporterPurpose::SFrame).as_bytes()
        );
    }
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
    assert_eq!(
        alice.export(&w, group, ExporterPurpose::SFrame).as_bytes(),
        bob.export(&w, group, ExporterPurpose::SFrame).as_bytes()
    );
}

#[test]
fn malformed_and_wrong_group_frames_are_rejected_even_without_storage() {
    struct Unavailable;
    impl MlsKv for Unavailable {
        fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
            Err(KvError::Unavailable)
        }
        fn put(&self, _: &[u8], _: &[u8]) -> Result<(), KvError> {
            Err(KvError::Unavailable)
        }
        fn delete(&self, _: &[u8]) -> Result<(), KvError> {
            Err(KvError::Unavailable)
        }
    }
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (header, wire) = alice.encrypt(&w, group, b"other group");
    let p = Provider::new(&w.crypto, &mut bob.rng, Unavailable);
    assert!(matches!(
        group.process(&p, &[0, 1, 2], &header, &w.validation()),
        Err(Error::Malformed)
    ));
    let other = Group::from_space(rtk_types::SpaceId::from_bytes([7; 16]));
    assert!(matches!(
        other.process(&p, &wire, &header, &w.validation()),
        Err(Error::AadMismatch)
    ));
}

#[test]
fn deleting_all_epochs_is_group_local_and_transactional() {
    use openmls::prelude::{GroupEpoch, GroupId};
    use openmls_traits::storage::{CURRENT_VERSION, Entity, StorageProvider, traits};

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
    struct Sample(u32);
    impl Entity<CURRENT_VERSION> for Sample {}
    impl traits::HpkeKeyPair<CURRENT_VERSION> for Sample {}

    let w = World::new();
    let mut alice = w.device(1);
    let a = GroupId::from_slice(&[1]);
    let b = GroupId::from_slice(&[2]);
    {
        let tx = alice.store.transaction();
        let db = KvStorage::new(&tx);
        for group in [&a, &b] {
            for i in [1, 2] {
                db.write_encryption_epoch_key_pairs(
                    group,
                    &GroupEpoch::from(u64::from(i)),
                    i,
                    &[Sample(i)],
                )
                .unwrap();
            }
        }
        tx.commit();
    }
    {
        let tx = alice.store.transaction();
        KvStorage::new(&tx)
            .delete_all_encryption_epoch_key_pairs(&a)
            .unwrap();
        // Drop without commit.
    }
    let tx = alice.store.transaction();
    let db = KvStorage::new(&tx);
    let read = |group: &GroupId, i: u32| -> Vec<Sample> {
        db.encryption_epoch_key_pairs(group, &GroupEpoch::from(u64::from(i)), i)
            .unwrap()
    };
    assert_eq!(read(&a, 1), [Sample(1)]);
    db.delete_all_encryption_epoch_key_pairs(&a).unwrap();
    for i in [1, 2] {
        assert!(read(&a, i).is_empty());
        assert_eq!(read(&b, i), [Sample(i)]);
    }
}
