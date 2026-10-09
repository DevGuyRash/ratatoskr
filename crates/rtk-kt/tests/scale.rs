use rtk_kt::{
    KtEntry, KtError, LogStore, LookupIdentifier, LookupResult, SqliteStore, TransparencyLog,
    VrfKey, verify_lookup,
};
use rtk_types::{PrincipalId, Timestamp};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
struct VecStore(Rc<RefCell<Vec<Vec<u8>>>>);

impl LogStore for VecStore {
    fn visit_leaves(
        &self,
        _origin: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<(), KtError>,
    ) -> Result<(), KtError> {
        for leaf in self.0.borrow().iter() {
            visit(leaf)?;
        }
        Ok(())
    }

    fn append_leaf(&mut self, _origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError> {
        let mut leaves = self.0.borrow_mut();
        assert_eq!(position, leaves.len() as u64 + 1);
        leaves.push(leaf.to_vec());
        Ok(())
    }
}

#[derive(Default)]
struct Work {
    scans: Cell<u64>,
    leaves_read: Cell<u64>,
    leaves_written: Cell<u64>,
}

struct CountedStore<S> {
    inner: S,
    work: Rc<Work>,
}

impl<S: LogStore> LogStore for CountedStore<S> {
    fn visit_leaves(
        &self,
        origin: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<(), KtError>,
    ) -> Result<(), KtError> {
        self.work.scans.set(self.work.scans.get() + 1);
        self.inner.visit_leaves(origin, &mut |leaf| {
            self.work.leaves_read.set(self.work.leaves_read.get() + 1);
            visit(leaf)
        })
    }

    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError> {
        self.work
            .leaves_written
            .set(self.work.leaves_written.get() + 1);
        self.inner.append_leaf(origin, position, leaf)
    }
}

#[test]
fn thousands_of_principals_append_lookup_and_reopen_within_bounds() {
    let store = VecStore::default();
    // One generous total CPU regression budget, free of fsync latency. Storage counters
    // alone cannot detect the historical full sparse-map rebuild on every append.
    append_lookup_and_reopen(2048, || store.clone(), Some(Duration::from_secs(300)));
}

#[test]
fn sqlite_append_lookup_and_reopen_with_bounded_storage_work() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scale.db");
    // Exercise real WAL/FULL commits with a smaller population to tolerate slow disks.
    append_lookup_and_reopen(256, || SqliteStore::open(&path).unwrap(), None);
}

fn append_lookup_and_reopen<S: LogStore>(
    principals: u64,
    open_store: impl Fn() -> S,
    budget: Option<Duration>,
) {
    let started = Instant::now();
    let check_budget = |phase: &str, size: u64| {
        if let Some(budget) = budget {
            assert!(
                started.elapsed() < budget,
                "total scale budget exhausted after {phase} at {size} principals: {:?}",
                started.elapsed()
            );
        }
    };
    let work = Rc::new(Work::default());
    let public = VrfKey::from_secret(&[13; 32]).public_key();
    let mut log = TransparencyLog::open(
        "scale.test/kt",
        VrfKey::from_secret(&[13; 32]),
        CountedStore {
            inner: open_store(),
            work: work.clone(),
        },
    )
    .unwrap();
    for id in 0..principals {
        let principal = PrincipalId::from_bytes(u128::from(id).to_be_bytes());
        let appended = log
            .append(
                LookupIdentifier::Principal(principal),
                KtEntry {
                    principal,
                    devices: Vec::new(),
                    custodian_keys: Vec::new(),
                    credentials: Vec::new(),
                    controller_set: None,
                    attributes: Vec::new(),
                },
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(appended.head.size, id + 1);
        assert!(
            appended.inclusion_proof.len() <= 32 * (id + 1).next_power_of_two().ilog2() as usize
        );
        assert_eq!(
            work.leaves_written.get(),
            id + 1,
            "one stored leaf per append"
        );
        assert_eq!(work.scans.get(), 1, "appends must not rescan storage");
        assert_eq!(work.leaves_read.get(), 0);
        check_budget("append", id + 1);
    }
    let head = log.head();
    drop(log);

    let log = TransparencyLog::open(
        "scale.test/kt",
        VrfKey::from_secret(&[13; 32]),
        CountedStore {
            inner: open_store(),
            work: work.clone(),
        },
    )
    .unwrap();
    check_budget("reopen", principals);
    assert_eq!(head.size, principals);
    assert_eq!(log.head(), head);
    assert_eq!(work.scans.get(), 2, "one scan per open");
    assert_eq!(
        work.leaves_read.get(),
        principals,
        "reopen replays each leaf once"
    );
    assert_eq!(
        work.leaves_written.get(),
        principals,
        "reopen performs no writes"
    );

    for id in [
        0,
        1,
        principals / 8 - 1,
        principals / 2 - 1,
        principals - 1,
        principals,
        principals * 2,
    ] {
        let principal = PrincipalId::from_bytes(u128::from(id).to_be_bytes());
        match log.lookup(LookupIdentifier::Principal(principal)).unwrap() {
            LookupResult::Found(response) => {
                assert!(id < principals);
                assert_eq!(response.head, head);
                assert_eq!(response.map_proof.len(), 256, "fixed sparse-map path");
                assert!(
                    response.inclusion_proof.len() <= 32 * principals.ilog2() as usize,
                    "logarithmic inclusion proof"
                );
                assert_eq!(
                    verify_lookup(&response, public).unwrap().principal,
                    principal
                );
            }
            LookupResult::NotFound => assert!(id >= principals),
        }
        check_budget("lookup", principals);
    }
    assert_eq!(work.scans.get(), 2, "lookups must not rescan storage");
    assert_eq!(work.leaves_read.get(), principals);
    assert_eq!(work.leaves_written.get(), principals);
}
