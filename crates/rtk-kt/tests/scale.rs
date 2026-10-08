use rtk_kt::{
    KtEntry, KtError, LogStore, LookupIdentifier, LookupResult, SqliteStore, TransparencyLog,
    VrfKey, verify_lookup,
};
use rtk_types::{PrincipalId, Timestamp};
use std::time::{Duration, Instant};
use std::{cell::Cell, rc::Rc};

const PRINCIPALS: u64 = 2048;
// Only a gross regression guard: scheduler delays and durable I/O on a busy host are not
// algorithmic work. The storage counts and proof bounds below are deterministic assertions.
const GROSS_BUDGET: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Work {
    scans: Cell<u64>,
    leaves_read: Cell<u64>,
    leaves_written: Cell<u64>,
}

struct CountedStore {
    inner: SqliteStore,
    work: Rc<Work>,
}

impl LogStore for CountedStore {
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
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scale.db");
    let work = Rc::new(Work::default());
    let public = VrfKey::from_secret(&[13; 32]).public_key();
    let mut log = TransparencyLog::open(
        "scale.test/kt",
        VrfKey::from_secret(&[13; 32]),
        CountedStore {
            inner: SqliteStore::open(&path).unwrap(),
            work: work.clone(),
        },
    )
    .unwrap();
    // Keep the real WAL/FULL SQLite path and the full population on disk.
    let started = Instant::now();
    for id in 0..PRINCIPALS {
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
        assert!(
            started.elapsed() < GROSS_BUDGET,
            "append budget exhausted after {} principals: {:?}",
            id + 1,
            started.elapsed()
        );
        assert_eq!(appended.head.size, id + 1);
        assert!(
            appended.inclusion_proof.len() <= 32 * (id + 1).next_power_of_two().ilog2() as usize
        );
        assert_eq!(
            work.leaves_written.get(),
            id + 1,
            "one durable leaf per append"
        );
        assert_eq!(work.scans.get(), 1, "appends must not rescan storage");
        assert_eq!(work.leaves_read.get(), 0);
    }
    eprintln!("2048 durable appends: {:?}", started.elapsed());
    let head = log.head();
    drop(log);

    let started = Instant::now();
    let log = TransparencyLog::open(
        "scale.test/kt",
        VrfKey::from_secret(&[13; 32]),
        CountedStore {
            inner: SqliteStore::open(&path).unwrap(),
            work: work.clone(),
        },
    )
    .unwrap();
    assert_eq!(head.size, PRINCIPALS);
    assert_eq!(log.head(), head);
    assert_eq!(work.scans.get(), 2, "one scan per open");
    assert_eq!(
        work.leaves_read.get(),
        PRINCIPALS,
        "reopen replays each leaf once"
    );
    assert_eq!(
        work.leaves_written.get(),
        PRINCIPALS,
        "reopen performs no writes"
    );
    assert!(started.elapsed() < GROSS_BUDGET);
    eprintln!("2048-entry replay: {:?}", started.elapsed());

    let started = Instant::now();
    for id in [0u128, 1, 255, 1023, 2047, 2048, 4096] {
        let principal = PrincipalId::from_bytes(id.to_be_bytes());
        match log.lookup(LookupIdentifier::Principal(principal)).unwrap() {
            LookupResult::Found(response) => {
                assert!(id < u128::from(PRINCIPALS));
                assert_eq!(response.head, head);
                assert_eq!(response.map_proof.len(), 256, "fixed sparse-map path");
                assert!(
                    response.inclusion_proof.len() <= 32 * PRINCIPALS.ilog2() as usize,
                    "logarithmic inclusion proof"
                );
                assert_eq!(
                    verify_lookup(&response, public).unwrap().principal,
                    principal
                );
            }
            LookupResult::NotFound => assert!(id >= 2048),
        }
    }
    assert!(started.elapsed() < GROSS_BUDGET);
    eprintln!("five verified hits and two misses: {:?}", started.elapsed());
    assert_eq!(work.scans.get(), 2, "lookups must not rescan storage");
    assert_eq!(work.leaves_read.get(), PRINCIPALS);
    assert_eq!(work.leaves_written.get(), PRINCIPALS);
}
