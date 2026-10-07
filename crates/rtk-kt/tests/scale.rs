use rtk_kt::{
    KtEntry, LookupIdentifier, LookupResult, SqliteStore, TransparencyLog, VrfKey, verify_lookup,
};
use rtk_types::{PrincipalId, Timestamp};
use std::time::{Duration, Instant};

#[test]
fn thousands_of_principals_append_lookup_and_reopen_within_bounds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scale.db");
    let public = VrfKey::from_secret(&[13; 32]).public_key();
    let mut log = TransparencyLog::open(
        "scale.test/kt",
        VrfKey::from_secret(&[13; 32]),
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    // Deliberately generous regression limits, including durable SQLite writes and VRFs.
    // Check each append so the former quadratic rebuild fails without running for minutes.
    let started = Instant::now();
    for id in 0u128..2048 {
        let principal = PrincipalId::from_bytes(id.to_be_bytes());
        log.append(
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
            started.elapsed() < Duration::from_secs(30),
            "append budget exhausted after {} principals: {:?}",
            id + 1,
            started.elapsed()
        );
    }
    eprintln!("2048 durable appends: {:?}", started.elapsed());
    let head = log.head();
    drop(log);

    let started = Instant::now();
    let log = TransparencyLog::open(
        "scale.test/kt",
        VrfKey::from_secret(&[13; 32]),
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    assert_eq!(log.head(), head);
    assert!(started.elapsed() < Duration::from_secs(30));
    eprintln!("2048-entry replay: {:?}", started.elapsed());

    let started = Instant::now();
    for id in [0u128, 1, 255, 1023, 2047, 2048, 4096] {
        let principal = PrincipalId::from_bytes(id.to_be_bytes());
        match log.lookup(LookupIdentifier::Principal(principal)).unwrap() {
            LookupResult::Found(response) => {
                assert!(id < 2048);
                assert_eq!(
                    verify_lookup(&response, public).unwrap().principal,
                    principal
                );
            }
            LookupResult::NotFound => assert!(id >= 2048),
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    eprintln!("five verified hits and two misses: {:?}", started.elapsed());
}
