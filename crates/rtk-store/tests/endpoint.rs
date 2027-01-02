use rtk_store::{EndpointStore, StoreError};
use rusqlite::{OptionalExtension, params};

fn sql(e: rusqlite::Error) -> StoreError {
    StoreError::Backend(e.to_string())
}

#[test]
fn endpoint_read_modify_write_is_isolated_and_errors_rollback_all_records() {
    let store = EndpointStore::in_memory().unwrap();
    store
        .with_txn(|tx| {
            tx.execute(
                "INSERT INTO endpoint_kv VALUES (?1,?2)",
                params![b"epoch", [0u8]],
            )
            .map_err(sql)?;
            Ok(())
        })
        .unwrap();
    std::thread::scope(|threads| {
        for _ in 0..2 {
            threads.spawn(|| {
                store
                    .with_txn(|tx| {
                        let epoch: Vec<u8> = tx
                            .query_row(
                                "SELECT value FROM endpoint_kv WHERE key=?1",
                                [b"epoch"],
                                |r| r.get(0),
                            )
                            .map_err(sql)?;
                        tx.execute(
                            "UPDATE endpoint_kv SET value=?1 WHERE key=?2",
                            params![[epoch[0] + 1], b"epoch"],
                        )
                        .map_err(sql)?;
                        Ok(())
                    })
                    .unwrap()
            });
        }
    });
    let failed: Result<(), _> = store.with_txn(|tx| {
        tx.execute(
            "UPDATE endpoint_kv SET value=?1 WHERE key=?2",
            params![[9u8], b"epoch"],
        )
        .map_err(sql)?;
        tx.execute(
            "INSERT INTO endpoint_kv VALUES (?1,?2)",
            params![b"outbox", b"frame"],
        )
        .map_err(sql)?;
        Err(StoreError::Invalid("reject staged MLS commit".into()))
    });
    assert!(failed.is_err());
    store
        .with_txn(|tx| {
            let epoch: Vec<u8> = tx
                .query_row(
                    "SELECT value FROM endpoint_kv WHERE key=?1",
                    [b"epoch"],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            assert_eq!(epoch, [2]);
            let outbox: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT value FROM endpoint_kv WHERE key=?1",
                    [b"outbox"],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?;
            assert!(outbox.is_none());
            Ok(())
        })
        .unwrap();
}

#[cfg(unix)]
#[test]
fn endpoint_files_are_private_and_deleted_plaintext_is_not_in_database_or_wal() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoint.db");
    let store = EndpointStore::open(&path).unwrap();
    let canary = b"secret-plaintext-canary-44f1-8469-22bc";
    store
        .with_txn(|tx| {
            tx.execute(
                "INSERT INTO endpoint_kv VALUES (?1,?2)",
                params![b"history", canary],
            )
            .map_err(sql)?;
            Ok(())
        })
        .unwrap();
    store
        .with_txn(|tx| {
            tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [b"history"])
                .map_err(sql)?;
            Ok(())
        })
        .unwrap();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let entry = entry.unwrap();
        assert_eq!(
            entry.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        let bytes = std::fs::read(entry.path()).unwrap();
        assert!(!bytes.windows(canary.len()).any(|w| w == canary));
    }
}

#[cfg(unix)]
#[test]
fn reopening_an_existing_endpoint_tightens_legacy_wal_and_shm_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let legacy = rusqlite::Connection::open(&path).unwrap();
    legacy.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE legacy(value BLOB); INSERT INTO legacy VALUES (X'0102');").unwrap();
    for file in std::fs::read_dir(dir.path()).unwrap() {
        std::fs::set_permissions(file.unwrap().path(), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }
    let endpoint = EndpointStore::open(&path).unwrap();
    for file in std::fs::read_dir(dir.path()).unwrap() {
        assert_eq!(
            file.unwrap().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(endpoint);
    drop(legacy);
}

#[test]
fn checkpoint_failure_after_commit_is_outcome_unknown_and_preserves_the_write() {
    use rtk_types::{HasOutcome, Outcome};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy.db");
    let store = EndpointStore::open(&path).unwrap();
    store
        .with_txn(|tx| {
            tx.execute(
                "INSERT INTO endpoint_kv VALUES (?1,?2)",
                params![b"seed", b"value"],
            )
            .map_err(sql)?;
            Ok(())
        })
        .unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT value FROM endpoint_kv WHERE key=X'73656564';")
        .unwrap();
    let result = store.with_txn(|tx| {
        tx.execute(
            "UPDATE endpoint_kv SET value=?1 WHERE key=?2",
            params![b"next", b"seed"],
        )
        .map_err(sql)?;
        Ok(())
    });
    let error = result.unwrap_err();
    assert!(matches!(error, StoreError::CommittedCheckpointPending));
    assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None });
    assert_eq!(error.outcome().to_string(), "outcome-unknown");
    reader.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        store
            .with_txn(|tx| {
                tx.query_row(
                    "SELECT value FROM endpoint_kv WHERE key=?1",
                    [b"seed"],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .map_err(sql)
            })
            .unwrap(),
        b"next"
    );
}

#[test]
fn inspection_rejects_and_rolls_back_even_a_successful_write() {
    let store = EndpointStore::in_memory().unwrap();
    let attempted = store.inspect(|tx| {
        tx.execute(
            "INSERT INTO endpoint_kv VALUES (?1,?2)",
            params![b"outbox", b"frame"],
        )
        .map_err(sql)?;
        Ok(())
    });
    assert!(matches!(attempted, Err(StoreError::Invalid(_))));
    let count: i64 = store
        .inspect(|tx| {
            tx.query_row("SELECT count(*) FROM endpoint_kv", [], |row| row.get(0))
                .map_err(sql)
        })
        .unwrap();
    assert_eq!(count, 0);
}

/// §21.5: a preflight reads the endpoint's store through `inspect` alone. A write in there is refused,
/// one in `simulate` is taken back, and neither leaves a trace.
#[test]
fn looking_at_an_endpoint_store_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = EndpointStore::open(dir.path().join("endpoint.db")).unwrap();
    let write = |tx: &rusqlite::Transaction<'_>| {
        tx.execute(
            "INSERT INTO endpoint_kv(key, value) VALUES (?1, ?2)",
            rusqlite::params![b"looked".as_slice(), b"at".as_slice()],
        )
        .unwrap();
        Ok(())
    };
    let held = |store: &EndpointStore| {
        store
            .inspect(|tx| {
                Ok(tx
                    .query_row("SELECT count(*) FROM endpoint_kv", [], |row| {
                        row.get::<_, i64>(0)
                    })
                    .unwrap())
            })
            .unwrap()
    };
    let before = held(&store);
    assert!(store.inspect(write).is_err());
    assert_eq!(held(&store), before);
    store.simulate(write).unwrap();
    assert_eq!(held(&store), before);
    store.with_txn(write).unwrap();
    assert_eq!(held(&store), before + 1);
}

/// §2 P8. Who runs the program can repair the disk, and only if the answer names it.
#[test]
fn a_fault_of_the_disk_is_named_and_says_what_became_of_the_change() {
    use rtk_store::Medium;
    use rtk_types::{HasOutcome, Outcome};

    let store = EndpointStore::in_memory().unwrap();
    let put = |bytes: i64| {
        store.with_txn(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO endpoint_kv VALUES (x'01', zeroblob(?1))",
                [bytes],
            )
            .map_err(StoreError::from_sqlite)?;
            Ok(())
        })
    };
    store
        .with_txn(|tx| {
            tx.query_row("PRAGMA max_page_count = 1", [], |_| Ok(()))
                .map_err(StoreError::from_sqlite)
        })
        .unwrap();
    let full = put(1 << 20).unwrap_err();
    assert!(
        matches!(
            full,
            StoreError::Medium {
                fault: Medium::Full,
                sent: false
            }
        ),
        "{full:?}"
    );
    assert_eq!(full.outcome(), Outcome::Failed);
    let said = full.explanation().unwrap();
    assert!(said.contains("disk") && said.contains("full") && said.contains("Nothing was changed"));
    let unsure = StoreError::Medium {
        fault: Medium::Full,
        sent: true,
    };
    assert_eq!(unsure.outcome(), Outcome::OutcomeUnknown { reason: None });
    assert!(unsure.may_have_committed());

    let room = tempfile::tempdir().unwrap();
    let path = room.path().join("endpoint.db");
    std::fs::write(&path, [7u8; 8192]).unwrap();
    let damaged = EndpointStore::open(&path).map(|_| ()).unwrap_err();
    assert!(
        matches!(
            damaged,
            StoreError::Medium {
                fault: Medium::Damaged,
                ..
            }
        ),
        "{damaged:?}"
    );
}
