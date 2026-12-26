#[path = "../../rtk-proto/tests/common/mod.rs"]
mod fixtures;
use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{DeviceId, Generation, Seq, SpaceId};
// Move fault injection is process-global; every move in this binary shares the guard.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[tokio::test]
async fn hot_space_move_resumes_after_interruptions_and_restart() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let paths = [dir.path().join("shared.db"), dir.path().join("hot.db")];
    let source = SqlitePrimaryStore::open(&paths[0]).unwrap();
    let target = SqlitePrimaryStore::open(&paths[1]).unwrap();
    let router = SqliteShardRouter::new(vec![source.clone()]).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let quiet = SpaceId::from_bytes([2; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    for s in [space, quiet] {
        source
            .advance_generation(s, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    let mut tx = router
        .route(space)
        .await
        .unwrap()
        .sequenced(space, lease)
        .await
        .unwrap();
    tx.append_ciphertext(DedupKey([1; 32]), vec![1])
        .await
        .unwrap();
    tx.queue_recipients(Seq(1), vec![DeviceId::from_bytes([3; 16])], 128)
        .await
        .unwrap();
    tx.set_cursor(DeviceId::from_bytes([3; 16]), Seq(1))
        .await
        .unwrap();
    tx.put(StateTable::Registers, DedupKey([4; 32]), vec![4])
        .await
        .unwrap();
    tx.put(StateTable::LabelHistory, DedupKey([5; 32]), vec![5])
        .await
        .unwrap();
    tx.put(StateTable::ExposureMarks, DedupKey([6; 32]), vec![6])
        .await
        .unwrap();
    let record = fixtures::attempt_record();
    let claim = SeqClaim {
        request: record.request_id,
        generation: record.claim_generation,
        executor: record.executor,
        executor_key: fixtures::keys().device.verifying_key(),
        effect_class: record.effect_class,
        claimable_at: record.time,
        closed_at: None,
    };
    tx.put_claim(claim.clone()).await.unwrap();
    tx.put_dedup(DedupKey([10; 32]), vec![10]).await.unwrap();
    tx.commit().await.unwrap();
    let journal = SqliteJournalStore::in_memory().unwrap();
    journal
        .advance_generation(Scope::Space(space), lease.generation, lease.holder)
        .await
        .unwrap();
    fn apply<'a, T: ApplyTxn>(tx: &'a mut T, e: &'a JournalEntry) -> ApplyFuture<'a> {
        Box::pin(async move { tx.put(e.dedup_key(), e.body().to_vec()).await })
    }
    commit_journal_first(
        &source,
        &journal,
        JournalKind::Authority,
        lease,
        (Scope::Space(space), DedupKey([7; 32]), vec![7]),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await
    .unwrap();
    rtk_env::failpoints::set("sqlite.move_after_copy", rtk_env::failpoints::Action::Error);
    assert!(source.move_space_to(&target, space, lease).await.is_err());
    rtk_env::failpoints::remove("sqlite.move_after_copy");
    assert!(target.sequenced(space, lease).await.is_err());
    // The old shard can progress before cutover; a retry must copy the newer state.
    let mut tx = source.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([8; 32]), vec![8])
        .await
        .unwrap();
    tx.put(StateTable::LabelHistory, DedupKey([8; 32]), vec![8])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    rtk_env::failpoints::set(
        "sqlite.move_after_retire",
        rtk_env::failpoints::Action::Error,
    );
    assert!(source.move_space_to(&target, space, lease).await.is_err());
    rtk_env::failpoints::remove("sqlite.move_after_retire");
    assert!(source.sequenced(space, lease).await.is_err());
    assert!(target.sequenced(space, lease).await.is_err());
    for inactive in [&source, &target] {
        assert!(matches!(
            inactive.read_register(space, DedupKey([4; 32])).await,
            Err(StoreError::Fenced)
        ));
    }
    drop(router);
    drop(source);
    drop(target);
    let source = SqlitePrimaryStore::open(&paths[0]).unwrap();
    let target = SqlitePrimaryStore::open(&paths[1]).unwrap();
    let router = SqliteShardRouter::new(vec![source.clone()]).unwrap();
    let successor = SequencerLease::new(Generation(2), BrokerId::from_bytes([2; 32]));
    source
        .move_space_to(&target, space, successor)
        .await
        .unwrap();
    assert!(
        source
            .label_records(space, LabelRecordKind::Exposure, 0, 10)
            .await
            .is_err()
    );
    assert!(
        source
            .applied_head(JournalKind::Authority, Scope::Space(space))
            .await
            .is_err()
    );
    assert!(
        source
            .state(
                JournalKind::Authority,
                Scope::Space(space),
                DedupKey([7; 32])
            )
            .await
            .is_err()
    );
    assert!(
        source
            .advance_generation(space, Generation(2), lease.holder)
            .await
            .is_err()
    );
    assert!(
        source
            .begin_apply(JournalKind::Authority, Scope::Space(space), None)
            .await
            .is_err()
    );
    assert!(
        target
            .read_space_from(quiet, Seq(0), 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        target
            .state(
                JournalKind::Authority,
                Scope::Space(space),
                DedupKey([7; 32])
            )
            .await
            .unwrap(),
        Some(vec![7])
    );
    assert_eq!(
        target
            .applied_head(JournalKind::Authority, Scope::Space(space))
            .await
            .unwrap()
            .position,
        1
    );
    drop(router);
    drop(source);
    drop(target);
    let source = SqlitePrimaryStore::open(&paths[0]).unwrap();
    let router = SqliteShardRouter::new(vec![source]).unwrap();
    let hot = router.route(space).await.unwrap();
    assert_eq!(
        router
            .read_register(space, DedupKey([4; 32]))
            .await
            .unwrap(),
        Some(vec![4])
    );
    assert_eq!(
        hot.label_records(space, LabelRecordKind::History, 0, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        hot.label_records(space, LabelRecordKind::Exposure, 0, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let mut tx = hot.sequenced(space, lease).await.unwrap();
    assert_eq!(tx.get_claim(claim.request).await.unwrap(), Some(claim));
    assert_eq!(
        tx.get_dedup(DedupKey([10; 32])).await.unwrap(),
        Some(vec![10])
    );
    assert_eq!(
        tx.queue(DeviceId::from_bytes([3; 16])).await.unwrap(),
        vec![Seq(1)]
    );
    assert_eq!(
        tx.get_cursor(DeviceId::from_bytes([3; 16])).await.unwrap(),
        Some(Seq(1))
    );
    assert_eq!(
        tx.get(StateTable::Registers, DedupKey([4; 32]))
            .await
            .unwrap(),
        Some(vec![4])
    );
    assert_eq!(
        tx.append_ciphertext(DedupKey([1; 32]), vec![1])
            .await
            .unwrap()
            .seq,
        Seq(1)
    );
    assert_eq!(
        tx.append_ciphertext(DedupKey([9; 32]), vec![9])
            .await
            .unwrap()
            .seq,
        Seq(3)
    );
    // A held hot-space writer must no longer occupy the quiet space's database.
    let quiet_store = router.route(quiet).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut quiet_tx = quiet_store.sequenced(quiet, lease).await.unwrap();
        quiet_tx
            .append_ciphertext(DedupKey([1; 32]), vec![1])
            .await
            .unwrap();
        quiet_tx.commit().await.unwrap();
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        hot.read_space_from(space, Seq(0), 10).await.unwrap().len(),
        3
    );
}

#[tokio::test]
async fn moving_behind_a_group_copies_every_acknowledged_write() {
    let _serial = SERIAL.lock().await;
    use std::{future::Future, task::Poll};
    let dir = tempfile::tempdir().unwrap();
    let source = SqlitePrimaryStore::open(dir.path().join("source.db")).unwrap();
    let target = SqlitePrimaryStore::open(dir.path().join("target.db")).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    source
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let blocker = source.sequenced(space, lease).await.unwrap();
    let mut write = Box::pin(async {
        let mut tx = source.sequenced(space, lease).await.unwrap();
        tx.append_ciphertext(DedupKey([1; 32]), vec![1])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    let mut moving = Box::pin(source.move_space_to(&target, space, lease));
    std::future::poll_fn(|cx| {
        assert!(write.as_mut().poll(cx).is_pending());
        assert!(moving.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    blocker.commit().await.unwrap();
    let (_, moved) = tokio::join!(write, moving);
    moved.unwrap();
    let rows = target.read_space_from(space, Seq(0), 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ciphertext, vec![1]);
}

#[tokio::test]
async fn missing_relocation_destination_is_never_recreated_as_empty_state() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("source.db");
    let to = dir.path().join("target.db");
    let source = SqlitePrimaryStore::open(&from).unwrap();
    let target = SqlitePrimaryStore::open(&to).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    source
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    source.move_space_to(&target, space, lease).await.unwrap();
    drop(target);
    std::fs::remove_file(&to).unwrap();
    let router = SqliteShardRouter::new(vec![source]).unwrap();
    assert!(router.route(space).await.is_err());
    assert!(!to.exists());
}

#[tokio::test]
async fn initial_shards_keep_their_routes_when_the_directory_moves() {
    let _serial = SERIAL.lock().await;
    for legacy in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        std::fs::create_dir(&original).unwrap();
        let paths = [original.join("a.db"), original.join("b.db")];
        let shards = paths
            .iter()
            .map(|path| SqlitePrimaryStore::open(path).unwrap())
            .collect::<Vec<_>>();
        if legacy {
            // Previous releases stored one hash of the absolute path list in every shard.
            // Windows canonical paths carry a verbatim drive prefix in the original layout.
            let canonical = paths.each_ref().map(|p| std::fs::canonicalize(p).unwrap());
            let names = canonical
                .iter()
                .map(|path| path.to_str().unwrap())
                .collect::<Vec<_>>();
            let fingerprint = rtk_crypto::sha256(&rtk_codec::to_vec(&names).unwrap());
            for path in &paths {
                rusqlite::Connection::open(path)
                    .unwrap()
                    .execute("INSERT INTO shard_layout VALUES(1,?1)", [fingerprint])
                    .unwrap();
            }
        }
        let router = SqliteShardRouter::new(shards).unwrap();
        let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([44; 32]));
        for id in 1..=8 {
            let space = SpaceId::from_bytes([id; 16]);
            router
                .advance_generation(space, lease.generation, lease.holder)
                .await
                .unwrap();
            let mut tx = router.sequenced(space, lease).await.unwrap();
            tx.append_ciphertext(DedupKey([id; 32]), vec![id])
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        drop(router);
        let relocated = dir.path().join("relocated");
        std::fs::rename(&original, &relocated).unwrap();
        let router = SqliteShardRouter::new(vec![
            SqlitePrimaryStore::open(relocated.join("./a.db")).unwrap(),
            SqlitePrimaryStore::open(relocated.join("./b.db")).unwrap(),
        ])
        .unwrap();
        for id in 1..=8 {
            let space = SpaceId::from_bytes([id; 16]);
            let items = router.read_space_from(space, Seq(0), 10).await.unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].ciphertext, [id]);
            let mut tx = router.sequenced(space, lease).await.unwrap();
            let retry = tx
                .append_ciphertext(DedupKey([id; 32]), vec![id])
                .await
                .unwrap();
            assert_eq!(retry.seq, Seq(1));
            tx.commit().await.unwrap();
        }
    }
}

#[tokio::test]
async fn changed_initial_shard_layout_is_refused_after_restart() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let a = SqlitePrimaryStore::open(dir.path().join("a.db")).unwrap();
    let b = SqlitePrimaryStore::open(dir.path().join("b.db")).unwrap();
    let space = SpaceId::from_bytes([11; 16]);
    let router = SqliteShardRouter::new(vec![a.clone(), b.clone()]).unwrap();
    router.route(space).await.unwrap();
    drop(router);
    assert!(
        SqliteShardRouter::new(vec![b.clone(), a.clone()])
            .unwrap()
            .route(space)
            .await
            .is_err()
    );
    assert!(
        SqliteShardRouter::new(vec![a.clone()])
            .unwrap()
            .route(space)
            .await
            .is_err()
    );
    SqliteShardRouter::new(vec![a, b])
        .unwrap()
        .route(space)
        .await
        .unwrap();
}

#[tokio::test]
async fn retired_source_has_no_ciphertext_after_destination_burn() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let source = SqlitePrimaryStore::open(&path).unwrap();
    let target = SqlitePrimaryStore::open(dir.path().join("target.db")).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    source
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let canary = b"SEALED-PAYLOAD-f02467e3-purge-on-retire";
    let mut tx = source.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([1; 32]), canary.to_vec())
        .await
        .unwrap();
    for table in [
        StateTable::Receipts,
        StateTable::Registers,
        StateTable::LedgerSlices,
    ] {
        tx.put(table, DedupKey([1; 32]), canary.to_vec())
            .await
            .unwrap();
    }
    tx.put_dedup(DedupKey([1; 32]), canary.to_vec())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = source
        .begin_apply(JournalKind::Evidence, Scope::Space(space), None)
        .await
        .unwrap();
    tx.put(DedupKey([1; 32]), canary.to_vec()).await.unwrap();
    tx.commit().await.unwrap();
    source.move_space_to(&target, space, lease).await.unwrap();
    let mut burn = target
        .begin_apply(JournalKind::Evidence, Scope::Space(space), None)
        .await
        .unwrap();
    burn.burn_ciphertext(Seq(1)).await.unwrap();
    burn.commit().await.unwrap();
    for name in ["source.db", "source.db-wal"] {
        let bytes = std::fs::read(dir.path().join(name)).unwrap_or_default();
        assert!(
            !bytes.windows(canary.len()).any(|w| w == canary),
            "retired source retains ciphertext in {name}"
        );
    }
    // A corrupt activation target is a definite error, even when retirement already committed.
    rusqlite::Connection::open(dir.path().join("target.db"))
        .unwrap()
        .execute("DELETE FROM space_moves", [])
        .unwrap();
    let result = source.move_space_to(&target, space, lease).await;
    assert!(matches!(result, Err(StoreError::Invalid(_))));
}

#[tokio::test]
async fn completed_space_move_can_be_retried_after_activation() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let source = SqlitePrimaryStore::open(dir.path().join("source.db")).unwrap();
    let target = SqlitePrimaryStore::open(dir.path().join("target.db")).unwrap();
    let space = SpaceId::from_bytes([9; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([9; 32]));
    source
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = source.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([9; 32]), vec![9])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    source.move_space_to(&target, space, lease).await.unwrap();
    source.move_space_to(&target, space, lease).await.unwrap();
    assert_eq!(
        target
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn move_waits_for_source_wal_cleanup_before_activation() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let source = SqlitePrimaryStore::open(&path).unwrap();
    let target = SqlitePrimaryStore::open(dir.path().join("target.db")).unwrap();
    let space = SpaceId::from_bytes([8; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([8; 32]));
    source
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = source.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([8; 32]), b"source-wal-cleanup-canary".to_vec())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT ciphertext FROM space_log")
        .unwrap();
    let result = source.move_space_to(&target, space, lease).await;
    assert!(matches!(result, Err(StoreError::Backend(message)) if message.contains("checkpoint")));
    assert!(matches!(
        target.sequenced(space, lease).await,
        Err(StoreError::Fenced)
    ));
    reader.execute_batch("ROLLBACK").unwrap();
    source.move_space_to(&target, space, lease).await.unwrap();
    assert_eq!(
        target
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1
    );
    for name in ["source.db", "source.db-wal"] {
        let bytes = std::fs::read(dir.path().join(name)).unwrap_or_default();
        assert!(
            !bytes
                .windows(b"source-wal-cleanup-canary".len())
                .any(|w| w == b"source-wal-cleanup-canary")
        );
    }
}

/// A moved space's route is an absolute path: a copy of the databases must not follow it back
/// into the ones it was made from.
#[tokio::test]
async fn a_copy_of_moved_databases_refuses_to_open_the_originals() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let space = SpaceId::from_bytes([21; 16]);
    let place = |at: &std::path::Path| {
        let shared = SqlitePrimaryStore::open(at.join("shared.db")).unwrap();
        let hot = SqlitePrimaryStore::open(at.join("hot.db")).unwrap();
        SqliteShardRouter::new(vec![shared])
            .unwrap()
            .with_placements(
                [(
                    space,
                    SpacePlacement {
                        database: Some(hot),
                        weight: std::num::NonZeroU16::MIN,
                    },
                )]
                .into(),
            )
            .unwrap()
    };
    let original = dir.path().join("original");
    std::fs::create_dir(&original).unwrap();
    let router = place(&original);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([22; 32]));
    router
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = router.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([23; 32]), vec![1])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let from = std::fs::canonicalize(&original).unwrap();
    assert_eq!(
        SqlitePrimaryStore::open(original.join("shared.db"))
            .unwrap()
            .relocated_to(space)
            .await
            .unwrap(),
        Some(from.join("hot.db"))
    );
    drop(router);
    let copy = dir.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    for name in ["shared.db", "hot.db"] {
        rusqlite::Connection::open(original.join(name))
            .unwrap()
            .execute(
                "VACUUM INTO ?1",
                [copy.join(name).to_str().unwrap().to_owned()],
            )
            .unwrap();
    }
    assert!(matches!(
        place(&copy).read_space_from(space, Seq(0), 1).await,
        Err(StoreError::Invalid(reason)) if reason.contains("their own paths")
    ));
    assert_eq!(
        place(&original)
            .read_space_from(space, Seq(0), 1)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// §19. A moved space reads its own applied state on the transaction and
/// the principal's applied state from the original root shard.
#[tokio::test]
async fn sequenced_reads_keep_space_and_principal_records_on_their_own_shards() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let root = SqlitePrimaryStore::open(dir.path().join("main.db")).unwrap();
    let hot = SqlitePrimaryStore::open(dir.path().join("hot.db")).unwrap();
    let router = SqliteShardRouter::new(vec![root.clone()]).unwrap();
    let space = SpaceId::from_bytes([3; 16]);
    let principal = Scope::Principal(rtk_types::PrincipalId::from_bytes([5; 16]));
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
    router
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let key = DedupKey([1; 32]);
    let kind = JournalKind::Authority;
    for (scope, value) in [(principal, 7), (Scope::Space(space), 9)] {
        let mut tx = router.begin_apply(kind, scope, None).await.unwrap();
        tx.put(key, vec![value]).await.unwrap();
        tx.commit().await.unwrap();
    }
    root.move_space_to(&hot, space, lease).await.unwrap();
    let mut tx = router.sequenced(space, lease).await.unwrap();
    let keys = [key, DedupKey([2; 32]), key];
    assert_eq!(
        tx.journal_values(kind, principal, &keys).await.unwrap(),
        [Some(vec![7]), None, Some(vec![7])]
    );
    assert_eq!(
        tx.journal_values(kind, Scope::Space(space), &keys)
            .await
            .unwrap(),
        [Some(vec![9]), None, Some(vec![9])]
    );
    assert_eq!(
        tx.journal_values(JournalKind::Evidence, principal, &keys)
            .await
            .unwrap(),
        [None, None, None]
    );
    tx.commit().await.unwrap();
}
