//! §19. Stop journal I/O at each boundary and require a durable send in another
//! space of the same shard before allowing it to continue.
use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, Seq, SpaceId};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

struct Paused {
    journal: SqliteJournalStore,
    entered: mpsc::Sender<&'static str>,
    resume: Notify,
}

impl Paused {
    async fn stop(&self, at: &'static str) {
        self.entered.send(at).await.unwrap();
        self.resume.notified().await;
    }
}

impl JournalStore for Paused {
    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.journal.scopes().await
    }
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.stop("head").await;
        self.journal.head(scope).await
    }
    async fn find_dedup(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalEntry>> {
        self.stop("dedup").await;
        self.journal.find_dedup(scope, key).await
    }
    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.stop("read").await;
        self.journal.read_from(scope, position, max).await
    }
    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.journal
            .advance_generation(scope, generation, holder)
            .await
    }
    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: SequencerLease,
        prev: EntryHash,
        key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        self.stop("append").await;
        self.journal
            .append_cas(scope, position, lease, prev, key, body)
            .await
    }
    fn qualification(&self) -> Qualification {
        self.journal.qualification()
    }
}

fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}

fn lease(n: u8) -> SequencerLease {
    SequencerLease::new(Generation(n.into()), BrokerId::from_bytes([n; 32]))
}

async fn isolation(primary: SqlitePrimaryStore, rival: SqlitePrimaryStore) {
    let space = SpaceId::from_bytes([1; 16]);
    let quiet = SpaceId::from_bytes([2; 16]);
    let scope = Scope::Space(space);
    let kind = JournalKind::Evidence;
    let key = DedupKey([7; 32]);
    let old = lease(1);
    let new = lease(2);
    for s in [space, quiet] {
        primary
            .advance_generation(s, old.generation, old.holder)
            .await
            .unwrap();
    }
    let (entered, mut steps) = mpsc::channel(1);
    let journal = Paused {
        journal: SqliteJournalStore::in_memory().unwrap(),
        entered,
        resume: Notify::new(),
    };
    journal
        .advance_generation(scope, old.generation, old.holder)
        .await
        .unwrap();

    let commit = commit_journal_first(
        &primary,
        &journal,
        kind,
        old,
        (scope, key, vec![7]),
        |tx| {
            Box::pin(async move {
                assert_eq!(tx.get(key).await?, None);
                Ok(())
            })
        },
        &apply,
    );
    let observe = async {
        let mut succession =
            std::pin::pin!(rival.advance_generation(space, new.generation, new.holder));
        let mut same_scope = std::pin::pin!(rival.sequenced(space, old));
        for (i, stage) in ["head", "dedup", "append", "read"].into_iter().enumerate() {
            assert_eq!(steps.recv().await, Some(stage));
            if stage == "read" {
                assert_eq!(journal.journal.head(scope).await.unwrap().position, 1);
                assert_eq!(primary.applied_head(kind, scope).await.unwrap().position, 0);
            }
            let send = async {
                let mut tx = primary.sequenced(quiet, old).await.unwrap();
                tx.append_ciphertext(DedupKey([i as u8; 32]), vec![i as u8])
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                let log = rival.read_space_from(quiet, Seq(1), 8).await.unwrap();
                assert_eq!(log.len(), i + 1);
                assert_eq!(log[i].ciphertext, [i as u8]);
            };
            tokio::select! {
                biased;
                _ = &mut succession => panic!("succession passed a live reservation at {stage}"),
                _ = &mut same_scope => panic!("same space admitted at {stage}"),
                () = send => {}
            }
            journal.resume.notify_one();
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(commit, observe)
    })
    .await
    .expect("the journal must not own the shard writer");
    assert!(matches!(result.unwrap(), AppendOutcome::Committed(_)));
    assert_eq!(rival.state(kind, scope, key).await.unwrap(), Some(vec![7]));
    assert_eq!(rival.applied_head(kind, scope).await.unwrap().position, 1);
    rival
        .advance_generation(space, new.generation, new.holder)
        .await
        .unwrap();
    assert!(matches!(
        primary.sequenced(space, old).await,
        Err(StoreError::Fenced)
    ));
}

#[tokio::test]
async fn other_space_commits_throughout_journal_io() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    isolation(
        SqlitePrimaryStore::open(&path).unwrap(),
        SqlitePrimaryStore::open(&path).unwrap(),
    )
    .await;
    let memory = SqlitePrimaryStore::in_memory().unwrap();
    isolation(memory.clone(), memory).await;
}

#[tokio::test]
async fn cancelling_after_append_releases_the_scope_for_atomic_multi_page_replay() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let scope = Scope::Deployment;
    let kind = JournalKind::Authority;
    let lease = lease(1);
    let (entered, mut steps) = mpsc::channel(1);
    let journal = Paused {
        journal: SqliteJournalStore::in_memory().unwrap(),
        entered,
        resume: Notify::new(),
    };
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            _ = commit_journal_first(&primary, &journal, kind, lease, (scope,DedupKey([1;32]),vec![1]),
                |_| Box::pin(async { Ok(()) }), &apply) => panic!("acknowledged before apply"),
            () = async {
                for stage in ["head","dedup","append","read"] {
                    assert_eq!(steps.recv().await,Some(stage));
                    if stage != "read" { journal.resume.notify_one(); }
                }
            } => {}
        }
    }).await.unwrap();
    let inner = &journal.journal;
    let mut head = inner.head(scope).await.unwrap();
    assert_eq!(head.position, 1);
    for n in 2..=129u8 {
        let AppendOutcome::Committed(next) = inner
            .append_cas(
                scope,
                n.into(),
                lease,
                head.hash,
                DedupKey([n; 32]),
                vec![n],
            )
            .await
            .unwrap()
        else {
            panic!("unexpected duplicate")
        };
        head = next;
    }
    let failed = replay_journal(&primary, inner, kind, scope, &|tx, entry| {
        Box::pin(async move {
            if entry.position() == 129 {
                return Err(StoreError::Unavailable);
            }
            apply(tx, entry).await
        })
    })
    .await;
    assert!(matches!(failed, Err(StoreError::Unavailable)));
    assert_eq!(primary.applied_head(kind, scope).await.unwrap().position, 0);
    assert_eq!(
        primary.state(kind, scope, DedupKey([1; 32])).await.unwrap(),
        None
    );
    let quiet = SpaceId::from_bytes([9; 16]);
    primary
        .advance_generation(quiet, lease.generation, lease.holder)
        .await
        .unwrap();
    let replay = replay_journal(&primary, &journal, kind, scope, &apply);
    let observe = async {
        for stage in ["head", "read", "read"] {
            assert_eq!(steps.recv().await, Some(stage));
            let mut tx = primary.sequenced(quiet, lease).await.unwrap();
            assert_eq!(
                tx.get(StateTable::Registers, DedupKey([9; 32]))
                    .await
                    .unwrap(),
                None
            );
            tx.commit().await.unwrap();
            journal.resume.notify_one();
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(replay, observe)
    })
    .await
    .expect("no writer held across replay pages");
    result.unwrap();
    assert_eq!(primary.applied_head(kind, scope).await.unwrap(), head);
    for n in 1..=129u8 {
        assert_eq!(
            primary.state(kind, scope, DedupKey([n; 32])).await.unwrap(),
            Some(vec![n])
        );
    }
}

/// A replay whose time is short keeps each page that it finished (PRD §19).
#[tokio::test]
async fn a_page_wise_replay_goes_on_where_it_was_cut_off() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let journal = SqliteJournalStore::in_memory().unwrap();
    let (scope, kind, lease) = (Scope::Deployment, JournalKind::Authority, lease(1));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut head = journal.head(scope).await.unwrap();
    for n in 1..=200u8 {
        let key = DedupKey([n; 32]);
        let next = journal.append_cas(scope, n.into(), lease, head.hash, key, vec![n]);
        let AppendOutcome::Committed(next) = next.await.unwrap() else {
            panic!("unexpected duplicate")
        };
        head = next;
    }
    let applied = async || primary.applied_head(kind, scope).await.unwrap();
    assert!(
        !replay_page(&primary, &journal, kind, scope, &apply)
            .await
            .unwrap()
    );
    assert_eq!(applied().await.position, 128);
    // The next page is cut off in the middle. The first one stays.
    let cut = replay_page(&primary, &journal, kind, scope, &|tx, entry| {
        Box::pin(async move {
            if entry.position() == 150 {
                return Err(StoreError::Unavailable);
            }
            apply(tx, entry).await
        })
    })
    .await;
    assert!(matches!(cut, Err(StoreError::Unavailable)));
    assert_eq!(applied().await.position, 128);
    assert!(
        replay_page(&primary, &journal, kind, scope, &apply)
            .await
            .unwrap()
    );
    assert_eq!(applied().await, head);
    assert_eq!(
        primary
            .state(kind, scope, DedupKey([200; 32]))
            .await
            .unwrap(),
        Some(vec![200])
    );
}

/// Until it runs its own program, a process being started holds copies of every open file,
/// and with them their locks. A finished commit must not stay reserved that long: the next one
/// in the same scope would be refused, or wait on a clock.
#[cfg(unix)]
#[test]
fn processes_starting_meanwhile_do_not_keep_a_finished_commit_reserved() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let primary = SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
    let journal = SqliteJournalStore::in_memory().unwrap();
    let scope = Scope::Deployment;
    let lease = lease(1);
    let commits = async {
        journal
            .advance_generation(scope, lease.generation, lease.holder)
            .await?;
        for index in 0..2000_u32 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&index.to_be_bytes());
            commit_journal_first(
                &primary,
                &journal,
                JournalKind::Authority,
                lease,
                (scope, DedupKey(key), vec![1]),
                |_| Box::pin(async { Ok(()) }),
                &apply,
            )
            .await?;
        }
        StoreResult::Ok(())
    };
    let done = AtomicBool::new(false);
    let result = std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let status = std::process::Command::new("true").status().unwrap();
                    assert!(status.success());
                }
            });
        }
        let result = runtime.block_on(commits);
        done.store(true, Ordering::Relaxed);
        result
    });
    result.unwrap();
}
