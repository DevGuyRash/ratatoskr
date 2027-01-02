#![cfg(feature = "object-journal")]

use rtk_proto::{BrokerId, DedupKey, EntryHash, Scope};
use rtk_store::{AppendOutcome, JournalStore, ObjectJournalStore, StoreError};
use rtk_types::{DurationMs, Generation, HasOutcome, SpaceId, Timestamp};

// These scenarios exercise process-global storage failpoints. Do not let one scenario
// inject its crash window into another scenario's independent HTTP fixture.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[path = "common/object_server.rs"]
mod server;
use server::fake_s3;

#[path = "common/dedup_lookup.rs"]
mod lookup;

#[tokio::test]
async fn fresh_append_and_orphan_retry_cost_are_independent_of_journal_length() {
    use std::sync::atomic::Ordering::SeqCst;
    let _serial = SERIAL.lock().await;
    let mut costs = Vec::new();
    for entries in lookup::LENGTHS {
        let (endpoint, state, task, client) = fake_s3().await;
        let journal = ObjectJournalStore::new(&endpoint, client, server::key())
            .await
            .unwrap();
        let primary = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
        lookup::seed(&primary, &journal, entries).await;
        state.requests.store(0, SeqCst);
        lookup::fresh_append(&primary, &journal, entries).await;
        let fresh = state.requests.swap(0, SeqCst);
        let head = journal.head(Scope::Deployment).await.unwrap();
        let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([64; 32]));
        let key = DedupKey([99; 32]);
        let append = || {
            journal.append_cas(
                Scope::Deployment,
                head.position + 1,
                lease,
                head.hash,
                key,
                vec![8],
            )
        };
        rtk_env::failpoints::set("object.after_entry_put", rtk_env::failpoints::Action::Error);
        let failed = append().await;
        rtk_env::failpoints::remove("object.after_entry_put");
        assert!(matches!(failed, Err(StoreError::Unavailable)));
        state.requests.store(0, SeqCst);
        assert!(
            journal
                .find_dedup(Scope::Deployment, key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            append().await.unwrap(),
            AppendOutcome::Committed(_)
        ));
        let retry = state.requests.load(SeqCst);
        assert!(matches!(
            append().await.unwrap(),
            AppendOutcome::Deduplicated(_)
        ));
        costs.push((fresh, retry));
        task.abort();
        let _ = task.await;
    }
    assert_eq!(costs[0], costs[1]);
}

/// Every start inspects each journal from its first entry, a page at a time.
#[tokio::test]
async fn an_inspection_reads_each_entry_a_bounded_number_of_times() {
    use std::sync::atomic::Ordering::SeqCst;
    let _serial = SERIAL.lock().await;
    const ENTRIES: u64 = 1_000;
    let (endpoint, state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new(&endpoint, client.clone(), server::key())
        .await
        .unwrap();
    let primary = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
    lookup::seed(&primary, &journal, ENTRIES).await;
    let head = journal.head(Scope::Deployment).await.unwrap();
    assert_eq!(head.position, ENTRIES);
    // A restarted process knows nothing of what the last one read.
    let restarted = ObjectJournalStore::new(&endpoint, client, server::key())
        .await
        .unwrap();
    state.requests.store(0, SeqCst);
    let health = rtk_store::inspect_journal(&restarted, Scope::Deployment, ENTRIES, None).await;
    assert!(health.complete(), "{:?}", health.failures());
    assert_eq!(health.head(), Some(head));
    let requests = state.requests.load(SeqCst) as u64;
    assert!(requests <= 2 * ENTRIES + 32, "{requests} requests");
    for (bytes, count) in [(1, 1), (24, 3), (512, 64)] {
        let page = restarted
            .read_page(Scope::Deployment, 5, 64, bytes)
            .await
            .unwrap();
        assert_eq!(page.len(), count);
        assert_eq!(page[0].position(), 5);
        assert_eq!(page[count - 1].position(), 4 + count as u64);
    }
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn local_head_put_without_an_etag_is_acknowledged_and_read_back() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new(&endpoint, client, server::key())
        .await
        .unwrap();
    state
        .omit_head_put_tag
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(Scope::Deployment, lease.generation, lease.holder)
        .await
        .unwrap();
    let result = journal
        .append_cas(
            Scope::Deployment,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([7; 32]),
            vec![7],
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        AppendOutcome::Committed(journal.head(Scope::Deployment).await.unwrap())
    );
    let prior = journal.head(Scope::Deployment).await.unwrap();
    let second = journal
        .append_cas(
            Scope::Deployment,
            2,
            lease,
            prior.hash,
            DedupKey([8; 32]),
            vec![8],
        )
        .await
        .unwrap();
    let head = journal.head(Scope::Deployment).await.unwrap();
    assert_eq!(head.position, 2);
    assert_eq!(second, AppendOutcome::Committed(head));
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn object_cas_orphans_dedup_fences_and_zero_cursor() {
    let _serial = SERIAL.lock().await;
    let (endpoint, _state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new(&endpoint, client.clone(), server::key())
        .await
        .unwrap();
    let scope = Scope::Space(SpaceId::from_bytes([9; 16]));
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    rtk_env::failpoints::set("object.after_entry_put", rtk_env::failpoints::Action::Error);
    let orphan = journal
        .append_cas(
            scope,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([1; 32]),
            b"deposed event".to_vec(),
        )
        .await;
    rtk_env::failpoints::remove("object.after_entry_put");
    assert!(orphan.is_err());
    assert_eq!(journal.head(scope).await.unwrap().position, 0);
    assert!(
        journal
            .find_dedup(scope, DedupKey([1; 32]))
            .await
            .unwrap()
            .is_none()
    );
    let next = rtk_store::SequencerLease::new(Generation(2), BrokerId::from_bytes([2; 32]));
    journal
        .advance_generation(scope, next.generation, next.holder)
        .await
        .unwrap();
    let append = journal
        .append_cas(
            scope,
            1,
            next,
            EntryHash::GENESIS,
            DedupKey([2; 32]),
            b"successor".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(append, AppendOutcome::Committed(_)));
    let head = journal.head(scope).await.unwrap();
    let retry = journal
        .append_cas(
            scope,
            2,
            next,
            head.hash,
            DedupKey([2; 32]),
            b"retry".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(retry, AppendOutcome::Deduplicated(_)));
    assert_eq!(journal.head(scope).await.unwrap().position, 1);
    let entries = journal.read_from(scope, 0, 10).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body(), b"successor");
    assert_eq!(entries[0].hash(), head.hash);
    assert!(journal.read_from(scope, 0, 0).await.unwrap().is_empty());
    assert!(matches!(
        journal
            .append_cas(scope, 2, lease, head.hash, DedupKey([2; 32]), vec![])
            .await,
        Err(StoreError::Fenced)
    ));
    assert_eq!(journal.scopes().await.unwrap(), vec![scope]);
    assert_eq!(journal.qualification(), rtk_store::Qualification::LocalOnly);
    assert!(
        ObjectJournalStore::new("http://localhost", client.clone(), server::key())
            .await
            .is_err()
    );
    let repaired = journal
        .append_cas(
            scope,
            2,
            next,
            head.hash,
            DedupKey([1; 32]),
            b"retried uncommitted event".to_vec(),
        )
        .await
        .unwrap();
    assert!(
        matches!(repaired, AppendOutcome::Committed(_)),
        "orphan index must not count as committed dedup evidence"
    );
    assert_eq!(
        journal
            .find_dedup(scope, DedupKey([1; 32]))
            .await
            .unwrap()
            .unwrap()
            .position(),
        2
    );
    cas::conformance(journal).await;
    let authority = ObjectJournalStore::new(
        &format!("{endpoint}/authority"),
        client.clone(),
        server::key(),
    )
    .await
    .unwrap();
    let evidence = ObjectJournalStore::new(&format!("{endpoint}/evidence"), client, server::key())
        .await
        .unwrap();
    journals::protocol(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &authority,
        &evidence,
    )
    .await;
    task.abort();
    let _ = task.await;
    let (endpoint, state, task, client) = fake_s3().await;
    state
        .ignore_cas
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(ObjectJournalStore::new(&endpoint, client, server::key()).await,Err(StoreError::Invalid(reason)) if reason.contains("conditional head writes"))
    );
    task.abort();
    let _ = task.await;
    let (endpoint, state, task, client) = fake_s3().await;
    state
        .ignore_absence
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(ObjectJournalStore::new(&endpoint, client, server::key()).await,Err(StoreError::Invalid(reason)) if reason.contains("put-if-absent"))
    );
    task.abort();
    let _ = task.await;
}

#[path = "common/cas.rs"]
mod cas;

#[path = "common/journals.rs"]
mod journals;

#[tokio::test]
async fn qualified_object_store_checks_every_c3_condition_and_retains_writes() {
    let _serial = SERIAL.lock().await;
    use rtk_store::{IndependentKind, Qualification};
    let (endpoint, state, task, client) = fake_s3().await;
    for condition in 0..7 {
        let mut evidence = server::deployment();
        match condition {
            0 => evidence.journal.storage = evidence.primary.storage.clone(),
            1 => evidence.journal.credentials = evidence.primary.credentials.clone(),
            2 => {
                evidence.journal.backup_repositories = evidence.primary.backup_repositories.clone()
            }
            3 => evidence.synchronous_ack_domains = ["region-a".into()].into(),
            4 => evidence.compliance_retention_days = 36,
            5 => evidence.backup_retention_days = u64::MAX,
            _ => evidence.journal.credentials.clear(),
        }
        assert!(
            ObjectJournalStore::new_independent(
                &endpoint,
                client.clone(),
                server::key(),
                evidence,
                std::sync::Arc::new(rtk_env::SystemClock)
            )
            .await
            .is_err(),
            "C3 condition {condition}"
        );
    }
    state
        .ignore_retention
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        ObjectJournalStore::new_independent(
            &endpoint,
            client.clone(),
            server::key(),
            server::deployment(),
            std::sync::Arc::new(rtk_env::SystemClock)
        )
        .await
        .is_err()
    );
    state
        .ignore_retention
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let journal = ObjectJournalStore::new_independent(
        &endpoint,
        client.clone(),
        server::key(),
        server::deployment(),
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    assert_eq!(
        journal.qualification(),
        Qualification::Independent {
            kind: IndependentKind::ObjectStore
        }
    );
    cas::conformance(journal.clone()).await;
    let primary = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
    let restored = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
    qualified::restore(&primary, &restored, &journal).await;
    let reopened = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    assert_eq!(
        journal.head(Scope::Deployment).await.unwrap(),
        reopened.head(Scope::Deployment).await.unwrap()
    );
    task.abort();
    let _ = task.await;
}
#[path = "common/qualified_journal.rs"]
mod qualified;

/// §19. A read after losing the return's acknowledgment must repair its lock
/// and successor marker before another process relies on it.
#[tokio::test]
async fn an_interrupted_recovery_record_cannot_disappear_or_revert() {
    use std::sync::atomic::Ordering::SeqCst;
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let open = || {
        ObjectJournalStore::new_independent(
            &endpoint,
            client.clone(),
            server::key(),
            server::deployment(),
            std::sync::Arc::new(rtk_env::SystemClock),
        )
    };
    let journal = open().await.unwrap();
    let mut record = rtk_store::Recovery {
        id: rtk_store::RecoveryId([7; 16]),
        target: rtk_store::RecoveryTarget {
            log: [5; 32],
            authority: vec![rtk_proto::JournalHead::genesis(Scope::Deployment)],
            evidence: Vec::new(),
        },
        whole: false,
    };
    state.ignore_retention.store(true, SeqCst);
    assert!(journal.save_recovery(&record).await.is_err());
    assert!(journal.recovery().await.is_err());
    state.ignore_retention.store(false, SeqCst);
    let reopened = open().await.unwrap();
    assert_eq!(reopened.recovery().await.unwrap().as_ref(), Some(&record));
    let path = "/recovery/head";
    let copying = state.objects.lock().unwrap().get(path).unwrap().clone();
    state.lose_head_ack.store(true, SeqCst);
    record.whole = true;
    assert!(matches!(
        reopened.save_recovery(&record).await,
        Err(StoreError::CommitUnknown)
    ));
    let whole = open().await.unwrap();
    assert_eq!(whole.recovery().await.unwrap(), Some(record));
    state.objects.lock().unwrap().insert(path.into(), copying);
    assert!(matches!(
        journal.recovery().await,
        Err(StoreError::Forged(_))
    ));
    state.objects.lock().unwrap().remove(path);
    assert!(matches!(
        journal.recovery().await,
        Err(StoreError::Forged(_))
    ));
    task.abort();
    let _ = task.await;
}

/// A lost answer does not leave the caller guessing: the store is asked, and a write that has not
/// landed by then can never land.
#[tokio::test]
async fn a_lost_head_answer_is_resolved_and_a_late_write_cannot_commit() {
    use std::sync::atomic::Ordering::SeqCst;
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new(&endpoint, client, server::key())
        .await
        .unwrap();
    let scope = Scope::Deployment;
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    // The write landed and only its answer was lost.
    state.lose_head_ack.store(true, SeqCst);
    let append = |position, prev, key: u8| {
        journal.append_cas(scope, position, lease, prev, DedupKey([key; 32]), vec![key])
    };
    let AppendOutcome::Committed(head) = append(1, EntryHash::GENESIS, 1).await.unwrap() else {
        panic!("a landed write is committed");
    };
    assert_eq!(journal.head(scope).await.unwrap(), head);
    assert!(matches!(
        append(1, EntryHash::GENESIS, 1).await.unwrap(),
        AppendOutcome::Deduplicated(_)
    ));
    // The write is still on its way when its connection is lost.
    state.delay_head_write.store(true, SeqCst);
    assert!(matches!(
        append(2, head.hash, 2).await,
        Err(StoreError::Unavailable)
    ));
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(
        journal.head(scope).await.unwrap(),
        head,
        "what was reported as not committed stays so"
    );
    let AppendOutcome::Committed(head) = append(2, head.hash, 2).await.unwrap() else {
        panic!("the retry commits");
    };
    assert_eq!(head.position, 2);
    task.abort();
    let _ = task.await;
}

/// Whoever holds the bucket's write credential can put an older head or an older list of scopes
/// back in its place, code and all, or hide the present one. A process that starts afterwards
/// refuses both, and so does the one that runs.
#[tokio::test]
async fn an_older_version_put_back_in_its_place_is_refused() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let open = || ObjectJournalStore::new(&endpoint, client.clone(), server::key());
    let journal = open().await.unwrap();
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    let first = Scope::Space(SpaceId::from_bytes([1; 16]));
    let second = Scope::Space(SpaceId::from_bytes([2; 16]));
    let append = async |scope: Scope, head: rtk_proto::JournalHead| {
        let key = head.position as u8 + 1;
        let appended = journal
            .append_cas(
                scope,
                head.position + 1,
                lease,
                head.hash,
                DedupKey([key; 32]),
                vec![key],
            )
            .await
            .unwrap();
        let AppendOutcome::Committed(head) = appended else {
            panic!("a new entry commits");
        };
        head
    };
    journal
        .advance_generation(first, lease.generation, lease.holder)
        .await
        .unwrap();
    let head = append(first, rtk_proto::JournalHead::genesis(first)).await;
    let earlier = state.objects.lock().unwrap().clone();
    let idle = open().await.unwrap();
    assert_eq!(idle.head(first).await.unwrap(), head);
    assert_eq!(idle.scopes().await.unwrap(), vec![first]);
    // The removal that somebody would rather conceal, and a scope of its own.
    let head = append(first, head).await;
    journal
        .advance_generation(second, lease.generation, lease.holder)
        .await
        .unwrap();
    let whole = state.objects.lock().unwrap().clone();
    let name = |suffix: &str| {
        let mut names = earlier.keys().filter(|name| name.ends_with(suffix));
        names.next().unwrap().clone()
    };
    let (head_name, scopes_name) = (name("/head"), name("/scopes"));

    let sound = open().await.unwrap();
    assert_eq!(sound.head(first).await.unwrap(), head);
    assert_eq!(sound.scopes().await.unwrap(), vec![first, second]);

    let put_back = |name: &String| {
        let mut objects = whole.clone();
        objects.insert(name.clone(), earlier[name].clone());
        *state.objects.lock().unwrap() = objects;
    };
    put_back(&head_name);
    // `idle` last looked when the older version was the present one.
    for store in [&open().await.unwrap(), &sound, &idle] {
        let refused = store.head(first).await;
        assert!(matches!(refused, Err(StoreError::Forged(name)) if name.ends_with("/head")));
    }
    put_back(&scopes_name);
    for store in [&open().await.unwrap(), &sound, &idle] {
        let refused = store.scopes().await;
        assert!(matches!(refused, Err(StoreError::Forged(name)) if name == "scopes"));
    }
    // Nor does it help to hide the head, or the number that gives the older one away.
    let numbers = head_name.replace("/head", "/revision/");
    let successor = whole
        .keys()
        .find(|name| name.starts_with(&numbers) && !earlier.contains_key(*name))
        .unwrap();
    for (older, hidden) in [(None, &head_name), (Some(&head_name), successor)] {
        *state.objects.lock().unwrap() = whole.clone();
        if let Some(name) = older {
            put_back(name);
        }
        state.hidden.lock().unwrap().insert(hidden.clone());
        let refused = open().await.unwrap().head(first).await;
        assert!(matches!(refused, Err(StoreError::Forged(_))));
        state.hidden.lock().unwrap().clear();
    }
    task.abort();
    let _ = task.await;
}

async fn first_entry(
    journal: &impl JournalStore,
    scope: Scope,
    lease: rtk_store::SequencerLease,
) -> AppendOutcome {
    let key = DedupKey([1; 32]);
    journal
        .append_cas(scope, 1, lease, EntryHash::GENESIS, key, vec![1])
        .await
        .unwrap()
}

/// A writer can die after its head is in the store and before the head's number is. Whoever
/// answers a repeat of that event from the head makes it an acknowledged one, so from then on an
/// older head is refused.
#[tokio::test]
async fn a_head_whose_writer_died_is_numbered_before_it_is_acknowledged() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let open = || ObjectJournalStore::new(&endpoint, client.clone(), server::key());
    let scope = Scope::Deployment;
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    let writer = open().await.unwrap();
    writer
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let earlier = state.objects.lock().unwrap().clone();
    assert!(matches!(
        first_entry(&writer, scope, lease).await,
        AppendOutcome::Committed(_)
    ));
    {
        let mut objects = state.objects.lock().unwrap();
        let number = objects
            .keys()
            .find(|name| name.contains("/revision/") && !earlier.contains_key(*name))
            .unwrap()
            .clone();
        objects.remove(&number);
    }

    let next = open().await.unwrap();
    assert!(matches!(
        first_entry(&next, scope, lease).await,
        AppendOutcome::Deduplicated(_)
    ));
    {
        let mut objects = state.objects.lock().unwrap();
        let head = objects
            .keys()
            .find(|name| name.ends_with("/head"))
            .unwrap()
            .clone();
        objects.insert(head.clone(), earlier[&head].clone());
    }
    let refused = open().await.unwrap().head(scope).await;
    assert!(matches!(refused, Err(StoreError::Forged(_))));
    task.abort();
    let _ = task.await;
}

/// A caller that gives up while the head is on its way to the store leaves a write that may still
/// land. The next read of the head settles it, so what was read stays true.
#[tokio::test]
async fn an_abandoned_head_write_cannot_land_after_the_head_was_read() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let _serial = SERIAL.lock().await;
    let (endpoint, _state, task, client) = fake_s3().await;
    let scope = Scope::Deployment;
    let armed = std::sync::Arc::new(AtomicBool::new(false));
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let (landed, late) = tokio::sync::oneshot::channel();
    let landed = std::sync::Arc::new(std::sync::Mutex::new(Some(landed)));
    let journal = {
        let (armed, release) = (armed.clone(), release.clone());
        let transport = move |request: http::Request<Vec<u8>>| {
            let held = request.method() == http::Method::PUT
                && request.uri().path().ends_with("/head")
                && armed.swap(false, SeqCst);
            let (client, release, landed) = (client.clone(), release.clone(), landed.clone());
            Box::pin(async move {
                if held {
                    // The network has the request, whatever becomes of its sender.
                    tokio::spawn(async move {
                        release.notified().await;
                        let status = client(request).await.unwrap().status();
                        let landed = landed.lock().unwrap().take().unwrap();
                        landed.send(status).unwrap();
                    });
                    return std::future::pending().await;
                }
                client(request).await
            })
                as std::pin::Pin<
                    Box<
                        dyn Future<Output = rtk_store::StoreResult<http::Response<Vec<u8>>>> + Send,
                    >,
                >
        };
        ObjectJournalStore::new(&endpoint, transport, server::key())
            .await
            .unwrap()
    };
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    armed.store(true, SeqCst);
    let append = journal.append_cas(
        scope,
        1,
        lease,
        EntryHash::GENESIS,
        DedupKey([1; 32]),
        vec![1],
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), append)
            .await
            .is_err()
    );
    assert!(!armed.load(SeqCst), "the head was on its way");
    assert_eq!(journal.head(scope).await.unwrap().position, 0);
    release.notify_one();
    assert_eq!(late.await.unwrap(), http::StatusCode::PRECONDITION_FAILED);
    assert_eq!(journal.head(scope).await.unwrap().position, 0);
    task.abort();
    let _ = task.await;
}

/// An append whose answer is lost may be followed by another holder's before the store is asked:
/// the entry is in the chain, so its writer hears that it is committed.
#[tokio::test]
async fn a_commit_that_a_successor_built_on_is_still_a_commit() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let _serial = SERIAL.lock().await;
    let (endpoint, _state, task, client) = fake_s3().await;
    let scope = Scope::Deployment;
    let successor = ObjectJournalStore::new(&endpoint, client.clone(), server::key())
        .await
        .unwrap();
    let armed = std::sync::Arc::new(AtomicBool::new(false));
    let journal = {
        let armed = armed.clone();
        let transport = move |request: http::Request<Vec<u8>>| {
            let lost = request.method() == http::Method::PUT
                && request.uri().path().ends_with("/head")
                && armed.swap(false, SeqCst);
            let (client, successor) = (client.clone(), successor.clone());
            Box::pin(async move {
                let response = client(request).await?;
                if !lost {
                    return Ok(response);
                }
                let head = successor.head(scope).await?;
                let next =
                    rtk_store::SequencerLease::new(Generation(2), BrokerId::from_bytes([2; 32]));
                successor
                    .advance_generation(scope, next.generation, next.holder)
                    .await?;
                successor
                    .append_cas(scope, 2, next, head.hash, DedupKey([2; 32]), vec![2])
                    .await?;
                Err(StoreError::CommitUnknown)
            })
                as std::pin::Pin<
                    Box<
                        dyn Future<Output = rtk_store::StoreResult<http::Response<Vec<u8>>>> + Send,
                    >,
                >
        };
        ObjectJournalStore::new(&endpoint, transport, server::key())
            .await
            .unwrap()
    };
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    armed.store(true, SeqCst);
    let AppendOutcome::Committed(head) = journal
        .append_cas(
            scope,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([1; 32]),
            vec![1],
        )
        .await
        .unwrap()
    else {
        panic!("the entry landed");
    };
    let entries = journal.read_from(scope, 1, 8).await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].hash(), head.hash);
    task.abort();
    let _ = task.await;
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(16))]
    #[test]
    fn malformed_retention_headers_never_qualify(value in "[a-z]{0,40}") {
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _serial=SERIAL.lock().await;
            let (endpoint,state,task,client)=fake_s3().await;
            *state.retention_override.lock().unwrap()=Some(value);
            let result=ObjectJournalStore::new_independent(&endpoint, client, server::key(),server::deployment(), std::sync::Arc::new(rtk_env::SystemClock)).await;
            task.abort();let _=task.await;
            proptest::prop_assert!(result.is_err());
            Ok(())
        })?;
    }
}

#[tokio::test]
async fn qualified_object_retention_uses_the_injected_clock() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
        1_700_000_000_000,
    )));
    let journal = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        clock.clone(),
    )
    .await
    .unwrap();
    let first = state.retention_dates();
    assert!(first.iter().any(|date| date == "2023-12-21T22:13:21Z"));
    clock.advance(DurationMs::from_millis(86_400_000));
    journal
        .advance_generation(
            Scope::Deployment,
            Generation(1),
            BrokerId::from_bytes([4; 32]),
        )
        .await
        .unwrap();
    let later = state.retention_dates();
    assert!(later.iter().any(|date| date == "2023-12-22T22:13:21Z"));
    assert!(
        later.iter().any(|date| !first.contains(date)),
        "retention header did not follow the injected clock"
    );
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn qualified_head_survives_server_clock_skew_and_delayed_puts() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
        1_700_000_000_000,
    )));
    state
        .server_time
        .store(1_700_000_031, std::sync::atomic::Ordering::SeqCst);
    state
        .head_write_delay_seconds
        .store(5, std::sync::atomic::Ordering::SeqCst);
    let journal = ObjectJournalStore::new_independent(
        &endpoint,
        client.clone(),
        server::key(),
        server::deployment(),
        clock.clone(),
    )
    .await
    .unwrap();
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([8; 32]));
    journal
        .advance_generation(Scope::Deployment, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .append_cas(
            Scope::Deployment,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([8; 32]),
            vec![8],
        )
        .await
        .unwrap();
    let first = journal.head(Scope::Deployment).await.unwrap();
    assert_eq!(first.position, 1);
    for (path, modified) in state.last_modified.lock().unwrap().iter() {
        if path.ends_with("/head") {
            assert_eq!(
                time::OffsetDateTime::parse(
                    modified,
                    &time::format_description::well_known::Rfc2822
                )
                .unwrap()
                .unix_timestamp(),
                1_700_000_036
            );
        }
    }
    // A different client opens the same journal later, without the writer's clock state.
    clock.advance(DurationMs::from_millis(86_400_000));
    let reopened = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        clock,
    )
    .await
    .unwrap();
    assert_eq!(reopened.head(Scope::Deployment).await.unwrap(), first);
    assert!(matches!(
        reopened
            .append_cas(
                Scope::Deployment,
                1,
                lease,
                EntryHash::GENESIS,
                DedupKey([8; 32]),
                vec![8]
            )
            .await
            .unwrap(),
        AppendOutcome::Deduplicated(_)
    ));
    reopened
        .append_cas(
            Scope::Deployment,
            2,
            lease,
            first.hash,
            DedupKey([9; 32]),
            vec![9],
        )
        .await
        .unwrap();
    assert_eq!(reopened.head(Scope::Deployment).await.unwrap().position, 2);
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn failed_head_lock_can_be_repaired_by_a_verified_conditional_write() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([10; 32]));
    journal
        .advance_generation(Scope::Deployment, lease.generation, lease.holder)
        .await
        .unwrap();
    let next = rtk_store::SequencerLease::new(Generation(2), BrokerId::from_bytes([11; 32]));
    state
        .ignore_retention
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        journal
            .advance_generation(Scope::Deployment, next.generation, next.holder)
            .await,
        Err(StoreError::CommitUnknown)
    ));
    assert!(
        journal.head(Scope::Deployment).await.is_err(),
        "an unverified repair must never make the head usable"
    );
    state
        .ignore_retention
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let head = journal.head(Scope::Deployment).await.unwrap();
    assert_eq!(head.generation, next.generation);
    assert_eq!(head.position, 0);
    assert!(matches!(
        journal
            .append_cas(
                Scope::Deployment,
                1,
                next,
                head.hash,
                DedupKey([10; 32]),
                vec![10]
            )
            .await
            .unwrap(),
        AppendOutcome::Committed(_)
    ));
    assert_eq!(journal.head(Scope::Deployment).await.unwrap().position, 1);
    // An uncertain head write during succession must not strand a committed key.
    state
        .ignore_retention
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let successor = rtk_store::SequencerLease::new(Generation(3), BrokerId::from_bytes([12; 32]));
    assert!(matches!(
        journal
            .advance_generation(Scope::Deployment, successor.generation, successor.holder)
            .await,
        Err(StoreError::CommitUnknown)
    ));
    state
        .ignore_retention
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let recovered = journal
        .find_dedup(Scope::Deployment, DedupKey([10; 32]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.position(), 1);
    assert_eq!(
        journal.head(Scope::Deployment).await.unwrap().generation,
        successor.generation
    );
    assert!(matches!(
        journal
            .append_cas(
                Scope::Deployment,
                2,
                successor,
                recovered.hash(),
                DedupKey([10; 32]),
                vec![10]
            )
            .await
            .unwrap(),
        AppendOutcome::Deduplicated(_)
    ));
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn qualified_object_write_rejects_a_same_etag_successor_version() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    state
        .same_etag_head_successor
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([6; 32]));
    let result = journal
        .advance_generation(Scope::Deployment, lease.generation, lease.holder)
        .await;
    assert!(
        state
            .same_etag_head_successor_seen
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    let error = result.unwrap_err();
    assert_eq!(error.outcome().to_string(), "outcome-unknown");
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn qualified_retries_check_the_head_lock_at_its_original_write_time() {
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
        1_700_000_000_000,
    )));
    let journal = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        clock.clone(),
    )
    .await
    .unwrap();
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([7; 32]));
    let scope = Scope::Deployment;
    let key = DedupKey([7; 32]);
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .append_cas(scope, 1, lease, EntryHash::GENESIS, key, vec![7])
        .await
        .unwrap();
    *state.retention_override.lock().unwrap() = Some("invalid-retention".into());
    let lookup = journal.find_dedup(scope, key).await;
    *state.retention_override.lock().unwrap() = None;
    assert!(
        matches!(lookup, Err(StoreError::CommitUnknown)),
        "dedup lookup bypassed head retention verification"
    );
    clock.advance(DurationMs::from_millis(86_400_000));
    assert!(matches!(
        journal
            .append_cas(scope, 1, lease, EntryHash::GENESIS, key, vec![7])
            .await
            .unwrap(),
        AppendOutcome::Deduplicated(_)
    ));
    task.abort();
    let _ = task.await;
}

/// §19. A conditional head PUT in flight must leave the writer available to
/// another space. If a successor wins the journal fence, nothing is applied.
#[tokio::test]
async fn sqlite_sends_during_a_conditional_head_put_and_honors_a_lost_cas() {
    use rtk_store::{
        JournalApplier, JournalKind, PrimaryStore, SequencedTxn, SequencerLease,
        SqlitePrimaryStore, SqliteShardRouter, commit_journal_first,
    };
    use rtk_types::Seq;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    };

    let _serial = SERIAL.lock().await;
    let (endpoint, _state, task, client) = fake_s3().await;
    let armed = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let transport = {
        let (armed, entered, release) = (armed.clone(), entered.clone(), release.clone());
        move |request: http::Request<Vec<u8>>| {
            let hold = request.method() == http::Method::PUT
                && request.uri().path().ends_with("/head")
                && armed.swap(false, SeqCst);
            let (client, entered, release) = (client.clone(), entered.clone(), release.clone());
            async move {
                if hold {
                    assert!(request.headers().contains_key("if-match"));
                    entered.notify_one();
                    release.notified().await;
                }
                client(request).await
            }
        }
    };
    let journal = ObjectJournalStore::new(&endpoint, transport, server::key())
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let shard = SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
    let primary = SqliteShardRouter::new(vec![shard]).unwrap();
    let busy = SpaceId::from_bytes([1; 16]);
    let quiet = SpaceId::from_bytes([2; 16]);
    let scope = Scope::Space(busy);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    for space in [busy, quiet] {
        primary
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    armed.store(true, SeqCst);
    let kind = JournalKind::Authority;
    let journal = journal.with_index(kind, primary.object_journal_index());
    let result = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let append = commit_journal_first(
            &primary,
            &journal,
            kind,
            lease,
            (scope, DedupKey([3; 32]), vec![3]),
            |_| Box::pin(async { Ok(()) }),
            &|_, _| Box::pin(async { panic!("a fenced event cannot apply") }),
        );
        let send = async {
            entered.notified().await;
            // Independently visible while the writer still holds the reservation.
            assert_eq!(
                journal.pending_applications(None, 1).await.unwrap(),
                vec![(scope, Some(1))]
            );
            let mut tx = primary.sequenced(quiet, lease).await.unwrap();
            tx.append_ciphertext(DedupKey([4; 32]), vec![4])
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let log = primary.read_space_from(quiet, Seq(1), 2).await.unwrap();
            assert_eq!(log.len(), 1);
            assert_eq!(log[0].ciphertext, [4]);
            journal
                .advance_generation(scope, Generation(2), BrokerId::from_bytes([2; 32]))
                .await
                .unwrap();
            release.notify_one();
        };
        tokio::join!(append, send).0
    })
    .await;
    task.abort();
    let _ = task.await;
    assert!(matches!(result.unwrap(), Err(StoreError::Fenced)));
    assert_eq!(primary.applied_head(kind, scope).await.unwrap().position, 0);
}

/// Two installations read the starting ETag before either tests a stale write.
#[tokio::test]
async fn concurrent_store_probes_both_qualify() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let _serial = SERIAL.lock().await;
    let (endpoint, _, task, client) = fake_s3().await;
    ObjectJournalStore::new(&endpoint, client.clone(), server::key())
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let open = || {
        let client = client.clone();
        let first = AtomicBool::new(true);
        let barrier = barrier.clone();
        let transport = move |request: http::Request<Vec<u8>>| {
            let wait = request.method() == http::Method::GET && first.swap(false, Ordering::SeqCst);
            let response = client(request);
            let barrier = barrier.clone();
            async move {
                let result = response.await?;
                if wait {
                    barrier.wait().await;
                }
                Ok(result)
            }
        };
        ObjectJournalStore::new_independent(
            &endpoint,
            transport,
            server::key(),
            server::deployment(),
            Arc::new(rtk_env::SystemClock),
        )
    };
    let (a, b) = tokio::join!(open(), open());
    a.unwrap();
    b.unwrap();
    task.abort();
    let _ = task.await;
}

/// The second broker advances the registry after the first conditional PUT
/// landed but before its writer can read back the retention headers.
#[tokio::test]
async fn concurrent_store_registrations_preserve_both_scopes() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let _serial = SERIAL.lock().await;
    let (endpoint, _, task, client) = fake_s3().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let transport = {
        let (client, entered, release) = (client.clone(), entered.clone(), release.clone());
        let first = AtomicBool::new(true);
        move |request: http::Request<Vec<u8>>| {
            let hold = request.method() == http::Method::PUT
                && request.uri().path().ends_with("/scopes")
                && first.swap(false, Ordering::SeqCst);
            let response = client(request);
            let (entered, release) = (entered.clone(), release.clone());
            async move {
                let result = response.await?;
                if hold {
                    entered.notify_one();
                    release.notified().await;
                }
                Ok(result)
            }
        }
    };
    let a = ObjectJournalStore::new_independent(
        &endpoint,
        transport,
        server::key(),
        server::deployment(),
        Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    let b = ObjectJournalStore::new_independent(
        &endpoint,
        client.clone(),
        server::key(),
        server::deployment(),
        Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    let space = |n| Scope::Space(SpaceId::from_bytes([n; 16]));
    let holder = BrokerId::from_bytes([9; 32]);
    let second = async {
        entered.notified().await;
        b.advance_generation(space(2), Generation(1), holder)
            .await
            .unwrap();
        release.notify_one();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(
            a.advance_generation(space(1), Generation(1), holder),
            second
        )
    })
    .await
    .unwrap();
    result.unwrap();
    let reopened = ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    assert_eq!(reopened.scopes().await.unwrap(), vec![space(1), space(2)]);
    for scope in [space(1), space(2)] {
        assert_eq!(
            reopened.head(scope).await.unwrap().generation,
            Generation(1)
        );
    }
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn only_changed_objects_need_replay_and_an_old_ack_cannot_hide_a_new_append() {
    use std::sync::atomic::Ordering::SeqCst;
    let _serial = SERIAL.lock().await;
    let (endpoint, state, task, client) = fake_s3().await;
    let dir = tempfile::tempdir().unwrap();
    let index = || {
        std::sync::Arc::new(
            rtk_store::SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap(),
        )
    };
    let kind = rtk_store::JournalKind::Authority;
    let writer = ObjectJournalStore::new(&endpoint, client.clone(), server::key())
        .await
        .unwrap()
        .with_index(kind, index());
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    let scope = Scope::Deployment;
    for id in 0..32 {
        writer
            .advance_generation(
                Scope::Space(SpaceId::from_bytes([id; 16])),
                lease.generation,
                lease.holder,
            )
            .await
            .unwrap();
    }
    writer
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let first = writer
        .append_cas(
            scope,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([1; 32]),
            vec![1],
        )
        .await
        .unwrap();
    let AppendOutcome::Committed(first) = first else {
        panic!("new entry")
    };
    let reader = ObjectJournalStore::new(&endpoint, client, server::key())
        .await
        .unwrap()
        .with_index(kind, index());
    assert_eq!(
        reader.pending_applications(None, 128).await.unwrap(),
        vec![(scope, Some(1))]
    );
    writer
        .append_cas(scope, 2, lease, first.hash, DedupKey([2; 32]), vec![2])
        .await
        .unwrap();
    reader
        .acknowledge_applications(&[(scope, 1)])
        .await
        .unwrap();
    assert_eq!(
        reader.pending_applications(None, 128).await.unwrap(),
        vec![(scope, Some(2))]
    );
    reader
        .acknowledge_applications(&[(scope, 2)])
        .await
        .unwrap();
    state.requests.store(0, SeqCst);
    assert!(
        reader
            .pending_applications(None, 128)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(state.requests.load(SeqCst), 0);
    task.abort();
    let _ = task.await;
}
