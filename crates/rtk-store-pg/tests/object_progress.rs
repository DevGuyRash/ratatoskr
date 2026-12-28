//! §19: object-journal replay and independent writers at ordinary object-store latencies.
mod support;

use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, Scope};
use rtk_store::{
    AppendOutcome, ApplyFuture, JournalApplier, JournalKind, JournalStore, ObjectJournalStore,
    ObjectKey, SequencerLease, StoreError, StoreResult,
};
use rtk_types::{Generation, SpaceId};
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Answer = Pin<Box<dyn Future<Output = StoreResult<http::Response<Vec<u8>>>> + Send>>;

#[derive(Clone, Default)]
struct Bucket {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    delay: Arc<AtomicU64>,
    requests: Arc<AtomicU64>,
}

fn tag(body: &[u8]) -> String {
    rtk_crypto::sha256(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Bucket {
    fn answer(&self, request: &http::Request<Vec<u8>>) -> http::Response<Vec<u8>> {
        let mut objects = self.objects.lock().unwrap();
        let path = request.uri().path().to_owned();
        let held = objects.get(&path).cloned();
        let reply = |status: u16, body: Vec<u8>, etag: Option<String>| {
            let mut response = http::Response::builder().status(status);
            if let Some(etag) = etag {
                response = response.header("etag", etag);
            }
            response.body(body).unwrap()
        };
        if request.method() == http::Method::GET {
            return match held {
                Some(body) => {
                    let etag = tag(&body);
                    reply(200, body, Some(etag))
                }
                None => reply(404, Vec::new(), None),
            };
        }
        let header = |name: &str| {
            request
                .headers()
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let refused = (header("if-none-match").is_some() && held.is_some())
            || header("if-match").is_some_and(|wanted| held.as_deref().map(tag) != Some(wanted));
        if refused {
            return reply(412, Vec::new(), None);
        }
        let etag = tag(request.body());
        objects.insert(path, request.body().clone());
        reply(200, Vec::new(), Some(etag))
    }

    fn transport(&self) -> impl Fn(http::Request<Vec<u8>>) -> Answer + Clone + Send + Sync + use<> {
        let bucket = self.clone();
        move |request| {
            let bucket = bucket.clone();
            Box::pin(async move {
                let half = Duration::from_micros(bucket.delay.load(SeqCst) * 500);
                bucket.requests.fetch_add(1, SeqCst);
                if !half.is_zero() {
                    tokio::time::sleep(half).await;
                }
                let answer = bucket.answer(&request);
                if !half.is_zero() {
                    tokio::time::sleep(half).await;
                }
                Ok(answer)
            })
        }
    }
}

fn key() -> ObjectKey {
    ObjectKey::new(zeroize::Zeroizing::new([7; 32]))
}

fn space(id: u8) -> Scope {
    Scope::Space(SpaceId::from_bytes([id; 16]))
}

fn lease() -> SequencerLease {
    SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]))
}

fn dedup(scope: u8, position: u64) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[&[scope][..], &position.to_be_bytes()[..]].concat(),
    ))
}

fn inert<'a, T: Send>(_: &'a mut T, _: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async { Ok(()) })
}

/// Independent scopes, each with one writer, at 20 ms for each request.
async fn crowd(writers: u8, each: u64) -> (usize, Duration) {
    let bucket = Bucket::default();
    let journal = ObjectJournalStore::new("https://bucket.test/j", bucket.transport(), key())
        .await
        .unwrap();
    for id in 0..writers {
        journal
            .advance_generation(space(id), lease().generation, lease().holder)
            .await
            .unwrap();
    }
    bucket.delay.store(20, SeqCst);
    bucket.requests.store(0, SeqCst);
    let start = Instant::now();
    let mut tasks = Vec::new();
    for id in 0..writers {
        let journal = journal.clone();
        tasks.push(tokio::spawn(async move {
            let mut previous = EntryHash::GENESIS;
            let mut slowest = Duration::ZERO;
            for position in 1..=each {
                let began = Instant::now();
                let outcome = journal
                    .append_cas(
                        space(id),
                        position,
                        lease(),
                        previous,
                        dedup(id, position),
                        vec![id],
                    )
                    .await;
                slowest = slowest.max(began.elapsed());
                match outcome {
                    Ok(AppendOutcome::Committed(head)) => previous = head.hash,
                    Ok(_) => panic!("a new entry"),
                    Err(error) => return Err((position, slowest, error)),
                }
            }
            Ok::<_, (u64, Duration, StoreError)>(slowest)
        }));
    }
    let mut failed = 0;
    let mut slowest = Duration::ZERO;
    for task in tasks {
        match task.await.unwrap() {
            Ok(took) => slowest = slowest.max(took),
            Err((position, took, error)) => {
                failed += 1;
                slowest = slowest.max(took);
                println!("PROBE writers={writers} a writer failed at {position}: {error}");
            }
        }
    }
    println!(
        "PROBE writers={writers} each={each} failed={failed} slowest={slowest:?} total={:?} requests={}",
        start.elapsed(),
        bucket.requests.load(SeqCst)
    );
    (failed, slowest)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writers_of_different_scopes_do_not_refuse_each_other() {
    let mut results = Vec::new();
    for (writers, each) in [(1, 10), (4, 10), (8, 10), (16, 10), (32, 1), (32, 5)] {
        let (failed, slowest) = crowd(writers, each).await;
        results.push((writers, each, failed, slowest));
    }
    assert!(results.iter().all(|row| row.2 == 0), "{results:?}");
    // Allow scheduler jitter, but even 32 scopes must run concurrently.
    let bound = results[0].3 * 2 + Duration::from_millis(100);
    assert!(results.iter().all(|row| row.3 <= bound), "{results:?}");
}

/// A primary that is some hundred entries behind, at 30 ms for each request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_primary_takes_in_a_long_suffix_from_an_object_store() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let mut results = Vec::new();
    for length in [100_u64, 500] {
        let db = cluster.create_database().await;
        let primary =
            rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 4))
                .await
                .unwrap();
        let bucket = Bucket::default();
        let open = || ObjectJournalStore::new("https://bucket.test/j", bucket.transport(), key());
        let journal = open().await.unwrap();
        let scope = space(9);
        journal
            .advance_generation(scope, lease().generation, lease().holder)
            .await
            .unwrap();
        let mut previous = EntryHash::GENESIS;
        for position in 1..=length {
            let outcome = journal
                .append_cas(
                    scope,
                    position,
                    lease(),
                    previous,
                    dedup(9, position),
                    vec![9],
                )
                .await
                .unwrap();
            let AppendOutcome::Committed(head) = outcome else {
                panic!("a new entry")
            };
            previous = head.hash;
        }
        // Each start of a server opens the journal anew.
        for start in 1..=2 {
            bucket.delay.store(0, SeqCst);
            let journal = open().await.unwrap();
            bucket.delay.store(30, SeqCst);
            let began = Instant::now();
            let replayed = rtk_store::replay_journal(
                &primary,
                &journal,
                JournalKind::Authority,
                scope,
                &inert::<<rtk_store_pg::PostgresPrimaryStore as JournalApplier>::ApplyTxn>,
            )
            .await;
            let applied = primary
                .applied_head(JournalKind::Authority, scope)
                .await
                .unwrap()
                .position;
            println!(
                "PROBE length={length} start={start} took={:?} result={replayed:?} applied={applied}",
                began.elapsed()
            );
            results.push((length, start, applied));
        }
        bucket.delay.store(0, SeqCst);
    }
    assert!(results.iter().all(|row| row.0 == row.2), "{results:?}");
}
