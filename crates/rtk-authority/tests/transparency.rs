mod support;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use support::Fixture;

// Keep real SQLite transactions; pause one commit before it takes the store lock so readers
// can reach the precise gap between KT staging and durable publication.
struct ObservedPrimary {
    inner: SqlitePrimaryStore,
    pause_commit: AtomicBool,
    staged: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    historical_reads: AtomicUsize,
}
impl PrimaryStore for ObservedPrimary {
    type Txn = <SqlitePrimaryStore as PrimaryStore>::Txn;
    async fn claims_since(&self, since: Timestamp) -> StoreResult<Vec<(SpaceId, SeqClaim)>> {
        self.inner.claims_since(since).await
    }
    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        self.inner.ensure_space(space).await
    }
    async fn generation(&self, space: SpaceId) -> StoreResult<Generation> {
        self.inner.generation(space).await
    }
    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        PrimaryStore::advance_generation(&self.inner, space, generation, holder).await
    }
    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        self.inner.read_space_from(space, from, max).await
    }
    async fn read_cursor(&self, space: SpaceId, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        self.inner.read_cursor(space, recipient).await
    }
    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        self.inner.sequenced(space, lease).await
    }
}
impl JournalApplier for ObservedPrimary {
    type ApplyTxn = <SqlitePrimaryStore as JournalApplier>::ApplyTxn;
    async fn begin_apply(
        &self,
        kind: JournalKind,
        scope: Scope,
        lease: Option<SequencerLease>,
    ) -> StoreResult<Self::ApplyTxn> {
        if lease.is_some() && self.pause_commit.swap(false, Ordering::SeqCst) {
            self.staged.notify_one();
            self.resume.notified().await;
        }
        self.inner.begin_apply(kind, scope, lease).await
    }
    async fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<(u64, Scope, u64)>> {
        self.inner.revocations(after, limit).await
    }
    async fn applied_head(&self, kind: JournalKind, scope: Scope) -> StoreResult<JournalHead> {
        self.inner.applied_head(kind, scope).await
    }
    async fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        let first_page = tagged_digest("ratatoskr.authority.kt-leaves-page", &0u64).unwrap();
        let first_leaf = tagged_digest("ratatoskr.authority.kt-leaf", &1u64).unwrap();
        if key.0 == first_page || key.0 == first_leaf {
            self.historical_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.state(kind, scope, key).await
    }
}

// Round-3 reviewer probes, with assertions and explicit scheduling instead of sleeps.
#[tokio::test]
async fn two_writers_commit_without_replaying_history() {
    conflicting_writer(false).await;
}

#[tokio::test]
async fn failed_kt_commit_restores_cache_without_store_replay() {
    conflicting_writer(true).await;
}

async fn conflicting_writer(non_kt: bool) {
    let mut f = Fixture::new();
    let p = Arc::new(ObservedPrimary {
        inner: SqlitePrimaryStore::in_memory().unwrap(),
        pause_commit: AtomicBool::new(false),
        staged: Default::default(),
        resume: Default::default(),
        historical_reads: AtomicUsize::new(0),
    });
    let a = f
        .open(
            p.clone(),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &device,
    )
    .unwrap();
    f.clock.advance(DurationMs::from_millis(1));
    let other = Signed::sign(
        CustodianKeyCertificate {
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            issued_at: f.clock.now(),
            ..certificate.statement.clone()
        },
        &device,
    )
    .unwrap();
    let old = a.kt_checkpoint().await.unwrap().unwrap();
    p.historical_reads.store(0, Ordering::SeqCst);
    p.pause_commit.store(true, Ordering::SeqCst);
    let writer = a.publish_custodian(certificate);
    let contender = async {
        p.staged.notified().await;
        if non_kt {
            let plan = f.plan(60, PrincipalKind::Human);
            p.resume.notify_one();
            a.issue_ticket(
                f.command(rtk_authority::IssueTicket {
                    admitting_device: None,
                    plan,
                    mode: rtk_identity::EnrollmentMode::HumanFirstDevice,
                    lifetime: DurationMs::from_hours(1),
                }),
                &mut f.rng,
            )
            .await
            .unwrap();
        } else {
            let second = a.publish_custodian(other);
            tokio::pin!(second);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut second)
                    .await
                    .is_err()
            );
            p.resume.notify_one();
            second.await.unwrap();
        }
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(writer, contender)
    })
    .await
    .unwrap();
    result.unwrap();
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing principal");
    };
    rtk_kt::verify_lookup(&found, a.kt_verification_keys().0).unwrap();
    assert_eq!(
        found.head.size,
        old.head().size + if non_kt { 1 } else { 2 }
    );
    assert_eq!(
        p.historical_reads.load(Ordering::SeqCst),
        0,
        "cache recovery reread KT history"
    );
}

#[tokio::test]
async fn overlapping_lookups_wait_for_commit_without_rebuilding_the_log() {
    let mut f = Fixture::new();
    let p = Arc::new(ObservedPrimary {
        inner: SqlitePrimaryStore::in_memory().unwrap(),
        pause_commit: AtomicBool::new(false),
        staged: Default::default(),
        resume: Default::default(),
        historical_reads: AtomicUsize::new(0),
    });
    let a = f
        .open(
            p.clone(),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &device,
    )
    .unwrap();
    for _ in 1..130 {
        f.clock.advance(DurationMs::from_millis(1));
        let changed = Signed::sign(
            CustodianKeyCertificate {
                custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                issued_at: f.clock.now(),
                ..certificate.statement.clone()
            },
            &device,
        )
        .unwrap();
        a.publish_custodian(changed).await.unwrap();
        f.clock.advance(DurationMs::from_millis(60_000));
    }
    let mut writes = Vec::new();
    for _ in 0..10 {
        writes.push(
            Signed::sign(
                CustodianKeyCertificate {
                    custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                    issued_at: f.clock.now(),
                    ..certificate.statement.clone()
                },
                &device,
            )
            .unwrap(),
        );
        f.clock.advance(DurationMs::from_millis(1));
    }
    p.historical_reads.store(0, Ordering::SeqCst);
    p.pause_commit.store(true, Ordering::SeqCst);
    let reader = || async {
        for _ in 0..20 {
            let rtk_kt::LookupResult::Found(found) = a
                .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
                .await
                .unwrap()
            else {
                panic!("missing principal");
            };
            rtk_kt::verify_lookup(&found, a.kt_verification_keys().0).unwrap();
        }
    };
    let first_done = Arc::new(tokio::sync::Notify::new());
    let writer = async {
        for certificate in writes.iter().take(5) {
            a.publish_custodian(certificate.clone()).await.unwrap();
            f.clock.advance(DurationMs::from_millis(60_000));
        }
        first_done.notify_one();
    };
    let second_writer = async {
        first_done.notified().await;
        for certificate in writes.iter().skip(5) {
            a.publish_custodian(certificate.clone()).await.unwrap();
            f.clock.advance(DurationMs::from_millis(60_000));
        }
    };
    let readers = async {
        p.staged.notified().await;
        let both = async {
            tokio::join!(reader(), reader());
        };
        tokio::pin!(both);
        // A bounded liveness probe while the commit is explicitly held, not a sleep used
        // to guess when staging has happened. Keep the same futures alive after release.
        let premature = tokio::time::timeout(std::time::Duration::from_secs(1), &mut both)
            .await
            .is_ok();
        p.resume.notify_one();
        if !premature {
            both.await;
        }
        assert!(
            !premature,
            "lookups consumed a speculative cache before commit"
        );
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(writer, second_writer, readers);
    })
    .await
    .unwrap();
    assert_eq!(
        p.historical_reads.load(Ordering::SeqCst),
        0,
        "warm operations replayed historical KT leaves"
    );
}

#[tokio::test]
async fn lookup_after_thirty_and_one_hundred_twenty_updates() {
    let mut f = Fixture::new();
    let p = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let j = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let a = f.open(p.clone(), j.clone()).await;
    let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &device,
    )
    .unwrap();
    let (vrf, log) = a.kt_verification_keys();
    assert_eq!(a.signed_configuration(), f.config);
    a.signed_configuration().verify(&f.root.key()).unwrap();
    assert_eq!(f.config.statement.kt_vrf, vrf);
    assert_eq!(f.config.statement.kt_log, log);
    let old = a.kt_checkpoint().await.unwrap().unwrap();
    old.verify_log_signature(&log).unwrap();
    for size in 2..=130 {
        f.clock.advance(DurationMs::from_millis(1));
        let certificate = Signed::sign(
            CustodianKeyCertificate {
                custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                issued_at: f.clock.now(),
                ..certificate.statement.clone()
            },
            &device,
        )
        .unwrap();
        a.publish_custodian(certificate.clone()).await.unwrap();
        f.clock.advance(DurationMs::from_millis(60_000));
        let head = a.journal_head().await.unwrap();
        let entries = j.read_from(head.scope, head.position, 1).await.unwrap();
        assert!(
            entries[0].body().len() < 16_384,
            "one KT update rewrote historical leaves: {} bytes at leaf {size}",
            entries[0].body().len()
        );
        if [30, 120].contains(&size) {
            let start = std::time::Instant::now();
            for _ in 0..10 {
                let rtk_kt::LookupResult::Found(found) = a
                    .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
                    .await
                    .unwrap()
                else {
                    panic!("missing principal")
                };
                rtk_kt::verify_lookup(&found, vrf).unwrap();
                assert_eq!(found.head.size, size);
                assert_eq!(
                    found.entry.custodian_keys,
                    vec![certificate.statement.clone()]
                );
            }
            let checkpoint = a.kt_checkpoint().await.unwrap().unwrap();
            checkpoint.verify_log_signature(&log).unwrap();
            rtk_kt::verify_consistency(
                old.head(),
                checkpoint.head(),
                &a.kt_consistency(old.head().clone()).await.unwrap(),
            )
            .unwrap();
            eprintln!("KT {size} leaves: 10 lookups took {:?}", start.elapsed());
        }
    }
    drop(a);
    let a = f.open(p, j).await;
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing principal")
    };
    assert_eq!(found.head.size, 130);
    rtk_kt::verify_lookup(&found, vrf).unwrap();
    rtk_kt::verify_consistency(
        old.head(),
        &found.head,
        &a.kt_consistency(old.head().clone()).await.unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn backwards_clock_does_not_block_revocations() {
    let mut f = Fixture::new();
    let p = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let j = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let a = f.open(p.clone(), j.clone()).await;
    let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let start = f.clock.now();
    // Clock briefly runs one day ahead; a routine KT write happens meanwhile.
    f.clock.advance(DurationMs::from_days(1));
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &device,
    )
    .unwrap();
    a.publish_custodian(certificate).await.unwrap();
    // NTP corrects the clock back by the day; an operator revokes the compromised device.
    f.clock.set(start.saturating_add(DurationMs::from_hours(1)));
    let r = a
        .revoke(f.command(rtk_authority::Revoke {
            id: RevocationId::from_bytes([5; 16]),
            target: RevocationTarget::Device {
                principal: human.credential.statement.principal_id,
                device: human.certificate.statement.device,
            },
            compromised_since: None,
        }))
        .await;
    let event = r.unwrap();
    assert!(matches!(event, AuthorityEvent::Revocation { at, .. } if at == f.clock.now()));
    drop(a);
    let a = f.open(p, j).await;
    let principal = human.credential.statement.principal_id;
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing principal")
    };
    assert!(
        rtk_kt::verify_lookup(&found, a.kt_verification_keys().0)
            .unwrap()
            .devices
            .is_empty()
    );
    assert_eq!(
        a.authenticate_device(
            human.certificate.statement.device,
            b"test",
            &device
                .sign(rtk_authority::DEVICE_AUTHENTICATION, &b"test".as_slice())
                .unwrap()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::NotAdmitted
    );
    f.enroll(&a, 3, PrincipalKind::Human).await;
}
