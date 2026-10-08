//! Round-4 verification probes (reviewer scratch copy only; never committed).
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_identity::EnrollmentMode;
use rtk_proto::*;
use rtk_store::*;
use rtk_types::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use support::Fixture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Real SQLite, a one-shot pause before a commit takes the store lock, and a counter of reads
// of the first KT leaf (only a rebuild from durable storage reads it).
struct ObservedPrimary {
    inner: SqlitePrimaryStore,
    pause_commit: AtomicBool,
    staged: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    historical_reads: AtomicUsize,
}
impl ObservedPrimary {
    fn new() -> Self {
        Self {
            inner: SqlitePrimaryStore::in_memory().unwrap(),
            pause_commit: AtomicBool::new(false),
            staged: Default::default(),
            resume: Default::default(),
            historical_reads: AtomicUsize::new(0),
        }
    }
}
impl PrimaryStore for ObservedPrimary {
    type Txn = <SqlitePrimaryStore as PrimaryStore>::Txn;
    async fn claims_since(&self, since: Timestamp) -> StoreResult<Vec<(SpaceId, SeqClaim)>> {
        self.inner.claims_since(since).await
    }
    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        self.inner.ensure_space(space).await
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
    async fn applied_head(&self, kind: JournalKind, scope: Scope) -> StoreResult<JournalHead> {
        self.inner.applied_head(kind, scope).await
    }
    async fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        let first_leaf = tagged_digest("ratatoskr.authority.kt-leaf", &1u64).unwrap();
        if key.0 == first_leaf {
            self.historical_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.state(kind, scope, key).await
    }
}

type OA = Authority<ObservedPrimary, SqliteJournalStore, MemoryKeyStore>;
type SA = Authority<SqlitePrimaryStore, SqliteJournalStore, MemoryKeyStore>;

fn custodian(
    f: &mut Fixture,
    device: DeviceId,
    key: &SigningKey,
) -> Signed<CustodianKeyCertificate> {
    Signed::sign(
        CustodianKeyCertificate {
            device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        key,
    )
    .unwrap()
}

/// Grows the KT log to `leaves` extra leaves with distinct certificates, advancing the
/// manual clock past the five-per-minute device quota.
async fn grow<P: JournalApplier>(
    f: &mut Fixture,
    a: &Authority<P, SqliteJournalStore, MemoryKeyStore>,
    device: DeviceId,
    key: &SigningKey,
    leaves: usize,
) {
    for i in 0..leaves {
        if i % 5 == 0 {
            f.clock.advance(DurationMs::from_millis(60_001));
        }
        let c = custodian(f, device, key);
        a.publish_custodian(c).await.unwrap();
        f.clock.advance(DurationMs::from_millis(1));
    }
    f.clock.advance(DurationMs::from_millis(60_001));
}

async fn observed_with(
    f: &mut Fixture,
    leaves: usize,
    principals: u8,
) -> (
    Arc<OA>,
    Arc<ObservedPrimary>,
    Vec<(EnrollmentResult, SigningKey)>,
) {
    let p = Arc::new(ObservedPrimary::new());
    let a = f
        .open(
            p.clone(),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let mut enrolled = vec![];
    for n in 0..principals {
        enrolled.push(f.enroll(&a, 2 + n, PrincipalKind::Human).await);
    }
    let device = enrolled[0].0.certificate.statement.device;
    grow(f, &a, device, &enrolled[0].1, leaves).await;
    a.kt_lookup(rtk_kt::LookupIdentifier::Principal(
        enrolled[0].0.credential.statement.principal_id,
    ))
    .await
    .unwrap();
    p.historical_reads.store(0, Ordering::SeqCst);
    (Arc::new(a), p, enrolled)
}

/// U1: four KT writers (distinct principals, inside quota) and two readers at 300 leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_u1_writers_and_readers_no_conflict_no_rebuild() {
    let mut f = Fixture::new();
    let (a, p, enrolled) = observed_with(&mut f, 300, 4).await;
    let principal = enrolled[0].0.credential.statement.principal_id;
    let mut certs = vec![];
    for (result, key) in &enrolled {
        let mut list = vec![];
        for _ in 0..5 {
            list.push(custodian(&mut f, result.certificate.statement.device, key));
            f.clock.advance(DurationMs::from_millis(1));
        }
        certs.push(list);
    }
    let t = Instant::now();
    let mut writers = vec![];
    for list in certs {
        let a = a.clone();
        writers.push(tokio::spawn(async move {
            let mut errors = vec![];
            for c in list {
                if let Err(e) = a.publish_custodian(c).await {
                    errors.push(e.outcome().to_string());
                }
            }
            errors
        }));
    }
    let mut readers = vec![];
    for _ in 0..2 {
        let a = a.clone();
        readers.push(tokio::spawn(async move {
            let mut errors = vec![];
            let mut worst = Duration::ZERO;
            for _ in 0..20 {
                let s = Instant::now();
                if let Err(e) = a
                    .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
                    .await
                {
                    errors.push(e.outcome().to_string());
                }
                worst = worst.max(s.elapsed());
            }
            (errors, worst)
        }));
    }
    let mut w = vec![];
    for x in writers {
        w.extend(x.await.unwrap());
    }
    let mut r = vec![];
    let mut worst = Duration::ZERO;
    for x in readers {
        let (e, d) = x.await.unwrap();
        r.extend(e);
        worst = worst.max(d);
    }
    eprintln!(
        "R4 U1 load (300 leaves): 4 writers x5 + 2 readers x20 in {:?}; writer errors {w:?}; reader errors {r:?}; worst lookup {worst:?}; durable rebuild reads {}",
        t.elapsed(),
        p.historical_reads.load(Ordering::SeqCst)
    );
}

/// U1: a KT writer and an ordinary writer serialize without a cache rebuild.
async fn restore_cost(leaves: usize) {
    let mut f = Fixture::new();
    let (a, p, enrolled) = observed_with(&mut f, leaves, 1).await;
    let principal = enrolled[0].0.credential.statement.principal_id;
    let c = custodian(
        &mut f,
        enrolled[0].0.certificate.statement.device,
        &enrolled[0].1,
    );
    let s = Instant::now();
    a.kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap();
    let normal = s.elapsed();
    p.pause_commit.store(true, Ordering::SeqCst);
    let w = tokio::spawn({
        let a = a.clone();
        async move {
            let r = a.publish_custodian(c).await;
            (r, Instant::now())
        }
    });
    p.staged.notified().await;
    let plan = f.plan(60, PrincipalKind::Human);
    p.resume.notify_one();
    let (r, done) = w.await.unwrap();
    assert!(r.is_ok());
    a.issue_ticket(
        f.command(IssueTicket {
            admitting_device: None,
            plan,
            mode: EnrollmentMode::HumanFirstDevice,
            lifetime: DurationMs::from_hours(1),
        }),
        &mut f.rng,
    )
    .await
    .unwrap();
    // A reader arriving during an in-process write waits only for the KT writer's short commit.
    let reader = tokio::spawn({
        let a = a.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let s = Instant::now();
            a.kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
                .await
                .unwrap();
            s.elapsed()
        }
    });
    let waited = reader.await.unwrap();
    eprintln!(
        "R4 U1 restore ({leaves} leaves): KT write -> {:?}; commit {:?}; concurrent lookup waited {waited:?}; normal lookup {normal:?}; durable reads {}",
        r.as_ref().map_err(|e| e.outcome()),
        done.elapsed(),
        p.historical_reads.load(Ordering::SeqCst)
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_u1_restore_cost_300() {
    restore_cost(300).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_u1_restore_cost_1500() {
    restore_cost(1500).await;
}

fn parent_request(
    parent: &EnrollmentResult,
    key: &SigningKey,
    plan: &EnrollmentPlan,
    nonce: u64,
    now: Timestamp,
) -> Signed<ParentTicketRequest> {
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(&nonce.to_be_bytes());
    Signed::sign(
        ParentTicketRequest {
            parent: parent.credential.statement.principal_id,
            device: parent.certificate.statement.device,
            nonce: n,
            expiry: now.saturating_add(DurationMs::from_millis(60_000)),
            request: IssueTicket {
                admitting_device: None,
                plan: plan.clone(),
                mode: EnrollmentMode::AgentTicket,
                lifetime: DurationMs::from_hours(1),
            },
        },
        key,
    )
    .unwrap()
}

/// F1 residual: a compromised device floods non-KT journal writes (parent tickets, no quota)
/// while the operator revokes it (or another device). Revocations are not retried internally.
async fn parent_flood(loops: usize, self_revoke: bool, leaves: usize) {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (attacker, attacker_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (victim, victim_key) = f.enroll(&a, 3, PrincipalKind::Human).await;
    grow(
        &mut f,
        &a,
        victim.certificate.statement.device,
        &victim_key,
        leaves,
    )
    .await;
    let plan = f.plan(9, PrincipalKind::Agent);
    let target = if self_revoke { &attacker } else { &victim };
    let a = Arc::new(a);
    let key = Arc::new(attacker_key);
    let stop = Arc::new(AtomicBool::new(false));
    let nonce = Arc::new(AtomicU64::new(1));
    let now = f.clock.now();
    let mut floods = vec![];
    for t in 0..loops {
        let (a, key, stop, nonce) = (a.clone(), key.clone(), stop.clone(), nonce.clone());
        let (attacker, plan) = (attacker.clone(), plan.clone());
        floods.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut rng = SeededRng::from_u64(1000 + t as u64);
                let (mut ok, mut err) = (0usize, 0usize);
                while !stop.load(Ordering::SeqCst) {
                    let n = nonce.fetch_add(1, Ordering::SeqCst);
                    let request = parent_request(&attacker, &key, &plan, n, now);
                    if a.issue_parent_ticket(request, &mut rng).await.is_ok() {
                        ok += 1;
                    } else {
                        err += 1;
                    }
                }
                (ok, err)
            })
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    let t = Instant::now();
    let mut lookups = vec![];
    for n in 0..40u8 {
        let cmd = f.command(Revoke {
            id: RevocationId::from_bytes([n; 16]),
            target: RevocationTarget::Device {
                principal: target.credential.statement.principal_id,
                device: target.certificate.statement.device,
            },
            compromised_since: None,
        });
        let result = a.revoke(cmd).await;
        let s = Instant::now();
        a.kt_lookup(rtk_kt::LookupIdentifier::Principal(
            victim.credential.statement.principal_id,
        ))
        .await
        .unwrap();
        lookups.push(s.elapsed());
        match result {
            Ok(_) => {
                *outcomes.entry("ok".into()).or_default() += 1;
                break;
            }
            Err(e) => *outcomes.entry(e.outcome().to_string()).or_default() += 1,
        }
    }
    let elapsed = t.elapsed();
    stop.store(true, Ordering::SeqCst);
    let (mut ok, mut err) = (0, 0);
    for x in floods {
        let (o, e) = x.join().unwrap();
        ok += o;
        err += e;
    }
    lookups.sort();
    eprintln!(
        "R4 F1 parent-ticket flood loops={loops} self_revoke={self_revoke} leaves={leaves}: revocation attempts {outcomes:?} in {elapsed:?}; attacker journal writes ok {ok} failed {err}; lookup max {:?} median {:?}",
        lookups.last(),
        lookups.get(lookups.len() / 2)
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn probe_f1_parent_flood_one_loop_self() {
    parent_flood(1, true, 0).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn probe_f1_parent_flood_three_loops_self() {
    parent_flood(3, true, 0).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn probe_f1_parent_flood_three_loops_other() {
    parent_flood(3, false, 0).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn probe_f1_parent_flood_three_loops_self_600_leaves() {
    parent_flood(3, true, 600).await;
}

/// F1 quota: a replayed older custodian certificate is accepted (rollback) and burns quota.
#[tokio::test]
async fn probe_custodian_replay_rolls_back_and_burns_quota() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let device = human.certificate.statement.device;
    let principal = human.credential.statement.principal_id;
    let old = custodian(&mut f, device, &key);
    a.publish_custodian(old.clone()).await.unwrap();
    f.clock.advance(DurationMs::from_millis(1_000));
    let rotated = custodian(&mut f, device, &key);
    a.publish_custodian(rotated.clone()).await.unwrap();
    // The host replays the old, rotated-away certificate.
    let replay = a.publish_custodian(old.clone()).await;
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing");
    };
    let entry = rtk_kt::verify_lookup(&found, a.kt_verification_keys().0).unwrap();
    let published = entry
        .custodian_keys
        .iter()
        .find(|c| c.device == device)
        .unwrap();
    eprintln!(
        "R4 custodian replay: replay of older certificate -> {:?}; KT now holds old key {} (rotated key {})",
        replay.as_ref().map_err(|e| e.outcome()),
        published.custodian_key == old.statement.custodian_key,
        published.custodian_key == rotated.statement.custodian_key
    );
    // Alternate replays burn the principal's five-per-minute device KT quota.
    let mut burned = vec![];
    for i in 0..4 {
        let c = if i % 2 == 0 {
            rotated.clone()
        } else {
            old.clone()
        };
        burned.push(a.publish_custodian(c).await.map_err(|e| e.outcome()));
    }
    // The legitimate owner now links a new device.
    let second = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let cert = Signed::sign(
        DeviceCertificate {
            device: DeviceId::from_bytes([77; 16]),
            principal,
            device_key: second.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let proof = Signed::sign(
        DeviceAdmissionProof {
            certificate_digest: tagged_digest("ratatoskr.authority.device-certificate", &cert)
                .unwrap(),
        },
        &second,
    )
    .unwrap();
    let linked = a.add_device(cert, proof).await;
    eprintln!(
        "R4 custodian replay quota burn: replays {burned:?}; owner's add_device -> {:?}",
        linked.as_ref().map_err(|e| e.outcome())
    );
}

/// F1 quota: honest multi-device setup inside one minute (link 3 devices, each publishes
/// its custodian key, the first device too).
#[tokio::test]
async fn probe_honest_device_setup_burst() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let device = human.certificate.statement.device;
    let principal = human.credential.statement.principal_id;
    let mut outcomes = vec![];
    let first = custodian(&mut f, device, &key);
    outcomes.push((
        "custodian first",
        a.publish_custodian(first).await.map_err(|e| e.outcome()),
    ));
    for n in 0..3u8 {
        let k = SigningKey::generate(&mut f.rng, KeyClass::Device);
        let id = DeviceId::from_bytes([80 + n; 16]);
        let cert = Signed::sign(
            DeviceCertificate {
                device: id,
                principal,
                device_key: k.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: f.clock.now(),
            },
            &key,
        )
        .unwrap();
        let proof = Signed::sign(
            DeviceAdmissionProof {
                certificate_digest: tagged_digest("ratatoskr.authority.device-certificate", &cert)
                    .unwrap(),
            },
            &k,
        )
        .unwrap();
        outcomes.push((
            "add_device",
            a.add_device(cert, proof).await.map_err(|e| e.outcome()),
        ));
        let c = custodian(&mut f, id, &k);
        outcomes.push((
            "custodian",
            a.publish_custodian(c).await.map_err(|e| e.outcome()),
        ));
    }
    eprintln!("R4 honest burst (1 minute): {outcomes:?}");
}

/// Regression: poll_external_key now takes kt_guard before dialing the status source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_poll_holds_kt_guard_across_network_io() {
    let mut f = Fixture::new();
    let a: SA = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (other, _) = f.enroll(&a, 7, PrincipalKind::Human).await;
    let controller = SigningKey::generate(&mut f.rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut f.rng, KeyClass::Controller);
    let material = KeyMaterial::Ed25519(external.verifying_key());
    let id = material.id().unwrap();
    let plan = f.plan(2, PrincipalKind::Human);
    let principal = plan.principal;
    let ticket = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan: plan.clone(),
                mode: EnrollmentMode::HumanFirstDevice,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    let device = DeviceId::from_bytes([2; 16]);
    let dk = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let pop =
        rtk_identity::EnrollmentProof::sign(&ticket.ticket, &ticket.token, device, &dk).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device,
            principal,
            device_key: dk.verifying_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody,
            admitted_by: Admitter::Device(device),
            issued_at: f.clock.now(),
        },
        &dk,
    )
    .unwrap();
    let (submission, confirmation) =
        f.human_submission(&ticket.ticket, cert, &dk, Some(controller));
    let set = ControllerSet::new(
        0,
        f.controllers[&principal]
            .iter()
            .map(|k| KeyMaterial::Ed25519(k.verifying_key()))
            .collect(),
        1,
        2,
    )
    .unwrap();
    let controller = f.controllers[&principal][0].clone();
    let recovery_controller = f.controllers[&principal][1].clone();
    a.enroll_human(ticket.token, pop, submission, confirmation)
        .await
        .unwrap();
    let now = f.clock.now();
    let expiry = now.saturating_add(DurationMs::from_days(90));
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        expiry,
        &controller,
        &external,
        None,
    )
    .unwrap();
    let ca = rtk_testkit::TestCa::new();
    let server_cert = ca.issue_localhost();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = rtk_net::Destination::parse(&format!(
        "https://127.0.0.1:{}/status",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let url = format!("{}/status", destination.origin().as_str());
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![url.clone()],
            }),
            signed_at: now,
        },
        &[&controller, &recovery_controller],
    )
    .unwrap();
    let unsourced = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &[&controller, &recovery_controller],
    )
    .unwrap();
    let binding = rtk_identity::ExternalRoleBinding::new_verified_ed25519(
        principal,
        BindingRole::Controller,
        attestation,
        &set,
        &unsourced,
        &external.verifying_key(),
        now,
        now,
        now,
        DurationMs::from_hours(1),
        None,
    )
    .unwrap();
    let mut policy = rtk_net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((destination.protocol(), destination.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: ["127.0.0.1".parse().unwrap()].into(),
        });
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
        None,
        None,
        Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
            1_791_000_000_000,
        ))),
    )
    .unwrap();
    let network = rtk_net::Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls);
    let body = b"published key status document";
    // A slow (but within deadline) status server: 3 s before answering.
    let sink = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(server_cert.server_config()))
            .accept(socket)
            .await
            .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
            assert!(header.len() < 8192);
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(body).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let registration = MonitorRegistration::new(
        principal,
        material,
        vec![StatusSource::PublishedDocument { url }],
    );
    a.monitor_binding(
        f.command(registration),
        binding,
        BindingAuthorization::Controllers(authorization),
    )
    .await
    .unwrap();
    let a = Arc::new(a);
    let poll = tokio::spawn({
        let a = a.clone();
        async move {
            let s = Instant::now();
            let r = a.poll_external_key(principal, id, &network).await;
            (r.map(|_| ()).map_err(|e| e.outcome()), s.elapsed())
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s = Instant::now();
    a.kt_lookup(rtk_kt::LookupIdentifier::Principal(
        other.credential.statement.principal_id,
    ))
    .await
    .unwrap();
    let lookup = s.elapsed();
    let s = Instant::now();
    let revoked = a
        .revoke(f.command(Revoke {
            id: RevocationId::from_bytes([5; 16]),
            target: RevocationTarget::Device {
                principal: other.credential.statement.principal_id,
                device: other.certificate.statement.device,
            },
            compromised_since: None,
        }))
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    let revocation = s.elapsed();
    let (polled, poll_time) = poll.await.unwrap();
    sink.await.unwrap();
    eprintln!(
        "R4 poll/kt_guard: poll -> {polled:?} in {poll_time:?}; unrelated kt_lookup started 300 ms into the poll took {lookup:?}; operator revocation of an unrelated device -> {revoked:?} took {revocation:?}"
    );
}

/// D1: reserved IDs refused for caller-assigned revocations of every handler.
#[tokio::test]
async fn probe_d1_reserved_ids() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let mut results = vec![];
    for first in [0x7fu8, 0x80, 0xc3] {
        let mut id = [1u8; 16];
        id[0] = first;
        let r = a
            .revoke(f.command(Revoke {
                id: RevocationId::from_bytes(id),
                target: RevocationTarget::Device {
                    principal: human.credential.statement.principal_id,
                    device: human.certificate.statement.device,
                },
                compromised_since: None,
            }))
            .await
            .map(|_| ())
            .map_err(|e| e.outcome());
        results.push((first, r));
    }
    eprintln!("R4 D1 reserved IDs: {results:?}");
}

/// N3/R1: a headless machine with no principal cannot begin device-code enrollment.
#[tokio::test]
async fn probe_headless_begin_without_session() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let target = PrincipalId::from_bytes([42; 16]);
    let requester = RequesterKey::from_bytes([0x42; 32]);
    let r = a
        .begin_device_code(requester, target, &mut f.rng)
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    assert_eq!(r, Ok(()));
}

/// commit_kt: a committed KT write is reported as failed when post-commit cache
/// reconciliation cannot get compute-pool capacity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_committed_write_reported_failed_under_saturation() {
    let mut f = Fixture::new();
    let (a, p, enrolled) = observed_with(&mut f, 0, 1).await;
    let principal = enrolled[0].0.credential.statement.principal_id;
    let device = enrolled[0].0.certificate.statement.device;
    let c = custodian(&mut f, device, &enrolled[0].1);
    let key = c.statement.custodian_key;
    let before = a.journal_head().await.unwrap();
    p.pause_commit.store(true, Ordering::SeqCst);
    let mut w = tokio::spawn({
        let a = a.clone();
        async move { a.publish_custodian(c).await }
    });
    tokio::select! {
        _ = p.staged.notified() => eprintln!("R4 saturation: writer paused in commit"),
        r = &mut w => {
            eprintln!("R4 saturation: writer finished before commit: {:?}", r.unwrap().map_err(|e| e.outcome()));
            return;
        }
    }
    let gate = Arc::new(std::sync::Mutex::new(()));
    let mut held = Some(gate.lock().unwrap());
    let mut queued = vec![];
    loop {
        let gate = gate.clone();
        match f.compute.submit(move || {
            let _g = gate.lock();
        }) {
            Ok(pending) => queued.push(pending),
            Err(_) => break,
        }
        assert!(queued.len() < 1000);
    }
    eprintln!("R4 saturation: queued {} blocking jobs", queued.len());
    p.resume.notify_one();
    let result = match tokio::time::timeout(Duration::from_secs(20), &mut w).await {
        Ok(r) => r.unwrap(),
        Err(_) => {
            eprintln!(
                "R4 saturation: writer still blocked 20 s after resume (waiting on the saturated pool)"
            );
            held.take();
            w.await.unwrap()
        }
    };
    held.take();
    for pending in queued {
        let _ = pending.await;
    }
    let after = a.journal_head().await.unwrap();
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing");
    };
    let entry = rtk_kt::verify_lookup(&found, a.kt_verification_keys().0).unwrap();
    eprintln!(
        "R4 commit_kt masking: publish_custodian -> {:?}; journal advanced {} -> {}; custodian key published in KT: {}",
        result.as_ref().map_err(|e| e.outcome()),
        before.position,
        after.position,
        entry.custodian_keys.iter().any(|k| k.custodian_key == key)
    );
}

/// F1 residual (opaque builds): the vetoed successor's device floods non-KT journal writes
/// (opaque_registration appends an entry even when nothing changes) against the veto.
#[cfg(feature = "opaque")]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn probe_f1_opaque_flood_starves_veto() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (old, old_key) = f.enroll(&a, 90, PrincipalKind::Human).await;
    let op = old.credential.statement.principal_id;
    let successor = f.plan(91, PrincipalKind::Human);
    let command = f.command(f.reidentification(op, successor.clone()));
    let (ticket, notice) = a.reidentify(command, &mut f.rng).await.unwrap();
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let new_device = DeviceId::from_bytes([92; 16]);
    let proof =
        rtk_identity::EnrollmentProof::sign(&ticket.ticket, &ticket.token, new_device, &key)
            .unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device: new_device,
            principal: notice.new,
            device_key: key.verifying_key(),
            client_class: successor.client_class,
            key_custody: successor.key_custody.clone(),
            admitted_by: Admitter::Device(new_device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let (submission, confirmation) = f.human_submission(&ticket.ticket, cert, &key, None);
    a.enroll_human(ticket.token, proof, submission, confirmation)
        .await
        .unwrap();
    let veto = Signed::sign(
        ReissueVeto {
            old: notice.old,
            new: notice.new,
            device: old.certificate.statement.device,
        },
        &old_key,
    )
    .unwrap();
    let a = Arc::new(a);
    let key = Arc::new(key);
    let stop = Arc::new(AtomicBool::new(false));
    let expiry = f
        .clock
        .now()
        .saturating_add(DurationMs::from_millis(60_000));
    let mut floods = vec![];
    for t in 0..3u64 {
        let (a, key, stop) = (a.clone(), key.clone(), stop.clone());
        let new = notice.new;
        floods.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut rng = SeededRng::from_u64(500 + t);
                let passphrase = Passphrase::generate(&mut rng, 96).unwrap();
                let (mut ok, mut err) = (0usize, 0usize);
                while !stop.load(Ordering::SeqCst) {
                    let (_, request) =
                        OpaqueClientRegistration::start(&mut rng, &passphrase).unwrap();
                    let signed = Signed::sign(
                        OpaqueRegistration {
                            principal: new,
                            device: new_device,
                            purpose: OpaquePurpose::GatewaySession,
                            request,
                            expiry,
                        },
                        &key,
                    )
                    .unwrap();
                    if a.opaque_registration(signed, &mut rng).await.is_ok() {
                        ok += 1;
                    } else {
                        err += 1;
                    }
                }
                (ok, err)
            })
        }));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    let t = Instant::now();
    for _ in 0..60 {
        match a.veto_reissue(veto.clone()).await {
            Ok(()) => {
                *outcomes.entry("ok".into()).or_default() += 1;
                break;
            }
            Err(e) => *outcomes.entry(e.outcome().to_string()).or_default() += 1,
        }
    }
    let elapsed = t.elapsed();
    stop.store(true, Ordering::SeqCst);
    let (mut ok, mut err) = (0, 0);
    for x in floods {
        let (o, e) = x.join().unwrap();
        ok += o;
        err += e;
    }
    eprintln!(
        "R4 F1 opaque_registration flood vs device veto: attempts {outcomes:?} in {elapsed:?}; successor journal writes ok {ok} failed {err}"
    );
}

/// N4 regression: with the unknown-account table full, the outcome reveals record existence.
#[cfg(feature = "opaque")]
#[tokio::test]
async fn probe_n4_existence_oracle_under_saturation() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, device_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (other, _) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let device = human.certificate.statement.device;
    let purpose = OpaquePurpose::BackupRetrieval;
    let passphrase = Passphrase::generate(&mut f.rng, 96).unwrap();
    let (registration, request) = OpaqueClientRegistration::start(&mut f.rng, &passphrase).unwrap();
    let expiry = f
        .clock
        .now()
        .saturating_add(DurationMs::from_millis(60_000));
    let response = a
        .opaque_registration(
            Signed::sign(
                OpaqueRegistration {
                    principal,
                    device,
                    purpose,
                    request,
                    expiry,
                },
                &device_key,
            )
            .unwrap(),
            &mut f.rng,
        )
        .await
        .unwrap();
    let (upload, _) = registration
        .finish(&mut f.rng, &passphrase, &response)
        .unwrap();
    let backup = b"encrypted backup".to_vec();
    a.store_opaque_record(
        Signed::sign(
            OpaqueRegistrationUpload {
                principal,
                device,
                purpose,
                record_digest: sha256(&upload),
                backup_digest: Some(sha256(&backup)),
                nonce: [1; 16],
                expiry,
            },
            &device_key,
        )
        .unwrap(),
        zeroize::Zeroizing::new(upload),
        Some(backup),
    )
    .await
    .unwrap();
    let t = Instant::now();
    for n in 0..4096u16 {
        let mut id = [0xEE; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let (_, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
        let _ = a
            .opaque_login(
                crate::support::requester(PrincipalId::from_bytes(id)),
                PrincipalId::from_bytes(id),
                purpose,
                request,
                &mut f.rng,
            )
            .await;
    }
    let fill = t.elapsed();
    let mut verdicts = vec![];
    for (label, candidate) in [
        (
            "registered principal without a backup record",
            other.credential.statement.principal_id,
        ),
        ("registered principal with a backup record", principal),
    ] {
        let (_, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
        let r = a
            .opaque_login(
                crate::support::requester(candidate),
                candidate,
                purpose,
                request,
                &mut f.rng,
            )
            .await;
        verdicts.push((label, r.map(|_| ()).map_err(|e| e.outcome().to_string())));
    }
    eprintln!("R4 N4 oracle: filled unknown table in {fill:?}; {verdicts:?}");
}

/// Refused work must finish while an unrelated writer is held at its commit boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_and_signature_refusals_do_not_wait_for_the_writer() {
    let mut f = Fixture::new();
    let (a, p, enrolled) = observed_with(&mut f, 0, 1).await;
    let device = enrolled[0].0.certificate.statement.device;
    let principal = enrolled[0].0.credential.statement.principal_id;
    let key = &enrolled[0].1;
    for _ in 0..5 {
        let cert = custodian(&mut f, device, key);
        a.publish_custodian(cert).await.unwrap();
        f.clock.advance(DurationMs::from_millis(1));
    }
    let over_quota = custodian(&mut f, device, key);
    let wrong_key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let invalid = custodian(&mut f, device, &wrong_key);
    #[cfg(feature = "opaque")]
    let registration = {
        let password = Passphrase::generate(&mut f.rng, 96).unwrap();
        let (_, request) = OpaqueClientRegistration::start(&mut f.rng, &password).unwrap();
        let registration = Signed::sign(
            OpaqueRegistration {
                principal,
                device,
                purpose: OpaquePurpose::GatewaySession,
                request,
                expiry: f
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_millis(60_000)),
            },
            key,
        )
        .unwrap();
        for _ in 0..5 {
            a.opaque_registration(registration.clone(), &mut f.rng)
                .await
                .unwrap();
        }
        registration
    };
    let (other, other_key) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let other_certificate = custodian(&mut f, other.certificate.statement.device, &other_key);
    p.pause_commit.store(true, Ordering::SeqCst);
    let writer = tokio::spawn({
        let a = a.clone();
        async move { a.publish_custodian(other_certificate).await }
    });
    p.staged.notified().await;
    let refusal = tokio::time::timeout(Duration::from_secs(2), async {
        assert_eq!(
            a.publish_custodian(over_quota).await.unwrap_err().outcome(),
            Outcome::Overloaded
        );
        assert_ne!(
            a.publish_custodian(invalid).await.unwrap_err().outcome(),
            Outcome::Overloaded
        );
        #[cfg(feature = "opaque")]
        assert_eq!(
            a.opaque_registration(registration, &mut f.rng)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::Overloaded
        );
    })
    .await;
    p.resume.notify_one();
    writer.await.unwrap().unwrap();
    refusal.expect("refused requests queued behind the held writer");
    assert!(!a.principal(principal).await.unwrap().revoked);
}
