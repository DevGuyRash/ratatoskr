mod support;
use rtk_authority::*;
use rtk_crypto::{KeyClass, KeyStore, SigningKey};
use rtk_env::Clock;
use rtk_proto::{PrincipalKind, Signed};
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

fn facts(name: &str) -> rtk_kt::IndependenceStatement {
    rtk_kt::IndependenceStatement {
        controlling_entity: name.into(),
        administrators: vec![name.into()],
        hosting_account: name.into(),
        state_backend: name.into(),
        infrastructure: vec![name.into()],
    }
}
fn configuration(key: &SigningKey) -> VerifierConfiguration {
    VerifierConfiguration {
        members: vec![
            Signed::sign(
                VerifierDeclaration {
                    key: key.verifying_key(),
                    independence: facts("host"),
                    availability_commitment: "operator-run".into(),
                },
                key,
            )
            .unwrap(),
        ],
        quorum: 1,
        witnesses: vec![],
        release_log: None,
        release_witness_quorum: 2,
        host: facts("host"),
        custodian: facts("custodian"),
        bootstrap: true,
        trusted_clock: true,
    }
}
async fn verifier<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let (principal, device) = f.enroll(&a, 2, PrincipalKind::Agent).await;
    let vkey = SigningKey::generate(&mut f.rng, KeyClass::Verifier);
    f.verifier_keys
        .put_signing_key(VERIFIER_KEY, &vkey)
        .unwrap();
    let config = configuration(&vkey);
    let init = a
        .configure_verifier(f.command(config.clone()))
        .await
        .unwrap();
    assert!(init.statement.bootstrap);
    let cell = CellId([1; 32]);
    let lease = a
        .takeover_cell(f.command(TakeoverCell {
            cell,
            device: principal.certificate.statement.device,
            expected_token: Generation(0),
            ttl_epochs: 3,
            wall_expiry: Some(f.clock.now().saturating_add(DurationMs::from_hours(1))),
        }))
        .await
        .unwrap();
    let auth = CommitAuthorization {
        epoch: init.statement.epoch,
        cell,
        device: lease.statement.device,
        token: lease.statement.token,
        release: LogicalReleaseId([1; 32]),
        predecessor: [0; 32],
        commitment: [7; 32],
    };
    let request = Signed::sign(
        CommitRequest {
            authorization: auth.clone(),
        },
        &device,
    )
    .unwrap();
    let authorization = a.authorize_commit(request.clone()).await.unwrap();
    assert_eq!(
        verify_commit_quorum(&config, &auth, std::slice::from_ref(&authorization)).unwrap(),
        Some(VERIFIER_BOOTSTRAP_LABEL)
    );
    assert_eq!(
        a.authorize_commit(request.clone()).await.unwrap(),
        authorization
    );
    let mut conflict = auth.clone();
    conflict.commitment = [8; 32];
    assert_eq!(
        a.authorize_commit(
            Signed::sign(
                CommitRequest {
                    authorization: conflict
                },
                &device
            )
            .unwrap()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::CasConflict
    );
    let receipt = a
        .redeem_commit(request.clone(), vec![authorization.clone()])
        .await
        .unwrap();
    assert!(receipt.statement.bootstrap);
    let head = a.journal_head().await.unwrap();
    assert_eq!(
        a.redeem_commit(request.clone(), vec![authorization.clone()])
            .await
            .unwrap(),
        receipt
    );
    assert_eq!(a.journal_head().await.unwrap(), head);
    let next = a
        .advance_verifier_epoch(f.command(init.statement.epoch))
        .await
        .unwrap();
    assert!(next.statement.epoch > init.statement.epoch);
    let mut stale = auth.clone();
    stale.release = LogicalReleaseId([2; 32]);
    stale.predecessor = [7; 32];
    assert_eq!(
        a.authorize_commit(
            Signed::sign(
                CommitRequest {
                    authorization: stale.clone()
                },
                &device
            )
            .unwrap()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::Fenced
    );
    stale.epoch = next.statement.epoch;
    let pending = Signed::sign(
        CommitRequest {
            authorization: stale,
        },
        &device,
    )
    .unwrap();
    let grant = a.authorize_commit(pending.clone()).await.unwrap();
    let next = a
        .advance_verifier_epoch(f.command(next.statement.epoch))
        .await
        .unwrap();
    let mut conflict = pending.statement.clone();
    conflict.authorization.epoch = next.statement.epoch;
    conflict.authorization.commitment = [99; 32];
    assert_eq!(
        a.authorize_commit(Signed::sign(conflict, &device).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    drop(a);
    let a = f.open(p, j).await;
    assert_eq!(
        a.verifier_epoch().await.unwrap().statement.epoch,
        next.statement.epoch
    );
    let next_lease = a
        .takeover_cell(f.command(TakeoverCell {
            cell,
            device: lease.statement.device,
            expected_token: lease.statement.token,
            ttl_epochs: 1,
            wall_expiry: Some(f.clock.now().saturating_add(DurationMs::from_hours(1))),
        }))
        .await
        .unwrap();
    assert!(next_lease.statement.token > lease.statement.token);
    assert_eq!(
        a.redeem_commit(pending, vec![grant])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    f.verifier_keys.advance_state_counter().unwrap();
    assert_eq!(
        a.verifier_epoch().await.unwrap_err().outcome(),
        Outcome::BrokerRecordRegressed
    );
}
#[tokio::test]
async fn sqlite_epochs_commit_replay_fencing_restart_rollback() {
    verifier(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}
#[tokio::test]
async fn postgres_epochs_commit_replay_fencing_restart_rollback() {
    let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
    let db = pg.create_database().await;
    let tls = support::pg_tls::TlsPools::configure(&mut pg).await;
    let p = Arc::new(
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&db), 4))
            .await
            .unwrap(),
    );
    let j = Arc::new(
        rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(pg.config(&db), 4), p.as_ref())
            .await
            .unwrap(),
    );
    verifier(p, j).await;
}
#[test]
fn quorum_counts_actual_independent_signatures() {
    let mut rng = rtk_crypto::SeededRng::from_u64(900);
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut rng, KeyClass::Verifier))
        .collect();
    let mut config = configuration(&keys[0]);
    config.bootstrap = false;
    config.quorum = 2;
    config.members = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            Signed::sign(
                VerifierDeclaration {
                    key: k.verifying_key(),
                    independence: facts(&format!("v{i}")),
                    availability_commitment: "peer org service".into(),
                },
                k,
            )
            .unwrap()
        })
        .collect();
    config.validate().unwrap();
    let a = CommitAuthorization {
        epoch: VerifierEpoch {
            config: config.id().unwrap(),
            counter: 1,
        },
        cell: CellId([1; 32]),
        device: DeviceId::from_bytes([1; 16]),
        token: Generation(1),
        release: LogicalReleaseId([1; 32]),
        predecessor: [0; 32],
        commitment: [1; 32],
    };
    let one = Signed::sign(a.clone(), &keys[0]).unwrap();
    assert_eq!(
        verify_commit_quorum(&config, &a, &[one.clone(), one.clone()])
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    verify_commit_quorum(
        &config,
        &a,
        &[one, Signed::sign(a.clone(), &keys[1]).unwrap()],
    )
    .unwrap();
    let mut member = config.members[1].statement.clone();
    member.independence.hosting_account = "v0".into();
    config.members[1] = Signed::sign(member, &keys[1]).unwrap();
    assert!(config.validate().is_err());
}

struct Handover<P, J> {
    f: Fixture,
    a: Authority<P, J, rtk_crypto::MemoryKeyStore>,
    evidence: AnchoredVerifierTransition,
    keys: Vec<SigningKey>,
    device: SigningKey,
    pending: Signed<CommitRequest>,
    grant: Signed<CommitAuthorization>,
    log: rtk_kt::TransparencySigningKey,
    witness_keys: Vec<rtk_kt::TransparencySigningKey>,
}
fn witnessed_head(
    head: rtk_store::JournalHead,
    log: &rtk_kt::TransparencySigningKey,
    witnesses: &[rtk_kt::TransparencySigningKey],
    now: Timestamp,
) -> rtk_kt::WitnessedJournalHead {
    let mut tree = ct_merkle::mem_backed_tree::MemoryBackedTree::<sha2::Sha256, Vec<u8>>::new();
    tree.push(rtk_kt::encode_journal_head(rtk_kt::JournalKind::Authority, &head).unwrap());
    let mut root = [0; 32];
    root.copy_from_slice(tree.root().as_bytes());
    let mut checkpoint = rtk_kt::CheckpointNote::sign(
        rtk_kt::LogHead {
            origin: log.name().into(),
            size: 1,
            root,
        },
        log,
    )
    .unwrap();
    for key in witnesses {
        let signature = rtk_kt::Cosignature::sign(key, &checkpoint, now)
            .unwrap()
            .to_note_signature(&key.public_key());
        checkpoint = checkpoint.with_signature(signature).unwrap();
    }
    rtk_kt::WitnessedJournalHead {
        kind: rtk_kt::JournalKind::Authority,
        journal_head: head,
        checkpoint,
        kt_index: 0,
        inclusion_proof: tree.prove_inclusion(0).as_bytes().to_vec(),
    }
}
async fn prepare_handover<P: JournalApplier, J: JournalStore>(
    p: Arc<P>,
    j: Arc<J>,
    alternate: bool,
) -> Handover<P, J> {
    let mut f = Fixture::new();
    let a = f.open(p, j).await;
    let (principal, device) = f.enroll(&a, 2, PrincipalKind::Agent).await;
    let vkey = SigningKey::generate(&mut f.rng, KeyClass::Verifier);
    f.verifier_keys
        .put_signing_key(VERIFIER_KEY, &vkey)
        .unwrap();
    let epoch = a
        .configure_verifier(f.command(configuration(&vkey)))
        .await
        .unwrap()
        .statement
        .epoch;
    let lease = a
        .takeover_cell(f.command(TakeoverCell {
            cell: CellId([20; 32]),
            device: principal.certificate.statement.device,
            expected_token: Generation(0),
            ttl_epochs: 10,
            wall_expiry: Some(f.clock.now().saturating_add(DurationMs::from_hours(1))),
        }))
        .await
        .unwrap();
    let first = CommitAuthorization {
        epoch,
        cell: lease.statement.cell,
        device: lease.statement.device,
        token: lease.statement.token,
        release: LogicalReleaseId([21; 32]),
        predecessor: [0; 32],
        commitment: [22; 32],
    };
    let request = Signed::sign(
        CommitRequest {
            authorization: first.clone(),
        },
        &device,
    )
    .unwrap();
    let grant = a.authorize_commit(request.clone()).await.unwrap();
    a.redeem_commit(request, vec![grant]).await.unwrap();
    let pending = Signed::sign(
        CommitRequest {
            authorization: CommitAuthorization {
                release: LogicalReleaseId([23; 32]),
                predecessor: first.commitment,
                commitment: [24; 32],
                ..first
            },
        },
        &device,
    )
    .unwrap();
    let grant = a.authorize_commit(pending.clone()).await.unwrap();
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut f.rng, KeyClass::Verifier))
        .collect();
    let log = rtk_kt::TransparencySigningKey::generate(
        "release.example.test/log",
        rtk_kt::NoteRole::Log,
        &mut f.rng,
    )
    .unwrap();
    let mut witnesses = Vec::new();
    let mut witness_keys = Vec::new();
    for i in 0..2 {
        let name = format!("witness-{i}");
        let key = rtk_kt::TransparencySigningKey::generate(
            name.clone(),
            rtk_kt::NoteRole::Witness,
            &mut f.rng,
        )
        .unwrap();
        let declaration = SigningKey::generate(&mut f.rng, KeyClass::Witness);
        witnesses.push(
            rtk_kt::WitnessRecord {
                name: name.clone(),
                public_key: key.public_key(),
                declared_operator: name.clone(),
                declared_infrastructure: name.clone(),
                cosigning_endpoint: format!("https://{name}.example.test"),
                independence: facts(&name),
                declaration_key: declaration.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&declaration)
            .unwrap(),
        );
        witness_keys.push(key);
    }
    let mut successor = configuration(&keys[0]);
    successor.bootstrap = false;
    successor.quorum = 2;
    successor.witnesses = witnesses;
    successor.release_log = Some(log.public_key());
    successor.members = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            Signed::sign(
                VerifierDeclaration {
                    key: key.verifying_key(),
                    independence: facts(&format!("independent-v-{i}")),
                    availability_commitment: if alternate {
                        "alternate".into()
                    } else {
                        "peer service".into()
                    },
                },
                key,
            )
            .unwrap()
        })
        .collect();
    successor.validate().unwrap();
    let state = a.verifier_handover_state(f.command(())).await.unwrap();
    assert_eq!(state.cells.len(), 1);
    assert_eq!(state.releases.len(), 2);
    assert!(matches!(
        state.releases[0],
        VerifierReleaseState::Redeemed(_)
    ));
    assert!(matches!(
        state.releases[1],
        VerifierReleaseState::Expired(_)
    ));
    let digest = CustodianTransitionDigest {
        device: principal.certificate.statement.device,
        epoch,
        successor: successor.id().unwrap(),
        verifier_state: state.digest().unwrap(),
        leak_ledger: rtk_crypto::sha256(b"custodian ledger"),
        revocations: rtk_crypto::sha256(b"custodian revocations"),
        policy: rtk_crypto::sha256(b"custodian policy"),
    };
    let transition = VerifierTransition {
        successor,
        state,
        custodians: vec![Signed::sign(digest, &device).unwrap()],
    };
    let approval = a
        .propose_verifier_transition(f.command(transition.clone()))
        .await
        .unwrap();
    // The vote may already be held by another quorum member, so its signer stays
    // fenced even before learning that transition-begin committed elsewhere.
    assert_eq!(
        a.verifier_epoch().await.unwrap_err().outcome(),
        Outcome::Fenced
    );
    assert_eq!(
        a.authorize_commit(pending.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(
        a.verifier_transition_vote(f.command(())).await.unwrap(),
        approval
    );
    let head = a
        .begin_verifier_transition(f.command(transition), vec![approval])
        .await
        .unwrap();
    assert_eq!(
        a.authorize_commit(pending.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(
        a.redeem_commit(pending.clone(), vec![grant.clone()])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(
        a.advance_verifier_epoch(f.command(epoch))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    let witnessed = witnessed_head(head, &log, &witness_keys, f.clock.now());
    let evidence = a
        .anchored_verifier_transition(f.command(witnessed))
        .await
        .unwrap();
    Handover {
        f,
        a,
        evidence,
        keys,
        device,
        pending,
        grant,
        log,
        witness_keys,
    }
}
async fn handover_round_trip<P: JournalApplier, J: JournalStore>(
    p: Arc<P>,
    j: Arc<J>,
    fresh_p: Arc<P>,
    fresh_j: Arc<J>,
) {
    let h = rtk_testkit::boxed(|| prepare_handover(p.clone(), j.clone(), false)).await;
    let old_epoch = h.pending.statement.authorization.epoch;
    let old_configuration = configuration(
        &h.f.verifier_keys
            .signing_key(VERIFIER_KEY)
            .unwrap()
            .unwrap(),
    );
    // A separate member has the same authenticated devices, but no old verifier journal
    // or shared keystore. All successor signatures come from its real public endpoints.
    let mut fresh = Fixture::new();
    let second = fresh.open(fresh_p.clone(), fresh_j.clone()).await;
    fresh.enroll(&second, 2, PrincipalKind::Agent).await;
    fresh
        .verifier_keys
        .put_signing_key(VERIFIER_KEY, &h.keys[1])
        .unwrap();
    let before_import = second.journal_head().await.unwrap();
    let handover = h.evidence.transition.state.clone();
    let mut wrong = handover.clone();
    wrong.cells[0].head[0] ^= 1;
    assert!(
        second
            .import_verifier_handover(
                fresh.command(old_configuration.clone()),
                h.evidence.clone(),
                wrong
            )
            .await
            .is_err()
    );
    let mut incomplete = handover.clone();
    incomplete.releases.pop();
    assert!(
        second
            .import_verifier_handover(
                fresh.command(old_configuration.clone()),
                h.evidence.clone(),
                incomplete
            )
            .await
            .is_err()
    );
    let mut unwitnessed = h.evidence.clone();
    unwitnessed.witnessed.checkpoint =
        rtk_kt::CheckpointNote::sign(unwitnessed.witnessed.checkpoint.head().clone(), &h.log)
            .unwrap();
    assert!(
        second
            .import_verifier_handover(
                fresh.command(old_configuration.clone()),
                unwitnessed,
                handover.clone()
            )
            .await
            .is_err()
    );
    assert_eq!(before_import, second.journal_head().await.unwrap());
    second
        .import_verifier_handover(
            fresh.command(old_configuration),
            h.evidence.clone(),
            handover,
        )
        .await
        .unwrap();
    drop(second);
    let second = fresh.open(fresh_p.clone(), fresh_j.clone()).await;
    assert_eq!(
        second.verifier_epoch().await.unwrap_err().outcome(),
        Outcome::Fenced
    );
    let second_vote = second
        .accept_verifier_transition(h.evidence.clone())
        .await
        .unwrap();
    h.f.verifier_keys
        .put_signing_key(VERIFIER_KEY, &h.keys[0])
        .unwrap();
    let accepted =
        h.a.accept_verifier_transition(h.evidence.clone())
            .await
            .unwrap();
    let approvals = vec![accepted, second_vote];
    // Both acceptance and adoption compare actual imported state, not just the signed
    // digest argument. Simulate a damaged local release record through the store interface.
    use rtk_store::ApplyTxn;
    let VerifierReleaseState::Redeemed(receipt) = &h.evidence.transition.state.releases[0] else {
        panic!("missing redeemed release")
    };
    let release_key = rtk_store::DedupKey(
        rtk_proto::tagged_digest(
            "ratatoskr.authority.verifier-release",
            &receipt.authorization.release,
        )
        .unwrap(),
    );
    let scope = rtk_store::Scope::Org(fresh.config.statement.org);
    let kind = rtk_store::JournalKind::Authority;
    let original = fresh_p
        .state(kind, scope, release_key)
        .await
        .unwrap()
        .unwrap();
    let mut damaged = receipt.clone();
    damaged.authorization.commitment[0] ^= 1;
    let mut tx = fresh_p.begin_apply(kind, scope, None).await.unwrap();
    tx.put(
        release_key,
        rtk_codec::to_vec(&Signed::sign(damaged, &h.keys[1]).unwrap()).unwrap(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        second
            .accept_verifier_transition(h.evidence.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(
        second
            .adopt_verifier_transition(h.evidence.clone(), approvals.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    let mut tx = fresh_p.begin_apply(kind, scope, None).await.unwrap();
    tx.put(release_key, original).await.unwrap();
    tx.commit().await.unwrap();
    let before = h.a.journal_head().await.unwrap();
    let mut unwitnessed = h.evidence.clone();
    unwitnessed.witnessed.checkpoint =
        rtk_kt::CheckpointNote::sign(unwitnessed.witnessed.checkpoint.head().clone(), &h.log)
            .unwrap();
    assert!(
        h.a.accept_verifier_transition(unwitnessed.clone())
            .await
            .is_err()
    );
    assert!(
        h.a.adopt_verifier_transition(unwitnessed, approvals.clone())
            .await
            .is_err()
    );
    assert!(
        h.a.adopt_verifier_transition(h.evidence.clone(), vec![])
            .await
            .is_err()
    );
    assert_eq!(h.a.journal_head().await.unwrap(), before);
    let beacon =
        h.a.adopt_verifier_transition(h.evidence.clone(), approvals.clone())
            .await
            .unwrap();
    let second_beacon = second
        .adopt_verifier_transition(h.evidence.clone(), approvals)
        .await
        .unwrap();
    assert_eq!(second_beacon.statement, beacon.statement);
    assert_eq!(beacon.statement.epoch.counter, 0);
    assert_ne!(beacon.statement.epoch.config, old_epoch.config);
    assert!(!beacon.statement.bootstrap);
    rtk_testkit::boxed(|| successors_commit(h, (p, j), beacon, fresh, second, (fresh_p, fresh_j)))
        .await;
}
/// Both members of the next set decide what its first commit is, and find it after a restart.
async fn successors_commit<P: JournalApplier, J: JournalStore>(
    mut h: Handover<P, J>,
    stores: (Arc<P>, Arc<J>),
    beacon: Signed<EpochBeacon>,
    mut fresh: Fixture,
    second: Authority<P, J, rtk_crypto::MemoryKeyStore>,
    fresh_stores: (Arc<P>, Arc<J>),
) {
    assert!(
        second
            .redeem_commit(h.pending.clone(), vec![h.grant.clone()])
            .await
            .is_err()
    );
    assert!(
        h.a.redeem_commit(h.pending.clone(), vec![h.grant.clone()])
            .await
            .is_err()
    );
    let old = &h.pending.statement.authorization;
    let lease =
        h.a.takeover_cell(h.f.command(TakeoverCell {
            cell: old.cell,
            device: old.device,
            expected_token: old.token,
            ttl_epochs: 10,
            wall_expiry: Some(h.f.clock.now().saturating_add(DurationMs::from_hours(1))),
        }))
        .await
        .unwrap();
    let second_lease = second
        .takeover_cell(fresh.command(TakeoverCell {
            cell: old.cell,
            device: old.device,
            expected_token: old.token,
            ttl_epochs: 10,
            wall_expiry: Some(fresh.clock.now().saturating_add(DurationMs::from_hours(1))),
        }))
        .await
        .unwrap();
    assert_eq!(lease.statement, second_lease.statement);
    let mut changed = old.clone();
    changed.epoch = beacon.statement.epoch;
    changed.token = lease.statement.token;
    changed.commitment = [99; 32];
    assert_eq!(
        h.a.authorize_commit(
            Signed::sign(
                CommitRequest {
                    authorization: changed
                },
                &h.device
            )
            .unwrap()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::CasConflict
    );
    let next = CommitAuthorization {
        epoch: beacon.statement.epoch,
        token: lease.statement.token,
        release: LogicalReleaseId([25; 32]),
        commitment: [26; 32],
        ..old.clone()
    };
    let request = Signed::sign(
        CommitRequest {
            authorization: next.clone(),
        },
        &h.device,
    )
    .unwrap();
    let _grant = h.a.authorize_commit(request.clone()).await.unwrap();
    let _second_grant = second.authorize_commit(request.clone()).await.unwrap();
    let second_receipt = second.redemption_receipt(request.clone()).await.unwrap();
    let local_receipt = h.a.redemption_receipt(request.clone()).await.unwrap();
    assert_eq!(
        h.a.redeem_commit(request.clone(), vec![_grant, _second_grant])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        h.a.redeem_commit_with_receipts(request.clone(), vec![local_receipt.clone()])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        h.a.redeem_commit_with_receipts(
            request.clone(),
            vec![local_receipt.clone(), local_receipt.clone()]
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    let receipt =
        h.a.redeem_commit_with_receipts(request, vec![local_receipt, second_receipt.clone()])
            .await
            .unwrap();
    assert_eq!(
        receipt.statement.authorization,
        second_receipt.statement.authorization
    );
    drop(second);
    let second = fresh.open(fresh_stores.0, fresh_stores.1).await;
    assert_eq!(
        second.verifier_epoch().await.unwrap().statement.epoch,
        beacon.statement.epoch
    );
    assert!(!receipt.statement.bootstrap);
    h.a = h.f.open(stores.0, stores.1).await;
    assert_eq!(
        h.a.verifier_epoch().await.unwrap().statement.epoch,
        beacon.statement.epoch
    );
    assert_eq!(
        h.a.verifier_handover_state(h.f.command(())).await.unwrap(),
        second
            .verifier_handover_state(fresh.command(()))
            .await
            .unwrap(),
        "successor members must agree on the next complete handover"
    );
}
#[tokio::test]
async fn sqlite_witnessed_handover_expires_old_authorizations_and_resumes() {
    handover_round_trip(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}
#[tokio::test]
async fn postgres_witnessed_handover_expires_old_authorizations_and_resumes() {
    let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
    let db = pg.create_database().await;
    let tls = support::pg_tls::TlsPools::configure(&mut pg).await;
    let p = Arc::new(
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&db), 4))
            .await
            .unwrap(),
    );
    let j = Arc::new(
        rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(pg.config(&db), 4), p.as_ref())
            .await
            .unwrap(),
    );
    let fresh_db = pg.create_database().await;
    let fresh_p = Arc::new(
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&fresh_db), 4))
            .await
            .unwrap(),
    );
    let fresh_j = Arc::new(
        rtk_store_pg::PostgresJournalStore::from_pool(
            tls.pool(pg.config(&fresh_db), 4),
            fresh_p.as_ref(),
        )
        .await
        .unwrap(),
    );
    rtk_testkit::boxed(|| handover_round_trip(p, j, fresh_p, fresh_j)).await;
}
#[tokio::test]
async fn conflicting_witnessed_freezes_halt_persistently() {
    let p = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let j = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let mut first = prepare_handover(p.clone(), j.clone(), false).await;
    let second = prepare_handover(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        true,
    )
    .await;
    assert_ne!(first.evidence.entry.head(), second.evidence.entry.head());
    let VerifierReleaseState::Redeemed(durable) = &first.evidence.transition.state.releases[0]
    else {
        panic!("expected a committed release");
    };
    let request = Signed::sign(
        CommitRequest {
            authorization: durable.authorization.clone(),
        },
        &first.device,
    )
    .unwrap();
    let receipt = Signed::sign(
        VerifierRedemptionReceipt {
            authorization: durable.authorization.clone(),
            anchor: durable.anchor,
        },
        &first
            .f
            .verifier_keys
            .signing_key(VERIFIER_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    first
        .a
        .redeem_commit_with_receipts(request.clone(), vec![receipt.clone()])
        .await
        .unwrap();
    first
        .a
        .observe_verifier_equivocation(first.evidence.clone(), second.evidence)
        .await
        .unwrap();
    first.a = first.f.open(p, j).await;
    assert_eq!(
        first
            .a
            .redeem_commit_with_receipts(request, vec![receipt])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );

    assert_eq!(
        first.a.verifier_epoch().await.unwrap_err().outcome(),
        Outcome::Fenced
    );
    first
        .f
        .verifier_keys
        .put_signing_key(VERIFIER_KEY, &first.keys[0])
        .unwrap();
    let acceptances = first.keys[..2]
        .iter()
        .map(|key| Signed::sign(first.evidence.transition.clone(), key).unwrap())
        .collect();
    assert_eq!(
        first
            .a
            .adopt_verifier_transition(first.evidence, acceptances)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
}

#[tokio::test]
async fn independent_old_members_sign_the_same_state_and_freeze_at_quorum() {
    let template = prepare_handover(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        false,
    )
    .await;
    let successor = template.evidence.transition.successor;
    let mut rng = rtk_crypto::SeededRng::from_u64(867);
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut rng, KeyClass::Verifier))
        .collect();
    let mut config = configuration(&keys[0]);
    config.bootstrap = false;
    config.quorum = 2;
    config.members = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            Signed::sign(
                VerifierDeclaration {
                    key: key.verifying_key(),
                    independence: facts(&format!("old-v-{i}")),
                    availability_commitment: "peer".into(),
                },
                key,
            )
            .unwrap()
        })
        .collect();
    let mut members = Vec::new();
    let mut expected = None;
    for key in &keys[..2] {
        let mut f = Fixture::new();
        let a = f
            .open(
                Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
                Arc::new(SqliteJournalStore::in_memory().unwrap()),
            )
            .await;
        let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
        f.verifier_keys.put_signing_key(VERIFIER_KEY, key).unwrap();
        let epoch = a
            .configure_verifier(f.command(config.clone()))
            .await
            .unwrap()
            .statement
            .epoch;
        let lease = a
            .takeover_cell(f.command(TakeoverCell {
                cell: CellId([30; 32]),
                device: human.certificate.statement.device,
                expected_token: Generation(0),
                ttl_epochs: 5,
                wall_expiry: Some(f.clock.now().saturating_add(DurationMs::from_hours(1))),
            }))
            .await
            .unwrap();
        let request = Signed::sign(
            CommitRequest {
                authorization: CommitAuthorization {
                    epoch,
                    cell: lease.statement.cell,
                    device: lease.statement.device,
                    token: lease.statement.token,
                    release: LogicalReleaseId([31; 32]),
                    predecessor: [0; 32],
                    commitment: [32; 32],
                },
            },
            &device,
        )
        .unwrap();
        a.authorize_commit(request.clone()).await.unwrap();
        let state = a.verifier_handover_state(f.command(())).await.unwrap();
        if let Some(prior) = &expected {
            assert_eq!(&state, prior);
        } else {
            expected = Some(state.clone());
        }
        let digest = CustodianTransitionDigest {
            device: human.certificate.statement.device,
            epoch,
            successor: successor.id().unwrap(),
            verifier_state: state.digest().unwrap(),
            leak_ledger: rtk_crypto::sha256(b"ledger"),
            revocations: rtk_crypto::sha256(b"revocations"),
            policy: rtk_crypto::sha256(b"policy"),
        };
        let transition = VerifierTransition {
            successor: successor.clone(),
            state,
            custodians: vec![Signed::sign(digest, &device).unwrap()],
        };
        let vote = a
            .propose_verifier_transition(f.command(transition.clone()))
            .await
            .unwrap();
        assert_eq!(
            a.authorize_commit(request).await.unwrap_err().outcome(),
            Outcome::Fenced
        );
        assert_eq!(
            a.verifier_transition_vote(f.command(())).await.unwrap(),
            vote
        );
        members.push((f, a, transition, vote));
    }
    assert_eq!(members[0].2, members[1].2);
    let approvals: Vec<_> = members.iter().map(|member| member.3.clone()).collect();
    for (mut f, a, transition, _) in members {
        a.begin_verifier_transition(f.command(transition), approvals.clone())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn single_member_can_abort_an_uncommitted_transition_vote() {
    let template = prepare_handover(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        false,
    )
    .await;
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let vkey = SigningKey::generate(&mut f.rng, KeyClass::Verifier);
    f.verifier_keys
        .put_signing_key(VERIFIER_KEY, &vkey)
        .unwrap();
    let epoch = a
        .configure_verifier(f.command(configuration(&vkey)))
        .await
        .unwrap()
        .statement
        .epoch;
    let transition = VerifierTransition {
        successor: template.evidence.transition.successor.clone(),
        state: a.verifier_handover_state(f.command(())).await.unwrap(),
        custodians: vec![],
    };
    a.propose_verifier_transition(f.command(transition.clone()))
        .await
        .unwrap();
    a.abort_verifier_transition(f.command(transition.clone()))
        .await
        .unwrap();
    assert_eq!(a.verifier_epoch().await.unwrap().statement.epoch, epoch);
    assert_eq!(
        a.propose_verifier_transition(f.command(transition.clone()))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(
        a.verifier_transition_vote(f.command(()))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
}

#[tokio::test]
async fn three_members_cannot_use_a_transition_vote_and_keep_an_old_quorum() {
    let template = prepare_handover(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        false,
    )
    .await;
    let successor = template.evidence.transition.successor;
    let mut rng = rtk_crypto::SeededRng::from_u64(867);
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut rng, KeyClass::Verifier))
        .collect();
    let mut config = configuration(&keys[0]);
    config.bootstrap = false;
    config.quorum = 2;
    config.members = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            Signed::sign(
                VerifierDeclaration {
                    key: key.verifying_key(),
                    independence: facts(&format!("old-v-{i}")),
                    availability_commitment: "peer".into(),
                },
                key,
            )
            .unwrap()
        })
        .collect();
    let mut members = Vec::new();
    for key in &keys {
        let mut f = Fixture::new();
        let a = f
            .open(
                Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
                Arc::new(SqliteJournalStore::in_memory().unwrap()),
            )
            .await;
        let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
        f.verifier_keys.put_signing_key(VERIFIER_KEY, key).unwrap();
        let epoch = a
            .configure_verifier(f.command(config.clone()))
            .await
            .unwrap()
            .statement
            .epoch;
        let lease = a
            .takeover_cell(f.command(TakeoverCell {
                cell: CellId([30; 32]),
                device: human.certificate.statement.device,
                expected_token: Generation(0),
                ttl_epochs: 5,
                wall_expiry: Some(f.clock.now().saturating_add(DurationMs::from_hours(1))),
            }))
            .await
            .unwrap();
        let request = Signed::sign(
            CommitRequest {
                authorization: CommitAuthorization {
                    epoch,
                    cell: lease.statement.cell,
                    device: lease.statement.device,
                    token: lease.statement.token,
                    release: LogicalReleaseId([31; 32]),
                    predecessor: [0; 32],
                    commitment: [32; 32],
                },
            },
            &device,
        )
        .unwrap();
        let grant = a.authorize_commit(request.clone()).await.unwrap();
        members.push((f, a, human, device, request, grant, epoch));
    }
    let cmd = members[0].0.command(());
    let state = members[0].1.verifier_handover_state(cmd).await.unwrap();
    for (fixture, authority, ..) in members.iter_mut().skip(1) {
        let cmd = fixture.command(());
        assert_eq!(authority.verifier_handover_state(cmd).await.unwrap(), state);
    }
    let digest = CustodianTransitionDigest {
        device: members[0].2.certificate.statement.device,
        epoch: members[0].6,
        successor: successor.id().unwrap(),
        verifier_state: state.digest().unwrap(),
        leak_ledger: rtk_crypto::sha256(b"ledger"),
        revocations: rtk_crypto::sha256(b"revocations"),
        policy: rtk_crypto::sha256(b"policy"),
    };
    let transition = VerifierTransition {
        successor: successor.clone(),
        state: state.clone(),
        custodians: vec![Signed::sign(digest, &members[0].3).unwrap()],
    };
    let cmd = members[0].0.command(transition.clone());
    let vote_a = members[0].1.propose_verifier_transition(cmd).await.unwrap();
    let cmd = members[1].0.command(transition.clone());
    let vote_b = members[1].1.propose_verifier_transition(cmd).await.unwrap();
    // Ordinary client traffic after A's vote: A and C redeem release 31 with grants {A, C}.
    let request = members[0].4.clone();
    let receipt_a = members[0].1.redemption_receipt(request.clone()).await;
    let receipt_c = members[2].1.redemption_receipt(request.clone()).await;
    // The operator, holding votes {A, B}, commits transition-begin on B and then A.
    let approvals = vec![vote_a.clone(), vote_b.clone()];
    let cmd = members[1].0.command(transition.clone());
    let begin_b = members[1]
        .1
        .begin_verifier_transition(cmd, approvals.clone())
        .await;
    let imported = match &begin_b {
        Ok(head) => {
            let witnessed = witnessed_head(
                *head,
                &template.log,
                &template.witness_keys,
                members[1].0.clock.now(),
            );
            let cmd = members[1].0.command(witnessed);
            let evidence = members[1]
                .1
                .anchored_verifier_transition(cmd)
                .await
                .unwrap();
            let mut fresh = Fixture::new();
            let successor_member = fresh
                .open(
                    Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
                    Arc::new(SqliteJournalStore::in_memory().unwrap()),
                )
                .await;
            fresh
                .verifier_keys
                .put_signing_key(VERIFIER_KEY, &template.keys[1])
                .unwrap();
            let cmd = fresh.command(config.clone());
            successor_member
                .import_verifier_handover(cmd, evidence.clone(), evidence.transition.state.clone())
                .await
                .map(|_| ())
                .map_err(|e| e.outcome())
        }
        Err(e) => Err(e.outcome()),
    };
    let cmd = members[0].0.command(transition.clone());
    let begin_a = members[0]
        .1
        .begin_verifier_transition(cmd, approvals.clone())
        .await;
    // After B's durable, quorum-approved freeze, old-config members A and C authorize and
    // redeem a new release.
    let next = CommitAuthorization {
        release: LogicalReleaseId([42; 32]),
        predecessor: [32; 32],
        commitment: [33; 32],
        ..request.statement.authorization.clone()
    };
    let next_request = Signed::sign(
        CommitRequest {
            authorization: next.clone(),
        },
        &members[0].3,
    )
    .unwrap();
    let grant_a = members[0].1.authorize_commit(next_request.clone()).await;
    let grant_c = members[2].1.authorize_commit(next_request.clone()).await;
    let quorum_ok = match (&grant_a, &grant_c) {
        (Ok(a), Ok(c)) => verify_commit_quorum(&config, &next, &[a.clone(), c.clone()]).is_ok(),
        _ => false,
    };
    assert_eq!(receipt_a.unwrap_err().outcome(), Outcome::Fenced);
    let receipt_c = receipt_c.unwrap();
    begin_b.unwrap();
    begin_a.unwrap();
    imported.unwrap();
    assert_eq!(grant_a.unwrap_err().outcome(), Outcome::Fenced);
    // C can grant alone, but the old quorum cannot be formed or redeemed.
    grant_c.unwrap();
    assert!(!quorum_ok);
    assert_eq!(
        members[2]
            .1
            .redeem_commit_with_receipts(request.clone(), vec![receipt_c.clone()])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        members[2]
            .1
            .redeem_commit_with_receipts(request.clone(), vec![receipt_c.clone(), receipt_c])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}
struct Member {
    f: Fixture,
    a: Authority<SqlitePrimaryStore, SqliteJournalStore, rtk_crypto::MemoryKeyStore>,
    human: EnrollmentResult,
    device: SigningKey,
    epoch: VerifierEpoch,
    requests: Vec<Signed<CommitRequest>>,
    grants: Vec<Signed<CommitAuthorization>>,
}

async fn three_members(
    releases: &[(u8, u8, u8)],
) -> (
    Handover<SqlitePrimaryStore, SqliteJournalStore>,
    VerifierConfiguration,
    Vec<Member>,
) {
    let template = prepare_handover(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        false,
    )
    .await;
    let mut rng = rtk_crypto::SeededRng::from_u64(867);
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut rng, KeyClass::Verifier))
        .collect();
    let mut config = configuration(&keys[0]);
    config.bootstrap = false;
    config.quorum = 2;
    config.members = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            Signed::sign(
                VerifierDeclaration {
                    key: key.verifying_key(),
                    independence: facts(&format!("old-v-{i}")),
                    availability_commitment: "peer".into(),
                },
                key,
            )
            .unwrap()
        })
        .collect();
    let mut members = Vec::new();
    for key in &keys {
        let mut f = Fixture::new();
        let a = f
            .open(
                Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
                Arc::new(SqliteJournalStore::in_memory().unwrap()),
            )
            .await;
        let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
        f.verifier_keys.put_signing_key(VERIFIER_KEY, key).unwrap();
        let epoch = a
            .configure_verifier(f.command(config.clone()))
            .await
            .unwrap()
            .statement
            .epoch;
        let mut requests = vec![];
        let mut grants = vec![];
        let mut leases = std::collections::BTreeMap::new();
        for &(cell, release, commitment) in releases {
            if let std::collections::btree_map::Entry::Vacant(entry) = leases.entry(cell) {
                let lease = a
                    .takeover_cell(f.command(TakeoverCell {
                        cell: CellId([cell; 32]),
                        device: human.certificate.statement.device,
                        expected_token: Generation(0),
                        ttl_epochs: 5,
                        wall_expiry: Some(f.clock.now().saturating_add(DurationMs::from_hours(1))),
                    }))
                    .await
                    .unwrap();
                entry.insert(lease);
            }
            let lease = &leases[&cell];
            let request = Signed::sign(
                CommitRequest {
                    authorization: CommitAuthorization {
                        epoch,
                        cell: lease.statement.cell,
                        device: lease.statement.device,
                        token: lease.statement.token,
                        release: LogicalReleaseId([release; 32]),
                        predecessor: [0; 32],
                        commitment: [commitment; 32],
                    },
                },
                &device,
            )
            .unwrap();
            grants.push(a.authorize_commit(request.clone()).await.unwrap());
            requests.push(request);
        }
        members.push(Member {
            f,
            a,
            human,
            device,
            epoch,
            requests,
            grants,
        });
    }
    (template, config, members)
}

fn transition_for(
    member: &Member,
    successor: &VerifierConfiguration,
    state: &VerifierHandoverState,
) -> VerifierTransition {
    let digest = CustodianTransitionDigest {
        device: member.human.certificate.statement.device,
        epoch: member.epoch,
        successor: successor.id().unwrap(),
        verifier_state: state.digest().unwrap(),
        leak_ledger: rtk_crypto::sha256(b"ledger"),
        revocations: rtk_crypto::sha256(b"revocations"),
        policy: rtk_crypto::sha256(b"policy"),
    };
    VerifierTransition {
        successor: successor.clone(),
        state: state.clone(),
        custodians: vec![Signed::sign(digest, &member.device).unwrap()],
    }
}

/// Old grants cannot redeem after a quorum freeze; the successor imports the expired release.
#[tokio::test]
async fn probe_r4_nonvoter_redeems_after_durable_freeze() {
    let (template, config, mut m) = three_members(&[(30, 31, 32), (40, 50, 52)]).await;
    let successor = template.evidence.transition.successor.clone();
    let cmd = m[0].f.command(());
    let state = m[0].a.verifier_handover_state(cmd).await.unwrap();
    let transition = transition_for(&m[0], &successor, &state);
    let cmd = m[0].f.command(transition.clone());
    let vote_a = m[0].a.propose_verifier_transition(cmd).await.unwrap();
    let cmd = m[1].f.command(transition.clone());
    let vote_b = m[1].a.propose_verifier_transition(cmd).await.unwrap();
    let cmd = m[1].f.command(transition.clone());
    let head = m[1]
        .a
        .begin_verifier_transition(cmd, vec![vote_a, vote_b])
        .await
        .unwrap();
    // After B's durable, quorum-approved transition-begin (digest: release 50 expired),
    // the custodian asks C to redeem release 50 with pre-vote grants {A, C}.
    let quorum = vec![m[0].grants[1].clone(), m[2].grants[1].clone()];
    let request = m[0].requests[1].clone();
    let redeemed = m[2]
        .a
        .redeem_commit(request, quorum)
        .await
        .map(|r| r.statement.authorization.release)
        .map_err(|e| e.outcome());
    let witnessed = witnessed_head(
        head,
        &template.log,
        &template.witness_keys,
        m[1].f.clock.now(),
    );
    let cmd = m[1].f.command(witnessed);
    let evidence = m[1].a.anchored_verifier_transition(cmd).await.unwrap();
    let listed_expired = evidence.transition.state.releases.iter().any(|r| {
        matches!(r, VerifierReleaseState::Expired(a) if a.release == LogicalReleaseId([50; 32]))
    });
    let mut fresh = Fixture::new();
    let successor_member = fresh
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    fresh
        .verifier_keys
        .put_signing_key(VERIFIER_KEY, &template.keys[1])
        .unwrap();
    let cmd = fresh.command(config.clone());
    let imported = successor_member
        .import_verifier_handover(cmd, evidence.clone(), evidence.transition.state.clone())
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    assert_eq!(redeemed, Err(Outcome::PolicyDenied));
    assert!(listed_expired);
    assert_eq!(imported, Ok(()));
}

/// A vote remains binding while the other two members continue through receipt quorums.
#[tokio::test]
async fn probe_r4_vote_wedge() {
    let (template, _config, mut m) = three_members(&[(30, 31, 32)]).await;
    let successor = template.evidence.transition.successor.clone();
    let cmd = m[0].f.command(());
    let state = m[0].a.verifier_handover_state(cmd).await.unwrap();
    let transition = transition_for(&m[0], &successor, &state);
    let cmd = m[0].f.command(transition.clone());
    let vote_a = m[0].a.propose_verifier_transition(cmd).await.unwrap();
    // Ordinary traffic on B and C before they vote: a new release is authorized there.
    let mut fresh_request = m[1].requests[0].statement.clone();
    fresh_request.authorization.release = LogicalReleaseId([60; 32]);
    fresh_request.authorization.commitment = [61; 32];
    let fresh_request = Signed::sign(fresh_request, &m[1].device).unwrap();
    let g_b = m[1]
        .a
        .authorize_commit(fresh_request.clone())
        .await
        .unwrap();
    let g_c = m[2]
        .a
        .authorize_commit(fresh_request.clone())
        .await
        .unwrap();
    let cmd = m[1].f.command(transition.clone());
    let vote_b = m[1]
        .a
        .propose_verifier_transition(cmd)
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    let cmd = m[0].f.command(transition.clone());
    let abort = m[0]
        .a
        .abort_verifier_transition(cmd)
        .await
        .map_err(|e| e.outcome());
    let cmd = m[0].f.command(transition.clone());
    let begin_alone = m[0]
        .a
        .begin_verifier_transition(cmd, vec![vote_a.clone()])
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    let grant_a = m[0]
        .a
        .authorize_commit(fresh_request.clone())
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    // B and C remain a live quorum. Grants alone are refused; redemption receipts succeed.
    assert_eq!(
        m[1].a
            .redeem_commit(fresh_request.clone(), vec![g_b, g_c])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let receipt_b = m[1]
        .a
        .redemption_receipt(fresh_request.clone())
        .await
        .unwrap();
    let receipt_c = m[2]
        .a
        .redemption_receipt(fresh_request.clone())
        .await
        .unwrap();
    let redeemed = m[1]
        .a
        .redeem_commit_with_receipts(fresh_request, vec![receipt_b, receipt_c])
        .await;
    let cmd = m[0].f.command(());
    let a_state = m[0]
        .a
        .verifier_handover_state(cmd)
        .await
        .map(|_| ())
        .map_err(|e| e.outcome());
    assert_eq!(vote_b, Err(Outcome::CasConflict));
    assert_eq!(abort, Err(Outcome::Fenced));
    assert_eq!(begin_alone, Err(Outcome::PolicyDenied));
    assert_eq!(grant_a, Err(Outcome::Fenced));
    assert_eq!(a_state, Err(Outcome::Fenced));
    assert_eq!(
        redeemed.unwrap().statement.authorization.release,
        LogicalReleaseId([60; 32])
    );
}
