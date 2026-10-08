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
    f.keys.put_signing_key(VERIFIER_KEY, &vkey).unwrap();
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
    f.keys.advance_state_counter().unwrap();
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
