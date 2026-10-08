mod common;
#[path = "../../rtk-store-pg/tests/support/mod.rs"]
mod pg_tls;

use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{dropbox::*, gateway::PostRequest, machine::*, serving::*, *};
use rtk_proto::{BrokerId, DeviceCertificate, Scope, Signed};
use rtk_store::*;
use rtk_types::*;
use std::time::Duration;

// Each regression runs through the public broker API on both real storage backends.
macro_rules! both_backends {
    ($name:ident, |$store:ident, $broker:ident, $clock:ident| $body:block) => {
        #[test]
        fn $name() {
            async fn exercise<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
                let $clock = rtk_env::ManualClock::new(NOW);
                let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
                primary
                    .advance_generation(space(), lease.generation, lease.holder)
                    .await
                    .unwrap();
                journal
                    .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
                    .await
                    .unwrap();
                let pending = PendingDeposits::default();
                let $store = LinkStore {
                    primary,
                    authority: journal,
                    space: space(),
                    lease,
                    restore: &RestoreDecision::Serve,
                    clock: &$clock,
                    pending_deposits: &pending,
                    apply: apply_authority::<P::ApplyTxn>,
                };
                let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
                let $broker = BrokerSigner {
                    id: lease.holder,
                    key: &key,
                    compute: pool(),
                };
                tokio::time::timeout(Duration::from_secs(10), async $body)
                    .await
                    .expect("deposit regression must complete without a stalled screen");
            }
            // Match serving.rs: PostgreSQL's TLS constructor needs a larger debug stack.
            std::thread::Builder::new()
                .name(stringify!($name).into())
                .stack_size(8 * 1024 * 1024)
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            exercise(
                                &SqlitePrimaryStore::in_memory().unwrap(),
                                &SqliteJournalStore::in_memory().unwrap(),
                            )
                            .await;
                            let mut cluster = rtk_testkit::PgCluster::start()
                                .await
                                .expect("PostgreSQL is required");
                            let database = cluster.create_database().await;
                            let tls = pg_tls::TlsPools::configure(&mut cluster).await;
                            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(
                                tls.pool(cluster.config(&database), 4),
                            )
                            .await
                            .unwrap();
                            let journal = rtk_store_pg::PostgresJournalStore::from_pool(
                                tls.pool(cluster.config(&database), 4),
                                &primary,
                            )
                            .await
                            .unwrap();
                            exercise(&primary, &journal).await;
                        })
                })
                .unwrap()
                .join()
                .unwrap();
        }
    };
}

both_backends!(
    expired_gateway_post_never_reaches_screening,
    |store, broker, clock| {
        let (claim, certificate, deposit, declaration) = gateway_post(&store, 181, 3).await;
        let screened = screened_deposit(&declaration, &deposit);
        let screens = std::cell::Cell::new(0);
        // Equality expires a claim, even while its link remains live.
        for expiry in [NOW, Timestamp::from_millis(NOW.as_millis() - 1)] {
            let claim = Signed::sign(
                PostRequest {
                    expiry,
                    ..claim.statement.clone()
                },
                &signer(),
            )
            .unwrap();
            let result = store
                .deposit_gateway(
                    claim,
                    certificate.clone(),
                    &deposit,
                    |_, _| async {
                        screens.set(screens.get() + 1);
                        Ok(screened.clone())
                    },
                    ready_facts(&facts()),
                    &broker,
                )
                .await;
            assert_eq!(result.unwrap_err().outcome(), Outcome::NotFound);
            assert_eq!(screens.get(), 0);
            assert_eq!(
                store.inspect(declaration.link).await.unwrap().redemptions(),
                0
            );
            assert!(
                store
                    .deposit_outbox(declaration.link, 1)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
);

both_backends!(
    gateway_post_expiring_during_screening_is_not_committed,
    |store, broker, clock| {
        let (claim, certificate, deposit, declaration) = gateway_post(&store, 182, 3).await;
        let expiry = NOW.saturating_add(DurationMs::from_mins(1));
        assert!(expiry < declaration.expiry);
        let claim = Signed::sign(
            PostRequest {
                expiry,
                ..claim.statement
            },
            &signer(),
        )
        .unwrap();
        let screened = screened_deposit(&declaration, &deposit);
        let screens = std::cell::Cell::new(0);
        let result = store
            .deposit_gateway(
                claim,
                certificate,
                &deposit,
                |_, _| async {
                    screens.set(screens.get() + 1);
                    clock.set(expiry);
                    Ok(screened)
                },
                ready_facts(&facts()),
                &broker,
            )
            .await;
        assert_eq!(result.unwrap_err().outcome(), Outcome::NotFound);
        assert_eq!(screens.get(), 1);
        let row = store.inspect(declaration.link).await.unwrap();
        assert_eq!(row.state(expiry), State::Live);
        assert_eq!(row.redemptions(), 0);
        assert!(
            store
                .deposit_outbox(declaration.link, 1)
                .await
                .unwrap()
                .is_none()
        );
    }
);

async fn gateway_post<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    n: u8,
    uses: u32,
) -> (Signed<PostRequest>, DeviceCertificate, Deposit, Declaration) {
    let mut s = spec(n, LinkLevel::L3, LinkVerb::Post);
    s.uses = Some(uses);
    let live = activate(s).0;
    let declaration = live.declaration().clone();
    let credential = GatewayCredential::generate(&mut SeededRng::from_u64(n.into()));
    store
        .create(
            NewLink::new(live, None, Some(credential.verifier())).unwrap(),
            vec![1],
        )
        .await
        .unwrap();
    let deposit = Deposit::seal_external(&declaration, b"gateway deposit regression").unwrap();
    let claim = PostRequest {
        request: RequestId::from_bytes([n; 16]),
        link: declaration.link,
        space: declaration.space,
        deposit_digest: deposit.digest().unwrap(),
        expiry: declaration.expiry,
        ip: IpClass::Public,
    };
    let certificate = DeviceCertificate {
        principal: declaration.gateway.as_ref().unwrap().principal,
        ..certificate()
    };
    (
        Signed::sign(claim, &signer()).unwrap(),
        certificate,
        deposit,
        declaration,
    )
}

both_backends!(
    pending_deposit_does_not_reserve_another_link,
    |store, broker, clock| {
        let (a, a_cert, a_deposit, a_declaration) = gateway_post(&store, 190, 1).await;
        let (b, b_cert, b_deposit, b_declaration) = gateway_post(&store, 191, 1).await;
        let a_screened = screened_deposit(&a_declaration, &a_deposit);
        let b_screened = screened_deposit(&b_declaration, &b_deposit);
        let (started, waiting) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let a_post = store.deposit_gateway(
            a,
            a_cert,
            &a_deposit,
            |_, _| async {
                started.send(()).unwrap();
                released.await.unwrap();
                Ok(a_screened)
            },
            ready_facts(&facts()),
            &broker,
        );
        let b_post = async {
            waiting.await.unwrap();
            let result = store
                .deposit_gateway(
                    b,
                    b_cert,
                    &b_deposit,
                    |_, _| async { Ok(b_screened) },
                    ready_facts(&facts()),
                    &broker,
                )
                .await;
            release.send(()).unwrap();
            result
        };
        let (a_result, b_result) = tokio::join!(a_post, b_post);
        assert_eq!(b_result.unwrap().statement.redemption, 1);
        assert_eq!(a_result.unwrap().statement.redemption, 1);
        for link in [a_declaration.link, b_declaration.link] {
            assert_eq!(store.inspect(link).await.unwrap().redemptions(), 1);
            assert!(store.deposit_outbox(link, 1).await.unwrap().is_some());
            assert!(store.deposit_outbox(link, 2).await.unwrap().is_none());
        }
    }
);

both_backends!(
    concurrent_identical_gateway_posts_redeem_once,
    |store, broker, clock| {
        let (claim, certificate, deposit, declaration) = gateway_post(&store, 180, 3).await;
        let screened = screened_deposit(&declaration, &deposit);
        let both_screening = tokio::sync::Barrier::new(2);
        let screen = |_, _| async {
            // Both requests have passed admission before either may commit a redemption.
            both_screening.wait().await;
            Ok(screened.clone())
        };
        let post = || {
            store.deposit_gateway(
                claim.clone(),
                certificate.clone(),
                &deposit,
                &screen,
                ready_facts(&facts()),
                &broker,
            )
        };
        let (first, second) = tokio::join!(post(), post());
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        for result in [first, second] {
            match result {
                Ok(permit) => {
                    permit.verify(&broker.key.verifying_key()).unwrap();
                    assert_eq!(permit.statement.request, claim.statement);
                    assert_eq!(permit.statement.redemption, 1);
                }
                Err(error) => assert_eq!(error.outcome(), Outcome::NotFound),
            }
        }
        assert_eq!(
            store.inspect(declaration.link).await.unwrap().redemptions(),
            1
        );
        assert!(
            store
                .deposit_outbox(declaration.link, 1)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .deposit_outbox(declaration.link, 2)
                .await
                .unwrap()
                .is_none()
        );
    }
);
