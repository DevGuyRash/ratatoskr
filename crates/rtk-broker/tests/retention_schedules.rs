//! Durable broker retention schedules, startup isolation and deadline recovery (PRD §8.1,
//! §8.3–§8.5, §19; spec 08 §2.3–§2.8). Real TLS and stores, with controlled time and faults.

mod common;

use common::counting::Counting;
use common::*;
use rtk_env::{Clock, ManualClock};
use rtk_proto::{Scope, SendAccepted};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{DurationMs, HasOutcome, Outcome, Seq, SpaceId};
use std::sync::Arc;

// Store failpoints are process-wide, so these scenarios must not overlap.
static STORE_FAULTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn restart(
    env: &Env,
    primary: &Counting<SqlitePrimaryStore>,
    authority: &Counting<SqliteJournalStore>,
    options: Start,
) -> Result<TestBroker, rtk_broker::BrokerError> {
    env.run(
        primary.clone(),
        authority.clone(),
        Counting::new(SqliteJournalStore::open(env.path("evidence.db")).unwrap()),
        options,
        false,
        env.seed,
        "state",
        None,
    )
    .await
}

async fn send_at(owner: &mut Client, space: SpaceId, at: rtk_types::Timestamp) -> SendAccepted {
    let header = altered_header(&owner.id, space, &Spec::text(), b"scheduled body", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime { at }]);
    });
    open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"scheduled body"))
            .await,
    )
    .unwrap()
}

async fn advance(clock: &ManualClock, https: &Https, seconds: u64) {
    assert_eq!(
        https.request("GET", "/r", Vec::new(), &[]).await.status,
        200
    );
    clock.advance(DurationMs::from_secs(seconds));
    tokio::time::advance(std::time::Duration::from_millis(seconds * 1000 + 1)).await;
    assert_eq!(
        https.request("GET", "/r", Vec::new(), &[]).await.status,
        200
    );
}

async fn erased(env: &Env, space: SpaceId, seq: Seq) -> bool {
    env.query_count(
        Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=1 AND length(ciphertext)=0",
        &[
            SqlParam::Bytes(space.as_bytes().to_vec()),
            SqlParam::Int(seq.0.try_into().unwrap()),
        ],
    )
    .await == 1
}

async fn assert_erased(env: &Env, space: SpaceId, seq: Seq) {
    let until = std::time::Instant::now() + WAIT;
    while !erased(env, space, seq).await {
        assert!(
            std::time::Instant::now() < until,
            "the due body was not erased"
        );
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_bad_legacy_space_is_retried_without_stopping_the_broker() {
    let _exclusive = STORE_FAULTS.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, primary, authority) = counting::start(&env, options()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let first = create_space(&mut owner).await;
    let second = create_space(&mut owner).await;
    let (healthy, bad) = (first.min(second), first.max(second));
    let at = clock.now().saturating_add(DurationMs::from_secs(900));
    let bad_message = send_at(&mut owner, bad, at).await;
    owner.close().await;
    broker.stop().await;
    assert_eq!(
        env.execute(
            Db::Primary,
            "DELETE FROM registers WHERE space_id=$1 AND value=$2",
            &[
                SqlParam::Bytes(bad.as_bytes().to_vec()),
                SqlParam::Bytes(rtk_codec::to_vec(&Some(at)).unwrap())
            ],
        )
        .await,
        1
    );
    env.execute(
        Db::Primary,
        "UPDATE space_log SET ciphertext=$1 WHERE space_id=$2 AND seq=$3",
        &[
            SqlParam::Bytes(vec![255]),
            SqlParam::Bytes(bad.as_bytes().to_vec()),
            SqlParam::Int(bad_message.annotation.statement.seq.0.try_into().unwrap()),
        ],
    )
    .await;
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap_or_else(|e| panic!("a bad space stopped the broker: {e}"));
    let baseline = broker.running.tasks();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    send_text(&mut owner, healthy, 0, b"healthy space still serves").await;
    owner.close().await;
    let https = Https::new(broker.addr, &env.ca);
    let scope = Scope::Space(bad);
    let before = primary.apply_calls(scope);
    rtk_testkit::with_paused_time(async {
        for (attempt, delay) in [1, 2, 4].into_iter().enumerate() {
            advance(&clock, &https, delay).await;
            let until = std::time::Instant::now() + WAIT;
            while primary.apply_calls(scope) < before + attempt + 1
                || broker.running.tasks() > baseline + 2
            {
                assert!(
                    std::time::Instant::now() < until,
                    "retry {attempt} did not complete ({} apply calls)",
                    primary.apply_calls(scope) - before
                );
                tokio::task::yield_now().await;
            }
        }
        for _ in 0..7 {
            advance(&clock, &https, 1).await;
            assert_eq!(
                primary.apply_calls(scope),
                before + 3,
                "the bad space must back off for eight seconds"
            );
        }
    })
    .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    assert_eq!(
        refused(
            &owner
                .call(&rtk_proto::CursorRead {
                    space: bad,
                    after: Seq(0),
                    max: 1
                })
                .await
        ),
        Outcome::Malformed
    );
    send_text(&mut owner, healthy, 0, b"healthy after retries").await;
    owner.close().await;
    broker.stop().await;
}

#[tokio::test]
async fn a_failed_retention_scope_listing_fails_start_and_releases_the_listener() {
    let _exclusive = STORE_FAULTS.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let primary = Counting::new(SqlitePrimaryStore::open(env.path("primary.db")).unwrap());
    let authority = Counting::new(SqliteJournalStore::open(env.path("authority.db")).unwrap());
    // Restore can inspect the journal. Subsequent discovery, including retention's
    // required listing, fails; no single space can be blamed for an incomplete list.
    authority.fail_scopes_after(1);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let result = restart(
        &env,
        &primary,
        &authority,
        Start {
            listen: Some(addr),
            ..Start::default()
        },
    )
    .await;
    match result {
        Err(error) => assert_eq!(error.outcome(), Outcome::JournalUnavailable),
        Ok(broker) => {
            broker.stop().await;
            panic!("startup served without discovering its retention scopes");
        }
    }
    let released = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed startup retained its listener");
    drop(released);
    let broker = env
        .start(Start {
            listen: Some(addr),
            ..Start::default()
        })
        .await;
    assert_eq!(
        Https::new(addr, &env.ca)
            .request("GET", "/r", Vec::new(), &[])
            .await
            .status,
        200
    );
    broker.stop().await;
}
