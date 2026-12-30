//! Durable broker retention schedules, startup isolation and deadline recovery (PRD §8.1, §8.3–§8.5, §19; spec 08 §2.3–§2.8). Real TLS and stores, with controlled time and faults.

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
        "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned AND length(ciphertext)=0",
        &[
            SqlParam::Bytes(space.as_bytes().to_vec()),
            SqlParam::Int(seq.0.try_into().unwrap()),
        ],
    )
    .await == 1
}

async fn assert_erased(env: &Env, space: SpaceId, seq: Seq) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !erased(env, space, seq).await {
        assert!(
            std::time::Instant::now() < until,
            "the due body was not erased"
        );
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_startup_seed_cannot_delay_a_live_actors_earlier_burn() {
    let _exclusive = STORE_FAULTS.lock().await;
    startup_overlap(true).await;
}

#[tokio::test]
async fn a_stopping_actor_keeps_its_earlier_deadline_after_a_startup_overlap() {
    let _exclusive = STORE_FAULTS.lock().await;
    startup_overlap(false).await;
}

async fn startup_overlap(live: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, primary, authority) = counting::start(&env, options()).await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    send_at(
        &mut owner,
        space,
        clock
            .now()
            .saturating_add(DurationMs::from_secs(10 * 86_400)),
    )
    .await;
    owner.close().await;
    broker.stop().await;
    let addr = {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        socket.local_addr().unwrap()
    };
    // Before it listens, a start asks each space whether a restore closed it. The read after that
    // is the seed's.
    let (asked, answer) = primary.hold_next_register_read(space);
    let starting = restart(
        &env,
        &primary,
        &authority,
        Start {
            listen: Some(addr),
            ..options()
        },
    );
    let reconnect = async {
        asked.await.unwrap();
        let (seen, release) = primary.hold_next_register_read(space);
        answer.send(()).unwrap();
        seen.await.unwrap();
        let connect_and_send = async {
            let mut owner = Client::connect(addr, &env.ca, &id).await;
            // Cursor reads load the existing actor before the stalled seed is released.
            owner
                .call(&rtk_proto::CursorRead {
                    space,
                    after: Seq(0),
                    max: 1,
                })
                .await;
            resume(&mut owner, space, 0).await;
            let accepted = send_at(
                &mut owner,
                space,
                clock.now().saturating_add(DurationMs::from_secs(600)),
            )
            .await;
            (owner, accepted)
        };
        // A correctly ordered startup has bound its listener but is not serving yet.
        // Release the seed after a timeout in that case and connect once start can finish.
        tokio::pin!(connect_and_send);
        let connected =
            tokio::time::timeout(std::time::Duration::from_secs(5), &mut connect_and_send).await;
        release.send(()).unwrap();
        match connected {
            Ok(client) => client,
            Err(_) => connect_and_send.await,
        }
    };
    let (broker, (owner, accepted)) = tokio::join!(starting, reconnect);
    let broker = broker.unwrap();
    let https = Https::new(addr, &env.ca);
    if live {
        rtk_testkit::with_paused_time(async {
            advance(&clock, &https, 604).await;
            assert_erased(&env, space, accepted.annotation.statement.seq).await;
        })
        .await;
        owner.close().await;
    } else {
        owner.close().await;
        rtk_testkit::with_paused_time(async {
            advance(&clock, &https, 302).await;
            let until = std::time::Instant::now() + WAIT;
            while broker.running.tasks() > baseline {
                assert!(
                    std::time::Instant::now() < until,
                    "the unwatched actor did not stop"
                );
                tokio::task::yield_now().await;
            }
            advance(&clock, &https, 302).await;
            assert_erased(&env, space, accepted.annotation.statement.seq).await;
        })
        .await;
    }
    broker.stop().await;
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

#[tokio::test]
async fn a_stopping_actor_preserves_a_registered_retention_backoff() {
    let _exclusive = STORE_FAULTS.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    send_at(
        &mut owner,
        space,
        clock.now().saturating_add(DurationMs::from_secs(10)),
    )
    .await;
    resume(&mut owner, space, 0).await;
    let scope = Scope::Space(space);
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        let failed = primary.fail_applies(scope, Outcome::JournalUnavailable, 100);
        advance(&clock, &https, 10).await;
        failed.await.unwrap();
        owner.close().await;
        // Advance to each retry instead of opening two TLS connections per idle second.
        // The last failure at +253s schedules the next attempt at +313s.
        let mut calls = primary.apply_calls(scope);
        for delay in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
            if delay > 1 {
                advance(&clock, &https, delay - 1).await;
                assert_eq!(
                    primary.apply_calls(scope),
                    calls,
                    "early retry before {delay}s"
                );
            }
            advance(&clock, &https, 1).await;
            calls += 1;
            let until = std::time::Instant::now() + WAIT;
            while primary.apply_calls(scope) < calls {
                assert!(
                    std::time::Instant::now() < until,
                    "missing retention retry after {delay}s"
                );
                tokio::task::yield_now().await;
            }
            assert_eq!(primary.apply_calls(scope), calls);
        }
        advance(&clock, &https, 56).await;
        assert_eq!(primary.apply_calls(scope), calls);
        advance(&clock, &https, 2).await;
        let until = std::time::Instant::now() + WAIT;
        while broker.running.tasks() > baseline {
            assert!(
                std::time::Instant::now() < until,
                "the failing actor did not stop"
            );
            tokio::task::yield_now().await;
        }
        advance(&clock, &https, 1).await;
        assert_eq!(
            primary.apply_calls(scope),
            calls,
            "stopping must retain the retry due at +313s instead of waking at the old burn deadline"
        );
    })
    .await;
    broker.stop().await;
}

async fn assert_no_startup_actor(
    env: &Env,
    broker: &TestBroker,
    primary: &Counting<SqlitePrimaryStore>,
    clock: &ManualClock,
    head: rtk_proto::JournalHead,
    calls: usize,
) {
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..5 {
            advance(clock, &https, 1).await;
        }
        tokio::time::advance(std::time::Duration::from_millis(500)).await;
        assert_eq!(
            https.request("GET", "/r", Vec::new(), &[]).await.status,
            200
        );
        assert_eq!(
            primary.apply_calls(head.scope),
            calls,
            "a future deadline must not load an actor, take a lease or open an apply transaction"
        );
        assert_eq!(
            env.journal_head(Db::Authority, head.scope).await,
            head,
            "a future deadline must not publish an authority head"
        );
    })
    .await;
}

#[tokio::test]
async fn a_restart_does_not_load_a_space_before_its_stored_deadline() {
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
    let space = create_space(&mut owner).await;
    send_at(
        &mut owner,
        space,
        clock.now().saturating_add(DurationMs::from_secs(900)),
    )
    .await;
    owner.close().await;
    broker.stop().await;
    let head = env.journal_head(Db::Authority, Scope::Space(space)).await;
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap();
    let calls = primary.apply_calls(head.scope);
    assert_no_startup_actor(&env, &broker, &primary, &clock, head, calls).await;
    broker.stop().await;
}

#[tokio::test]
async fn a_send_persists_its_deadline_without_a_policy_change_before_restart() {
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
    let space = create_space(&mut owner).await;
    let accepted = send_at(
        &mut owner,
        space,
        clock.now().saturating_add(DurationMs::from_secs(900)),
    )
    .await;
    owner.close().await;
    broker.stop().await;
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap();
    rtk_testkit::with_paused_time(async {
        advance(&clock, &Https::new(broker.addr, &env.ca), 17 * 60).await;
        assert_erased(&env, space, accepted.annotation.statement.seq).await;
    })
    .await;
    broker.stop().await;
}

async fn set_ceiling(owner: &mut Client, space: SpaceId, ceiling: u64) -> rtk_proto::Frame {
    let mut policy = rtk_broker::SpacePolicy::new_private(owner.id.principal);
    policy.generation = rtk_types::Generation(2);
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: rtk_broker::wire::PolicyChange { space, policy },
        retention: rtk_types::RetentionClass::new(
            DurationMs::ZERO,
            Some(DurationMs::from_secs(ceiling)),
        )
        .unwrap(),
    };
    owner
        .call_frame(rtk_proto::Frame {
            cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            op: "retention.policy".into(),
            corr: 902,
            body: rtk_codec::to_vec(&rtk_proto::Signed::sign(change, &owner.id.key).unwrap())
                .unwrap(),
        })
        .await
}

#[tokio::test]
async fn a_ceiling_tightening_burns_a_live_message_at_one_hundred_seconds() {
    let _exclusive = STORE_FAULTS.lock().await;
    ceiling_change(Some(900), false).await;
}

#[tokio::test]
async fn a_ceiling_tightening_burns_a_dormant_message_at_four_hundred_seconds() {
    let _exclusive = STORE_FAULTS.lock().await;
    ceiling_change(Some(900), true).await;
}

#[tokio::test]
async fn a_ceiling_added_to_a_live_message_schedules_its_burn() {
    let _exclusive = STORE_FAULTS.lock().await;
    ceiling_change(None, false).await;
}

#[tokio::test]
async fn a_ceiling_added_to_a_dormant_message_schedules_its_burn() {
    let _exclusive = STORE_FAULTS.lock().await;
    ceiling_change(None, true).await;
}

async fn ceiling_change(initial: Option<u64>, dormant: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let (broker, _, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"ceiling body", |h| {
        h.retention_class =
            rtk_types::RetentionClass::new(DurationMs::ZERO, initial.map(DurationMs::from_secs))
                .unwrap();
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"ceiling body"))
            .await,
    )
    .unwrap();
    let ceiling = if dormant { 400 } else { 100 };
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(
        &set_ceiling(&mut owner, space, ceiling).await,
    )
    .unwrap();
    let deadline = clock.now().saturating_add(DurationMs::from_secs(ceiling));
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM registers WHERE space_id=$1 AND value=$2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Bytes(rtk_codec::to_vec(&Some(deadline)).unwrap())
            ],
        )
        .await,
        1,
        "a policy change must durably schedule its retained message at the new ceiling"
    );
    let https = Https::new(broker.addr, &env.ca);
    if dormant {
        owner.close().await;
        rtk_testkit::with_paused_time(async {
            advance(&clock, &https, 302).await;
            let until = std::time::Instant::now() + WAIT;
            while broker.running.tasks() > baseline {
                assert!(
                    std::time::Instant::now() < until,
                    "the ceiling-changed actor did not stop"
                );
                tokio::task::yield_now().await;
            }
            assert!(!erased(&env, space, accepted.annotation.statement.seq).await);
            advance(&clock, &https, 102).await;
            assert_erased(&env, space, accepted.annotation.statement.seq).await;
        })
        .await;
    } else {
        rtk_testkit::with_paused_time(async {
            advance(&clock, &https, 104).await;
            assert_erased(&env, space, accepted.annotation.statement.seq).await;
        })
        .await;
        owner.close().await;
    }
    broker.stop().await;
}

#[tokio::test]
async fn a_completed_scan_persists_the_later_deadline_before_restart() {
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
    let space = create_space(&mut owner).await;
    let early = send_at(
        &mut owner,
        space,
        clock.now().saturating_add(DurationMs::from_secs(100)),
    )
    .await;
    let later = send_at(
        &mut owner,
        space,
        clock
            .now()
            .saturating_add(DurationMs::from_secs(10 * 86_400)),
    )
    .await;
    rtk_testkit::with_paused_time(async {
        advance(&clock, &Https::new(broker.addr, &env.ca), 104).await;
        assert_erased(&env, space, early.annotation.statement.seq).await;
        // A public actor command waits behind the entire scan, including its schedule write.
        assert!(matches!(
            broker
                .running
                .delivery_outcome(early.annotation.statement.message_ref(), id.device)
                .await,
            Some(
                rtk_retention::copy::CopyState::Burned
                    | rtk_retention::copy::CopyState::BurnedBeforeDelivery
            )
        ));
    })
    .await;
    assert!(!erased(&env, space, later.annotation.statement.seq).await);
    owner.close().await;
    broker.stop().await;
    let head = env.journal_head(Db::Authority, Scope::Space(space)).await;
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap();
    let calls = primary.apply_calls(head.scope);
    assert_no_startup_actor(&env, &broker, &primary, &clock, head, calls).await;
    broker.stop().await;
}

#[tokio::test]
async fn a_writable_legacy_actor_load_persists_its_derived_deadline() {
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
    let space = create_space(&mut owner).await;
    let at = clock.now().saturating_add(DurationMs::from_secs(900));
    let accepted = send_at(&mut owner, space, at).await;
    owner.close().await;
    broker.stop().await;
    let params = [
        SqlParam::Bytes(space.as_bytes().to_vec()),
        SqlParam::Bytes(rtk_codec::to_vec(&Some(at)).unwrap()),
    ];
    assert_eq!(
        env.execute(
            Db::Primary,
            "DELETE FROM registers WHERE space_id=$1 AND value=$2",
            &params
        )
        .await,
        1
    );
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap();
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM registers WHERE space_id=$1 AND value=$2",
            &params
        )
        .await,
        0,
        "startup derives legacy deadlines without taking a write fence"
    );
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    assert!(
        Item::from_frame(
            &owner
                .call(&rtk_proto::CursorRead {
                    space,
                    after: Seq(accepted.annotation.statement.seq.0 - 1),
                    max: 1
                })
                .await
        )
        .is_some()
    );
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM registers WHERE space_id=$1 AND value=$2",
            &params
        )
        .await,
        1,
        "a successful writable load persists the legacy schedule once"
    );
    owner.close().await;
    broker.stop().await;
    let head = env.journal_head(Db::Authority, Scope::Space(space)).await;
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap();
    let calls = primary.apply_calls(head.scope);
    assert_no_startup_actor(&env, &broker, &primary, &clock, head, calls).await;
    broker.stop().await;
}

#[tokio::test]
async fn an_ambiguous_send_commit_cannot_lose_an_earlier_durable_deadline() {
    let _exclusive = STORE_FAULTS.lock().await;
    send_commit_recovery("sequenced.after_commit", false).await;
}

#[tokio::test]
async fn a_reported_post_commit_error_cannot_lose_an_earlier_deadline() {
    let _exclusive = STORE_FAULTS.lock().await;
    send_commit_recovery("broker.after_send_commit", false).await;
}

#[tokio::test]
async fn an_ambiguous_commit_and_failed_deadline_read_preserve_recovery_and_outcome() {
    let _exclusive = STORE_FAULTS.lock().await;
    send_commit_recovery("sequenced.after_commit", true).await;
}

async fn send_commit_recovery(boundary: &str, read_failure: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, primary, authority) = counting::start(&env, options()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    send_at(
        &mut owner,
        space,
        clock
            .now()
            .saturating_add(DurationMs::from_secs(10 * 86_400)),
    )
    .await;
    let header = altered_header(&id, space, &Spec::text(), b"ambiguous body", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(600)),
        }]);
    });
    let short = message_with(header, space, 0, b"ambiguous body");
    if read_failure {
        primary.fail_next_register_read(space);
    }
    rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
    let response = owner.call(&short).await;
    rtk_env::failpoints::remove(boundary);
    assert_eq!(refused(&response), Outcome::OutcomeUnknown { reason: None });
    let accepted: SendAccepted = open_or_refusal(&owner.call(&short).await).unwrap();
    assert!(accepted.deduplicated);
    let later = send_at(
        &mut owner,
        space,
        clock.now().saturating_add(DurationMs::from_secs(900)),
    )
    .await;
    owner.close().await;
    broker.stop().await;
    let broker = restart(&env, &primary, &authority, options())
        .await
        .unwrap();
    rtk_testkit::with_paused_time(async {
        advance(&clock, &Https::new(broker.addr, &env.ca), 604).await;
        assert_erased(&env, space, accepted.annotation.statement.seq).await;
        assert!(!erased(&env, space, later.annotation.statement.seq).await);
    })
    .await;
    broker.stop().await;
}

#[tokio::test]
async fn a_failed_policy_schedule_read_does_not_delay_a_live_burn() {
    let _exclusive = STORE_FAULTS.lock().await;
    policy_schedule_failure(true).await;
}

#[tokio::test]
async fn a_failed_policy_schedule_commit_does_not_delay_a_live_burn() {
    let _exclusive = STORE_FAULTS.lock().await;
    policy_schedule_failure(false).await;
}

async fn policy_schedule_failure(read: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    // The event-aware scan must read the request timeline, even while
    // the message also has a future time-based ceiling.
    let header = altered_header(
        &id,
        space,
        &Spec::request(rtk_types::EffectClass::E1),
        b"policy failure body",
        |h| {
            h.burn_class.triggers =
                rtk_types::BurnClass::new([rtk_types::BurnTrigger::OnOperationalClose]);
            h.retention_class =
                rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(900)))
                    .unwrap();
        },
    );
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"policy failure body"))
            .await,
    )
    .unwrap();
    if read {
        primary.fail_next_register_read(space);
    } else {
        rtk_env::failpoints::set(
            "sequenced.before_commit",
            rtk_env::failpoints::Action::Error,
        );
    }
    let response = set_ceiling(&mut owner, space, 100).await;
    rtk_env::failpoints::remove("sequenced.before_commit");
    let ack = open_or_refusal::<rtk_broker::wire::AuthorityAck>(&response)
        .expect("a scan failure cannot undo the policy commit");
    assert!(!ack.deduplicated);
    assert_eq!(
        ack.position,
        env.journal_head(Db::Authority, Scope::Space(space))
            .await
            .position
    );
    // A successful scan would have replaced the immediate obligation with
    // the 100-second deadline. Check that the injected failure actually hit.
    let scheduled = clock.now().saturating_add(DurationMs::from_secs(100));
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM registers WHERE space_id=$1 AND value=$2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Bytes(rtk_codec::to_vec(&Some(scheduled)).unwrap())
            ],
        )
        .await,
        0
    );
    rtk_testkit::with_paused_time(async {
        advance(&clock, &Https::new(broker.addr, &env.ca), 104).await;
        assert_erased(&env, space, accepted.annotation.statement.seq).await;
    })
    .await;
    owner.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_between_audit_pages_resumes_each_send_once() {
    use rtk_retention::audit::{AuditKind, AuditLog, AuditSubject};
    let _serial = STORE_FAULTS.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, authority) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let scope = Scope::Space(space);
    let mut sent = Vec::new();
    for _ in 0..132 {
        sent.push(
            send_text(&mut owner, space, 0, b"audit")
                .await
                .annotation
                .statement
                .seq,
        );
    }
    owner.close().await;
    broker.stop().await;

    // Hold page two after the durable first page, before the collector receives it.
    let (entered, release) = primary.hold_page(space, Seq(129));
    let interrupted = restart(&env, &primary, &authority, Start::default())
        .await
        .unwrap();
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    let key = interrupted.key;
    let stop = interrupted.stop();
    tokio::pin!(stop);
    rtk_testkit::assert_pending(&mut stop).await;
    release.send(()).unwrap();
    tokio::time::timeout(WAIT, stop).await.unwrap();

    let sends = |records: Vec<rtk_proto::Signed<rtk_retention::audit::AuditRecord>>| {
        let mut chain = AuditLog::new(scope);
        let mut recovered = Vec::new();
        for record in records {
            let event = chain.apply(&record, &key).unwrap();
            if let (AuditKind::Sent, AuditSubject::Message(target)) = (event.kind, event.subject)
                && target.seq >= sent[0]
            {
                assert_eq!(target.space, space);
                recovered.push(target.seq);
            }
        }
        recovered
    };
    let store = rtk_broker::audit::AuditStore::open(env.path("state/audit.db")).unwrap();
    let prefix = sends(store.read(scope, 1, 256).unwrap());
    assert_eq!(prefix, sent[..sent.partition_point(|seq| seq.0 < 129)]);
    drop(store);
    let restarted = restart(&env, &primary, &authority, Start::default())
        .await
        .unwrap();
    assert_eq!(
        sends(restarted.running.audit_records(scope).await.unwrap()),
        sent
    );
    restarted.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_cursor_failure_rolls_back_the_whole_page_before_retry() {
    let _serial = STORE_FAULTS.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let scope = Scope::Space(space);
    let first = send_text(&mut owner, space, 0, b"already collected").await;
    let prefix = broker.running.audit_records(scope).await.unwrap();
    let path = env.path("state/audit.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    // Older installations could persist a send before advancing the cursor.
    // Its page now starts with a duplicate followed by two new events.
    assert_eq!(
        db.execute(
            "UPDATE audit_collection SET messages=?1 WHERE scope=?2",
            rusqlite::params![
                i64::try_from(first.annotation.statement.seq.0).unwrap(),
                rtk_codec::to_vec(&scope).unwrap()
            ],
        )
        .unwrap(),
        1
    );
    db.execute_batch(
        "CREATE TRIGGER stop_progress BEFORE INSERT ON audit_collection
         WHEN NEW.messages > 1 BEGIN SELECT RAISE(ABORT, 'progress unavailable'); END;",
    )
    .unwrap();
    for body in [b"one", b"two"] {
        send_text(&mut owner, space, 0, body).await;
    }
    assert!(broker.running.audit_records(scope).await.is_err());
    let store = rtk_broker::audit::AuditStore::open(&path).unwrap();
    assert_eq!(store.read(scope, 1, 256).unwrap(), prefix);
    db.execute_batch("DROP TRIGGER stop_progress").unwrap();
    let complete = broker.running.audit_records(scope).await.unwrap();
    assert_eq!(complete.len(), prefix.len() + 2);
    assert!(complete.starts_with(&prefix));
    assert_eq!(broker.running.audit_records(scope).await.unwrap(), complete);
    let mut chain = rtk_retention::audit::AuditLog::new(scope);
    for record in complete {
        chain.apply(&record, &broker.key).unwrap();
    }
    owner.close().await;
    broker.stop().await;
}

on_both! {
    a_receipt_during_the_scan_preserves_the_publication_ack => acknowledgment_race;
    a_stale_view_claim_cannot_be_committed => view_race;
    a_stale_visibility_check_cannot_release_a_body => delivery_race;
    publication_between_last_page_and_schedule_survives_restart => publication_race;
    a_send_cannot_replace_another_holders_earlier_deadline => send_race;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Overlap {
    Acknowledgment,
    Publication,
    Send,
    Delivery,
    View,
}

async fn acknowledgment_race(env: Env) {
    overlap(env, Overlap::Acknowledgment).await;
}

async fn view_race(env: Env) {
    overlap(env, Overlap::View).await;
}

async fn delivery_race(env: Env) {
    overlap(env, Overlap::Delivery).await;
}

async fn publication_race(env: Env) {
    overlap(env, Overlap::Publication).await;
}

async fn send_race(env: Env) {
    overlap(env, Overlap::Send).await;
}

async fn overlap(env: Env, case: Overlap) {
    let _exclusive = STORE_FAULTS.lock().await;
    match env.backend {
        Backend::Sqlite => {
            let primary = SqlitePrimaryStore::open(env.path("primary.db")).unwrap();
            let authority = SqliteJournalStore::open(env.path("authority.db")).unwrap();
            let evidence = SqliteJournalStore::open(env.path("evidence.db")).unwrap();
            Box::pin(race(&env, primary, authority, evidence, case)).await;
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 16))
                .await
                .unwrap();
            let authority =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.authority, 8), &primary)
                    .await
                    .unwrap();
            let evidence =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 8), &primary)
                    .await
                    .unwrap();
            Box::pin(race(&env, primary, authority, evidence, case)).await;
        }
    }
}

async fn publish_during<T>(
    writer: &mut Client,
    space: SpaceId,
    (seen, release): (
        tokio::sync::oneshot::Receiver<T>,
        tokio::sync::oneshot::Sender<()>,
    ),
) {
    tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&set_ceiling(writer, space, 100).await)
        .unwrap();
    release.send(()).unwrap();
}

// Two brokers with the same broker identity both choose the next generation
// before either advances storage. Neither can rely on fencing out the other.
async fn race<P, J>(env: &Env, primary: P, authority: J, evidence: J, case: Overlap)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let start = now();
    let clock = Arc::new(ManualClock::new(start));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    // The scanner takes a later generation. The other holder and its restart
    // must not inherit the setup broker's earlier tenure marker.
    let setup = Stores {
        state: "seed".into(),
        ..Stores::main(env)
    };
    let seed = env.start_with(&setup, env.seed, options(), None).await;
    let id = env.org.identity();
    let mut owner = Client::connect(seed.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let recipient = env.org.identity();
    let needs_reader = matches!(
        case,
        Overlap::Acknowledgment | Overlap::Delivery | Overlap::View
    );
    let epoch = if needs_reader {
        add_members(&mut owner, space, 0, &[&recipient]).await;
        1
    } else {
        0
    };
    let header = altered_header(&id, space, &Spec::text(), b"retained", |h| {
        h.retention_class = rtk_types::RetentionClass::new(DurationMs::ZERO, None).unwrap();
        if case == Overlap::Acknowledgment {
            // The acknowledging holder stays at start, so it cannot erase
            // the row even if its own maintenance tick wins the race.
            h.retention_class = rtk_types::RetentionClass::new(
                DurationMs::from_secs(1),
                Some(DurationMs::from_secs(900)),
            )
            .unwrap();
            h.burn_class.hide_until_floor = true;
            h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterAck]);
        }
        if case == Overlap::View {
            h.retention_class =
                rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(900)))
                    .unwrap();
            h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]);
        }
    });
    let original: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, epoch, b"retained"))
            .await,
    )
    .unwrap();
    let target = original.annotation.statement.message_ref();
    let last = if needs_reader {
        target.seq
    } else {
        let seconds = if case == Overlap::Publication {
            10
        } else {
            900
        };
        send_at(
            &mut owner,
            space,
            start.saturating_add(DurationMs::from_secs(seconds)),
        )
        .await
        .annotation
        .statement
        .seq
    };
    owner.close().await;
    seed.stop().await;

    common::carry_tenure(&env.path(&setup.state), &env.path("scanner"));
    let primary = Counting::new(primary);
    let scanner = env
        .run(
            primary.clone(),
            authority,
            evidence,
            options(),
            env.backend == Backend::Postgres,
            env.seed,
            "scanner",
            None,
        )
        .await
        .unwrap();
    common::carry_tenure(&env.path("scanner"), &env.path(&Stores::main(env).state));
    let other = env
        .start(Start {
            clock: Some(Arc::new(ManualClock::new(start))),
            ..Start::default()
        })
        .await;
    let (chosen, advance) = primary.hold_generation(space);
    let load = scanner.running.delivery_outcome(target, id.device);
    let join = async {
        chosen.await.unwrap();
        let _ = other.running.delivery_outcome(target, id.device).await;
        advance.send(()).unwrap();
    };
    tokio::time::timeout(WAIT, async {
        let _ = tokio::join!(load, join);
    })
    .await
    .unwrap();

    if case == Overlap::Acknowledgment {
        use rtk_broker::wire::{Accepted, AuthorityAck};
        use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Signed};
        let mut publisher = Client::connect(scanner.addr, &env.ca, &id).await;
        let mut member = Client::connect(other.addr, &env.ca, &recipient).await;
        let read = rtk_proto::CursorRead {
            space,
            after: Seq(target.seq.0 - 1),
            max: 1,
        };
        assert!(matches!(
            Item::from_frame(&member.call(&read).await),
            Some(Item::Message(_))
        ));
        let before = env.journal_head(Db::Authority, Scope::Space(space)).await;
        // Pause after the publisher inspected the message, before it writes
        // the next deadline. The notice of the policy is in the log by then, and the scan reads on
        // behind it. The receipt changes no log position.
        let (seen, release) = primary.hold_page(space, Seq(last.0 + 2));
        let acknowledge = async {
            tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
            let receipt = Receipt::new(
                ReceiptKind::AcknowledgedByAgent,
                ReceiptSubject::Message(target),
                Issuer::Device(recipient.device),
                start,
            )
            .unwrap();
            let reply = member
                .call(&Receipts {
                    receipts: vec![Signed::sign(receipt, &recipient.key).unwrap()],
                })
                .await;
            open_or_refusal::<Accepted>(&reply).unwrap();
            member.close().await;
            other.stop().await;
            release.send(()).unwrap();
        };
        let (reply, ()) = tokio::join!(set_ceiling(&mut publisher, space, 100), acknowledge);
        let ack = open_or_refusal::<AuthorityAck>(&reply).expect("the policy already committed");
        assert_eq!(ack.position, before.position + 1);
        assert!(!ack.deduplicated);
        assert!(!erased(env, space, target.seq).await);
        publisher.close().await;
        // No new request and well before the ceiling. The retried scan
        // must find the acknowledgment by itself.
        clock.advance(DurationMs::from_secs(2));
        assert_erased(env, space, target.seq).await;
        scanner.stop().await;
        return;
    }
    let mut writer = Client::connect(other.addr, &env.ca, &id).await;
    if matches!(case, Overlap::Delivery | Overlap::View) {
        // The publishing broker sees a future ceiling. At the reader's clock
        // the same ceiling already withholds the body.
        let mut reader = Client::connect(scanner.addr, &env.ca, &recipient).await;
        let read = rtk_proto::CursorRead {
            space,
            after: Seq(target.seq.0 - 1),
            max: 1,
        };
        clock.advance(DurationMs::from_secs(101));
        let (reply, ()) = if case == Overlap::View {
            use rtk_broker::read_claim::{READ_CLAIM, ReadClaimRequest};
            use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Signed};
            assert!(matches!(
                Item::from_frame(&reader.call(&read).await),
                Some(Item::Message(_))
            ));
            let receipt = Receipt::new(
                ReceiptKind::DispatchAttempted,
                ReceiptSubject::Message(target),
                Issuer::Device(recipient.device),
                clock.now(),
            )
            .unwrap();
            let request = ReadClaimRequest {
                principal: recipient.principal,
                receipt: Signed::sign(receipt, &recipient.key).unwrap(),
            };
            let frame = reader.corr_frame(rtk_proto::Frame {
                cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                op: READ_CLAIM.into(),
                corr: 0,
                body: rtk_codec::to_vec(&Signed::sign(request, &recipient.key).unwrap()).unwrap(),
            });
            let pause = primary.hold_next_authority_append(space);
            tokio::join!(
                reader.call_frame(frame),
                publish_during(&mut writer, space, pause)
            )
        } else {
            let pause = primary.hold_page(space, target.seq);
            tokio::join!(
                reader.call(&read),
                publish_during(&mut writer, space, pause)
            )
        };
        assert_eq!(refused(&reply), Outcome::CasConflict);
        reader.close().await;
        writer.close().await;
        other.stop().await;
        scanner.stop().await;
        return;
    }
    let due = if case == Overlap::Publication {
        let (seen, release) = primary.hold_page(space, Seq(last.0 + 1));
        clock.advance(DurationMs::from_secs(11));
        tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
        assert!(erased(env, space, last).await);
        open_or_refusal::<rtk_broker::wire::AuthorityAck>(
            &set_ceiling(&mut writer, space, 100).await,
        )
        .unwrap();
        writer.close().await;
        other.stop().await;
        release.send(()).unwrap();
        // Queue behind the old scan, including its attempted deadline write.
        let _ = scanner.running.delivery_outcome(target, id.device).await;
        target.seq
    } else {
        let earlier = send_at(
            &mut writer,
            space,
            start.saturating_add(DurationMs::from_secs(100)),
        )
        .await;
        writer.close().await;
        other.stop().await;
        let mut stale = Client::connect(scanner.addr, &env.ca, &id).await;
        send_at(
            &mut stale,
            space,
            start.saturating_add(DurationMs::from_secs(500)),
        )
        .await;
        stale.close().await;
        earlier.annotation.statement.seq
    };
    scanner.stop().await;
    assert!(!erased(env, space, due).await);
    clock.set(start.saturating_add(DurationMs::from_secs(101)));
    let restarted = env.start(options()).await;
    // Only SQL observation. A connection or a cursor read could repair the schedule.
    assert_erased(env, space, due).await;
    restarted.stop().await;
}

/// §8.5 and §19. A failed log append after a successful burn must neither
/// change the answer nor strand the notice in a space with no future burns.
#[tokio::test]
async fn a_committed_burn_keeps_its_ack_and_retries_its_notice() {
    use rtk_broker::wire::{AuthorityAck, BurnSubmit, LogRecord, Notice};
    use rtk_proto::{BurnRequest, Signed};
    use rtk_store::PrimaryStore;
    let _exclusive = STORE_FAULTS.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let sent = send_text(&mut owner, space, 0, b"explicit burn").await;
    let target = sent.annotation.statement.message_ref();
    let before = env.journal_head(Db::Authority, Scope::Space(space)).await;
    let burn = BurnSubmit {
        request: Signed::sign(
            BurnRequest {
                target,
                requester: id.device,
                requested_at: now(),
            },
            &id.key,
        )
        .unwrap(),
    };
    rtk_env::failpoints::set(
        "sequenced.before_commit",
        rtk_env::failpoints::Action::Error,
    );
    let reply = owner.call(&burn).await;
    let missing = primary.read_space_from(space, target.seq, 2).await;
    rtk_env::failpoints::remove("sequenced.before_commit");
    let ack = open_or_refusal::<AuthorityAck>(&reply).unwrap();
    assert_eq!(ack.position, before.position + 1);
    assert!(!ack.deduplicated);
    assert!(missing.unwrap().is_empty());
    assert!(erased(&env, space, target.seq).await);
    owner.close().await;
    tokio::time::timeout(WAIT, async {
        loop {
            let rows = primary.read_space_from(space, target.seq, 2).await.unwrap();
            if let Some(row) = rows.first() {
                let LogRecord::Notice(record) = LogRecord::decode(&row.ciphertext).unwrap() else {
                    panic!("expected the retried burn notice")
                };
                assert!(matches!(record.notice, Notice::Burn(n) if n.seq == target.seq && n.header_digest == target.header_digest));
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }).await.expect("no client traffic should be needed to publish a committed burn");
    assert_eq!(
        env.journal_head(Db::Authority, Scope::Space(space))
            .await
            .position,
        ack.position
    );
    broker.stop().await;
}

on_both! {
    a_lower_ceiling_caps_old_floors_without_blocking_delivery => lowered;
    a_lower_ceiling_caps_old_floors_after_restart => lowered_after_restart;
}

async fn lowered(env: Env) {
    lowered_ceiling(env, false).await;
}

async fn lowered_after_restart(env: Env) {
    lowered_ceiling(env, true).await;
}

async fn lowered_ceiling(env: Env, restart: bool) {
    use rtk_proto::{CursorRead, Frame, Signed};
    use rtk_types::{Generation, RetentionClass};
    let _exclusive = STORE_FAULTS.lock().await;
    let clock = Arc::new(ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let mut broker = env.start(options()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let seconds = DurationMs::from_secs;
    let header = altered_header(&id, space, &Spec::text(), b"first", |h| {
        h.retention_class = RetentionClass::new(seconds(80), Some(seconds(120))).unwrap();
    });
    let first: SendAccepted =
        open_or_refusal(&owner.call(&message_with(header, space, 0, b"first")).await).unwrap();
    let start = first.annotation.statement.delivered_at;
    let first = first.annotation.statement.seq;
    clock.set(start.saturating_add(seconds(10)));
    let second = send_text(&mut owner, space, 0, b"second")
        .await
        .annotation
        .statement
        .seq;
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: rtk_broker::wire::PolicyChange { space, policy },
        retention: RetentionClass::new(DurationMs::ZERO, Some(seconds(60))).unwrap(),
    };
    let frame = Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 901,
        body: rtk_codec::to_vec(&Signed::sign(change, &id.key).unwrap()).unwrap(),
    };
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&owner.call_frame(frame).await).unwrap();
    if restart {
        owner.close().await;
        broker.stop().await;
        broker = env.start(options()).await;
        owner = Client::connect(broker.addr, &env.ca, &id).await;
    }
    let read = async |owner: &mut Client, seq: Seq| {
        let reply = owner
            .call(&CursorRead {
                space,
                after: Seq(seq.0 - 1),
                max: 1,
            })
            .await;
        Item::from_frame(&reply).and_then(|item| item.body())
    };
    clock.set(start.saturating_add(seconds(59)));
    assert_eq!(read(&mut owner, first).await, Some(b"first".to_vec()));
    clock.set(start.saturating_add(seconds(60)));
    assert_ne!(read(&mut owner, first).await, Some(b"first".to_vec()));
    assert_eq!(read(&mut owner, second).await, Some(b"second".to_vec()));
    assert_erased(&env, space, first).await;
    clock.set(start.saturating_add(seconds(70)));
    assert_eq!(read(&mut owner, second).await, None);
    assert_erased(&env, space, second).await;
    owner.close().await;
    broker.stop().await;
}
