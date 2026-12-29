//! PRD §§18.3, 19. Exercise the real PostgreSQL lease coordinator with each primary.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_broker::wire::PolicyChange;
use rtk_proto::Scope;
use rtk_types::{DurationMs, Generation, Outcome};
use std::sync::Arc;
use std::time::Duration;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const TTL: DurationMs = DurationMs::from_secs(3);

fn options(env: &Env, clock: &Arc<rtk_env::ManualClock>) -> Start {
    let pg = env.pg.as_ref().unwrap();
    let mut start = Start {
        lease_pool: Some((pg.pool(&pg.leases, 2), TTL)),
        clock: Some(clock.clone()),
        ..Start::default()
    };
    start.limits.space_mailbox = 1;
    start
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_full_mailbox_cannot_delay_the_next_renewal() {
    let _serial = SERIAL.lock().await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(Backend::Postgres).await else {
            return;
        };
        let pg = env.pg.as_ref().unwrap();
        let clock = Arc::new(rtk_env::ManualClock::new(now()));
        let start = options(&env, &clock);
        let broker = match backend {
            Backend::Sqlite => counting::start(&env, start).await.0,
            Backend::Postgres => counting::start_pg(&env, start, 16).await.0,
        };
        let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let mut a = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let mut b = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let busy = create_space(&mut owner).await;
        add_members(&mut owner, busy, 0, &[&a.id, &b.id]).await;
        let quiet = create_space(&mut owner).await;
        let mut policy = rtk_broker::SpacePolicy::new_private(owner.id.principal);
        policy.generation = Generation(2);
        policy.max_hops = 3;
        let pause = rtk_env::failpoints::pause("journal.append");
        let change = owner.frame(&PolicyChange {
            space: busy,
            policy,
        });
        owner.send_frames(vec![change]).await;
        paused(&pause).await;
        // One request occupies the only slot, the other proves it is full.
        let one = message(&a.id, busy, 1, &Spec::text(), b"one");
        let two = message(&b.id, busy, 1, &Spec::text(), b"two");
        let full = tokio::select! {
            reply = a.call(&one) => reply,
            reply = b.call(&two) => reply,
        };
        assert_eq!(refused(&full), Outcome::Overloaded);
        let db = pg.cluster.connect(&pg.leases).await;
        let key = |id| rtk_codec::to_vec(&Scope::Space(id)).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE broker_leases SET generation = generation + 1 WHERE scope = $1",
                &[&key(busy)]
            )
            .await
            .unwrap(),
            1
        );
        watch_renewals(&db, &clock, quiet).await;
        drop(pause);
        a.close().await;
        b.close().await;
        owner.close().await;
        broker.stop().await;
    }
}

async fn watch_renewals(
    db: &tokio_postgres::Client,
    clock: &rtk_env::ManualClock,
    quiet: rtk_types::SpaceId,
) {
    let quiet_key = rtk_codec::to_vec(&Scope::Space(quiet)).unwrap();
    // Observe several distinct durable renewals beyond the original TTL
    // with no new member traffic.
    for _ in 0..4 {
        let expected = clock.advance(DurationMs::from_secs(1)).saturating_add(TTL);
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let row = db
                    .query_one(
                        "SELECT expires_at FROM broker_leases WHERE scope=$1",
                        &[&quiet_key],
                    )
                    .await
                    .unwrap();
                if row.get::<_, i64>(0) == expected.as_millis() as i64 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("another lease renewed despite the stalled actor");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn failed_journal_fence_leaves_no_renewing_owner() {
    use rtk_broker::{Leases, wire::SpaceCreate};
    use rtk_env::failpoints::{self, Action};
    use rtk_proto::BrokerId;
    let _serial = SERIAL.lock().await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(Backend::Postgres).await else {
            return;
        };
        let pg = env.pg.as_ref().unwrap();
        let clock = Arc::new(rtk_env::ManualClock::new(now()));
        let start = options(&env, &clock);
        let broker = match backend {
            Backend::Sqlite => counting::start(&env, start).await.0,
            Backend::Postgres => counting::start_pg(&env, start, 16).await.0,
        };
        let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let quiet = create_space(&mut owner).await;
        let space = rtk_types::SpaceId::from_bytes(random16());
        let scope = Scope::Space(space);
        let next = Leases::postgres(
            BrokerId::from_bytes([33; 32]),
            clock.clone(),
            pg.pool(&pg.leases, 2),
            TTL,
        )
        .await
        .unwrap();
        let db = pg.cluster.connect(&pg.leases).await;
        const POINT: &str = "journal.advance_generation";
        let pause = failpoints::pause(POINT);
        let frame = owner.frame(&SpaceCreate {
            space,
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(owner.id.principal),
            retention: None,
        });
        let corr = owner.send_frames(vec![frame]).await[0];
        paused(&pause).await;
        // The first lease is already installed, and the journal has not advanced.
        assert!(next.acquire(scope, Generation(0)).await.is_err());
        failpoints::set(POINT, Action::Error);
        drop(pause);
        let reply = owner.response(corr).await.unwrap();
        failpoints::remove(POINT);
        assert_eq!(refused(&reply), Outcome::JournalUnavailable);
        watch_renewals(&db, &clock, quiet).await;
        let acquired = next.acquire(scope, Generation(1)).await.unwrap();
        assert_eq!(acquired.generation, Generation(2));
        owner.close().await;
        broker.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn the_first_policy_after_takeover_follows_the_last_writers_messages() {
    let _serial = SERIAL.lock().await;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let writer = env.org.identity();
    let mut member = Client::connect(broker.addr, &env.ca, &writer).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    member.close().await;
    let base = send_text(&mut owner, space, 1, b"before")
        .await
        .annotation
        .statement
        .seq;
    owner.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;

    let first = env.start(options(&env, &clock)).await;
    let mut member = Client::connect(first.addr, &env.ca, &writer).await;
    resume(&mut member, space, base.0).await;
    let stores = Stores {
        state: "successor".into(),
        ..Stores::main(&env)
    };
    let second = env
        .start_with(
            &stores,
            [random16(), random16()].concat().try_into().unwrap(),
            options(&env, &clock),
            None,
        )
        .await;
    let mut waiting = Client::connect(second.addr, &env.ca, &id).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    let change = PolicyChange { space, policy };
    assert_eq!(refused(&waiting.call(&change).await), Outcome::Fenced);
    let lost = send_text(&mut member, space, 1, b"after backup")
        .await
        .annotation
        .statement
        .seq;
    assert_eq!(lost.0, base.0 + 1);
    member.close().await;
    first.stop().await;
    clock.advance(DurationMs::from_secs(4));
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&waiting.call(&change).await).unwrap();
    assert_eq!(
        feed_page(&mut waiting, &second.key, space)
            .await
            .head
            .statement
            .through
            .0,
        lost.0 + 1
    );
    waiting.close().await;
    second.stop().await;
    let restored = env
        .start_with(&backup, env.seed, Start::default(), None)
        .await;
    assert_eq!(restored.report.closed_spaces, [(space, lost)]);
    restored.stop().await;
}
