//! Sequencer leases and storage fencing (§18.3, §19): two broker processes on one database. The
//! one whose lease moved on is fenced at storage even though it never noticed (AT-SEQ-1); no
//! sequence number is written twice and generations never go backwards. On PostgreSQL the lease
//! row refuses a second holder while the first holder's lease is live; on SQLite, where each
//! broker start is a new acquisition, the storage fence alone decides.

mod common;

use std::time::Duration;

use common::*;
use rtk_proto::SendAccepted;
use rtk_types::Outcome;

on_both! {
    a_deposed_sequencer_is_fenced_at_storage => deposed_sequencer;
    different_processes_probe_and_fence_duplicate_devices => clustered_devices;
}

async fn clustered_devices(env: Env) {
    let a_config = write_config(&env, &env.path("device-node-a"), "");
    let b_config = write_config(&env, &env.path("device-node-b"), "");
    let mut a = Process::spawn(&a_config, None, false).await;
    let b = Process::spawn(&b_config, None, false).await;
    let identity = env.org.identity();
    let mut first = Client::connect(a.addr, &env.ca, &identity).await;
    assert_eq!(
        Client::establish(b.addr, &env.ca, &identity, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::DeviceDuplicate)
    );
    assert_eq!(
        first.ended(WAIT).await,
        Some(Some(Outcome::DeviceDuplicate)),
        "the existing copy was positively probed and fenced on the other process"
    );
    a.stop().await;
    b.stop().await;
    a = Process::spawn(&a_config, None, false).await;
    let b = Process::spawn(&b_config, None, false).await;
    for address in [a.addr, b.addr] {
        assert_eq!(
            Client::establish(address, &env.ca, &identity, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::DeviceDuplicate),
            "the shared duplicate flag survives both process restarts"
        );
    }
    let reconnecting = env.org.identity();
    let first = Client::connect(a.addr, &env.ca, &reconnecting).await;
    first.abort();
    let second = Client::connect(b.addr, &env.ca, &reconnecting).await;
    second.close().await;

    let orphan = env.org.identity();
    let mut old = Client::connect(a.addr, &env.ca, &orphan).await;
    #[cfg(unix)]
    a.signal("STOP");
    #[cfg(windows)]
    a.kill();
    // A silent/unreachable owner is not a positive clone observation.
    let mut replacement = Client::connect(b.addr, &env.ca, &orphan).await;
    #[cfg(unix)]
    {
        a.signal("CONT");
        assert_eq!(old.ended(WAIT).await, Some(Some(Outcome::TimedOut)));
    }
    #[cfg(windows)]
    assert!(old.ended(WAIT).await.is_some());
    create_space(&mut replacement).await;
    replacement.close().await;
    #[cfg(windows)]
    a.exit().await;
    #[cfg(unix)]
    a.stop().await;
    b.stop().await;
}

/// The lease row's time to live in these tests.
const TTL_MS: u64 = 1_500;

fn lease_config(env: &Env, ttl_ms: u64) -> String {
    let pg = env.pg.as_ref().unwrap();
    format!(
        "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = {ttl_ms}\n",
        pg.conninfo(&pg.leases)
    )
}

/// Three brokers on one PostgreSQL deployment share the lease row (SEQ-18.3; the row stands in
/// for the Raft coordinator): when the broker holding a space's lease is killed, another takes
/// the space once the lease's time to live has passed, at a later generation and the next
/// sequence number, while the third is refused `fenced` as long as that new lease is live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_brokers_move_the_lease_when_its_holder_dies() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let lease = lease_config(&env, TTL_MS);
    let mut holder = Process::spawn(&write_config(&env, &env.path("a"), &lease), None, false).await;
    let next = Process::spawn(&write_config(&env, &env.path("b"), &lease), None, false).await;
    let third = Process::spawn(&write_config(&env, &env.path("c"), &lease), None, false).await;

    let alice_id = env.org.identity();
    let mut alice = Client::connect(holder.addr, &env.ca, &alice_id).await;
    let space = create_space(&mut alice).await;
    let before = send_text(&mut alice, space, 0, b"from the holder").await;
    alice.abort();
    holder.kill();
    holder.exit().await;
    let killed = tokio::time::Instant::now();

    let mut at_next = Client::connect(next.addr, &env.ca, &alice_id).await;
    let taken = loop {
        let reply = at_next
            .call(&message(&alice_id, space, 0, &Spec::text(), b"moved"))
            .await;
        match open_or_refusal::<SendAccepted>(&reply) {
            Ok(taken) => break taken,
            Err(Outcome::Fenced) => {
                assert!(killed.elapsed() < WAIT, "the lease moves");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(other) => panic!("unexpected refusal {other}"),
        }
    };
    let moved = killed.elapsed();
    assert!(
        moved < Duration::from_millis(TTL_MS + 3_000),
        "within the lease timeout ({moved:?})"
    );
    assert!(taken.annotation.statement.generation > before.annotation.statement.generation);
    assert_eq!(
        taken.annotation.statement.seq.0,
        before.annotation.statement.seq.0 + 1
    );
    at_next.close().await;

    let mut at_third = Client::connect(third.addr, &env.ca, &alice_id).await;
    let reply = at_third
        .call(&message(&alice_id, space, 0, &Spec::text(), b"too"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::Fenced,
        "the new holder's live lease refuses the third broker"
    );
    at_third.close().await;
    next.stop().await;
    third.stop().await;
}

async fn deposed_sequencer(env: Env) {
    let lease = match env.backend {
        Backend::Sqlite => String::new(),
        // Long enough that a slow machine reaches the second broker while the lease is live.
        Backend::Postgres => lease_config(&env, 15_000),
    };
    // The first broker cannot renew its lease (as if partitioned from the lease store) and so
    // never learns that it lost it.
    let first = Process::spawn(
        &write_config(&env, &env.path("first"), &lease),
        Some("lease.renew=error"),
        false,
    )
    .await;
    let second = Process::spawn(
        &write_config(&env, &env.path("second"), &lease),
        None,
        false,
    )
    .await;

    let alice_id = env.org.identity();
    let carol_id = env.org.identity();
    let mut alice = Client::connect(first.addr, &env.ca, &alice_id).await;
    let reader_id = env.org.identity();
    let mut reader = Client::connect(first.addr, &env.ca, &reader_id).await;
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&carol_id, &reader_id]).await;
    resume(&mut reader, space, added).await;
    let before = send_text(&mut alice, space, 1, b"first broker").await;
    let first_generation = before.annotation.statement.generation;
    let got = items(&mut reader, 1, WAIT).await;
    assert_eq!(
        got[0].annotation().statement.message_ref(),
        before.annotation.statement.message_ref()
    );

    let mut carol = Client::connect(second.addr, &env.ca, &carol_id).await;
    if env.backend == Backend::Postgres {
        let reply = carol
            .call(&message(&carol_id, space, 1, &Spec::text(), b"too early"))
            .await;
        assert_eq!(
            refused(&reply),
            Outcome::Fenced,
            "a live lease row refuses a second holder"
        );
    }
    let request = message(&carol_id, space, 1, &Spec::text(), b"second broker");
    let deadline = tokio::time::Instant::now() + WAIT;
    let taken = loop {
        match open_or_refusal::<SendAccepted>(&carol.call(&request).await) {
            Ok(taken) => break taken,
            Err(outcome) => assert_eq!(outcome, Outcome::Fenced),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the lease ends when nobody renews it"
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    };
    assert!(
        taken.annotation.statement.generation > first_generation,
        "the second broker sequences at a later generation"
    );
    assert_eq!(
        taken.annotation.statement.seq.0,
        before.annotation.statement.seq.0 + 1
    );
    taken
        .annotation
        .verify(&second_key(&env))
        .unwrap_or_else(|_| {
            panic!("annotated by the second broker");
        });

    // The first broker read the space before that, and answers reads. It says where the space
    // stands now: an end before what the reader holds would tell it that the record was lost.
    let after = taken.annotation.statement.seq;
    let read = alice
        .call(&rtk_proto::CursorRead {
            space,
            after,
            max: 16,
        })
        .await;
    let end: rtk_proto::CursorEnd = open_or_refusal(&read).unwrap();
    assert_eq!(end.through, after);

    // The first broker still believes it holds the space: storage refuses it.
    let reply = alice
        .call(&message(&alice_id, space, 1, &Spec::text(), b"deposed"))
        .await;
    assert_eq!(refused(&reply), Outcome::Fenced);
    // A quiet reader learns of the loss without sending another request.
    assert_eq!(reader.ended(WAIT).await, Some(Some(Outcome::Fenced)));
    if env.backend == Backend::Postgres {
        // Reconnect at the current cursor, so no backlog decision can
        // incidentally detect the wrong holder. The second lease is live.
        let mut stale = Client::connect(first.addr, &env.ca, &reader_id).await;
        let answer = stale
            .call(&rtk_proto::SessionResume {
                cursors: vec![rtk_proto::Cursor { space, after }],
            })
            .await;
        assert_eq!(refused(&answer), Outcome::Fenced);
        stale.close().await;
    }
    let mut replacement = Client::connect(second.addr, &env.ca, &reader_id).await;
    resume(&mut replacement, space, before.annotation.statement.seq.0).await;
    let caught_up = items(&mut replacement, 1, WAIT).await;
    assert_eq!(
        caught_up[0].annotation().statement.message_ref(),
        taken.annotation.statement.message_ref()
    );
    replacement.close().await;

    let rows = env
        .query_pairs(
            Db::Primary,
            "SELECT seq, generation FROM space_log WHERE space_id = $1 ORDER BY seq",
            &[SqlParam::Bytes(space.as_bytes().to_vec())],
        )
        .await;
    let seqs: Vec<i64> = rows.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(
        seqs,
        (1..=seqs.len() as i64).collect::<Vec<_>>(),
        "gap-free"
    );
    assert!(
        rows.windows(2).all(|pair| pair[0].1 <= pair[1].1),
        "generations never go backwards: {rows:?}"
    );
    assert_eq!(
        rows.last().map(|(_, generation)| *generation as u64),
        Some(taken.annotation.statement.generation.0),
        "nothing was written at the deposed generation after the takeover"
    );

    alice.close().await;
    carol.close().await;
    first.stop().await;
    second.stop().await;
}

/// The second broker's signing key, read back from its seed file.
fn second_key(env: &Env) -> rtk_crypto::VerifyingKey {
    let seed: [u8; 32] = std::fs::read(env.path("second").join("broker.seed"))
        .unwrap()
        .try_into()
        .unwrap();
    rtk_broker::BrokerKeys::from_seed(&seed, "rtk.broker.kt")
        .unwrap()
        .verifying_key()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_renews_live_scopes_only_across_multiple_batches() {
    use rtk_broker::Leases;
    use rtk_proto::{BrokerId, Scope};
    use rtk_types::{DurationMs, Generation, SpaceId};
    use std::sync::Arc;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let ttl = DurationMs::from_secs(9);
    let holder = BrokerId::from_bytes([71; 32]);
    let leases = Leases::postgres(holder, clock.clone(), pg.pool(&pg.leases, 2), ttl)
        .await
        .unwrap();
    let other = Leases::postgres(holder, clock.clone(), pg.pool(&pg.leases, 2), ttl)
        .await
        .unwrap();
    let scope = |n: u128| Scope::Space(SpaceId::from_bytes(n.to_be_bytes()));
    for index in 0..515 {
        leases.acquire(scope(index), Generation(0)).await.unwrap();
    }
    clock.advance(DurationMs::from_secs(5));
    for n in [0, 257, 514] {
        let acquired = other.acquire(scope(n), Generation(1)).await.unwrap();
        assert_eq!(acquired.generation, Generation(2));
    }
    assert_eq!(leases.renew().await, vec![scope(0), scope(257), scope(514)]);
    clock.advance(DurationMs::from_secs(5));
    assert!(leases.renew().await.is_empty());
    for n in 0..515 {
        if [0, 257, 514].contains(&n) {
            assert!(leases.held(scope(n)).is_none());
            assert!(other.held(scope(n)).is_some());
        } else {
            assert_eq!(leases.held(scope(n)).unwrap().generation, Generation(1));
        }
    }
    clock.advance(DurationMs::from_secs(9));
    assert_eq!(leases.renew().await.len(), 512);
    assert!(leases.renew().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_lease_does_not_stall_a_pass_or_evict_a_replacement() {
    use rtk_broker::Leases;
    use rtk_proto::{BrokerId, Scope};
    use rtk_types::{DurationMs, Generation, SpaceId};
    use std::sync::Arc;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let pool = pg.pool(&pg.leases, 1);
    let holder = BrokerId::from_bytes([73; 32]);
    let ttl = DurationMs::from_secs(3);
    let leases = Leases::postgres(holder, clock.clone(), pool.clone(), ttl)
        .await
        .unwrap();
    let [blocked, moved, active] = [1, 2, 3].map(|n| Scope::Space(SpaceId::from_bytes([n; 16])));
    for scope in [blocked, moved, active] {
        leases.acquire(scope, Generation(0)).await.unwrap();
    }

    let mut db = pg.cluster.connect(&pg.leases).await;
    db.execute(
        "UPDATE broker_leases SET holder=$1 WHERE scope=$2",
        &[&vec![74u8; 32], &rtk_codec::to_vec(&moved).unwrap()],
    )
    .await
    .unwrap();
    let locked = db.transaction().await.unwrap();
    locked
        .query_one(
            "SELECT generation FROM broker_leases WHERE scope=$1 FOR UPDATE",
            &[&rtk_codec::to_vec(&blocked).unwrap()],
        )
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(1));
    let lost = tokio::time::timeout(Duration::from_secs(2), leases.renew())
        .await
        .unwrap();
    assert_eq!(lost, [blocked, moved]);
    clock.advance(DurationMs::from_secs(2));
    assert!(leases.renew().await.is_empty());
    assert!(leases.held(active).is_some());
    locked.rollback().await.unwrap();

    // Both operations wait on the only connection. Acquisition queues first
    // and changes the local generation after renewal snapshots the old one.
    let guard = pool.get().await.unwrap();
    let (renewed, lost, ()) = tokio::join!(biased;
        leases.acquire(active,Generation(1)),leases.renew(),async {drop(guard)});
    let replacement = renewed.unwrap();
    assert_eq!(replacement.generation, Generation(2));
    assert!(lost.is_empty());
    assert_eq!(leases.held(active), Some(replacement));

    let _exhausted = pool.get().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), leases.renew())
            .await
            .unwrap(),
        [active]
    );
    assert_eq!(leases.held(active), None);
}
