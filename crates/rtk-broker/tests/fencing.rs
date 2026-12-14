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

fn lease_config(env: &Env) -> String {
    let pg = env.pg.as_ref().unwrap();
    format!(
        "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = {TTL_MS}\n",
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
    let lease = lease_config(&env);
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
        Backend::Postgres => lease_config(&env),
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
    let mut carol_first = Client::connect(first.addr, &env.ca, &carol_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut carol_first]).await;
    carol_first.close().await;
    let before = send_text(&mut alice, space, 1, b"first broker").await;
    let first_generation = before.annotation.statement.generation;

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
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    }
    let reply = carol
        .call(&message(
            &carol_id,
            space,
            1,
            &Spec::text(),
            b"second broker",
        ))
        .await;
    let taken: SendAccepted = open_or_refusal(&reply).unwrap();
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

    // The first broker still believes it holds the space: storage refuses it.
    let reply = alice
        .call(&message(&alice_id, space, 1, &Spec::text(), b"deposed"))
        .await;
    assert_eq!(refused(&reply), Outcome::Fenced);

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
