//! Sequencer leases and storage fencing (§18.3, §19): two broker processes on one database. The
//! one whose lease moved on is fenced at storage even though it never noticed (AT-SEQ-1); no
//! sequence number is written twice and generations never go backwards. On PostgreSQL the lease
//! row refuses a second holder while the first holder's lease is live; on SQLite, where each
//! broker start is a new acquisition, the storage fence alone decides.

mod common;

use common::*;
use rtk_proto::SendAccepted;
use rtk_types::Outcome;

on_both! {
    a_deposed_sequencer_is_fenced_at_storage => deposed_sequencer;
}

async fn deposed_sequencer(env: Env) {
    let lease = match env.backend {
        Backend::Sqlite => String::new(),
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            format!(
                "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = 1500\n",
                pg.conninfo(&pg.leases)
            )
        }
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
