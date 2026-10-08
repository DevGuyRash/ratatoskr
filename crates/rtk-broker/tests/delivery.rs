//! Delivery over real TLS: ordered fan-out with send deduplication, cursor resume, catch-up of
//! a lagging recipient, backpressure, and the HTTPS fallback bindings. Every scenario runs on
//! SQLite and on PostgreSQL.

mod common;

use common::*;
use rtk_proto::SendAccepted;

on_both! {
    two_clients_send_and_receive_in_order_with_dedup => send_receive_in_order;
}

/// Two authenticated clients interleave sends; both see one order, the broker's, with every
/// annotation signed; a resent message is deduplicated (same position, no second delivery) and
/// a different message under the same idempotency key is refused.
async fn send_receive_in_order(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;

    let mut accepted: Vec<SendAccepted> = Vec::new();
    let mut sent = Vec::new();
    for round in 0..5u8 {
        let a = message(&alice.id, space, 1, &Spec::text(), &[b'a', round]);
        let reply = alice.call(&a).await;
        accepted.push(open_or_refusal(&reply).unwrap());
        sent.push((a, vec![b'a', round]));
        let b = message(&bob.id, space, 1, &Spec::text(), &[b'b', round]);
        let reply = bob.call(&b).await;
        accepted.push(open_or_refusal(&reply).unwrap());
        sent.push((b, vec![b'b', round]));
    }
    let seqs: Vec<u64> = accepted
        .iter()
        .map(|a| a.annotation.statement.seq.0)
        .collect();
    let expected: Vec<u64> = (added + 1..=added + 10).collect();
    assert_eq!(seqs, expected, "each send is sequenced next");
    for a in &accepted {
        a.annotation.verify(&broker.key).unwrap();
        a.receipt.verify(&broker.key).unwrap();
        assert!(!a.deduplicated);
    }

    let at_alice = items(&mut alice, 10, WAIT).await;
    let at_bob = items(&mut bob, 10, WAIT).await;
    assert_seqs(&at_alice, &broker.key, &expected);
    assert_seqs(&at_bob, &broker.key, &expected);
    let bodies: Vec<Vec<u8>> = at_bob.iter().filter_map(Item::body).collect();
    let sent_bodies: Vec<Vec<u8>> = sent.iter().map(|(_, body)| body.clone()).collect();
    assert_eq!(
        bodies, sent_bodies,
        "ciphertext delivered unchanged, in order"
    );

    // The same message again: deduplicated at its original position, delivered to no one.
    let (third, _) = &sent[2];
    let reply = alice.call(third).await;
    let again: SendAccepted = open_or_refusal(&reply).unwrap();
    assert!(again.deduplicated);
    assert_eq!(
        again.annotation.statement.seq,
        accepted[2].annotation.statement.seq
    );
    assert_eq!(
        again.annotation, accepted[2].annotation,
        "re-derived byte for byte"
    );
    // A different message under the same send key is refused.
    let mut spec = Spec::text();
    spec.request = third.header.statement.request_id;
    spec.idempotency = third.header.statement.idempotency_key.0;
    let other = message(&alice.id, space, 1, &spec, b"different");
    let reply = alice.call(&other).await;
    assert_eq!(refused(&reply), rtk_types::Outcome::HeaderMismatch);
    assert!(
        items(&mut bob, 1, QUIET).await.is_empty(),
        "no duplicate delivery"
    );
    assert!(
        items(&mut alice, 1, QUIET).await.is_empty(),
        "no duplicate delivery"
    );

    alice.close().await;
    bob.close().await;
    broker.stop().await;
}
