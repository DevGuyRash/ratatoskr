//! MLS state lives in the endpoint transaction (docs/notes/openmls.md): a delivery whose
//! transaction rolls back leaves no MLS state behind, so the same item processes cleanly when it
//! comes again (a live session makes it come again), a rolled-back commit advances the epoch
//! exactly once on retry, and a refused (tampered) ciphertext does not disturb the ratchet for
//! the messages after it.
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;

use common::{Member, Pki, WAIT, introduce, join};
use rtk_env::failpoints::{self, Action};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Deliver, DispatchPayload, Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, ClientStatus, HistoryStatus, SpaceKind};
use rtk_types::{MessageRef, Seq, SpaceId};
use std::time::Duration;

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn text_of(member: &Member, message: MessageRef) -> String {
    let dispatched = member.endpoint.dispatch(message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => text.text.clone(),
        other => panic!("unexpected payload {other:?}"),
    }
}

/// The sequenced items of `space` after `after`, as the broker would deliver them.
async fn items_after(broker: &common::SqliteBroker, space: SpaceId, after: Seq) -> Vec<Deliver> {
    broker
        .log(space)
        .await
        .into_iter()
        .filter(|item| item.annotation.statement.seq > after)
        .collect()
}

struct Pair {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    space: SpaceId,
}

/// Alice and Bob in a team space; Bob's client is closed, so the test hands him every later
/// item itself.
async fn pair(seed: u64) -> Pair {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    // Bob takes everything the admission brought (the space's locator key included) before
    // his client closes: a marker message sent after it reaches him.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "marker".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let marker = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= marker.seq
    })
    .await;
    b.close().await;
    Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_rolled_back_mid_apply_processes_cleanly_when_it_comes_again() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(81).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "survives a rollback".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);

    // Decrypted, recorded, then the transaction dies before it commits: the decryption's
    // ratchet step rolls back with the history row and the cursor.
    failpoints::set("endpoint.apply_delivery", Action::Error);
    let crashed = bob.endpoint.process_delivery(delivery.clone()).await;
    failpoints::remove("endpoint.apply_delivery");
    assert!(crashed.is_err());
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_none());

    // The same item again: had the MLS write survived the rollback, the message key would be
    // gone and this would fail.
    let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, message).await, "survives a rollback");
    a.close().await;
}

/// A live session sends an item once. When applying it fails inside the endpoint, the session
/// starts over from the cursor so the broker sends the item again; the message does not stay
/// behind a gap until some later reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_delivers_again_an_item_that_failed_to_apply() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(91).await;
    // Bob's live session, resuming from the cursor `pair` left him at.
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;

    failpoints::set("endpoint.apply_delivery", Action::Error);
    let id = alice
        .endpoint
        .send_text(space, thread, "comes again".into())
        .await
        .unwrap();
    // Bob's session meets the failure and starts over; the wait is only a bound on when to lift
    // the failure, nothing below depends on having seen it.
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        b.status()
            .wait_for(|status| !matches!(status, ClientStatus::Connected { .. })),
    )
    .await;
    failpoints::remove("endpoint.apply_delivery");

    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    assert_eq!(text_of(&bob, message).await, "comes again");
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_rolled_back_mid_merge_advances_the_epoch_exactly_once_on_retry() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    } = pair(83).await;
    let carol = Member::enroll(&pki, 85, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let before = bob.endpoint.space_info(space).await.unwrap().epoch;
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    let after = alice.endpoint.space_info(space).await.unwrap().epoch;
    assert_eq!(after, before + 1);

    // Bob receives the admission data and then the commit; the commit's merge rolls back.
    let items = items_after(&broker, space, cursor).await;
    let at = items
        .iter()
        .position(|item| item.header.statement.op_class == rtk_types::OpClass::Membership)
        .expect("the Add commit");
    let commit = items[at].clone();
    for item in items[..at].iter().cloned() {
        bob.endpoint.process_delivery(item).await.unwrap();
    }
    failpoints::set("endpoint.apply_delivery", Action::Error);
    let crashed = bob.endpoint.process_delivery(commit.clone()).await;
    failpoints::remove("endpoint.apply_delivery");
    assert!(crashed.is_err());
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().epoch, before);

    let reports = bob.endpoint.process_delivery(commit).await.unwrap();
    assert!(reports.iter().all(|r| r.denial.is_none()));
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.epoch, after, "merged exactly once");
    assert!(info.members.contains(&carol.principal));

    // A message in the new epoch decrypts at Bob.
    let thread = info.main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "new epoch".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    for item in items_after(&broker, space, cursor).await {
        bob.endpoint.process_delivery(item).await.unwrap();
    }
    assert_eq!(text_of(&bob, message).await, "new epoch");
    a.close().await;
    c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tampered_ciphertext_is_refused_without_disturbing_the_ratchet() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(87).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut sent = Vec::new();
    for text in ["first", "second"] {
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    let mut items = items_after(&broker, space, cursor).await;
    // A hostile broker corrupts the first ciphertext; header and annotation are genuine.
    let middle = items[0].mls.len() / 2;
    items[0].mls[middle] ^= 0x01;
    let refused = bob
        .endpoint
        .process_delivery(items[0].clone())
        .await
        .unwrap();
    assert!(
        refused[0].denial.is_some(),
        "the sender learns of the refusal"
    );
    let history = bob.endpoint.history(space).await.unwrap();
    let entry = history.iter().find(|e| e.message == sent[0]).unwrap();
    assert!(matches!(entry.status, HistoryStatus::Denied(_)));

    let reports = bob
        .endpoint
        .process_delivery(items[1].clone())
        .await
        .unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, sent[1]).await, "second");
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_with_a_lost_local_commit_reply_is_loaded_from_durable_state() {
    use rtk_crypto::KeyStore;
    use rtk_types::{HasOutcome, Outcome};
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(7581).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "committed despite the lost reply".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);
    failpoints::set("endpoint.after_commit", Action::Error);
    let result = bob.endpoint.process_delivery(delivery.clone()).await;
    failpoints::remove("endpoint.after_commit");
    assert_eq!(
        result.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    let observed = futures::future::join_all((0..8).map(|_| bob.endpoint.device_state())).await;
    let generation = observed[0].as_ref().unwrap().statement.generation;
    assert!(
        observed
            .iter()
            .all(|state| state.as_ref().unwrap().statement.generation == generation)
    );
    assert_eq!(
        bob.keystore.state_counter(),
        generation,
        "successful reads reconcile a committed generation without replaying or overshooting it"
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        message.seq
    );
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_some());
    let retried = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert!(
        retried.is_empty(),
        "the committed ratchet and delivery are never applied twice"
    );
    assert_eq!(
        text_of(&bob, message).await,
        "committed despite the lost reply"
    );
    a.close().await;
}
