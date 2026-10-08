//! Recovery and safe rejoin (§4.6): an endpoint restored from a disk snapshot finds its key
//! store's monotonic counter ahead of its database, discards and never uses its restored MLS
//! state, rejoins with a fresh leaf (Remove(old) + Add(new) by an `invite` holder, consent-gated
//! like any admission), and starts no E2/E3 work until its feeds are resynchronized. A restore
//! that took the key store back too is caught by the endpoint's own messages coming back from
//! the broker; a view recorded after the snapshot is never usable again.

mod common;

use common::{Member, WAIT, direct_space, eventually, introduce};
use rtk_proto::{DispatchPayload, HeaderBurnClass, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, InboxState, SdkError, SpaceState, StartupState};
use rtk_types::{BurnClass, BurnTrigger, HasOutcome, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_restored_from_a_snapshot_rejoins_with_a_fresh_leaf() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 121, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 122, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let snapshot = bob.snapshot();

    // Bob keeps working after the snapshot: his state generation and his key store's
    // monotonic counter move on.
    let id = bob
        .endpoint
        .send_text(space, thread, "after the snapshot".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    b.close().await;

    // The disk comes back from the snapshot.
    bob.restore(&pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Rejoining);
    assert!(info.devices.is_empty(), "no restored MLS state is used");
    assert!(bob.endpoint.resync_pending().await.unwrap());
    // Nothing is sealed under the discarded ratchet.
    assert!(
        bob.endpoint
            .send_text(space, thread, "x".into())
            .await
            .is_ok()
    );

    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let request = bob
        .endpoint
        .rejoin_request(space, alice.principal)
        .await
        .unwrap();
    let removal = alice.endpoint.readmit_remove(&request).await.unwrap();
    a.wait_accepted(removal, WAIT).await.unwrap();
    let pending = alice.endpoint.readmit_add(request).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    assert_eq!(
        info.epoch,
        alice.endpoint.space_info(space).await.unwrap().epoch
    );
    assert!(info.devices.contains(&bob.device));

    // Messages flow again under the fresh leaf.
    let id = alice
        .endpoint
        .send_text(space, thread, "welcome back".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    let dispatched = bob.endpoint.dispatch(message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => assert_eq!(text.text, "welcome back"),
        other => panic!("unexpected payload {other:?}"),
    }

    // E2/E3 work stays blocked until the feeds are resynchronized after the restore.
    assert!(matches!(
        bob.endpoint.complete_resync().await,
        Err(SdkError::Outcome(Outcome::PolicyInputStale))
    ));
    bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    bob.endpoint.complete_resync().await.unwrap();
    assert!(!bob.endpoint.resync_pending().await.unwrap());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_machine_restore_is_caught_by_the_endpoints_own_messages() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 131, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 132, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    // The database and the key store are snapshotted together.
    let (snapshot, keystore) = bob.snapshot_with_keystore();
    let id = bob
        .endpoint
        .send_text(space, thread, "sent after the snapshot".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    b.close().await;

    // Both come back: the counter agrees with the database, so startup sees nothing.
    bob.restore_with_keystore(&pki, &snapshot, keystore).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Normal);
    // The broker shows Bob his own message, which his state does not know: a restore.
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.startup_state() == StartupState::Restored
    })
    .await;
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Rejoining
    );
    assert!(bob.endpoint.resync_pending().await.unwrap());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_recorded_after_a_snapshot_is_never_usable_again_after_its_restore() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 141, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 142, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "view once".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    b.close().await;
    let snapshot = bob.snapshot();
    bob.endpoint.dispatch(message).await.unwrap();
    bob.endpoint.acknowledge(message).await.unwrap();

    // The disk comes back from before the view: the view moved the monotonic generation.
    bob.restore(&pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::ViewConsumedUnconfirmed);
    assert_eq!(
        bob.endpoint.dispatch(message).await.unwrap_err().outcome(),
        Outcome::ViewConsumedUnconfirmed
    );
    a.close().await;
}
