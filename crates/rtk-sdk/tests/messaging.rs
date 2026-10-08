//! Two enrolled endpoints, a direct space, and messages through the validation pipeline.

mod common;

use common::{Member, WAIT, direct_space, eventually, introduce, system_pki};
use rtk_proto::{DispatchPayload, Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, InboxState, SpaceKind, SpaceState};
use rtk_types::{Confidentiality, ConfidentialityLabel, Discoverability};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_endpoints_exchange_validated_messages_in_a_direct_space() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 2, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();

    let space = direct_space(&pki, &alice, &a, &bob).await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(
        info.kind,
        SpaceKind::Direct {
            peer: bob.principal
        }
    );
    assert_eq!(info.state, SpaceState::Active);
    assert_eq!(info.discoverability, Discoverability::Private);
    assert_eq!(info.confidentiality, Confidentiality::Sealed);
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert_eq!(info.members.len(), 2);
    let bob_info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(bob_info.epoch, info.epoch);

    let thread = info.main_thread;
    let sent = alice
        .endpoint
        .send_text(space, thread, "hello bob".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == seq)
    })
    .await;
    let entry = bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message.seq == seq)
        .unwrap();
    assert_eq!(entry.sender, alice.principal);
    assert_eq!(entry.state, InboxState::Pending);
    let dispatched = bob.endpoint.dispatch(entry.message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => assert_eq!(text.text, "hello bob"),
        other => panic!("unexpected payload {other:?}"),
    }
    bob.endpoint.injected(entry.message).await.unwrap();

    // And back the other way.
    let reply = bob
        .endpoint
        .send_text(space, thread, "hello alice".into())
        .await
        .unwrap();
    let reply_seq = b.wait_accepted(reply, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == reply_seq)
    })
    .await;
    a.close().await;
    b.close().await;
}
