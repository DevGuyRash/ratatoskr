//! Bounded work against accumulated state: execution-evidence appends awaiting the broker are
//! a bounded window whose withdrawn requests free their place, and picking the next dispatch
//! reads the pending inbox through its index in bounded transactions, passing over a paused
//! space's backlog without consuming it.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{Member, WAIT, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ApprovalConsumption, ApprovalDigest, EvidenceEvent, Payload, PrincipalKind, TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, InboxState, SpaceKind};
use rtk_types::{HasOutcome, MessageRef, Outcome, RequestId, SpaceId, ThreadId, WakeLevel};

fn text(space: SpaceId, thread: ThreadId, text: &str) -> Compose {
    Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    )
}

async fn backlog<P, J>(pki: &common::Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = rtk_testkit::TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let network = common::loopback_network(&ca, pki.clock.clone(), &[port]);
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector = || {
        rtk_sdk::WssConnector::new(
            network.clone(),
            destination.clone(),
            rtk_net::Limits::default(),
        )
    };
    let member = Member::enroll(pki, 4201, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let mut ids = Vec::new();
    for i in 0..80 {
        ids.push(
            member
                .endpoint
                .send_text(space, thread, format!("offline {i}"))
                .await
                .unwrap(),
        );
    }
    let client = BrokerClient::start(member.endpoint.clone(), connector());
    client.connected(WAIT).await.unwrap();
    for id in &ids {
        client.wait_accepted(*id, WAIT).await.unwrap();
    }
    let first = member.endpoint.sent_ref(ids[0]).await.unwrap();
    client.close().await;
    // A pending erasure update must also drain more than a preparation page in FIFO order.
    for i in 0..80 {
        ids.push(
            member
                .endpoint
                .send_text(space, thread, format!("after burn {i}"))
                .await
                .unwrap(),
        );
    }
    member.endpoint.burn_local(first).await.unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), connector());
    client.connected(WAIT).await.unwrap();
    for id in ids.iter().skip(80) {
        client.wait_accepted(*id, WAIT).await.unwrap();
    }
    eventually(&member.endpoint, || async {
        member.endpoint.erasure(first).await.unwrap() == rtk_sdk::Erasure::Erased
    })
    .await;
    let last = member
        .endpoint
        .sent_ref(*ids.last().unwrap())
        .await
        .unwrap();
    assert!(
        matches!(member.endpoint.body(last).await.unwrap().payload, Payload::Text(text) if text.text == "after burn 79")
    );
    assert_eq!(
        member
            .endpoint
            .history(space)
            .await
            .unwrap()
            .iter()
            .filter(|entry| entry.kind == rtk_types::Kind::Text)
            .count(),
        160
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_backlog_and_a_burn_update_drain_in_order_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    backlog(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_backlog_and_a_burn_update_drain_in_order_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    backlog(&pki, &broker).await;
}

async fn team(
    pki: &common::Pki,
    alice: &Member,
    a: &BrokerClient,
    bob: &Member,
) -> (SpaceId, ThreadId) {
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, alice, a, bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    (space, thread)
}

async fn held(member: &Member, message: MessageRef) {
    eventually(&member.endpoint, || async {
        member
            .endpoint
            .history(message.space)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message == message)
    })
    .await;
}

async fn send(alice: &Member, a: &BrokerClient, compose: Compose) -> MessageRef {
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    alice.endpoint.sent_ref(id).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_appends_awaiting_the_broker_are_bounded_and_withdrawn_ones_free_their_place() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.withhold_evidence_acks();
    let alice = Member::enroll(&pki, 601, PrincipalKind::Agent).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = SpaceId::from_bytes([6; 16]);
    let event = EvidenceEvent::ApprovalConsumption(ApprovalConsumption {
        approval: ApprovalDigest([1; 32]),
        request_id: RequestId::from_bytes([2; 16]),
        consumer: alice.device,
        time: pki.now(),
    });

    // A broker that never acknowledges: 64 appends wait, and the window is full.
    let mut waiting = Box::pin(futures::future::join_all(
        (0..64).map(|_| client.append_evidence(space, event.clone())),
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut waiting)
            .await
            .is_err()
    );
    let refused = client
        .append_evidence(space, event.clone())
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Overloaded);

    // Their callers give up: the session forgets them, and a new append is taken in (it waits
    // for its acknowledgment rather than being refused).
    drop(waiting);
    let taken = tokio::time::timeout(
        Duration::from_millis(500),
        client.append_evidence(space, event.clone()),
    )
    .await;
    assert!(taken.is_err(), "taken into the window, waiting");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_dispatch_passes_over_a_paused_backlog_and_a_long_settled_history() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 611, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 612, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, 613, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let (paused, paused_thread) = team(&pki, &alice, &a, &bob).await;
    let (busy, busy_thread) = team(&pki, &alice, &a, &bob).await;
    let send = |compose: Compose| send(&alice, &a, compose);
    let wake = |space: SpaceId, thread: ThreadId| {
        let mut compose = text(space, thread, "your turn");
        compose.wake = WakeLevel::Normal;
        compose.wake_targets = BTreeSet::from([bob.principal]);
        compose
    };

    // Carol joins the first space: Bob's automation there pauses until he acknowledges.
    join(&pki, &alice, &a, &carol, paused).await;
    let first = send(wake(paused, paused_thread)).await;
    let mut last = first;
    for _ in 0..2 {
        last = send(wake(paused, paused_thread)).await;
    }
    held(&bob, last).await;
    // A history of messages that wake no one, longer than one bounded pass, then a wake.
    for i in 0..130 {
        send(text(busy, busy_thread, &format!("note {i}"))).await;
    }
    let woken = send(wake(busy, busy_thread)).await;
    held(&bob, woken).await;
    assert!(bob.endpoint.automation_paused(paused).await.unwrap());

    let dispatched = bob.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(dispatched.message, woken);
    let settled = bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.message.space == busy && entry.state == InboxState::InboxOnly)
        .count();
    assert_eq!(settled, 130);
    // The paused space's backlog is untouched: nothing was consumed.
    let held: Vec<MessageRef> = bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.message.space == paused && entry.state == InboxState::Pending)
        .map(|entry| entry.message)
        .collect();
    assert_eq!(held.len(), 3);
    assert!(bob.endpoint.next_dispatch().await.unwrap().is_none());

    // Acknowledged, the space's automation resumes in order.
    bob.endpoint
        .acknowledge_membership(paused, None)
        .await
        .unwrap();
    let resumed = bob.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(resumed.message, first);
    for client in [a, b, c] {
        client.close().await;
    }
}
