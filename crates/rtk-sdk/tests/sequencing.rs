//! Sequencing at the endpoint (§5, §18.2–§18.5): sequencer generations fence per space, the
//! receive cursor and sender chains follow the authenticated order, and a Welcome's position
//! is the broker-signed position of the commit that added the device.

mod common;

use common::{Member, Pki, WAIT, direct_space, introduce};
use rtk_proto::{Deliver, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, HistoryStatus};
use rtk_types::{Generation, MessageRef, Outcome, SpaceId};

/// The broker log's item for `message`, with its annotation re-signed by the broker key at
/// `generation` (as a successor sequencer would sign it).
async fn at_generation(
    pki: &Pki,
    broker: &common::SqliteBroker,
    message: MessageRef,
    generation: Generation,
) -> Deliver {
    let item = broker
        .log(message.space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == message.seq)
        .unwrap();
    let mut annotation = item.annotation.statement.clone();
    annotation.generation = generation;
    Deliver {
        annotation: Signed::sign(annotation, &pki.broker).unwrap(),
        header: item.header,
        mls: item.mls,
    }
}

async fn status(member: &Member, space: SpaceId, message: MessageRef) -> Option<HistoryStatus> {
    member
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message == message)
        .map(|entry| entry.status)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequencer_generation_fences_only_its_own_space() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 501, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 502, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let one = direct_space(&pki, &alice, &a, &bob).await;
    let two = direct_space(&pki, &alice, &a, &bob).await;
    b.close().await;
    let mut sent = Vec::new();
    for space in [one, two, one] {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(space, thread, "hello".into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    // Space one's sequencer moved on to generation 2.
    bob.endpoint
        .process_delivery(at_generation(&pki, &broker, sent[0], Generation(2)).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, one, sent[0]).await,
        Some(HistoryStatus::Validated)
    );
    // Space two's own sequencer is still at generation 1: nothing fences it.
    bob.endpoint
        .process_delivery(at_generation(&pki, &broker, sent[1], Generation(1)).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, two, sent[1]).await,
        Some(HistoryStatus::Validated)
    );
    // In space one an older generation is fenced.
    bob.endpoint
        .process_delivery(at_generation(&pki, &broker, sent[2], Generation(1)).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, one, sent[2]).await,
        Some(HistoryStatus::Denied(Outcome::Fenced))
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_position_is_the_broker_signed_position_of_its_commit() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 511, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 512, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct {
                peer: bob.principal,
            },
        )
        .await
        .unwrap();
    let admission = pki.committer_admission(space, bob.principal, &alice);
    for member in [&alice, &bob] {
        member
            .endpoint
            .record_committer_admission(admission.clone())
            .await
            .unwrap();
    }
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) =
        bob.endpoint.consider_invitation(invitation).await.unwrap()
    else {
        panic!("bob's manifest allows the join");
    };
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();

    // Moving the position (to make every later delivery look already processed) breaks the
    // broker's signature over it: the Welcome is discarded unprocessed.
    let mut forged = welcome.clone();
    forged.commit.statement.seq = rtk_types::Seq(u64::MAX);
    let refused = bob.endpoint.accept_welcome(forged).await.unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused),
        Outcome::SignatureInvalid
    );
    assert!(bob.endpoint.space_info(space).await.is_err());

    bob.endpoint.accept_welcome(welcome.clone()).await.unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        welcome.commit.statement.seq
    );
    a.close().await;
    b.close().await;
}
