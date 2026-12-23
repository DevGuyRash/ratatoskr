//! A member that was away while somebody was added follows the space when it comes back (PRD §4.3,
//! §5): what it reads then is judged at the time the broker sequenced it. It never met the
//! newcomer, and nobody refreshes anything for it.

mod common;

use std::sync::Arc;

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, Compose, SpaceKind, SpaceState};
use rtk_types::{DurationMs, Timestamp};

async fn away_for(seed: u64, away: DurationMs) {
    // In the past until Bob is back: OpenMLS compares a leaf's lifetime with the host's clock too.
    let start = SystemClock.now().as_millis() - away.as_millis() - 60_000;
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    let connect =
        |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (a, b) = (connect(&alice), connect(&bob));
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;

    b.close().await;
    join(&pki, &alice, &a, &carol, space).await;
    common::confirm_growth(&alice, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let said = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Text("while Bob was away".into()),
        ))
        .await
        .unwrap();
    a.wait_accepted(said, WAIT).await.unwrap();
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    a.close().await;

    clock.advance(away);
    let b = connect(&bob);
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    assert!(info.devices.contains(&carol.device));
    eventually(&bob.endpoint, || async {
        !bob.endpoint.inbox().await.unwrap().is_empty()
    })
    .await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_two_hours() {
    away_for(12_101, DurationMs::from_hours(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_two_days() {
    away_for(12_111, DurationMs::from_days(2)).await;
}

/// Longer than the credentials of that time lasted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_thirty_one_days() {
    away_for(12_121, DurationMs::from_days(31)).await;
}
