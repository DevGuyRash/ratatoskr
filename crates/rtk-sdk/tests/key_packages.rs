//! The private half of a KeyPackage lasts as long as its join can complete, and no longer (PRD
//! §4.3): a device that was away for days still reads its Welcome, and one whose Welcome never
//! came keeps nothing that could open it.

mod common;

use std::sync::Arc;

use common::{Member, Pki, WAIT, introduce};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind, Welcome};
use rtk_types::{DurationMs, SpaceId, Timestamp};

/// Alice's Welcome for Bob, whose device then goes away; Bob's clock.
async fn welcomed(seed: u64) -> (Member, Member, Welcome, SpaceId, Arc<ManualClock>) {
    // In the past throughout: OpenMLS compares a KeyPackage's lifetime with the host's clock too.
    let start = SystemClock.now().as_millis() - DurationMs::from_days(32).as_millis();
    let clock = |at| Arc::new(ManualClock::new(Timestamp::from_millis(at)));
    let bobs = clock(start);
    let mut pki = Pki::new(clock(start));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    pki.clock = bobs.clone();
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        JoinDecision::Offer(offer) => *offer,
        JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        JoinDecision::Declined => panic!("Bob's manifest allows the join"),
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    client.close().await;
    (alice, bob, welcome, space, bobs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_add_still_opens_near_the_end_of_the_welcome_window() {
    let (_alice, bob, welcome, space, clock) = welcomed(11_301).await;
    clock.advance(DurationMs::from_days(27));
    assert_eq!(bob.endpoint.erase_ended_key_packages().await.unwrap(), 0);
    assert_eq!(bob.endpoint.accept_welcome(welcome).await.unwrap(), space);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_package_whose_welcome_never_came_opens_nothing_later() {
    let (_alice, bob, welcome, space, clock) = welcomed(11_311).await;
    clock.advance(DurationMs::from_days(30));
    assert_eq!(bob.endpoint.erase_ended_key_packages().await.unwrap(), 1);
    assert_eq!(bob.endpoint.erase_ended_key_packages().await.unwrap(), 0);
    bob.endpoint.accept_welcome(welcome).await.unwrap_err();
    assert!(bob.endpoint.space_info(space).await.is_err());
}
