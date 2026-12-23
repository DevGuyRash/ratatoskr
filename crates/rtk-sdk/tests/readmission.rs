//! Readmission of restored devices through the broker (PRD §4.6 step 4), where it meets an absent
//! readmitter, a hostile request or a space that refuses it. The daemon test drives the honest
//! path; these take the endpoint drivers one pass at a time.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
mod enrollment {
    //! What the deployment enrolls its members with.
    use super::sdk::{Member, Pki};
    pub async fn enroll_custody(
        pki: &Pki,
        seed: u64,
        kind: rtk_proto::PrincipalKind,
        custody: rtk_types::KeyCustody,
    ) -> Member {
        Member::enroll_with_custody(pki, seed, kind, pki.feeds(1), custody).await
    }
}
#[path = "common/mod.rs"]
mod sdk;
use deployment::Deployment;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{AuthorityRules, BrokerClient, RejoinRequest, SpaceKind, SpaceState};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, RequestId, SpaceId, Timestamp};
use sdk::{Member, WAIT, close_broker_client, eventually, introduce};
use std::sync::Arc;

async fn member(world: &Deployment, seed: u64) -> Member {
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    world.member(seed, PrincipalKind::Agent, custody).await
}

/// Alice's group space with `others`, each holding `invite` when `inviting`.
async fn space(
    world: &Deployment,
    alice: &Member,
    a: &BrokerClient,
    others: &[(&Member, &BrokerClient)],
    inviting: bool,
) -> SpaceId {
    let space = alice
        .endpoint
        .create_space(world.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    world.publish(alice, a, space).await;
    for (member, client) in others {
        client.flush();
        world.join(alice, a, member, space).await;
    }
    let others: Vec<&Member> = others.iter().map(|(member, _)| *member).collect();
    // An agent sends to a grown space once its policy took note of the growth.
    for member in others.iter().chain([&alice]) {
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    if inviting {
        // The space's sequencer enforces the right as well.
        let head = alice.endpoint.space_info(space).await.unwrap().cursor;
        let mut policy = rtk_broker::SpacePolicy::new_private(alice.principal);
        policy.generation = Generation(2);
        policy
            .roles
            .get_mut("member")
            .unwrap()
            .insert(Right::new("invite").unwrap());
        let _: rtk_broker::wire::AuthorityAck = a
            .request(&rtk_broker::wire::PolicyChange { space, policy }, WAIT)
            .await
            .unwrap();
        // A send carries the new generation once its member applied the notice.
        for member in others.iter().chain([&alice]) {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor > head
            })
            .await;
        }
    }
    for member in others.iter().filter(|_| inviting) {
        let rights = ["read", "send", "invite"];
        let id = alice
            .endpoint
            .publish_authority(
                space,
                member.principal,
                AuthorityRules {
                    rights: Some(rights.map(|r| Right::new(r).unwrap()).into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        for member in &others {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor >= seq
            })
            .await;
        }
    }
    space
}

/// Send once more from `member`, then bring its disk back from before that send.
async fn restore(
    world: &Deployment,
    member: &mut Member,
    client: Arc<BrokerClient>,
    space: SpaceId,
) -> Arc<BrokerClient> {
    let snapshot = member.snapshot();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = member
        .endpoint
        .send_text(space, thread, "after the snapshot".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    close_broker_client(client).await;
    member.restore(&world.pki, &snapshot).await;
    world.client(member).await
}

/// Wait until `member` applied everything sequenced so far, a readmission request included.
async fn judged(member: &Member, client: &BrokerClient, space: SpaceId) {
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = member
        .endpoint
        .send_text(space, thread, "later".into())
        .await
        .unwrap();
    let seq = client.wait_accepted(id, WAIT).await.unwrap();
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
}

async fn state(member: &Member, space: SpaceId) -> SpaceState {
    member.endpoint.space_info(space).await.unwrap().state
}

/// Every endpoint sees every device at a KT head that is current now.
async fn refresh_kt(world: &Deployment, members: &[&Member]) {
    for subject in members {
        let mut facts = subject.facts.clone();
        let certificate = facts.chain.last().unwrap().certificate.statement.clone();
        facts.kt.push(world.pki.kt(certificate));
        for member in members {
            member
                .endpoint
                .record_principal(facts.clone())
                .await
                .unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_request_asks_the_next_invite_holder() {
    // MLS judges a KeyPackage's lifetime by the machine's clock, so this one may not run ahead.
    let ago = DurationMs::from_mins(61);
    let start = SystemClock.now().as_millis() - ago.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let world = Deployment::start_on(clock.clone()).await;
    let alice = member(&world, 7101).await;
    let mut bob = member(&world, 7102).await;
    let carol = member(&world, 7103).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let space = space(&world, &alice, &a, &[(&bob, &b), (&carol, &c)], true).await;
    let b = restore(&world, &mut bob, b, space).await;
    assert_eq!(state(&bob, space).await, SpaceState::Rejoining);

    // The holder asked first never drives its readmissions; the other one does, throughout.
    let (absent, present) = if alice.principal < carol.principal {
        ((&alice, &a), (&carol, &c))
    } else {
        ((&carol, &c), (&alice, &a))
    };
    for _ in 0..3 {
        bob.endpoint.drive_rejoin(&b).await.unwrap();
        present
            .0
            .endpoint
            .drive_readmissions(present.1)
            .await
            .unwrap();
    }
    assert_eq!(state(&bob, space).await, SpaceState::Rejoining);

    clock.advance(ago);
    refresh_kt(&world, &[&alice, &bob, &carol]).await;
    // An hour on, admitting anyone takes a fresh view of the authority feeds, from a session of
    // its own: the last one lapsed.
    eventually(&present.0.endpoint, || async {
        present.1.refresh_authority().await.is_ok()
    })
    .await;
    tokio::time::timeout(WAIT * 2, async {
        while state(&bob, space).await != SpaceState::Active {
            // A pass that meets a step in progress is taken again.
            let _ = bob.endpoint.drive_rejoin(&b).await;
            let _ = present.0.endpoint.drive_readmissions(present.1).await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the next invite holder readmits the device");
    let roster = present.0.endpoint.space_info(space).await.unwrap().devices;
    assert!(roster.contains(&bob.device) && roster.contains(&absent.0.device));
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

/// The payload of a readmission request, as the broker carries it.
#[derive(serde::Serialize)]
struct Submission {
    rejoin: RejoinRequest,
}
async fn submit(client: &BrokerClient, id: u8, rejoin: RejoinRequest) -> Result<(), Outcome> {
    client
        .join_request(
            rejoin.space,
            RequestId::from_bytes([id; 16]),
            rtk_codec::to_vec(&Submission { rejoin }).unwrap(),
            None,
            None,
            WAIT,
        )
        .await
        .map(|_| ())
        .map_err(|error| error.outcome())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_the_device_did_not_sign_or_without_an_old_leaf_changes_nothing() {
    let world = Deployment::start().await;
    let alice = member(&world, 7111).await;
    let mut bob = member(&world, 7112).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let b = restore(&world, &mut bob, b, space).await;
    let genuine = bob
        .endpoint
        .rejoin_request(space, alice.principal)
        .await
        .unwrap();
    let before = alice.endpoint.space_info(space).await.unwrap();

    // Someone holding Bob's session, but not his device key, certifies a key of its own and signs
    // the consent with it. The signature verifies under the certificate the request carries.
    let intruder = SigningKey::generate(&mut SeededRng::from_u64(7113), KeyClass::Device);
    let mut forged = genuine.clone();
    forged.certificate.statement.device_key = intruder.verifying_key();
    forged.certificate = Signed::sign(forged.certificate.statement, &intruder).unwrap();
    forged.consent = Signed::sign(forged.consent.statement, &intruder).unwrap();
    submit(&b, 1, forged).await.unwrap();
    let settle = async || {
        judged(&alice, &a, space).await;
        alice.endpoint.drive_readmissions(&a).await.unwrap();
        alice.endpoint.space_info(space).await.unwrap()
    };
    let after = settle().await;
    assert_eq!(after.epoch, before.epoch, "no removal was committed");
    assert_eq!(after.devices, before.devices);

    // Alice removes Bob's device for good. The broker takes no request from a device outside the
    // roster of a private space.
    let id = alice
        .endpoint
        .remove_device(space, bob.device)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(submit(&b, 2, genuine.clone()).await, Err(Outcome::NotFound));
    // In a space anyone may ask to join it does, and the readmitter refuses: a device without an
    // old leaf is admitted anew, never readmitted.
    let info = alice.endpoint.space_info(space).await.unwrap();
    let mut policy = alice.endpoint.managed_policy(space).await.unwrap().policy;
    policy.discoverability = rtk_types::Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    let (id, _) = alice
        .endpoint
        .change_space_policy(
            space,
            info.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                policy: Some(policy),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    alice
        .endpoint
        .publish_managed_policy(&a, space)
        .await
        .unwrap();
    submit(&b, 3, genuine).await.unwrap();
    let removed = settle().await;
    assert_eq!(removed.devices, [alice.device].into());
    close_broker_client(a).await;
    close_broker_client(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_readmission_holds_up_no_other_and_waits_before_its_next_try() {
    let world = Deployment::start().await;
    let alice = member(&world, 7121).await;
    let mut bob = member(&world, 7122).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let refusing = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let healthy = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let b = restore(&world, &mut bob, b, healthy).await;
    bob.endpoint.drive_rejoin(&b).await.unwrap();
    for space in [refusing, healthy] {
        judged(&alice, &a, space).await;
    }
    // Alice is leaving one of the two spaces: she can commit nothing there any more, so every
    // step of that readmission is refused.
    alice.endpoint.request_space_leave(refusing).await.unwrap();
    let refused = alice.endpoint.drive_readmissions(&a).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // The refused one waits before its next try, so the pass right after has nothing refused.
    alice.endpoint.drive_readmissions(&a).await.unwrap();
    bob.endpoint.drive_rejoin(&b).await.unwrap();
    assert_eq!(state(&bob, healthy).await, SpaceState::Active);
    assert_eq!(state(&bob, refusing).await, SpaceState::Rejoining);
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// Both principals of a direct space may readmit each other, its creator included, and the
/// sequencer lets them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_restored_creator_of_a_direct_space_is_readmitted_by_its_peer() {
    let world = Deployment::start().await;
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    let mut alice = world
        .member(7131, PrincipalKind::Human, custody.clone())
        .await;
    let bob = world.member(7132, PrincipalKind::Human, custody).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = alice
        .endpoint
        .create_space(
            world.pki.template(SpaceTemplate::Direct),
            SpaceKind::Direct {
                peer: bob.principal,
            },
        )
        .await
        .unwrap();
    world.publish(&alice, &a, space).await;
    b.flush();
    world.join(&alice, &a, &bob, space).await;
    let a = restore(&world, &mut alice, a, space).await;
    assert_eq!(state(&alice, space).await, SpaceState::Rejoining);
    tokio::time::timeout(WAIT * 2, async {
        while state(&alice, space).await != SpaceState::Active {
            let _ = alice.endpoint.drive_rejoin(&a).await;
            let _ = bob.endpoint.drive_readmissions(&b).await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the peer readmits the creator");
    close_broker_client(a).await;
    close_broker_client(b).await;
}
