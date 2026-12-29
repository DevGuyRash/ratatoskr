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
#[path = "common/gifts.rs"]
mod gifts;
#[path = "common/mod.rs"]
mod sdk;
use deployment::Deployment;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, PrincipalKind,
    Signed,
};
use rtk_sdk::{AuthorityRules, BrokerClient, RejoinRequest, SpaceKind, SpaceState};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, RequestId, SpaceId, Timestamp};
use sdk::{Member, WAIT, close_broker_client, eventually, introduce};
use std::sync::Arc;

async fn member(world: &Deployment, seed: u64) -> Member {
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    world.member(seed, PrincipalKind::Agent, custody).await
}

/// Narrow `member`'s manifest to `decision` for everyone in `scope`.
async fn narrow(
    member: &Member,
    actions: &[ConsentAction],
    decision: ConsentDecision,
    scope: ConsentScope,
) {
    let held = member.endpoint.consent_manifest(member.principal).await;
    let mut next = held.unwrap().unwrap().statement;
    next.base_version = Some(next.version);
    next.version += 1;
    next.issued_at = member.endpoint.now();
    for action in actions {
        let mut expiry = None;
        if decision == ConsentDecision::Ask {
            // An ask that takes an allow's place ends no later.
            let allow = |rule: &ConsentRule| rule.action() == *action;
            expiry = next.rules.iter().find(|r| allow(r)).unwrap().expiry();
            next.rules.retain(|rule| !allow(rule));
        }
        let anyone = ConsentSubject::Anyone;
        let rule = ConsentRule::new(
            anyone, *action, decision, None, scope, expiry, false, None, None,
        );
        next.rules.push(rule.unwrap());
    }
    member.endpoint.narrow_consent(next).await.unwrap();
}

/// A human whose manifest asks before every contact and admission, which is the default of one
/// without a manifest too (§12.9): its controller accepts each join in a ceremony.
async fn asking(world: &Deployment, seed: u64) -> Member {
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    let member = world.member(seed, PrincipalKind::Human, custody).await;
    let actions = [ConsentAction::Contact, ConsentAction::Admission];
    narrow(
        &member,
        &actions,
        ConsentDecision::Ask,
        ConsentScope::Global,
    )
    .await;
    member
}

/// Take passes of `device` and of whoever may readmit it until it is back in `spaces` and its own
/// hold has ended, so that it may readmit others.
async fn returned(
    device: (&Member, &BrokerClient),
    others: &[(&Member, &BrokerClient)],
    spaces: &[SpaceId],
) {
    let last = std::sync::Mutex::new(Vec::new());
    let passes = async {
        loop {
            let mut back = !device.0.endpoint.resync_pending().await.unwrap();
            for space in spaces {
                back &= state(device.0, *space).await == SpaceState::Active;
            }
            if back {
                return;
            }
            // A pass that meets a step in progress is taken again.
            let mut pass = vec![device.0.endpoint.drive_rejoin(device.1).await];
            for (member, client) in others {
                pass.push(member.endpoint.drive_readmissions(client).await);
            }
            *last.lock().unwrap() = pass;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    if tokio::time::timeout(WAIT * 6, passes).await.is_err() {
        let mut missing = 0;
        for space in spaces {
            missing += u32::from(state(device.0, *space).await != SpaceState::Active);
        }
        let held = device.0.endpoint.resync_pending().await.unwrap();
        let last = last.lock().unwrap();
        panic!("{missing} spaces are missing, its hold stands: {held}, the last pass: {last:?}");
    }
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
    resumed(world, member).await
}

/// A new session of a member that was here before, which receives what it missed.
async fn resumed(world: &Deployment, member: &Member) -> Arc<BrokerClient> {
    let client = world.client(member).await;
    client.flush();
    client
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

/// Bob's restored device takes its place again. The invitation in its Welcome was a yes to that
/// device alone: his other one does not come in by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_invitation_of_a_return_lets_no_other_device_in() {
    let world = Deployment::start().await;
    let alice = member(&world, 7171).await;
    let mut bob = member(&world, 7172).await;
    let phone = bob.link_device(&world.pki, 7173).await;
    world.register(&bob).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &phone).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let b = restore(&world, &mut bob, b, space).await;
    let request = bob.endpoint.rejoin_request(space, alice.principal).await;
    let request = request.unwrap();
    submit(&b, 1, request.clone()).await.unwrap();
    let pending = alice.endpoint.readmit(request).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    let kept = welcome.invitation.clone();
    bob.endpoint.accept_welcome(welcome).await.unwrap();

    let decided = phone.endpoint.consider_invitation(kept).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = decided else {
        panic!("his manifest allows it");
    };
    let refused = alice.endpoint.admit(*offer).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.devices, [alice.device, bob.device].into());
    // Invited, it comes in. The space's locator key reaches it over a session of its own, which
    // reads its spaces from the first flush on.
    let p = resumed(&world, &phone).await;
    world.join(&alice, &a, &phone, space).await;
    close_broker_client(a).await;
    close_broker_client(b).await;
    close_broker_client(p).await;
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

/// The consent a controller gave when the device joined carries its return. What it signed since
/// does not have to allow a first contact today, but a deny withdraws it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_accepted_by_hand_covers_the_devices_return_until_the_controller_denies_it() {
    let world = Deployment::start().await;
    let alice = member(&world, 7141).await;
    let mut bob = asking(&world, 7142).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let group = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let b = restore(&world, &mut bob, b, group).await;
    let before = alice.endpoint.space_info(group).await.unwrap();
    returned((&bob, &b), &[(&alice, &a)], &[group]).await;
    let after = alice.endpoint.space_info(group).await.unwrap();
    // One commit took the old leaf out and put the new one in (§4.6 step 4).
    assert_eq!(after.epoch, before.epoch + 1);
    assert_eq!(after.devices, before.devices);
    eventually(&bob.endpoint, || async {
        let _ = bob.endpoint.drive_rejoin(&b).await;
        !bob.endpoint.resync_pending().await.unwrap()
    })
    .await;

    let b = restore(&world, &mut bob, b, group).await;
    let here = ConsentScope::Space(group);
    narrow(
        &bob,
        &[ConsentAction::Admission],
        ConsentDecision::Deny,
        here,
    )
    .await;
    let refused = bob.endpoint.drive_rejoin(&b).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    alice.endpoint.drive_readmissions(&a).await.unwrap();
    assert_eq!(state(&bob, group).await, SpaceState::Rejoining);
    // Nobody was asked, so the space did not change.
    assert_eq!(
        alice.endpoint.space_info(group).await.unwrap().epoch,
        after.epoch
    );
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// §4.6 step 4. The returning creator's own right cannot authorize another member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_sole_inviter_waits_for_an_authorized_device() {
    let world = Deployment::start().await;
    let mut alice = member(&world, 7151).await;
    let mut bob = asking(&world, 7152).await;
    let carol = member(&world, 7153).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let group = space(&world, &alice, &a, &[(&carol, &c), (&bob, &b)], false).await;

    // Bob can return via Alice, but not via another ordinary member.
    let b = restore(&world, &mut bob, b, group).await;
    let request = bob
        .endpoint
        .rejoin_request(group, carol.principal)
        .await
        .unwrap();
    let refused = carol.endpoint.readmit(request).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    returned((&bob, &b), &[(&alice, &a), (&carol, &c)], &[group]).await;

    let a = restore(&world, &mut alice, a, group).await;
    let before = bob.endpoint.space_info(group).await.unwrap();
    let request = alice
        .endpoint
        .rejoin_request(group, bob.principal)
        .await
        .unwrap();
    let refused = bob.endpoint.readmit(request).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);

    alice.endpoint.drive_rejoin(&a).await.unwrap();
    bob.endpoint.drive_readmissions(&b).await.unwrap();
    assert_eq!(
        bob.endpoint.space_info(group).await.unwrap().epoch,
        before.epoch
    );
    assert_eq!(state(&alice, group).await, SpaceState::Rejoining);
    assert_eq!(
        alice.endpoint.awaited_readmissions().await.unwrap(),
        [group]
    );
    assert!(alice.endpoint.resync_pending().await.unwrap());
    close_broker_client(a).await;
    close_broker_client(b).await;
    close_broker_client(c).await;
}

/// §4.6, §7.7. The broker and device lost a suffix of history. A member
/// still holds the device's comparison from the lost epoch. A real readmission
/// separates those claims, but does not excuse two claims on the new leaf.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_comparisons_across_a_proven_return_are_disputed() {
    use rtk_crypto::KeyStore;
    let world = Deployment::start().await;
    let alice = member(&world, 7154).await;
    let mut bob = member(&world, 7155).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let group = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let mut old = bob.endpoint.comparison(group).await.unwrap();
    let key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    // Model the comparison from the missing suffix, one commit past the snapshot.
    old.checkpoint.statement.epoch += 1;
    old.checkpoint.statement.position.0 += 1;
    old.checkpoint.statement.epoch_authenticator = [7; 32];
    old.checkpoint = Signed::sign(old.checkpoint.statement, &key).unwrap();

    let b = restore(&world, &mut bob, b, group).await;
    returned((&bob, &b), &[(&alice, &a)], &[group]).await;
    let mut current = bob.endpoint.comparison(group).await.unwrap();
    assert_eq!(
        current.checkpoint.statement.epoch,
        old.checkpoint.statement.epoch
    );
    alice.endpoint.compare_peer(current.clone()).await.unwrap();
    let conflict = alice.endpoint.compare_peer(old).await.unwrap();
    let rtk_kt::VerificationState::Contradicted { evidence } = conflict else {
        panic!("the two histories must stop the space");
    };
    assert_eq!(evidence.attributed_party(), None);
    assert_eq!(state(&alice, group).await, SpaceState::Contradicted);
    let trouble = alice.endpoint.trouble(group).await.unwrap();
    assert!(trouble.disputed_with.contains(&bob.principal));
    assert!(trouble.contradiction.unwrap().0.response.is_none());

    // The disputed claim is the most recent one. It cannot mask a second
    // conflict with the earlier claim from this same admission.
    current.checkpoint.statement.epoch_authenticator[0] ^= 1;
    current.checkpoint = Signed::sign(current.checkpoint.statement, &key).unwrap();
    alice.endpoint.compare_peer(current).await.unwrap();
    assert!(matches!(alice.endpoint.fork_response(group).await.unwrap(),
        rtk_sdk::ForkResponse::MemberReinitialize { member, .. } if member == bob.principal));
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// Whom the broker named to readmit a device, as the device keeps it.
#[derive(serde::Serialize)]
struct Named {
    principals: Vec<rtk_types::PrincipalId>,
    asked: Timestamp,
}

/// The broker says whom to ask, and is trusted for no more than that. Mallory was a member once
/// and still has its signed policy. If the restored creator asked her, she could bring its device
/// into a false copy of the group and read what it sends. It asks only members it knew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_device_returns_through_no_one_its_own_record_does_not_name_a_member() {
    let world = Deployment::start().await;
    let mut alice = member(&world, 7191).await;
    let carol = member(&world, 7192).await;
    let mallory = member(&world, 7193).await;
    for (one, other) in [(&alice, &carol), (&alice, &mallory), (&carol, &mallory)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let c = world.client(&carol).await;
    let m = world.client(&mallory).await;
    let group = space(&world, &alice, &a, &[(&carol, &c), (&mallory, &m)], true).await;
    let id = alice.endpoint.remove_device(group, mallory.device).await;
    let gone = a.wait_accepted(id.unwrap(), WAIT).await.unwrap();
    for member in [&alice, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(group).await.unwrap().cursor >= gone
        })
        .await;
    }
    let a = restore(&world, &mut alice, a, group).await;

    let lie = Named {
        principals: vec![mallory.principal],
        asked: alice.endpoint.now(),
    };
    let say = "INSERT INTO sdk_records(kind, key, value) VALUES ('rejoin-readmitters', ?1, ?2)";
    let bytes = rtk_codec::to_vec(&lie).unwrap();
    let database = rusqlite::Connection::open(&alice.db).unwrap();
    database.execute(say, (group.as_bytes(), bytes)).unwrap();
    let refused = alice.endpoint.drive_rejoin(&a).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    let refused = alice.endpoint.rejoin_request(group, mallory.principal);
    assert_eq!(refused.await.unwrap_err().outcome(), Outcome::NotAdmitted);
    assert_eq!(state(&alice, group).await, SpaceState::Rejoining);

    let forget = "DELETE FROM sdk_records WHERE kind = 'rejoin-readmitters'";
    assert_eq!(database.execute(forget, []).unwrap(), 1);
    returned((&alice, &a), &[(&carol, &c)], &[group]).await;
    for client in [a, c, m] {
        close_broker_client(client).await;
    }
}

/// The readmitter commits, and is gone before the device hears of it, until the device's consent
/// has lapsed. The device never left the roster, so it asks again. A member that was away all the
/// while judges the commit by when it was sequenced, not by when it reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readmitter_lost_after_its_commit_leaves_the_device_a_member_that_may_ask_again() {
    let ago = DurationMs::from_mins(61);
    let start = SystemClock.now().as_millis() - ago.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let world = Deployment::start_on(clock.clone()).await;
    let alice = member(&world, 7161).await;
    let mut bob = member(&world, 7162).await;
    let carol = member(&world, 7163).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let group = space(&world, &alice, &a, &[(&carol, &c), (&bob, &b)], false).await;
    let b = restore(&world, &mut bob, b, group).await;
    close_broker_client(c).await;

    bob.endpoint.drive_rejoin(&b).await.unwrap();
    let request = bob
        .endpoint
        .rejoin_request(group, alice.principal)
        .await
        .unwrap();
    let lost = alice.endpoint.readmit(request).await.unwrap();
    a.wait_accepted(lost.commit, WAIT).await.unwrap();
    let info = alice.endpoint.space_info(group).await.unwrap();
    assert!(info.devices.contains(&bob.device));

    clock.advance(ago);
    // Time goes on from here, as it does for everybody. A message of Alice's that got no answer goes
    // again after a few seconds (§10.1), and what she does next in the space waits behind it.
    let time = tokio::spawn(async move {
        let step = DurationMs::from_millis(50);
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(step.as_millis())).await;
            clock.advance(step);
        }
    });
    refresh_kt(&world, &[&alice, &bob, &carol]).await;
    eventually(&alice.endpoint, || async {
        a.refresh_authority().await.is_ok()
    })
    .await;
    returned((&bob, &b), &[(&alice, &a)], &[group]).await;
    let c = resumed(&world, &carol).await;
    let epoch = alice.endpoint.space_info(group).await.unwrap().epoch;
    eventually(&carol.endpoint, || async {
        let _ = c.refresh_authority().await;
        carol.endpoint.space_info(group).await.unwrap().epoch == epoch
    })
    .await;
    assert_eq!(state(&carol, group).await, SpaceState::Active);
    time.abort();
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

/// A member's readmissions are not a stranger's join requests: more spaces than those an hour
/// allows come back at once. A space whose only member is the restored device has nobody to ask:
/// it asks nobody, stays readable, and holds up nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_space_comes_back_at_once_and_one_without_another_member_holds_up_none() {
    let world = Deployment::start().await;
    let alice = member(&world, 7171).await;
    let mut bob = member(&world, 7172).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let solo = bob
        .endpoint
        .create_space(world.pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    world.publish(&bob, &b, solo).await;
    let mut spaces = Vec::new();
    for _ in 0..13 {
        spaces.push(space(&world, &alice, &a, &[(&bob, &b)], false).await);
    }
    let log = rusqlite::Connection::open(world.dir.path().join("primary.db")).unwrap();
    let items = || -> i64 {
        let count = "SELECT count(*) FROM space_log WHERE space_id = ?1";
        log.query_row(count, [solo.as_bytes()], |row| row.get(0))
            .unwrap()
    };
    let before = items();
    let b = restore(&world, &mut bob, b, spaces[12]).await;
    returned((&bob, &b), &[(&alice, &a)], &spaces).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.drive_rejoin(&b).await.unwrap();
        !bob.endpoint.resync_pending().await.unwrap()
    })
    .await;
    assert_eq!(state(&bob, solo).await, SpaceState::Rejoining);
    // The space's log holds no request of its own device to itself.
    let read = rtk_broker::wire::ReadmittersRead { space: solo };
    let named: rtk_broker::wire::Readmitters = b.request(&read, WAIT).await.unwrap();
    assert!(named.principals.is_empty());
    assert_eq!(items(), before);
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// The broker signs one authority head over all the spaces a member asks about. It is lower once
/// the member left one, and another one at the same position once it joined one instead: neither is
/// a rollback or a fork, so its authority stays as fresh as a member's that never moved (§5.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_changes_its_spaces_still_refreshes_its_authority() {
    let world = Deployment::start().await;
    let alice = member(&world, 7181).await;
    let bob = member(&world, 7182).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let left = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let kept = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    b.refresh_authority().await.unwrap();

    let id = alice.endpoint.remove_device(left, bob.device).await;
    a.wait_accepted(id.unwrap(), WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        state(&bob, left).await == SpaceState::Removed
    })
    .await;
    b.refresh_authority().await.unwrap();
    let other = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    b.refresh_authority().await.unwrap();
    for space in [kept, other] {
        assert_eq!(state(&bob, space).await, SpaceState::Active);
    }
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// SEC-7.11-REVOKE-BURN, §4.6: a device that was restored and came back may have forgotten what it
/// had ended, so what it gave before is over for every holder, also for one that was away all the
/// while and finds it in the space as if it had never left. Its own secrets stay its own, and what
/// it gives now stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_device_gave_before_its_restore_is_over_for_everybody_else() {
    use rtk_sdk::{SecretEnd, SecretStanding};
    let world = Deployment::start().await;
    let alice = member(&world, 7191).await;
    let mut bob = member(&world, 7192).await;
    let carol = member(&world, 7193).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    // Alice alone may readmit him, so he does not wait for Carol, who is away.
    let space = space(&world, &alice, &a, &[(&bob, &b), (&carol, &c)], false).await;
    let (_, given) = gifts::give((&bob, &b), space, 1, 1, &[&carol]).await;
    let backup = bob.snapshot();
    let (_, forgotten) = gifts::give((&bob, &b), space, 3, 1, &[&carol]).await;
    gifts::read((&carol, &c), &bob, space).await;
    for gift in [given, forgotten] {
        assert!(matches!(
            gifts::standing(&carol, gift).await,
            SecretStanding::Stands { .. }
        ));
    }

    close_broker_client(c).await;
    close_broker_client(b).await;
    bob.restore(&world.pki, &backup).await;
    let b = world.client(&bob).await;
    eventually(&bob.endpoint, || async {
        state(&bob, space).await == SpaceState::Rejoining
    })
    .await;
    returned((&bob, &b), &[(&alice, &a)], &[space]).await;
    let after = given.after;
    assert!(
        !bob.endpoint
            .secret_maker_stayed(space, after)
            .await
            .unwrap(),
        "it knows that its copies are over"
    );
    b.refresh_authority().await.unwrap();
    assert!(matches!(
        gifts::standing(&bob, given).await,
        SecretStanding::Stands { .. }
    ));
    let (_, new) = gifts::give((&bob, &b), space, 2, 1, &[&carol]).await;

    let c = world.client(&carol).await;
    gifts::read((&carol, &c), &bob, space).await;
    for gift in [given, forgotten] {
        assert_eq!(
            gifts::standing(&carol, gift).await,
            SecretStanding::Ended(SecretEnd::CreatorAway)
        );
    }
    assert!(matches!(
        gifts::standing(&carol, new).await,
        SecretStanding::Stands { .. }
    ));
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

/// A device that was removed after its backup finds nobody to readmit it. It can give the space up,
/// though it was not alone there, and its other work goes on (§4.6 step 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_since_its_backup_can_give_the_space_up() {
    let world = Deployment::start().await;
    let alice = member(&world, 7195).await;
    let mut bob = member(&world, 7196).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let backup = bob.snapshot();
    let removal = alice
        .endpoint
        .remove_device(space, bob.device)
        .await
        .unwrap();
    a.wait_accepted(removal, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        state(&bob, space).await == SpaceState::Removed
    })
    .await;
    close_broker_client(b).await;
    bob.restore(&world.pki, &backup).await;
    let b = world.client(&bob).await;
    assert_eq!(state(&bob, space).await, SpaceState::Rejoining);
    assert!(!bob.endpoint.abandon_rejoin(space).await.unwrap());
    assert_eq!(state(&bob, space).await, SpaceState::Removed);
    eventually(&bob.endpoint, || async {
        let _ = bob.endpoint.drive_rejoin(&b).await;
        !bob.endpoint.resync_pending().await.unwrap()
    })
    .await;
    for client in [a, b] {
        close_broker_client(client).await;
    }
}

/// A change of Carol's rights is missing when a membership commit overtakes it.
/// Bob rejoins with fresh state. The other space remains usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_missed_a_change_for_good_comes_back_by_itself() {
    comes_back_by_itself(false).await;
}

/// The same while he is away, after he asked: he reads what was written until then all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_is_let_in_while_it_is_away_reads_what_was_written_before() {
    comes_back_by_itself(true).await;
}

/// Bob went without a change of Carol's rights that a commit has overtaken since. He goes on, and asks
/// to be let in again.
struct Behind {
    world: Deployment,
    alice: Member,
    a: Arc<BrokerClient>,
    bob: Member,
    /// Nothing while he is away.
    b: Option<Arc<BrokerClient>>,
    carol: Member,
    c: Arc<BrokerClient>,
    d: Arc<BrokerClient>,
    dave: Member,
    /// The space where that happened, and one that Bob shares with Alice alone.
    group: SpaceId,
    other: SpaceId,
}

async fn behind(seed: u64) -> Behind {
    let world = Deployment::start().await;
    let alice = member(&world, seed).await;
    let bob = member(&world, seed + 1).await;
    let carol = member(&world, seed + 2).await;
    let dave = member(&world, seed + 3).await;
    for (one, other) in [
        (&alice, &bob),
        (&alice, &carol),
        (&bob, &carol),
        (&alice, &dave),
        (&bob, &dave),
        (&carol, &dave),
    ] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let other = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let group = space(&world, &alice, &a, &[(&bob, &b), (&carol, &c)], true).await;
    judged(&alice, &a, group).await;
    let before = alice.endpoint.space_info(group).await.unwrap().cursor;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(group).await.unwrap().cursor >= before
    })
    .await;
    close_broker_client(b).await;

    let rights = ["read", "send", "invite", "burn"].map(|right| Right::new(right).unwrap());
    let rules = AuthorityRules {
        rights: Some(rights.into()),
        ..Default::default()
    };
    let changed = alice
        .endpoint
        .publish_authority(group, carol.principal, rules);
    let changed = a.wait_accepted(changed.await.unwrap(), WAIT).await.unwrap();
    let bundles = alice
        .endpoint
        .export_bundle_with_options(group, before, 1 << 20, 100, false)
        .await
        .unwrap();
    for bytes in bundles {
        let bundle = rtk_proto::UnverifiedBundle::decode(&bytes)
            .unwrap()
            .verify(&alice.endpoint.device_key())
            .unwrap();
        for item in bundle.into_items() {
            if let rtk_proto::BundleItem::Sequenced(mut delivery) = item {
                if delivery.annotation.statement.seq == changed {
                    delivery.mls.clear();
                }
                bob.endpoint.process_delivery(delivery).await.unwrap();
            }
        }
    }
    let info = bob.endpoint.space_info(group).await.unwrap();
    assert_eq!(info.cursor, changed, "nothing else was sequenced meanwhile");
    assert!(info.agents_held);

    let d = resumed(&world, &dave).await;
    world.join(&alice, &a, &dave, group).await;
    let epoch = alice.endpoint.space_info(group).await.unwrap().epoch;
    let b = resumed(&world, &bob).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(group).await.unwrap().epoch >= epoch
    })
    .await;
    // He goes on until somebody lets him in.
    for of in [group, other] {
        assert_eq!(state(&bob, of).await, SpaceState::Active);
    }
    judged(&bob, &b, group).await;
    let awaited = bob.endpoint.awaited_readmissions().await.unwrap();
    assert!(
        awaited.is_empty(),
        "it holds up no work elsewhere: {awaited:?}"
    );

    Behind {
        world,
        alice,
        a,
        bob,
        b: Some(b),
        carol,
        c,
        d,
        dave,
        group,
        other,
    }
}

impl Behind {
    /// Alice writes, and lets Bob in, who asked and is not there. Returns what she wrote.
    async fn lets_him_in(&self) -> rtk_types::MessageRef {
        let (alice, group) = (&self.alice.endpoint, self.group);
        let info = alice.space_info(group).await.unwrap();
        let text = alice.send_text(group, info.main_thread, "before".into());
        let text = text.await.unwrap();
        self.a.wait_accepted(text, WAIT).await.unwrap();
        eventually(alice, || async {
            for (member, client) in [(&self.alice, &self.a), (&self.carol, &self.c)] {
                let _ = member.endpoint.drive_readmissions(client).await;
            }
            alice.space_info(group).await.unwrap().epoch > info.epoch
        })
        .await;
        judged(&self.alice, &self.a, group).await;
        alice.sent_ref(text).await.unwrap()
    }
    /// Bob asks Alice, and she lets him in, but does not hand him the Welcome.
    async fn lets_him_in_by_hand(&self, id: u8) -> rtk_sdk::PendingAdmission {
        let request = self
            .bob
            .endpoint
            .rejoin_request(self.group, self.alice.principal);
        let request = request.await.unwrap();
        submit(self.b(), id, request.clone()).await.unwrap();
        let pending = self.alice.endpoint.readmit(request).await.unwrap();
        self.a.wait_accepted(pending.commit, WAIT).await.unwrap();
        judged(&self.alice, &self.a, self.group).await;
        pending
    }
    async fn close(self) {
        for client in [self.a, self.c, self.d].into_iter().chain(self.b) {
            close_broker_client(client).await;
        }
    }
    /// He asks for whatever he still has to ask for, and goes away.
    async fn away(&mut self) {
        let b = self.b.take().unwrap();
        self.bob.endpoint.drive_rejoin(&b).await.unwrap();
        close_broker_client(b).await;
    }
    async fn back(&mut self) {
        self.b = Some(resumed(&self.world, &self.bob).await);
    }
    fn b(&self) -> &BrokerClient {
        self.b.as_ref().unwrap()
    }
    /// Bob's program starts again, and compares its spaces with the server before anything else (§4.6).
    async fn starts_again(&mut self) {
        let store = rtk_store::EndpointStore::open(&self.bob.db).unwrap();
        let config = self
            .world
            .pki
            .config(self.bob.keystore.clone(), self.bob.seed + 5000);
        self.bob.endpoint = rtk_sdk::Endpoint::open(store, config).await.unwrap();
        let first =
            BrokerClient::start_bootstrap(self.bob.endpoint.clone(), self.world.connector());
        first.connected(WAIT).await.unwrap();
        first.synchronize_endpoint().await.unwrap();
        first.close().await;
    }
    /// Take passes until Bob is back, his agents may work, and somebody confirmed what he holds.
    async fn comes_back(&self) {
        let (bob, group) = (&self.bob.endpoint, self.group);
        let back = async {
            while bob.space_info(group).await.unwrap().agents_held {
                // A pass that meets a step in progress is taken again.
                let _ = bob.drive_rejoin(self.b()).await;
                for (member, client) in [(&self.alice, &self.a), (&self.carol, &self.c)] {
                    let _ = member.endpoint.drive_readmissions(client).await;
                }
                bob.request_state_confirmations().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(WAIT * 10, back)
            .await
            .expect("somebody lets him in");
    }
}

async fn comes_back_by_itself(away: bool) {
    let mut t = behind(7201).await;
    if away {
        t.away().await;
        let unread = t.lets_him_in().await;
        t.back().await;
        t.comes_back().await;
        t.bob.endpoint.body(unread).await.expect("he reads it");
    } else {
        t.comes_back().await;
    }
    let bob = &t.bob.endpoint;
    let view = bob.authority_view(t.group, t.carol.principal).await;
    assert!(view.unwrap().rights.contains(&Right::new("burn").unwrap()));
    eventually(bob, || async {
        let sure = bob.state_confirmation(t.group).await.unwrap();
        sure == rtk_sdk::StateConfirmation::Confirmed
    })
    .await;
    assert!(!bob.space_info(t.group).await.unwrap().agents_held);
    judged(&t.bob, t.b(), t.group).await;
    judged(&t.alice, &t.a, t.group).await;
    for member in [&t.alice, &t.carol] {
        assert_eq!(state(member, t.group).await, SpaceState::Active);
    }
    t.close().await;
}

/// Alice lets Bob in while he is away and removes him before he is back. He reads what was written
/// before the first of the two, and then learns of both. If his program started again meanwhile, it
/// takes none of the commits he has not read for a sign that his disk is an old copy, which would cost
/// him every other space (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_is_let_in_and_removed_while_it_is_away_learns_of_both() {
    for (seed, restarted) in [(7301, false), (7311, true)] {
        let mut t = behind(seed).await;
        t.away().await;
        let unread = t.lets_him_in().await;
        let removal = t.alice.endpoint.remove_device(t.group, t.bob.device).await;
        t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
        if restarted {
            t.starts_again().await;
        }
        t.back().await;
        eventually(&t.bob.endpoint, || async {
            let _ = t.bob.endpoint.drive_rejoin(t.b()).await;
            state(&t.bob, t.group).await == SpaceState::Removed
        })
        .await;
        t.bob.endpoint.body(unread).await.expect("he reads it");
        assert_eq!(state(&t.bob, t.other).await, SpaceState::Active);
        judged(&t.bob, t.b(), t.other).await;
        t.close().await;
    }
}

/// Bob was let in while he was away, and his program starts again before he reads that. Then he is
/// back, and has read nothing in his new stay but commits when it starts once more, after another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_was_let_in_again_is_no_old_copy_of_itself() {
    let mut t = behind(7321).await;
    t.away().await;
    let unread = t.lets_him_in().await;
    t.starts_again().await;
    t.back().await;
    t.comes_back().await;
    t.bob.endpoint.body(unread).await.expect("he reads it");
    t.away().await;

    let removal = t.alice.endpoint.remove_device(t.group, t.dave.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    t.starts_again().await;
    for space in [t.group, t.other] {
        assert_eq!(state(&t.bob, space).await, SpaceState::Active);
    }
    t.back().await;
    let epoch = t.alice.endpoint.space_info(t.group).await.unwrap().epoch;
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.group).await.unwrap().epoch == epoch
    })
    .await;
    t.close().await;
}

/// Alice's commit let Bob in, and she was gone before she could hand him the Welcome, until his
/// consent had lapsed. She still owes it to him: he comes back by that commit, and needs no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_is_handed_over_after_the_consent_behind_it_lapsed() {
    let ago = DurationMs::from_mins(61);
    let start = SystemClock.now().as_millis() - ago.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let world = Deployment::start_on(clock.clone()).await;
    let alice = member(&world, 7331).await;
    let mut bob = member(&world, 7332).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let group = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let b = restore(&world, &mut bob, b, group).await;
    bob.endpoint.drive_rejoin(&b).await.unwrap();
    // She has read what he asked.
    judged(&alice, &a, group).await;
    // Her connection ends before the commit leaves, and with it this pass.
    let epoch = alice.endpoint.space_info(group).await.unwrap().epoch;
    close_broker_client(a).await;
    let nowhere = BrokerClient::start(alice.endpoint.clone(), world.connector_at(1));
    alice
        .endpoint
        .drive_readmissions(&nowhere)
        .await
        .expect_err("nobody accepted the commit yet");
    nowhere.close().await;
    let a = resumed(&world, &alice).await;
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(group).await.unwrap().epoch == epoch + 1
    })
    .await;

    clock.advance(ago);
    refresh_kt(&world, &[&alice, &bob]).await;
    eventually(&alice.endpoint, || async {
        a.refresh_authority().await.is_ok()
    })
    .await;
    eventually(&bob.endpoint, || async {
        let _ = alice.endpoint.drive_readmissions(&a).await;
        let _ = bob.endpoint.drive_rejoin(&b).await;
        state(&bob, group).await == SpaceState::Active
    })
    .await;
    for member in [&alice, &bob] {
        let info = member.endpoint.space_info(group).await.unwrap();
        assert_eq!(info.epoch, epoch + 1, "no second commit");
    }
    for client in [a, b] {
        close_broker_client(client).await;
    }
}

/// Holds the client's questions about the authority feeds back while `held`, as a slow line does.
struct Slow {
    inner: rtk_sdk::WssConnector,
    held: tokio::sync::watch::Sender<bool>,
    waits: Arc<tokio::sync::Notify>,
}
struct SlowTransport {
    inner: rtk_sdk::WssTransport,
    held: tokio::sync::watch::Receiver<bool>,
    waits: Arc<tokio::sync::Notify>,
}
impl rtk_sdk::Connector for Slow {
    type Transport = SlowTransport;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        let transport = SlowTransport {
            inner,
            held: self.held.subscribe(),
            waits: self.waits.clone(),
        };
        Ok((transport, exporter))
    }
}
impl rtk_proto::FrameTransport for SlowTransport {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        let batch = rtk_sdk::SessionBatch::open(&frame);
        let mut sent = batch.iter().flat_map(|batch| &batch.statement.frames);
        if *self.held.borrow() && sent.any(|frame| frame.op == "endpoint.feeds") {
            self.waits.notify_one();
            self.held.wait_for(|held| !held).await.unwrap();
        }
        self.inner.send(frame).await
    }
    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        self.inner.recv().await
    }
}

/// §4.6 step 5: Bob's device asks for the feeds, and before that question reaches the server its space
/// comes back. The answer is dated after the return and says nothing of the space, so it does not end
/// the hold. When that ends, the device knows of the burn and the revocation it had forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_ends_only_when_what_ended_before_the_return_is_known() {
    use rtk_sdk::{SecretEnd, SecretStanding};
    let world = Deployment::start().await;
    let alice = member(&world, 7196).await;
    let mut bob = member(&world, 7197).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = space(&world, &alice, &a, &[(&bob, &b)], false).await;
    let hour = DurationMs::from_hours(1);
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let right = Right::new("send").unwrap();
    let key = alice.endpoint.device_key();
    let capability = alice
        .endpoint
        .grant_capability(space, key, [right].into(), hour);
    let work = rtk_sdk::RequestSpec {
        space,
        thread,
        op: "send".into(),
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: alice.endpoint.now().saturating_add(hour),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    let (sent, request) = alice.endpoint.request(work).await.unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let asked = alice.endpoint.sent_ref(sent).await.unwrap();
    let (_, gift) = gifts::give((&alice, &a), space, 1, 1, &[&bob]).await;
    gifts::read((&bob, &b), &alice, space).await;
    let stands = gifts::standing(&bob, gift).await;
    assert!(
        matches!(stands, SecretStanding::Stands { .. }),
        "{stands:?}"
    );

    let backup = bob.snapshot();
    let later = bob.endpoint.send_text(space, thread, "later".into());
    b.wait_accepted(later.await.unwrap(), WAIT).await.unwrap();
    close_broker_client(b).await;
    gifts::burn((&alice, &a), asked).await;
    a.revoke_secret(space, gift.handle, None).await.unwrap();
    bob.restore(&world.pki, &backup).await;
    let slow = Slow {
        inner: world.connector(),
        held: tokio::sync::watch::channel(false).0,
        waits: Default::default(),
    };
    let (held, waits) = (slow.held.clone(), slow.waits.clone());
    let b = Arc::new(BrokerClient::start_bootstrap(bob.endpoint.clone(), slow));
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        state(&bob, space).await == SpaceState::Rejoining
    })
    .await;
    let rejoin = bob.endpoint.rejoin_request(space, alice.principal).await;
    let rejoin = rejoin.unwrap();
    // The broker lets a leaf be replaced while its device asks for it.
    submit(&b, 1, rejoin.clone()).await.unwrap();
    let pending = alice.endpoint.readmit(rejoin).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();

    held.send_replace(true);
    let refresh = tokio::spawn({
        let b = b.clone();
        async move { b.refresh_authority().await }
    });
    tokio::time::timeout(WAIT, waits.notified()).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    held.send_replace(false);
    refresh.await.unwrap().unwrap();

    assert!(!bob.endpoint.resync_pending().await.unwrap());
    let begun = bob.endpoint.begin_handling(space, request).await;
    assert_eq!(
        begun.map_err(|error| error.outcome()),
        Err(Outcome::BurnedBeforeDelivery)
    );
    let ended = gifts::standing(&bob, gift).await;
    assert!(
        matches!(ended, SecretStanding::Ended(SecretEnd::Revoked { .. })),
        "{ended:?}"
    );
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// Alice lets Bob in whenever he asks, and no Welcome reaches him, so he reads none of those stays. The
/// server remembers the oldest, so many and no more, and the latest. Then he takes a Welcome and is
/// back. If Alice removed him before that, he only knows that he waits, and his controller can end that.
/// The Welcome of his last stay tells him that he was removed. His other space goes on all the time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_let_in_more_often_than_a_server_remembers_learns_where_it_stands() {
    for (seed, removed) in [(7401, false), (7411, true)] {
        let mut t = behind(seed).await;
        for id in 1..70 {
            t.lets_him_in_by_hand(id).await;
        }
        let pending = t.lets_him_in_by_hand(70).await;
        let mut welcome = t.alice.endpoint.welcome(pending).await.unwrap();
        close_broker_client(t.b.take().unwrap()).await;
        if removed {
            let removal = t.alice.endpoint.remove_device(t.group, t.bob.device).await;
            t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
        }
        t.starts_again().await;
        t.back().await;
        judged(&t.bob, t.b(), t.other).await;
        assert_eq!(state(&t.bob, t.group).await, SpaceState::Contradicted);
        if removed {
            let asked = t.bob.endpoint.drive_rejoin(t.b()).await;
            assert_eq!(asked.unwrap_err().outcome(), Outcome::NotFound);
            assert!(t.bob.endpoint.awaits_return(t.group).await.unwrap());
        } else {
            let pending = t.lets_him_in_by_hand(71).await;
            welcome = t.alice.endpoint.welcome(pending).await.unwrap();
        }
        t.bob.endpoint.accept_welcome(welcome).await.unwrap();
        if removed {
            eventually(&t.bob.endpoint, || async {
                state(&t.bob, t.group).await == SpaceState::Removed
            })
            .await;
        } else {
            judged(&t.bob, t.b(), t.group).await;
            assert_eq!(state(&t.bob, t.group).await, SpaceState::Active);
        }
        assert_eq!(state(&t.bob, t.other).await, SpaceState::Active);
        judged(&t.bob, t.b(), t.other).await;
        t.close().await;
    }
}

/// Alice lets Bob in whenever he asks, more often than the server keeps his stays apart, and no Welcome
/// reaches him. Then one comes that began a stay in the middle. His program starts again before he read
/// any of it. That is no old copy of him: his other space goes on, and he reads what was said in that stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_welcome_of_a_stay_in_the_middle_costs_no_other_space() {
    let mut t = behind(7421).await;
    for id in 1..64 {
        t.lets_him_in_by_hand(id).await;
    }
    let pending = t.lets_him_in_by_hand(64).await;
    let middle = t.alice.endpoint.welcome(pending).await.unwrap();
    let thread = t.alice.endpoint.space_info(t.group).await.unwrap();
    let text = t
        .alice
        .endpoint
        .send_text(t.group, thread.main_thread, "for that stay".into());
    let text = text.await.unwrap();
    t.a.wait_accepted(text, WAIT).await.unwrap();
    let said = t.alice.endpoint.sent_ref(text).await.unwrap();
    for id in 65..=66 {
        t.lets_him_in_by_hand(id).await;
    }
    close_broker_client(t.b.take().unwrap()).await;
    t.bob.endpoint.accept_welcome(middle).await.unwrap();
    assert_eq!(state(&t.bob, t.group).await, SpaceState::Active);
    t.starts_again().await;
    assert_eq!(state(&t.bob, t.other).await, SpaceState::Active);
    t.back().await;
    judged(&t.bob, t.b(), t.other).await;
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.body(said).await.is_ok()
    })
    .await;
    t.close().await;
}

/// Bob is let in again `times` times and no Welcome reaches him. Then he is removed and invited anew, let in
/// again once, and removed. The Welcome of the new invitation reaches him late, and his program starts
/// again. His other space has nothing to do with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_invitation_after_many_returns_costs_no_other_space() {
    for (seed, times) in [(7801, 5u8), (7811, 63)] {
        let mut t = behind(seed).await;
        for id in 1..=times {
            t.lets_him_in_by_hand(id).await;
        }
        let removes = async || {
            let removal = t.alice.endpoint.remove_device(t.group, t.bob.device).await;
            t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
            judged(&t.alice, &t.a, t.group).await;
        };
        removes().await;
        let invitation = t.alice.endpoint.invite(t.group, t.bob.principal).await;
        let decided = t
            .bob
            .endpoint
            .consider_invitation(invitation.unwrap())
            .await;
        let offer = match decided.unwrap() {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            rtk_sdk::JoinDecision::Held { .. } => sdk::accept_from_airlock(&t.bob, t.group).await,
            other => panic!("{other:?}"),
        };
        let pending = t.alice.endpoint.admit(offer).await.unwrap();
        t.a.wait_accepted(pending.commit, WAIT).await.unwrap();
        judged(&t.alice, &t.a, t.group).await;
        let late = t.alice.endpoint.welcome(pending).await.unwrap();
        t.lets_him_in_by_hand(times + 1).await;
        removes().await;
        close_broker_client(t.b.take().unwrap()).await;
        t.bob.endpoint.accept_welcome(late).await.unwrap();
        t.starts_again().await;
        assert_eq!(
            state(&t.bob, t.other).await,
            SpaceState::Active,
            "{times} returns"
        );
        t.back().await;
        judged(&t.bob, t.b(), t.other).await;
        t.close().await;
    }
}
