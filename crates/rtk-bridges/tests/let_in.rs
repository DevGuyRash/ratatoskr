#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! The end of an attachment takes its bridge out of the space (PRD §17.6), and takes back that
//! admission only: whoever was a member before, came in by hand or is a person stays, whatever anybody
//! claims, and a bridge does not come back by a backup of itself.
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/world.rs"]
mod world;
// The support modules reach the descriptors of every platform through this crate's root.
#[allow(unused_imports)]
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_bridges::{
    attach::{self, AttachPlan},
    registration::Registration,
    store::BridgeStore,
};
use rtk_sdk::{BrokerClient, DepartureReason, SpaceState};
use rtk_types::{Outcome, RegistrationId, SpaceId};
use std::sync::Arc;
use world::{Base, SERIAL, Scenario, milestones};

const REGISTRATION: RegistrationId = RegistrationId::from_bytes([77; 16]);

fn system() -> Arc<dyn rtk_env::Clock> {
    Arc::new(rtk_env::SystemClock)
}
async fn is_member(at: &sdk::Member, space: SpaceId, who: &sdk::Member) -> bool {
    let info = at.endpoint.space_info(space).await.unwrap();
    info.members.contains(&who.principal)
}
/// Whether `at` knows that `who` has to leave because an attachment ended.
async fn has_to_leave(at: &sdk::Member, space: SpaceId, who: &sdk::Member) -> bool {
    let departures = at.endpoint.departures(space).await.unwrap();
    departures.iter().any(|departure| {
        departure.device == who.device && departure.reason == DepartureReason::AttachmentEnded
    })
}
/// Wait until `registration` stands at `at`, or does not.
async fn stands(at: &sdk::Member, space: SpaceId, registration: RegistrationId, expected: bool) {
    sdk::eventually(&at.endpoint, || async {
        let held = at.endpoint.bridge_attachments(space).await.unwrap();
        let mut held = held.iter().map(|row| row.attachment.registration);
        held.any(|held| held == registration) == expected
    })
    .await;
}
/// `alice` ends `registration`, and the devices of `others` know.
async fn ends(
    (alice, a): (&sdk::Member, &BrokerClient),
    space: SpaceId,
    registration: RegistrationId,
    others: [&sdk::Member; 2],
) {
    let end = alice.endpoint.announce_detached(space, registration).await;
    a.wait_accepted(end.unwrap(), sdk::WAIT).await.unwrap();
    for human in [&[alice], &others[..]].concat() {
        stands(human, space, registration, false).await;
    }
}
/// Alice says that `plan` is attached, past every guard of her own software, and it stands.
async fn claims(base: &Base, plan: &AttachPlan) {
    base.approve_attachment(plan, &[&base.bob]).await;
    announces(base, plan).await;
}
async fn announces(base: &Base, plan: &AttachPlan) {
    let (alice, space) = (&base.alice, base.space);
    let (_, approval) = attach::approval(&alice.endpoint, plan).await.unwrap();
    let config = plan.config(alice.principal, alice.device).unwrap();
    let announcement = rtk_sdk::BridgeAnnouncement {
        declaration: Registration::declaration_of(&config).unwrap(),
        bridge: plan.bridge,
        approved: Some(rtk_sdk::BridgeApproved {
            reach_bound: plan.reach_bound,
            approval,
            relay_certificate: None,
        }),
    };
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let sent = alice.endpoint.send(rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: rtk_sdk::BRIDGE_ATTACHMENT_CONTROL.into(),
            body: rtk_codec::to_vec(&announcement).unwrap(),
        }),
    ));
    base.a
        .wait_accepted(sent.await.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    for human in [&base.alice, &base.bob, &base.carol] {
        stands(human, base.space, plan.registration, true).await;
    }
}
/// Alice, or another host, lets `who` in by hand, as an ordinary member.
async fn by_hand(base: &Base, who: &sdk::Member) {
    by_hand_of(base, &base.alice, who).await;
}
async fn by_hand_of(base: &Base, host: &sdk::Member, who: &sdk::Member) {
    let client = base.client_of(host);
    base.world.join(host, client, who, base.space).await;
    for human in [&base.bob, &base.carol] {
        sdk::eventually(&human.endpoint, || is_member(human, base.space, who)).await;
        world::acknowledge_pending(human, base.space).await;
    }
}
/// The bridge was attached, that ended and it is out. Then Alice invites the same agent by hand.
async fn a_former_bridge_by_hand() -> Box<Scenario> {
    let s = Scenario::new().await;
    s.adopted().await;
    let humans = [&s.bob, &s.carol];
    ends((&s.alice, &s.a), s.space, s.id, humans).await;
    for human in [&s.alice, &s.bob, &s.carol] {
        assert!(has_to_leave(human, s.space, &s.member).await);
    }
    s.alice.endpoint.remove_departed(&s.a).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        let info = s.member.endpoint.space_info(s.space).await.unwrap();
        info.state == SpaceState::Removed
    })
    .await;
    by_hand(&s, &s.member).await;
    s
}
/// Every device that may takes out who has to leave, and `who` is still in.
async fn stays(base: &Base, who: &sdk::Member) {
    for (human, client) in [
        (&base.alice, &base.a),
        (&base.bob, &base.b),
        (&base.carol, &base.c),
    ] {
        assert!(!has_to_leave(human, base.space, who).await);
        human.endpoint.remove_departed(client).await.unwrap();
        assert!(is_member(human, base.space, who).await);
    }
}

/// Alice let an agent in by hand. Later she has the space approve it as a bridge, says that it is
/// attached, and ends that. Her own device let it in, and still not for the attachment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_that_was_a_member_before_stays_one() {
    let _serial = SERIAL.lock().await;
    let s = a_former_bridge_by_hand().await;
    claims(&s, &s.plan(REGISTRATION, 24)).await;
    let humans = [&s.bob, &s.carol];
    ends((&s.alice, &s.a), s.space, REGISTRATION, humans).await;
    stays(&s, &s.member).await;
    assert!(!s.bridge.leave_where_ended(s.space).await.unwrap());
}

/// The bridge is let in, and Alice's daemon stops before it announces the attachment. Everybody
/// learns that it failed without a word from her or from the bridge, and who may takes it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everybody_sees_that_an_attachment_was_never_announced() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let s = Scenario::invited(Arc::new(clock.clone())).await;
    s.bridge.serve_handoffs(&s.served()).await.unwrap();
    let alice = &s.alice.endpoint;
    let let_in = attach::drive(alice, &s.a, None, &s.attacher_store, &s.attacher).await;
    assert!(let_in.unwrap());
    for human in [&s.bob, &s.carol] {
        sdk::eventually(&human.endpoint, || is_member(human, s.space, &s.member)).await;
        assert!(!has_to_leave(human, s.space, &s.member).await);
    }
    clock.advance(rtk_types::DurationMs::from_mins(61));
    for human in [&s.bob, &s.carol] {
        assert!(has_to_leave(human, s.space, &s.member).await);
    }
}

/// Alice takes the agent out, and everybody knows.
async fn removed_by_hand(s: &Scenario) {
    let removal = s.alice.endpoint.remove_device(s.space, s.member.device);
    s.a.wait_accepted(removal.await.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    for member in [&s.bob, &s.carol] {
        sdk::eventually(&member.endpoint, || async {
            !is_member(member, s.space, &s.member).await
        })
        .await;
    }
    sdk::eventually(&s.member.endpoint, || async {
        let info = s.member.endpoint.space_info(s.space).await.unwrap();
        info.state == SpaceState::Removed
    })
    .await;
}

/// Bob approves, Alice lets the agent in by hand, and then Carol approves too. The space had not
/// approved the attachment when the agent came in, by the approvals that Alice announces it with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_let_in_before_the_last_approval_stays() {
    let _serial = SERIAL.lock().await;
    let s = a_former_bridge_by_hand().await;
    removed_by_hand(&s).await;
    let plan = s.plan(REGISTRATION, 24);
    let attachment = s.ask(&plan).await;
    s.decide(&s.bob, &attachment).await;
    s.approved(&plan).await;
    let given = async || {
        let approval = attach::approval(&s.alice.endpoint, &plan).await;
        rtk_codec::to_vec(&approval.unwrap().1).unwrap()
    };
    let first = given().await;
    by_hand(&s, &s.member).await;
    s.decide(&s.carol, &attachment).await;
    sdk::eventually(&s.alice.endpoint, || async { given().await != first }).await;
    announces(&s, &plan).await;
    let humans = [&s.bob, &s.carol];
    ends((&s.alice, &s.a), s.space, REGISTRATION, humans).await;
    stays(&s, &s.member).await;
}

/// The attachment that let the bridge in ends, and another stands for it. It stays until that ends too,
/// also at Bob's device, which has lost what it knew of the attacher and cannot tell whether the other
/// one stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_stays_while_another_attachment_may_stand() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    claims(&s, &s.plan(REGISTRATION, 24)).await;
    let attacher = (&s.alice, &*s.a);
    ends(attacher, s.space, s.id, [&s.bob, &s.carol]).await;
    stands(&s.member, s.space, s.id, false).await;
    stays(&s, &s.member).await;
    assert!(!s.bridge.leave_where_ended(s.space).await.unwrap());

    rtk_store::EndpointStore::open(&s.bob.db)
        .unwrap()
        .with_txn(|tx| {
            let alice = s.alice.principal;
            let forgotten = tx
                .execute(
                    "DELETE FROM sdk_records WHERE kind = 'peer' AND key = ?1",
                    [alice.as_bytes().as_slice()],
                )
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
            assert_eq!(forgotten, 1);
            Ok(())
        })
        .unwrap();
    let held = s.bob.endpoint.bridge_attachments(s.space).await.unwrap();
    assert!(held.is_empty(), "he cannot tell");
    assert!(!has_to_leave(&s.bob, s.space, &s.member).await);

    ends(attacher, s.space, REGISTRATION, [&s.carol, &s.carol]).await;
    assert!(has_to_leave(&s.carol, s.space, &s.member).await);
}

/// Even the attacher inviting the agent between approval and announcement makes an ordinary
/// admission unless the Add was actually for the registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_does_not_claim_a_subsequent_manual_invitation() {
    let _serial = SERIAL.lock().await;
    let s = a_former_bridge_by_hand().await;
    removed_by_hand(&s).await;
    let plan = s.plan(REGISTRATION, 24);
    s.approve_attachment(&plan, &[&s.bob]).await;
    by_hand(&s, &s.member).await;
    announces(&s, &plan).await;
    ends((&s.alice, &s.a), s.space, REGISTRATION, [&s.bob, &s.carol]).await;
    stays(&s, &s.member).await;
}

/// Bob lets the agent in by hand after the space approved it as a bridge of Alice's, and before she says
/// that it is attached. It is not in by her.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_that_somebody_else_let_in_stays() {
    let _serial = SERIAL.lock().await;
    let s = a_former_bridge_by_hand().await;
    s.grant(&s.bob, |rights| {
        rights.extend(["invite", "admit"].map(|right| rtk_policy::Right::new(right).unwrap()));
    })
    .await;
    removed_by_hand(&s).await;
    let plan = s.plan(REGISTRATION, 24);
    s.approve_attachment(&plan, &[&s.bob]).await;
    by_hand_of(&s, &s.bob, &s.member).await;
    world::acknowledge_pending(&s.alice, s.space).await;
    announces(&s, &plan).await;
    let humans = [&s.bob, &s.carol];
    ends((&s.alice, &s.a), s.space, REGISTRATION, humans).await;
    stays(&s, &s.member).await;
}

/// Alice names Carol, a person, as the bridge. Her own software refuses that. Past it, Carol stays, also
/// if Alice let her in only after the approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_named_as_a_bridge_stays() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(system()).await;
    let plan = AttachPlan {
        bridge: base.carol.principal,
        ..base.plan(REGISTRATION, 24)
    };
    let refused = attach::check(&base.alice.endpoint, &plan, None).await;
    assert_eq!(refused.unwrap_err().0, Outcome::PolicyDenied);
    claims(&base, &plan).await;
    ends(
        (&base.alice, &base.a),
        base.space,
        REGISTRATION,
        [&base.bob, &base.carol],
    )
    .await;
    stays(&base, &base.carol).await;

    // Dave comes in where a bridge would: after the approval, by the attacher's own device.
    let dave = base
        .world
        .member(
            9207,
            rtk_proto::PrincipalKind::Human,
            rtk_types::KeyCustody::PrincipalHeld,
        )
        .await;
    for human in [&base.alice, &base.bob, &base.carol] {
        sdk::introduce(human, &dave).await;
    }
    let d = base.world.client(&dave).await;
    d.flush();
    // Detachment does not confirm the previous announcement for either voter.
    for member in [&base.alice, &base.bob] {
        world::review_destinations(member, base.space).await;
    }
    let second = RegistrationId::from_bytes([78; 16]);
    let plan = AttachPlan {
        bridge: dave.principal,
        ..base.plan(second, 24)
    };
    base.approve_attachment(&plan, &[&base.bob]).await;
    by_hand(&base, &dave).await;
    announces(&base, &plan).await;
    ends(
        (&base.alice, &base.a),
        base.space,
        second,
        [&base.bob, &base.carol],
    )
    .await;
    stays(&base, &dave).await;
}

/// No member present for the approval or Add runs maintenance. Dora can see the outstanding
/// exposure on joining, but only her later grant permits the actual Remove.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_admitted_after_detach_finishes_the_removal() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    ends((&s.alice, &s.a), s.space, s.id, [&s.bob, &s.carol]).await;
    let (dora, d) = s.late_member(s.space).await;
    for human in [&s.bob, &s.carol] {
        world::acknowledge_pending(human, s.space).await;
    }
    assert!(has_to_leave(&dora, s.space, &s.member).await);
    dora.endpoint.remove_departed(&d).await.unwrap();
    assert!(is_member(&dora, s.space, &s.member).await);
    administers(&s, &dora).await;
    sdk::eventually(&dora.endpoint, || async {
        dora.endpoint.state_confirmation(s.space).await.unwrap()
            == rtk_sdk::StateConfirmation::Confirmed
    })
    .await;
    dora.endpoint.remove_departed(&d).await.unwrap();
    sdk::eventually(&s.alice.endpoint, || async {
        !is_member(&s.alice, s.space, &s.member).await
    })
    .await;
    assert!(!has_to_leave(&dora, s.space, &s.member).await);
}

/// Dora joins after a former bridge was let in by hand, and administers the space. The attachment that
/// ended before says nothing of the agent, at whoever was there and at whoever was not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_who_joined_later_takes_nobody_out() {
    let _serial = SERIAL.lock().await;
    let s = a_former_bridge_by_hand().await;
    // An old removal decision reaching the queue now must not affect this admission.
    assert_eq!(
        s.alice
            .endpoint
            .queue_bridge_removal(s.space, s.member.device)
            .await
            .unwrap(),
        None
    );
    let (dora, d) = s.late_member(s.space).await;
    for human in [&s.bob, &s.carol] {
        world::acknowledge_pending(human, s.space).await;
    }
    administers(&s, &dora).await;
    assert!(!has_to_leave(&dora, s.space, &s.member).await);
    dora.endpoint.remove_departed(&d).await.unwrap();
    assert!(is_member(&dora, s.space, &s.member).await);
    stays(&s, &s.member).await;
    // Its own service knows that it is in by hand.
    assert!(!s.bridge.leave_where_ended(s.space).await.unwrap());
}
async fn administers(base: &Base, who: &sdk::Member) {
    let admin = rtk_policy::Right::new("space:admin").unwrap();
    base.grant(who, |rights| {
        rights.insert(admin.clone());
    })
    .await;
    sdk::eventually(&who.endpoint, || async {
        let view = who.endpoint.authority_view(base.space, who.principal).await;
        view.is_ok_and(|view| view.rights.contains(&admin))
    })
    .await;
}

/// The restored bridge asks to be readmitted and Alice's device answers, for `rounds` or until it is in.
async fn asks_back(
    (bridge, m): (&sdk::Member, &BrokerClient),
    (alice, a): (&sdk::Member, &BrokerClient),
    space: SpaceId,
    rounds: usize,
) -> bool {
    for _ in 0..rounds {
        let _ = bridge.endpoint.drive_rejoin(m).await;
        let _ = alice.endpoint.drive_readmissions(a).await;
        let info = bridge.endpoint.space_info(space).await.unwrap();
        if info.state == SpaceState::Active {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    false
}
/// A backup of `bridge`, which says something after it.
async fn backed_up(bridge: &sdk::Member, m: &BrokerClient, space: SpaceId) -> Vec<u8> {
    let backup = bridge.snapshot();
    let thread = bridge.endpoint.space_info(space).await.unwrap().main_thread;
    let lost = bridge
        .endpoint
        .send_text(space, thread, "after the backup".into());
    m.wait_accepted(lost.await.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    backup
}
/// `bridge` comes back from `backup`, and knows that it is behind.
async fn restored(
    world: &deployment::Deployment,
    bridge: &mut sdk::Member,
    m: Arc<BrokerClient>,
    backup: &[u8],
    space: SpaceId,
) -> Arc<BrokerClient> {
    sdk::close_broker_client(m).await;
    bridge.restore(&world.pki, backup).await;
    let m = world.client(bridge).await;
    sdk::eventually(&bridge.endpoint, || async {
        let info = bridge.endpoint.space_info(space).await.unwrap();
        info.state == SpaceState::Rejoining
    })
    .await;
    m
}
async fn epoch(at: &sdk::Member, space: SpaceId) -> u64 {
    at.endpoint.space_info(space).await.unwrap().epoch
}

/// A bridge comes back from a backup twice while its attachment stands: it is readmitted, and it is
/// still in for that attachment. After the end a third backup does not bring it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_restored_from_a_backup_still_leaves_with_its_attachment() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let Scenario { base, id, .. } = *s;
    let Base {
        world,
        alice,
        a,
        bob,
        carol,
        member: mut bridge,
        mut m,
        space,
        bridge: service,
        ..
    } = base;
    drop(service);
    let attacher = (&alice, &*a);
    for stands in [true, true, false] {
        let backup = backed_up(&bridge, &m, space).await;
        if !stands {
            ends(attacher, space, id, [&bob, &carol]).await;
        }
        let before = epoch(&bob, space).await;
        m = restored(&world, &mut bridge, m, &backup, space).await;
        let rounds = if stands { 120 } else { 20 };
        let back = asks_back((&bridge, &m), attacher, space, rounds).await;
        assert_eq!(back, stands, "readmitted only while its attachment stands");
        if stands {
            sdk::eventually(&bob.endpoint, || async {
                epoch(&bob, space).await > before
            })
            .await;
        } else {
            assert_eq!(epoch(&bob, space).await, before);
        }
        for human in [&alice, &bob, &carol] {
            assert_eq!(has_to_leave(human, space, &bridge).await, !stands);
        }
    }
    alice.endpoint.remove_departed(&a).await.unwrap();
    sdk::eventually(&bob.endpoint, || async {
        !is_member(&bob, space, &bridge).await
    })
    .await;
}

/// A bridge comes back from a backup while its attachment stands, and its service goes on. When the
/// attachment ends it leaves by itself: no administrator is there to take it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_restored_from_a_backup_leaves_by_itself() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let Scenario { base, id, .. } = *s;
    let Base {
        world,
        alice,
        a,
        bob,
        carol,
        member: mut bridge,
        m,
        space,
        platform,
        carrier,
        bridge: service,
        store,
        ..
    } = base;
    drop(service);
    let attacher = (&alice, &*a);
    let backup = backed_up(&bridge, &m, space).await;
    let m = restored(&world, &mut bridge, m, &backup, space).await;
    assert!(asks_back((&bridge, &m), attacher, space, 120).await);
    let service = rtk_bridges::bridge::Bridge::new(
        bridge.endpoint.clone(),
        m.clone(),
        store,
        carrier,
        rtk_bridges::bridge::Provision {
            platform,
            local: rtk_bridges::registration::Local {
                credential: rtk_types::SecretHandleId::from_bytes([8; 16]),
                namespace: "team".into(),
                target: "channel".into(),
            },
            private_repository: false,
        },
        (),
        world::workers(),
        system(),
        Arc::new(rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(77),
            rtk_crypto::KeyClass::Device,
        )),
        milestones(),
    );
    assert!(!service.leave_where_ended(space).await.unwrap());
    // The driver looks for spaces to follow again after a while. It is asked to do so now.
    m.flush();
    ends(attacher, space, id, [&bob, &carol]).await;
    stands(&bridge, space, id, false).await;
    assert!(service.leave_where_ended(space).await.unwrap());
    sdk::eventually(&bob.endpoint, || async {
        !is_member(&bob, space, &bridge).await
    })
    .await;
}

/// The clocks of Alice and of Bob, who approves, run ahead of the server's. By the times that they and
/// the server write down, the bridge came in before Bob approved it. It leaves all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clocks_that_run_ahead_keep_no_bridge_in() {
    const AHEAD: i64 = 15_000;
    let _serial = SERIAL.lock().await;
    let mut base = Base::build(system()).await;
    let pki = &mut base.world.pki;
    let clock = std::mem::replace(&mut pki.clock, Arc::new(sdk::OffClock::new(AHEAD)));
    let other = base.c.clone();
    sdk::close_broker_client(std::mem::replace(&mut base.a, other.clone())).await;
    sdk::close_broker_client(std::mem::replace(&mut base.b, other)).await;
    base.alice.reopen(&base.world.pki).await;
    base.bob.reopen(&base.world.pki).await;
    base.world.pki.clock = clock;
    base.a = base.world.client(&base.alice).await;
    base.b = base.world.client(&base.bob).await;
    for client in [&base.a, &base.b] {
        client.refresh_authority().await.unwrap();
    }
    let plan = base.plan(REGISTRATION, 24);
    base.approve_attachment(&plan, &[&base.bob]).await;
    let approved = base.bob.endpoint.now();
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("attacher.db")).unwrap(),
        base.world.pki.pool.clone(),
    );
    let (alice, a, space) = (&base.alice.endpoint, &base.a, base.space);
    let now = alice.now();
    let held = attach::begin(alice, a, store.clone(), &milestones(), &plan, None, now)
        .await
        .unwrap();
    attach::invite(alice, a, None, &held).await.unwrap();
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    let admitted = attach::admit_offers(alice, a, None, &store, space).await;
    assert_eq!(admitted.unwrap(), [REGISTRATION]);
    let server = base.world.pki.now();
    assert!(server < approved, "it came in before that by the clocks");
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, base.member.principal).await;
    }
    // No member counts an approval before its time has come.
    while base.world.pki.now() <= approved {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    world::review_destinations(&base.alice, space).await;
    attach::publish(alice, a, &held).await.unwrap();
    for human in [&base.bob, &base.carol] {
        stands(human, base.space, REGISTRATION, true).await;
    }
    ends(
        (&base.alice, &base.a),
        base.space,
        REGISTRATION,
        [&base.bob, &base.carol],
    )
    .await;
    for human in [&base.bob, &base.carol] {
        assert!(has_to_leave(human, base.space, &base.member).await);
    }
}
