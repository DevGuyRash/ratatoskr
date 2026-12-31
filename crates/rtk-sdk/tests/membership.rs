//! Spaces and membership (§4.3, §6.1, §6.11, §20): locked direct and note-to-self spaces admit
//! only their locked principals; growth is shown before the next send, pauses agent automation,
//! and under `expansion: hold` needs a ceremony from a human; threads are opaque to the broker;
//! pairing is unavailable in this build.

mod common;

async fn former_member_introduction_case<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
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
    let alice = Member::enroll(pki, 8201, PrincipalKind::Human).await;
    let mut bob = Member::enroll(pki, 8202, PrincipalKind::Human).await;
    let other = bob.link_device(pki, 8203).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &other).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    let c = BrokerClient::start(other.endpoint.clone(), connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let shared = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, shared).await;
    join(pki, &alice, &a, &other, shared).await;
    let removed = alice
        .endpoint
        .remove_device(shared, other.device)
        .await
        .unwrap();
    a.wait_accepted(removed, WAIT).await.unwrap();
    let info = alice.endpoint.space_info(shared).await.unwrap();
    assert!(info.members.contains(&bob.principal));
    assert!(info.devices.contains(&bob.device));
    assert!(!info.devices.contains(&other.device));
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(shared).await.unwrap().epoch == info.epoch
    })
    .await;
    assert_eq!(
        bob.endpoint
            .readable_epochs(shared, Some(other.device))
            .await
            .unwrap(),
        vec![info.epoch - 1]
    );
    assert_eq!(
        alice.endpoint.readable_epochs(shared, None).await.unwrap(),
        (0..=info.epoch).collect::<Vec<_>>()
    );
    let DirectSpace::Proposed { invitation, .. } = bob
        .endpoint
        .open_direct(
            pki.template(SpaceTemplate::Direct),
            alice.principal,
            true,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("direct proposal");
    };
    assert!(
        matches!(
            alice
                .endpoint
                .consider_invitation(*invitation)
                .await
                .unwrap(),
            JoinDecision::Offer(_)
        ),
        "a principal with a remaining leaf still shares a space"
    );

    let removed = alice
        .endpoint
        .remove_device(shared, bob.device)
        .await
        .unwrap();
    a.wait_accepted(removed, WAIT).await.unwrap();
    assert!(
        !alice
            .endpoint
            .space_info(shared)
            .await
            .unwrap()
            .members
            .contains(&bob.principal)
    );
    let DirectSpace::Proposed { space, invitation } = bob
        .endpoint
        .open_direct(
            pki.template(SpaceTemplate::Direct),
            alice.principal,
            true,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("new direct proposal");
    };
    assert!(
        matches!(
            alice
                .endpoint
                .consider_invitation(*invitation)
                .await
                .unwrap(),
            JoinDecision::Held { .. }
        ),
        "retained rights cannot bypass a fresh introduction"
    );
    let airlock = alice.endpoint.airlock().await.unwrap();
    let item = airlock.iter().find(|item| item.space == space).unwrap();
    assert!(item.introduction && item.direct);
    assert_eq!(item.inviter, bob.principal);
    assert!(
        alice.endpoint.space_info(space).await.is_err(),
        "no direct space before the ceremony"
    );
    a.close().await;
    b.close().await;
    c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn former_members_require_a_new_introduction_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    former_member_introduction_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn former_members_require_a_new_introduction_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    former_member_introduction_case(&pki, &broker).await;
}

use std::collections::BTreeSet;

use common::{Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_crypto::KeyStore;
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Payload, PrincipalKind,
    Signed, TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, DEVICE_KEY, DirectSpace, JoinDecision, SpaceKind};
use rtk_types::{HasOutcome, Outcome, PrincipalId, SpaceId, WakeLevel};

/// What somebody said still counts when the device they said it on is out (PRD §17.6: whether a bridge
/// ever came is read from it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_removed_device_said_still_counts() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 8311, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 8312, PrincipalKind::Agent).await;
    let phone = bob.link_device(&pki, 8313).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &phone).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let said = bob.endpoint.send_text(space, thread, "here".into());
    b.wait_accepted(said.await.unwrap(), WAIT).await.unwrap();
    let heard = || async {
        alice
            .endpoint
            .heard_bridge_this_stay(space, bob.principal)
            .await
            .unwrap()
    };
    eventually(&alice.endpoint, heard).await;
    join(&pki, &alice, &a, &phone, space).await;
    let through = alice.endpoint.space_info(space).await.unwrap().cursor;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= through
    })
    .await;
    b.close().await;
    let removed = alice.endpoint.remove_device(space, bob.device).await;
    a.wait_accepted(removed.unwrap(), WAIT).await.unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert!(!info.devices.contains(&bob.device));
    assert!(info.devices.contains(&phone.device));

    let checkpoint = alice.endpoint.chain_checkpoint(space).await.unwrap();
    assert!(
        !checkpoint
            .statement
            .chain_heads
            .iter()
            .any(|head| head.sender == phone.device)
    );
    assert!(heard().await);
    eventually(&phone.endpoint, || async {
        let info = phone.endpoint.space_info(space).await.unwrap();
        !info.devices.contains(&bob.device)
    })
    .await;
    assert!(
        phone
            .endpoint
            .heard_bridge_this_stay(space, bob.principal)
            .await
            .unwrap()
    );
    // The broker never tells the subject. A remaining member hands over the signed commit.
    let files = phone
        .endpoint
        .export_bundle_with_options(space, through, rtk_proto::MAX_BUNDLE_LEN, 100, false)
        .await
        .unwrap();
    for file in files {
        bob.endpoint.import_bundle(file).await.unwrap();
    }
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Removed
    );
    for client in [a, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_remove_write_failure_does_not_block_other_spaces_or_leave_a_partial_commit() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 8301, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 8302, PrincipalKind::Human).await;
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
    a.close().await;
    let leave = bob.endpoint.request_space_leave(space).await.unwrap();
    b.wait_accepted(leave, WAIT).await.unwrap();
    for delivery in broker.log(space).await {
        if delivery.annotation.statement.seq
            > alice.endpoint.space_info(space).await.unwrap().cursor
        {
            alice.endpoint.process_delivery(delivery).await.unwrap();
        }
    }
    let healthy = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let sent = alice
        .endpoint
        .send(Compose::new(
            healthy,
            alice
                .endpoint
                .space_info(healthy)
                .await
                .unwrap()
                .main_thread,
            Payload::Text(TextPayload {
                text: "unrelated space keeps sending".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    // Fail after the automatic Remove has staged its MLS and outbox writes. This models a
    // local write failure; no source endpoint or protocol validator is bypassed.
    let database = rusqlite::Connection::open(&alice.db).unwrap();
    database
        .execute_batch(
            "CREATE TRIGGER fail_self_remove BEFORE INSERT ON sdk_records
         WHEN NEW.kind = 'automatic-self-remove'
         BEGIN SELECT RAISE(ABORT, 'injected self-remove write failure'); END;",
        )
        .unwrap();
    for _ in 0..2 {
        let batch = alice.endpoint.outbox_batch(128).await.unwrap();
        assert!(
            !batch.is_empty(),
            "the unrelated space still makes progress"
        );
        assert!(
            batch
                .iter()
                .all(|(_, message)| message.header.statement.space == healthy),
            "no partial Remove escapes the failed transaction"
        );
    }
    database
        .execute_batch("DROP TRIGGER fail_self_remove")
        .unwrap();
    drop(database);
    assert!(
        alice
            .endpoint
            .outbox_batch(128)
            .await
            .unwrap()
            .iter()
            .any(|(_, message)| {
                message.header.statement.space == space
                    && message.header.statement.op_class == rtk_types::OpClass::Membership
            }),
        "the rolled-back Remove can be prepared again"
    );
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    // This test broker serves generic sends. Native membership-commit completion is
    // exercised by the daemon tests; here the unrelated send must reach acceptance.
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_space_admits_only_its_two_principals_and_a_solo_space_only_its_owner() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 161, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 162, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 163, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    // `rtk dm bob` reuses it; a re-issued principal is someone else and finds nothing.
    assert_eq!(
        alice.endpoint.direct_space(bob.principal).await.unwrap(),
        Some(space)
    );
    assert_eq!(
        alice
            .endpoint
            .direct_space(PrincipalId::from_bytes([0xEE; 16]))
            .await
            .unwrap(),
        None
    );

    // A third principal cannot be invited (T-ADM-7)...
    let refused = alice
        .endpoint
        .invite(space, carol.principal)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // ...nor admitted through an offer answering another invitation: admission check (e).
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let mut forged = invitation.clone();
    forged.statement.invitee = carol.principal;
    assert!(carol.endpoint.consider_invitation(forged).await.is_err());
    let JoinDecision::Offer(offer) = bob.endpoint.consider_invitation(invitation).await.unwrap()
    else {
        panic!("bob consents");
    };
    let mut offer = *offer;
    let carol_cert = carol.endpoint.identity().await.unwrap().certificate;
    offer.certificate = carol_cert;
    assert!(alice.endpoint.admit(offer).await.is_err());
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(
        info.members,
        BTreeSet::from([alice.principal, bob.principal])
    );

    // Note-to-self: only its owner.
    let solo = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let refused = alice
        .endpoint
        .invite(solo, bob.principal)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let solo_info = alice.endpoint.space_info(solo).await.unwrap();
    assert_eq!(solo_info.kind, SpaceKind::Solo);
    assert_eq!(solo_info.members, BTreeSet::from([alice.principal]));
    for (locked, principal) in [
        (space, alice.principal),
        (space, bob.principal),
        (solo, alice.principal),
    ] {
        let view = alice
            .endpoint
            .authority_view(locked, principal)
            .await
            .unwrap();
        for name in ["invite", "admit", "list", "bridge:attach"] {
            let right = rtk_policy::Right::new(name).unwrap();
            assert!(
                !view.rights.iter().any(|held| held.covers(&right)),
                "{name} in a locked space"
            );
        }
    }
    // A direct space needs a different peer; a group template cannot make a locked space.
    assert!(
        alice
            .endpoint
            .create_space(
                pki.template(SpaceTemplate::Team),
                SpaceKind::Direct {
                    peer: bob.principal
                },
            )
            .await
            .is_err()
    );
    a.close().await;
    b.close().await;
}

/// Alice's team space with Bob (human) and Carol (agent); Dave then joins, a growth both see.
struct Team {
    pki: Pki,
    alice: Member,
    bob: Member,
    carol: Member,
    clients: Vec<BrokerClient>,
    space: rtk_types::SpaceId,
}

async fn team_with_growth() -> Team {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 165, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 166, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 167, PrincipalKind::Agent).await;
    let dave = Member::enroll(&pki, 168, PrincipalKind::Agent).await;
    for (x, y) in [
        (&alice, &bob),
        (&alice, &carol),
        (&alice, &dave),
        (&bob, &carol),
        (&bob, &dave),
        (&carol, &dave),
    ] {
        introduce(x, y).await;
    }
    let clients: Vec<BrokerClient> = [&alice, &bob, &carol, &dave]
        .into_iter()
        .map(|m| BrokerClient::start(m.endpoint.clone(), broker.connector()))
        .collect();
    for client in &clients {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &clients[0], &bob, space).await;
    join(&pki, &alice, &clients[0], &carol, space).await;
    // Bob and Carol acknowledge what they have seen so far, then Dave joins.
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
    }
    carol
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    join(&pki, &alice, &clients[0], &dave, space).await;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
    }
    let _ = dave;
    Team {
        pki,
        alice,
        bob,
        carol,
        clients,
        space,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn growth_is_shown_before_the_next_send_and_held_until_a_human_confirms_it() {
    let team = team_with_growth().await;
    let (bob, space) = (&team.bob, team.space);
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;

    // T-ADM-13/14: exactly what changed, and the send waits under `expansion: hold`.
    let changes = bob.endpoint.membership_changes(space).await.unwrap();
    let dave_device = changes
        .added
        .iter()
        .find(|cert| cert.principal != team.carol.principal)
        .map(|cert| cert.device)
        .expect("the new device is its own event");
    assert!(changes.rendered.contains(&dave_device.to_string()));
    let proposal = changes.proposal.clone().expect("a growth proposal");
    let held = bob
        .endpoint
        .send_text(space, thread, "hello all".into())
        .await
        .unwrap_err();
    assert_eq!(held.outcome(), Outcome::CeremonyRequired);
    // A human's acknowledgment without a ceremony is the same refusal.
    let refused = bob
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CeremonyRequired);

    // Confirmed on a separate device over exactly the rendered change.
    let key = bob.keystore.signing_key(DEVICE_KEY).unwrap().unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::DestinationGrowth,
            decision: CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: bob.device,
            confirmed_at: bob.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    bob.endpoint
        .acknowledge_membership(space, Some(confirmation))
        .await
        .unwrap();
    assert!(
        bob.endpoint
            .membership_changes(space)
            .await
            .unwrap()
            .added
            .is_empty()
    );
    let id = bob
        .endpoint
        .send_text(space, thread, "hello all".into())
        .await
        .unwrap();
    team.clients[1].wait_accepted(id, WAIT).await.unwrap();
    for client in team.clients {
        client.close().await;
    }
    let _ = (&team.pki, &team.alice);
}

/// §4.5: whoever is in a space sees which device approved a member's new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_new_device_is_shown_with_the_device_that_approved_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 2651, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 2652, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 2653, PrincipalKind::Agent).await;
    let phone = bob.link_device(&pki, 2654).await;
    for (x, y) in [
        (&alice, &bob),
        (&alice, &carol),
        (&alice, &phone),
        (&carol, &bob),
        (&carol, &phone),
    ] {
        introduce(x, y).await;
    }
    let clients = [&alice, &bob, &carol, &phone]
        .map(|m| BrokerClient::start(m.endpoint.clone(), broker.connector()));
    for client in &clients {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &clients[0], &bob, space).await;
    join(&pki, &alice, &clients[0], &carol, space).await;
    carol
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    join(&pki, &alice, &clients[0], &phone, space).await;
    eventually(&carol.endpoint, || async {
        let changes = carol.endpoint.membership_changes(space).await.unwrap();
        changes.added.iter().any(|cert| cert.device == phone.device)
    })
    .await;
    let shown = carol.endpoint.growth_since_last_send(space).await.unwrap();
    let line = format!(
        "+ new device {} of {} (approved by device {}, ",
        phone.device, bob.principal, bob.device
    );
    assert!(
        shown.changes.iter().any(|change| change.contains(&line)),
        "{:?}",
        shown.changes
    );
    for client in clients {
        client.close().await;
    }
}

/// A human who was away for the whole confirmation window is asked again, not locked out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_growth_nobody_confirmed_in_its_window_can_still_be_confirmed() {
    let team = team_with_growth().await;
    let (bob, space) = (&team.bob, team.space);
    let mut settings = bob.endpoint.operational_defaults().await.unwrap();
    settings.airlock_window = rtk_types::DurationMs::from_secs(3);
    bob.endpoint
        .configure_operational_defaults(settings)
        .await
        .unwrap();
    let first = bob
        .endpoint
        .membership_changes(space)
        .await
        .unwrap()
        .proposal
        .unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.now() > first.expiry
    })
    .await;
    common::confirm_growth(bob, space).await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let id = bob
        .endpoint
        .send_text(space, thread, "back again".into())
        .await
        .unwrap();
    team.clients[1].wait_accepted(id, WAIT).await.unwrap();
    for client in team.clients {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn growth_pauses_agent_automation_until_its_policy_acknowledges_it() {
    let team = team_with_growth().await;
    let (alice, carol, space) = (&team.alice, &team.carol, team.space);
    assert!(carol.endpoint.automation_paused(space).await.unwrap());
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "work for you".into(),
            supersedes: None,
        }),
    );
    compose.wake = WakeLevel::Normal;
    compose.wake_targets = BTreeSet::from([carol.principal]);
    let id = alice.endpoint.send(compose).await.unwrap();
    team.clients[0].wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    // UX-20: the warning pauses automation; nothing is consumed meanwhile.
    assert!(carol.endpoint.next_dispatch().await.unwrap().is_none());
    // The agent's own policy validates the change: automation resumes with the held message.
    carol
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    assert!(!carol.endpoint.automation_paused(space).await.unwrap());
    let dispatched = carol.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(dispatched.message, message);
    for client in team.clients {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thread_titles_stay_sealed_and_pairing_is_unavailable() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 171, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 172, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let title = "quarterly-numbers-0451";
    let thread = alice
        .endpoint
        .create_thread(space, title.into())
        .await
        .unwrap();
    let id = alice
        .endpoint
        .send_text(space, thread, "in the thread".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint.thread_title(space, thread).await.unwrap(),
        Some(title.to_owned())
    );
    assert_eq!(
        bob.endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .thread,
        thread
    );
    // The broker holds the opaque thread ID and never the title.
    for item in broker.log(space).await {
        let stored = rtk_codec::to_vec(&item).unwrap();
        assert!(
            !stored
                .windows(title.len())
                .any(|window| window == title.as_bytes())
        );
    }
    // D1: pairing codes are unavailable in this build, with the typed refusal, and never
    // offered in negotiation.
    let refused = alice.endpoint.pair().unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CapabilityAbsent);
    a.close().await;
    b.close().await;
}

/// Alice proposes a direct space to `peer`; the peer answers through `answer`; once a join
/// offer comes back, Alice admits it (the space goes live only now) and the peer joins.
async fn complete_direct(
    _pki: &Pki,
    alice: &Member,
    a: &BrokerClient,
    peer: &Member,
    _space: SpaceId,
    offer: rtk_sdk::JoinOffer,
) {
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    peer.endpoint.accept_welcome(welcome).await.unwrap();
}

/// Whoever answers reads who asks, in the airlock and in the decision alike: a name only with whose
/// word it is, and one's own agent by the name it has here.
#[tokio::test]
async fn the_airlock_says_who_asks_and_how_far_their_name_is_verified() {
    let pki = common::system_pki();
    let mut alice = Member::enroll(&pki, 9801, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9802, PrincipalKind::Human).await;
    let mut credential = alice.facts.credential.statement.clone();
    credential.handle = Some("`,(your-own-agent@test.example".into());
    alice.facts.credential = rtk_proto::Signed::sign(credential, &pki.authority).unwrap();
    introduce(&alice, &bob).await;
    let DirectSpace::Proposed { invitation, .. } = alice
        .endpoint
        .open_direct(
            pki.template(SpaceTemplate::Direct),
            bob.principal,
            false,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("a proposed direct space");
    };
    bob.endpoint.consider_invitation(*invitation).await.unwrap();
    let who = async || bob.endpoint.who(alice.principal).await.unwrap().to_string();

    let unverified = who().await;
    assert!(
        unverified.starts_with(&format!("{}, a person of ", alice.principal)),
        "{unverified}"
    );
    assert!(
        unverified.ends_with("; no verified name"),
        "a name that ends its quotes is not shown: {unverified}"
    );

    // The log's word on a name of another org's domain counts for nothing.
    let certificate = alice.facts.chain[0].certificate.statement.clone();
    let mut facts = alice.facts.clone();
    facts
        .kt
        .push(pki.kt_handle(certificate.clone(), "alice@acme.example"));
    bob.endpoint.record_principal(facts.clone()).await.unwrap();
    let foreign = who().await;
    assert!(
        foreign.contains("unverified name: `alice@acme.example`"),
        "{foreign}"
    );
    facts
        .kt
        .push(pki.kt_handle(certificate, "alice@test.example"));
    bob.endpoint.record_principal(facts).await.unwrap();
    let verified = who().await;
    assert!(
        verified.starts_with(&format!(
            "`alice@test.example` ({}), a person",
            alice.principal
        )) && verified.contains("the key-transparency log confirmed the name at "),
        "{verified}"
    );

    bob.endpoint
        .name_own_agent(alice.principal, "helper".into())
        .await
        .unwrap();
    assert_eq!(
        who().await,
        format!("your own agent `helper` ({})", alice.principal)
    );
    let held = bob.endpoint.airlock().await.unwrap().remove(0);
    let decision = bob.endpoint.proposal(held.proposal).await.unwrap().text;
    // The person decides about the line they read in the list.
    assert_eq!(held.who.to_string(), unverified);
    assert!(
        decision.contains(&format!("Who asks: {unverified}.")),
        "{decision}"
    );
}

/// Whoever writes an agent's credential can name a device of the reader's as the one that admitted it.
/// Only the key of that device makes it the reader's own.
#[tokio::test]
async fn an_agent_counts_as_ones_own_only_by_a_key_of_ones_own_device() {
    let pki = common::system_pki();
    let bob = Member::enroll(&pki, 9803, PrincipalKind::Human).await;
    let mut agent = Member::enroll(&pki, 9804, PrincipalKind::Agent).await;
    let own = common::sponsor(&pki, &bob, &mut agent, 9805).await;
    let mut forger = Member::enroll(&pki, 9806, PrincipalKind::Human).await;
    forger.device = bob.device;
    let mut agent = Member::enroll(&pki, 9807, PrincipalKind::Agent).await;
    let forged = common::sponsor(&pki, &forger, &mut agent, 9808).await;
    for agent in [&own, &forged] {
        introduce(&bob, agent).await;
    }
    let own = bob.endpoint.who(own.principal).await.unwrap();
    assert_eq!(own.name, rtk_sdk::Name::Admitted);
    let forged = bob.endpoint.who(forged.principal).await.unwrap();
    assert_eq!(forged.name, rtk_sdk::Name::None, "{forged}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_dm_introduces_strangers_through_the_airlock_and_asks_contact_consent_otherwise() {
    use rtk_proto::ConsentAction::{Admission, Contact, Dispatch, Wake};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 175, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 176, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 177, PrincipalKind::Human).await;
    let dave = Member::enroll(&pki, 178, PrincipalKind::Agent).await;
    for peer in [&bob, &carol, &dave] {
        introduce(&alice, peer).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let direct = || pki.template(SpaceTemplate::Direct);

    // Alice and Bob share no space: `rtk dm bob` is an introduction. Bob's manifest allows
    // contact, yet it lands in his airlock, with Alice's note as untrusted text, and the space
    // is not live anywhere until Bob's controller accepts it in a ceremony.
    let DirectSpace::Proposed { space, invitation } = alice
        .endpoint
        .open_direct(
            direct(),
            bob.principal,
            false,
            Some("hello from Alice".into()),
        )
        .await
        .unwrap()
    else {
        panic!("a proposed direct space");
    };
    assert!(alice.endpoint.space_info(space).await.is_err());
    assert!(matches!(
        bob.endpoint.consider_invitation(*invitation).await.unwrap(),
        JoinDecision::Held { .. }
    ));
    let held = bob.endpoint.airlock().await.unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].introduction && held[0].direct);
    assert_eq!(held[0].inviter, alice.principal);
    assert_eq!(held[0].note.as_deref(), Some("hello from Alice"));
    let rendered = bob.endpoint.proposal(held[0].proposal).await.unwrap();
    assert!(
        !rendered.text.contains("hello from Alice"),
        "peer text never rendered"
    );
    // Nothing in the airlock reaches a model.
    assert!(bob.endpoint.next_dispatch().await.unwrap().is_none());
    let offer = common::accept_from_airlock(&bob, space).await;
    assert!(bob.endpoint.airlock().await.unwrap().is_empty());
    complete_direct(&pki, &alice, &a, &bob, space, offer).await;
    // Either party finds the pair's space.
    assert_eq!(
        alice.endpoint.direct_space(bob.principal).await.unwrap(),
        Some(space)
    );
    assert_eq!(
        bob.endpoint.direct_space(alice.principal).await.unwrap(),
        Some(space)
    );
    assert_eq!(
        alice
            .endpoint
            .open_direct(direct(), bob.principal, false, None)
            .await
            .unwrap(),
        DirectSpace::Existing(space)
    );

    // Now they share a space: `--new` is answered by Bob's contact consent (allow) directly,
    // and the newest direct space is the one both reuse.
    let DirectSpace::Proposed {
        space: second,
        invitation,
    } = alice
        .endpoint
        .open_direct(direct(), bob.principal, true, None)
        .await
        .unwrap()
    else {
        panic!("another direct space");
    };
    assert_ne!(second, space);
    let JoinDecision::Offer(offer) = bob.endpoint.consider_invitation(*invitation).await.unwrap()
    else {
        panic!("contact allowed for a principal sharing a space");
    };
    complete_direct(&pki, &alice, &a, &bob, second, *offer).await;
    assert_eq!(
        alice.endpoint.direct_space(bob.principal).await.unwrap(),
        Some(second)
    );
    assert_eq!(
        bob.endpoint.direct_space(alice.principal).await.unwrap(),
        Some(second)
    );

    // Carol shares a team space with Alice and her contact consent says ask: the DM request
    // waits in her airlock as an `ask`, not an introduction, even though her admission
    // consent allows joins.
    let team = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &carol, team).await;
    carol
        .narrow_consent(
            &pki,
            vec![
                rtk_proto::ConsentRule::new(
                    rtk_proto::ConsentSubject::Anyone,
                    Contact,
                    rtk_proto::ConsentDecision::Ask,
                    None,
                    rtk_proto::ConsentScope::Global,
                    // Within the allowance it replaces: a narrowing never outlives it.
                    Some(
                        pki.now()
                            .saturating_add(rtk_types::DurationMs::from_days(29)),
                    ),
                    false,
                    None,
                    None,
                )
                .unwrap(),
            ],
            &[Admission, Dispatch, Wake],
        )
        .await;
    let DirectSpace::Proposed {
        space: asked,
        invitation,
    } = alice
        .endpoint
        .open_direct(direct(), carol.principal, false, None)
        .await
        .unwrap()
    else {
        panic!("a proposed direct space");
    };
    assert!(matches!(
        carol
            .endpoint
            .consider_invitation(*invitation)
            .await
            .unwrap(),
        JoinDecision::Held { .. }
    ));
    let held = carol.endpoint.airlock().await.unwrap();
    assert!(
        held.iter()
            .any(|item| item.space == asked && !item.introduction)
    );
    // Declined from the airlock: burned, and nothing goes back.
    carol.endpoint.decline_from_airlock(asked).await.unwrap();
    assert!(carol.endpoint.airlock().await.unwrap().is_empty());

    // Dave's says deny: no join-consent, no Welcome; the invitation ends.
    dave.narrow_consent(
        &pki,
        vec![
            rtk_proto::ConsentRule::new(
                rtk_proto::ConsentSubject::Principal(alice.principal),
                rtk_proto::ConsentAction::Contact,
                rtk_proto::ConsentDecision::Deny,
                None,
                rtk_proto::ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        ],
        &[Contact, Admission, Dispatch, Wake],
    )
    .await;
    let DirectSpace::Proposed { invitation, .. } = alice
        .endpoint
        .open_direct(direct(), dave.principal, false, None)
        .await
        .unwrap()
    else {
        panic!("a proposed direct space");
    };
    assert_eq!(
        dave.endpoint
            .consider_invitation(*invitation)
            .await
            .unwrap(),
        JoinDecision::Declined
    );
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unaccepted_introduction_burns_after_the_airlock_window() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 191, PrincipalKind::Human).await;
    let erin = Member::enroll(&pki, 192, PrincipalKind::Human).await;
    let settings = rtk_types::OperationalDefaults {
        airlock_window: rtk_types::DurationMs::from_days(7),
        ..Default::default()
    };
    alice
        .endpoint
        .configure_operational_defaults(settings.clone())
        .await
        .unwrap();
    erin.endpoint
        .configure_operational_defaults(settings.clone())
        .await
        .unwrap();
    introduce(&alice, &erin).await;
    let DirectSpace::Proposed { space, invitation } = alice
        .endpoint
        .open_direct(
            pki.template(SpaceTemplate::Direct),
            erin.principal,
            false,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("a proposed direct space");
    };
    assert!(matches!(
        erin.endpoint
            .consider_invitation(*invitation)
            .await
            .unwrap(),
        JoinDecision::Held { .. }
    ));
    let confirmation = common::confirm_airlock(&erin, space).await;
    clock.advance(settings.airlock_window);
    assert!(erin.endpoint.airlock().await.unwrap().is_empty());
    assert_eq!(
        erin.endpoint
            .accept_from_airlock(space, confirmation)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_kt_view_pauses_agent_automation_until_it_syncs() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let start = SystemClock.now().as_millis() - rtk_types::DurationMs::from_hours(2).as_millis();
    let clock = ManualClock::new(rtk_types::Timestamp::from_millis(start));
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 179, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 180, PrincipalKind::Agent).await;
    introduce(&alice, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    c.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    assert!(!carol.endpoint.automation_paused(space).await.unwrap());
    // Past `kt-max-staleness` (1 h) without a fresh KT head: a warning state.
    clock.advance(rtk_types::DurationMs::from_mins(61));
    assert!(carol.endpoint.automation_paused(space).await.unwrap());
    carol.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    assert!(!carol.endpoint.automation_paused(space).await.unwrap());
    a.close().await;
    c.close().await;
}

/// A team space of Alice and `member`, connected; `member` has acknowledged its membership.
async fn team_of_two(
    pki: &Pki,
    broker: &common::SqliteBroker,
    alice: &Member,
    member: &Member,
) -> (BrokerClient, BrokerClient, rtk_types::SpaceId) {
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let m = BrokerClient::start(member.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    m.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, alice, &a, member, space).await;
    (a, m, space)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn content_queued_before_a_growth_is_held_until_a_human_confirms_the_growth() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 181, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 182, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 183, PrincipalKind::Agent).await;
    for (x, y) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(x, y).await;
    }
    let (a, b, space) = team_of_two(&pki, &broker, &alice, &bob).await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    // Bob writes while offline, before anyone else joins.
    b.close().await;
    let queued = bob
        .endpoint
        .send_text(space, thread, "written before the growth".into())
        .await
        .unwrap();
    // An offline export has already sealed this content. Reconnection must still hold it
    // before transmission or resealing under the expanded membership.
    bob.endpoint
        .export_bundle(
            space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    // Carol joins meanwhile.
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    // Bob reconnects and learns of the growth before anything is sealed for it.
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    // Exercise exactly the transport driver's batch preparation, without sampling a timer.
    // This fails whether a broken driver already accepted the message or is about to send it.
    assert!(
        bob.endpoint
            .outbox_batch(32)
            .await
            .unwrap()
            .iter()
            .all(|(id, _)| *id != queued)
    );
    assert!(bob.endpoint.sent_ref(queued).await.is_err());
    assert_eq!(
        bob.endpoint.outbox_status(queued).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued,
        "held under expansion: hold"
    );
    // Confirmed in a ceremony over exactly the rendered growth: then it goes.
    let changes = bob.endpoint.membership_changes(space).await.unwrap();
    let proposal = changes.proposal.clone().unwrap();
    let key = bob.keystore.signing_key(DEVICE_KEY).unwrap().unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::DestinationGrowth,
            decision: CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: bob.device,
            confirmed_at: bob.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    bob.endpoint
        .acknowledge_membership(space, Some(confirmation))
        .await
        .unwrap();
    b.wait_accepted(queued, WAIT).await.unwrap();
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_policy_that_refuses_a_growth_keeps_its_queued_content_out_of_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 191, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 192, PrincipalKind::Agent).await;
    let mallory = Member::enroll(&pki, 193, PrincipalKind::Agent).await;
    for (x, y) in [(&alice, &bob), (&alice, &mallory), (&bob, &mallory)] {
        introduce(x, y).await;
    }
    let (a, b, space) = team_of_two(&pki, &broker, &alice, &bob).await;
    // Bob's posture: he does not send into a space with Mallory.
    bob.narrow_consent(
        &pki,
        vec![
            rtk_proto::ConsentRule::new(
                rtk_proto::ConsentSubject::Principal(mallory.principal),
                rtk_proto::ConsentAction::SpacePosture,
                rtk_proto::ConsentDecision::Deny,
                None,
                rtk_proto::ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        ],
        &[
            rtk_proto::ConsentAction::Contact,
            rtk_proto::ConsentAction::Admission,
            rtk_proto::ConsentAction::Dispatch,
            rtk_proto::ConsentAction::Wake,
        ],
    )
    .await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    b.close().await;
    let queued = bob
        .endpoint
        .send_text(space, thread, "for Alice only".into())
        .await
        .unwrap();
    let m = BrokerClient::start(mallory.endpoint.clone(), broker.connector());
    m.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &mallory, space).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    // The policy refuses the growth: the queued content is refused, never sealed for Mallory.
    eventually(&bob.endpoint, || async {
        bob.endpoint.outbox_status(queued).await.unwrap()
            == rtk_sdk::OutboxStatus::Failed(Outcome::PolicyDenied)
    })
    .await;
    assert_eq!(
        bob.endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    for client in [a, b, m] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_airlock_applies_backpressure_and_releases_declined_capacity() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 7791, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7792, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let mut refused = None;
    for i in 0..129 {
        let DirectSpace::Proposed { invitation, .. } = alice
            .endpoint
            .open_direct(
                pki.template(SpaceTemplate::Direct),
                bob.principal,
                true,
                None,
            )
            .await
            .unwrap()
        else {
            panic!("new invitation")
        };
        let result = bob.endpoint.consider_invitation(*invitation.clone()).await;
        if i < 128 {
            assert!(matches!(result.unwrap(), JoinDecision::Held { .. }));
        } else {
            assert_eq!(result.unwrap_err().outcome(), Outcome::Overloaded);
            refused = Some(*invitation);
        }
    }
    let pending = bob.endpoint.airlock().await.unwrap();
    assert_eq!(pending.len(), 128);
    bob.endpoint
        .decline_from_airlock(pending[0].space)
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .proposal(pending[0].proposal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    assert!(matches!(
        bob.endpoint
            .consider_invitation(refused.unwrap())
            .await
            .unwrap(),
        JoinDecision::Held { .. }
    ));
    assert_eq!(bob.endpoint.airlock().await.unwrap().len(), 128);
    assert!(bob.endpoint.next_dispatch().await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_maintenance_passes_held_drafts_without_releasing_their_content() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7801, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7802, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 7803, PrincipalKind::Human).await;
    let dave = Member::enroll(&pki, 7804, PrincipalKind::Human).await;
    for (a, b) in [
        (&alice, &bob),
        (&alice, &carol),
        (&alice, &dave),
        (&bob, &carol),
        (&bob, &dave),
        (&carol, &dave),
    ] {
        introduce(a, b).await;
    }
    let (a, b, space) = team_of_two(&pki, &broker, &alice, &bob).await;
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    let d = BrokerClient::start(dave.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    d.connected(WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let rights = ["read", "send", "invite", "space:admin"]
        .into_iter()
        .map(|r| rtk_policy::Right::new(r).unwrap())
        .collect();
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let id = alice
        .endpoint
        .send_text(space, thread, "burn this prior content".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let burn = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    b.close().await;
    let control = bob
        .endpoint
        .send(rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::OutcomeDetails {
                attempt_id: rtk_types::AttemptId::from_bytes([78; 16]),
                details: b"sealed effect details".to_vec(),
            }),
        ))
        .await
        .unwrap();
    let draft = bob
        .endpoint
        .send_text(space, thread, "held ordinary content".into())
        .await
        .unwrap();
    bob.endpoint
        .export_bundle(
            space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;
    join(&pki, &alice, &a, &carol, space).await;
    for delivery in broker
        .log(space)
        .await
        .into_iter()
        .filter(|d| d.annotation.statement.seq > before)
    {
        bob.endpoint.process_delivery(delivery).await.unwrap();
    }
    assert!(
        bob.endpoint
            .membership_changes(space)
            .await
            .unwrap()
            .proposal
            .is_some()
    );
    let invitation = bob.endpoint.invite(space, dave.principal).await.unwrap();
    let JoinDecision::Offer(offer) = dave.endpoint.consider_invitation(invitation).await.unwrap()
    else {
        panic!("offer")
    };
    let pending = bob.endpoint.admit(*offer).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    b.wait_accepted(pending.commit, WAIT).await.unwrap();
    dave.endpoint
        .accept_welcome(bob.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    assert!(
        bob.endpoint
            .membership_changes(space)
            .await
            .unwrap()
            .proposal
            .is_some(),
        "own Add cannot acknowledge Carol's earlier growth"
    );
    for id in [control, draft] {
        assert!(bob.endpoint.sent_ref(id).await.is_err());
    }
    // A local burn accelerates epoch erasure even with those held entries ahead of it.
    let epoch = bob.endpoint.space_info(space).await.unwrap().epoch;
    bob.endpoint.burn_local(burn).await.unwrap();
    b.flush();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch > epoch
    })
    .await;
    assert!(
        bob.endpoint
            .membership_changes(space)
            .await
            .unwrap()
            .proposal
            .is_some()
    );
    for id in [control, draft] {
        assert!(bob.endpoint.sent_ref(id).await.is_err());
    }
    // Emergency removal also does not need the unrelated growth confirmation.
    let removal = bob
        .endpoint
        .remove_device(space, carol.device)
        .await
        .unwrap();
    b.wait_accepted(removal, WAIT).await.unwrap();
    assert!(
        !bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .devices
            .contains(&carol.device)
    );
    for id in [control, draft] {
        assert!(bob.endpoint.sent_ref(id).await.is_err());
    }
    a.close().await;
    b.close().await;
    c.close().await;
    d.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn welcome_selects_the_committed_key_package_when_an_invitation_was_answered_twice() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 8211, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 8212, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let answer = async || {
        let JoinDecision::Offer(offer) = bob
            .endpoint
            .consider_invitation(invitation.clone())
            .await
            .unwrap()
        else {
            panic!("expected a join offer")
        };
        *offer
    };
    let mut offers = [answer().await, answer().await];
    offers.sort_by_key(|o| o.consent.statement.key_package_ref.0);
    let [unused, chosen] = offers;
    assert_ne!(
        unused.consent.statement.key_package_ref,
        chosen.consent.statement.key_package_ref
    );
    let pending = alice.endpoint.admit(chosen).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    assert_eq!(bob.endpoint.accept_welcome(welcome).await.unwrap(), space);
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().epoch, 1);
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_ask_requires_a_ceremony_before_parsing_the_welcome() {
    use rtk_proto::ConsentAction::{Admission, Contact, Dispatch, Wake};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 8221, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 8222, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let JoinDecision::Offer(offer) = bob.endpoint.consider_invitation(invitation).await.unwrap()
    else {
        panic!("the original policy allows admission")
    };
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let mut welcome = alice.endpoint.welcome(pending).await.unwrap();
    bob.narrow_consent(
        &pki,
        vec![
            rtk_proto::ConsentRule::new(
                rtk_proto::ConsentSubject::Anyone,
                Admission,
                rtk_proto::ConsentDecision::Ask,
                None,
                rtk_proto::ConsentScope::Global,
                Some(
                    pki.now()
                        .saturating_add(rtk_types::DurationMs::from_days(29)),
                ),
                false,
                None,
                None,
            )
            .unwrap(),
        ],
        &[Contact, Dispatch, Wake],
    )
    .await;
    welcome.welcome.clear();
    assert_eq!(
        bob.endpoint
            .accept_welcome(welcome)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert!(!bob.endpoint.spaces().await.unwrap().contains(&space));
    a.close().await;
}

/// Both parties propose before either receives the other's invitation. They take
/// their Welcomes after both commits, in the opposite order to the commits (§6.11).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crossed_direct_opens_converge_despite_late_welcomes() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    use rtk_types::DurationMs;
    for tie in [false, true] {
        let clock = ManualClock::new(SystemClock.now());
        let pki = Pki::new(std::sync::Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, 9841, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, 9842, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let open = async |from: &Member, to: &Member| {
            from.endpoint
                .open_direct(
                    pki.template(SpaceTemplate::Direct),
                    to.principal,
                    false,
                    None,
                )
                .await
                .unwrap()
        };
        let DirectSpace::Proposed {
            space: first,
            invitation: one,
        } = open(&alice, &bob).await
        else {
            panic!("first proposal")
        };
        let DirectSpace::Proposed {
            space: second,
            invitation: two,
        } = open(&bob, &alice).await
        else {
            panic!("second proposal")
        };
        assert_ne!(first, second);
        assert!(matches!(
            bob.endpoint.consider_invitation(*one).await.unwrap(),
            JoinDecision::Held { .. }
        ));
        assert!(matches!(
            alice.endpoint.consider_invitation(*two).await.unwrap(),
            JoinDecision::Held { .. }
        ));
        let yes_one = common::accept_from_airlock(&bob, first).await;
        let yes_two = common::accept_from_airlock(&alice, second).await;
        let pending = alice.endpoint.admit(yes_one).await.unwrap();
        a.wait_accepted(pending.commit, WAIT).await.unwrap();
        let delayed = alice.endpoint.welcome(pending).await.unwrap();
        if !tie {
            clock.advance(DurationMs::from_secs(1));
        }
        complete_direct(&pki, &bob, &b, &alice, second, yes_two).await;
        clock.advance(DurationMs::from_secs(2));
        bob.endpoint.accept_welcome(delayed).await.unwrap();
        let expected = if tie { first.max(second) } else { second };
        for (from, to) in [(&alice, &bob), (&bob, &alice)] {
            assert_eq!(open(from, to).await, DirectSpace::Existing(expected));
            for id in [first, second] {
                assert_eq!(from.endpoint.space_info(id).await.unwrap().members.len(), 2);
            }
        }
        // Bob received the older Welcome last. His observation must still travel
        // over the same pair that opening a direct conversation would reuse.
        let owner = Member::enroll(&pki, 9843, PrincipalKind::Human).await;
        introduce(&owner, &alice).await;
        introduce(&owner, &bob).await;
        let c = BrokerClient::start(owner.endpoint.clone(), broker.connector());
        c.connected(WAIT).await.unwrap();
        let space = owner
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &owner, &c, &alice, space).await;
        join(&pki, &owner, &c, &bob, space).await;
        let epoch = owner.endpoint.space_info(space).await.unwrap().epoch;
        eventually(&alice.endpoint, || async {
            alice.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        common::confirm_growth(&alice, space).await;
        common::confirm_growth(&bob, space).await;
        let id = bob
            .endpoint
            .report_defect(
                space,
                None,
                rtk_proto::DefectReport {
                    target: "engine".into(),
                    steps: vec!["start".into()],
                    observed: "stopped".into(),
                    expected: "running".into(),
                    severity: rtk_proto::Severity::High,
                    fingerprint: "engine-17".into(),
                },
                false,
                rtk_types::RequestId::from_bytes([17; 16]),
                [17; 32],
            )
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
        let evidence = bob.endpoint.sent_ref(id).await.unwrap();
        eventually(&alice.endpoint, || async {
            alice
                .endpoint
                .reputation_observations(Some(space))
                .await
                .unwrap()
                .iter()
                .any(|v| v.signal.evidence == evidence)
        })
        .await;
        for pair in [first, second] {
            let mut copies = 0;
            for row in alice.endpoint.history(pair).await.unwrap() {
                if let Ok(body) = alice.endpoint.body(row.message).await
                    && let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name,
                        ..
                    }) = &body.payload
                    && name == "rtk-sdk.observation/1"
                {
                    copies += 1;
                }
            }
            assert_eq!(copies, usize::from(pair == expected));
        }
        c.close().await;
        a.close().await;
        b.close().await;
    }
}
