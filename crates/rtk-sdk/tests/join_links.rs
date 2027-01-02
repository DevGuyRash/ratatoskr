//! Joining by link between endpoints and the real broker (PRD §13.5, §13.6, §13.8, §3.5;
//! docs/notes/join-links.md): somebody who never met the space redeems a link, its creator
//! compares a code and admits it, and it stays a guest: it sends text in the threads the link
//! names and holds no other right, whatever anybody hands it. The link admits as many as it says,
//! survives a restart at every step, and ends for everybody when it is revoked.

mod common;
#[path = "common/join_runtime.rs"]
mod join_runtime;
#[path = "common/join_links.rs"]
mod parties;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeSet;

use common::{Member, WAIT, eventually};
use parties::*;
use rtk_proto::{CeremonyDecision, Payload, PrincipalKind};
use rtk_sdk::links::{LinkCreate, LinkCredential};
use rtk_sdk::{Compose, Endpoint, EnrollSpec, JoinStatus, LinkRedemption, SdkError};
use rtk_types::{
    ConfidentialityLabel, DurationMs, LinkId, LinkLevel, Outcome, PrincipalId, SpaceId, ThreadId,
};
use world::*;

#[test]
fn a_creator_can_reply_to_the_only_guest_without_treating_it_as_a_verifier() {
    join_runtime::on_stack(creator_and_guest);
}

async fn creator_and_guest() {
    let world = world().await;
    let space = bare_space(&world).await;
    let host = &world.alice.endpoint;
    let main = host.space_info(space).await.unwrap().main_thread;
    let (guest, client) = stranger(&world, 313).await;
    let (link, url) = create(&world, request(&world, space, &[main], true)).await;
    admit(&world, link, &url, &guest, &client).await;
    hears(&world.alice, &guest, &client, text(space, main, "hello")).await;
    hears(
        &guest,
        &world.alice,
        &world.client,
        text(space, main, "welcome"),
    )
    .await;
    assert!(!matches!(
        host.peer_verification(space).await.unwrap(),
        rtk_kt::VerificationState::Verified { .. }
    ));
    client.stop().await.ok();
    shutdown(world).await;
}

#[test]
fn a_stranger_joins_by_link_after_the_code_is_compared_and_sends_only_where_the_link_says() {
    join_runtime::on_stack(guest_permissions);
}

async fn guest_permissions() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 313).await;
    let alice = &world.alice.endpoint;
    let main = alice.space_info(space).await.unwrap().main_thread;

    let unapproved = request(&world, space, &[thread], false);
    let denied = alice.prepare_link(unapproved, world.origin(), None).await;
    assert_eq!(refused(denied), Outcome::PolicyDenied, "a team space");
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    admit(&world, link, &url, &carol, &carol_client).await;
    assert_eq!(
        alice.link_guests(space, link).await.unwrap(),
        [carol.principal]
    );
    eventually(&bob.endpoint, || async {
        bob.endpoint.link_guests(space, link).await.unwrap() == [carol.principal]
    })
    .await;

    // It reads every thread, and speaks in the named one, to people it never met.
    hears(&carol, &bob, &bob_client, text(space, main, "for all")).await;
    hears(&bob, &carol, &carol_client, text(space, thread, "hello")).await;
    let elsewhere = carol.endpoint.send(text(space, main, "hello")).await;
    assert_eq!(refused(elsewhere), Outcome::PolicyDenied);
    let own = carol.endpoint.create_thread(space, "mine".into()).await;
    assert_eq!(refused(own), Outcome::PolicyDenied);

    // Nothing anybody hands it adds to that (§13.5): not a right of the ceiling, not a role.
    let ceiling = [
        "send",
        "request",
        "wake:light",
        "wake:notify",
        "wake:interrupt",
        "invite",
        "space:admin",
        "grant:issue",
        "declassify",
        "link:create:L1",
        "call:start",
        "react",
        "artifact:put",
    ];
    let view = |at: &Endpoint| {
        let at = at.clone();
        async move { at.authority_view(space, carol.principal).await.unwrap() }
    };
    for at in [alice, &bob.endpoint, &carol.endpoint] {
        let view = view(at).await;
        assert_eq!(view.rights, rights(&["read"]));
        assert_eq!(view.guest.unwrap().threads, BTreeSet::from([thread]));
    }
    let expiry = alice.now().saturating_add(DurationMs::from_mins(5));
    for name in ceiling {
        let granted = world
            .client
            .issue_grant(
                space,
                carol.principal,
                carol.endpoint.device_key(),
                rights(&[name]),
                expiry,
                None,
            )
            .await;
        assert_eq!(refused(granted), Outcome::PolicyDenied, "{name}");
    }
    assert_eq!(view(&bob.endpoint).await.rights, rights(&["read"]));
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// An agent nobody decided anything for yet accepts, by the release's own consent rules, whom a
/// member of its org may invite (§12.9, §25 F3). Whoever made a link it redeemed is one, although
/// the invitation that answers it names nobody's rights.
#[test]
fn an_agent_under_the_release_consent_joins_by_a_link_of_its_own_org() {
    join_runtime::on_stack(agent_consent);
}

async fn agent_consent() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let carol = Member::enroll_undecided(
        &world.pki,
        314,
        PrincipalKind::Agent,
        world.pki.feeds(1),
        rtk_types::KeyCustody::PrincipalHeld,
        false,
    )
    .await;
    let lists = rtk_policy::AgentConsentPolicy {
        own_org: Some(world.pki.org),
        ..Default::default()
    };
    carol.endpoint.set_agent_policy(lists).await.unwrap();
    carol.endpoint.install_reference_consent().await.unwrap();
    let carol_client = session(&world, &carol).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    admit(&world, link, &url, &carol, &carol_client).await;
    hears(&bob, &carol, &carol_client, text(space, thread, "hello")).await;
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The Add went through, and the guest was away before it read its Welcome. It is a member by then,
/// so it comes in when it is back, also after the link's end and that of its consent (§4.3, §13.8).
#[test]
fn a_guest_that_was_away_comes_in_after_the_links_end() {
    join_runtime::on_stack(offline_guest);
}

async fn offline_guest() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 315).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let alice = &world.alice.endpoint;
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "the redemption reaches its creator", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    // Alice takes the last step of a round, so Carol did not look for the Welcome yet.
    drive(&parties, "the Welcome is handed over", || async {
        status(alice, &seen).await == JoinStatus::Admitted
    })
    .await;
    assert_eq!(status(&carol.endpoint, &seen).await, JoinStatus::Pending);
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    world.client.stop().await.ok();

    clock.advance(DurationMs::from_hours(3));
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    let carol_client = connect(&world, &carol);
    carol_client.connected(WAIT).await.unwrap();
    assert_eq!(status(&carol.endpoint, &seen).await, JoinStatus::Pending);
    drive(
        &[(&carol.endpoint, &carol_client)],
        "it comes in",
        || async { status(&carol.endpoint, &seen).await == JoinStatus::Admitted },
    )
    .await;
    let said = text(space, thread, "back again");
    hears(&world.alice, &carol, &carol_client, said).await;
    drop(bob);
    carol_client.stop().await.ok();
    shutdown(world).await;
}

#[test]
fn a_guest_refusing_the_welcome_is_removed_and_the_ticket_stays_spent() {
    join_runtime::on_stack(refused_guest);
}

async fn refused_guest() {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 315).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let alice = &world.alice.endpoint;
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "the redemption reaches its creator", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    // Alice takes the last step of a round, so Carol did not look for the Welcome yet.
    drive(&parties, "the Welcome is handed over", || async {
        status(alice, &seen).await == JoinStatus::Admitted
    })
    .await;
    assert_eq!(status(&carol.endpoint, &seen).await, JoinStatus::Pending);
    let deny = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Admission,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    carol.narrow_consent(&world.pki, vec![deny], &[]).await;
    drive(&parties, "the signed refusal causes a removal", || async {
        status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
            && !alice
                .space_info(space)
                .await
                .unwrap()
                .members
                .contains(&carol.principal)
    })
    .await;
    assert!(
        carol
            .endpoint
            .join_progress(seen.request)
            .await
            .unwrap()
            .unwrap()
            .waiting
            .is_none()
    );
    assert!(
        alice
            .admission_notice(Some(space))
            .await
            .unwrap()
            .unwrap()
            .contains("rtk invite")
    );
    let info = world
        .client
        .link_get(space, link, world.origin())
        .await
        .unwrap();
    assert_eq!(info.redemptions, 1);
    let (other, waiting) = stranger(&world, 316).await;
    assert!(redeem(&world, &other, &url).await.is_err());
    for client in [bob_client, carol_client, waiting] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Two people redeem one single-use link. The first holds it, the second gets the uniform
/// not-found, and is let in once the creator refused the first, who stays out.
#[test]
fn a_single_use_link_is_held_by_one_redeemer_until_its_creator_decides() {
    join_runtime::on_stack(exclusive_redemption);
}

async fn exclusive_redemption() {
    let clock = common::OffClock::default();
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 323).await;
    let (dave, dave_client) = stranger(&world, 324).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;

    let first = redeem(&world, &carol, &url).await.unwrap();
    // Redeeming again resumes what was begun.
    assert_eq!(redeem(&world, &carol, &url).await.unwrap(), first);
    let carols = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&carols, "the first redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    let second = redeem(&world, &dave, &url).await.unwrap();
    assert_ne!(first.code, second.code);
    for _ in 0..3 {
        dave.endpoint
            .drive_pending_joins(&dave_client)
            .await
            .unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
    }
    let waiting = alice.link_redeemers(link).await.unwrap();
    assert!(alice.admission_notice(Some(space)).await.unwrap().is_some());
    assert_eq!(waiting.len(), 1, "one ticket, one redeemer");
    assert_eq!(waiting[0].device, carol.device);

    decide(&world, link, &first, CeremonyDecision::Decline).await;
    drive(&carols, "the first redeemer is refused", || async {
        status(&carol.endpoint, &first).await == JoinStatus::NotAdmitted
    })
    .await;
    assert!(alice.link_redeemers(link).await.unwrap().is_empty());
    assert!(
        !alice
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    );

    // The use is free again, for anybody but the refused device. That one asks in vain.
    let again = redeem(&world, &carol, &url).await.unwrap();
    assert_ne!(again.request, first.request);
    asks_in_vain(&world, link, (&carol, &carol_client), &again, &clock).await;
    admit(&world, link, &url, &dave, &dave_client).await;
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [dave.principal]);
    let members = alice.space_info(space).await.unwrap().members;
    assert!(!members.contains(&carol.principal));
    gives_up_at_the_deadline(&carol, &carol_client, &again, &clock).await;
    for client in [bob_client, carol_client, dave_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The server does not say that `guest` is barred from the link, or that it ended (§13.4). The guest
/// goes on asking, and the link's creator gets no request from it.
async fn asks_in_vain(
    world: &World,
    link: LinkId,
    (guest, client): (&Member, &rtk_sdk::BrokerClient),
    seen: &rtk_sdk::LinkRedemption,
    clock: &common::OffClock,
) {
    let alice = &world.alice.endpoint;
    for _ in 0..4 {
        guest.endpoint.drive_pending_joins(client).await.unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert!(alice.link_redeemers(link).await.unwrap().is_empty());
        clock.advance(DurationMs::from_mins(1));
    }
    let progress = guest.endpoint.join_progress(seen.request).await.unwrap();
    let progress = progress.unwrap();
    assert_eq!(progress.status, JoinStatus::Pending);
    let why = progress.waiting.expect("why");
    assert!(why.contains("ask for a new one"), "{why}");
}
/// The exchange of `seen` ends with the link, or after a day.
async fn gives_up_at_the_deadline(
    guest: &Member,
    client: &rtk_sdk::BrokerClient,
    seen: &rtk_sdk::LinkRedemption,
    clock: &common::OffClock,
) {
    clock.advance(DurationMs::from_mins(31));
    guest.endpoint.drive_pending_joins(client).await.unwrap();
    let now = status(&guest.endpoint, seen).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
}

/// Both sides are restarted after every step of an approved join, and it still ends with one
/// guest.
#[test]
fn an_approved_join_survives_a_restart_of_either_side_at_every_step() {
    join_runtime::on_stack(restart_join);
}

async fn restart_join() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (mut carol, mut carol_client) = stranger(&world, 333).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let redemption = redeem(&world, &carol, &url).await.unwrap();
    let waits = |at: Endpoint| async move {
        let exchange = at.join_progress(redemption.request).await.unwrap();
        exchange.is_some_and(|exchange| exchange.waiting.is_some())
    };
    let mut decided = false;
    let mut cut_off = false;
    let mut steps = 0;
    while status(&carol.endpoint, &redemption).await != JoinStatus::Admitted {
        steps += 1;
        assert!(steps < 40, "the join does not end");
        // What a restart cut off once while it was being sent goes again after ten seconds at most,
        // and the broker takes 30 sessions of a device in a minute.
        clock.advance(DurationMs::from_secs(5));
        common::stopped(&carol_client).await;
        carol.reopen(&world.pki).await;
        carol_client = connect(&world, &carol);
        carol_client.connected(WAIT).await.unwrap();
        carol
            .endpoint
            .drive_pending_joins(&carol_client)
            .await
            .unwrap();

        common::stopped(&world.client).await;
        world.alice.reopen(&world.pki).await;
        world.client = connect(&world, &world.alice);
        world.client.connected(WAIT).await.unwrap();
        let alice = &world.alice.endpoint;
        alice.drive_pending_joins(&world.client).await.unwrap();
        if !decided && !alice.link_redeemers(link).await.unwrap().is_empty() {
            decide(&world, link, &redemption, CeremonyDecision::Confirm).await;
            decided = true;
        }
        // Each time it is cut off, the Add waits longer before it goes again (§10.1), and restarts
        // that come faster than the broker answers keep it back for good. So only one cuts it off.
        if waits(alice.clone()).await && std::mem::replace(&mut cut_off, true) {
            let deadline = tokio::time::Instant::now() + WAIT;
            while waits(alice.clone()).await {
                assert!(tokio::time::Instant::now() < deadline, "the Add goes again");
                clock.advance(DurationMs::from_secs(5));
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                alice.drive_pending_joins(&world.client).await.unwrap();
            }
        }
    }
    let alice = &world.alice.endpoint;
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [carol.principal]);
    hears(&bob, &carol, &carol_client, text(space, thread, "here")).await;
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// A device whose sessions come too fast for the broker is told that, and gets the next one once its
/// minute is over (§15.2).
#[test]
fn a_device_that_connects_too_often_is_told_so_and_comes_in_later() {
    join_runtime::on_stack(rate_limited_join);
}

async fn rate_limited_join() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let carol = Member::enroll(&world.pki, 334, PrincipalKind::Human).await;
    session(&world, &carol).await.stop().await.ok();
    let refused = tokio::time::timeout(WAIT, async {
        loop {
            let client = connect(&world, &carol);
            let mut status = client.status();
            let answered = status.wait_for(|status| {
                use rtk_sdk::ClientStatus::{Connected, Disconnected};
                matches!(status, Connected { .. } | Disconnected(Some(_)))
            });
            let answered = answered.await.unwrap().clone();
            if let rtk_sdk::ClientStatus::Disconnected(Some(outcome)) = answered {
                break (client, outcome);
            }
            common::stopped(&client).await;
        }
    });
    let (client, outcome) = refused.await.expect("the broker's limit");
    assert_eq!(outcome, Outcome::Overloaded);
    clock.advance(DurationMs::from_mins(1));
    client.connected(WAIT).await.unwrap();
    client.stop().await.ok();
    shutdown(world).await;
}

/// A link without approval makes the space open-sealed at every member while it is live, and for
/// as long as a guest that came by it stays. It admits as many as it says. Revoking it keeps the
/// guests, and with `remove` it takes them out.
#[test]
fn a_link_for_several_without_approval_opens_the_label_until_it_and_its_guests_are_gone() {
    join_runtime::on_stack(open_label);
}

async fn open_label() {
    let world = world().await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let alice = &world.alice.endpoint;
    let open = |at: &Endpoint| {
        let at = at.clone();
        async move { at.space_info(space).await.unwrap().label == ConfidentialityLabel::OpenSealed }
    };
    assert!(!open(&bob.endpoint).await);
    let approved = request(&world, space, &[thread], true);
    let draft = alice
        .prepare_link(approved.clone(), world.origin(), None)
        .await
        .unwrap();
    let mut input = request(&world, space, &[thread], false);
    input.mode = rtk_links::RetrievalMode::Repeatable;
    input.join.as_mut().unwrap().uses = 2;
    let (link, url) = create(&world, input).await;
    eventually(&bob.endpoint, || open(&bob.endpoint)).await;
    assert!(open(alice).await);
    let fresh = alice
        .prepare_link(approved, world.origin(), None)
        .await
        .unwrap();
    assert_ne!(draft.link, fresh.link);
    assert_eq!(
        fresh.declaration.source_label,
        ConfidentialityLabel::OpenSealed
    );
    assert!(alice.link_over(draft.link).await.unwrap());

    let mut guests = Vec::new();
    for seed in [343, 344] {
        let (guest, client) = stranger(&world, seed).await;
        admit(&world, link, &url, &guest, &client).await;
        guests.push((guest, client));
    }
    // It is used up: nobody else opens the box any more.
    let (late, late_client) = stranger(&world, 345).await;
    assert_eq!(
        refused(redeem(&world, &late, &url).await),
        Outcome::NotFound
    );
    let came: BTreeSet<_> = guests.iter().map(|(guest, _)| guest.principal).collect();
    let here = |at: &Endpoint| {
        let at = at.clone();
        async move {
            let guests = at.link_guests(space, link).await.unwrap();
            guests.into_iter().collect::<BTreeSet<_>>()
        }
    };
    assert_eq!(here(alice).await, came);

    // The used-up link is still theirs to revoke. Its guests stay, and so does the label.
    world.client.revoke_link(space, link).await.unwrap();
    let (first, first_client) = &guests[0];
    hears(&bob, first, first_client, text(space, thread, "still here")).await;
    assert_eq!(here(&bob.endpoint).await, came);
    assert!(open(&bob.endpoint).await);

    // Another member may not remove them. The creator of their link may.
    let denied = bob.endpoint.remove_link_guests(space, link).await;
    assert_eq!(refused(denied), Outcome::PolicyDenied);
    assert_eq!(alice.remove_link_guests(space, link).await.unwrap(), 2);
    drive(&[(alice, &world.client)], "the guests leave", || async {
        here(alice).await.is_empty() && here(&bob.endpoint).await.is_empty()
    })
    .await;
    let members = bob.endpoint.space_info(space).await.unwrap().members;
    assert_eq!(
        members,
        BTreeSet::from([world.alice.principal, bob.principal])
    );
    eventually(&bob.endpoint, || async { !open(&bob.endpoint).await }).await;
    for client in guests
        .into_iter()
        .map(|(_, client)| client)
        .chain([bob_client, late_client])
    {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Revoked, a link admits nobody: not a device that already redeemed it, nor one that holds its
/// opened ticket, and it cannot be declared again.
#[test]
fn a_revoked_link_admits_nobody_not_even_who_redeemed_it_before() {
    join_runtime::on_stack(revoked_link);
}

async fn revoked_link() {
    let clock = common::OffClock::default();
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 353).await;
    let (dave, dave_client) = stranger(&world, 354).await;
    let alice = &world.alice.endpoint;
    let input = request(&world, space, &[thread], true);
    let (link, url) = create(&world, input.clone()).await;
    // An unrelated installed partner advertises the local address.
    let remote = world.pki.separate_org(89);
    let other = remote.connection(
        format!("127.0.0.1:{}", world.port).parse().unwrap(),
        vec![1; 32],
    );
    dave.endpoint
        .trust_partners(Some(world.pki.partners(vec![other])))
        .await
        .unwrap();
    let ticket = dave
        .endpoint
        .open_join_ticket(&url, None, &world.holder())
        .await
        .unwrap();
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    world.client.revoke_link(space, link).await.unwrap();
    let (replacement, new_url) = create(&world, input).await;
    assert_ne!(replacement, link);
    assert_ne!(new_url, url);
    drive(&parties, "the redeemer is not admitted", || async {
        status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let (_, late) = dave.endpoint.redeem_join_ticket(ticket).await.unwrap();
    asks_in_vain(&world, link, (&dave, &dave_client), &late, &clock).await;
    gives_up_at_the_deadline(&dave, &dave_client, &late, &clock).await;
    assert_eq!(alice.space_info(space).await.unwrap().members.len(), 2);
    for client in [bob_client, carol_client, dave_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

#[test]
fn revocation_before_the_first_poll_answers_the_reserved_device() {
    join_runtime::on_stack(revoke_before_poll);
}

async fn revoke_before_poll() {
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 355).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    assert_eq!(status(&carol.endpoint, &seen).await, JoinStatus::Pending);
    world.client.revoke_link(space, link).await.unwrap();
    drive(
        &[(&carol.endpoint, &client)],
        "revocation without creator polling",
        || async { status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted },
    )
    .await;
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The refusals of §13.6 and §13.8 that concern join links, before anything exists.
#[test]
fn a_join_link_the_policy_does_not_allow_is_refused_before_anything_exists() {
    join_runtime::on_stack(disallowed_link);
}

async fn disallowed_link() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let refusal = async |by: &Endpoint, change: fn(&mut LinkCreate)| {
        let mut input = request(&world, space, &[thread], true);
        change(&mut input);
        refused(by.prepare_link(input, world.origin(), None).await)
    };
    let alice = &world.alice.endpoint;
    // A join link has a box, so neither an instructions-only page nor a gateway serves it.
    let level = refusal(alice, |input| input.level = LinkLevel::L0).await;
    assert_eq!(level, Outcome::PolicyDenied);
    let gateway = refusal(alice, |input| input.level = LinkLevel::L3).await;
    assert_ne!(gateway, Outcome::DurablyQueued);
    // Nobody joins a host-confidential space unseen (PC-61).
    let unseen = refusal(alice, |input| {
        input.join.as_mut().unwrap().approve_on_redeem = false;
    })
    .await;
    assert_eq!(unseen, Outcome::PolicyDenied);
    // A single use is a single use, and somebody has to be let in somewhere.
    let twice = refusal(alice, |input| input.join.as_mut().unwrap().uses = 2).await;
    assert_eq!(twice, Outcome::Malformed);
    let nowhere = refusal(alice, |input| input.join.as_mut().unwrap().threads.clear()).await;
    assert_eq!(nowhere, Outcome::Malformed);
    let unknown = refusal(alice, |input| {
        input.join.as_mut().unwrap().threads = [ThreadId::from_bytes([7; 16])].into();
    })
    .await;
    assert_eq!(unknown, Outcome::NotFound);
    // It takes `invite`, which Bob does not hold.
    assert_eq!(refusal(&bob.endpoint, |_| ()).await, Outcome::PolicyDenied);
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// A link enrolls a new principal in its creator's org (§4.2): the device that redeems it shows a
/// code, the creator compares it, and the approval reaches that device through the link and
/// nobody else. The new principal is in no space.
#[test]
fn an_enrollment_link_makes_one_principal_after_the_code_is_compared() {
    join_runtime::on_stack(enroll_by_code);
}

async fn enroll_by_code() {
    let world = world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, enrollment(&world, space)).await;

    let dir = tempfile::tempdir().unwrap();
    let keystore = std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new());
    let db = dir.path().join("endpoint.db");
    let new = |seed| {
        let config = world.pki.config(keystore.clone(), seed);
        (rtk_store::EndpointStore::open(&db).unwrap(), config)
    };
    let (store, config) = new(361);
    let device = Endpoint::create(store, config).await.unwrap();
    let network = world.holder();
    let (_, ticket) = device
        .open_enrollment_link(&url, None, &network)
        .await
        .unwrap();
    let principal = ticket.principal.unwrap();
    let presented = device
        .present_enrollment_ticket(ticket, common::controllers(principal), None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    let seen = device
        .redeem_enrollment_link(link, *presentation)
        .await
        .unwrap();
    let answer = enrollment_answer(&device, link, &network).await;
    assert!(answer.is_none(), "its creator has not decided");
    alice.drive_pending_joins(&world.client).await.unwrap();
    let waiting = alice.enrollment_link_redeemer(link).await.unwrap().unwrap();
    assert!(alice.admission_notice(Some(space)).await.unwrap().is_some());
    assert_eq!(
        (&waiting.code, waiting.device),
        (&seen.code, device.device())
    );
    assert!(
        world
            .client
            .approved_enrollments(&world.pki.authority)
            .await
            .unwrap()
            .is_empty()
    );

    confirm(
        &world,
        waiting.proposal.unwrap(),
        &seen.code,
        CeremonyDecision::Confirm,
    )
    .await;
    let approved = world
        .client
        .approved_enrollments(&world.pki.authority)
        .await
        .unwrap();
    let [approved] = <[_; 1]>::try_from(approved).ok().expect("one redeemer");
    let approval = alice
        .enroll_redeemer(&approved, world.pki.authority.clone())
        .await
        .unwrap();
    // A lost answer to the creator's own request is asked for again.
    world
        .client
        .answer_enrollment(link, approval)
        .await
        .unwrap();

    // The device was closed meanwhile, and finds its way back by the link alone.
    drop(device);
    let (store, config) = new(362);
    let device = Endpoint::open(store, config).await.unwrap();
    let approval = enrollment_answer(&device, link, &network).await;
    let Some(rtk_sdk::LinkAnswer::Approval(approval)) = approval else {
        panic!("the identity its creator made")
    };
    let identity = device.install_link(*approval).await.unwrap();
    let credential = identity.credential.statement;
    assert_eq!(credential.principal_id, principal);
    assert_eq!(credential.kind, PrincipalKind::Agent);
    let members = alice.space_info(space).await.unwrap().members;
    assert_eq!(members, BTreeSet::from([world.alice.principal]));

    // §13.3: it is on probation, and so is the agent somebody adds for it.
    let recipient = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(364));
    let added = rtk_sdk::AddedAgent {
        agent_of: Some(principal),
        may_add_agents: false,
        asked_by: None,
    };
    let grant = alice
        .issue_operators_agent_ticket(recipient.public_key(), None, added)
        .await
        .unwrap();
    let handoff = rtk_sdk::TicketHandoff::open(grant, &recipient).unwrap();
    let child = handoff.ticket.principal.unwrap();
    let presented = new_device(&world, 366)
        .await
        .present_enrollment_ticket(handoff.ticket, common::controllers(child), None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    let claim = handoff.bearer.claim(*presentation).unwrap();
    alice
        .redeem_enrollment_ticket(claim, world.pki.authority.clone())
        .await
        .unwrap();
    let on_probation = async || {
        let members = alice.members_on_probation().await.unwrap();
        members.into_keys().collect::<BTreeSet<_>>()
    };
    assert_eq!(on_probation().await, BTreeSet::from([principal, child]));
    let unsent = async |who| {
        let authority = world.pki.authority.clone();
        let status = alice.unsent_probation(who, authority).await.unwrap();
        status.map(|status| (status.statement.version, status.statement.probationary))
    };
    // The link's use brought the server the word on the first. That on its agent is still to go.
    assert_eq!(unsent(principal).await, None);
    assert_eq!(unsent(child).await, Some((1, true)));
    assert_eq!(alice.initial_journal_position(principal).await.unwrap(), 1);
    assert_eq!(alice.initial_journal_position(child).await.unwrap(), 0);
    // Its end is for the one that is named.
    alice.end_probation(vec![principal]).await.unwrap();
    assert_eq!(on_probation().await, BTreeSet::from([child]));
    assert_eq!(unsent(principal).await, Some((2, false)));

    // A later window signed by the authority must survive the issuer's inventory for
    // replacement of the org root. Restoring the ticket's initial window would change replay.
    let now = world.pki.now();
    let authority = world
        .pki
        .authority_cert
        .renewed(&world.pki.root, now)
        .unwrap();
    let renewal = rtk_identity::CredentialRenewal::sign(
        &credential,
        authority,
        &world.pki.authority,
        DurationMs::from_hours(48),
        now,
    )
    .unwrap();
    let mut facts = alice.identity_facts(principal).await.unwrap();
    facts.credential = renewal.credential.clone();
    facts.authority = renewal.authority;
    alice.record_principal(facts).await.unwrap();
    let inventory = alice
        .issued_credentials(world.pki.authority.verifying_key())
        .await
        .unwrap();
    let held = inventory
        .issued
        .iter()
        .find(|held| held.credential.principal_id == principal)
        .unwrap();
    assert!(!held.altered);
    assert_eq!(held.credential, renewal.credential.statement);

    // The ticket is used up for everybody else.
    let other = Member::enroll(&world.pki, 363, PrincipalKind::Agent).await;
    let late = other
        .endpoint
        .open_enrollment_link(&url, None, &network)
        .await;
    assert_eq!(refused(late.map(drop)), Outcome::NotFound);
    shutdown(world).await;
}

/// §13.3: somebody on probation gives no secret to a stranger, who is anybody of another
/// organization. Its own organization is none.
#[test]
fn nobody_on_probation_gives_a_secret_to_another_organization() {
    join_runtime::on_stack(no_secret_to_strangers);
}

async fn no_secret_to_strangers() {
    let world = world().await;
    let (bob, client) = stranger(&world, 367).await;
    common::introduce(&world.alice, &bob).await;
    let space = bare_space(&world).await;
    let asks = async |who| {
        let found = bob.endpoint.secret_recipient(space, who, None).await;
        matches!(found.unwrap_err(), SdkError::OnProbation(_))
    };
    let someone_else = PrincipalId::from_bytes([77; 16]);
    let submit = async |version, probationary| {
        let status = rtk_proto::Signed::sign(
            rtk_broker::wire::PrincipalStatus {
                principal: bob.principal,
                org: world.pki.authority_cert.org,
                version,
                probationary,
                issued_at: world.pki.now(),
            },
            &world.pki.authority,
        )
        .unwrap();
        let body = rtk_broker::wire::PrincipalStatusSubmit { status };
        let _: rtk_broker::wire::AuthorityAck = world.client.request(&body, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.own_probation().await.unwrap().is_some() == probationary
        })
        .await;
    };
    assert!(!asks(someone_else).await);
    submit(1, true).await;
    assert!(asks(someone_else).await);
    assert!(!asks(world.alice.principal).await);
    let own = bob.endpoint.own_probation().await.unwrap().unwrap();
    // It reads who can end it.
    let ends = format!("rtk enroll --end-probation {}", bob.principal);
    assert!(own.to_string().contains(&ends));
    submit(2, false).await;
    assert!(!asks(someone_else).await);
    client.stop().await.ok();
    shutdown(world).await;
}

/// What the box behind an enrollment link's URL holds, as whoever finds the URL reads it.
#[derive(serde::Serialize, serde::Deserialize)]
enum TicketBox {
    Enroll {
        #[serde(rename = "creator")]
        _creator: rtk_sdk::IdentityCard,
        #[serde(rename = "declaration")]
        _declaration: rtk_links::machine::Declaration,
        ticket: rtk_identity::EnrollmentTicket,
        token: Option<serde_bytes::ByteBuf>,
        claim_key: Option<rtk_crypto::X25519Public>,
    },
}

/// The code cannot be gone around (§13.5): the ticket in the box opens nothing when it is carried to
/// the creator as one handed over by hand, whoever does that. The link still enrolls the device whose
/// code was compared.
#[test]
fn the_ticket_behind_a_link_is_not_redeemed_past_the_code() {
    join_runtime::on_stack(ticket_code_limit);
}

async fn ticket_code_limit() {
    let world = world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let authority = &world.pki.authority;
    let (link, url) = create(&world, enrollment(&world, space)).await;

    let thief = new_device(&world, 471).await;
    let boxed = world.fetch(&url, true).await.unwrap();
    let fragment = rtk_links::urls::OpenUrl::parse(&url).unwrap().fragment;
    let certificate = alice.identity().await.unwrap().certificate.statement;
    let opened = rtk_links::ticket::open_box(&boxed, &fragment, None, &certificate, link).unwrap();
    let TicketBox::Enroll {
        ticket,
        token,
        claim_key,
        ..
    } = rtk_codec::from_slice(&opened.content).unwrap();
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let public = rtk_codec::to_vec(&(&ticket, claim_key.unwrap())).unwrap();
    let by_hand = format!("{}#{}", hex(&public), hex(&token.unwrap()));
    let handoff = rtk_sdk::TicketHandoff::parse(&by_hand).unwrap();
    let controllers = common::controllers(ticket.principal.unwrap());
    let presented = thief
        .present_enrollment_ticket(handoff.ticket, controllers, None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    let claim = handoff.bearer.claim(*presentation).unwrap();
    let stolen = alice.redeem_enrollment_ticket(claim, authority.clone());
    assert_eq!(refused(stolen.await), Outcome::NotAdmitted);

    let device = new_device(&world, 472).await;
    let (principal, seen) = redeem_enrollment(&world, &device, &url).await;
    let network = world.holder();
    let answer = enrollment_answer(&device, link, &network).await;
    assert!(answer.is_none());
    alice.drive_pending_joins(&world.client).await.unwrap();
    let waiting = alice.enrollment_link_redeemer(link).await.unwrap().unwrap();
    let proposal = waiting.proposal.unwrap();
    confirm(&world, proposal, &seen.code, CeremonyDecision::Confirm).await;
    let taken = world.client.approved_enrollments(authority).await.unwrap();
    let made = alice.enroll_redeemer(&taken[0], authority.clone());
    let made = made.await.unwrap().credential.statement;
    assert_eq!(made.principal_id, principal);
    shutdown(world).await;
}

/// Whoever found the URL can redeem it as somebody they made up. The creator keeps nothing about
/// that and asks its human nothing, and the use is free again for a device that proves who it is.
#[test]
fn a_made_up_redeemer_leaves_nothing_behind() {
    join_runtime::on_stack(unknown_redeemer);
}

async fn unknown_redeemer() {
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 491).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    made_up_redeemers(&world, link, &url, 3).await;
    admit(&world, link, &url, &carol, &carol_client).await;
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// When a link would have to bar a 65th device, its creator revokes it and records why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_turned_too_many_away_ends() {
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 496).await;
    let (dave, dave_client) = stranger(&world, 497).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    made_up_redeemers(&world, link, &url, 64).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [
        (&carol.endpoint, &carol_client),
        (&dave.endpoint, &dave_client),
        (alice, &world.client),
    ];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    assert!(!alice.link_leaked(link).await.unwrap());
    decide(&world, link, &seen, CeremonyDecision::Decline).await;
    drive(&parties, "the no reaches the guest", || async {
        status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
            && status(alice, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    assert!(alice.link_leaked(link).await.unwrap());
    let served = world.client.link_get(space, link, world.origin()).await;
    assert_eq!(
        served.unwrap().state,
        rtk_links::machine::State::Revoked,
        "nobody comes by it any more"
    );
    assert!(redeem(&world, &dave, &url).await.is_err());
    for client in [bob_client, carol_client, dave_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// A device admits 128 at a time. The guest it is admitting is one of them, once: beside 127 others
/// it comes in, and beside 128 it waits until one of those is through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_counts_once_among_those_being_admitted() {
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let alice = &world.alice.endpoint;
    let mut clients = vec![bob_client];
    for (seed, others) in [(494, 127), (495, 128)] {
        let (guest, client) = stranger(&world, seed).await;
        let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
        alice.hold_admissions(space, others).await.unwrap();
        if others == 128 {
            let seen = redeem(&world, &guest, &url).await.unwrap();
            let parties = [(&guest.endpoint, &client), (alice, &world.client)];
            drive(&parties, "the redemption", || async {
                !alice.link_redeemers(link).await.unwrap().is_empty()
            })
            .await;
            decide(&world, link, &seen, CeremonyDecision::Confirm).await;
            drive(&parties, "the guest waits", || async {
                let progress = alice.join_progress(seen.request).await.unwrap().unwrap();
                assert_eq!(progress.status, JoinStatus::Pending);
                progress.waiting.as_deref() == Some("the next try, after `overloaded`")
            })
            .await;
            alice.hold_admissions(space, 127).await.unwrap();
            drive(&parties, "the guest joins", || async {
                status(&guest.endpoint, &seen).await == JoinStatus::Admitted
            })
            .await;
        } else {
            admit(&world, link, &url, &guest, &client).await;
        }
        clients.push(client);
    }
    for client in clients {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// A guest that was removed does not come back by itself through a link that still admits others
/// without asking (§13.8), and is not told that it is in.
#[test]
fn a_removed_guest_does_not_come_back_by_the_same_link() {
    join_runtime::on_stack(removed_guest);
}

async fn removed_guest() {
    let world = world().await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (carol, carol_client) = stranger(&world, 481).await;
    let alice = &world.alice.endpoint;
    let mut input = request(&world, space, &[thread], false);
    input.mode = rtk_links::RetrievalMode::Repeatable;
    input.join.as_mut().unwrap().uses = 3;
    let (link, url) = create(&world, input).await;
    admit(&world, link, &url, &carol, &carol_client).await;
    let removed = alice.remove_device(space, carol.device).await.unwrap();
    world.client.wait_accepted(removed, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        let info = carol.endpoint.space_info(space).await;
        info.is_ok_and(|info| info.state == rtk_sdk::SpaceState::Removed)
    })
    .await;

    let again = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "a removed guest is refused", || async {
        status(&carol.endpoint, &again).await == JoinStatus::NotAdmitted
    })
    .await;
    // The link is still good for somebody else.
    let (dave, dave_client) = stranger(&world, 482).await;
    admit(&world, link, &url, &dave, &dave_client).await;
    let members = bob.endpoint.space_info(space).await.unwrap().members;
    assert!(!members.contains(&carol.principal), "{members:?}");
    for client in [bob_client, carol_client, dave_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// A guest whose client was changed to forget what it is gets no further: the broker takes
/// nothing of it outside the named threads, and what the broker cannot see, the members void. A
/// false statement about the space's state would halt the space if a member made it.
#[test]
fn a_modified_guest_neither_speaks_elsewhere_nor_halts_the_space() {
    join_runtime::on_stack(modified_guest);
}

async fn modified_guest() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 373).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    admit(&world, link, &url, &carol, &carol_client).await;
    carol.endpoint.forget_guest_role(space).await.unwrap();

    let info = carol.endpoint.space_info(space).await.unwrap();
    let sent = carol
        .endpoint
        .send(text(space, info.main_thread, "to everybody"))
        .await
        .unwrap();
    let refusal = carol_client.wait_accepted(sent, WAIT).await;
    assert_eq!(refused(refusal), Outcome::PolicyDenied);

    let lie = Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.state-anchor/1".into(),
        body: common::false_anchor(info.epoch),
    });
    let sent = carol
        .endpoint
        .send(Compose::new(space, thread, lie))
        .await
        .unwrap();
    let seq = carol_client.wait_accepted(sent, WAIT).await.unwrap();
    for at in [&bob.endpoint, &world.alice.endpoint] {
        eventually(at, || async {
            at.space_position(space).await.unwrap().cursor >= seq
        })
        .await;
        let info = at.space_info(space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        assert_eq!(info.confirmation, rtk_sdk::StateConfirmation::Confirmed);
    }
    hears(
        &bob,
        &world.alice,
        &world.client,
        text(space, info.main_thread, "on we go"),
    )
    .await;
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Neither the box behind the URL nor the invitation that answers a redemption shows a stranger
/// who the members are (§13.9): they name the link's creator and nobody else.
#[test]
fn a_stranger_sees_no_member_but_the_creator_before_it_joins() {
    join_runtime::on_stack(limited_roster);
}

async fn limited_roster() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 383).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;

    let boxed = world.fetch(&url, true).await.unwrap();
    let fragment = rtk_links::urls::OpenUrl::parse(&url).unwrap().fragment;
    let certificate = alice.identity().await.unwrap().certificate.statement;
    let opened = rtk_links::ticket::open_box(&boxed, &fragment, None, &certificate, link).unwrap();
    // An ID is encoded as its text.
    let names = |bytes: &[u8], id: &str| {
        let mut windows = bytes.windows(id.len());
        windows.any(|window| window == id.as_bytes())
    };
    let hidden = [bob.principal.to_string(), bob.device.to_string()];
    assert!(names(&opened.content, &world.alice.principal.to_string()));
    assert!(!hidden.iter().any(|id| names(&opened.content, id)));

    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    alice.drive_pending_joins(&world.client).await.unwrap();
    // The invitation waits at the broker for Carol, exactly as her endpoint would take it.
    let invitation = carol_client
        .join_request(space, seen.request, Vec::new(), None, None, WAIT)
        .await
        .unwrap()
        .expect("an invitation");
    assert!(names(&invitation, &world.alice.principal.to_string()));
    assert!(!hidden.iter().any(|id| names(&invitation, id)));
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// As in the first-device command, retry only an unavailable lookup here.
/// `Endpoint::enrollment_link_answer` hides a slow lookup and a refusal alike
/// until expiry (§13.4). A pending answer must reach the test immediately.
async fn enrollment_answer(
    device: &Endpoint,
    link: LinkId,
    network: &rtk_net::Network,
) -> Option<rtk_sdk::LinkAnswer> {
    use rtk_types::HasOutcome;
    tokio::time::timeout(WAIT, async {
        loop {
            match device.enrollment_link_answer(link, network).await {
                Err(error) if error.outcome() == Outcome::TargetUnavailable => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                result => return result.unwrap(),
            }
        }
    })
    .await
    .expect("the enrollment lookup stayed unavailable")
}

/// A device that belongs to nobody yet.
async fn new_device<P>(world: &World<P>, seed: u64) -> Endpoint {
    new_device_at(world, seed, world.pki.clock.clone()).await
}

/// As [`new_device`], with a clock of its own.
async fn new_device_at<P>(
    world: &World<P>,
    seed: u64,
    clock: std::sync::Arc<dyn rtk_env::Clock>,
) -> Endpoint {
    let keystore = std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new());
    let store = rtk_store::EndpointStore::in_memory().unwrap();
    let mut config = world.pki.config(keystore, seed);
    config.clock = clock;
    Endpoint::create(store, config).await.unwrap()
}

/// `device` redeems the enrollment link behind `url` for an agent: who it will be, and the code.
async fn redeem_enrollment<P>(
    world: &World<P>,
    device: &Endpoint,
    url: &str,
) -> (PrincipalId, LinkRedemption) {
    let (link, principal, presentation) = present(world, device, url).await;
    let seen = device.redeem_enrollment_link(link, presentation).await;
    (principal, seen.unwrap())
}

/// What `device` presents to become the agent behind the enrollment link `url`.
async fn present<P>(
    world: &World<P>,
    device: &Endpoint,
    url: &str,
) -> (LinkId, PrincipalId, rtk_identity::TicketPresentation) {
    let network = world.holder();
    let opened = device.open_enrollment_link(url, None, &network).await;
    let (link, ticket) = opened.unwrap();
    let principal = ticket.principal.unwrap();
    let controllers = common::controllers(principal);
    let presented = device
        .present_enrollment_ticket(ticket, controllers, None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    (link, principal, *presentation)
}

fn enrollment<P>(world: &World<P>, space: SpaceId) -> LinkCreate {
    let mut input = request(world, space, &[], true);
    input.verb = rtk_links::LinkVerb::Enroll;
    input.join = None;
    input.enroll = Some(EnrollSpec {
        kind: PrincipalKind::Agent,
        approve_on_redeem: true,
        org_ticket: None,
    });
    input
}

/// A way to the world's server that holds the answer to the first connection until `go` is sent. Its
/// own port, and when that answer is there.
///
/// TLS ends here, so the server's first byte is the beginning of its HTTP answer: whatever the
/// network cuts the handshake or the request into, nothing of the answer passes before `go`.
async fn slow_way(
    world: &World,
    go: tokio::sync::oneshot::Receiver<()>,
) -> (u16, tokio::sync::oneshot::Receiver<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, copy, split};
    use tokio::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own = listener.local_addr().unwrap().port();
    let server = world.port;
    let serves = std::sync::Arc::new(world.ca.issue_localhost().server_config());
    let serves = tokio_rustls::TlsAcceptor::from(serves);
    let calls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(world.ca.client_config()));
    let (answered, answer) = tokio::sync::oneshot::channel();
    let mut first = Some((answered, go));
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let (serves, calls, held) = (serves.clone(), calls.clone(), first.take());
            tokio::spawn(async move {
                let (mut asks, mut hears) = split(serves.accept(near).await.unwrap());
                let far = TcpStream::connect(("127.0.0.1", server)).await.unwrap();
                let name = "127.0.0.1".try_into().unwrap();
                let (mut says, mut far) = split(calls.connect(name, far).await.unwrap());
                let request = async {
                    copy(&mut asks, &mut far).await.ok();
                    far.shutdown().await.ok();
                };
                let answer = async {
                    if let Some((answered, go)) = held {
                        let begins = says.read_u8().await.unwrap();
                        answered.send(()).unwrap();
                        go.await.unwrap();
                        hears.write_u8(begins).await.unwrap();
                    }
                    copy(&mut says, &mut hears).await.ok();
                    hears.shutdown().await.ok();
                };
                tokio::join!(request, answer);
            });
        }
    });
    (own, answer)
}

/// A device opens its enrollment link twice at once. While the first look-up is under way the second
/// one ends, and the device redeems the link and its use is taken. The first one changes nothing of
/// that: the device gets its identity, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_that_ends_late_does_not_undo_an_enrollment() {
    let world = world().await;
    let alice = &world.alice.endpoint;
    let space = bare_space(&world).await;
    let (go, gate) = tokio::sync::oneshot::channel();
    let (port, answer) = slow_way(&world, gate).await;
    let mut input = enrollment(&world, space);
    input.enroll.as_mut().unwrap().approve_on_redeem = false;
    let origin = format!("https://127.0.0.1:{port}");
    let prepared = alice.prepare_link(input, origin, None).await.unwrap();
    let created = world.client.create_link(prepared.link).await.unwrap();
    let link = created.summary.declaration.link;
    let credential = LinkCredential::parse(&created.credential.unwrap()).unwrap();
    let url = credential.share_url().unwrap().to_string();
    let network = common::loopback_network(&world.ca, world.pki.clock.clone(), &[port]);

    let dir = tempfile::tempdir().unwrap();
    let keystore = std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new());
    let start = |seed| {
        let store = rtk_store::EndpointStore::open(dir.path().join("endpoint.db")).unwrap();
        (store, world.pki.config(keystore.clone(), seed))
    };
    let (store, config) = start(441);
    let device = Endpoint::create(store, config).await.unwrap();
    let late = tokio::spawn({
        let (device, url, network) = (device.clone(), url.clone(), network.clone());
        async move { device.open_enrollment_link(&url, None, &network).await }
    });
    tokio::time::timeout(WAIT, answer).await.unwrap().unwrap();

    let (_, ticket) = device
        .open_enrollment_link(&url, None, &network)
        .await
        .unwrap();
    let principal = ticket.principal.unwrap();
    let controllers = common::controllers(principal);
    let presented = device
        .present_enrollment_ticket(ticket, controllers, None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    let seen = device
        .redeem_enrollment_link(link, *presentation)
        .await
        .unwrap();
    let answer = enrollment_answer(&device, link, &network).await;
    assert!(answer.is_none());
    alice.drive_pending_joins(&world.client).await.unwrap();
    let authority = &world.pki.authority;
    let taken = world.client.approved_enrollments(authority).await.unwrap();
    let approval = alice
        .enroll_redeemer(&taken[0], authority.clone())
        .await
        .unwrap();
    world
        .client
        .answer_enrollment(link, approval)
        .await
        .unwrap();

    assert!(!late.is_finished());
    go.send(()).unwrap();
    assert_eq!(late.await.unwrap().unwrap().1.principal, Some(principal));
    let held = device.enrollment_link_redemption(link).await.unwrap();
    assert_eq!(held.unwrap().request, seen.request);
    drop(device);
    let (store, config) = start(442);
    let device = Endpoint::open(store, config).await.unwrap();
    let answer = enrollment_answer(&device, link, &network).await;
    let Some(rtk_sdk::LinkAnswer::Approval(approval)) = answer else {
        panic!("the identity its creator made")
    };
    let identity = device.install_link(*approval).await.unwrap();
    assert_eq!(identity.credential.statement.principal_id, principal);
    shutdown(world).await;
}

/// Once the use of an enrollment link was taken, nothing ends the enrollment: not the link's
/// expiry, not that its creator loses the right, takes the yes back, leaves the space or starts
/// again. The device gets its identity, and still can the next day (§4.2, §13.8).
#[test]
fn an_enrollment_whose_use_was_taken_is_finished_whatever_happens() {
    join_runtime::on_stack(finish_enrollment);
}

async fn finish_enrollment() {
    for (seed, what) in [
        (411, "taken back"),
        (412, "right lost"),
        (413, "expired"),
        (414, "removed"),
    ] {
        // Epoch changes can put an earlier control into send backoff during enrollment.
        let clock = common::OffClock::default();
        let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
        let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
        let world = connect_world(pki, alice).await;
        let authority = &world.pki.authority;
        let space = bare_space(&world).await;
        let (bob, bob_client) = second_member(&world, space, seed).await;
        let made = ["read", "send", "invite", "declassify", "link:create:L1"];
        empower(&world, space, &bob, &made).await;
        let mut input = enrollment(&world, space);
        input.enroll.as_mut().unwrap().approve_on_redeem = false;
        let prepared = bob.endpoint.prepare_link(input, world.origin(), None).await;
        let created = bob_client
            .create_link(prepared.unwrap().link)
            .await
            .unwrap();
        let link = created.summary.declaration.link;
        let credential = LinkCredential::parse(&created.credential.unwrap()).unwrap();
        let url = credential.share_url().unwrap().to_string();

        let device = new_device(&world, seed + 10).await;
        let (principal, seen) = redeem_enrollment(&world, &device, &url).await;
        let network = world.holder();
        let request = seen.request;
        let answer = enrollment_answer(&device, link, &network).await;
        assert!(answer.is_none());
        bob.endpoint.drive_pending_joins(&bob_client).await.unwrap();
        let taken = bob_client.approved_enrollments(authority).await.unwrap();
        assert_eq!(taken.len(), 1, "{what}");

        match what {
            "taken back" => {
                let late = bob.endpoint.decide_redemption(request, false).await;
                assert_eq!(refused(late), Outcome::CasConflict);
            }
            "right lost" => {
                restate(&world, space, &bob, &["read", "send"]).await;
                bob_client.enforce_links().await.unwrap();
            }
            "expired" => clock.advance(DurationMs::from_days(8)),
            _ => {
                let alice = &world.alice.endpoint;
                // Taking the use does not synchronize Alice's reader. Her removal
                // must use the epoch selected by the ordered space log (§7.1).
                world.client.read_through(space, WAIT).await.unwrap();
                let removed = alice.remove_device(space, bob.device).await.unwrap();
                world.client.wait_accepted(removed, WAIT).await.unwrap();
                assert!(
                    !alice
                        .space_info(space)
                        .await
                        .unwrap()
                        .devices
                        .contains(&bob.device)
                );
            }
        }
        // What the creator's daemon does all the time, and after a start.
        bob.endpoint.drive_pending_joins(&bob_client).await.unwrap();
        let taken = bob_client.approved_enrollments(authority).await.unwrap();
        assert_eq!(taken.len(), 1, "{what}: still to be finished");
        for _ in 0..2 {
            let made = bob.endpoint.enroll_redeemer(&taken[0], authority.clone());
            assert_eq!(
                made.await.unwrap().credential.statement.principal_id,
                principal
            );
        }
        // Days end the creator's session as well, and with it the answer on its way. The daemon
        // gives the same answer again in its next pass.
        let answered = async {
            loop {
                let made = bob.endpoint.enroll_redeemer(&taken[0], authority.clone());
                let approval = made.await.unwrap();
                match bob_client.answer_enrollment(link, approval).await {
                    Err(rtk_sdk::SdkError::Outcome(
                        Outcome::OutcomeUnknown { .. } | Outcome::TargetUnavailable,
                    )) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                    answered => break answered,
                }
            }
        };
        let answered = tokio::time::timeout(WAIT, answered).await;
        answered.expect(what).unwrap();
        bob.endpoint.drive_pending_joins(&bob_client).await.unwrap();
        let left = bob_client.approved_enrollments(authority).await.unwrap();
        assert!(left.is_empty(), "{what}: done");

        // The answer is there for the device that asked, also when it asks after the link's end.
        clock.advance(DurationMs::from_mins(45));
        let answer = enrollment_answer(&device, link, &network).await;
        let Some(rtk_sdk::LinkAnswer::Approval(approval)) = answer else {
            panic!("{what}: the identity its creator made")
        };
        let identity = device.install_link(*approval).await.unwrap();
        assert_eq!(identity.credential.statement.principal_id, principal);
        bob_client.stop().await.ok();
        shutdown(world).await;
    }
}

/// A new machine's clock is a little off. Ahead of the creator's, its claim waits until the dates
/// have passed; behind the ticket's, it dates its certificate with the ticket. Either is enrolled.
#[test]
fn a_machine_whose_clock_is_off_is_enrolled_all_the_same() {
    join_runtime::on_stack(enrollment_clock);
}

async fn enrollment_clock() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let authority = &world.pki.authority;
    for (seed, ahead) in [(451, true), (452, false)] {
        let mut input = enrollment(&world, space);
        input.enroll.as_mut().unwrap().approve_on_redeem = false;
        let (link, url) = create(&world, input).await;
        let own = ManualClock::new(clock.now());
        if ahead {
            own.advance(DurationMs::from_secs(10));
        } else {
            let behind = clock.now().as_millis() - 10_000;
            own.set(rtk_types::Timestamp::from_millis(behind));
        }
        let device = new_device_at(&world, seed, std::sync::Arc::new(own.clone())).await;
        let (principal, _) = redeem_enrollment(&world, &device, &url).await;
        let network = world.holder();
        let answer = enrollment_answer(&device, link, &network).await;
        assert!(answer.is_none());
        alice.drive_pending_joins(&world.client).await.unwrap();
        if ahead {
            let taken = world.client.approved_enrollments(authority).await.unwrap();
            assert!(taken.is_empty());
            let problem = alice.enrollment_link_problem(link).await.unwrap();
            assert_eq!(problem, Some(Outcome::PolicyInputStale), "it waits");
            alice.drive_pending_joins(&world.client).await.unwrap();
            clock.advance(DurationMs::from_secs(11));
        }
        let taken = world.client.approved_enrollments(authority).await.unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(alice.enrollment_link_problem(link).await.unwrap(), None);
        let made = alice.enroll_redeemer(&taken[0], authority.clone());
        let approval = made.await.unwrap();
        world
            .client
            .answer_enrollment(link, approval)
            .await
            .unwrap();
        let answer = enrollment_answer(&device, link, &network).await;
        let Some(rtk_sdk::LinkAnswer::Approval(approval)) = answer else {
            panic!("the identity its creator made")
        };
        // A clock that is behind has to reach the credential's date first.
        own.set(own.now().max(clock.now()));
        let identity = device.install_link(*approval).await.unwrap();
        assert_eq!(identity.credential.statement.principal_id, principal);
    }
    shutdown(world).await;
}

/// A claim that can never work is let go, and the creator sees why: here the device was enrolled
/// already, by another link. The link is free for somebody else.
#[test]
fn a_claim_that_cannot_work_is_let_go_and_shown() {
    join_runtime::on_stack(failed_claim);
}

async fn failed_claim() {
    let world = world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let authority = &world.pki.authority;
    let mut input = enrollment(&world, space);
    input.enroll.as_mut().unwrap().approve_on_redeem = false;
    let network = world.holder();
    let device = new_device(&world, 441).await;
    let (first, url) = create(&world, input.clone()).await;
    redeem_enrollment(&world, &device, &url).await;
    assert!(enrollment_answer(&device, first, &network).await.is_none());
    alice.drive_pending_joins(&world.client).await.unwrap();
    let taken = world.client.approved_enrollments(authority).await.unwrap();
    let made = alice.enroll_redeemer(&taken[0], authority.clone());
    made.await.unwrap();

    input.expiry = input.expiry.saturating_add(DurationMs::from_mins(1));
    let (second, url) = create(&world, input).await;
    redeem_enrollment(&world, &device, &url).await;
    let answer = enrollment_answer(&device, second, &network).await;
    assert!(answer.is_none());
    alice.drive_pending_joins(&world.client).await.unwrap();
    let taken = world.client.approved_enrollments(authority).await.unwrap();
    assert_eq!(taken.len(), 1, "only the first is still to be answered");
    let problem = alice.enrollment_link_problem(second).await.unwrap();
    assert_eq!(problem, Some(Outcome::DeviceDuplicate));
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert!(ticket_gone(&device, second, &network).await);

    // Nor does a claim somebody made up use the link up: its recovery signer is not bound.
    let forger = new_device(&world, 443).await;
    let (_, _, mut forged) = present(&world, &forger, &url).await;
    forged.recovery.as_mut().unwrap().bound_at = rtk_types::Timestamp::from_millis(0);
    forger.redeem_enrollment_link(second, forged).await.unwrap();
    let answer = enrollment_answer(&forger, second, &network).await;
    assert!(answer.is_none());
    alice.drive_pending_joins(&world.client).await.unwrap();
    let taken = world.client.approved_enrollments(authority).await.unwrap();
    assert_eq!(taken.len(), 1);
    let problem = alice.enrollment_link_problem(second).await.unwrap();
    assert_eq!(problem, Some(Outcome::NotAdmitted));
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert!(ticket_gone(&forger, second, &network).await);

    let other = new_device(&world, 442).await;
    redeem_enrollment(&world, &other, &url).await;
    let answer = enrollment_answer(&other, second, &network).await;
    assert!(answer.is_none());
    alice.drive_pending_joins(&world.client).await.unwrap();
    let taken = world.client.approved_enrollments(authority).await.unwrap();
    assert_eq!(taken.len(), 2);
    let problem = alice.enrollment_link_problem(second).await.unwrap();
    assert_eq!(problem, None);
    shutdown(world).await;
}

/// Two links hand over an org's tickets. An administrator revoked the first one, which the creator's
/// endpoint has not heard of: the second one's device still gets its ticket. A ticket is behind
/// one live link at a time.
#[test]
fn an_orgs_tickets_are_handed_over_one_link_each() {
    join_runtime::on_stack(hand_over_tickets);
}

async fn hand_over_tickets() {
    let world = world().await;
    let (space, _, bob, bob_client) = room(&world).await;
    empower(&world, space, &bob, &["link:create:L1"]).await;
    let alice = &world.alice.endpoint;
    let org = world.pki.org;
    let mut made = Vec::new();
    for n in [71u8, 72] {
        let agent = PrincipalId::from_bytes([n; 16]);
        let (ticket, _) = rtk_identity::EnrollmentTicket::issue(
            rtk_identity::TicketIssuer::Org(org),
            org,
            Some(agent),
            rtk_identity::EnrollmentMode::OrgManaged,
            alice.now(),
            DurationMs::from_hours(2),
            &mut rtk_crypto::SeededRng::from_u64(n.into()),
        )
        .unwrap();
        let bearer = zeroize::Zeroizing::new(vec![n; 32]);
        let held = alice.hold_org_ticket(ticket, bearer).await.unwrap();
        let mut input = enrollment(&world, space);
        input.expiry = input.expiry.saturating_add(DurationMs::from_mins(n.into()));
        input.enroll.as_mut().unwrap().org_ticket = Some(held);
        let (link, url) = create(&world, input.clone()).await;
        input.expiry = input.expiry.saturating_add(DurationMs::from_mins(1));
        let again = alice.prepare_link(input, world.origin(), None).await;
        assert_eq!(refused(again.map(drop)), Outcome::CasConflict);

        let device = new_device(&world, 450 + u64::from(n)).await;
        let network = world.holder();
        let opened = device.open_enrollment_link(&url, None, &network).await;
        assert_eq!(opened.unwrap().1.principal, Some(agent));
        let seen = device.redeem_org_enrollment_link(link).await.unwrap();
        let answer = enrollment_answer(&device, link, &network).await;
        assert!(answer.is_none(), "the box alone opens no ticket");
        made.push((device, link, agent, n, seen.code));
    }
    alice.drive_pending_joins(&world.client).await.unwrap();
    for (_, link, _, _, code) in &made {
        let waiting = alice.enrollment_link_redeemer(*link).await.unwrap();
        let proposal = waiting.unwrap().proposal.unwrap();
        confirm(&world, proposal, code, CeremonyDecision::Confirm).await;
    }
    bob_client.revoke_link(space, made[0].1).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    let network = world.holder();
    let (first, link, ..) = &made[0];
    assert!(ticket_gone(first, *link, &network).await);
    let (second, link, agent, n, _) = &made[1];
    let answer = enrollment_answer(second, *link, &network).await;
    let Some(rtk_sdk::LinkAnswer::OrgTicket(ticket, bearer)) = answer else {
        panic!("the org's ticket")
    };
    assert_eq!(ticket.principal, Some(*agent));
    assert_eq!(bearer[..], [*n; 32]);
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// Revoking an enrollment link reaches whoever waited for it: its creator revokes it before their
/// human answered, and an administrator does after they said yes, which the creator's device has
/// not heard of. Nobody is enrolled from then on, and no principal was made (§13.8).
#[test]
fn a_revoked_enrollment_link_makes_nobody() {
    join_runtime::on_stack(revoked_enrollment);
}

async fn revoked_enrollment() {
    let world = world().await;
    let (space, _, bob, bob_client) = room(&world).await;
    empower(&world, space, &bob, &["link:create:L1"]).await;
    let alice = &world.alice.endpoint;
    for (seed, answered) in [(391, false), (392, true)] {
        let (link, url) = create(&world, enrollment(&world, space)).await;
        let device = new_device(&world, seed).await;
        let (principal, seen) = redeem_enrollment(&world, &device, &url).await;
        let network = world.holder();
        let answer = enrollment_answer(&device, link, &network).await;
        assert!(answer.is_none());
        alice.drive_pending_joins(&world.client).await.unwrap();
        let waiting = alice.enrollment_link_redeemer(link).await.unwrap().unwrap();
        let proposal = waiting.proposal.unwrap();
        if answered {
            confirm(&world, proposal, &seen.code, CeremonyDecision::Confirm).await;
            bob_client.revoke_link(space, link).await.unwrap();
        } else {
            world.client.revoke_link(space, link).await.unwrap();
            assert!(alice.proposal(proposal).await.is_err(), "nothing to answer");
        }
        // Whoever keeps the identity authority is given nobody to make a principal of.
        let approved = world.client.approved_enrollments(&world.pki.authority);
        assert!(approved.await.unwrap().is_empty());
        assert!(alice.identity_facts(principal).await.is_err());
        assert!(ticket_gone(&device, link, &network).await);
        eventually(alice, || async {
            alice.drive_pending_joins(&world.client).await.unwrap();
            alice
                .enrollment_link_redeemer(link)
                .await
                .unwrap()
                .is_none()
        })
        .await;
    }
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// An enrollment link ends with its creator's right too, also when the creator hears of the loss
/// and of the return at once, after both. Whoever kept its URL gets nothing by it.
#[test]
fn an_enrollment_link_does_not_return_with_its_creators_right() {
    join_runtime::on_stack(creator_enrollment_right);
}

async fn creator_enrollment_right() {
    let world = world().await;
    let (space, _, bob, bob_client) = room(&world).await;
    let made = ["read", "send", "invite", "declassify", "link:create:L1"];
    empower(&world, space, &bob, &made).await;
    let mut input = enrollment(&world, space);
    input.enroll.as_mut().unwrap().approve_on_redeem = false;
    let prepared = bob.endpoint.prepare_link(input, world.origin(), None).await;
    let created = bob_client
        .create_link(prepared.unwrap().link)
        .await
        .unwrap();
    let link = created.summary.declaration.link;
    let credential = LinkCredential::parse(&created.credential.unwrap()).unwrap();
    let url = credential.share_url().unwrap().to_string();

    common::stopped(&bob_client).await;
    let mut seq = None;
    for names in [&["read", "send"][..], &made] {
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights(names)),
            ..Default::default()
        };
        let alice = &world.alice.endpoint;
        let stated = alice.publish_authority(space, bob.principal, rules).await;
        seq = Some(
            world
                .client
                .wait_accepted(stated.unwrap(), WAIT)
                .await
                .unwrap(),
        );
    }
    // Somebody redeems it before Bob's endpoint is back.
    let device = new_device(&world, 431).await;
    redeem_enrollment(&world, &device, &url).await;
    let network = world.holder();
    let answer = enrollment_answer(&device, link, &network).await;
    assert!(answer.is_none());

    let bob_client = connect(&world, &bob);
    bob_client.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        Some(bob.endpoint.space_info(space).await.unwrap().cursor) >= seq
    })
    .await;
    bob.endpoint.drive_pending_joins(&bob_client).await.unwrap();
    let approved = bob_client.approved_enrollments(&world.pki.authority);
    assert!(approved.await.unwrap().is_empty());
    assert_eq!(bob_client.enforce_links().await.unwrap(), [link]);
    assert!(ticket_gone(&device, link, &network).await);
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// A link ends with what its creator needed for it, and what gives the right back gives back no
/// link (§13.6). It is one without approval, so the label tells whether it is open.
#[test]
fn a_link_does_not_return_with_its_creators_right() {
    join_runtime::on_stack(creator_link_right);
}

async fn creator_link_right() {
    let world = world().await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let made = ["read", "send", "invite", "declassify", "link:create:L1"];
    empower(&world, space, &bob, &made).await;
    let open = |at: &Endpoint| {
        let at = at.clone();
        async move { at.space_info(space).await.unwrap().label == ConfidentialityLabel::OpenSealed }
    };
    let input = request(&world, space, &[thread], false);
    let prepared = bob.endpoint.prepare_link(input, world.origin(), None).await;
    let link = bob_client
        .create_link(prepared.unwrap().link)
        .await
        .unwrap();
    let link = link.summary.declaration.link;
    let alice = &world.alice.endpoint;
    for at in [alice, &bob.endpoint] {
        eventually(at, || open(at)).await;
    }

    restate(
        &world,
        space,
        &bob,
        &["read", "send", "declassify", "link:create:L1"],
    )
    .await;
    for at in [alice, &bob.endpoint] {
        assert!(!open(at).await, "the link fell with the right");
    }
    restate(&world, space, &bob, &made).await;
    for at in [alice, &bob.endpoint] {
        assert!(!open(at).await, "the right came back, the link did not");
        assert!(at.link_guests(space, link).await.unwrap().is_empty());
    }
    hears(
        &world.alice,
        &bob,
        &bob_client,
        text(space, thread, "on we go"),
    )
    .await;
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// A yes can be taken back while the guest is not in yet, also the one a link without approval
/// gives by itself. Once it is in, only removing it helps, and the answer says so.
#[test]
fn a_yes_is_taken_back_until_the_guest_is_in() {
    join_runtime::on_stack(withdraw_approval);
}

async fn withdraw_approval() {
    // The MLS library asks the machine's own clock whether a KeyPackage is valid yet, so the minutes
    // that the test lets pass lie before now.
    let clock = common::OffClock::new(-5 * 60 * 1000);
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let (space, thread, _bob, bob_client) = open_room(&world).await;
    let alice = &world.alice.endpoint;
    for (seed, taken_back) in [(394, false), (393, true)] {
        let (guest, client) = stranger(&world, seed).await;
        let (link, url) = create(&world, request(&world, space, &[thread], false)).await;
        let seen = redeem(&world, &guest, &url).await.unwrap();
        guest.endpoint.drive_pending_joins(&client).await.unwrap();
        // The guest goes offline once it has redeemed.
        drive(&[(alice, &world.client)], "the invitation", || async {
            alice.join_progress(seen.request).await.unwrap().is_some()
        })
        .await;
        let parties = [(&guest.endpoint, &client), (alice, &world.client)];
        if taken_back {
            assert!(alice.decide_redemption(seen.request, false).await.unwrap());
            drive(&parties, "the guest is turned away", || async {
                status(&guest.endpoint, &seen).await == JoinStatus::NotAdmitted
            })
            .await;
            let again = alice.decide_redemption(seen.request, true).await;
            assert!(again.is_err() || !again.unwrap());
            // Who was taken back does not come in by asking again.
            let again = redeem(&world, &guest, &url).await.unwrap();
            assert_ne!(again.request, seen.request);
            asks_in_vain(&world, link, (&guest, &client), &again, &clock).await;
            let (other, other_client) = stranger(&world, 497).await;
            admit(&world, link, &url, &other, &other_client).await;
            gives_up_at_the_deadline(&guest, &client, &again, &clock).await;
            other_client.stop().await.ok();
        } else {
            admit(&world, link, &url, &guest, &client).await;
            let late = alice.decide_redemption(seen.request, false).await;
            assert_eq!(refused(late), Outcome::CasConflict);
        }
        let members = alice.space_info(space).await.unwrap().members;
        assert_eq!(members.contains(&guest.principal), !taken_back);
        client.stop().await.ok();
    }
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The clocks of two machines never agree exactly. A ticket carried by hand enrolls the device
/// whichever of them is a little ahead: one waits until the date the other gave has come (§4.2).
/// Further apart than a minute it is refused, and both say why.
#[test]
fn a_ticket_enrolls_a_machine_whose_clock_is_a_little_off() {
    join_runtime::on_stack(ticket_clock);
}

async fn ticket_clock() {
    let world = world().await;
    let alice = &world.alice.endpoint;
    for (seed, off) in [(461, -1_500), (462, 1_500), (463, -120_000), (464, 120_000)] {
        let device = new_device_at(
            &world,
            seed,
            std::sync::Arc::new(common::OffClock::new(off)),
        )
        .await;
        let recipient =
            rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(seed));
        let grant = alice
            .issue_enrollment_ticket(
                recipient.public_key(),
                PrincipalKind::Agent,
                rtk_types::KeyCustody::PrincipalHeld,
                None,
            )
            .await
            .unwrap();
        let handoff = rtk_sdk::TicketHandoff::open(grant, &recipient).unwrap();
        let controllers = common::controllers(handoff.ticket.principal.unwrap());
        let presented = device
            .present_enrollment_ticket(handoff.ticket, controllers, None, None, None)
            .await
            .unwrap();
        let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
            panic!("an agent needs no ceremony of its own")
        };
        let claim = handoff.bearer.claim(*presentation).unwrap();
        let redeemed = async || {
            let authority = world.pki.authority.clone();
            alice
                .redeem_enrollment_ticket(claim.clone(), authority)
                .await
        };
        let apart = |error: rtk_sdk::SdkError| matches!(error, rtk_sdk::SdkError::ClocksApart);
        let approval = match redeemed().await {
            Ok(approval) => {
                assert!(off < 0, "dated ahead by {off} ms");
                approval
            }
            Err(error) if off == 120_000 => {
                assert!(apart(error));
                continue;
            }
            Err(error) => {
                assert!(
                    off > 0 && matches!(error, rtk_sdk::SdkError::DatedAhead),
                    "{error}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
                redeemed().await.expect("nothing was taken from the ticket")
            }
        };
        let installed = device.install_link(approval.clone()).await;
        if off == -120_000 {
            assert!(apart(installed.unwrap_err()));
            continue;
        }
        assert_eq!(installed.unwrap().credential, approval.credential);
    }
    shutdown(world).await;
}

#[test]
fn a_redeemers_card_dated_ahead_waits_for_the_creators_clock() {
    join_runtime::on_stack(redeemer_clock);
}

async fn redeemer_clock() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let start = SystemClock.now();
    let clock = ManualClock::new(start);
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    clock.advance(DurationMs::from_secs(10));
    let (carol, client) = stranger(&world, 359).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    let alice = &world.alice.endpoint;
    clock.set(start);
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert!(alice.link_redeemers(link).await.unwrap().is_empty());
    clock.advance(DurationMs::from_secs(11));
    drive(
        &[(alice, &world.client)],
        "same reservation reaches approval",
        || async {
            alice
                .link_redeemers(link)
                .await
                .unwrap()
                .iter()
                .any(|held| held.request == seen.request)
        },
    )
    .await;
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The network Welcome still needs the editor's facts after the editor has left.
/// They are part of the signed handoff, outside the blob for current members.
#[test]
fn a_departed_signer_that_cannot_fit_refuses_before_the_add_or_ticket_use() {
    join_runtime::on_stack(departed_signer);
}

async fn departed_signer() {
    let world = world().await;
    let (space, thread, bob, b) = room(&world).await;
    let alice = &world.alice.endpoint;
    let (editor, e) = stranger(&world, 9121).await;
    common::introduce(&world.alice, &editor).await;
    common::introduce(&bob, &editor).await;
    common::join(&world.pki, &world.alice, &world.client, &editor, space).await;
    empower(&world, space, &editor, &["role:create"]).await;
    let role = rtk_sdk::RoleWrite {
        role: "callers".into(),
        expected: rtk_types::Generation(0),
        rights: rights(&["call:start"]),
        constraints: Default::default(),
        holders: [bob.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "allow calls".into(),
        stop: Default::default(),
    };
    let write = editor
        .endpoint
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    e.wait_accepted(write, WAIT).await.unwrap();
    eventually(alice, || async {
        alice.role_record(space, "callers".into()).await.is_ok()
    })
    .await;
    let removal = alice.remove_device(space, editor.device).await.unwrap();
    world.client.wait_accepted(removal, WAIT).await.unwrap();
    assert_eq!(alice.space_info(space).await.unwrap().members.len(), 2);
    let certificate = editor.endpoint.identity().await.unwrap().certificate;
    let attributes = (0..10_000u32)
        .map(|n| rtk_kt::KtAttribute::IdentityAttestation {
            peer: editor.principal,
            digest: rtk_crypto::sha256(&n.to_be_bytes()),
        })
        .collect();
    let mut facts = editor.facts.clone();
    facts.kt = vec![
        world
            .pki
            .kt_with_attributes(certificate.statement, attributes),
    ];
    let bytes = rtk_codec::to_vec(&facts).unwrap().len();
    assert!(bytes > 768 * 1024 && bytes < 1024 * 1024, "{bytes}");
    alice.record_principal(facts).await.unwrap();

    let (guest, g) = stranger(&world, 9122).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &guest, &url).await.unwrap();
    let parties = [(&guest.endpoint, &g), (alice, &world.client)];
    drive(&parties, "redeemer waiting", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    drive(&parties, "capacity refusal", || async {
        for held in guest.endpoint.airlock().await.unwrap() {
            if held.space == space {
                common::accept_from_airlock(&guest, space).await;
            }
        }
        status(alice, &seen).await == JoinStatus::Failed(Outcome::CapabilityAbsent)
            && status(&guest.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let info = world
        .client
        .link_get(space, link, world.origin())
        .await
        .unwrap();
    assert_eq!(info.redemptions, 0);
    assert_eq!(info.state, rtk_links::machine::State::Live);
    assert_eq!(alice.space_info(space).await.unwrap().members.len(), 2);
    assert!(guest.endpoint.space_info(space).await.is_err());

    let newcomer = Member::enroll(&world.pki, 9123, PrincipalKind::Human).await;
    common::introduce(&world.alice, &newcomer).await;
    let invitation = alice.invite(space, newcomer.principal).await.unwrap();
    let offer = match newcomer
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&newcomer, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("group admission allowed"),
    };
    assert_eq!(refused(alice.admit(offer).await), Outcome::CapabilityAbsent);
    assert_eq!(alice.space_info(space).await.unwrap().members.len(), 2);
    for client in [b, e, g] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

#[test]
fn a_reissued_guest_requires_confirmation_even_on_an_open_link() {
    join_runtime::on_stack(reissued_guest);
}

async fn reissued_guest() {
    let world = world().await;
    let (space, thread, _bob, bob_client) = open_room(&world).await;
    let (link, url) = create(&world, request(&world, space, &[thread], false)).await;
    let guest = Member::reissued(&world.pki, 346).await;
    let client = session(&world, &guest).await;
    let redemption = redeem(&world, &guest, &url).await.unwrap();
    let host = &world.alice.endpoint;
    let parties = [(&guest.endpoint, &client), (host, &world.client)];
    drive(&parties, "the creator must confirm", || async {
        !host.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    assert!(host.link_guests(space, link).await.unwrap().is_empty());
    decide(&world, link, &redemption, CeremonyDecision::Confirm).await;
    drive(&parties, "the guest joins after confirmation", || async {
        for held in guest.endpoint.airlock().await.unwrap() {
            if held.space == space {
                common::accept_from_airlock(&guest, space).await;
            }
        }
        status(&guest.endpoint, &redemption).await == JoinStatus::Admitted
    })
    .await;
    assert!(
        host.link_guests(space, link)
            .await
            .unwrap()
            .contains(&guest.principal)
    );
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}
/// The broker knows even the links made after the restored snapshot. A replacement leaf
/// cannot turn a reservation into a use. A use already taken still belongs to one device.
async fn restored_creator<
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
>(
    world: World<P>,
) {
    use rtk_links::machine::State;
    let space = bare_space(&world).await;
    let (mut bob, client) = second_member(&world, space, 751).await;
    empower(
        &world,
        space,
        &bob,
        &["read", "send", "invite", "declassify", "link:create:L1"],
    )
    .await;
    let authority = &world.pki.authority;
    let network = world.holder();
    let mut snapshot = None;
    let mut claims = Vec::new();
    for i in 0..4 {
        let mut input = enrollment(&world, space);
        input.enroll.as_mut().unwrap().approve_on_redeem = false;
        let prepared = bob
            .endpoint
            .prepare_link(input, world.origin(), None)
            .await
            .unwrap();
        let created = client.create_link(prepared.link).await.unwrap();
        let link = prepared.link;
        let credential = LinkCredential::parse(&created.credential.unwrap()).unwrap();
        let url = credential.share_url().unwrap().to_string();
        let device = new_device(&world, 760 + i).await;
        let (principal, _) = redeem_enrollment(&world, &device, &url).await;
        assert!(
            device
                .enrollment_link_answer(link, &network)
                .await
                .unwrap()
                .is_none()
        );
        if i != 3 {
            bob.endpoint.drive_pending_joins(&client).await.unwrap();
            let taken = client.approved_enrollments(authority).await.unwrap();
            let pending = taken.iter().find(|e| e.link == link).unwrap();
            if i == 1 {
                snapshot = Some(bob.snapshot());
                let approval = bob
                    .endpoint
                    .enroll_redeemer(pending, authority.clone())
                    .await
                    .unwrap();
                client.answer_enrollment(link, approval).await.unwrap();
            }
        }
        claims.push((link, device, principal, url));
    }
    common::stopped(&client).await;
    bob.restore(&world.pki, &snapshot.unwrap()).await;
    assert_eq!(
        bob.endpoint.startup_state(),
        rtk_sdk::StartupState::Restored
    );
    let client = connect(&world, &bob);
    client.connected(WAIT).await.unwrap();
    let alice = &world.alice.endpoint;
    let request = bob
        .endpoint
        .rejoin_request(space, world.alice.principal)
        .await
        .unwrap();
    let pending = alice.readmit(request).await.unwrap();
    world
        .client
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    bob.endpoint
        .accept_welcome(alice.welcome(pending).await.unwrap())
        .await
        .unwrap();

    let taken = client.approved_enrollments(authority).await.unwrap();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].link, claims[0].0);
    let approval = bob
        .endpoint
        .enroll_redeemer(&taken[0], authority.clone())
        .await
        .unwrap();
    client
        .answer_enrollment(taken[0].link, approval)
        .await
        .unwrap();
    let live = client.link_inventory(space).await.unwrap();
    let rows = client
        .link_list(space, None, 16, world.origin())
        .await
        .unwrap();
    for (i, (link, device, principal, url)) in claims.into_iter().enumerate() {
        assert!(!live.contains_key(&link));
        let row = rows.iter().find(|r| r.declaration.link == link).unwrap();
        assert!(world.fetch(&url, true).await.is_err());
        if i == 3 {
            assert_eq!(row.state, State::ServingRevoked);
            assert_eq!(row.redemptions, 0);
            assert!(ticket_gone(&device, link, &network).await);
            continue;
        }
        assert_eq!((row.state, row.redemptions), (State::Consumed, 1));
        let answer = device.enrollment_link_answer(link, &network).await;
        if i == 2 {
            assert_eq!(
                refused(answer.map(drop)),
                Outcome::OutcomeUnknown { reason: None }
            );
            assert!(bob.endpoint.identity_facts(principal).await.is_err());
        } else {
            let Some(rtk_sdk::LinkAnswer::Approval(approval)) = answer.unwrap() else {
                panic!("the authority's answer survives");
            };
            assert_eq!(
                device
                    .install_link(*approval)
                    .await
                    .unwrap()
                    .credential
                    .statement
                    .principal_id,
                principal
            );
        }
    }
    client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_enrollment_creator_sqlite() {
    restored_creator(world().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_enrollment_creator_postgres() {
    let Some((primary, _journal, _cluster)) = common::pg::stores().await else {
        return;
    };
    let pki = broker_pki();
    let clock = pki.clock.clone();
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    restored_creator(with_primary(pki, alice, tempfile::tempdir().unwrap(), primary, clock).await)
        .await;
}

#[test]
fn a_projection_guest_reads_the_selected_seed_after_the_add() {
    join_runtime::on_stack(projection_seed);
}

async fn projection_seed() {
    let world = world().await;
    let host = &world.alice.endpoint;
    let creator = world.alice.principal;
    let source = bare_space(&world).await;
    let thread = host.space_info(source).await.unwrap().main_thread;
    let authority = |export_grants| rtk_sdk::AuthorityRules {
        rights: Some(rights(&[
            "send",
            "read",
            "project",
            "declassify",
            "space:admin",
            "invite",
            "admit",
        ])),
        export_grants,
        ..Default::default()
    };
    let id = host
        .publish_authority(source, creator, authority(vec![]))
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    let id = host
        .publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    let mut compose = text(source, thread, "selected before the guest joined");
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    let id = host.send(compose).await.unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    let selected = host.sent_ref(id).await.unwrap();
    let destination = host
        .fork_space(
            vec![selected],
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::space_management::CreationOptions {
                name: "projected".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
            true,
        )
        .await
        .unwrap();
    host.publish_space(&world.client, destination)
        .await
        .unwrap();
    world.client.register_endpoint_state().await.unwrap();
    eventually(host, || async {
        !host
            .projection_inventory(source, None, 1)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    let first = host.projection_inventory(source, None, 1).await.unwrap()[0].message;
    let main = host.space_info(destination).await.unwrap().main_thread;
    let mut input = request(&world, destination, &[main], true);
    input.join.as_mut().unwrap().projection = Some(first);
    let (link, url) = create(&world, input).await;
    let (guest, client) = stranger(&world, 359).await;
    let audience = BTreeSet::from([creator, guest.principal]);
    let grants = rights(&["project", "declassify"])
        .into_iter()
        .map(|right| rtk_sdk::ExportGrant {
            right,
            source_thread: Some(thread),
            destination,
            audience: audience.clone(),
            issued_at: world.pki.now(),
            expiry: world.pki.now().saturating_add(DurationMs::from_mins(10)),
        })
        .collect();
    let id = host
        .publish_authority(source, creator, authority(grants))
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    admit(&world, link, &url, &guest, &client).await;
    assert!(guest.endpoint.body(first).await.is_err());
    eventually(&guest.endpoint, || async {
        for entry in guest.endpoint.history(destination).await.unwrap() {
            let Ok(manifest) = guest.endpoint.projection_manifest(entry.message).await else {continue};
            assert_eq!(manifest.statement.selection.audience, audience);
            assert_eq!(manifest.statement.selection.sources, [selected]);
            let Payload::External(value) = guest.endpoint.body(entry.message).await.unwrap().payload else {panic!("copy")};
            let content: rtk_sdk::DerivedContent = rtk_codec::from_slice(&value.content).unwrap();
            return matches!(content.payloads.as_slice(), [Payload::Text(message)] if message.text == "selected before the guest joined");
        }
        false
    }).await;
    client.stop().await.ok();
    shutdown(world).await;
}
