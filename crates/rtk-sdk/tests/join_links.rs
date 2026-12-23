//! Joining by link between endpoints and the real broker (PRD §13.5, §13.6, §13.8, §3.5;
//! docs/notes/join-links.md): somebody who never met the space redeems a link, its creator
//! compares a code and admits it, and it stays a guest: it sends text in the threads the link
//! names and holds no other right, whatever anybody hands it. The link admits as many as it says,
//! survives a restart at every step, and ends for everybody when it is revoked.

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeSet;

use common::{Member, WAIT, eventually};
use rtk_crypto::KeyStore;
use rtk_policy::Right;
use rtk_proto::{CeremonyDecision, Payload, PrincipalKind, Signed};
use rtk_sdk::links::{JoinSpec, LinkCreate, LinkCredential};
use rtk_sdk::{BrokerClient, Compose, Endpoint, EnrollSpec, JoinStatus, LinkRedemption, SdkError};
use rtk_types::{
    ConfidentialityLabel, DurationMs, HasOutcome, LinkId, LinkLevel, Outcome, ProposalId, SpaceId,
    ThreadId,
};
use world::*;

fn request(world: &World, space: SpaceId, threads: &[ThreadId], approve: bool) -> LinkCreate {
    LinkCreate {
        space,
        level: LinkLevel::L1,
        verb: rtk_links::LinkVerb::JoinGuest,
        mode: rtk_links::RetrievalMode::Once,
        messages: Vec::new(),
        expiry: world.pki.now().saturating_add(DurationMs::from_mins(30)),
        rights: Default::default(),
        paste: false,
        drop: None,
        shortener: None,
        join: Some(JoinSpec {
            threads: threads.iter().copied().collect(),
            approve_on_redeem: approve,
            uses: 1,
            projection: None,
        }),
        enroll: None,
    }
}

async fn create(world: &World, input: LinkCreate) -> (LinkId, String) {
    let prepared = world
        .alice
        .endpoint
        .prepare_link(input, world.origin(), None)
        .await
        .unwrap();
    let created = world.client.create_link(prepared.link).await.unwrap();
    let credential = LinkCredential::parse(&created.credential.unwrap()).unwrap();
    let url = credential.share_url().unwrap().to_string();
    (created.summary.declaration.link, url)
}

/// A space of Alice's with a second thread, and Bob in it.
async fn room(world: &World) -> (SpaceId, ThreadId, Member, BrokerClient) {
    let space = bare_space(world).await;
    let thread = world
        .alice
        .endpoint
        .create_thread(space, "guests".into())
        .await
        .unwrap();
    let (bob, client) = second_member(world, space, 312).await;
    (space, thread, bob, client)
}

/// Somebody the space never met, with its own session.
async fn stranger(world: &World, seed: u64) -> (Member, BrokerClient) {
    let member = Member::enroll(&world.pki, seed, PrincipalKind::Human).await;
    let client = session(world, &member).await;
    (member, client)
}

async fn redeem(world: &World, who: &Member, url: &str) -> Result<LinkRedemption, SdkError> {
    let ticket = who
        .endpoint
        .open_join_ticket(url, None, &world.holder())
        .await?;
    Ok(who.endpoint.redeem_join_ticket(ticket).await?.1)
}

/// What the join driver of each endpoint does, until `done`.
async fn drive<F: Future<Output = bool>>(
    parties: &[(&Endpoint, &BrokerClient)],
    what: &str,
    mut done: impl FnMut() -> F,
) {
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    while !done().await {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        for (endpoint, client) in parties {
            endpoint.drive_pending_joins(client).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn status(who: &Endpoint, redemption: &LinkRedemption) -> JoinStatus {
    let progress = who.join_progress(redemption.request).await.unwrap();
    progress.expect("a stored exchange").status
}

/// The creator's human compares codes on another device and decides.
async fn decide(world: &World, link: LinkId, seen: &LinkRedemption, decision: CeremonyDecision) {
    let endpoint = &world.alice.endpoint;
    let waiting = endpoint.link_redeemers(link).await.unwrap();
    let waiting = waiting
        .iter()
        .find(|waiting| waiting.device == seen.device)
        .expect("the redeemer waits");
    assert_eq!(waiting.code, seen.code, "both sides show one code");
    let proposal = waiting.proposal.expect("a decision to take");
    confirm(world, proposal, &seen.code, decision).await;
}

/// The creator's human answers `proposal`, which has to show `code`, on another device.
async fn confirm(world: &World, proposal: ProposalId, code: &str, decision: CeremonyDecision) {
    let endpoint = &world.alice.endpoint;
    let rendered = endpoint.proposal(proposal).await.unwrap();
    assert!(rendered.text.contains(code), "{}", rendered.text);
    let key = world
        .alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: world.alice.device,
            confirmed_at: endpoint.now(),
        },
        &key,
    )
    .unwrap();
    endpoint
        .confirm_redemption(proposal, confirmation)
        .await
        .unwrap();
}

/// `who` redeems the link and is admitted, with the code compared if the link asks for it.
async fn admit(world: &World, link: LinkId, url: &str, who: &Member, client: &BrokerClient) {
    let redemption = redeem(world, who, url).await.unwrap();
    let alice = &world.alice.endpoint;
    let parties = [(&who.endpoint, client), (alice, &world.client)];
    drive(&parties, "the redemption reaches its creator", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
            || status(&who.endpoint, &redemption).await == JoinStatus::Admitted
    })
    .await;
    if !alice.link_redeemers(link).await.unwrap().is_empty() {
        assert!(who.endpoint.space_info(redemption.space).await.is_err());
        decide(world, link, &redemption, CeremonyDecision::Confirm).await;
    }
    let space = redemption.space;
    drive(&parties, "the guest joins", || async {
        // Its controller may want to be asked before it joins a stranger's space.
        for held in who.endpoint.airlock().await.unwrap() {
            if held.space == space {
                common::accept_from_airlock(who, space).await;
            }
        }
        status(&who.endpoint, &redemption).await == JoinStatus::Admitted
    })
    .await;
}

fn text(space: SpaceId, thread: ThreadId, text: &str) -> Compose {
    let body = rtk_proto::TextPayload {
        text: text.into(),
        supersedes: None,
    };
    Compose::new(space, thread, Payload::Text(body))
}

async fn hears(at: &Member, from: &Member, client: &BrokerClient, compose: Compose) {
    let space = compose.space;
    let sent = from.endpoint.send(compose).await.unwrap();
    let seq = client.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&at.endpoint, || async {
        let history = at.endpoint.history(space).await.unwrap();
        history.iter().any(|entry| {
            entry.message.seq == seq && entry.status == rtk_sdk::HistoryStatus::Validated
        })
    })
    .await;
}

fn rights(names: &[&str]) -> BTreeSet<Right> {
    let right = |name: &&str| Right::new(*name).unwrap();
    names.iter().map(right).collect()
}

fn refused<T>(result: Result<T, SdkError>) -> Outcome {
    result.err().expect("refused").outcome()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_joins_by_link_after_the_code_is_compared_and_sends_only_where_the_link_says() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 313).await;
    let alice = &world.alice.endpoint;
    let main = alice.space_info(space).await.unwrap().main_thread;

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

/// Two people redeem one single-use link. The first holds it, the second gets the uniform
/// not-found, and is let in once the creator refused the first, who stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_use_link_is_held_by_one_redeemer_until_its_creator_decides() {
    let world = world().await;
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

    // The use is free again, for anybody but the refused device.
    admit(&world, link, &url, &dave, &dave_client).await;
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [dave.principal]);
    let members = alice.space_info(space).await.unwrap().members;
    assert!(!members.contains(&carol.principal));
    for client in [bob_client, carol_client, dave_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Both sides are restarted after every step of an approved join, and it still ends with one
/// guest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_join_survives_a_restart_of_either_side_at_every_step() {
    let mut world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (mut carol, mut carol_client) = stranger(&world, 333).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let redemption = redeem(&world, &carol, &url).await.unwrap();
    let mut decided = false;
    let mut steps = 0;
    while status(&carol.endpoint, &redemption).await != JoinStatus::Admitted {
        steps += 1;
        assert!(steps < 40, "the join does not end");
        carol_client.stop().await.ok();
        carol.reopen(&world.pki).await;
        carol_client = connect(&world, &carol);
        carol_client.connected(WAIT).await.unwrap();
        carol
            .endpoint
            .drive_pending_joins(&carol_client)
            .await
            .unwrap();

        world.client.stop().await.ok();
        world.alice.reopen(&world.pki).await;
        world.client = connect(&world, &world.alice);
        world.client.connected(WAIT).await.unwrap();
        let alice = &world.alice.endpoint;
        alice.drive_pending_joins(&world.client).await.unwrap();
        if !decided && !alice.link_redeemers(link).await.unwrap().is_empty() {
            decide(&world, link, &redemption, CeremonyDecision::Confirm).await;
            decided = true;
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

/// A link without approval makes the space open-sealed at every member while it is live, and for
/// as long as a guest that came by it stays. It admits as many as it says. Revoking it keeps the
/// guests, and with `remove` it takes them out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_for_several_without_approval_opens_the_label_until_it_and_its_guests_are_gone() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let alice = &world.alice.endpoint;
    let open = |at: &Endpoint| {
        let at = at.clone();
        async move { at.space_info(space).await.unwrap().label == ConfidentialityLabel::OpenSealed }
    };
    assert!(!open(&bob.endpoint).await);
    let mut input = request(&world, space, &[thread], false);
    input.mode = rtk_links::RetrievalMode::Repeatable;
    input.join.as_mut().unwrap().uses = 2;
    let (link, url) = create(&world, input).await;
    eventually(&bob.endpoint, || open(&bob.endpoint)).await;
    assert!(open(alice).await);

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
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_link_admits_nobody_not_even_who_redeemed_it_before() {
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 353).await;
    let (dave, _dave_client) = stranger(&world, 354).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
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
    drive(&parties, "the redeemer is not admitted", || async {
        status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let (_, late) = dave.endpoint.redeem_join_ticket(ticket).await.unwrap();
    drive(
        &[(&dave.endpoint, &_dave_client)],
        "the late redeemer is not admitted",
        || async { status(&dave.endpoint, &late).await == JoinStatus::NotAdmitted },
    )
    .await;
    assert_eq!(alice.space_info(space).await.unwrap().members.len(), 2);
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The refusals of §13.6 and §13.8 that concern join links, before anything exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_link_the_policy_does_not_allow_is_refused_before_anything_exists() {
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
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_link_makes_one_principal_after_the_code_is_compared() {
    let world = world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let mut input = request(&world, space, &[], true);
    input.verb = rtk_links::LinkVerb::Enroll;
    input.join = None;
    input.enroll = Some(EnrollSpec {
        kind: PrincipalKind::Agent,
        approve_on_redeem: true,
    });
    let (link, url) = create(&world, input).await;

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
    let answer = device.enrollment_link_answer(link, &network).await.unwrap();
    assert!(answer.is_none(), "its creator has not decided");
    alice.drive_pending_joins(&world.client).await.unwrap();
    let waiting = alice.enrollment_link_redeemer(link).await.unwrap().unwrap();
    assert_eq!(
        (&waiting.code, waiting.device),
        (&seen.code, device.device())
    );
    assert!(alice.approved_enrollments().await.unwrap().is_empty());

    confirm(
        &world,
        waiting.proposal.unwrap(),
        &seen.code,
        CeremonyDecision::Confirm,
    )
    .await;
    let approved = alice.approved_enrollments().await.unwrap();
    let [approved] = <[_; 1]>::try_from(approved).ok().expect("one redeemer");
    let approval = alice
        .redeem_enrollment_ticket(approved.claim, world.pki.authority.clone())
        .await
        .unwrap();
    // A lost answer to the creator's own request is asked for again.
    world
        .client
        .answer_enrollment(link, approval, &world.pki.authority)
        .await
        .unwrap();

    // The device was closed meanwhile, and finds its way back by the link alone.
    drop(device);
    let (store, config) = new(362);
    let device = Endpoint::open(store, config).await.unwrap();
    let approval = device.enrollment_link_answer(link, &network).await.unwrap();
    let identity = device.install_link(approval.unwrap()).await.unwrap();
    let credential = identity.credential.statement;
    assert_eq!(credential.principal_id, principal);
    assert_eq!(credential.kind, PrincipalKind::Agent);
    let members = alice.space_info(space).await.unwrap().members;
    assert_eq!(members, BTreeSet::from([world.alice.principal]));

    // The ticket is used up for everybody else.
    let other = Member::enroll(&world.pki, 363, PrincipalKind::Agent).await;
    let late = other
        .endpoint
        .open_enrollment_link(&url, None, &network)
        .await;
    assert_eq!(refused(late.map(drop)), Outcome::NotFound);
    shutdown(world).await;
}

/// A guest whose client was changed to forget what it is gets no further: the broker takes
/// nothing of it outside the named threads, and what the broker cannot see, the members void. A
/// false statement about the space's state would halt the space if a member made it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_modified_guest_neither_speaks_elsewhere_nor_halts_the_space() {
    #[derive(serde::Serialize)]
    struct Anchor {
        epoch: u64,
        digest: [u8; 32],
    }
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

    let lie = Anchor {
        epoch: info.epoch,
        digest: [9; 32],
    };
    let lie = Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.state-anchor/1".into(),
        body: rtk_codec::to_vec(&lie).unwrap(),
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
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_sees_no_member_but_the_creator_before_it_joins() {
    let world = world().await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 383).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;

    let boxed = world.fetch(&url, true).await.unwrap();
    let fragment = rtk_links::urls::OpenUrl::parse(&url).unwrap().fragment;
    let certificate = alice.identity().await.unwrap().certificate.statement;
    let opened = rtk_links::ticket::open_box(&boxed, &fragment, None, &certificate, link).unwrap();
    let names = |bytes: &[u8], id: &[u8; 16]| bytes.windows(16).any(|window| window == id);
    assert!(names(&opened.content, world.alice.principal.as_bytes()));
    for hidden in [bob.principal.as_bytes(), bob.device.as_bytes()] {
        assert!(!names(&opened.content, hidden));
    }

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
    assert!(names(&invitation, world.alice.principal.as_bytes()));
    for hidden in [bob.principal.as_bytes(), bob.device.as_bytes()] {
        assert!(!names(&invitation, hidden));
    }
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}
