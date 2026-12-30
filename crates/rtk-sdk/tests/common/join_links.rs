//! The parties of a join by link (PRD §13.8): the space's creator, a member, and strangers with
//! sessions of their own.
#![allow(dead_code)]

use std::collections::BTreeSet;

use crate::common::{self, Member, WAIT, eventually};
use crate::world::*;
use rtk_crypto::KeyStore;
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{CeremonyDecision, Payload, PrincipalKind, Signed};
use rtk_sdk::links::{JoinSpec, LinkCreate, LinkCredential};
use rtk_sdk::{BrokerClient, Compose, Endpoint, JoinStatus, LinkRedemption, SdkError};
use rtk_types::{
    DurationMs, HasOutcome, LinkId, LinkLevel, Outcome, ProposalId, SpaceId, ThreadId,
};

pub fn request<P>(
    world: &World<P>,
    space: SpaceId,
    threads: &[ThreadId],
    approve: bool,
) -> LinkCreate {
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

pub async fn create(world: &World, input: LinkCreate) -> (LinkId, String) {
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

/// A team space of Alice's with a second thread, and Bob in it. It has to stay host-confidential,
/// so its join links need approval (§13.5).
pub async fn room(world: &World) -> (SpaceId, ThreadId, Member, BrokerClient) {
    room_of(world, SpaceTemplate::Team).await
}

/// The same in a community, which may have join links without approval.
pub async fn open_room(world: &World) -> (SpaceId, ThreadId, Member, BrokerClient) {
    room_of(world, SpaceTemplate::Community).await
}

async fn room_of(
    world: &World,
    template: SpaceTemplate,
) -> (SpaceId, ThreadId, Member, BrokerClient) {
    let space = bare_space_of(world, template).await;
    let (bob, client) = second_member(world, space, 312).await;
    // A newcomer is not told of the threads there were, so this one comes after Bob.
    let alice = &world.alice.endpoint;
    let thread = alice.create_thread(space, "guests".into()).await.unwrap();
    world.client.flush();
    eventually(&bob.endpoint, || async {
        let threads = bob.endpoint.threads(space).await.unwrap();
        threads.iter().any(|(known, _)| *known == thread)
    })
    .await;
    (space, thread, bob, client)
}

/// Somebody the space never met, with its own session.
pub async fn stranger(world: &World, seed: u64) -> (Member, BrokerClient) {
    let member = Member::enroll(&world.pki, seed, PrincipalKind::Human).await;
    let client = session(world, &member).await;
    (member, client)
}

pub async fn redeem(world: &World, who: &Member, url: &str) -> Result<LinkRedemption, SdkError> {
    let ticket = who
        .endpoint
        .open_join_ticket(url, None, &world.holder())
        .await?;
    Ok(who.endpoint.redeem_join_ticket(ticket).await?.1)
}

/// What the join driver of each endpoint does, until `done`.
pub async fn drive<F: Future<Output = bool>>(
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

pub async fn status(who: &Endpoint, redemption: &LinkRedemption) -> JoinStatus {
    let progress = who.join_progress(redemption.request).await.unwrap();
    progress.expect("a stored exchange").status
}

/// The creator's human compares codes on another device and decides.
pub async fn decide(
    world: &World,
    link: LinkId,
    seen: &LinkRedemption,
    decision: CeremonyDecision,
) {
    let endpoint = &world.alice.endpoint;
    let waiting = endpoint.link_redeemers(link).await.unwrap();
    let waiting = waiting
        .iter()
        .find(|waiting| waiting.request == seen.request)
        .expect("the redeemer waits");
    assert_eq!(waiting.code, seen.code, "both sides show one code");
    let proposal = waiting.proposal.expect("a decision to take");
    confirm(world, proposal, &seen.code, decision).await;
}

/// The creator's human answers `proposal`, which has to show `code`, on another device.
pub async fn confirm(world: &World, proposal: ProposalId, code: &str, decision: CeremonyDecision) {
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
pub async fn admit(world: &World, link: LinkId, url: &str, who: &Member, client: &BrokerClient) {
    let redemption = redeem(world, who, url).await.unwrap();
    let alice = &world.alice.endpoint;
    let parties = [(&who.endpoint, client), (alice, &world.client)];
    // An earlier redemption of the same device may still be there.
    let waits = async || {
        let waiting = alice.link_redeemers(link).await.unwrap();
        waiting
            .iter()
            .any(|seen| seen.request == redemption.request)
    };
    drive(&parties, "the redemption reaches its creator", || async {
        waits().await || status(&who.endpoint, &redemption).await == JoinStatus::Admitted
    })
    .await;
    if waits().await {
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

pub fn text(space: SpaceId, thread: ThreadId, text: &str) -> Compose {
    let body = rtk_proto::TextPayload {
        text: text.into(),
        supersedes: None,
    };
    Compose::new(space, thread, Payload::Text(body))
}

pub async fn hears(at: &Member, from: &Member, client: &BrokerClient, compose: Compose) {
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

pub fn rights(names: &[&str]) -> BTreeSet<Right> {
    let right = |name: &&str| Right::new(*name).unwrap();
    names.iter().map(right).collect()
}

pub fn refused<T>(result: Result<T, SdkError>) -> Outcome {
    result.err().expect("refused").outcome()
}

/// Whether `device` hears nothing of the ticket of `link`, however often it asks: a link that ended,
/// a no and a slow server are one answer to it (§13.4). Whoever holds the ticket hears that it does.
pub async fn ticket_gone(device: &Endpoint, link: LinkId, network: &rtk_net::Network) -> bool {
    for _ in 0..4 {
        let answer = device.enrollment_link_answer(link, network).await;
        if answer.map(drop).err().map(|e| e.outcome()) != Some(Outcome::TargetUnavailable) {
            return false;
        }
    }
    true
}

/// The space's owner gives `who` the rights `names` on top of its own, at the broker too.
pub async fn empower<P>(world: &World<P>, space: SpaceId, who: &Member, names: &[&str]) {
    let alice = &world.alice.endpoint;
    let given = alice
        .extend_authority(&world.client, space, who.principal, rights(names))
        .await
        .unwrap();
    applied(world, space, who, given).await;
}

/// The space's owner states `who`'s rights anew: exactly `names`.
pub async fn restate(world: &World, space: SpaceId, who: &Member, names: &[&str]) {
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(rights(names)),
        ..Default::default()
    };
    let alice = &world.alice.endpoint;
    let stated = alice.publish_authority(space, who.principal, rules).await;
    applied(world, space, who, stated.unwrap()).await;
}

async fn applied<P>(world: &World<P>, space: SpaceId, who: &Member, sent: rtk_sdk::OutboxId) {
    let seq = world.client.wait_accepted(sent, WAIT).await.unwrap();
    for at in [&who.endpoint, &world.alice.endpoint] {
        eventually(at, || async {
            at.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    }
}

/// Redeem the link at `url` as `count` devices that somebody who found it made up, one after another.
/// The link admits one at a time, so the next one gets its place only once the last was let go.
pub async fn made_up_redeemers(world: &World, link: LinkId, url: &str, count: u8) {
    let alice = &world.alice.endpoint;
    let boxed = world.fetch(url, true).await.unwrap();
    let open = rtk_links::urls::OpenUrl::parse(url).unwrap();
    let certificate = alice.identity().await.unwrap().certificate.statement;
    let opened =
        rtk_links::ticket::open_box(&boxed, &open.fragment, None, &certificate, link).unwrap();
    for n in 1..=count {
        let key = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(n.into()),
            rtk_crypto::KeyClass::Device,
        );
        let redemption = rtk_links::ticket::Redemption::sign(
            link,
            world.alice.principal,
            rtk_types::DeviceId::from_bytes([n; 16]),
            Some(rtk_proto::KeyPackageRef([n; 32])),
            alice.now(),
            &key,
            &mut rtk_crypto::SeededRng::from_u64(900 + u64::from(n)),
        )
        .unwrap();
        let exchange = redemption.statement.exchange().unwrap();
        let submission = rtk_links::tickets::TicketSubmission::new(
            &opened.credential,
            redemption,
            b"nobody".to_vec(),
            &mut rtk_crypto::SeededRng::from_u64(99),
        )
        .unwrap();
        let body = submission.encode().unwrap();
        let public = url.split('#').next().unwrap();
        rtk_links::client::redeem_ticket(&world.holder(), public, body)
            .await
            .unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert!(alice.join_progress(exchange).await.unwrap().is_none());
        assert!(alice.link_redeemers(link).await.unwrap().is_empty());
    }
}
