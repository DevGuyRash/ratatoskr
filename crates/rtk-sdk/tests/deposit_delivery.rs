//! A deposit between its link's redemption and the space (PRD §13.5, §4.3): it arrives however long
//! that takes, including when the endpoint has to rejoin. A failpoint of the
//! broker, which is this process's, keeps the message from being sequenced, so these tests have a
//! program of their own and run one after the other.

mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT};
use rtk_env::failpoints::{self, Action};
use rtk_proto::PrincipalKind;
use rtk_sdk::{
    BrokerClient,
    links::{DropSpec, LinkCreate, LinkCredential, SecretDeposit},
};
use rtk_types::{DurationMs, LinkId, LinkLevel, ProposalId, SpaceId, Timestamp};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::oneshot;
use world::*;

const REFUSE_SENDS: &str = "broker.before_send_commit";
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The system clock, plus the time a test lets pass.
#[derive(Clone, Default)]
struct Passing(Arc<AtomicU64>);

impl rtk_env::Clock for Passing {
    fn now(&self) -> Timestamp {
        rtk_env::SystemClock
            .now()
            .saturating_add(DurationMs::from_millis(self.0.load(Ordering::SeqCst)))
    }
}

async fn passing_world() -> (World, Passing) {
    let clock = Passing::default();
    let mut pki = broker_pki();
    pki.clock = Arc::new(clock.clone());
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    (connect_world(pki, alice).await, clock)
}

/// A secret box of `creator`, which `count` deposits wait on, as its custodian is given them.
async fn waiting_secrets(
    world: &World,
    (creator, client): (&Member, &BrokerClient),
    space: SpaceId,
    count: usize,
) -> (LinkId, Vec<SecretDeposit>) {
    let custodian = rtk_crypto::classic_age_identity().to_public();
    let input = LinkCreate {
        space,
        level: LinkLevel::L1,
        verb: rtk_links::LinkVerb::Post,
        mode: rtk_links::RetrievalMode::Repeatable,
        messages: Vec::new(),
        expiry: world.pki.now().saturating_add(DurationMs::from_hours(2)),
        rights: Default::default(),
        paste: false,
        drop: Some(DropSpec {
            offer: None,
            uses: 5,
            secret_receiver: Some(rtk_links::machine::DropReceiver {
                principal: creator.principal,
                age_recipient: custodian.to_string(),
                secret: true,
            }),
        }),
        shortener: None,
        join: None,
        enroll: None,
    };
    // The space's authority reaches this device with the broker's first deliveries.
    let prepared = std::sync::Mutex::new(None);
    common::eventually(&creator.endpoint, || async {
        let made = creator
            .endpoint
            .prepare_link(input.clone(), world.origin(), None)
            .await;
        *prepared.lock().unwrap() = made.ok();
        prepared.lock().unwrap().is_some()
    })
    .await;
    let prepared = prepared.into_inner().unwrap().unwrap();
    let created = client.create_link(prepared.link).await.unwrap();
    let url = LinkCredential::parse(created.credential.as_ref().unwrap())
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();
    let (alice, network) = (&world.alice.endpoint, world.holder());
    alice.open_drop_box(&url, None, &network).await.unwrap();
    let posts = futures::future::join_all((0..count).map(|n| {
        let sealed = age::encrypt(&custodian, format!("secret {n}").as_bytes()).unwrap();
        alice.post_deposit(prepared.link, sealed, &network)
    }));
    let queued = async {
        loop {
            let found = client.secret_deposits().await.unwrap();
            if found.len() == count {
                break found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    // Their posters leave once they wait.
    tokio::select! {
        answers = posts => panic!("nobody took them: {answers:?}"),
        found = queued => (prepared.link, found),
    }
}

/// Have the link redeemed for `deposit` while the broker refuses its message.
async fn redeemed_and_refused(world: &World, client: &BrokerClient, deposit: SecretDeposit) {
    let (space, link) = (deposit.task.declaration.space, deposit.task.deposit.link);
    failpoints::set(REFUSE_SENDS, Action::Error);
    let proposal = ProposalId::from_bytes([1; 16]);
    client
        .take_secret_deposit(deposit, "token".into(), proposal)
        .await
        .unwrap();
    // The outbox gave the message up, which this pass finds.
    client.advance_deposits().await.unwrap();
    failpoints::remove(REFUSE_SENDS);
    let info = client.link_get(space, link, world.origin()).await.unwrap();
    assert_eq!(info.redemptions, 1);
    assert_eq!(notices(world, space).await, 0);
}

async fn notices(world: &World, space: SpaceId) -> usize {
    let history = world.alice.endpoint.history(space).await.unwrap();
    history
        .iter()
        .filter(|entry| entry.kind == rtk_types::Kind::External)
        .count()
}

/// The poster was told that its deposit is the receiver's. A message that was refused, and a link
/// that has ended since, change nothing about that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redeemed_deposit_arrives_after_its_link_ended() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, clock) = passing_world().await;
    let space = bare_space(&world).await;
    let creator = (&world.alice, &world.client);
    let (link, mut found) = waiting_secrets(&world, creator, space, 1).await;
    redeemed_and_refused(&world, &world.client, found.remove(0)).await;
    world.client.revoke_link(space, link).await.unwrap();
    // It rests before it is sent again.
    world.client.advance_deposits().await.unwrap();
    assert_eq!(notices(&world, space).await, 0);
    assert_eq!(world.client.unannounced_deposits().await.unwrap().len(), 1);

    let passed = DurationMs::from_mins(2).as_millis();
    clock.0.fetch_add(passed, Ordering::SeqCst);
    common::eventually(&world.alice.endpoint, || async {
        world.client.advance_deposits().await.unwrap();
        notices(&world, space).await == 1
    })
    .await;
    assert!(world.client.abandoned_deposits().await.unwrap().is_empty());
    shutdown(world).await;
}

/// The broker redeemed both deposits. One notice was refused and the reply
/// to the other redemption never reached the receiving endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redeemed_deposits_survive_removal_and_a_lost_reply() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, clock) = passing_world().await;
    let space = bare_space(&world).await;
    let (bob, client) = second_member(&world, space, 319).await;
    let_create_links(&world, space, &bob).await;
    let (link, mut found) = waiting_secrets(&world, (&bob, &client), space, 2).await;
    redeemed_and_refused(&world, &client, found.remove(0)).await;
    const LOST: &str = "endpoint.deposit.redeemed";
    failpoints::set(LOST, Action::Error);
    client
        .take_secret_deposit(
            found.remove(0),
            "second".into(),
            ProposalId::from_bytes([2; 16]),
        )
        .await
        .unwrap();
    failpoints::remove(LOST);
    assert_eq!(
        client
            .link_get(space, link, world.origin())
            .await
            .unwrap()
            .redemptions,
        2
    );
    assert_eq!(notices(&world, space).await, 0);
    let alice = &world.alice.endpoint;
    let removal = alice.remove_device(space, bob.device).await.unwrap();
    world.client.wait_accepted(removal, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        let state = bob.endpoint.space_info(space).await.unwrap().state;
        state == rtk_sdk::SpaceState::Removed
    })
    .await;
    common::join(&world.pki, &world.alice, &world.client, &bob, space).await;

    assert!(client.abandoned_deposits().await.unwrap().is_empty());
    assert_eq!(client.unannounced_deposits().await.unwrap().len(), 2);
    clock
        .0
        .fetch_add(DurationMs::from_mins(2).as_millis(), Ordering::SeqCst);
    common::eventually(alice, || async {
        client.advance_deposits().await.unwrap();
        notices(&world, space).await == 2 && client.unannounced_deposits().await.unwrap().is_empty()
    })
    .await;
    assert!(client.abandoned_deposits().await.unwrap().is_empty());
    client.stop().await.ok();
    shutdown(world).await;
}

/// A notice was sequenced but the sender received no success reply. Catch-up and
/// the broker's deposit report must converge on that one message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_notice_acknowledgment_does_not_repeat_the_deposit() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, clock) = passing_world().await;
    let space = bare_space(&world).await;
    let (bob, client) = second_member(&world, space, 321).await;
    let_create_links(&world, space, &bob).await;
    let (_, mut found) = waiting_secrets(&world, (&bob, &client), space, 1).await;
    const LOST: &str = "broker.after_send_commit";
    failpoints::set(LOST, Action::Error);
    client
        .take_secret_deposit(
            found.remove(0),
            "token".into(),
            ProposalId::from_bytes([3; 16]),
        )
        .await
        .unwrap();
    failpoints::remove(LOST);
    let alice = &world.alice.endpoint;
    common::eventually(alice, || async { notices(&world, space).await == 1 }).await;
    let removal = alice.remove_device(space, bob.device).await.unwrap();
    world.client.wait_accepted(removal, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Removed
    })
    .await;
    common::join(&world.pki, &world.alice, &world.client, &bob, space).await;
    clock
        .0
        .fetch_add(DurationMs::from_mins(2).as_millis(), Ordering::SeqCst);
    common::eventually(alice, || async {
        client.advance_deposits().await.unwrap();
        client.unannounced_deposits().await.unwrap().is_empty()
    })
    .await;
    assert!(client.abandoned_deposits().await.unwrap().is_empty());
    assert_eq!(notices(&world, space).await, 1);
    client.stop().await.ok();
    shutdown(world).await;
}

/// Holds what a space sequences next between its commit and its delivery, until released.
fn hold_fanout() -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, held) = oneshot::channel();
    let (release, released) = oneshot::channel();
    failpoints::pause_once("broker.before_fanout", async move {
        let _ = entered.send(());
        let _ = released.await;
    });
    (held, release)
}

/// The broker refuses the acceptance of a receiver it removed, so nothing was redeemed, however late
/// the receiver learns why: what its custodian holds is nobody's and has to go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_accepted_after_an_unnoticed_removal_is_given_up() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, _clock) = passing_world().await;
    let space = bare_space(&world).await;
    let (bob, client) = second_member(&world, space, 322).await;
    let_create_links(&world, space, &bob).await;
    let (link, mut found) = waiting_secrets(&world, (&bob, &client), space, 1).await;
    // The broker sequences the removal and tells no member of it yet. What Alice had queued
    // before it goes first.
    let alice = &world.alice.endpoint;
    let (mut held, mut release) = hold_fanout();
    alice.remove_device(space, bob.device).await.unwrap();
    world.client.flush();
    loop {
        tokio::time::timeout(WAIT, held).await.unwrap().unwrap();
        if client.link_get(space, link, world.origin()).await.is_err() {
            break;
        }
        let next = hold_fanout();
        release.send(()).unwrap();
        (held, release) = next;
    }
    client
        .take_secret_deposit(
            found.remove(0),
            "token".into(),
            ProposalId::from_bytes([4; 16]),
        )
        .await
        .unwrap();
    let state = bob.endpoint.space_info(space).await.unwrap().state;
    assert_ne!(state, rtk_sdk::SpaceState::Removed);
    assert_eq!(client.unannounced_deposits().await.unwrap().len(), 1);
    release.send(()).unwrap();
    common::eventually(&bob.endpoint, || async {
        let state = bob.endpoint.space_info(space).await.unwrap().state;
        state == rtk_sdk::SpaceState::Removed
    })
    .await;
    client.advance_deposits().await.unwrap();
    assert_eq!(client.abandoned_deposits().await.unwrap().len(), 1);
    assert!(client.unannounced_deposits().await.unwrap().is_empty());
    let info = world.client.link_get(space, link, world.origin()).await;
    assert_eq!(info.unwrap().redemptions, 0);
    client.stop().await.ok();
    shutdown(world).await;
}

/// While removed, the receiver cannot send the notice or discard the redeemed deposit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redeemed_secret_waits_while_the_receiver_is_removed() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, clock) = passing_world().await;
    let space = bare_space(&world).await;
    let (bob, client) = second_member(&world, space, 320).await;
    let_create_links(&world, space, &bob).await;
    let (_, mut found) = waiting_secrets(&world, (&bob, &client), space, 1).await;
    redeemed_and_refused(&world, &client, found.remove(0)).await;
    let alice = &world.alice.endpoint;
    let removal = alice.remove_device(space, bob.device).await.unwrap();
    world.client.wait_accepted(removal, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        let state = bob.endpoint.space_info(space).await.unwrap().state;
        state == rtk_sdk::SpaceState::Removed
    })
    .await;
    clock
        .0
        .fetch_add(DurationMs::from_mins(2).as_millis(), Ordering::SeqCst);
    client.advance_deposits().await.unwrap();
    assert!(client.abandoned_deposits().await.unwrap().is_empty());
    assert_eq!(client.unannounced_deposits().await.unwrap().len(), 1);
    assert_eq!(notices(&world, space).await, 0);
    client.stop().await.ok();
    shutdown(world).await;
}

/// A closed space takes no notice any more and nothing opens it again, so nobody could be told of
/// the secret that the custodian holds, or of the one it is importing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_gives_its_deposits_up() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, _clock) = passing_world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let creator = (&world.alice, &world.client);
    let (_, mut found) = waiting_secrets(&world, creator, space, 2).await;
    redeemed_and_refused(&world, &world.client, found.remove(0)).await;
    let closed = alice.close_space(space).await.unwrap();
    world.client.wait_accepted(closed, WAIT).await.unwrap();
    common::eventually(alice, || async {
        alice.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Closed
    })
    .await;
    world.client.advance_deposits().await.unwrap();
    assert_eq!(world.client.abandoned_deposits().await.unwrap().len(), 2);
    assert!(
        world
            .client
            .unannounced_deposits()
            .await
            .unwrap()
            .is_empty()
    );
    shutdown(world).await;
}

/// A contradicted space may still go on, so what waits for it waits, and no longer than the link
/// it was deposited through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contradicted_space_keeps_a_deposit_until_its_link_ends() {
    use rtk_broker::wire::LogRecord;
    use rtk_store::PrimaryStore;
    let _turn = ONE_AT_A_TIME.lock().await;
    let (world, clock) = passing_world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let creator = (&world.alice, &world.client);
    let (_, mut found) = waiting_secrets(&world, creator, space, 1).await;
    redeemed_and_refused(&world, &world.client, found.remove(0)).await;
    // The sequencer signs another item for a position that Alice has applied.
    let log = world
        .primary
        .read_space_from(space, rtk_types::Seq(1), 1000)
        .await
        .unwrap();
    let (item, record) = log
        .iter()
        .rev()
        .find_map(|item| match LogRecord::decode(&item.ciphertext).unwrap() {
            LogRecord::Message(record) => Some((item, record)),
            _ => None,
        })
        .unwrap();
    common::eventually(alice, || async {
        alice.space_info(space).await.unwrap().cursor >= item.seq
    })
    .await;
    let annotation = rtk_proto::DeliveryAnnotation {
        wake_window: None,
        readmitted: None,
        proven_parent: None,
        request_hop_limit: None,
        claim_exhausted: false,
        space,
        seq: item.seq,
        generation: item.generation,
        delivered_at: record.accepted_at,
        wake_granted: rtk_types::WakeLevel::None,
        header_digest: rtk_types::HeaderDigest::from_bytes([0x5A; 32]),
        epoch: record.epoch,
        franking_tag: rtk_crypto::FrankingTag([0; 32]),
    };
    let other = rtk_proto::Deliver {
        annotation: rtk_proto::Signed::sign(annotation, &world.pki.broker).unwrap(),
        header: record.header,
        mls: record.mls,
    };
    alice.process_delivery(other).await.unwrap();
    let state = alice.space_info(space).await.unwrap().state;
    assert_eq!(state, rtk_sdk::SpaceState::Contradicted);

    let pass = |time: DurationMs| clock.0.fetch_add(time.as_millis(), Ordering::SeqCst);
    pass(DurationMs::from_mins(5));
    world.client.advance_deposits().await.unwrap();
    assert!(world.client.abandoned_deposits().await.unwrap().is_empty());
    assert_eq!(world.client.unannounced_deposits().await.unwrap().len(), 1);
    pass(DurationMs::from_hours(2));
    world.client.advance_deposits().await.unwrap();
    assert_eq!(world.client.abandoned_deposits().await.unwrap().len(), 1);
    shutdown(world).await;
}
