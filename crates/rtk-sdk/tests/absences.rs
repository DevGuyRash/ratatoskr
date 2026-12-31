//! A member that was away while somebody was added follows the space when it comes back (PRD §4.3,
//! §5): what it reads then is judged at the time the broker sequenced it. It never met the
//! newcomer, and nobody refreshes anything for it.

mod common;

use std::sync::Arc;

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, PrincipalFacts, SpaceKind, SpaceState};
use rtk_types::{DurationMs, Timestamp};

/// What Bob learns elsewhere, from another space or a principal's journal, before he reads the Add.
enum Learned {
    Nothing,
    /// The log listed the newcomer again later, and that is stale by now as well.
    LaterLookup,
    /// The newcomer's device was removed after the Add.
    Removal,
    /// The committer replaced its device key after the Add.
    Rotation,
    /// The committer's device was removed after the Add.
    CommitterRemoval,
    RotationBesideRemoval,
}

/// Whose first certificate was dated 40 days late, by a clock that ran ahead.
#[derive(PartialEq)]
enum Ahead {
    Nobody,
    Newcomer,
    Committer,
}

fn removal(member: &Member, at: Timestamp) -> PrincipalFacts {
    let key = device_key(member);
    let mut facts = member.facts.clone();
    facts.removals.push(rtk_sdk::DeviceRemoval {
        after_certificates: facts.chain.len(),
        removal: Signed::sign(
            rtk_identity::DeviceSetRemoval {
                ground: None,
                principal: member.principal,
                device: member.device,
                removed_at: at,
            },
            &key,
        )
        .unwrap(),
        signer: key.verifying_key(),
        signed_after: None,
    });
    facts
}

fn device_key(member: &Member) -> rtk_crypto::SigningKey {
    rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap()
}

fn learned(pki: &Pki, what: &Learned, alice: &Member, carol: &Member) -> Option<PrincipalFacts> {
    match what {
        Learned::Nothing => None,
        Learned::LaterLookup => {
            let mut facts = carol.facts.clone();
            facts
                .kt
                .push(pki.kt(facts.chain[0].certificate.statement.clone()));
            Some(facts)
        }
        Learned::Removal => Some(removal(carol, pki.now())),
        Learned::CommitterRemoval => Some(removal(alice, pki.now())),
        Learned::RotationBesideRemoval => {
            // A phone removed the committer after the Add, then linked a tablet.
            // It dated its own rotation before the Add. Learning that rotation
            // after the tablet tells Bob nothing about the time of the removal.
            use rtk_crypto::{KeyClass, SeededRng, SigningKey};
            use rtk_proto::{Admitter, DeviceCertificate};
            let mut rng = SeededRng::from_u64(alice.seed + 100);
            let phone = SigningKey::generate(&mut rng, KeyClass::Device);
            let tablet = SigningKey::generate(&mut rng, KeyClass::Device);
            let next = SigningKey::generate(&mut rng, KeyClass::Device);
            let mut facts = alice.facts.clone();
            let first = facts.chain[0].certificate.statement.clone();
            let begin = first.issued_at;
            let linked = |n, by, signer: &SigningKey, key: &SigningKey, issued_at| {
                let certificate = Signed::sign(
                    DeviceCertificate {
                        device: rtk_types::DeviceId::from_bytes([n; 16]),
                        device_key: key.verifying_key(),
                        admitted_by: Admitter::Device(by),
                        issued_at,
                        ..first.clone()
                    },
                    signer,
                )
                .unwrap();
                rtk_sdk::ChainEntry {
                    proof: rtk_identity::DeviceProof::direct(&certificate, key).unwrap(),
                    certificate,
                    signer: signer.verifying_key(),
                }
            };
            let second = linked(152, alice.device, &device_key(alice), &phone, begin);
            let id = second.certificate.statement.device;
            facts.chain.push(second);
            facts.removals.push(rtk_sdk::DeviceRemoval {
                after_certificates: 2,
                signed_after: None,
                signer: phone.verifying_key(),
                removal: Signed::sign(
                    rtk_identity::DeviceSetRemoval {
                        ground: None,
                        principal: alice.principal,
                        device: alice.device,
                        removed_at: pki.now(),
                    },
                    &phone,
                )
                .unwrap(),
            });
            facts
                .chain
                .push(linked(153, id, &phone, &tablet, pki.now()));
            facts.rotations.push(rtk_sdk::KeyRotationRecord {
                after_certificates: 3,
                rotation: rtk_identity::DeviceKeyRotation::sign(
                    alice.principal,
                    id,
                    &phone,
                    &next,
                    begin.saturating_add(DurationMs::from_millis(1)),
                )
                .unwrap(),
            });
            Some(facts)
        }
        Learned::Rotation => {
            let next = rtk_crypto::SigningKey::generate(
                &mut rtk_crypto::SeededRng::from_u64(alice.seed),
                rtk_crypto::KeyClass::Device,
            );
            let mut facts = alice.facts.clone();
            facts.rotations.push(rtk_sdk::KeyRotationRecord {
                after_certificates: facts.chain.len(),
                rotation: rtk_identity::DeviceKeyRotation::sign(
                    alice.principal,
                    alice.device,
                    &device_key(alice),
                    &next,
                    pki.now(),
                )
                .unwrap(),
            });
            Some(facts)
        }
    }
}

async fn away_for(seed: u64, away: DurationMs, what: Learned) {
    away_with(seed, away, what, Ahead::Nobody).await;
}

async fn away_with(seed: u64, away: DurationMs, what: Learned, ahead: Ahead) {
    // In the past until Bob is back: OpenMLS compares a leaf's lifetime with the host's clock too.
    let start = SystemClock.now().as_millis() - away.as_millis() - 60_000;
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let certified = |ahead: bool| {
        let days = if ahead { 40 } else { 0 };
        pki.certified_ahead
            .store(days, std::sync::atomic::Ordering::Relaxed);
    };
    certified(ahead == Ahead::Committer);
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    certified(false);
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    certified(ahead == Ahead::Newcomer);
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
    // The committer sends a newcomer the space's locator key as a message, so Carol is there.
    let c = connect(&carol);
    c.connected(WAIT).await.unwrap();
    if matches!(what, Learned::RotationBesideRemoval) {
        clock.advance(DurationMs::from_millis(10));
    }
    join(&pki, &alice, &a, &carol, space).await;
    c.close().await;
    common::confirm_growth(&alice, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let said = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Text(rtk_proto::TextPayload {
                text: "while Bob was away".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    a.wait_accepted(said, WAIT).await.unwrap();
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    a.close().await;

    // The first half of the absence, and then what Bob learns before he reads the space.
    let half = DurationMs::from_millis(away.as_millis() / 2);
    clock.advance(half);
    let news = learned(&pki, &what, &alice, &carol);
    clock.advance(away.saturating_sub(half));
    if let Some(facts) = news {
        bob.endpoint.record_principal(facts).await.unwrap();
    }
    let b = connect(&bob);
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    assert!(info.devices.contains(&carol.device));
    // A device that is removed by now says nothing any more, whenever it wrote.
    if !matches!(
        what,
        Learned::CommitterRemoval | Learned::RotationBesideRemoval
    ) {
        eventually(&bob.endpoint, || async {
            !bob.endpoint.inbox().await.unwrap().is_empty()
        })
        .await;
    }
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_two_hours() {
    away_for(12_101, DurationMs::from_hours(2), Learned::Nothing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_two_days() {
    away_for(12_111, DurationMs::from_days(2), Learned::Nothing).await;
}

/// Longer than the credentials of that time lasted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_thirty_one_days() {
    away_for(12_121, DurationMs::from_days(31), Learned::Nothing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_later_lookup_of_the_newcomer() {
    away_for(12_131, DurationMs::from_hours(5), Learned::LaterLookup).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_newcomer_lost_the_device() {
    away_for(12_141, DurationMs::from_hours(5), Learned::Removal).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_committer_replaced_its_key() {
    away_for(12_151, DurationMs::from_hours(5), Learned::Rotation).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_committer_lost_the_device() {
    away_for(12_161, DurationMs::from_hours(5), Learned::CommitterRemoval).await;
}

/// The newcomer's certificate is dated after its own removal. The Add names the device, so it was a
/// device then, and the removal came after the Add.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_newcomer_whose_clock_ran_ahead_lost_the_device() {
    away_with(
        12_171,
        DurationMs::from_hours(5),
        Learned::Removal,
        Ahead::Newcomer,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_committer_whose_clock_ran_ahead_lost_the_device() {
    away_with(
        12_181,
        DurationMs::from_hours(5),
        Learned::CommitterRemoval,
        Ahead::Committer,
    )
    .await;
}

/// The newcomer is of a partner organization. The committer's card brings what that log said when it
/// was added, and Bob reads it `away` later.
async fn partners_newcomer_after(seed: u64, away: DurationMs) {
    let start = SystemClock.now().as_millis() - away.as_millis() - 60_000;
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let pki = Pki::new(clock.clone());
    let partner = pki.separate_org(9);
    let file = |org: &Pki| org.connection("127.0.0.1:9443".parse().unwrap(), vec![1; 32]);
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    let carol = Member::enroll(&partner, seed + 2, PrincipalKind::Human).await;
    for member in [&alice, &bob] {
        let list = pki.partners(vec![file(&partner)]);
        member.endpoint.trust_partners(Some(list)).await.unwrap();
    }
    let list = partner.partners(vec![file(&pki)]);
    carol.endpoint.trust_partners(Some(list)).await.unwrap();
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

    // Carol needs no connection: only the commit that adds her matters here.
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&carol, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("her manifest allows it"),
    };
    let prepared = alice
        .endpoint
        .prepare_introductions(&a, None, space, carol.principal);
    prepared.await.unwrap();
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    a.close().await;

    clock.advance(away);
    if away <= DurationMs::from_days(28) {
        // Bob is a stranger in the partner log to Carol. His introduction
        // proves the old leaf, without a live lookup during the absence.
        carol.endpoint.accept_welcome(welcome).await.unwrap();
        let info = carol.endpoint.space_info(space).await.unwrap();
        assert!(info.devices.contains(&bob.device));
    }
    let b = connect(&bob);
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    assert!(info.devices.contains(&carol.device));
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_newcomer_after_two_hours() {
    partners_newcomer_after(12_191, DurationMs::from_hours(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_newcomer_after_two_days() {
    partners_newcomer_after(12_201, DurationMs::from_days(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_newcomer_after_twenty_eight_days() {
    partners_newcomer_after(12_211, DurationMs::from_days(28)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_newcomer_after_thirty_one_days() {
    partners_newcomer_after(12_221, DurationMs::from_days(31)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phones_rotation_does_not_move_a_later_removal_before_the_add() {
    away_for(
        12_201,
        DurationMs::from_hours(5),
        Learned::RotationBesideRemoval,
    )
    .await;
}
