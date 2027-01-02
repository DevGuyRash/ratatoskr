//! People who never met join one space (PRD §4.3): the members learn who the newcomer is from its
//! admission, and the newcomer learns who the members are from its Welcome. Nobody is believed
//! for passing the facts on; they prove themselves against the pinned org root and KT log.

mod common;
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
mod enrollment {
    //! What the deployment enrolls its members with.
    use super::common::{Member, Pki};
    pub async fn enroll_custody(
        pki: &Pki,
        seed: u64,
        kind: rtk_proto::PrincipalKind,
        custody: rtk_types::KeyCustody,
    ) -> Member {
        Member::enroll_with_custody(pki, seed, kind, pki.feeds(1), custody).await
    }
}
#[path = "common/join_links.rs"]
mod parties;
#[path = "common/world.rs"]
mod world;

use common as sdk;
use common::{Member, WAIT, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, Compose, JoinStatus, SpaceKind};
use rtk_types::{RequestId, SpaceId};
use world::*;

async fn says(from: &Member, client: &BrokerClient, space: SpaceId, to: &Member, text: &str) {
    // Its human took note of who joined.
    common::confirm_growth(from, space).await;
    let info = from.endpoint.space_info(space).await.unwrap();
    let body = Payload::Text(rtk_proto::TextPayload {
        text: text.into(),
        supersedes: None,
    });
    let sent = from
        .endpoint
        .send(Compose::new(space, info.main_thread, body))
        .await
        .unwrap();
    let seq = client.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&to.endpoint, || async {
        to.endpoint
            .history(space)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == seq && entry.sender == from.principal)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_and_a_newcomer_that_never_met_authenticate_each_other() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9701, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9702, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9703, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    // Bob and Carol know nothing of each other.
    let unknown = bob.endpoint.identity_facts(carol.principal).await;
    assert!(unknown.is_err());
    assert!(carol.endpoint.identity_facts(bob.principal).await.is_err());

    let mut clients = Vec::new();
    for member in [&alice, &bob, &carol] {
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        clients.push(client);
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &clients[0], &bob, space).await;
    // Bob signed something the space's state holds: the key his own capabilities are minted
    // under. Carol checks it before she takes the state on, and only Bob's card lets her.
    bob.endpoint
        .request_capability(space, "send".into(), rtk_types::DurationMs::from_mins(5))
        .await
        .unwrap();
    eventually(&alice.endpoint, || async {
        let policy = alice.endpoint.managed_policy(space).await.unwrap();
        policy.issuers.contains_key(&bob.device)
    })
    .await;
    join(&pki, &alice, &clients[0], &carol, space).await;
    let held = carol.endpoint.managed_policy(space).await.unwrap();
    assert!(held.issuers.contains_key(&bob.device));

    says(&carol, &clients[2], space, &bob, "from the newcomer").await;
    says(&bob, &clients[1], space, &carol, "from a member").await;
    for (one, other) in [(&bob, &carol), (&carol, &bob)] {
        let learned = one.endpoint.identity_facts(other.principal).await.unwrap();
        assert_eq!(learned.chain, other.facts.chain);
        assert_eq!(learned.credential, other.facts.credential);
    }
}

/// A snapshot predating a received commit is old even if the device
/// never sent a message under the new epoch (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_received_commit_is_registered_without_a_later_send() {
    let world = world().await;
    let space = bare_space(&world).await;
    let (bob, b) = second_member(&world, space, 9_706).await;
    b.register_endpoint_state().await.unwrap();
    let before = bob.endpoint.startup_challenge().await.unwrap();
    let generation = before.local.statement.generation;
    let (carol, c) = second_member(&world, space, 9_707).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .devices
            .contains(&carol.device)
    })
    .await;
    assert!(
        bob.endpoint
            .device_state()
            .await
            .unwrap()
            .statement
            .generation
            > generation
    );
    eventually(&bob.endpoint, || async {
        let cap = rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap();
        let reply = b
            .domain_request(cap, "endpoint.startup".into(), before.clone())
            .await
            .unwrap();
        let evidence: rtk_proto::Signed<rtk_sdk::StartupEvidence> =
            rtk_codec::from_slice(&reply.body).unwrap();
        let seen = evidence.verify(&world.pki.broker.verifying_key()).unwrap();
        assert_eq!(seen.nonce, before.nonce);
        seen.generation > generation
    })
    .await;
    b.close().await;
    c.close().await;
    shutdown(world).await;
}

async fn large_space(world: &World) -> (SpaceId, Vec<Member>, Vec<BrokerClient>) {
    let space = bare_space_of(world, SpaceTemplate::Community).await;
    let mut members = Vec::new();
    for seed in 9711..9720 {
        members.push(Member::enroll(&world.pki, seed, PrincipalKind::Human).await);
    }
    let alice = &world.alice;
    let mut clients = Vec::new();
    for (index, member) in members.iter().enumerate() {
        introduce(alice, member).await;
        for other in &members[index + 1..] {
            introduce(member, other).await;
        }
        clients.push(session(world, member).await);
        join(&world.pki, alice, &world.client, member, space).await;
    }
    // Nobody is added with a card of more than 64 KiB, but what the log holds of a member grows. Now
    // each entry is as large as those of many members together.
    for member in &mut members {
        let certificate = member.endpoint.identity().await.unwrap().certificate;
        let attributes = (0..1500u32)
            .map(|n| rtk_kt::KtAttribute::IdentityAttestation {
                peer: member.principal,
                digest: rtk_crypto::sha256(&n.to_be_bytes()),
            })
            .collect();
        let proof = world
            .pki
            .kt_with_attributes(certificate.statement, attributes);
        member.facts.kt = vec![proof];
        let facts = member.facts.clone();
        alice.endpoint.record_principal(facts).await.unwrap();
    }
    let size: usize = members
        .iter()
        .map(|member| rtk_codec::to_vec(&member.facts).unwrap().len())
        .sum();
    assert!(size > 900 * 1024, "one frame does not carry {size}");
    (space, members, clients)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_cards_outlive_the_message_ceiling() {
    use rtk_types::{DurationMs, RetentionClass};
    let clock = std::sync::Arc::new(common::OffClock::default());
    let pki = broker_pki_at(clock.clone());
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let (space, members, clients) = large_space(&world).await;
    let alice = &world.alice;
    let generation = alice
        .endpoint
        .managed_policy(space)
        .await
        .unwrap()
        .generation;
    let (id, _) = alice
        .endpoint
        .change_space_policy(
            space,
            generation,
            rtk_sdk::space_management::PolicyChange {
                retention: RetentionClass::new(
                    DurationMs::from_hours(1),
                    Some(DurationMs::from_days(1)),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    alice
        .endpoint
        .publish_managed_policy(&world.client, space)
        .await
        .unwrap();
    let carol = Member::enroll(&world.pki, 9771, PrincipalKind::Human).await;
    introduce(alice, &carol).await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        _ => common::accept_from_airlock(&carol, space).await,
    };
    alice
        .endpoint
        .prepare_introductions(&world.client, None, space, carol.principal)
        .await
        .unwrap();
    let pending = alice.endpoint.admit(offer).await.unwrap();
    world
        .client
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    assert!(welcome.stored.is_some());
    let files = world
        ._dir
        .path()
        .join("state/blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()));
    let count = || std::fs::read_dir(&files).unwrap().count();
    alice
        .endpoint
        .drive_pending_joins(&world.client)
        .await
        .unwrap();
    assert_eq!(count(), 1);
    world.client.stop().await.unwrap();
    world.alice.reopen(&world.pki).await;
    clock.advance(DurationMs::from_hours(2));
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    world
        .alice
        .endpoint
        .drive_pending_joins(&world.client)
        .await
        .unwrap();
    assert_eq!(count(), 1);
    clock.advance(DurationMs::from_hours(24));
    let client = session(&world, &carol).await;
    carol
        .endpoint
        .meet_members(&welcome, &client, None)
        .await
        .unwrap();
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    for member in &members {
        assert!(
            carol
                .endpoint
                .identity_facts(member.principal)
                .await
                .is_ok()
        );
    }
    for client in clients.into_iter().chain([client]) {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Somebody who never met anybody asks to join a space whose members' cards do not fit the Welcome.
/// The approver learns who asks from the request. The newcomer learns who everybody is once it
/// joined, from what the approver left at the broker, and without the approver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_asks_to_join_a_space_too_large_for_one_welcome() {
    let world = world().await;
    let (space, members, clients) = large_space(&world).await;
    let alice = &world.alice;
    eventually(&alice.endpoint, || async {
        let upkeep = alice.endpoint.maintain_admission_keys(&world.client).await;
        upkeep.is_ok() && alice.endpoint.admission_public_key(space).await.is_ok()
    })
    .await;
    let key = alice.endpoint.admission_public_key(space).await.unwrap();

    let carol = Member::enroll(&world.pki, 9730, PrincipalKind::Human).await;
    let client = session(&world, &carol).await;
    let request = RequestId::from_bytes([9; 16]);
    let submission = carol
        .endpoint
        .prepare_join_request_with_key(space, request, key, "may I?".into())
        .await
        .unwrap();
    carol
        .endpoint
        .queue_join_submission(submission)
        .await
        .unwrap();
    let mut approved = false;
    let mut alice_is_gone = false;
    let deadline = tokio::time::Instant::now() + WAIT * 3;
    loop {
        let progress = carol.endpoint.join_progress(request).await.unwrap();
        let status = progress.unwrap().status;
        if status == JoinStatus::Admitted {
            break;
        }
        assert_eq!(status, JoinStatus::Pending, "asked {approved}");
        assert!(tokio::time::Instant::now() < deadline, "not admitted");
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        if alice_is_gone {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            continue;
        }
        alice
            .endpoint
            .drive_pending_joins(&world.client)
            .await
            .unwrap();
        let progress = alice.endpoint.join_progress(request).await.unwrap();
        if progress.is_some_and(|progress| progress.status == JoinStatus::Admitted) {
            // She handed the Welcome over, and nothing asks her for more from here on.
            alice_is_gone = true;
            continue;
        }
        if !approved
            && !alice
                .endpoint
                .join_requests(space)
                .await
                .unwrap()
                .is_empty()
        {
            // Whoever has not joined learns who invites, and nobody else (§13.9).
            let shown = alice.endpoint.approve_join_request(request).await.unwrap();
            let rtk_sdk::JoinHandoff::Invitation(_, introduced) = shown else {
                panic!("an invitation");
            };
            assert_eq!(introduced.len(), 1);
            alice
                .endpoint
                .queue_join_decision(request, true)
                .await
                .unwrap();
            approved = true;
        }
        // Whoever shares no space with the inviter accepts in a ceremony.
        let held = carol.endpoint.airlock().await.unwrap();
        if held.iter().any(|item| item.space == space) {
            common::accept_from_airlock(&carol, space).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for member in &members {
        let known = carol.endpoint.identity_facts(member.principal).await;
        assert_eq!(known.unwrap().chain, member.facts.chain);
    }
    says(&carol, &client, space, alice, "hello").await;
    says(alice, &world.client, space, &carol, "hello, Carol").await;
    for client in clients.into_iter().chain([client]) {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The chain of somebody's devices starts with a certificate that vouches for itself. Without
/// the transparency log showing those devices, a stranger's card says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_card_counts_only_with_its_devices_in_the_log() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9741, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9742, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9743, PrincipalKind::Human).await;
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
    // What Alice holds of Bob was recorded with its evidence. The Welcome's card is stripped of it.
    introduce(&alice, &carol).await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        _ => common::accept_from_airlock(&carol, space).await,
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let genuine = alice.endpoint.welcome(pending).await.unwrap();
    let mut stripped: serde_json::Value = serde_json::to_value(&genuine).unwrap();
    let cards = stripped["introductions"].as_array_mut().unwrap();
    assert_eq!(cards.len(), 2);
    for card in cards {
        card["facts"]["kt"] = serde_json::json!([]);
    }
    let stripped = serde_json::from_value(stripped).unwrap();
    let refused = carol.endpoint.accept_welcome(stripped).await.unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused),
        rtk_types::Outcome::PolicyInputStale
    );
    assert!(carol.endpoint.identity_facts(bob.principal).await.is_err());

    // Whoever holds one of Bob's devices can certify another. For somebody who never met Bob as for
    // Carol, who then knows him, the log has the last word.
    let sibling = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(99),
        rtk_crypto::KeyClass::Device,
    );
    let certified = rtk_proto::Signed::sign(
        rtk_proto::DeviceCertificate {
            device: rtk_types::DeviceId::from_bytes([99; 16]),
            device_key: sibling.verifying_key(),
            admitted_by: rtk_proto::Admitter::Device(bob.device),
            ..bob.facts.chain[0].certificate.statement.clone()
        },
        &rtk_crypto::KeyStore::signing_key(&*bob.keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let mut forged: serde_json::Value = serde_json::to_value(&genuine).unwrap();
    for card in forged["introductions"].as_array_mut().unwrap() {
        let chain = card["facts"]["chain"].as_array_mut().unwrap();
        if chain[0] == serde_json::to_value(&bob.facts.chain[0]).unwrap() {
            chain.push(
                serde_json::to_value(rtk_sdk::ChainEntry {
                    proof: rtk_identity::DeviceProof::direct(&certified, &sibling).unwrap(),
                    certificate: certified.clone(),
                    signer: bob.endpoint.device_key(),
                })
                .unwrap(),
            );
        }
    }
    let forged: rtk_sdk::Welcome = serde_json::from_value(forged).unwrap();
    assert_ne!(forged, genuine);
    assert!(carol.endpoint.accept_welcome(forged.clone()).await.is_err());
    assert!(carol.endpoint.identity_facts(bob.principal).await.is_err());
    introduce(&bob, &carol).await;
    carol.endpoint.accept_welcome(forged).await.unwrap();
    let known = carol.endpoint.identity_facts(bob.principal).await.unwrap();
    assert_eq!(known.chain, bob.facts.chain);
}

/// A member who learned who the others are in the space introduces them to somebody it brings in.
/// One of them announced a device that nobody published, the credential of another has run out, a
/// third is changing its device's key, and a fourth removed a device: none of that keeps people who
/// never met them from joining, and nobody takes the removed device for one of the fourth's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_member_closes_a_space_to_people_who_never_met_it() {
    let world = deployment::Deployment::start().await;
    let pki = &world.pki;
    let human = |seed| {
        let custody = rtk_types::KeyCustody::PrincipalHeld;
        world.member(seed, PrincipalKind::Human, custody)
    };
    let (alice, bob, carol) = (human(9781).await, human(9782).await, human(9784).await);
    let (mut dave, erin, frank) = (human(9783).await, human(9785).await, human(9786).await);
    let runs_out = pki
        .now()
        .saturating_add(rtk_types::DurationMs::from_secs(20));
    let mut credential = dave.facts.credential.statement.clone();
    credential.expiry = runs_out;
    dave.facts.credential = rtk_proto::Signed::sign(credential, &pki.authority).unwrap();
    introduce(&alice, &bob).await;
    introduce(&alice, &dave).await;
    introduce(&alice, &erin).await;
    introduce(&alice, &frank).await;
    introduce(&bob, &carol).await;
    let a = world.client(&alice).await;
    let mut clients = Vec::new();
    for member in [&bob, &carol, &dave, &erin, &frank] {
        let client = world.client(member).await;
        client.flush();
        clients.push(client);
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    world.publish(&alice, &a, space).await;
    world.join(&alice, &a, &bob, space).await;
    for member in [&dave, &erin, &frank] {
        world.join(&alice, &a, member, space).await;
    }
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().members.len() == 5
    })
    .await;
    // Whoever brings somebody in holds `invite` (§4.3); a member of a team does not by itself.
    let rights = ["read", "send", "invite"].map(|right| rtk_policy::Right::new(right).unwrap());
    let given = alice
        .endpoint
        .extend_authority(&a, space, bob.principal, rights.into())
        .await
        .unwrap();
    let given = a.wait_accepted(given, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= given
    })
    .await;

    let key = |seed| {
        let mut rng = rtk_crypto::SeededRng::from_u64(seed);
        rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device)
    };
    let own_key = |member: &Member| {
        use rtk_crypto::KeyStore;
        member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap()
    };
    // Erin's spaces do not all have her new key yet, so the log still names the old one.
    let mut rotating = erin.facts.clone();
    rotating.rotations.push(rtk_sdk::KeyRotationRecord {
        after_certificates: 1,
        rotation: rtk_identity::DeviceKeyRotation::sign(
            erin.principal,
            erin.device,
            &own_key(&erin),
            &key(1),
            pki.now(),
        )
        .unwrap(),
    });
    bob.endpoint.record_principal(rotating).await.unwrap();
    // Frank's second device is in the log. It certified a third, which is not, and was removed.
    let device = |n, by: &rtk_crypto::SigningKey, admitted_by| {
        let certificate = rtk_proto::DeviceCertificate {
            device: rtk_types::DeviceId::from_bytes([n; 16]),
            device_key: key(n.into()).verifying_key(),
            admitted_by: rtk_proto::Admitter::Device(admitted_by),
            ..frank.facts.chain[0].certificate.statement.clone()
        };
        let certificate = rtk_proto::Signed::sign(certificate, by).unwrap();
        rtk_sdk::ChainEntry {
            proof: rtk_identity::DeviceProof::direct(&certificate, &key(n.into())).unwrap(),
            certificate,
            signer: by.verifying_key(),
        }
    };
    let second = device(102, &own_key(&frank), frank.device);
    let removed = second.certificate.statement.device;
    let third = device(103, &key(102), removed);
    let mut cleared = frank.facts.clone();
    cleared
        .kt
        .push(pki.kt(second.certificate.statement.clone()));
    cleared.chain.extend([second, third]);
    cleared.removals.push(rtk_sdk::DeviceRemoval {
        after_certificates: 3,
        removal: rtk_proto::Signed::sign(
            rtk_identity::DeviceSetRemoval {
                ground: None,
                principal: frank.principal,
                device: removed,
                removed_at: pki.now(),
            },
            &own_key(&frank),
        )
        .unwrap(),
        signer: own_key(&frank).verifying_key(),
        signed_after: None,
    });
    bob.endpoint.record_principal(cleared).await.unwrap();

    let unpublished = rtk_proto::Signed::sign(
        rtk_proto::DeviceCertificate {
            device: rtk_types::DeviceId::from_bytes([98; 16]),
            device_key: key(98).verifying_key(),
            admitted_by: rtk_proto::Admitter::Device(alice.device),
            ..alice.facts.chain[0].certificate.statement.clone()
        },
        &own_key(&alice),
    )
    .unwrap();
    let mut announced = alice.facts.clone();
    announced.chain.push(rtk_sdk::ChainEntry {
        proof: rtk_identity::DeviceProof::direct(&unpublished, &key(98)).unwrap(),
        certificate: unpublished,
        signer: alice.endpoint.device_key(),
    });
    bob.endpoint.record_principal(announced).await.unwrap();
    while pki.now() <= runs_out {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    common::confirm_growth(&bob, space).await;
    // Carol's device publishes how she is reached. She never met Alice, who signed what the space is:
    // an invitation that goes through the broker brings Alice's card along.
    let published = carol.endpoint.drive_introductions(&clients[1], None).await;
    published.unwrap();
    let invited = bob
        .endpoint
        .invite_member(space, carol.principal, None)
        .await;
    invited.unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while carol.endpoint.create_space_locator(space).await.is_err() {
        let asked = bob.endpoint.drive_introductions(&clients[0], None).await;
        let answered = carol.endpoint.drive_introductions(&clients[1], None).await;
        assert!(
            tokio::time::Instant::now() < deadline,
            "she is not in: {asked:?}, {answered:?}, {:?}",
            bob.endpoint.sent_introductions().await
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for member in [&alice, &dave, &erin, &frank] {
        let known = carol.endpoint.identity_facts(member.principal).await;
        assert_eq!(known.unwrap().chain, member.facts.chain);
    }
    let known = carol.endpoint.identity_facts(erin.principal).await.unwrap();
    assert_eq!(known.rotations.len(), 1);
    assert!(
        bob.endpoint
            .introduction_holds(space)
            .await
            .unwrap()
            .is_empty()
    );
    says(&carol, &clients[1], space, &alice, "from the newcomer").await;
    says(&alice, &a, space, &carol, "from a member").await;
    for client in clients.into_iter().chain([a]) {
        common::close_broker_client(client).await;
    }
}

/// An agent whose first device was admitted by its human's, and has gone since: its chain replays
/// only with the older log entry that confirms that admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sponsored_agent_is_introduced_after_its_first_device_is_gone() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9751, PrincipalKind::Human).await;
    let mut agent = Member::enroll(&pki, 9752, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, 9753, PrincipalKind::Human).await;
    let sponsored = common::sponsor(&pki, &alice, &mut agent, 9754).await;
    introduce(&alice, &sponsored).await;
    introduce(&alice, &carol).await;
    let mut clients = Vec::new();
    for member in [&alice, &sponsored, &carol] {
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        clients.push(client);
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &clients[0], &sponsored, space).await;
    join(&pki, &alice, &clients[0], &carol, space).await;
    let learned = carol
        .endpoint
        .identity_facts(sponsored.principal)
        .await
        .unwrap();
    assert_eq!(learned.chain, sponsored.facts.chain);
    assert_eq!(learned.removals, sponsored.facts.removals);
    says(&carol, &clients[2], space, &sponsored, "hello, agent").await;
}

/// Nobody wrote to the log since the newcomer enrolled, two hours ago: what its witnesses say of it
/// now has the size it had then, and is what an admission rests on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_witnessed_again_replaces_the_older_one_of_a_quiet_log() {
    // It ends at the present, which MLS reads for itself.
    let now = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis();
    let start = rtk_types::Timestamp::from_millis(now - 2 * 3_600_000);
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(start));
    let pki = common::Pki::new(clock.clone());
    let alice = Member::enroll(&pki, 9761, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9762, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    clock.advance(rtk_types::DurationMs::from_hours(2));
    for member in [&alice, &bob] {
        member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    }
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        _ => common::accept_from_airlock(&bob, space).await,
    };
    let stale = alice.endpoint.admit(offer.clone()).await.unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&stale),
        rtk_types::Outcome::PolicyInputStale
    );
    let mut facts = alice.endpoint.identity_facts(bob.principal).await.unwrap();
    let held = facts.kt.len();
    let again = pki.kt_current(bob.principal);
    assert_eq!(
        again.lookup.head,
        pki.kt_current(alice.principal).lookup.head
    );
    // The card that brings it may name the older one, too.
    facts.kt = vec![again.clone()];
    alice
        .endpoint
        .record_principal(facts.clone())
        .await
        .unwrap();
    facts.kt = bob.facts.kt.clone();
    alice.endpoint.record_principal(facts).await.unwrap();
    let facts = alice.endpoint.identity_facts(bob.principal).await.unwrap();
    assert_eq!(facts.kt.len(), held, "one lookup of one state of the log");
    assert!(facts.kt.contains(&again));
    alice.endpoint.admit(offer).await.unwrap();
}

/// Cards may hold an old word of the log's on the members, so whoever joins asks the log itself. While
/// it does not answer the join waits, and a device it no longer lists ends the join before anything of
/// the space is taken on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_asks_the_log_itself_about_members_shown_by_an_old_lookup() {
    let now = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis();
    let start = rtk_types::Timestamp::from_millis(now - 2 * 3_600_000);
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(start));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9811, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9812, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let bobs = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    bobs.connected(WAIT).await.unwrap();
    join(&pki, &alice, &client, &bob, space).await;
    bobs.stop().await.unwrap();
    client.stop().await.unwrap();

    clock.advance(rtk_types::DurationMs::from_hours(2));
    let carol = Member::enroll_with_feeds(&pki, 9813, PrincipalKind::Human, pki.feeds(2)).await;
    alice.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    introduce(&alice, &carol).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        _ => common::accept_from_airlock(&carol, space).await,
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();

    let silent = rtk_sdk::KtSource {
        network: common::loopback_network(&rtk_testkit::TestCa::new(), pki.clock.clone(), &[1]),
        broker: "https://127.0.0.1:1".into(),
    };
    let meet = async || {
        let met = carol
            .endpoint
            .meet_members(&welcome, &client, Some(&silent))
            .await;
        met.map_err(|error| rtk_types::HasOutcome::outcome(&error))
    };
    // Trying again too soon to ask again is no answer either.
    for _ in 0..2 {
        assert_eq!(meet().await, Err(rtk_types::Outcome::PolicyInputStale));
    }
    assert!(carol.endpoint.space_info(space).await.is_err());

    let answered = async |principal, proof| {
        let mut facts = carol.endpoint.identity_facts(principal).await.unwrap();
        facts.kt.push(proof);
        carol.endpoint.record_principal(facts).await.unwrap();
    };
    answered(alice.principal, pki.kt_current(alice.principal)).await;
    answered(bob.principal, pki.kt_current(bob.principal)).await;
    assert_eq!(meet().await, Ok(()));

    // A Welcome that says nothing of a member, whom this device may know by old facts, is refused.
    let mut silent_on_bob = welcome.clone();
    silent_on_bob.introductions.clear();
    let refused = carol
        .endpoint
        .accept_welcome(silent_on_bob)
        .await
        .unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused),
        rtk_types::Outcome::NotAdmitted
    );
    assert!(carol.endpoint.space_info(space).await.is_err());

    // Since then Bob's device changed its key. Then it was taken out of the log.
    let listed = |devices| rtk_kt::KtEntry {
        principal: bob.principal,
        devices,
        custodian_keys: Vec::new(),
        credentials: Vec::new(),
        controller_set: None,
        attributes: Vec::new(),
    };
    let rotated = rtk_proto::DeviceCertificate {
        device_key: carol.endpoint.device_key(),
        ..bob.facts.chain[0].certificate.statement.clone()
    };
    answered(bob.principal, pki.kt_entry(listed(vec![rotated]))).await;
    assert_eq!(meet().await, Ok(()));
    answered(bob.principal, pki.kt_entry(listed(Vec::new()))).await;
    assert_eq!(meet().await, Err(rtk_types::Outcome::NotAdmitted));
    client.stop().await.unwrap();
}

/// Whoever invites shows an old word of the log's on its own device, which may have been removed
/// since. While the log does not answer, an invitation from it is not considered, however often
/// that is tried, and the requester reads what it waits for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_waits_until_the_log_vouches_for_who_sent_it() {
    // This broker keeps another log than the one everybody here pins, so it proves nothing.
    invited_without_the_logs_word(|world, _| rtk_sdk::KtSource {
        network: world.holder(),
        broker: world.origin(),
    })
    .await;
}

/// The host answers for the log. One that repeats what the log said earlier says nothing about now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_answer_of_the_log_vouches_for_nobody() {
    invited_without_the_logs_word(|world, old| {
        let ca = rtk_testkit::TestCa::new();
        let port = replay(&ca, old);
        rtk_sdk::KtSource {
            network: common::loopback_network(&ca, world.pki.clock.clone(), &[port]),
            broker: format!("https://127.0.0.1:{port}"),
        }
    })
    .await;
}

/// Answer every question to the log with `proof`.
fn replay(ca: &rtk_testkit::TestCa, proof: rtk_sdk::KtProof) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = std::sync::Arc::new(ca.issue_localhost().server_config());
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let lookup = rtk_codec::to_vec(&proof.lookup).unwrap();
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(mut stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut request = vec![0; 8 * 1024];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let body = if request[..read].starts_with(b"POST") {
                lookup.as_slice()
            } else {
                proof.checkpoint.as_bytes()
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let answer = [head.as_bytes(), body].concat();
            stream.write_all(&answer).await.ok();
            stream.shutdown().await.ok();
        }
    });
    port
}

async fn invited_without_the_logs_word(
    log: impl FnOnce(&World, rtk_sdk::KtProof) -> rtk_sdk::KtSource,
) {
    let world = world().await;
    let space = bare_space_of(&world, SpaceTemplate::Community).await;
    let alice = &world.alice;
    let certificate = alice.endpoint.identity().await.unwrap().certificate;
    let earlier = rtk_types::Timestamp::from_millis(world.pki.now().as_millis() - 90 * 60_000);
    let mut facts = alice
        .endpoint
        .identity_facts(alice.principal)
        .await
        .unwrap();
    facts.kt = vec![world.pki.kt_entry_at(
        rtk_kt::KtEntry {
            principal: alice.principal,
            devices: vec![certificate.statement],
            custodian_keys: Vec::new(),
            credentials: Vec::new(),
            controller_set: None,
            attributes: Vec::new(),
        },
        earlier,
    )];
    let old = facts.kt[0].clone();
    alice.endpoint.record_principal(facts).await.unwrap();
    eventually(&alice.endpoint, || async {
        let upkeep = alice.endpoint.maintain_admission_keys(&world.client).await;
        upkeep.is_ok() && alice.endpoint.admission_public_key(space).await.is_ok()
    })
    .await;
    let key = alice.endpoint.admission_public_key(space).await.unwrap();
    let carol = Member::enroll(&world.pki, 9791, PrincipalKind::Human).await;
    let client = session(&world, &carol).await;
    let request = RequestId::from_bytes([8; 16]);
    let submission = carol
        .endpoint
        .prepare_join_request_with_key(space, request, key, "may I?".into())
        .await
        .unwrap();
    carol
        .endpoint
        .queue_join_submission(submission)
        .await
        .unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    eventually(&alice.endpoint, || async {
        !alice
            .endpoint
            .join_requests(space)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    alice
        .endpoint
        .queue_join_decision(request, true)
        .await
        .unwrap();
    alice
        .endpoint
        .drive_pending_joins(&world.client)
        .await
        .unwrap();

    let log = log(&world, old);
    for attempt in 0..4 {
        carol
            .endpoint
            .drive_joins(&client, Some(&log))
            .await
            .unwrap();
        let progress = carol.endpoint.join_progress(request).await.unwrap();
        let progress = progress.unwrap();
        assert_eq!(progress.status, JoinStatus::Pending);
        let waiting = progress.waiting.unwrap_or_default();
        assert!(
            waiting.contains("the device that invites"),
            "{attempt}: {waiting:?}"
        );
        assert!(carol.endpoint.airlock().await.unwrap().is_empty());
    }
    client.stop().await.ok();
    shutdown(world).await;
}

/// Whoever asked, was let in and was away past the time their device gives a request finds their
/// Welcome when they are back: they are a member by then (§4.3, §13.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requester_that_was_away_comes_in_after_its_request_lapsed() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let space = bare_space_of(&world, SpaceTemplate::Community).await;
    let alice = &world.alice.endpoint;
    // The space can be asked only once its card shows the key, which is a step after the key.
    eventually(alice, || async {
        let upkeep = alice.maintain_admission_keys(&world.client).await;
        upkeep.is_ok()
            && alice.admission_public_key(space).await.is_ok()
            && alice.maintain_admission_keys(&world.client).await.is_ok()
    })
    .await;
    let key = alice.admission_public_key(space).await.unwrap();
    let carol = Member::enroll(&world.pki, 9795, PrincipalKind::Human).await;
    let mut settings = carol.endpoint.operational_defaults().await.unwrap();
    settings.airlock_window = rtk_types::DurationMs::from_hours(1);
    let configured = carol.endpoint.configure_operational_defaults(settings);
    configured.await.unwrap();
    let client = session(&world, &carol).await;
    let request = RequestId::from_bytes([11; 16]);
    let submission = carol
        .endpoint
        .prepare_join_request_with_key(space, request, key, "may I?".into())
        .await
        .unwrap();
    let queued = carol.endpoint.queue_join_submission(submission).await;
    queued.unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    eventually(alice, || async {
        !alice.join_requests(space).await.unwrap().is_empty()
    })
    .await;
    alice.queue_join_decision(request, true).await.unwrap();
    let status = async |of: &rtk_sdk::Endpoint| {
        let progress = of.join_progress(request).await.unwrap();
        progress.expect("a stored exchange").status
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    while status(alice).await != JoinStatus::Admitted {
        assert!(tokio::time::Instant::now() < deadline, "not handed over");
        // Alice takes the last step of a round, so Carol did not look for the Welcome yet.
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    client.stop().await.ok();
    world.client.stop().await.ok();

    clock.advance(rtk_types::DurationMs::from_hours(3));
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    let client = connect(&world, &carol);
    client.connected(WAIT).await.unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while status(&carol.endpoint).await == JoinStatus::Pending {
        assert!(tokio::time::Instant::now() < deadline, "still waits");
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(status(&carol.endpoint).await, JoinStatus::Admitted);
    let members = carol.endpoint.space_info(space).await.unwrap().members;
    assert!(members.contains(&carol.principal), "{members:?}");
    client.stop().await.ok();
    shutdown(world).await;
}

/// W2 (PRD §15.3) has 300 members in a space. Somebody who never met one of them joins it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "adds 300 members one by one; run with --ignored"]
async fn a_stranger_joins_300_members() {
    // Admission capacity is independent of the host's speed. Keep the
    // signed authority feeds fresh throughout the 299 individual commits.
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let alice = &world.alice;
    // The default community stops at 100 probationary members. This
    // community admits 299 invitees, then Carol and one link guest.
    let template = world.pki.template(SpaceTemplate::Community);
    let mut policy = template.policy.clone();
    policy.probationary_member_limit = Some(301);
    let space = alice
        .endpoint
        .create_named_space(
            template,
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "Large community".into(),
                policy: Some(policy),
                discoverability: rtk_types::Discoverability::Listed,
                confidentiality: rtk_types::Confidentiality::Sealed,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    alice
        .endpoint
        .publish_space(&world.client, space)
        .await
        .unwrap();
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    let mut principals = std::collections::BTreeSet::from([alice.principal]);
    for seed in 0..299 {
        clock.advance(rtk_types::DurationMs::from_millis(500));
        let member = Member::enroll(&world.pki, 20_000 + seed, PrincipalKind::Human).await;
        // With a KT entry the broker can verify each joiner's permission
        // and charge that principal instead of the inviter's fallback quota.
        publish_member(&world, &member).await;
        introduce(alice, &member).await;
        let invitation = alice
            .endpoint
            .invite(space, member.principal)
            .await
            .unwrap();
        let offer = match member
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            _ => common::accept_from_airlock(&member, space).await,
        };
        alice
            .endpoint
            .prepare_introductions(&world.client, None, space, member.principal)
            .await
            .unwrap();
        let pending = alice
            .endpoint
            .admit(offer)
            .await
            .unwrap_or_else(|err| panic!("admission {}: {err:?}", seed + 1));
        world
            .client
            .wait_accepted(pending.commit, WAIT)
            .await
            .unwrap_or_else(|err| panic!("commit {}: {err:?}", seed + 1));
        principals.insert(member.principal);
    }
    let carol = Member::enroll(&world.pki, 9771, PrincipalKind::Human).await;
    let client = session(&world, &carol).await;
    introduce(alice, &carol).await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        _ => common::accept_from_airlock(&carol, space).await,
    };
    alice
        .endpoint
        .prepare_introductions(&world.client, None, space, carol.principal)
        .await
        .unwrap();
    let pending = alice.endpoint.admit(offer).await.unwrap();
    world
        .client
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    let inline = rtk_codec::to_vec(&welcome.introductions).unwrap().len();
    println!(
        "Welcome {} bytes, of which cards {inline}, MLS {}, state {}; stored {:?}",
        rtk_codec::to_vec(&welcome).unwrap().len(),
        welcome.welcome.len(),
        welcome.state.len(),
        welcome.stored,
    );
    carol
        .endpoint
        .meet_members(&welcome, &client, None)
        .await
        .unwrap();
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    let joined = carol.endpoint.space_info(space).await.unwrap();
    assert!(principals.is_subset(&joined.members));
    assert_eq!(joined.members.len(), 301);
    says(&carol, &client, space, alice, "hello").await;
    says(alice, &world.client, space, &carol, "hello, Carol").await;
    // The link path checks capacity before consuming the ticket. The guest
    // has never met even the creator.
    let thread = alice
        .endpoint
        .create_thread(space, "guests".into())
        .await
        .unwrap();
    world.client.flush();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .threads(space)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| *id == thread)
    })
    .await;
    let (guest, guest_client) = parties::stranger(&world, 9772).await;
    let (link, url) =
        parties::create(&world, parties::request(&world, space, &[thread], true)).await;
    parties::admit(&world, link, &url, &guest, &guest_client).await;
    let joined = guest.endpoint.space_info(space).await.unwrap();
    assert!(principals.is_subset(&joined.members));
    assert_eq!(joined.members.len(), 302);
    guest_client.stop().await.ok();
    client.stop().await.ok();
    shutdown(world).await;
}

/// An invitation a bridge finds at the broker and its answer say who made them, because the two may
/// never have met. What is meant for somebody else, or brings more than that, introduces nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_and_its_answer_introduce_the_two_who_made_them() {
    use rtk_sdk::{JoinDecision, JoinHandoff};
    use rtk_types::{HasOutcome, Outcome};
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 9771, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9772, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9773, PrincipalKind::Human).await;
    let create = async || {
        let team = pki.template(SpaceTemplate::Team);
        let created = alice.endpoint.create_space(team, SpaceKind::Group).await;
        created.unwrap()
    };
    let (space, elsewhere) = (create().await, create().await);
    let handoff = alice
        .endpoint
        .invite_handoff(None, space, bob.principal)
        .await
        .unwrap();
    let JoinHandoff::Invitation(invitation, cards) = handoff.clone() else {
        panic!("an invitation");
    };
    let many = vec![cards[0].clone(); 4];
    for (invitee, space, handoff, expected) in [
        (&carol, space, handoff.clone(), Outcome::NotAdmitted),
        (&bob, elsewhere, handoff.clone(), Outcome::NotAdmitted),
        (
            &bob,
            space,
            JoinHandoff::Invitation(invitation.clone(), many),
            Outcome::Malformed,
        ),
        (
            &bob,
            space,
            JoinHandoff::Invitation(invitation, Vec::new()),
            Outcome::NotAdmitted,
        ),
    ] {
        let considered = invitee.endpoint.consider_handoff(None, space, handoff);
        assert_eq!(considered.await.unwrap_err().outcome(), expected);
        let met = invitee.endpoint.identity_facts(alice.principal).await;
        assert!(met.is_err(), "nobody was introduced");
    }

    let considered = bob.endpoint.consider_handoff(None, space, handoff).await;
    let offer = match considered.unwrap() {
        JoinDecision::Offer(offer) => *offer,
        _ => common::accept_from_airlock(&bob, space).await,
    };
    // What the log said of Bob is old enough to be asked again, and the log does not answer.
    let mut facts = bob.endpoint.identity_facts(bob.principal).await.unwrap();
    let certificate = bob.endpoint.identity().await.unwrap().certificate;
    let entry = rtk_kt::KtEntry {
        principal: bob.principal,
        devices: vec![certificate.statement],
        custodian_keys: Vec::new(),
        credentials: Vec::new(),
        controller_set: None,
        attributes: Vec::new(),
    };
    let earlier = rtk_types::Timestamp::from_millis(pki.now().as_millis() - 40 * 60_000);
    facts.kt = vec![pki.kt_entry_at(entry, earlier)];
    bob.endpoint.record_principal(facts).await.unwrap();
    let silent = rtk_sdk::KtSource {
        network: common::loopback_network(&rtk_testkit::TestCa::new(), pki.clock.clone(), &[1]),
        broker: "https://127.0.0.1:1".into(),
    };
    let card = bob.endpoint.own_card(Some(&silent)).await.unwrap();
    // It is taken only as the card of whoever was invited.
    let other = alice.endpoint.meet_invitee(carol.principal, card.clone());
    assert_eq!(other.await.unwrap_err().outcome(), Outcome::NotAdmitted);
    let met = alice.endpoint.identity_facts(bob.principal).await;
    assert!(met.is_err(), "nobody was introduced");
    alice
        .endpoint
        .meet_invitee(bob.principal, card)
        .await
        .unwrap();
    alice.endpoint.admit(offer).await.unwrap();
}

/// A returning endpoint missed two complete epochs. The native sequencer
/// supplies the remaining member's public tree, even after its session ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_uses_a_member_signed_checkpoint_from_the_sequencer() {
    use rtk_broker::endpoint_state::{REJOIN_POINT, RejoinQuery};
    use rtk_proto::{RejoinPoint, Signed};
    let world = world().await;
    let alice = &world.alice;
    let pki = &world.pki;
    let options = rtk_sdk::space_management::CreationOptions {
        name: "return".into(),
        policy: None,
        confidentiality: rtk_types::Confidentiality::Sealed,
        discoverability: rtk_types::Discoverability::Private,
        default_burn: None,
        retention: None,
        group: rtk_mls::GroupPolicy {
            external_rejoin: true,
            ..Default::default()
        },
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = alice
        .endpoint
        .create_named_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
            options,
        )
        .await
        .unwrap();

    alice
        .endpoint
        .publish_space(&world.client, space)
        .await
        .unwrap();
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    let (mut bob, b) = second_member(&world, space, 9812).await;
    let snapshot = bob.snapshot();
    let (other, c) = second_member(&world, space, 9813).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .devices
            .contains(&other.device)
    })
    .await;
    let remove = alice
        .endpoint
        .remove_device(space, other.device)
        .await
        .unwrap();
    world.client.wait_accepted(remove, WAIT).await.unwrap();
    let current = alice.endpoint.space_info(space).await.unwrap().epoch;
    c.close().await;
    b.close().await;
    bob.restore(pki, &snapshot).await;
    assert_eq!(
        bob.endpoint.startup_state(),
        rtk_sdk::StartupState::Restored
    );
    let b = connect(&world, &bob);
    b.connected(WAIT).await.unwrap();
    let query = |point| {
        b.domain_request(
            rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            REJOIN_POINT.into(),
            RejoinQuery { space, point },
        )
    };
    eventually(&bob.endpoint, || async {
        let reply = query(None).await.unwrap();
        let (epoch, point): (u64, Option<Signed<RejoinPoint>>) =
            rtk_codec::from_slice(&reply.body).unwrap();
        epoch == current && point.is_some()
    })
    .await;
    let reply = query(None).await.unwrap();
    let (_, point): (u64, Option<Signed<RejoinPoint>>) =
        rtk_codec::from_slice(&reply.body).unwrap();
    let mut forged = point.unwrap();
    forged.statement.epoch += 1;
    assert!(query(Some(forged)).await.is_err());
    world.client.stop().await.unwrap();
    bob.endpoint.drive_rejoin(&b).await.unwrap();
    b.flush();
    eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Active && info.epoch == current + 1
    })
    .await;
    b.close().await;
    world.broker.shutdown().await;
}
