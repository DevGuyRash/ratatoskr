//! People who never met join one space (PRD §4.3): the members learn who the newcomer is from its
//! admission, and the newcomer learns who the members are from its Welcome. Nobody is believed
//! for passing the facts on; they prove themselves against the pinned org root and KT log.

mod common;

use common::world::*;
use common::{Member, WAIT, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, Compose, JoinStatus, SpaceKind};
use rtk_types::{RequestId, SpaceId};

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
        .request_capability(
            space,
            "send".into(),
            rtk_types::DurationMs::from_mins(5),
        )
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

/// Somebody who never met anybody asks to join a space whose members do not fit one Welcome. The
/// approver learns who asks from the request, and the newcomer who everybody is from the
/// invitation and the Welcome together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_asks_to_join_a_space_too_large_for_one_welcome() {
    let world = world().await;
    let space = bare_space_of(&world, SpaceTemplate::Community).await;
    let mut members = Vec::new();
    for seed in 9711..9720 {
        let mut member = Member::enroll(&world.pki, seed, PrincipalKind::Human).await;
        // An entry in the log as large as those of many members together.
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
        member.endpoint.record_principal(facts).await.unwrap();
        members.push(member);
    }
    let size: usize = members
        .iter()
        .map(|member| rtk_codec::to_vec(&member.facts).unwrap().len())
        .sum();
    assert!(size > 900 * 1024, "one frame carries {size}");
    let alice = &world.alice;
    let mut clients = Vec::new();
    for (index, member) in members.iter().enumerate() {
        introduce(alice, member).await;
        for other in &members[index + 1..] {
            introduce(member, other).await;
        }
        clients.push(session(&world, member).await);
        join(&world.pki, alice, &world.client, member, space).await;
    }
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
        alice
            .endpoint
            .drive_pending_joins(&world.client)
            .await
            .unwrap();
        if !approved
            && !alice
                .endpoint
                .join_requests(space)
                .await
                .unwrap()
                .is_empty()
        {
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
    carol.endpoint.accept_welcome(genuine).await.unwrap();
}
