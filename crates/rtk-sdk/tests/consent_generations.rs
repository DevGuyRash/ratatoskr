//! An author's consent projections keep their generations in order when a second is published
//! before the first is sequenced, and neither leaves the author's later sends waiting (PRD §12.9,
//! §8.8): a repeated generation is refused by every member as a regression, so the endpoint's own
//! entry for it would otherwise never settle and would hold up every send behind it.
mod common;

use common::{Member, WAIT, eventually, join};
use rtk_proto::{DerivativeValue, PrincipalKind};
use rtk_sdk::{BrokerClient, SpaceKind, SpaceState};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_projections_published_before_either_is_sequenced_both_land_and_later_sends_go_out() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 41, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    // Both are queued while the endpoint is offline, so neither is sequenced before the other is
    // published. Narrowing needs no ceremony.
    let first = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let second = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(first, WAIT).await.unwrap();
    client.wait_accepted(second, WAIT).await.unwrap();
    let later = member
        .endpoint
        .send_text(space, thread, "after the projections".into())
        .await
        .unwrap();
    client.wait_accepted(later, WAIT).await.unwrap();
    client.close().await;
}

/// Two devices of one principal publish the same next generation before either is sequenced, in
/// a space with another member. The second to be sequenced is refused at every member alike, the
/// author's own devices included, and nobody's view of the author's sender chain diverges: the
/// author's next message is accepted everywhere and no member finds the space contradicted
/// (§8.6, §9.1, §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_generation_two_devices_published_at_once_is_refused_alike_and_contradicts_nothing() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 431, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 432, PrincipalKind::Human).await;
    let phone = bob.link_device(&pki, 433).await;
    common::introduce(&alice, &bob).await;
    common::introduce(&alice, &phone).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let p = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    for client in [&a, &b, &p] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &phone, space).await;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &phone] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .ok();
    }
    // Both devices publish before either projection is sequenced.
    b.close().await;
    p.close().await;
    let laptop = bob
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    let handset = phone
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let p = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    p.connected(WAIT).await.unwrap();
    p.wait_accepted(handset, WAIT).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    // Sequenced second, the laptop's projection repeats the generation: it is refused.
    assert!(b.wait_accepted(laptop, WAIT).await.is_err());
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    // Whatever the endpoint asks Bob to confirm before he sends, he confirms.
    let next = loop {
        match bob
            .endpoint
            .send_text(space, thread, "after the race".into())
            .await
        {
            Ok(id) => break id,
            Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                confirm(&bob, space, proposal).await
            }
            Err(error) => panic!("{error}"),
        }
    };
    b.wait_accepted(next, WAIT).await.unwrap();
    let message = bob.endpoint.sent_ref(next).await.unwrap();
    for member in [&alice, &phone] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .history_entry(message)
                .await
                .unwrap()
                .is_some()
        })
        .await;
    }
    for member in [&alice, &bob, &phone] {
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().state,
            SpaceState::Active,
            "no member finds the space contradicted"
        );
    }
    for client in [a, b, p] {
        client.close().await;
    }
}

/// The member confirms, in a ceremony on a separated device, the membership its endpoint asks it
/// to confirm before it sends (§4.3).
async fn acknowledge(member: &Member, space: rtk_types::SpaceId) {
    let changes = member.endpoint.membership_changes(space).await.unwrap();
    let Some(proposal) = changes.proposal else {
        return;
    };
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: proposal.id,
            class: rtk_proto::CeremonyClass::DestinationGrowth,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    member
        .endpoint
        .acknowledge_membership(space, Some(confirmation))
        .await
        .unwrap();
}

/// The member confirms `proposal` in a ceremony on a separated device.
async fn confirm(member: &Member, space: rtk_types::SpaceId, proposal: rtk_types::ProposalId) {
    let rendered = member.endpoint.proposal(proposal).await.unwrap();
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    if rendered.proposal.class == rtk_proto::CeremonyClass::DestinationGrowth {
        member
            .endpoint
            .acknowledge_membership(space, Some(confirmation))
            .await
            .unwrap();
    } else {
        member
            .endpoint
            .approve_with_ceremony(proposal, confirmation)
            .await
            .unwrap();
    }
}
