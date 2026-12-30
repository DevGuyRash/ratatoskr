//! A standing approval the human confirmed for this exact bridge (§6.9, §17.6).
use crate::sdk::{self, WAIT, eventually};
use rtk_sdk::{BrokerClient, Endpoint, SdkError};
use rtk_types::{DurationMs, PrincipalId};

pub async fn approve(
    alice: &Endpoint,
    bob: &Endpoint,
    b: &BrokerClient,
    declaration: rtk_sdk::BridgeDeclaration,
    bridge: PrincipalId,
) -> rtk_sdk::BridgeAnnouncement {
    let space = declaration.space;
    let attachment = rtk_sdk::attachment_of(&declaration, bridge, 100).unwrap();

    let request = bob.bridge_attach_request(space, &attachment).await.unwrap();
    let until = bob.now().saturating_add(DurationMs::from_mins(10));
    let asked = bob.approve(request, rtk_proto::ApprovalDecision::Approve, until);
    let Err(SdkError::CeremonyRequired(proposal)) = asked.await else {
        panic!("an attachment is a human decision");
    };
    let rendered = bob.proposal(proposal).await.unwrap();
    bob.verify_client_release(
        sdk::release::reviewed(3),
        sdk::release::update(3, bob.now(), &[1, 2]),
        0,
    )
    .await
    .unwrap();
    let confirmed = bob
        .confirm_proposal(
            rendered.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let sent = bob
        .approve_with_ceremony(proposal, confirmed)
        .await
        .unwrap();

    b.wait_accepted(sent, WAIT).await.unwrap();

    eventually(alice, || async {
        alice.bridge_approval(space, &attachment).await.is_ok()
    })
    .await;
    let approval = alice.bridge_approval(space, &attachment).await.unwrap();
    rtk_sdk::BridgeAnnouncement {
        declaration,
        bridge,
        approved: Some(rtk_sdk::BridgeApproved {
            reach_bound: 100,
            approval,
            relay_certificate: None,
        }),
    }
}
