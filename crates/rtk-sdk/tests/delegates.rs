//! §10.6/§17.4: no operation uses the gateway's broader authority for a delegate.
mod common;
use common::{Member, WAIT};
use rtk_policy::{CapabilityToken, Right, SpaceTemplate};
use rtk_proto::{Audience, PrincipalKind};
use rtk_sdk::{AuthorityRules, BrokerClient, DelegateContext, RequestSpec, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, RequestId};
use std::collections::BTreeSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delegate_writes_keep_their_token_attribution_idempotency_and_current_authority() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 721, PrincipalKind::Human).await;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            BTreeSet::from([Right::new("send").unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let principal = PrincipalId::from_bytes([73; 16]);
    let context = DelegateContext::new(
        principal,
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
        member.endpoint.device_key(),
        true,
        RequestId::from_bytes([74; 16]),
    );
    let delegate = member.endpoint.delegate(context.clone());
    let id = delegate
        .send_text(
            space,
            thread,
            "delegate prose carries no extra authority".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        delegate
            .send_text(
                space,
                thread,
                "delegate prose carries no extra authority".into()
            )
            .await
            .unwrap(),
        id
    );
    assert_eq!(
        delegate
            .send_text(space, thread, "changed retry".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    client.wait_accepted(id, WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(id).await.unwrap();
    let attribution = member
        .endpoint
        .delegate_attribution(message)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(attribution.principal, principal);
    assert_eq!(attribution.gateway, member.principal);
    assert_ne!(attribution.capability_digest, rtk_crypto::sha256(&token.0));
    let (request_outbox, real_request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability: token.clone(),
            deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    client.wait_accepted(request_outbox, WAIT).await.unwrap();
    let error = delegate
        .claim(space, thread, real_request, rtk_types::Generation(1))
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    let other_thread = member
        .endpoint
        .create_thread(space, "other request thread".into())
        .await
        .unwrap();
    let (outbox, other_request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread: other_thread,
            op: "send".into(),
            args: Vec::new(),
            capability: token.clone(),
            deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    client.wait_accepted(outbox, WAIT).await.unwrap();
    let claim_token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            ["read", "send", "claim"]
                .into_iter()
                .map(|right| Right::new(right).unwrap())
                .collect(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let signed = member.endpoint.delegate(DelegateContext::new(
        PrincipalId::from_bytes([79; 16]),
        CapabilityToken::from_bytes(claim_token.0).unwrap(),
        member.endpoint.device_key(),
        false,
        RequestId::from_bytes([80; 16]),
    ));
    assert_eq!(
        signed
            .claim(space, thread, other_request, rtk_types::Generation(1))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    assert_eq!(
        signed
            .result(
                space,
                thread,
                other_request,
                rtk_proto::ResultStatus::Completed,
                Vec::new()
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    assert!(
        signed
            .request_info(space, other_request)
            .await
            .unwrap()
            .claim
            .is_none()
    );
    let claim = signed
        .claim(space, other_thread, other_request, rtk_types::Generation(1))
        .await
        .unwrap();
    client.wait_accepted(claim, WAIT).await.unwrap();
    assert_eq!(
        signed
            .request_info(space, other_request)
            .await
            .unwrap()
            .claim
            .unwrap()
            .0,
        rtk_types::Generation(1)
    );
    member
        .endpoint
        .set_delegate_revoked(principal, true)
        .await
        .unwrap();
    assert_eq!(
        delegate
            .send_text(space, thread, "revoked".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    member
        .endpoint
        .set_delegate_revoked(principal, false)
        .await
        .unwrap();
    let revision = member
        .endpoint
        .publish_authority(
            space,
            member.principal,
            AuthorityRules {
                rights: Some(BTreeSet::from([Right::new("read").unwrap()])),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(revision, WAIT).await.unwrap();
    assert_eq!(
        delegate
            .send_text(space, thread, "old token cannot restore send".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    client.close().await;
}
