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
    // Looking up a parent must never restart the request as a root.
    let missing = delegate
        .request(
            RequestId::from_bytes([75; 16]),
            RequestSpec {
                space,
                thread,
                op: "send".into(),
                args: Vec::new(),
                capability: token.clone(),
                deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
                parent: Some(RequestId::from_bytes([76; 16])),
                audience: Audience::ThreadSubscribers,
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(missing.outcome(), Outcome::DependencyMissing);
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

/// PRD §12.5: a member that did not create the space hands a thread to two delegates of its own.
/// The other member checks each message against the delegate's own capability, and one delegate
/// can do nothing with what the other claimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_own_delegates_keep_to_their_threads_and_their_claims() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 731, PrincipalKind::Agent).await;
    let bob = Member::enroll(&pki, 732, PrincipalKind::Agent).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let main = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let shared = bob
        .endpoint
        .create_thread(space, "handed out".into())
        .await
        .unwrap();
    let scope = |rights: &[&str], minutes| rtk_sdk::DelegateScope {
        space,
        threads: BTreeSet::from([shared]),
        rights: rights
            .iter()
            .map(|right| Right::new(*right).unwrap())
            .collect(),
        secrets: Default::default(),
        expires: pki.now().saturating_add(DurationMs::from_mins(minutes)),
    };
    let keys = [(); 2].map(|()| {
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Session)
            .verifying_key()
    });
    let mut delegates = Vec::new();
    for key in keys {
        delegates.push(
            bob.endpoint
                .create_local_delegate(
                    key,
                    rtk_types::DelegateClass::D2,
                    // Longer than any capability may live: each operation mints its own.
                    scope(&["read", "send", "claim"], 180),
                )
                .await
                .unwrap(),
        );
    }
    let visible = async |both: bool| {
        common::eventually(&alice.endpoint, || async {
            let seen = alice
                .endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .plaintext
                .render();
            seen.contains(&format!("{} (D2)", delegates[0].principal))
                && seen.contains(&delegates[1].principal.to_string()) == both
        })
        .await;
    };
    visible(true).await;
    // Replacing unrelated destinations must not hide either live delegate.
    let mut replacement = alice
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .declarations
        .into_iter()
        .find(|(_, d)| d.statement.device == bob.device)
        .unwrap()
        .1
        .statement;
    replacement.destinations.clear();
    let published = bob
        .endpoint
        .publish_egress_declaration(replacement, None)
        .await
        .unwrap();
    let seq = b.wait_accepted(published, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    visible(true).await;
    let request = |byte| RequestId::from_bytes([byte; 16]);
    // It was handed no secret, and its other rights say so too.
    let secret = rtk_types::SecretHandleId::from_bytes([5; 16]);
    assert_eq!(
        bob.endpoint
            .as_local_delegate_using(delegates[0].principal, secret, request(9))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotFound
    );
    let first = bob
        .endpoint
        .as_local_delegate(delegates[0].principal, request(1))
        .await
        .unwrap();
    let sent = first
        .send_text(space, shared, "from the first".into())
        .await
        .unwrap();
    b.wait_accepted(sent, WAIT).await.unwrap();
    assert_eq!(
        first
            .send_text(space, main, "elsewhere".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let message = bob.endpoint.sent_ref(sent).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .history_entry(message)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert!(
        alice.endpoint.body(message).await.is_ok(),
        "the other member accepts the delegate's capability"
    );
    let attribution = alice
        .endpoint
        .delegate_attribution(message)
        .await
        .unwrap()
        .expect("the other member learns who wrote it");
    assert_eq!(attribution.principal, delegates[0].principal);
    assert_eq!(attribution.holder, keys[0]);
    assert_eq!(attribution.gateway, bob.principal);
    assert!(!attribution.bearer);

    let capability = alice
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (outbox, work) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: shared,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(20)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(outbox, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint
            .request_snapshot(space, work)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let generation = rtk_types::Generation(1);
    let claim = first.claim(space, shared, work, generation).await.unwrap();
    b.wait_accepted(claim, WAIT).await.unwrap();
    let second = bob
        .endpoint
        .as_local_delegate(delegates[1].principal, request(2))
        .await
        .unwrap();
    let lease = DurationMs::from_mins(5);
    for refused in [
        second
            .renew_for(space, shared, work, "mine now".into(), generation, lease)
            .await,
        second.release_claim(space, shared, work, generation).await,
        second
            .result(
                space,
                shared,
                work,
                rtk_proto::ResultStatus::Completed,
                Vec::new(),
            )
            .await,
    ] {
        assert_eq!(refused.unwrap_err().outcome(), Outcome::Fenced);
    }
    let renewed = first
        .renew_for(space, shared, work, "halfway".into(), generation, lease)
        .await
        .unwrap();
    b.wait_accepted(renewed, WAIT).await.unwrap();
    let done = first
        .result(
            space,
            shared,
            work,
            rtk_proto::ResultStatus::Completed,
            b"12".to_vec(),
        )
        .await
        .unwrap();
    b.wait_accepted(done, WAIT).await.unwrap();

    // What a revoked delegate had queued is refused as well.
    b.close().await;
    let queued = second
        .send_text(space, shared, "not sent yet".into())
        .await
        .unwrap();
    bob.endpoint
        .end_local_delegate(delegates[1].principal, rtk_sdk::DelegateEnd::Revoked)
        .await
        .unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    assert_eq!(
        b.wait_accepted(queued, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        bob.endpoint
            .as_local_delegate(delegates[1].principal, request(3))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    visible(false).await;
    // What it holds from before is no better.
    assert_eq!(
        second
            .send_text(space, shared, "one more".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    a.close().await;
    b.close().await;
}
