//! What a withdrawn `consent.manifest` still permits, and what it stops (PRD §12.9, §23.4).
mod common;
use common::{Member, WAIT, eventually, introduce, join, system_pki};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{DerivativeValue, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{AuthorityRules, BrokerClient, Compose, ExportSelection, SpaceKind};
use rtk_types::{DurationMs, HasOutcome};
use std::collections::BTreeSet;

/// An agent goes on writing in its space after somebody else joined it.
async fn agent_writes_after_growth(withdraw: bool, seed: u64) {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, seed + 1, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
    introduce(&alice, &agent).await;
    introduce(&alice, &carol).await;
    introduce(&agent, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &agent, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = agent
        .endpoint
        .send_text(space, thread, "before".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    if withdraw {
        agent.withdraw_manifest(&pki).await;
    }
    let id = agent
        .endpoint
        .send_text(space, thread, "withdrawn, nobody new".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    eventually(&agent.endpoint, || async {
        agent
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    })
    .await;
    let sent = agent
        .endpoint
        .send_text(space, thread, "after growth".into())
        .await;
    let sent = match sent {
        Ok(id) => b.wait_accepted(id, WAIT).await.map(drop),
        Err(error) => Err(error),
    };
    assert!(
        sent.is_ok(),
        "withdraw={withdraw}: {:?}",
        sent.unwrap_err().outcome()
    );
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_agent_writes_after_growth() {
    agent_writes_after_growth(false, 9601).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_agent_writes_after_growth() {
    agent_writes_after_growth(true, 9611).await;
}

/// Another member exports an author's message on the strength of the author's published `allow`.
async fn export_under_published_allow(withdraw: bool, seed: u64) {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let source = bob
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &bob, &b, &alice, source).await;
    let destination = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let source_thread = bob.endpoint.space_info(source).await.unwrap().main_thread;
    let thread = alice
        .endpoint
        .space_info(destination)
        .await
        .unwrap()
        .main_thread;
    let audience: BTreeSet<_> = [alice.principal].into();
    let rights = ["read", "send", "declassify", "project"]
        .into_iter()
        .map(|right| Right::new(right).unwrap())
        .collect();
    bob.endpoint
        .publish_authority(
            source,
            alice.principal,
            AuthorityRules {
                rights: Some(rights),
                export_grants: ["project", "declassify"]
                    .into_iter()
                    .map(|right| rtk_sdk::ExportGrant {
                        right: Right::new(right).unwrap(),
                        source_thread: Some(source_thread),
                        destination,
                        audience: audience.clone(),
                        issued_at: pki.now(),
                        expiry: pki.now().saturating_add(DurationMs::from_mins(10)),
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    bob.endpoint
        .publish_derivative_consent(source, DerivativeValue::Allow)
        .await
        .unwrap();
    let mut compose = Compose::new(
        source,
        source_thread,
        Payload::Text(TextPayload {
            text: "selected source".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = DerivativeValue::Allow;
    compose.derivative_policy.cross_post = DerivativeValue::Allow;
    let id = bob.endpoint.send(compose).await.unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    let message = bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    if withdraw {
        bob.withdraw_manifest(&pki).await;
        alice.withdraw_manifest(&pki).await;
    }
    let export = alice
        .endpoint
        .export_system(ExportSelection {
            separate_export: false,
            sources: vec![message],
            destination,
            thread,
            selection_rule: "the explicitly selected source".into(),
            audience,
            projection: true,
        })
        .await;
    let again = bob
        .endpoint
        .publish_derivative_consent(source, DerivativeValue::Allow)
        .await;
    assert_eq!(export.is_ok(), !withdraw, "the export");
    assert_eq!(again.is_ok(), !withdraw, "publishing `allow` again");
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_export_under_published_allow() {
    export_under_published_allow(false, 9621).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_export_under_published_allow() {
    export_under_published_allow(true, 9631).await;
}

/// The default for a person is `ask`: an introduction waits in the airlock.
async fn introduction_waits(withdraw: bool, seed: u64) {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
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
    if withdraw {
        bob.withdraw_manifest(&pki).await;
    }
    let id = alice
        .endpoint
        .send_introduction(space, bob.principal, alice.principal, "please meet".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(bob.endpoint.introductions().await.unwrap().len(), 1);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_introduction_waits() {
    introduction_waits(false, 9641).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_introduction_waits() {
    introduction_waits(true, 9651).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawal_clears_standing_permissions_but_a_lapsed_ceiling_still_asks() {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let clock = rtk_env::ManualClock::new(rtk_types::Timestamp::from_millis(1_900_000_000_000));
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let rule = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Derivatives,
        ConsentDecision::Allow,
        Some(rtk_types::WakeLevel::None),
        ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_mins(1))),
        false,
        None,
        None,
    )
    .unwrap();
    let member = Member::enroll_with_rule(&pki, 9661, PrincipalKind::Human, rule).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(2));
    assert!(!endpoint.standing_allowances().await.unwrap().is_empty());
    let publish = async || {
        endpoint
            .publish_derivative_consent(space, DerivativeValue::WithinSpace)
            .await
            .unwrap_err()
            .outcome()
    };
    assert_eq!(
        publish().await,
        rtk_types::Outcome::DeclinedByRecipientPolicy
    );
    member.withdraw_manifest(&pki).await;
    assert!(endpoint.standing_allowances().await.unwrap().is_empty());
    assert_eq!(
        publish().await,
        rtk_types::Outcome::DeclinedByRecipientPolicy
    );
}
