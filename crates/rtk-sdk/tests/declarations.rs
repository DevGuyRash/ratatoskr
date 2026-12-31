//! A member's declaration of where the content of a space goes stays current by itself, and says
//! nothing that nobody stated (§7.5).
mod common;
use common::{Member, Pki, WAIT};
use rtk_labels::inventory::{
    Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{ControlPayload, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{AuthorityRules, BrokerClient, Compose, Endpoint, SpaceKind, StatedModel};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Outcome, RegistrationId, Seq, SpaceId, ThreadId,
};
use std::sync::Arc;

fn text(space: SpaceId, thread: ThreadId, text: &str) -> Compose {
    Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    )
}

/// What the space holds of `device`, with its place in the space's order.
async fn held(
    endpoint: &Endpoint,
    space: SpaceId,
    device: rtk_types::DeviceId,
) -> Option<(Seq, EgressDeclaration)> {
    let inventory = endpoint.space_inventories(space).await.unwrap();
    inventory
        .declarations
        .into_iter()
        .find(|(_, signed)| signed.statement.device == device)
        .map(|(seq, signed)| (seq, signed.statement))
}

fn models(declaration: &EgressDeclaration) -> Vec<String> {
    declaration
        .destinations
        .iter()
        .filter(|destination| matches!(destination.kind, DestinationKind::ModelProvider { .. }))
        .map(|destination| destination.name.clone())
        .collect()
}

fn chat() -> Destination {
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: "team chat".into(),
        kind: DestinationKind::Notify {
            platform: "slack".into(),
            event_types: Default::default(),
        },
        placement: Placement::Service {
            operator: Some("chat operator".parse().unwrap()),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    destination
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declaration_is_renewed_from_what_still_runs_and_keeps_what_was_stated() {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12901, PrincipalKind::Human).await;
    let sdk = &alice.endpoint;
    let client = BrokerClient::start(sdk.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = sdk
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();

    // Nobody stated anything, so nothing is claimed for them.
    let missing = sdk.undeclared_egress(space).await.unwrap().unwrap();
    assert!(missing.never);
    let refused = sdk.declare_egress(space, None).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    sdk.maintain_declarations().await.unwrap();
    assert!(sdk.undeclared_egress(space).await.unwrap().unwrap().never);

    let stated = vec![
        StatedModel::Provider("Example AI".into()),
        StatedModel::Local,
    ];
    let sent = sdk.declare_egress(space, Some(stated)).await.unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    let info = sdk.space_info(space).await.unwrap();
    let registered = rtk_sdk::BridgeDeclaration {
        registration: RegistrationId::from_bytes([3; 16]),
        generation: Generation(1),
        space,
        registrant: alice.principal,
        device: alice.device,
        destination: chat(),
        expires: pki.now().saturating_add(DurationMs::from_hours(1)),
        approval_text: "team chat".into(),
    };
    let announced = sdk
        .send(Compose::new(
            space,
            info.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: rtk_sdk::NOTIFY_CONTROL.into(),
                body: rtk_codec::to_vec(&registered).unwrap(),
            }),
        ))
        .await
        .unwrap();
    client.wait_accepted(announced, WAIT).await.unwrap();
    let sent = sdk
        .publish_notify_destination(space, chat(), false)
        .await
        .unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    common::eventually(sdk, || async {
        held(sdk, space, alice.device)
            .await
            .is_some_and(|(_, d)| d.destinations.contains(&chat()))
    })
    .await;
    assert_eq!(sdk.undeclared_egress(space).await.unwrap(), None);
    let (_, first) = held(sdk, space, alice.device).await.unwrap();
    client.close().await;

    // Half of its interval has not passed: nothing to write.
    clock.advance(DurationMs::from_hours(11));
    sdk.apply_feeds(pki.feeds(20)).await.unwrap();
    sdk.maintain_declarations().await.unwrap();
    assert!(common::exported_messages(&alice, space).await.is_empty());

    // Three quarters have, and the registration ended meanwhile.
    clock.advance(DurationMs::from_hours(8));
    sdk.apply_feeds(pki.feeds(21)).await.unwrap();
    sdk.maintain_declarations().await.unwrap();
    sdk.maintain_declarations().await.unwrap();
    let client = BrokerClient::start(sdk.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    common::eventually(sdk, || async {
        held(sdk, space, alice.device)
            .await
            .is_some_and(|(_, d)| d.issued_at > first.issued_at)
    })
    .await;
    let (_, renewed) = held(sdk, space, alice.device).await.unwrap();
    assert_eq!(models(&renewed), models(&first));
    assert_eq!(models(&renewed).len(), 2);
    assert!(!renewed.destinations.contains(&chat()));

    // Somebody's new word replaces the old one. No model at all is a statement too.
    let sent = sdk.declare_egress(space, Some(vec![])).await.unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    common::eventually(sdk, || async {
        held(sdk, space, alice.device)
            .await
            .is_some_and(|(_, d)| models(&d).is_empty())
    })
    .await;
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_policy_change_the_declaration_goes_out_before_what_the_device_says() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12903, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 12904, PrincipalKind::Human).await;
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
    let sent = bob
        .endpoint
        .declare_egress(space, Some(vec![StatedModel::Local]))
        .await
        .unwrap();
    b.wait_accepted(sent, WAIT).await.unwrap();
    // Alice declared nothing and is never made to.
    let granted = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(granted, WAIT).await.unwrap();
    let generation = alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    common::eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(space).await.unwrap();
        info.policy_generation == generation
    })
    .await;
    let missing = bob.endpoint.undeclared_egress(space).await.unwrap();
    assert!(!missing.unwrap().never);

    let info = bob.endpoint.space_info(space).await.unwrap();
    let said = bob
        .endpoint
        .send(text(space, info.main_thread, "after the change"))
        .await
        .unwrap();
    let said = b.wait_accepted(said, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= said
    })
    .await;
    let (seq, renewed) = held(&alice.endpoint, space, bob.device).await.unwrap();
    assert!(seq < said, "{seq:?} {said:?}");
    assert_eq!(renewed.policy_generation, generation);
    assert_eq!(models(&renewed), ["local model"]);
    assert!(held(&alice.endpoint, space, alice.device).await.is_none());
    a.close().await;
    b.close().await;
}
