//! A member's declaration of where the content of a space goes stays current by itself, and says
//! nothing that nobody stated (§7.5).
mod common;
use common::{Member, Pki, WAIT};
use rtk_labels::inventory::{
    Destination, DestinationId, DestinationKind, EgressAssurance, EgressDeclaration,
    OrgEgressAttestation, OrgSignature, Placement,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{ControlPayload, Payload, PrincipalKind, Signed, TextPayload};
use rtk_sdk::{AuthorityRules, BrokerClient, Compose, Endpoint, SpaceKind, StatedModel};
use rtk_types::{
    DurationMs, EnforcementClass, Generation, HasOutcome, Outcome, RegistrationId, Seq, SpaceId,
    ThreadId,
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
    let refused = sdk
        .declare_egress(space, None, Vec::new())
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    let mut service = Destination {
        id: DestinationId([0; 16]),
        name: "example service".into(),
        kind: DestinationKind::SecretUseDestination,
        placement: Placement::Service {
            operator: Some("operator".parse().unwrap()),
            infrastructure: Some("provider".parse().unwrap()),
        },
    };
    service.id = service.expected_id().unwrap();
    let refused = sdk
        .update_egress_destinations(space, vec![], vec![service.clone()])
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    sdk.maintain_declarations().await.unwrap();
    assert!(sdk.undeclared_egress(space).await.unwrap().unwrap().never);

    let stated = vec![
        StatedModel::Provider("Example AI".into()),
        StatedModel::Local,
    ];
    let sent = sdk
        .declare_egress(space, Some(stated), Vec::new())
        .await
        .unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    let sent = sdk
        .update_egress_destinations(space, vec![], vec![service.clone()])
        .await
        .unwrap();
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
    assert!(renewed.destinations.contains(&service));
    assert!(!renewed.destinations.contains(&chat()));

    // Somebody's new word replaces the old one. No model at all is a statement too.
    let sent = sdk
        .declare_egress(space, Some(vec![]), Vec::new())
        .await
        .unwrap();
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
        .declare_egress(space, Some(vec![StatedModel::Local]), Vec::new())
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

/// What `reader` makes of the signature of `device`'s organization.
async fn signature(
    reader: &Endpoint,
    space: SpaceId,
    device: rtk_types::DeviceId,
) -> Option<OrgSignature> {
    let inventory = reader.space_inventories(space).await.unwrap();
    let members = inventory.plaintext.members;
    let view = members.into_iter().find(|m| m.device == device).unwrap();
    // The room never reads "locally enforced" for another reason, and never misses it.
    assert_eq!(
        view.assurance == Some(EgressAssurance::LocallyEnforced),
        view.org_signature == Some(OrgSignature::Counts)
    );
    view.org_signature
}

/// PRD §7.5 "Locally enforced": the organization signs once what a device it manages declares, and
/// the device renews it. Whether it counts is for each reader to find anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organizations_signature_is_renewed_and_ends_with_the_confinement_or_the_content() {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12905, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 12906, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let (sdk, reader, device) = (&alice.endpoint, &bob.endpoint, alice.device);
    let a = BrokerClient::start(sdk.clone(), broker.connector());
    let b = BrokerClient::start(reader.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = sdk
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let sent = sdk
        .declare_egress(space, Some(vec![StatedModel::Local]), Vec::new())
        .await
        .unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let (_, declared) = held(sdk, space, device).await.unwrap();
    let sign = |declaration: &EgressDeclaration| {
        let days = DurationMs::from_days(2);
        let statement =
            OrgEgressAttestation::sign_for(pki.org, declaration, pki.now(), days).unwrap();
        Signed::sign(statement, &pki.root).unwrap()
    };
    let other = sign(&EgressDeclaration {
        user_backup: true,
        ..declared.clone()
    });
    let refused = sdk.declare_egress(space, None, vec![other.clone()]).await;
    let refused = refused.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let why = refused.explanation().unwrap();
    assert!(why.contains("something else than what was signed"), "{why}");
    // One file can carry the signatures for several spaces.
    let sent = sdk
        .declare_egress(space, None, vec![other, sign(&declared)])
        .await
        .unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let reads = async |expected| {
        common::eventually(reader, || async {
            signature(reader, space, device).await == expected
        })
        .await;
    };
    // Bob knows nothing of the device's agents yet, and the member's own word stands.
    reads(Some(OrgSignature::Unconfined)).await;
    let confined = pki.posture(sdk, 3, EnforcementClass::X2).await;
    sdk.record_posture(confined.clone()).await.unwrap();
    reader.record_posture(confined).await.unwrap();
    reads(Some(OrgSignature::Counts)).await;

    // The device knows when its agents lose confinement, even before the organization
    // publishes a new posture. The same declaration and signature stay on file.
    assert_eq!(
        signature(sdk, space, device).await,
        Some(OrgSignature::Counts)
    );
    for (enforcement, expected) in [
        (EnforcementClass::X1, OrgSignature::Unconfined),
        (EnforcementClass::X2, OrgSignature::Counts),
    ] {
        sdk.state_standing(
            &a,
            rtk_identity::HostMark::new(alice.principal, Some(b"machine"), None),
            Some(rtk_identity::DeviceClasses {
                device,
                enforcement,
                unmediated_paths: Default::default(),
                wake_tier: rtk_types::WakeTier::E,
            }),
            Vec::new(),
        )
        .await
        .unwrap();
        common::eventually(sdk, || async {
            signature(sdk, space, device).await == Some(expected)
        })
        .await;
    }

    // The device renews without the organization.
    a.close().await;
    b.close().await;
    clock.advance(DurationMs::from_hours(19));
    for endpoint in [sdk, reader] {
        endpoint.apply_feeds(pki.feeds(20)).await.unwrap();
    }
    sdk.maintain_declarations().await.unwrap();
    let a = BrokerClient::start(sdk.clone(), broker.connector());
    let b = BrokerClient::start(reader.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    common::eventually(reader, || async {
        held(reader, space, device)
            .await
            .is_some_and(|(_, d)| d.issued_at > declared.issued_at)
    })
    .await;
    assert_eq!(
        signature(reader, space, device).await,
        Some(OrgSignature::Counts)
    );

    // An agent of the device got out of its confinement, and later all are confined again.
    let mediated = pki.posture(sdk, 4, EnforcementClass::X1).await;
    reader.record_posture(mediated).await.unwrap();
    reads(Some(OrgSignature::Unconfined)).await;
    let confined = pki.posture(sdk, 5, EnforcementClass::X2).await;
    reader.record_posture(confined).await.unwrap();
    reads(Some(OrgSignature::Counts)).await;

    // The member can send elsewhere, and the room sees that the organization did not sign that.
    for (removed, expected) in [
        (false, OrgSignature::OtherContent),
        (true, OrgSignature::Counts),
    ] {
        let sent = sdk.publish_notify_destination(space, chat(), removed);
        a.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
        reads(Some(expected)).await;
    }
    a.close().await;
    b.close().await;
    clock.advance(DurationMs::from_hours(30));
    assert_eq!(
        signature(reader, space, device).await,
        Some(OrgSignature::Expired)
    );
    for endpoint in [sdk, reader] {
        endpoint.apply_feeds(pki.feeds(21)).await.unwrap();
    }
    let late = sdk.declare_egress(space, None, vec![sign(&declared)]).await;
    late.unwrap();
}
