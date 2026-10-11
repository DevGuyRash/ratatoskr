//! The endpoint uses the current labels evaluator with authenticated evidence (§3.4–§3.6).
mod common;
use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{AuthorityRules, BrokerClient, SpaceKind};
use rtk_types::{ConfidentialityLabel, HasOutcome, OperatingParty, Outcome};
use std::collections::BTreeSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_endpoint_label_tracks_witnessed_kt_and_current_host_export_policy() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7601, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        ConfidentialityLabel::Sealed,
        "a broker feed head supplies no independent-witness evidence"
    );
    alice
        .endpoint
        .verify_client_release(
            common::release::trust(),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(alice.facts.kt[0].checkpoint.clone(), Vec::new())
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        ConfidentialityLabel::HostConfidential
    );
    let inventory_space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .space_info(inventory_space)
            .await
            .unwrap()
            .label,
        ConfidentialityLabel::HostConfidential
    );
    let host_operator: OperatingParty = "default-build host".parse().unwrap();
    let mut destination = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "default-build gateway".into(),
        kind: rtk_labels::inventory::DestinationKind::Gateway,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some(host_operator.clone()),
            infrastructure: Some("default-build host account".parse().unwrap()),
        },
    };
    destination.id = destination.expected_id().unwrap();
    let mut destinations = vec![destination];
    for (name, kind) in [
        (
            "default-build custodian operator",
            rtk_labels::inventory::DestinationKind::SecretCustodian {
                class: rtk_types::CustodianClass::Sc3,
            },
        ),
        (
            "default-build A2A adapter",
            rtk_labels::inventory::DestinationKind::Bridge {
                mode: rtk_proto::BridgeMode::Mirror,
                platform: "A2A".into(),
            },
        ),
    ] {
        let mut destination = rtk_labels::inventory::Destination {
            id: rtk_labels::inventory::DestinationId([0; 16]),
            name: name.into(),
            kind,
            placement: rtk_labels::inventory::Placement::Service {
                operator: Some("independent operator".parse().unwrap()),
                infrastructure: Some("independent account".parse().unwrap()),
            },
        };
        destination.id = destination.expected_id().unwrap();
        destinations.push(destination);
    }
    let inventory = alice
        .endpoint
        .publish_gateway_inventory(
            inventory_space,
            destinations,
            BTreeSet::from([host_operator]),
        )
        .await
        .unwrap();
    client.wait_accepted(inventory, WAIT).await.unwrap();
    let inventory_info = alice.endpoint.space_info(inventory_space).await.unwrap();
    assert_eq!(inventory_info.label, ConfidentialityLabel::Sealed);
    assert!(
        inventory_info
            .label_text
            .contains("host-operated default-build gateway")
    );
    for recipient in [
        "Members declare that content in this space reaches:",
        "default-build gateway",
        "default-build custodian operator",
        "A2A workspace \"default-build A2A adapter\" via mirror bridge",
    ] {
        assert!(
            inventory_info.label_text.contains(recipient),
            "missing {recipient}"
        );
    }
    let team = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .publish_authority(
                team,
                alice.principal,
                AuthorityRules {
                    host_exports: true,
                    ..Default::default()
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "the Team template's host-confidential floor cannot be relaxed by a host export grant"
    );
    let id = alice
        .endpoint
        .publish_authority(
            space,
            alice.principal,
            AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert!(
        info.label_text.contains("host-readable exports"),
        "the current host-readable path must be explained"
    );
    client.close().await;
}
