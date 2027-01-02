//! The endpoint uses the current labels evaluator with authenticated evidence (§3.4–§3.6).
mod common;
use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{AuthorityRules, BrokerClient, SpaceKind};
use rtk_types::{ConfidentialityLabel, HasOutcome, OperatingParty, Outcome};
use std::collections::BTreeSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_host_identities_survive_declaration_refresh_admission_and_restart() {
    known_host_identity_case(false).await;
}

/// PRD §3.5 input 3 / §3.8: member replacement cannot drop the broker's authenticated identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_operator_identities_reach_joiners_and_survive_restart() {
    known_host_identity_case(true).await;
}

async fn known_host_identity_case(operator: bool) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7611, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 7612, PrincipalKind::Human).await;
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
    let host: OperatingParty = "known broker operator".parse().unwrap();
    if operator {
        alice
            .endpoint
            .record_operator_statement(
                space,
                rtk_kt::sign_operator_statement(
                    rtk_kt::OperatorStatement {
                        operator: "known broker operator".into(),
                        jurisdiction: "test jurisdiction".into(),
                        independence: Default::default(),
                        client_ip_retention: "none".into(),
                        session_log_retention: "none".into(),
                        audit_log_retention: "30 days".into(),
                        delivery_record_retention: "30 days".into(),
                        link_webhook_log_retention: "30 days".into(),
                        join_request_retention: "30 days".into(),
                        call_metadata_retention: "none".into(),
                        roles: BTreeSet::new(),
                        encryption_layer: None,
                        at_rest_encryption: "encrypted disk".into(),
                        backup_retention_ms: None,
                        legal_demand_policy: "published".into(),
                        transparency_report_cadence: "annual".into(),
                        gateway_configs: vec![],
                    },
                    &pki.broker,
                )
                .unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
    }

    let recorded = alice
        .endpoint
        .publish_gateway_inventory(
            space,
            Vec::new(),
            if operator {
                BTreeSet::new()
            } else {
                BTreeSet::from([host.clone()])
            },
        )
        .await
        .unwrap();
    a.wait_accepted(recorded, WAIT).await.unwrap();
    let refreshed = alice
        .endpoint
        .refresh_egress_declaration(space)
        .await
        .unwrap();
    a.wait_accepted(refreshed, WAIT).await.unwrap();
    let mut destination = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "host credential proxy".into(),
        kind: rtk_labels::inventory::DestinationKind::CredentialProxy,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some(host),
            infrastructure: Some("proxy infrastructure".parse().unwrap()),
        },
    };
    destination.id = destination.expected_id().unwrap();
    assert_eq!(
        alice
            .endpoint
            .publish_gateway_inventory(space, vec![destination.clone()], BTreeSet::new())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "refreshing an unrelated member statement cannot erase a known host identity"
    );
    common::join(&pki, &alice, &a, &bob, space).await;
    let mut b = Some(b);
    for restart in [false, true] {
        if restart {
            b.take().expect("one restart").close().await;
            bob.reopen(&pki).await;
            bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
            broker.replay_evidence(&bob.endpoint, space).await;
            bob.endpoint.complete_resync().await.unwrap();
        }
        assert_eq!(
            bob.endpoint
                .publish_gateway_inventory(space, vec![destination.clone()], BTreeSet::new())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied,
            "the inviter's known host identities must reach the admitted member and survive restart"
        );
    }
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_cannot_raise_a_label_by_omitting_a_previously_declared_host_path() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7609, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.close().await;
    alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(1),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(alice.facts.kt[0].checkpoint.clone(), vec![])
        .await
        .unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        ConfidentialityLabel::HostConfidential
    );
    let mut statement = proxy_statement();
    for omit in [false, true] {
        if omit {
            statement.roles.clear();
        }
        alice
            .endpoint
            .record_operator_statement(
                space,
                rtk_kt::sign_operator_statement(statement.clone(), &pki.broker).unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
        let info = alice.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.label, ConfidentialityLabel::Sealed);
        assert!(info.label_text.contains("host operates credential proxy"));
        assert!(
            alice
                .endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .operator_statements
                .iter()
                .any(|statement| statement.contains("unlogged")
                    && statement.contains("Call metadata retention: \"none\"")),
            "show signed retention without claiming release-log inclusion"
        );
    }
    let mut destination = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "declared host proxy".into(),
        kind: rtk_labels::inventory::DestinationKind::CredentialProxy,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some("broker operator".parse().unwrap()),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    let declaration = rtk_labels::inventory::EgressDeclaration {
        space,
        member: alice.principal,
        device: alice.device,
        policy_generation: alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        issued_at: alice.endpoint.now(),
        refresh_interval: rtk_types::DurationMs::from_days(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: false,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: vec![],
        unknown_paths: vec![],
    };
    assert_eq!(
        alice
            .endpoint
            .publish_egress_declaration(declaration, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "a broker-declared host party cannot evade the sequenced host-export gate"
    );
}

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
    let shortfall = async || {
        alice
            .endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.as_str() == "LR-05")
    };
    assert!(shortfall().await);
    alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(1),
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
    assert!(!shortfall().await);
    // The daemon reads the broker's feeds again every few minutes. The log head in them has no
    // witness, and takes nothing from the one that has.
    let feeds = pki.feeds(1_000);
    alice.endpoint.apply_feeds(feeds).await.unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        ConfidentialityLabel::HostConfidential
    );
    // Neither does the server get to go back behind its own word because the witnesses are not
    // that far yet (§7.6).
    let mut behind = pki.feeds(1_000).statement;
    behind.kt_head.as_mut().unwrap().tree_size = 999;
    let behind = rtk_proto::Signed::sign(behind, &pki.broker).unwrap();
    let refused = alice.endpoint.apply_feeds(behind).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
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
    let grant = alice
        .endpoint
        .publish_authority(
            inventory_space,
            alice.principal,
            AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(grant, WAIT).await.unwrap();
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
        !inventory_info.label_text.contains("LR-09"),
        "an unrelated custodian does not serve the gateway's delegates"
    );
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
    let removed = alice
        .endpoint
        .publish_gateway_inventory(inventory_space, Vec::new(), BTreeSet::new())
        .await
        .unwrap();
    client.wait_accepted(removed, WAIT).await.unwrap();
    let disabled = alice
        .endpoint
        .publish_authority(inventory_space, alice.principal, AuthorityRules::default())
        .await
        .unwrap();
    client.wait_accepted(disabled, WAIT).await.unwrap();
    let waiting = alice.endpoint.space_info(inventory_space).await.unwrap();
    if waiting.epoch == inventory_info.epoch {
        assert_eq!(
            waiting.label,
            ConfidentialityLabel::Sealed,
            "a stronger label waits for the MLS epoch"
        );
        let preflight = alice
            .endpoint
            .evaluate_preflight(
                inventory_space,
                rtk_policy::OperationRequest::new(
                    "send",
                    rtk_codec::to_vec(&"new content").unwrap(),
                ),
                rtk_explain::preflight::ActionKind::Send(
                    rtk_wake::WakeRequest::new(rtk_types::WakeLevel::None, []).unwrap(),
                ),
                true,
                None,
            )
            .await
            .unwrap();
        assert!(
            preflight
                .combinations
                .not_evaluated
                .iter()
                .any(|id| id == "PC-13")
        );
        // Background MLS maintenance can complete between these independent reads.
        // The decision is checked against the checkpoint carried by its own snapshot.
        let epoch = preflight.labels.history.current_position().unwrap().epoch.0;
        assert!(epoch >= inventory_info.epoch);
        assert_eq!(
            preflight.labels.decision.label,
            if epoch == inventory_info.epoch {
                ConfidentialityLabel::Sealed
            } else {
                ConfidentialityLabel::HostConfidential
            },
            "preflight uses the epoch barrier of its own snapshot"
        );
    }
    common::eventually(&alice.endpoint, || async {
        let current = alice.endpoint.space_info(inventory_space).await.unwrap();
        current.epoch > inventory_info.epoch
            && current.label == ConfidentialityLabel::HostConfidential
    })
    .await;
    let team = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let known_host: OperatingParty = "known broker operator".parse().unwrap();
    let host_parties = BTreeSet::from([known_host.clone()]);
    let mut gateway = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "independent gateway".into(),
        kind: rtk_labels::inventory::DestinationKind::Gateway,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some("independent gateway operator".parse().unwrap()),
            infrastructure: Some("independent gateway account".parse().unwrap()),
        },
    };
    gateway.id = gateway.expected_id().unwrap();
    let declaration = alice
        .endpoint
        .publish_gateway_inventory(team, vec![gateway.clone()], host_parties.clone())
        .await
        .unwrap();
    client.wait_accepted(declaration, WAIT).await.unwrap();
    gateway.placement = rtk_labels::inventory::Placement::Service {
        operator: Some(known_host),
        infrastructure: None,
    };
    gateway.id = gateway.expected_id().unwrap();
    assert_eq!(
        alice
            .endpoint
            .publish_gateway_inventory(team, vec![gateway], host_parties)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "known host identities do not block an independent service, while actual host placement remains forbidden"
    );
    // PRD §3.5 input 3: a member's replaced declaration is current evidence, not an
    // irrevocable authority to classify every other member's operator forever.
    let refresh = alice
        .endpoint
        .publish_gateway_inventory(team, vec![], BTreeSet::new())
        .await
        .unwrap();
    client.wait_accepted(refresh, WAIT).await.unwrap();
    let mut independent = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "corrected independent service".into(),
        kind: rtk_labels::inventory::DestinationKind::Gateway,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some("known broker operator".parse().unwrap()),
            infrastructure: None,
        },
    };
    independent.id = independent.expected_id().unwrap();
    let corrected = alice
        .endpoint
        .publish_gateway_inventory(team, vec![independent], BTreeSet::new())
        .await
        .unwrap();
    client.wait_accepted(corrected, WAIT).await.unwrap();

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_broker_observations_apply_to_existing_and_future_spaces_after_restart() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 7613, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.close().await;
    alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(1),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(alice.facts.kt[0].checkpoint.clone(), vec![])
        .await
        .unwrap();
    let before = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(before).await.unwrap().label,
        ConfidentialityLabel::HostConfidential
    );
    let mut statement = rtk_kt::OperatorStatement {
        operator: "monitored broker operator".into(),
        jurisdiction: "test jurisdiction".into(),
        independence: Default::default(),
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "30 days".into(),
        delivery_record_retention: "30 days".into(),
        link_webhook_log_retention: "30 days".into(),
        join_request_retention: "30 days".into(),
        call_metadata_retention: "none".into(),
        roles: BTreeSet::from([rtk_kt::OperatorRole::Proxy]),
        encryption_layer: None,
        at_rest_encryption: "encrypted disk".into(),
        backup_retention_ms: None,
        legal_demand_policy: "published".into(),
        transparency_report_cadence: "annual".into(),
        gateway_configs: vec![],
    };
    for clear in [false, true] {
        if clear {
            statement.roles.clear();
            statement.at_rest_encryption = "none".into();
            statement.backup_retention_ms = Some(0);
        }
        alice
            .endpoint
            .record_broker_operator_statement(
                rtk_kt::sign_operator_statement(statement.clone(), &pki.broker).unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
    }
    let after = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    for restart in [false, true] {
        if restart {
            alice.reopen(&pki).await;
        }
        for space in [before, after] {
            let info = alice.endpoint.space_info(space).await.unwrap();
            assert_eq!(info.label, ConfidentialityLabel::Sealed);
            assert!(info.label_text.contains("host operates credential proxy"));
            assert!(
                info.label_text
                    .contains("operator statement /v1/operator-statement")
            );
            let inventory = alice.endpoint.space_inventories(space).await.unwrap();
            let unknown = &inventory.combinations.not_evaluated;
            assert!(unknown.iter().any(|id| id == "PC-80"));
            assert!(!unknown.iter().any(|id| id == "PC-02"));
            let facts = inventory.operator_statements.join(" ");
            assert!(facts.contains("§19 storage: unqualified"), "{facts}");
            assert!(
                facts.contains(r#"encryption layer unknown, method "none""#),
                "{facts}"
            );
            assert!(
                facts.contains("file associations for up to 0 days after deletion"),
                "{facts}"
            );
            assert!(!facts.contains("encrypted disk"), "{facts}");
            assert!(
                inventory
                    .operator_statements
                    .iter()
                    .any(|s| s.contains("unlogged"))
            );
            assert!(
                inventory
                    .combinations
                    .reductions
                    .iter()
                    .any(|r| r.id.as_str() == "LR-19"),
                "actual SC-3 custody must retain its residual label"
            );
        }
    }
}

/// PRD §3.5 input 3 / §7.5: removing a member ends its authority to name host parties.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_departed_members_host_assertions_do_not_classify_current_destinations() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10961, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10962, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let party: OperatingParty = "member-asserted operator".parse().unwrap();
    let id = bob
        .endpoint
        .publish_gateway_inventory(space, vec![], BTreeSet::from([party.clone()]))
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let mut destination = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "independent service".into(),
        kind: rtk_labels::inventory::DestinationKind::Gateway,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some(party),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    assert_eq!(
        alice
            .endpoint
            .publish_gateway_inventory(space, vec![destination.clone()], BTreeSet::new())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let removal = alice
        .endpoint
        .remove_device(space, bob.device)
        .await
        .unwrap();
    a.wait_accepted(removal, WAIT).await.unwrap();
    let corrected = alice
        .endpoint
        .publish_gateway_inventory(space, vec![destination], BTreeSet::new())
        .await
        .unwrap();
    a.wait_accepted(corrected, WAIT).await.unwrap();
    a.close().await;
    b.close().await;
}

/// PRD §7.5/§3.5: an inviter cannot attribute its signed declaration to another member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_snapshot_declaration_is_refused_before_import_and_a_valid_welcome_can_retry() {
    use rtk_crypto::KeyStore;
    use rtk_labels::inventory::EgressDeclaration;
    use rtk_proto::Signed;
    use rtk_types::{DurationMs, Seq};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 11201, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 11202, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        other => panic!("unexpected invitation decision: {other:?}"),
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut forged = welcome.clone();
    forged
        .invitation
        .statement
        .label_snapshot
        .declarations
        .push((
            Seq(0),
            Signed::sign(
                EgressDeclaration {
                    space,
                    member: bob.principal,
                    device: alice.device,
                    policy_generation: welcome.invitation.statement.policy.generation,
                    issued_at: pki.now(),
                    refresh_interval: DurationMs::from_days(1),
                    destinations: vec![],
                    persists_plaintext_to_disk: false,
                    user_backup: false,
                    backup_includes_custodian_keys: false,
                    unmediated_paths: vec![],
                    unknown_paths: vec![],
                },
                &key,
            )
            .unwrap(),
        ));
    forged.invitation = Signed::sign(forged.invitation.statement, &key).unwrap();
    assert_eq!(
        bob.endpoint
            .accept_welcome(forged)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    let database = rusqlite::Connection::open(&bob.db).unwrap();
    let rows: i64 = database
        .query_row(
            "SELECT COUNT(*) FROM sdk_records WHERE kind='egress-sequenced'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0, "no forged assertion survives the refused Welcome");
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    let id = alice
        .endpoint
        .send_text(space, info.main_thread, "after refused snapshot".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let visible = bob
        .endpoint
        .visible_message(alice.endpoint.sent_ref(id).await.unwrap())
        .await
        .unwrap();
    assert!(
        matches!(visible.payload, rtk_proto::Payload::Text(ref text) if text.text == "after refused snapshot")
    );
    a.close().await;
    b.close().await;
}

/// PRD §3.5/§7.5: invalid legacy assertions are isolated rather than stalling a space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_declarations_with_a_mismatched_or_unknown_member_do_not_stall_the_space() {
    use rtk_crypto::KeyStore;
    use rtk_labels::inventory::EgressDeclaration;
    use rtk_proto::Signed;
    use rtk_types::{DurationMs, PrincipalId, Seq};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 11203, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 11204, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let database = rusqlite::Connection::open(&alice.db).unwrap();
    for (index, member) in [bob.principal, PrincipalId::from_bytes([0; 16])]
        .into_iter()
        .enumerate()
    {
        let info = alice.endpoint.space_info(space).await.unwrap();
        let signed = Signed::sign(
            EgressDeclaration {
                space,
                member,
                device: alice.device,
                policy_generation: info.policy_generation,
                issued_at: pki.now(),
                refresh_interval: DurationMs::from_days(1),
                destinations: vec![],
                persists_plaintext_to_disk: false,
                user_backup: false,
                backup_includes_custodian_keys: false,
                unmediated_paths: vec![],
                unknown_paths: vec![],
            },
            &key,
        )
        .unwrap();
        database
            .execute(
                "INSERT INTO sdk_records(kind,key,value) VALUES ('egress-sequenced',?1,?2)
             ON CONFLICT(kind,key) DO UPDATE SET value=excluded.value",
                rusqlite::params![
                    [space.as_bytes().as_slice(), alice.device.as_bytes()].concat(),
                    rtk_codec::to_vec(&(Seq(0), signed)).unwrap()
                ],
            )
            .unwrap();
        assert!(
            alice
                .endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .declarations
                .is_empty()
        );
        alice
            .endpoint
            .record_member_embedded_sequencer(index == 0)
            .await
            .unwrap();
        let id = alice
            .endpoint
            .send_text(
                space,
                info.main_thread,
                format!("after invalid legacy assertion {index}"),
            )
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let reference = alice.endpoint.sent_ref(id).await.unwrap();
        assert_eq!(
            alice.endpoint.space_info(space).await.unwrap().cursor,
            reference.seq
        );
        assert_eq!(
            alice
                .endpoint
                .history_entry(reference)
                .await
                .unwrap()
                .unwrap()
                .status,
            rtk_sdk::HistoryStatus::Own
        );
    }
    a.close().await;
}

fn proxy_statement() -> rtk_kt::OperatorStatement {
    rtk_kt::OperatorStatement {
        operator: "broker operator".into(),
        jurisdiction: "test jurisdiction".into(),
        independence: Default::default(),
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "30 days".into(),
        delivery_record_retention: "30 days".into(),
        link_webhook_log_retention: "30 days".into(),
        join_request_retention: "30 days".into(),
        call_metadata_retention: "none".into(),
        roles: BTreeSet::from([rtk_kt::OperatorRole::Proxy]),
        encryption_layer: None,
        at_rest_encryption: "encrypted disk".into(),
        backup_retention_ms: None,
        legal_demand_policy: "published".into(),
        transparency_report_cadence: "annual".into(),
        gateway_configs: vec![],
    }
}

/// §18.7. A prior partner is neither a route dependency nor an admission requirement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retired_operator_cannot_veto_a_local_join() {
    retired_operator_join(false).await;
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legacy_invitation_imports_only_the_known_operator() {
    retired_operator_join(true).await;
}

async fn retired_operator_join(legacy: bool) {
    let pki = common::system_pki();
    let other = pki.separate_org(9);
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 11211, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 11212, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let home = &alice.endpoint;
    let space = home
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let partner = other.connection("127.0.0.1:9443".parse().unwrap(), vec![1; 32]);
    home.trust_partners(Some(pki.partners(vec![partner])))
        .await
        .unwrap();
    let old = rtk_kt::sign_operator_statement(
        rtk_kt::OperatorStatement {
            operator: "retired operator".into(),
            ..proxy_statement()
        },
        &other.broker,
    )
    .unwrap();
    home.record_operator_statement(space, old.clone(), None, None)
        .await
        .unwrap();
    home.trust_partners(None).await.unwrap();
    let local = rtk_kt::sign_operator_statement(
        rtk_kt::OperatorStatement {
            operator: "current operator".into(),
            roles: BTreeSet::new(),
            ..proxy_statement()
        },
        &pki.broker,
    )
    .unwrap();
    let expected = if legacy {
        // Only the signed invitation knows the current operator. Ignoring
        // the whole legacy snapshot would therefore lose it.
        let snapshot = rtk_sdk::LabelStateSnapshot {
            operator_statements: vec![old.clone(), local],
            ..Default::default()
        };
        #[cfg(feature = "test-support")]
        home.use_legacy_invitation_labels(space, snapshot.clone())
            .await
            .unwrap();
        snapshot
    } else {
        home.record_broker_operator_statement(local, None, None)
            .await
            .unwrap();
        rtk_sdk::LabelStateSnapshot::default()
    };
    let invitation = home.invite(space, bob.principal).await.unwrap();
    assert_eq!(invitation.statement.label_snapshot, expected);
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        other => panic!("unexpected invitation decision: {other:?}"),
    };
    home.prepare_introductions(&a, None, space, bob.principal)
        .await
        .unwrap();
    let pending = home.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    bob.endpoint
        .accept_welcome(home.welcome(pending).await.unwrap())
        .await
        .unwrap();
    for (endpoint, expect_current) in [(&bob.endpoint, true), (home, !legacy)] {
        let inventory = endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .operator_statements
            .join(" ");
        assert_eq!(
            inventory.contains("current operator"),
            expect_current,
            "{inventory}"
        );
        assert!(!inventory.contains("retired operator"), "{inventory}");
        assert!(
            !endpoint
                .space_info(space)
                .await
                .unwrap()
                .label_text
                .contains("host operates credential proxy")
        );
    }
    let refused = bob
        .endpoint
        .record_operator_statement(space, old, None, None)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SignatureInvalid);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_shared_direct_epoch_earns_host_confidential_on_both_devices() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7691, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7692, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    for person in [&alice, &bob] {
        person
            .endpoint
            .verify_client_release(
                common::release::reviewed(1),
                common::release::update(1, pki.now(), &[1, 2]),
                0,
            )
            .await
            .unwrap();
        person
            .endpoint
            .apply_kt_checkpoint(pki.kt_current(person.principal).checkpoint, vec![])
            .await
            .unwrap();
    }
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    for person in [&alice, &bob] {
        let info = person.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.members, [alice.principal, bob.principal].into());
        assert_eq!(info.epoch, 1);
        assert_eq!(
            info.label,
            ConfidentialityLabel::HostConfidential,
            "{}",
            info.label_text
        );
    }

    // The answer about the guarantee is the label's own computation (§3.4, path 4): unknown while
    // somebody's declaration is missing, and then as far as declared, with the declarations' age.
    let name = rtk_labels::basis::NO_HOST_PATH;
    let undeclared = alice.endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(undeclared.conditions.get(name), None);
    assert!(
        undeclared.bases[name]
            .seen
            .contains(&bob.device.to_string())
    );
    for (person, client) in [(&alice, &a), (&bob, &b)] {
        let declaration = rtk_labels::inventory::EgressDeclaration {
            space,
            member: person.principal,
            device: person.device,
            policy_generation: person
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .policy_generation,
            issued_at: person.endpoint.now(),
            refresh_interval: rtk_types::DurationMs::from_days(1),
            destinations: vec![],
            persists_plaintext_to_disk: false,
            user_backup: false,
            backup_includes_custodian_keys: false,
            unmediated_paths: vec![],
            unknown_paths: vec![],
        };
        let sent = person
            .endpoint
            .publish_egress_declaration(declaration, None)
            .await
            .unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
    }
    for person in [&alice, &bob] {
        // Both declarations are here, and still nobody has the server's own statement.
        common::eventually(&person.endpoint, || async {
            let seen = person.endpoint.checked_conditions(space).await.unwrap();
            seen.bases[name].seen.contains("signed statement")
                && !seen.conditions.contains_key(name)
        })
        .await;
        let statement = rtk_kt::OperatorStatement {
            roles: BTreeSet::new(),
            ..proxy_statement()
        };
        person
            .endpoint
            .record_operator_statement(
                space,
                rtk_kt::sign_operator_statement(statement, &pki.broker).unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
        let info = person.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.label, ConfidentialityLabel::HostConfidential);
        let seen = person.endpoint.checked_conditions(space).await.unwrap();
        assert_eq!(seen.conditions.get(name), Some(&true));
        let basis = &seen.bases[name];
        assert!(basis.seen.starts_with("as far as declared"), "{basis}");
        assert!(basis.age.is_some());
    }
    // The host names a service of its own: the label and the answer fall together.
    alice
        .endpoint
        .record_operator_statement(
            space,
            rtk_kt::sign_operator_statement(proxy_statement(), &pki.broker).unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    let seen = alice.endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(seen.conditions.get(name), Some(&false));
    a.close().await;
    b.close().await;
}
