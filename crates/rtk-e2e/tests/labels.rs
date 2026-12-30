//! PRD §3.5, §7.5 and §25 C1 through the real daemon, broker and local API, including restart.
#![cfg(unix)]
mod support;
use rtk_api::{dto::*, ops};
use rtk_labels::{
    inventory::{Destination, DestinationId, DestinationKind, EgressDeclaration, Placement},
    labels::{AdmissionPolicy, SpaceLabelPolicy},
};
use rtk_types::{DurationMs, Generation, Outcome, RequestId};
use std::collections::BTreeSet;
use support::{Daemon, completed};

/// PRD §7.10/§25 C1: a failed retirement pass stays visible and retryable without
/// taking down the endpoint or preventing its local API from becoming ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_maintenance_pass_keeps_the_daemon_ready_and_reports_retirement_overdue() {
    let mut daemon =
        Daemon::start_with_failpoints("endpoint.maintain_disclosure_details=error").await;
    tokio::time::timeout(support::WAIT, async {
        loop {
            let status = completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await);
            assert!(status.running.contains(&DaemonRole::Endpoint));
            assert!(status.running.contains(&DaemonRole::Custodian));
            assert!(
                daemon
                    .process
                    .as_mut()
                    .unwrap()
                    .child
                    .try_wait()
                    .unwrap()
                    .is_none()
            );
            if status.retirement_overdue {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("a failed pass must be reported by the ready daemon");
    // A second request proves the process remains available after reporting the failure.
    assert!(completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await).retirement_overdue);
    assert!(
        daemon
            .process
            .as_mut()
            .unwrap()
            .child
            .try_wait()
            .unwrap()
            .is_none()
    );
}

fn destination(name: &str) -> Destination {
    let mut value = Destination {
        id: DestinationId([0; 16]),
        name: name.into(),
        kind: DestinationKind::ModelProvider {
            fallback: false,
            speech_or_realtime: false,
        },
        placement: Placement::EndpointLocal,
    };
    value.id = value.expected_id().unwrap();
    value
}
async fn inventory(daemon: &Daemon, space: rtk_types::SpaceId) -> SpaceInventoryResult {
    completed(
        daemon
            .call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    )
}
async fn policy(
    daemon: &Daemon,
    space: rtk_types::SpaceId,
    generation: Generation,
    policy: SpaceLabelPolicy,
) -> Committed {
    completed(
        daemon
            .call::<ops::SpaceLabelsSet>(&LabelPolicyRequest {
                space,
                if_generation: generation,
                policy: Rce::new(&policy).unwrap(),
            })
            .await,
    )
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_labels_keep_history_and_enforce_signed_destination_policy_after_restart() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let space = up.solo.space;
    let evidence = daemon
        .evidence_case(
            "daemon label history, declarations and typed destination refusals",
            &["core.typed-outcomes"],
        )
        .await;
    let initial = inventory(&daemon, space).await;
    assert!(
        initial
            .history
            .decode()
            .unwrap()
            .render()
            .contains("sealed since epoch 0")
    );
    let roster = initial.roster.decode().unwrap();
    assert_eq!(roster.members.len(), 1);
    assert_eq!(roster.members[0].certificate.device, up.device);
    assert_eq!(roster.members[0].admission.path, "creator");
    assert_eq!(roster.members[0].admission.admitted_at.0, 0);
    assert_eq!(initial.declarations[0].freshness, "missing");
    let first = policy(
        &daemon,
        space,
        Generation(1),
        SpaceLabelPolicy {
            admission: AdmissionPolicy::Open,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await).label,
        rtk_types::ConfidentialityLabel::OpenSealed
    );
    let next = policy(
        &daemon,
        space,
        first.generation,
        SpaceLabelPolicy::default(),
    )
    .await;
    let allowed = destination("local model");
    let mut declaration = EgressDeclaration {
        space,
        member: up.principal,
        device: up.device,
        policy_generation: next.generation,
        issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
        refresh_interval: DurationMs::from_days(1),
        destinations: Vec::new(),
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    };
    // The daemon and the test harness can have different diagnostics builds.
    // Read the actual local destination before restricting the space.
    completed(
        daemon
            .call::<ops::EgressPublish>(&EgressPublishRequest {
                space,
                declaration: Rce::new(&declaration).unwrap(),
                org_attestation: None,
            })
            .await,
    );
    let initial = inventory(&daemon, space).await;
    let recorded = initial.egress_declarations[0].declaration.decode().unwrap();
    let [logs] = recorded.statement.destinations.as_slice() else {
        panic!("expected only local diagnostics");
    };
    assert_eq!(logs.kind, DestinationKind::Telemetry);
    assert_eq!(logs.placement, Placement::EndpointLocal);
    assert_eq!(logs.id, logs.expected_id().unwrap());
    let approved = policy(
        &daemon,
        space,
        next.generation,
        SpaceLabelPolicy {
            approved_destinations: Some(BTreeSet::from([allowed.id, logs.id])),
            ..Default::default()
        },
    )
    .await;
    declaration.policy_generation = approved.generation;
    declaration.issued_at = rtk_env::Clock::now(&rtk_env::SystemClock);
    declaration.destinations.push(allowed.clone());
    completed(
        daemon
            .call::<ops::EgressPublish>(&EgressPublishRequest {
                space,
                declaration: Rce::new(&declaration).unwrap(),
                org_attestation: None,
            })
            .await,
    );
    let mut refused = declaration.clone();
    refused
        .destinations
        .push(destination("unapproved fallback"));
    let reply = daemon
        .call::<ops::EgressPublish>(&EgressPublishRequest {
            space,
            declaration: Rce::new(&refused).unwrap(),
            org_attestation: None,
        })
        .await;
    assert!(matches!(
        reply.reply,
        Reply::Reported {
            outcome: Outcome::NotAdmitted,
            ..
        }
    ));
    let before = inventory(&daemon, space).await;
    assert!(before.declared_destinations.contains("local model (1)"));
    assert_eq!(before.declarations[0].freshness, "current");
    let signed = before.egress_declarations[0].declaration.decode().unwrap();
    signed
        .verify(&roster.members[0].certificate.device_key)
        .unwrap();
    assert_eq!(signed.statement.destinations[0].id, allowed.id);
    assert_eq!(
        before.declarations[0].assurance.as_deref(),
        Some("declared")
    );
    let history = before.history.decode().unwrap();
    assert!(
        history
            .ranges()
            .iter()
            .any(|r| r.decision.label == rtk_types::ConfidentialityLabel::OpenSealed)
    );
    assert!(!history.ranges().is_empty());
    daemon.restart().await;
    let after = inventory(&daemon, space).await;
    assert_eq!(
        after.history.decode().unwrap(),
        history,
        "restart cannot replace earlier ranges with the current label"
    );
    assert_eq!(
        after.roster.decode().unwrap().members[0].admission,
        roster.members[0].admission
    );
    let view = completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    for line in [
        "Members declare that content in this space reaches:",
        "Objects shared outside this space:",
        "open-sealed",
    ] {
        assert!(
            view.label_text.contains(line),
            "missing {line}: {}",
            view.label_text
        );
    }
    evidence.passed();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operational_bundle_settings_change_real_daemon_exports_after_restart() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(up.solo.space),
                cursor: None,
                limit: 100,
            })
            .await,
    );
    let thread = threads.items[0].thread;
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../rtk-api/tests/golden/requests.json")).unwrap();
    for index in 1..=3 {
        let mut request: MessageSendRequest =
            serde_json::from_value(corpus["message.send"].clone()).unwrap();
        request.space = up.solo.space;
        request.thread = Some(thread);
        request.text = format!("bundle item {index}");
        request.idempotency_key = RequestId::from_bytes([index; 16]);
        assert!(matches!(
            daemon.call::<ops::MessageSend>(&request).await.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ));
    }
    tokio::time::timeout(support::WAIT, async {
        loop {
            let found = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(up.solo.space),
                        query: "bundle item".into(),
                        page: PageRequest {
                            space: Some(up.solo.space),
                            cursor: None,
                            limit: 10,
                        },
                    })
                    .await,
            );
            if found.items.len() == 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("three messages were sequenced before export");
    let current = completed(daemon.call::<ops::ConfigGet>(&Empty {}).await);
    let mut document: toml::Value = toml::from_str(&current.toml).unwrap();
    document["operational"]["bundle-max-items"] = toml::Value::Integer(1);
    let changed = completed(
        daemon
            .call::<ops::ConfigSet>(&ConfigDocument {
                toml: toml::to_string(&document).unwrap(),
            })
            .await,
    );
    assert!(changed.restart_required);
    daemon.restart().await;
    let config = completed(daemon.call::<ops::ConfigGet>(&Empty {}).await);
    assert!(!config.restart_required);
    let configured = rtkd_core::config::DaemonConfig::from_toml(&config.toml).unwrap();
    assert_eq!(configured.operational().bundle_max_items, 1);
    let evidence = daemon
        .evidence_case(
            "daemon operational configuration and bounded bundle export",
            &["core.typed-outcomes"],
        )
        .await;
    let mut invalid: toml::Value = toml::from_str(&config.toml).unwrap();
    invalid["operational"]["ingest-body-max-size"] = toml::Value::Integer(25 * 1024 * 1024 + 1);
    let refused = daemon
        .call::<ops::ConfigSet>(&ConfigDocument {
            toml: toml::to_string(&invalid).unwrap(),
        })
        .await;
    assert!(matches!(
        refused.reply,
        Reply::Reported {
            outcome: Outcome::BoundViolated {
                parameter: rtk_types::Param::IngestBodyMaxSize
            },
            ..
        }
    ));
    assert_eq!(
        completed(daemon.call::<ops::ConfigGet>(&Empty {}).await).toml,
        config.toml,
        "a refused configuration is never persisted"
    );
    let exports = completed(
        daemon
            .call::<ops::BundleExport>(&BundleExportRequest {
                spaces: vec![up.solo.space],
                after: None,
                include_outbox: false,
                cursor: None,
                qr: false,
            })
            .await,
    );
    assert!(
        exports.items.len() >= 3,
        "one-item setting must split the actual export"
    );
    evidence.passed();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operational_network_limits_affect_the_daemon_after_configuration_restart() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let current = completed(daemon.call::<ops::ConfigGet>(&Empty {}).await);
    let mut document: toml::Value = toml::from_str(&current.toml).unwrap();
    document["operational"]["response-body-read-max"] = toml::Value::Integer(1);
    completed(
        daemon
            .call::<ops::ConfigSet>(&ConfigDocument {
                toml: toml::to_string(&document).unwrap(),
            })
            .await,
    );
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let response = daemon
        .call::<ops::SpaceInventory>(&SpaceRequest {
            space: up.solo.space,
        })
        .await;
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: Outcome::BoundViolated {
                    parameter: rtk_types::Param::ResponseBodyReadMax
                },
                ..
            }
        ),
        "the configured read cap must reach the real HTTPS connector: {response:?}"
    );
    completed(
        daemon
            .call::<ops::SpaceGet>(&SpaceRequest {
                space: up.solo.space,
            })
            .await,
    );
}
