#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops};
use rtk_types::{DurationMs, Generation, Outcome, RetentionClass};
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn named_spaces_threads_policy_envelopes_and_holds_cross_the_shipped_api() {
    let mut daemon = Daemon::start().await;
    daemon.up().await;
    let mut create = support::solo();
    create.name = "project notes".into();
    let space = completed(daemon.call::<ops::SpaceCreate>(&create).await);
    assert_eq!(space.name, "project notes");
    assert_eq!(
        completed(
            daemon
                .call::<ops::SpaceGet>(&SpaceRequest { space: space.space })
                .await
        )
        .name,
        "project notes"
    );
    let thread = completed(
        daemon
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                space: space.space,
                title: "retained discussion".into(),
                retention: Some(
                    RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(3))).unwrap(),
                ),
            })
            .await,
    );
    completed(
        daemon
            .call::<ops::ThreadFollow>(&ThreadRequest {
                space: space.space,
                thread: thread.thread,
            })
            .await,
    );
    completed(
        daemon
            .call::<ops::ThreadUnfollow>(&ThreadRequest {
                space: space.space,
                thread: thread.thread,
            })
            .await,
    );
    let list = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space.space), 20))
            .await,
    );
    assert!(
        list.items
            .iter()
            .any(|row| row.thread == thread.thread && row.title == "retained discussion")
    );
    outcome(
        daemon
            .call::<ops::ThreadFollow>(&ThreadRequest {
                space: space.space,
                thread: rtk_types::ThreadId::from_bytes([81; 16]),
            })
            .await,
        Outcome::NotFound,
    );
    let envelope = EnvelopeRequest {
        space: space.space,
        if_generation: Generation(1),
        retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(7))).unwrap(),
        allowed_triggers: vec![BurnTriggerKind::AfterDuration],
        default_burn: None,
        compact_tombstones: true,
        force_mls_update: true,
        reporting: false,
        auditor: None,
    };
    let changed = completed(daemon.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    assert_eq!(changed.generation, Generation(2));
    assert!(changed.seq.0 > 1);
    outcome(
        daemon.call::<ops::SpacePolicySetEnvelope>(&envelope).await,
        Outcome::PolicyInputStale,
    );
    // The envelope operation synchronized real authority heads. Keep those monotonic
    // observations rather than replacing them with the fixture's initial zero heads.
    let held = completed(
        daemon
            .call::<ops::SpaceLegalHoldApply>(&LegalHoldRequest {
                space: space.space,
                if_generation: Generation(2),
                floor: DurationMs::from_days(14),
                ceiling: None,
            })
            .await,
    );
    assert_eq!(held.generation, Generation(3));
    outcome(
        daemon
            .call::<ops::SpaceLegalHoldApply>(&LegalHoldRequest {
                space: space.space,
                if_generation: Generation(3),
                floor: DurationMs::from_days(1),
                ceiling: None,
            })
            .await,
        Outcome::PolicyDenied,
    );
    let mut update: SpaceUpdateRequest =
        serde_json::from_value(serde_json::json!({ "space": space.space, "if_generation": 3 }))
            .unwrap();
    update.retention =
        RetentionClass::new(DurationMs::from_days(14), Some(DurationMs::from_days(20)));
    let updated = completed(daemon.call::<ops::SpaceUpdate>(&update).await);
    assert_eq!(updated.policy_generation, Generation(4));
    let mut bad_envelope = envelope;
    bad_envelope.if_generation = Generation(4);
    bad_envelope.allowed_triggers = vec![BurnTriggerKind::AfterAck];
    bad_envelope.retention = RetentionClass::new(DurationMs::ZERO, None).unwrap();
    let result = daemon
        .call::<ops::SpacePolicySetEnvelope>(&bad_envelope)
        .await;
    assert!(matches!(
        result.reply,
        Reply::Reported {
            outcome: Outcome::ProhibitedCombination { .. },
            ..
        }
    ));
    assert_eq!(
        completed(
            daemon
                .call::<ops::SpaceGet>(&SpaceRequest { space: space.space })
                .await
        )
        .policy_generation,
        Generation(4)
    );
    daemon.restart().await;
    assert_eq!(
        completed(
            daemon
                .call::<ops::SpaceGet>(&SpaceRequest { space: space.space })
                .await
        )
        .name,
        "project notes"
    );
    assert_eq!(
        completed(
            daemon
                .call::<ops::SpaceGet>(&SpaceRequest { space: space.space })
                .await
        )
        .policy_generation,
        Generation(4)
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervised_roles_stop_restart_and_report_observed_broker_liveness() {
    let mut daemon = Daemon::start().await;
    let stopped = completed(
        daemon
            .call::<ops::DaemonStop>(&DaemonRequest {
                role: DaemonRole::Custodian,
            })
            .await,
    );
    assert!(!stopped.running.contains(&DaemonRole::Custodian));
    let restarted = completed(
        daemon
            .call::<ops::DaemonStart>(&DaemonRequest {
                role: DaemonRole::Custodian,
            })
            .await,
    );
    assert!(restarted.running.contains(&DaemonRole::Custodian));
    let broker = completed(
        daemon
            .call::<ops::DaemonStart>(&DaemonRequest {
                role: DaemonRole::Broker,
            })
            .await,
    );
    assert!(broker.running.contains(&DaemonRole::Broker));
    let status = completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await);
    assert!(status.running.contains(&DaemonRole::Broker));
    let stopped = completed(
        daemon
            .call::<ops::DaemonStop>(&DaemonRequest {
                role: DaemonRole::Broker,
            })
            .await,
    );
    assert!(!stopped.running.contains(&DaemonRole::Broker));
    assert!(
        !completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await)
            .running
            .contains(&DaemonRole::Broker)
    );
    let restarted = completed(
        daemon
            .call::<ops::DaemonStart>(&DaemonRequest {
                role: DaemonRole::Broker,
            })
            .await,
    );
    assert!(restarted.running.contains(&DaemonRole::Broker));
    outcome(
        daemon
            .call::<ops::Install>(&InstallRequest { system: false })
            .await,
        Outcome::SignatureInvalid,
    );
    signed_distribution(&daemon, false).await;
    outcome(
        daemon
            .call::<ops::Install>(&InstallRequest { system: false })
            .await,
        Outcome::SignatureInvalid,
    );
    signed_distribution(&daemon, true).await;
    completed(
        daemon
            .call::<ops::Install>(&InstallRequest { system: false })
            .await,
    );
    assert!(daemon.state.path().join("bin/rtkd").is_file());
    completed(
        daemon
            .call::<ops::Install>(&InstallRequest { system: false })
            .await,
    );
    outcome(
        daemon
            .call::<ops::DaemonStart>(&DaemonRequest {
                role: DaemonRole::Verifier,
            })
            .await,
        Outcome::NotFound,
    );
    completed(
        daemon
            .call::<ops::DaemonStop>(&DaemonRequest {
                role: DaemonRole::Endpoint,
            })
            .await,
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_startup_supplies_authority_for_holds_and_authorized_policy_changes() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let held = completed(
        daemon
            .call::<ops::SpaceLegalHoldApply>(&LegalHoldRequest {
                space: up.solo.space,
                if_generation: Generation(1),
                floor: DurationMs::from_hours(1),
                ceiling: None,
            })
            .await,
    );
    assert_eq!(held.generation, Generation(2));
    let mut update: SpaceUpdateRequest =
        serde_json::from_value(serde_json::json!({ "space": up.solo.space, "if_generation": 2 }))
            .unwrap();
    update.retention = RetentionClass::new(DurationMs::ZERO, None);
    let loosened = completed(daemon.call::<ops::SpaceUpdate>(&update).await);
    assert_eq!(loosened.policy_generation, Generation(3));
    assert_eq!(
        completed(
            daemon
                .call::<ops::SpaceGet>(&SpaceRequest {
                    space: up.solo.space
                })
                .await
        )
        .policy_generation,
        Generation(3)
    );
}

/// §7.11 T-CELL, §20.1: the cell init ships beside `rtkd` under its own release-signed
/// distribution artifact. Installation copies it beside `rtkd` only when that artifact covers
/// its exact bytes, refuses an artifact that does not, and installs `rtkd` alone without one.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn installation_carries_the_cell_init_only_under_its_signed_artifact() {
    let (rtkd, init) = tokio::task::spawn_blocking(|| {
        (
            rtk_testkit::bin_path("rtkd", "rtkd"),
            rtk_testkit::bin_path_with_features(
                "rtk-custodian",
                "rtk-cell-init",
                &["cell-hypervisor"],
            ),
        )
    })
    .await
    .unwrap();
    // A distribution laid out as it ships: the cell init beside rtkd.
    let distribution = rtk_testkit::private_tempdir().unwrap();
    let binary = distribution.path().join("rtkd");
    std::fs::copy(&rtkd, &binary).unwrap();
    std::fs::copy(&init, distribution.path().join("rtk-cell-init")).unwrap();
    let daemon = Daemon::start_binary(rtk_testkit::private_tempdir().unwrap(), binary, None).await;
    let key = signed_distribution(&daemon, true).await;
    let cell_init = |digest: [u8; 32]| {
        use rtk_env::Clock;
        let now = rtk_env::SystemClock.now();
        let artifact = rtk_proto::Signed::sign(
            rtk_sdk::installation::DistributionArtifact {
                executable: "rtk-cell-init".into(),
                sha256: digest,
                not_before: now,
                expires: now.saturating_add(DurationMs::from_days(1)),
            },
            &key,
        )
        .unwrap();
        std::fs::write(
            daemon.state.path().join("cell-init-distribution.rce"),
            rtk_codec::to_vec(&artifact).unwrap(),
        )
        .unwrap();
    };
    let installed = daemon.state.path().join("bin/rtk-cell-init");
    // An artifact that does not cover the cell init's bytes: nothing is installed.
    cell_init([23; 32]);
    outcome(
        daemon
            .call::<ops::Install>(&InstallRequest { system: false })
            .await,
        Outcome::SignatureInvalid,
    );
    assert!(!installed.exists());
    assert!(!daemon.state.path().join("bin/rtkd").exists());
    // Its signed bytes: installed beside rtkd, byte for byte.
    let bytes = std::fs::read(distribution.path().join("rtk-cell-init")).unwrap();
    cell_init(rtk_crypto::sha256(&bytes));
    completed(
        daemon
            .call::<ops::Install>(&InstallRequest { system: false })
            .await,
    );
    assert_eq!(std::fs::read(&installed).unwrap(), bytes);
    assert!(daemon.state.path().join("bin/rtkd").is_file());
}

/// §7.11 T-CELL: a cell init without a valid signed distribution artifact constructs no T-CELL,
/// and the daemon says so in its typed status, not only in a log.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_cell_init_reports_veiled_use_unavailable() {
    let daemon = Daemon::start().await;
    let status = completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await);
    assert!(
        status
            .classes
            .unavailable
            .iter()
            .any(|id| id.as_str() == "secret.veiled"),
        "{:?}",
        status.classes.unavailable
    );
}

async fn signed_distribution(daemon: &Daemon, correct_digest: bool) -> rtk_crypto::SigningKey {
    let key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(8231),
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let mut config: toml::Value =
        toml::from_str(&completed(daemon.call::<ops::ConfigGet>(&Empty {}).await).toml).unwrap();
    config["trust"]["release_signers"] = toml::Value::try_from(vec![key.verifying_key()]).unwrap();
    completed(
        daemon
            .call::<ops::ConfigSet>(&ConfigDocument {
                toml: toml::to_string(&config).unwrap(),
            })
            .await,
    );
    use rtk_env::Clock;
    let now = rtk_env::SystemClock.now();
    let digest = if correct_digest {
        rtk_crypto::sha256(&std::fs::read(&daemon.binary).unwrap())
    } else {
        [17; 32]
    };
    let artifact = rtk_proto::Signed::sign(
        rtk_sdk::installation::DistributionArtifact {
            executable: "rtkd".into(),
            sha256: digest,
            not_before: now,
            expires: now.saturating_add(DurationMs::from_days(1)),
        },
        &key,
    )
    .unwrap();
    std::fs::write(
        daemon.state.path().join("distribution.rce"),
        rtk_codec::to_vec(&artifact).unwrap(),
    )
    .unwrap();
    key
}
