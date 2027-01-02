//! Public configuration, deployment and labeling behavior derived from PRD §17.5 and §20.1.
#![forbid(unsafe_code)]
use rand_core::SeedableRng;
use rtk_types::{
    ControllerSeparation, CustodianClass, DelegateClass, EnforcementClass, HasOutcome, Outcome,
    Param, ProposalId, SecretHandleId,
};
use rtkd_core::{config::*, forms::*, frontend::*, platform::*, process::*, service::*};

const RUN_DIR: &str = if cfg!(windows) { "C:/run" } else { "/run" };

#[test]
fn websocket_broker_configuration_accepts_the_shipped_session_path() {
    let config =
        DaemonConfig::from_toml("broker_endpoint = \"wss://broker.example/v1/ws\"").unwrap();
    assert_eq!(config.broker_endpoint(), Some("wss://broker.example/v1/ws"));
    assert!(DaemonConfig::from_toml("broker_endpoint = \"wss://broker.example/other\"").is_err());
    assert!(
        DaemonConfig::from_toml("broker_endpoint = \"wss://broker.example/v1/ws?token=value\"")
            .is_err()
    );
}

/// The ceilings an operator writes into `daemon.toml` are the ones that count for its agents. What it
/// leaves out caps nothing (PRD §12.9).
#[test]
fn the_consent_ceilings_of_the_file_reach_the_agents() {
    use rtk_proto::{ConsentAction, DerivativeValue};
    let org = rtk_types::OrgId::from_bytes([7; 16]);
    let read = |text: &str| {
        DaemonConfig::from_toml(text).map(|config| {
            let again = DaemonConfig::from_toml(&config.to_toml().unwrap()).unwrap();
            assert_eq!(again.consent(), config.consent());
            config.consent().policy(org)
        })
    };
    let none = read("").unwrap();
    assert_eq!(none.wake_ceiling, None);
    assert_eq!(none.derivative_ceiling(), DerivativeValue::Allow);
    assert!(none.refused.is_empty() && none.allows_bridge(Some("slack")));

    let capped = read(
        "[consent]\nwake_ceiling = \"normal\"\nderivatives = \"within-space\"\n\
         bridge_platforms = [\"slack\"]\nrefuse = [\"observation\", \"reply-notification\"]\n",
    )
    .unwrap();
    assert_eq!(capped.wake_ceiling, Some(rtk_types::WakeLevel::Normal));
    assert_eq!(capped.derivative_ceiling(), DerivativeValue::WithinSpace);
    assert!(capped.allows_bridge(Some("slack")) && !capped.allows_bridge(Some("discord")));
    let refused = [ConsentAction::ReplyNotification, ConsentAction::Observation];
    assert_eq!(capped.refused, refused.into());

    for refused in [
        "wake_ceiling = \"loud\"",
        "derivatives = \"some\"",
        "refuse = [\"space-posture\"]",
        "refuse = [\"everything\"]",
    ] {
        let text = format!("[consent]\n{refused}\n");
        assert!(read(&text).is_err(), "{refused}");
    }
}

#[test]
fn call_provisioning_has_no_defaults_and_refuses_unusable_values() {
    // B4 sets the participant cap from a measurement, and only the operator knows which address
    // the other members reach: neither is assumed.
    let defaults = DaemonConfig::from_toml("").unwrap();
    assert_eq!(defaults.calls().measured_downlink_bps, None);
    assert_eq!(defaults.calls().bind_ip, None);
    let toml = "[calls]\nbind_ip=\"192.0.2.7\"\nmeasured_downlink_bps=160000\ncomponent_directory=\"/usr/libexec/rtk\"\n";
    let config = DaemonConfig::from_toml(toml).unwrap();
    assert_eq!(config.calls().measured_downlink_bps, Some(160_000));
    let again = DaemonConfig::from_toml(&config.to_toml().unwrap()).unwrap();
    assert_eq!(again.calls().bind_ip, config.calls().bind_ip);
    assert_eq!(
        again.calls().component_directory,
        config.calls().component_directory
    );
    for refused in [
        "[calls]\nbind_ip=\"0.0.0.0\"\n",
        "[calls]\nbind_ip=\"224.0.0.1\"\n",
        // Below the 80 kbit/s one stream costs, not even a two-party call fits.
        "[calls]\nmeasured_downlink_bps=79999\n",
        "[calls]\ncomponent_directory=\"relative/path\"\n",
        "[calls]\nreview_record=\"present\"\n",
    ] {
        assert!(DaemonConfig::from_toml(refused).is_err(), "{refused}");
    }
}

#[test]
fn a_webauthn_relying_party_is_a_domain_with_an_exact_origin_on_it() {
    let config = DaemonConfig::from_toml(
        "[webauthn]\nrp_id = \"example.org\"\norigin = \"https://login.example.org\"\n",
    )
    .unwrap();
    let party = config.webauthn().unwrap().unwrap();
    assert_eq!(
        (party.rp_id(), party.origin()),
        ("example.org", "https://login.example.org")
    );
    assert!(config.to_toml().unwrap().contains("[webauthn]"));
    assert!(
        DaemonConfig::from_toml("")
            .unwrap()
            .webauthn()
            .unwrap()
            .is_none()
    );
    for refused in [
        "[webauthn]\nrp_id = \"example.org\"\norigin = \"https://evil.example\"\n",
        "[webauthn]\nrp_id = \"example.org\"\norigin = \"http://example.org\"\n",
        "[webauthn]\nrp_id = \"https://example.org\"\norigin = \"https://example.org\"\n",
        "[webauthn]\nrp_id = \"example.org\"\n",
        "[webauthn]\nrp_id = \"example.org\"\norigin = \"https://example.org\"\nrp_name = \"x\"\n",
    ] {
        assert!(DaemonConfig::from_toml(refused).is_err(), "{refused}");
    }
}

#[test]
fn real_toml_files_use_canonical_handles_bounds_and_closed_fields() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("daemon.toml");
    let handle = SecretHandleId::from_bytes([7; 16]);
    let toml = format!(
        "install = \"user\"\n[credentials]\nprovider = \"{handle}\"\n[bounds]\nkt-max-staleness = \"1h\"\n"
    );
    std::fs::write(&path, &toml).unwrap();
    let config = DaemonConfig::load(&path).unwrap();
    assert_eq!(config.credentials()["provider"], handle);
    assert_eq!(config.install(), InstallType::User);
    let assembled = DaemonConfig::from_toml(&format!(
        "broker_endpoint=\"wss://broker.example/\"\nsocket_directory=\"{RUN_DIR}/rtk-endpoint\"\n[agent]\nwake_tier=\"A\"\nwake=\"none\"\n",
    ));
    let assembled = assembled.unwrap();
    assert_eq!(assembled.broker_endpoint(), Some("wss://broker.example/"));
    assert_eq!(
        assembled.socket_directory(),
        Some(std::path::Path::new(RUN_DIR).join("rtk-endpoint").as_path())
    );
    let agent = assembled.agent().unwrap();
    assert_eq!(
        (agent.wake_tier, agent.wake),
        (rtk_types::WakeTier::A, rtk_types::WakeLevel::None)
    );
    let rendered = config.to_toml().unwrap();
    let again = DaemonConfig::from_toml(&rendered).unwrap();
    assert_eq!(again.credentials(), config.credentials());
    assert_eq!(again.bounds(), config.bounds());
    assert!(!again.loopback().enabled);
    let json = serde_json::to_vec(&config).unwrap();
    assert_eq!(
        DaemonConfig::from_json(&json).unwrap().credentials(),
        config.credentials()
    );
    assert_eq!(
        serde_json::from_slice::<DaemonConfig>(&json)
            .unwrap()
            .credentials(),
        config.credentials()
    );
    std::fs::write(&path, "[bounds]\nkt-max-staleness=\"25h\"\n").unwrap();
    assert_eq!(
        DaemonConfig::load(&path).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::KtMaxStaleness
        }
    );
    for value in ["1h2", "-1h", "1.5h", "9999999999999999999999999h"] {
        assert_eq!(
            DaemonConfig::from_toml(&format!("[bounds]\nkt-max-staleness=\"{value}\"\n"))
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
    }
    // PRD §3.9: what the file states is what the endpoints are held to.
    let strict = DaemonConfig::from_toml(
        "[bounds]\nkt-max-staleness=\"10m\"\nburn-sync-max-staleness=\"1m\"\nkt-witness-k=\"3\"\ncontroller-objection-window=\"24h\"\ndedup-retention=\"60d\"\n",
    )
    .unwrap()
    .security_bounds()
    .unwrap();
    assert_eq!(
        strict.kt_max_staleness(),
        rtk_types::DurationMs::from_mins(10)
    );
    assert_eq!(
        strict.burn_sync_max_staleness(),
        rtk_types::DurationMs::from_mins(1)
    );
    assert_eq!(strict.kt_witness_k(), 3);
    assert_eq!(
        strict.dedup_retention(),
        rtk_types::DurationMs::from_days(60)
    );
    assert_eq!(
        strict.controller_objection_window(),
        rtk_types::DurationMs::from_hours(24)
    );
    assert_eq!(
        strict.consent_freshness(),
        rtk_types::DurationMs::from_hours(1)
    );
    // A bound that nothing here follows is refused, not kept without effect.
    assert_eq!(
        DaemonConfig::from_toml("[bounds]\nsecret-use-rate=\"5/1h\"\n")
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: Param::SecretUseRate
        }
    );
    // One that the custodian follows is stated to the custodian.
    assert_eq!(
        DaemonConfig::from_toml("[bounds]\nN_import=\"10\"\n")
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: Param::NImport
        }
    );
    // A literal credential cannot bypass a typed handle slot, even if it has no recognizable prefix.
    assert!(
        DaemonConfig::from_toml("[credentials]\nprovider=\"unstructured-private-value\"").is_err()
    );
    let value = ["gh", "p_", &"x".repeat(40)].concat();
    std::fs::write(&path, format!("[credentials]\nprovider=\"{value}\"\n")).unwrap();
    let invalid_json = serde_json::json!({"loopback":{"enabled":value.clone()}}).to_string();
    let json_error = serde_json::from_str::<DaemonConfig>(&invalid_json).unwrap_err();
    assert!(!json_error.to_string().contains(&value));
    assert!(
        !DaemonConfig::from_json(invalid_json.as_bytes())
            .unwrap_err()
            .to_string()
            .contains(&value)
    );
    let error = DaemonConfig::load(&path).unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    assert!(!format!("{error:?} {error}").contains(&value));
    let error = DaemonConfig::from_toml(&format!("unknown = \"{value}")).unwrap_err();
    assert!(
        !format!("{error:?} {error}").contains(&value),
        "syntax diagnostics must not echo input"
    );
    assert!(DaemonConfig::from_toml("unknown_option=true").is_err());
    let error =
        DaemonConfig::from_toml("[agent]\nwake_tier=\"C\"\nwake=\"interrupt\"").unwrap_err();
    assert_eq!(error.outcome().to_string(), "prohibited-combination:PC-21");
    assert!(
        DaemonConfig::from_toml("broker_endpoint=\"https://user:password@example.com/\"").is_err()
    );
}

#[test]
fn secret_formats_refuse_tokens_without_refusing_ordinary_names() {
    let handle = SecretHandleId::from_bytes([7; 16]);
    let input = format!(
        "broker_endpoint=\"https://disk-broker.example/\"\nsocket_directory=\"{RUN_DIR}/user/1000/task-sock\"\n[credentials]\ntask-runner=\"{handle}\"\n"
    );
    let config = DaemonConfig::from_toml(&input).unwrap();
    assert_eq!(config.credentials()["task-runner"], handle);
    assert_eq!(
        config.broker_endpoint(),
        Some("https://disk-broker.example/")
    );
    assert_eq!(
        config.socket_directory(),
        Some(
            std::path::Path::new(RUN_DIR)
                .join("user/1000/task-sock")
                .as_path()
        )
    );
    DaemonConfig::from_json(&serde_json::to_vec(&config).unwrap()).unwrap();
    for (prefix, minimum, body) in [
        (["gh", "p_"].concat(), 20, 'x'),
        (["github", "_pat_"].concat(), 20, 'x'),
        (["AK", "IA"].concat(), 16, 'A'),
        (["wh", "sec_"].concat(), 16, 'x'),
        (["s", "k-"].concat(), 20, 'x'),
        (["xo", "xb-"].concat(), 10, 'x'),
    ] {
        let token = format!("{prefix}{}", body.to_string().repeat(minimum));
        let path = format!("{RUN_DIR}/{token}");
        let error = DaemonConfig::from_toml(&format!("socket_directory=\"{path}\"")).unwrap_err();
        assert_eq!(error.outcome(), Outcome::PolicyDenied);
        assert!(!error.to_string().contains(&token));
        assert!(
            DaemonConfig::from_json(
                &serde_json::to_vec(&serde_json::json!({"socket_directory":path})).unwrap()
            )
            .is_err()
        );
        assert!(DaemonConfig::from_toml(&format!("[credentials]\n{token}=\"{handle}\"")).is_err());
        // A prefix embedded in a word, or a body shorter than the format, is not a token.
        for ordinary in [
            format!("task{token}"),
            format!("{prefix}{}", body.to_string().repeat(minimum - 1)),
        ] {
            DaemonConfig::from_toml(&format!("socket_directory=\"{RUN_DIR}/{ordinary}\"")).unwrap();
        }
    }
    let pem = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    assert_eq!(
        DaemonConfig::from_toml(&format!("socket_directory=\"{RUN_DIR}/{pem}\""))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn loopback_is_opt_in_and_requires_token_numeric_host_and_allowlisted_origin() {
    let tokens = rtk_ipc::TokenRegistry::new();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([19; 32]);
    let one = tokens.mint(&mut rng).unwrap();
    let two = tokens.mint(&mut rng).unwrap();
    let off = LoopbackConfig::default().decision(tokens.clone()).unwrap();
    assert_eq!(
        off.check(None, None, None).unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    let config = LoopbackConfig {
        enabled: true,
        address: "127.0.0.1:9898".parse().unwrap(),
        allowed_origins: vec!["https://local-ui.example".into()],
    };
    let enabled = config.decision(tokens.clone()).unwrap();
    let auth = one.authorization_header();
    enabled
        .check(Some(auth.as_str()), Some("127.0.0.1:9898"), None)
        .unwrap();
    enabled
        .check(
            Some(auth.as_str()),
            Some("127.0.0.1:9898"),
            Some("https://local-ui.example"),
        )
        .unwrap();
    for (header, host, origin) in [
        (None, Some("127.0.0.1:9898"), None),
        (Some(auth.as_str()), Some("rebind.example:9898"), None),
        (
            Some(auth.as_str()),
            Some("127.0.0.1:9898"),
            Some("https://foreign.example"),
        ),
    ] {
        assert_eq!(
            enabled.check(header, host, origin).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
    }
    tokens.revoke(one.id());
    assert!(
        enabled
            .check(Some(auth.as_str()), Some("127.0.0.1:9898"), None)
            .is_err()
    );
    enabled
        .check(
            Some(two.authorization_header().as_str()),
            Some("127.0.0.1:9898"),
            None,
        )
        .unwrap();
    let bad = LoopbackConfig {
        address: "0.0.0.0:9898".parse().unwrap(),
        ..config
    };
    assert!(bad.validate().is_err());
}

#[test]
fn every_platform_row_keeps_unbuilt_or_unlaunched_constructions_absent() {
    assert_eq!(PLATFORM_TABLE.len(), 15);
    for row in PLATFORM_TABLE {
        match (row.platform, row.install) {
            (Platform::MacOs, InstallType::System) => {
                assert!(row.service_confinement.unwrap().contains("App Sandbox"));
                assert_eq!(row.sandbox, Some("macos-virtualization-linux-vm"));
            }
            (Platform::Windows, InstallType::System) => {
                assert!(row.service_confinement.unwrap().contains("AppContainer"));
                assert_eq!(row.sandbox, Some("windows-wsl-linux-vm"));
            }
            (Platform::FreeBsd, InstallType::System) => {
                let confinement = row.service_confinement.unwrap();
                assert!(confinement.contains("capability mode (custodians)"));
                assert!(confinement.contains("jail (endpoint, bridges, gateway)"));
            }
            _ => assert_eq!(row.service_confinement, None),
        }
        let mut host = HostProbe::unsupported(row.platform);
        // Advertised/probed facilities never establish that this agent was actually confined.
        host.sandbox.complete_construction = true;
        let report = classify(
            &host,
            ClassContext {
                install: row.install,
                ..Default::default()
            },
        );
        assert_eq!(report.sc.class, CustodianClass::Sc3);
        assert_eq!(report.x.class, EnforcementClass::X1);
        // §25 B3: a security key's touch can separate only where an installation holds the accounts
        // of the person and of their agents apart.
        assert!(!row.person_apart || row.install == InstallType::System);
        assert!(!row.person_apart || row.platform != Platform::Windows);
        assert!(
            report
                .unmediated_paths
                .contains(&"network outside the gate")
        );
        assert!(
            report
                .unmediated_paths
                .contains(&"process execution outside the gate")
        );
        assert_eq!(report.cc.class, ControllerSeparation::Cc3);
        assert_eq!(report.delegate.class, DelegateClass::D2);
        assert_eq!(
            report.require_x2().unwrap_err().outcome(),
            Outcome::CapabilityAbsent
        );
        assert_eq!(
            report.sc2_unavailable.unwrap().outcome,
            Outcome::CapabilityAbsent
        );
        assert_eq!(
            report.tier_one,
            matches!(
                row.platform,
                Platform::Linux | Platform::MacOs | Platform::Windows
            )
        );
        assert_eq!(
            report.cc2_unavailable.unwrap().outcome,
            Outcome::CapabilityAbsent
        );
        let remote = classify(
            &host,
            ClassContext {
                install: row.install,
                custody: Custody::RemoteUseApi,
                controller: ControllerLocation::SeparateDeviceOrService,
                delegate: DelegatePlacement::RemoteGateway,
                ..Default::default()
            },
        );
        assert_eq!(remote.sc.class, CustodianClass::Sc1);
        assert_eq!(remote.sc.basis, Basis::Declared);
        let json = serde_json::to_value(&remote).unwrap();
        assert_eq!(json["construction_id"], "remote-use-api");
        assert_eq!(json["sc"]["construction_id"], "remote-use-api");
        assert_eq!(json["x"]["construction_id"], "local-api-gate");
        assert_eq!(
            json["cc"]["construction_id"],
            "separate-controller-device-or-service"
        );
        assert_eq!(json["delegate"]["construction_id"], "remote-scoped-gateway");
        for class in ["sc", "x", "cc", "delegate"] {
            assert_eq!(
                json[class]["basis"], "declared",
                "F2 requires every class's evidence basis"
            );
        }
        assert_eq!(remote.x.class, EnforcementClass::X1);
        assert_eq!(remote.cc.class, ControllerSeparation::Cc1);
        assert_eq!(remote.delegate.class, DelegateClass::Gd);
        let leaky = classify(
            &host,
            ClassContext {
                delegate: DelegatePlacement::GatewayWithParentStateAccess,
                ..Default::default()
            },
        );
        assert_eq!(leaky.delegate.class, DelegateClass::D2);
        let member = classify(
            &host,
            ClassContext {
                delegate: DelegatePlacement::Member,
                ..Default::default()
            },
        );
        assert_eq!(member.delegate.class, DelegateClass::D3);
        let unmediated = classify(
            &host,
            ClassContext {
                agent: AgentPlacement::Unmediated,
                ..Default::default()
            },
        );
        assert_eq!(unmediated.x.class, EnforcementClass::X0);
        assert_eq!(
            unmediated.require_s2().unwrap_err().outcome(),
            Outcome::UnsupportedForRecipient
        );
    }
}

#[test]
fn unavailable_reports_name_constructions_failed_layers_and_s2_guidance() {
    for (platform, construction) in [
        (Platform::MacOs, "virtual machine"),
        (Platform::Windows, "user installs"),
        (Platform::FreeBsd, "jails"),
    ] {
        let host = HostProbe::unsupported(platform);
        let report = classify(&host, ClassContext::default());
        let projected = rtkd_core::platform::class_report(&report, false).unwrap();
        assert!(
            serde_json::to_value(projected).unwrap()["x2_unavailable"]
                .as_str()
                .unwrap()
                .contains(construction)
        );
        let guidance = report.s2_guidance.unwrap();
        assert!(guidance.contains("rtk install --system"));
        assert!(guidance.contains("rtkd remote-custodian"));
        assert_eq!(
            report.require_s2().unwrap_err().outcome(),
            Outcome::UnsupportedForRecipient
        );
        assert!(report.x2_unavailable.unwrap().reason.contains(construction));
        assert!(
            report
                .sc2_unavailable
                .unwrap()
                .reason
                .contains(match platform {
                    Platform::MacOs => "macOS",
                    Platform::Windows => "Windows",
                    _ => "FreeBSD",
                })
        );
    }
    // §17.5: agents of a Windows system install are confined in a virtual machine, and what
    // is missing for it is said.
    let mut host = HostProbe::unsupported(Platform::Windows);
    host.sandbox.failed_layer = Some("no image".into());
    let context = ClassContext {
        install: InstallType::System,
        ..Default::default()
    };
    let missing = classify(&host, context).x2_unavailable.unwrap().reason;
    assert!(missing.contains("virtual machine") && missing.contains("no image"));
    let mut host = HostProbe::unsupported(Platform::FreeBsd);
    host.sandbox.failed_layer = Some("no VNET".into());
    let report = classify(
        &host,
        ClassContext {
            install: InstallType::System,
            ..Default::default()
        },
    );
    assert!(!report.tier_one);
    let missing = report.x2_unavailable.unwrap().reason;
    assert!(missing.contains("jail") && missing.contains("no VNET"));
    let mut host = HostProbe::unsupported(Platform::Linux);
    host.sandbox.failed_layer = Some("Landlock FullyEnforced".into());
    let report = classify(&host, ClassContext::default());
    for unavailable in [
        report.sc2_unavailable,
        report.x2_unavailable,
        report.d1_unavailable,
    ] {
        let unavailable = unavailable.unwrap();
        assert_eq!(unavailable.outcome, Outcome::CapabilityAbsent);
        assert!(unavailable.reason.contains("Landlock FullyEnforced"));
    }
    let system = classify(
        &host,
        ClassContext {
            install: InstallType::System,
            ..Default::default()
        },
    );
    assert!(
        system
            .sc2_unavailable
            .unwrap()
            .reason
            .contains("rtk-custodian")
    );
    host.container_detected = true;
    let container = classify(
        &host,
        ClassContext {
            install: InstallType::System,
            ..Default::default()
        },
    );
    assert!(
        container
            .sc2_unavailable
            .unwrap()
            .reason
            .contains("separate-container")
    );
    let apart = rtk_labels::platform::classify(
        Platform::Linux,
        InstallType::Container,
        CustodianClass::Sc2,
        EnforcementClass::X1,
        ControllerSeparation::Cc3,
    );
    assert_eq!(apart.sc.class, CustodianClass::Sc2);
    assert_eq!(
        apart.sc.construction_id,
        rtk_labels::platform::LINUX_CONTAINER
    );
}

/// What launchd is told, read back: every service and every custodian under its own user, with its
/// own seeds, started again however it ends.
#[cfg(unix)]
#[test]
fn launchd_definitions_give_each_service_and_custodian_its_own_user_and_seeds() {
    let request = |cells| SystemInstallRequest {
        executable: "/opt/ratatoskr/rtkd".into(),
        services: [Service::Endpoint, Service::Bridge(BridgePlatform::Slack)].into(),
        cells,
        launcher: true,
        operator: "operator-account".into(),
    };
    assert_eq!(
        SystemInstall::launchd(&request(true), false)
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    let files: std::collections::BTreeMap<_, _> = SystemInstall::launchd(&request(false), false)
        .unwrap()
        .files
        .into_iter()
        .map(|file| (file.relative_path.to_str().unwrap().to_owned(), file.text))
        .collect();
    assert_eq!(files.len(), 6);
    // Only the launcher is root. It gets no seeds, and the starter belongs to who logs in.
    let launcher = &files["LaunchDaemons/org.ratatoskr.rtkd-launcher.plist"];
    assert!(launcher.contains("<key>UserName</key><string>root</string>"));
    assert!(launcher.contains("<string>sandbox-launcher</string></array>"));
    let starter = &files["LaunchAgents/org.ratatoskr.rtkd-starter.plist"];
    assert!(starter.contains("<string>agent-starter</string></array>"));
    assert!(!starter.contains("UserName"));
    for (label, user, arguments) in [
        ("rtkd-run", "rtk-endpoint", &["run", "--service"][..]),
        (
            "rtkd-custodian",
            "rtk-custodian-endpoint",
            &["custodian", "--service", "endpoint"],
        ),
        (
            "rtkd-bridge-slack",
            "rtk-bridge-slack",
            &["bridge", "slack", "--service"],
        ),
        (
            "rtkd-custodian-bridge-slack",
            "rtk-custodian-bridge-slack",
            &["custodian", "--service", "bridge-slack"],
        ),
    ] {
        let service = if label.ends_with("bridge-slack") {
            "bridge-slack"
        } else {
            "endpoint"
        };
        let label = format!("org.ratatoskr.{label}");
        let text = &files[&format!("LaunchDaemons/{label}.plist")];
        let arguments: String = arguments
            .iter()
            .map(|argument| format!("<string>{argument}</string>"))
            .collect();
        for expected in [
            format!("<key>Label</key><string>{label}</string>"),
            format!("<key>UserName</key><string>{user}</string>"),
            format!("<key>GroupName</key><string>{user}</string>"),
            format!("<array><string>/opt/ratatoskr/{service}/rtkd</string>{arguments}</array>"),
            format!(
                "<key>CREDENTIALS_DIRECTORY</key><string>/etc/ratatoskr/handed/{label}</string>"
            ),
            // The service itself keeps its log small: launchd never opens it again (§16.2 (d)).
            format!(
                "<key>RTKD_LOG_FILE</key><string>/var/log/ratatoskr/{label}.log</string></dict>"
            ),
            format!("<key>StandardErrorPath</key><string>/var/log/ratatoskr/{label}.log</string>"),
            "<key>RunAtLoad</key><true/>".into(),
            "<key>KeepAlive</key><true/>".into(),
        ] {
            assert!(text.contains(&expected), "{expected} in {text}");
        }
    }
}

/// A build with signed starters has launchd start each account's own one, with the same arguments.
/// What the starters are signed with opens a service nothing of another, nor of its custodian's.
#[cfg(unix)]
#[test]
fn sandboxed_launchd_services_start_by_their_own_signed_program_and_reach_only_their_own_files() {
    let request = SystemInstallRequest {
        executable: "/opt/ratatoskr/rtkd".into(),
        services: Service::all()
            .filter(|service| {
                cfg!(feature = "voice") || *service != Service::Bridge(BridgePlatform::Voice)
            })
            .collect(),
        cells: false,
        launcher: true,
        operator: "operator-account".into(),
    };
    let unconfined = SystemInstall::launchd(&request, false).unwrap().files;
    let sandboxed = SystemInstall::launchd(&request, true).unwrap().files;
    for (before, after) in unconfined.iter().zip(&sandboxed) {
        assert_eq!(before.relative_path, after.relative_path);
        let Some(service) = before.service else {
            assert_eq!(
                before, after,
                "the launcher and the operator's starter stay outside"
            );
            continue;
        };
        let started = service.sandbox_starters().iter().any(|starter| {
            let of = |program: &str| {
                format!(
                    "<array><string>/opt/ratatoskr/{}/{program}</string>",
                    service.name()
                )
            };
            // macOS ends a sandboxed program that launchd starts under another account than root's,
            // so the starter changes to it.
            let account = format!(
                "<key>UserName</key><string>{0}</string>\n<key>GroupName</key><string>{0}</string>\n",
                starter.account
            );
            before.text.contains(&account)
                && after.text
                    == before
                        .text
                        .replace(&account, "")
                        .replace(&of("rtkd"), &of(&starter.account))
        });
        assert!(started, "{}", after.text);
    }
    for service in Service::all() {
        let [own, custodian] = service.sandbox_starters();
        for (starter, other) in [(&own, &custodian), (&custodian, &own)] {
            let text = &starter.entitlements;
            assert!(text.contains("<key>com.apple.security.app-sandbox</key><true/>"));
            let (_, writes) = text.split_once("absolute-path.read-write</key>").unwrap();
            let state = |account: &str| format!("<string>/private/var/lib/{account}/</string>");
            assert!(writes.contains(&state(&starter.account)));
            assert!(!writes.contains(&state(&other.account)));
            assert!(starter.information.contains(&format!(
                "<string>org.ratatoskr.{}</string>",
                starter.account
            )));
        }
        let keys = format!("/private/var/lib/{}/", own.account);
        assert!(!custodian.entitlements.contains(&keys));
        // A session of the custodian has a directory of its own, named while it runs.
        let talks = format!(
            "(subpath \"/private/var/lib/rtk-run/{}\"))</string>",
            custodian.account
        );
        assert!(own.entitlements.contains(&talks), "{}", own.entitlements);
        let back = format!("/private/var/lib/rtk-run/{}", own.account);
        assert!(!custodian.entitlements.contains(&back));
    }
}

/// What rc.d is told: `daemon` runs every service and every custodian under its own user, with its
/// own seeds, and starts it again however it ends. Only the launcher stays root.
#[cfg(unix)]
#[test]
fn rcd_scripts_give_each_service_and_custodian_its_own_user_and_seeds() {
    let request = |operator: &str, cells| SystemInstallRequest {
        executable: "/opt/ratatoskr/rtkd".into(),
        services: [Service::Endpoint, Service::Bridge(BridgePlatform::Slack)].into(),
        cells,
        launcher: true,
        operator: operator.into(),
    };
    assert_eq!(
        SystemInstall::rcd(&request("someone", true))
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    // The name stands in a script that root runs.
    for name in ["", "-u", "a b", "a;b", "$(id)", "a\"b", "a\nb"] {
        assert_eq!(
            SystemInstall::rcd(&request(name, false))
                .unwrap_err()
                .outcome(),
            Outcome::Malformed,
            "{name:?}"
        );
    }
    let files: std::collections::BTreeMap<_, _> = SystemInstall::rcd(&request("someone", false))
        .unwrap()
        .files
        .into_iter()
        .map(|file| (file.relative_path.to_str().unwrap().to_owned(), file.text))
        .collect();
    // Each log starts anew past a megabyte, and `daemon` opens the new one (§16.2 (d)).
    let mut limited = 0;
    for name in ["", "-endpoint", "-bridge-slack"] {
        let text = &files[&format!("newsyslog.conf.d/ratatoskr{name}.conf")];
        for line in text.lines() {
            let fields: Vec<_> = line.split(' ').collect();
            let [log, owner, "600", "1", "1024", "*", "-", pid] = fields[..] else {
                panic!("{line}");
            };
            let script = pid
                .strip_prefix("/var/run/")
                .and_then(|name| name.strip_suffix(".pid"))
                .unwrap();
            assert_eq!(log, format!("/var/log/ratatoskr/{script}.log"));
            let user = owner.split(':').next().unwrap();
            assert!(files.contains_key(&format!("rc.d/{script}")), "{script}");
            // The starter's file is made by the `daemon` that root starts.
            let started = &files[&format!("rc.d/{script}")];
            if script.starts_with("rtkd_custodian") || script == "rtkd_launcher" {
                assert!(started.contains(&format!("-u {user} ")));
            } else if script != "rtkd_starter" {
                // Root makes the jail, in which the program has the log's account.
                let service = user.strip_prefix("rtk-").unwrap();
                assert!(started.contains(&format!(
                    "-u root /opt/ratatoskr/{service}/rtkd sandbox-launcher --service {service}"
                )));
            }
            limited += 1;
        }
    }
    assert_eq!((files.len(), limited), (9, 6));
    for (name, user, command, after, seeded) in [
        ("rtkd_launcher", "root", "sandbox-launcher", "", false),
        (
            "rtkd_starter",
            "someone",
            "agent-starter",
            " rtkd_run",
            false,
        ),
        (
            "rtkd_run",
            "root",
            "sandbox-launcher --service endpoint",
            " rtkd_custodian",
            true,
        ),
        (
            "rtkd_custodian",
            "rtk-custodian-endpoint",
            "custodian --service endpoint",
            "",
            true,
        ),
        (
            "rtkd_bridge_slack",
            "root",
            "sandbox-launcher --service bridge-slack",
            " rtkd_custodian_bridge_slack",
            true,
        ),
        (
            "rtkd_custodian_bridge_slack",
            "rtk-custodian-bridge-slack",
            "custodian --service bridge-slack",
            "",
            true,
        ),
    ] {
        // A service runs the program in its own directory; what they share runs the installed one.
        let directory = match name {
            "rtkd_run" | "rtkd_custodian" => "/opt/ratatoskr/endpoint",
            "rtkd_bridge_slack" | "rtkd_custodian_bridge_slack" => "/opt/ratatoskr/bridge-slack",
            _ => "/opt/ratatoskr",
        };
        let text = &files[&format!("rc.d/{name}")];
        assert!(text.starts_with("#!/bin/sh\n"));
        assert!(text.ends_with("\nrun_rc_command \"$1\"\n"));
        for expected in [
            format!("# PROVIDE: {name}\n# REQUIRE: NETWORKING{after}\n"),
            format!("\nname=\"{name}\"\n"),
            format!("\nrcvar=\"{name}_enable\"\n"),
            format!("\n: ${{{name}_enable:=\"YES\"}}\n"),
            format!(
                "\ncommand_args=\"-c -f -H -R 5 -P $pidfile -o /var/log/ratatoskr/{name}.log -u {user} {directory}/rtkd {command}\"\n"
            ),
        ] {
            assert!(text.contains(&expected), "{expected} in {text}");
        }
        assert_eq!(
            text.contains(&format!(
                "\n{name}_env=\"CREDENTIALS_DIRECTORY=/etc/ratatoskr/handed/{name}\"\n"
            )),
            seeded
        );
        assert_eq!(text.contains("CREDENTIALS_DIRECTORY"), seeded);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[test]
fn gateway_has_a_distinct_pair_of_accounts_and_its_own_link() {
    let request = SystemInstallRequest {
        executable: "/opt/ratatoskr/rtkd".into(),
        services: [Service::Endpoint, Service::parse("gateway").unwrap()].into(),
        cells: false,
        launcher: false,
        operator: "operator-account".into(),
    };
    let units = SystemInstall::systemd(&request).unwrap();
    let read = |name: &str| {
        units
            .files
            .iter()
            .find(|file| file.relative_path.ends_with(name))
            .unwrap()
            .text
            .as_str()
    };
    let gateway = read("rtkd-gateway.service");
    let custodian = read("rtkd-custodian-gateway.service");
    assert!(gateway.contains("User=rtk-gateway\n"));
    assert!(!gateway.contains("gateway.api"));
    assert!(gateway.contains("Requires=rtkd-custodian-gateway.service"));
    assert!(custodian.contains("User=rtk-custodian-gateway\n"));
    assert!(custodian.contains("StateDirectory=rtk-custodian-gateway\n"));
    for unit in [gateway, custodian] {
        assert!(unit.contains("credentials/gateway.link"));
        assert!(!unit.contains("credentials/endpoint."));
    }
    let launch = SystemInstall::launchd(&request, false).unwrap();
    for (name, user) in [
        ("rtkd-gateway", "rtk-gateway"),
        ("rtkd-custodian-gateway", "rtk-custodian-gateway"),
    ] {
        let file = launch
            .files
            .iter()
            .find(|f| {
                f.relative_path
                    .ends_with(format!("org.ratatoskr.{name}.plist"))
            })
            .unwrap();
        assert!(
            file.text
                .contains(&format!("<key>UserName</key><string>{user}</string>"))
        );
    }
}

#[test]
fn systemd_generation_stages_a_custodian_two_users_and_a_program_per_service() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("etc");
    let install = SystemInstall::systemd(&SystemInstallRequest {
        executable: "/usr/bin/true".into(),
        services: [Service::Endpoint, Service::Bridge(BridgePlatform::Email)].into(),
        cells: false,
        launcher: false,
        operator: "operator-account".into(),
    })
    .unwrap();
    let files = install.write(&target).unwrap();
    assert_eq!(files.len(), 7);
    // The starter is a unit of whoever enables it: it names no account and no service of its own.
    let starter = std::fs::read_to_string(target.join("systemd/user").join(STARTER_UNIT)).unwrap();
    assert!(
        starter.contains("\nExecStart=/usr/bin/true agent-starter\n"),
        "{starter}"
    );
    assert!(!starter.contains("User="), "{starter}");
    // Each file makes the accounts of its own service, so that one can come or go alone.
    for service in ["endpoint", "bridge-email"] {
        let file = target.join(format!("sysusers.d/ratatoskr-{service}.conf"));
        let users = std::fs::read_to_string(file).unwrap();
        let named: Vec<_> = users
            .lines()
            .filter_map(|line| line.strip_prefix("u ")?.split(' ').next())
            .collect();
        assert_eq!(
            named,
            [format!("rtk-custodian-{service}"), format!("rtk-{service}")],
            "{users}"
        );
    }
    let unit =
        |name: &str| std::fs::read_to_string(target.join("systemd/system").join(name)).unwrap();
    for (service, user, command, custodian, client) in [
        (
            "rtkd-run.service",
            "rtk-endpoint",
            "run --service",
            "rtkd-custodian.service",
            "endpoint",
        ),
        (
            "rtkd-bridge-email.service",
            "rtk-bridge-email",
            "bridge email --service",
            "rtkd-custodian-bridge-email.service",
            "bridge-email",
        ),
    ] {
        let text = unit(service);
        for line in [
            format!("User={user}"),
            format!("ExecStart=/usr/bin/{client}/true {command}"),
            format!("Requires={custodian}"),
            format!("After={custodian}"),
        ] {
            assert!(text.lines().any(|l| l == line), "{service} lacks {line}");
        }
        let text = unit(custodian);
        for line in [
            format!("User=rtk-custodian-{client}"),
            format!("ExecStart=/usr/bin/{client}/true custodian --service {client}"),
            format!("StateDirectory=rtk-custodian-{client}"),
        ] {
            assert!(text.lines().any(|l| l == line), "{custodian} lacks {line}");
        }
        // The seed that authenticates this pair comes from root's directory to these two alone.
        for name in [service, custodian] {
            let text = unit(name);
            assert_eq!(
                text.matches("LoadCredential=link:").count(),
                1,
                "{name}: {text}"
            );
            assert!(text.contains(&format!("credentials/{client}.link")));
            for directive in [
                "Type=notify",
                "NoNewPrivileges=true",
                "StateDirectoryMode=0700",
                "UMask=0077",
                "LimitCORE=0",
                "KillMode=control-group",
                "StartLimitBurst=5",
                "ProtectSystem=strict",
                "ProtectHome=true",
            ] {
                assert!(
                    text.lines().any(|l| l == directive),
                    "{name} lacks {directive}"
                );
            }
        }
    }
    assert!(
        install.write(&target).is_err(),
        "never overwrite a generated install"
    );
    for invalid in [
        "usr/bin/relative",
        "/usr/../bin/relative",
        "/usr/bin/%injected",
    ] {
        assert!(
            SystemInstall::systemd(&SystemInstallRequest {
                executable: invalid.into(),
                services: [Service::Endpoint].into(),
                cells: false,
                launcher: false,
                operator: "operator-account".into(),
            })
            .is_err()
        );
    }
    // Telephones need call media, which not every build has (PRD §17.6).
    let voice = SystemInstall::systemd(&SystemInstallRequest {
        executable: "/usr/bin/true".into(),
        services: [Service::Endpoint, Service::Bridge(BridgePlatform::Voice)].into(),
        cells: false,
        launcher: false,
        operator: "operator-account".into(),
    });
    if cfg!(feature = "voice") {
        assert!(
            voice
                .unwrap()
                .files
                .iter()
                .any(|file| file.text.contains("/usr/bin/true bridge voice --service"))
        );
    } else {
        assert_eq!(voice.unwrap_err().outcome(), Outcome::CapabilityAbsent);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[test]
fn a_system_installation_requires_root_before_mutation() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("unrelated"), "preserved").unwrap();
    let installer = rtkd_core::service::SystemInstaller {
        container: false,
        root: root.path().to_owned(),
        operator: Some("nobody".into()),
        person: None,
        executable: Some("/usr/bin/true".into()),
        release: Some("/dev/null".into()),
        conformance: None,
        cell_init: None,
        agent_image: None,
        gateway: None,
        release_trust: None,
        bridges: Default::default(),
        networks: Default::default(),
        brokers: Default::default(),
        remote_custodians: Default::default(),
        kt_trust: Default::default(),
        partner_orgs: Default::default(),
        backup_keys: Default::default(),
    };
    for result in [
        installer.apply(),
        rtkd_core::service::uninstall(root.path()),
    ] {
        assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyDenied);
    }
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn bridge_roles_are_limited_to_the_specified_platforms() {
    for platform in [
        "email", "slack", "github", "discord", "sms", "teams", "voice", "matrix", "telegram",
    ] {
        let role = ProcessRole::parse(&["bridge".into(), platform.into()]).unwrap();
        assert_eq!(role.name(), format!("bridge-{platform}"));
        assert_eq!(
            role.argv(),
            vec![std::ffi::OsString::from("bridge"), platform.into()]
        );
    }
    for platform in ["xmpp", "irc"] {
        assert_eq!(
            ProcessRole::parse(&["bridge".into(), platform.into()])
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
        assert!(serde_json::from_str::<BridgePlatform>(&format!("\"{platform}\"")).is_err());
    }
}

#[test]
fn process_form_contracts_leave_the_placeholder_to_the_custodian_and_refuse_namespace_veiling() {
    let handle = SecretHandleId::from_bytes([3; 16]);
    let plan = |origin: &str, variable: &str| {
        PassThroughPlan::new(
            handle,
            origin,
            variable,
            rtkd_core::sandbox::SandboxRequest::new(std::env::current_exe().unwrap()),
        )
    };
    let a = plan("https://service.example", "API_KEY").unwrap();
    // The custodian's egress proxy mints, substitutes and scrubs each run's placeholder; the
    // launch plan holds none of its own.
    assert!(!a.sandbox.environment.contains_key("API_KEY"));
    assert_eq!(a.label, "reveal-equivalent if your agent tries.");
    assert!(a.requires_creator_ceremony);
    assert_eq!(
        a.class,
        rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4)
    );
    assert!(plan("https://service.example/a", "API_KEY").is_err());
    assert!(plan("https://service.example", "1API_KEY").is_err());
    assert_eq!(
        require_veiled_launch_support().unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
}

#[test]
fn web_code_provenance_and_ceremony_unavailability_do_not_claim_human_confirmation() {
    let local = classify_frontend(FrontendSource::SignedLocalBundle(
        "127.0.0.1:9898".parse().unwrap(),
    ))
    .unwrap();
    assert_eq!(local, FrontendClass::LocallyInstalledBundle);
    let host = classify_frontend(FrontendSource::HostOrigin).unwrap();
    assert_eq!(host.client_class(), rtk_types::ClientClass::HostTrusting);
    assert_eq!(
        host.require_space(rtk_types::ConfidentialityLabel::HostConfidential)
            .unwrap_err()
            .outcome()
            .to_string(),
        "prohibited-combination:PC-02"
    );
    assert!(
        classify_frontend(FrontendSource::SignedLocalBundle(
            "192.0.2.1:9898".parse().unwrap()
        ))
        .is_err()
    );
    let report = classify(
        &HostProbe::unsupported(Platform::Linux),
        ClassContext::default(),
    );
    let proposal = ProposalId::from_bytes([9; 16]);
    let ordinary = rtkd_core::ceremony::unavailable(proposal, &report, false);
    assert_eq!(ordinary.outcome, Outcome::CeremonyRequired);
    assert_eq!(ordinary.proposal, proposal);
    assert_eq!(ordinary.label, "without a separated confirmation");
    assert_eq!(
        rtkd_core::ceremony::unavailable(proposal, &report, true).outcome,
        Outcome::SeparationRequired
    );
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn bounded_untrusted_config_and_role_parsers_do_not_panic(input in ".{0,4096}") {
        let _=DaemonConfig::from_toml(&input);
        if let Ok(request)=serde_json::from_str::<rtkd_core::sandbox::SandboxRequest>(&input) {let _=request.validate();}
        let _=ProcessRole::parse(&[input]);
    }
}
