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

#[test]
fn call_provisioning_has_no_default_measurement_and_refuses_unusable_values() {
    // B4 sets the participant cap from a measurement, so none is assumed.
    let defaults = DaemonConfig::from_toml("").unwrap();
    assert_eq!(defaults.calls().measured_downlink_bps, None);
    assert_eq!(
        defaults.calls().bind_ip,
        std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST)
    );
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
        (Platform::MacOs, "Virtualization"),
        (Platform::Windows, "Hyper-V/WSL2"),
        (Platform::FreeBsd, "jail/VNET"),
    ] {
        let host = HostProbe::unsupported(platform);
        let report = classify(&host, ClassContext::default());
        let guidance = report.s2_guidance.unwrap();
        assert!(guidance.contains("rtk install --system"));
        assert!(guidance.contains("remote custodian (SC-1) provides S2"));
        assert!(guidance.contains("unavailable in this build"));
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
}

#[test]
fn systemd_generation_stages_text_and_installation_requires_root_before_mutation() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("etc");
    let roles = vec![
        ProcessRole::Run,
        ProcessRole::Custodian,
        ProcessRole::Broker,
        ProcessRole::Bridge(BridgePlatform::Email),
        ProcessRole::ExtHost,
        ProcessRole::Authority,
        ProcessRole::Witness,
        ProcessRole::Verifier,
    ];
    let install = SystemInstall::generate(&SystemInstallRequest {
        executable: "/usr/bin/true".into(),
        roles,
    })
    .unwrap();
    let files = install.write(&target).unwrap();
    assert_eq!(files.len(), 10);
    let root = directory.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("unrelated"), "preserved").unwrap();
    for result in [install.apply(&root), install.uninstall(&root)] {
        assert_eq!(
            result.unwrap_err().outcome().to_string(),
            if cfg!(target_os = "linux") {
                "policy-denied"
            } else {
                "capability-absent"
            }
        );
    }
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    assert_eq!(
        std::fs::read_to_string(root.join("unrelated")).unwrap(),
        "preserved"
    );
    let users = std::fs::read_to_string(target.join("sysusers.d/ratatoskr.conf")).unwrap();
    assert!(users.contains("u rtk-endpoint "));
    assert!(users.contains("u rtk-custodian "));
    assert!(users.contains("u rtk-broker "));
    for name in [
        "run",
        "custodian",
        "broker",
        "bridge-email",
        "ext-host",
        "authority",
        "witness",
        "verifier",
    ] {
        let text =
            std::fs::read_to_string(target.join(format!("systemd/system/rtkd-{name}.service")))
                .unwrap();
        assert!(
            !text.contains("Environment="),
            "no unused installation environment contract"
        );
        for directive in [
            "NoNewPrivileges=true",
            "StateDirectoryMode=0700",
            "UMask=0077",
            "KillMode=control-group",
            "Restart=on-failure",
            "StartLimitBurst=5",
            "ProtectSystem=strict",
            "ProtectHome=true",
        ] {
            assert!(text.lines().any(|l| l == directive), "missing {directive}");
        }
    }
    let endpoint = std::fs::read_to_string(target.join("systemd/system/rtkd-run.service")).unwrap();
    assert!(endpoint.contains("User=rtk-endpoint\n"));
    assert!(endpoint.contains("Requires=rtkd-custodian.service\n"));
    let custodian =
        std::fs::read_to_string(target.join("systemd/system/rtkd-custodian.service")).unwrap();
    assert!(custodian.contains("User=rtk-custodian\n"));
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
            SystemInstall::generate(&SystemInstallRequest {
                executable: invalid.into(),
                roles: vec![ProcessRole::Run, ProcessRole::Custodian]
            })
            .is_err()
        );
    }
}

#[test]
fn bridge_roles_are_limited_to_the_specified_platforms() {
    for platform in [
        "email", "slack", "github", "discord", "sms", "teams", "voice",
    ] {
        let role = ProcessRole::parse(&["bridge".into(), platform.into()]).unwrap();
        assert_eq!(role.name(), format!("bridge-{platform}"));
        assert_eq!(
            role.argv(),
            vec![std::ffi::OsString::from("bridge"), platform.into()]
        );
    }
    for platform in ["matrix", "telegram"] {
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
