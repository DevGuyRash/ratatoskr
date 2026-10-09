use super::support::{self, Daemon, WAIT, completed};
use rtk_api::{dto::*, ops};
use rtk_types::{ConfidentialityLabel, CustodianClass, Outcome};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_local_api_and_mcp_share_live_status_and_refusals() {
    let daemon = Daemon::start().await;
    let expected = serde_json::to_value(daemon.call::<ops::DaemonStatus>(&Empty {}).await).unwrap();
    let (status, cli) = daemon.cli(&["daemon", "status"], None).await;
    assert!(status.success());
    assert_eq!(cli, expected);
    let mut process = tokio::process::Command::new(support::binary("rtk-mcp", "rtk-mcp").await)
        .env_clear()
        .env("RTK_API_SOCKET", daemon.state.path().join("api/rtkd.sock"))
        .env("RTK_API_TOKEN", daemon.authorization.as_str())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(daemon.state.path().join("captures/mcp.stderr")).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap());
    let mut transcript = Vec::new();
    for (id, method, params) in [
        (1, "initialize", json!({})),
        (
            2,
            "tools/call",
            json!({"name":rtk_api::OperationId::DaemonStatus.spec().mcp_name(),"arguments":{}}),
        ),
        (3, "tools/call", json!({"name":"pair","arguments":{}})),
    ] {
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        input
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        assert!(
            tokio::time::timeout(WAIT, output.read_line(&mut line))
                .await
                .unwrap()
                .unwrap()
                > 0
        );
        transcript.extend_from_slice(line.as_bytes());
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["id"], id);
        if id == 1 {
            assert_eq!(value["result"]["serverInfo"]["name"], "rtk-mcp");
        } else {
            let response: Value = serde_json::from_str(
                value["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_else(|| panic!("MCP protocol response: {value}")),
            )
            .unwrap();
            if id == 2 {
                assert_eq!(response, expected);
            } else {
                let (status, cli) = daemon.cli(&["pair"], None).await;
                assert!(!status.success());
                assert_eq!(response, cli);
                assert_eq!(cli["reply"]["outcome"], "capability-absent");
                assert_eq!(cli["reply"]["reason"], "no-vetting-record:cpace");
            }
        }
    }
    std::fs::write(daemon.state.path().join("captures/mcp.stdout"), transcript).unwrap();
    drop(input);
    assert!(
        tokio::time::timeout(WAIT, process.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_and_space_metadata_survive_an_endpoint_process_kill() {
    let mut daemon = Daemon::start().await;
    let (status, value) = daemon.cli(&["up"], None).await;
    assert!(status.success(), "rtk up must complete");
    let response: Response<UpResult> = serde_json::from_value(value).unwrap();
    let first = completed(response);
    assert_eq!(first.classes.custodian, CustodianClass::Sc3);
    assert_eq!(first.solo.label, ConfidentialityLabel::Sealed);
    let parent = daemon.process.as_ref().unwrap().child.id();
    #[cfg(target_os = "linux")]
    {
        let mut children = std::collections::BTreeSet::new();
        for task in std::fs::read_dir(format!("/proc/{parent}/task")).unwrap() {
            let path = task.unwrap().path().join("children");
            if let Ok(text) = std::fs::read_to_string(path) {
                children.extend(text.split_whitespace().map(str::to_owned));
            }
        }
        assert!(
            children.len() >= 2,
            "custodian and embedded broker must be separate children"
        );
        assert!(!children.contains(&parent.to_string()));
        let commands: Vec<_> = children
            .iter()
            .map(|pid| std::fs::read(format!("/proc/{pid}/cmdline")).unwrap())
            .collect();
        assert!(
            commands
                .iter()
                .any(|c| c.windows(9).any(|w| w == b"custodian"))
        );
        assert!(
            commands
                .iter()
                .any(|c| c.windows(6).any(|w| w == b"broker"))
        );
    }
    daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!daemon.process.as_mut().unwrap().wait().await.success());
    daemon.restart().await;
    let space = completed(
        daemon
            .call::<ops::SpaceGet>(&SpaceRequest {
                space: first.solo.space,
            })
            .await,
    );
    assert_eq!(space, first.solo);
    let (status, value) = daemon.cli(&["up"], None).await;
    assert!(status.success());
    let next = completed(serde_json::from_value::<Response<UpResult>>(value).unwrap());
    assert_eq!(next.principal, first.principal);
    assert_eq!(next.device, first.device);
    assert_eq!(next.solo.space, first.solo.space);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_api_rejects_an_unminted_client_token() {
    let daemon = Daemon::start().await;
    let untrusted = rtk_api::LocalClient::new(
        daemon.state.path().join("api/rtkd.sock"),
        nix::unistd::geteuid().as_raw(),
    );
    assert!(
        untrusted
            .call::<ops::DaemonStatus>(&Empty {}, WAIT)
            .await
            .is_err()
    );
    completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn absent_gateway_is_a_missing_target_and_start_requires_provisioning() {
    support::binary("rtk-gateway", "rtk-gateway").await;
    let daemon = Daemon::start().await;
    let response = daemon.call::<ops::GatewayStatus>(&Empty {}).await;
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            ..
        }
    ));
    let request = GatewayRequest {
        operator: "e2e operator".into(),
        infrastructure: "e2e infrastructure".into(),
        custodian: rtk_types::DeviceId::from_bytes([15; 16]),
        listen: "127.0.0.1:0".parse().unwrap(),
    };
    let response = daemon.call::<ops::GatewayStart>(&request).await;
    assert!(
        matches!(response.reply, Reply::Reported { outcome: Outcome::TargetUnavailable, reason: Some(reason), .. } if reason == "gateway provisioning is missing")
    );
}

/// §21.3 needs a real, shared deployment. A refusal here is a failing prerequisite, never
/// evidence that the acceptance scenario passed. Keep it visible for the daemon owner.
async fn canonical(backend: super::common::Backend) {
    let env = super::common::Env::new(backend)
        .await
        .expect("PostgreSQL is required");
    let config = super::common::write_config(&env, &env.path("broker"), "");
    let (_broker, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let a = Daemon::start().await;
    let b = Daemon::start().await;
    let human = Daemon::start().await;
    let mut failures = Vec::new();
    for (daemon, name) in [(&a, "agent A"), (&b, "agent B"), (&human, "human")] {
        let response = daemon
            .call::<ops::Enroll>(&EnrollRequest {
                new_device: false,
                principal: None,
                display_name: name.into(),
                org: Some(env.org.id),
            })
            .await;
        if !matches!(response.reply, Reply::Completed { .. }) {
            failures.push(format!("{name} enrollment: {:?}", response.reply));
        }
        let response = daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(format!("wss://{address}/v1/ws")),
                display_name: None,
            })
            .await;
        if !matches!(response.reply, Reply::Completed { .. }) {
            failures.push(format!("{name} broker connection: {:?}", response.reply));
        }
    }
    assert!(
        failures.is_empty(),
        "canonical prerequisites failed:\n{}",
        failures.join("\n")
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canonical_sqlite_requires_enrollment_and_shared_broker() {
    canonical(super::common::Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canonical_postgres_requires_enrollment_and_shared_broker() {
    canonical(super::common::Backend::Postgres).await;
}
