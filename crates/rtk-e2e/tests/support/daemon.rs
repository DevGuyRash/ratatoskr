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
    // A template snapshot depends on the resolved policy, so separate calls can
    // compare the entire report, including its digest, without freezing a clock.
    let preview = json!({"cached_only":true,"action":{"operation":"space.create","arguments":{
        "name":"preview only", "template":"template.solo", "confidentiality":"sealed",
        "discoverability":"private", "required_capabilities":[], "policy":null,
        "retention":null, "witnesses":null, "kt_max_staleness":null
    }}});
    for (id, method, params) in [
        (1, "initialize", json!({})),
        (
            2,
            "tools/call",
            json!({"name":rtk_api::OperationId::DaemonStatus.spec().mcp_name(),"arguments":{}}),
        ),
        (3, "tools/call", json!({"name":"pair","arguments":{}})),
        (
            4,
            "tools/call",
            json!({"name":rtk_api::OperationId::Preflight.spec().mcp_name(),"arguments":preview}),
        ),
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
            } else if id == 4 {
                let (status, cli) = daemon
                    .cli(&["preflight", "--args", &preview.to_string()], None)
                    .await;
                assert!(status.success(), "{cli}");
                assert_eq!(response, cli);
                let typed: Response<PreflightResult> = serde_json::from_value(response).unwrap();
                let report = completed(typed);
                assert!(report.advisory && report.cached_only);
                assert_ne!(report.snapshot.0, [0; 32]);
                assert_eq!(report.space_creation.unwrap().name, "preview only");
            } else {
                let (status, cli) = daemon.cli(&["pair"], None).await;
                assert!(!status.success());
                assert_eq!(response, cli);
                assert_eq!(cli["reply"]["outcome"], "capability-absent");
                assert_eq!(cli["reply"]["reason"], "no-vetting-record:cpace");
                completed(
                    daemon
                        .call::<ops::Up>(&UpRequest {
                            broker: None,
                            display_name: None,
                        })
                        .await,
                );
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
    let before = completed(
        daemon
            .call::<ops::SpaceInventory>(&SpaceRequest {
                space: first.solo.space,
            })
            .await,
    )
    .history
    .decode()
    .unwrap();
    assert!(before.current().is_some());
    // Only space.get includes the local undeclared-egress hint. Compare
    // that same response on both sides of the crash.
    let mut expected = completed(
        daemon
            .call::<ops::SpaceGet>(&SpaceRequest {
                space: first.solo.space,
            })
            .await,
    );
    assert!(expected.undeclared.is_some());
    #[cfg(target_os = "linux")]
    {
        let parent = daemon.process.as_ref().unwrap().child.id();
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
    // Label text includes live declaration ages and asynchronously sequenced history. The
    // persisted metadata is stable, and earlier history records remain an exact prefix.
    let mut stable = space.clone();
    stable.label_text.clear();
    expected.label_text.clear();
    assert_eq!(stable, expected);
    assert!(
        space
            .label_text
            .contains("Members declare that content in this space reaches:")
    );
    let after = completed(
        daemon
            .call::<ops::SpaceInventory>(&SpaceRequest {
                space: first.solo.space,
            })
            .await,
    )
    .history
    .decode()
    .unwrap();
    assert!(after.ranges().starts_with(before.ranges()));
    assert_eq!(after.exposures(), before.exposures());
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
    let mut a = Daemon::start().await;
    let mut b = Daemon::start().await;
    let mut human = Daemon::start().await;
    let bootstraps = [
        a.public_bootstrap(),
        b.public_bootstrap(),
        human.public_bootstrap(),
    ];
    let anchors: Vec<_> = bootstraps
        .iter()
        .map(|bootstrap| bootstrap.anchor.clone())
        .collect();
    let anchor_refs: Vec<_> = anchors.iter().collect();
    let broker_state = env.path("broker");
    std::fs::create_dir_all(&broker_state).unwrap();
    for (index, bootstrap) in bootstraps.iter().enumerate() {
        let identity = &bootstrap.identity;
        let entry = rtk_kt::KtEntry {
            principal: identity.credential.statement.principal_id,
            devices: vec![identity.certificate.statement.clone()],
            custodian_keys: Vec::new(),
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set.clone(),
            attributes: Vec::new(),
        };
        std::fs::write(
            broker_state.join(format!("kt-bootstrap-{index}.rce")),
            rtk_codec::to_vec(&entry).unwrap(),
        )
        .unwrap();
    }
    // Create the broker signing key before its process starts so every daemon can pin the
    // exact key used in its session challenge.
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let config = super::common::write_config_for(
        &env,
        &broker_state,
        &super::common::Stores::main(&env),
        &anchor_refs,
        "",
    );
    let (broker_process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let operator = super::common::Https::new(address, &env.ca)
        .request("GET", "/v1/operator-statement", Vec::new(), &[])
        .await;
    assert_eq!(operator.status, 200, "standalone broker TLS/HTTPS probe");
    let endpoint = format!("wss://127.0.0.1:{}/v1/ws", address.port());
    for (daemon, bootstrap) in [
        (&a, &bootstraps[0]),
        (&b, &bootstraps[1]),
        (&human, &bootstraps[2]),
    ] {
        daemon.provision_remote(&rtkd_core::endpoint::RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: endpoint.clone(),
            ca: env.ca.cert_der().to_vec(),
            broker: broker_key,
            anchor: bootstrap.anchor.clone(),
            addresses: vec![address.ip()],
            behind_proxy: false,
        });
    }
    a.restart().await;
    b.restart().await;
    human.restart().await;
    let mut failures = Vec::new();
    let mut up_results = Vec::new();
    for (daemon, bootstrap, name) in [
        (&a, &bootstraps[0], "agent A"),
        (&b, &bootstraps[1], "agent B"),
        (&human, &bootstraps[2], "human"),
    ] {
        let response = daemon
            .call::<ops::Enroll>(&EnrollRequest {
                new_device: false,
                principal: None,
                display_name: name.into(),
                org: Some(bootstrap.anchor.org),
                link: None,
            })
            .await;
        if !matches!(response.reply, Reply::Completed { .. }) {
            failures.push(format!("{name} enrollment: {:?}", response.reply));
        }
        let response = daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(endpoint.clone()),
                display_name: None,
            })
            .await;
        match response.reply {
            Reply::Completed { result } => up_results.push(result),
            reply => failures.push(format!("{name} broker connection: {reply:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "canonical prerequisites failed:\n{}\nbroker stdout: {}\nbroker stderr: {}",
        failures.join("\n"),
        String::from_utf8_lossy(&broker_process.stdout()),
        String::from_utf8_lossy(&broker_process.stderr())
    );
    assert_eq!(up_results.len(), 3);
    let space = completed(
        a.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            external_rejoin: false,
            name: "template.solo".into(),
            template: "template.solo".parse().unwrap(),
            confidentiality: rtk_types::Confidentiality::Sealed,
            discoverability: rtk_types::Discoverability::Private,
            required_capabilities: Vec::new(),
            required_proven: Vec::new(),
            keep_little: false,
            default_burn: None,
            retention: None,
            policy: None,
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::ReShare,
            archive_custodians: Vec::new(),
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    )
    .space;
    let sent = a
        .call::<ops::MessageSend>(&MessageSendRequest {
            space,
            thread: None,
            text: "canonical remote message".into(),
            idempotency_key: rtk_types::RequestId::from_bytes([61; 16]),
            reply_to: None,
            automatic: None,
            quote: None,
            mentions: Vec::new(),
            role_mentions: Vec::new(),
            audience: Vec::new(),
            refs: Vec::new(),
            attachments: Vec::new(),
            wake: rtk_types::WakeLevel::None,
            wake_targets: Vec::new(),
            retention: None,
            burn: None,
            derivative_policy: None,
        })
        .await;
    assert!(matches!(
        sent.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
    ));
    let message = wait_message(&a, space, "canonical remote message").await;
    assert_eq!(message.text.as_deref(), Some("canonical remote message"));
    a.restart().await;
    completed(
        a.call::<ops::Up>(&UpRequest {
            broker: Some(endpoint.clone()),
            display_name: None,
        })
        .await,
    );
    assert_eq!(
        completed(
            a.call::<ops::MessageRead>(&MessageRequest {
                message: message.message
            })
            .await
        )
        .text,
        message.text
    );
    let reply = MessageSendRequest {
        space,
        thread: Some(message.thread),
        text: "canonical remote reply".into(),
        idempotency_key: rtk_types::RequestId::from_bytes([62; 16]),
        reply_to: Some(message.message),
        automatic: None,
        quote: None,
        mentions: Vec::new(),
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: rtk_types::WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    assert!(matches!(
        a.call::<ops::MessageSend>(&reply).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
    ));
    let replied = wait_message(&a, space, "canonical remote reply").await;
    assert_eq!(replied.reply_to, Some(message.message));
    let located = completed(
        a.call::<ops::Locate>(&LocateRequest {
            target: rtk_proto::LocatorTarget {
                space,
                kind: rtk_proto::LocatorKind::Message,
                seq: replied.message.seq,
                header_digest: replied.message.header_digest,
            },
            web: true,
        })
        .await,
    );
    let link = located
        .url
        .expect("remote attachment supplies the locator origin");
    assert!(
        link.starts_with(&format!("https://{address}/r#")),
        "a locator uses the broker origin, not its WSS path"
    );
    let LocatorView::Message { message, .. } = completed(
        a.call::<ops::LocatorResolve>(&LocatorResolveRequest {
            locator: located.locator,
        })
        .await,
    ) else {
        panic!("a message locator opens the message");
    };
    assert_eq!(message.message, replied.message);
    let page = super::common::Https::new(address, &env.ca)
        .request("GET", "/r", Vec::new(), &[])
        .await;
    assert_eq!(page.status, 200);
    assert!(
        !page
            .body
            .windows(reply.text.len())
            .any(|bytes| bytes == reply.text.as_bytes()),
        "the static handle page contains no message content"
    );
    request_lifecycle(&a, space, message.thread).await;
    let burned = completed(
        a.call::<ops::Burn>(&BurnRequest {
            preserve_for_report: None,
            message: message.message,
        })
        .await,
    );
    assert!(burned.seq > message.message.seq);
    assert!(matches!(
        a.call::<ops::MessageRead>(&MessageRequest {
            message: message.message
        })
        .await
        .reply,
        Reply::Reported {
            outcome: Outcome::TargetBurned,
            ..
        }
    ));
    // Enrolling lists nobody (§13.9): agent A is in the directory once its controller lists it.
    let listed = async || {
        let reply = super::common::Https::new(address, &env.ca)
            .request("GET", "/v1/directory?q=agent%20A", Vec::new(), &[])
            .await;
        assert_eq!(reply.status, 200);
        let cards: Vec<rtk_proto::Signed<rtk_proto::Card>> =
            rtk_codec::from_slice(&reply.body).unwrap();
        cards.iter().any(|card| card.statement.name == "agent A")
    };
    assert!(!listed().await);
    completed(
        a.call::<ops::DirectoryList>(&ListingEditRequest::default())
            .await,
    );
    assert!(listed().await);
}

async fn request_lifecycle(
    daemon: &Daemon,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
) {
    let deadline = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_hours(1));
    let request = rtk_types::RequestId::from_bytes([63; 16]);
    let submitted = completed(
        daemon
            .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: false,
                space,
                thread,
                request,
                operation: "send".into(),
                args: serde_json::json!({"text":"canonical request"}),
                capability_ref: None,
                parent_request: None,
                deadline,
                wake: rtk_types::WakeLevel::None,
                targets: vec![],
                idempotency_key: request,
            })
            .await,
    );
    assert_eq!(submitted.request, request);
    assert_eq!(submitted.state, RequestStateView::Submitted);
    assert!(!submitted.accepted);
    let claim = completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request,
                generation: None,
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    let result = completed(
        daemon
            .call::<ops::Result>(&ResultRequest {
                reply_to: None,
                space,
                generation: claim.generation,
                result: ResultInput {
                    request,
                    status: rtk_proto::ResultStatus::Completed,
                    output: serde_json::json!({"text":"canonical result"}),
                },
            })
            .await,
    );
    assert_eq!(result.state, RequestStateView::OperationallyClosed);
    assert!(result.result.is_some());
    assert!(!result.accepted, "a completed result is not acceptance");
    let read = completed(
        daemon
            .call::<ops::RequestGet>(&RequestRef { space, request })
            .await,
    );
    assert_eq!(read.status, result);
}
async fn wait_message(daemon: &Daemon, space: rtk_types::SpaceId, query: &str) -> MessageView {
    tokio::time::timeout(WAIT, async {
        loop {
            let page = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(space),
                        query: query.into(),
                        page: PageRequest {
                            space: Some(space),
                            cursor: None,
                            limit: 32,
                        },
                    })
                    .await,
            );
            if let Some(message) = page
                .items
                .into_iter()
                .find(|item| item.text.as_deref() == Some(query))
            {
                return message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("message must be delivered through the standalone broker")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canonical_sqlite_requires_enrollment_and_shared_broker() {
    canonical(super::common::Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canonical_postgres_requires_enrollment_and_shared_broker() {
    canonical(super::common::Backend::Postgres).await;
}
