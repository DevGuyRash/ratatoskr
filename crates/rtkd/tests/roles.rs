#![cfg(unix)]
mod common;
use rand_core::RngCore;
use rtk_env::{Clock, SystemClock};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::{
    custody::CustodianPeer,
    process::ProcessRole,
    supervisor::{RestartPolicy, RoleState, Supervisor, SupervisorPlan},
};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn local_api_reference_groups_round_trip_after_up_and_broker_dies_with_parent() {
    let mut fixture = common::DaemonFixture::start().await;
    let up = fixture
        .client
        .call::<rtk_api::ops::Up>(
            &rtk_api::dto::UpRequest {
                broker: None,
                display_name: None,
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result } = up.reply else {
        panic!("up refused")
    };
    let device = result.device;
    let principal = result.principal;
    let devices = fixture
        .client
        .call::<rtk_api::ops::DeviceList>(
            &rtk_api::dto::PrincipalPageRequest {
                principal,
                cursor: None,
                limit: 10,
            },
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(matches!(
        devices.reply,
        rtk_api::dto::Reply::Completed { .. }
    ));
    let device = fixture
        .client
        .call::<rtk_api::ops::DeviceGet>(
            &rtk_api::dto::DeviceRequest { device },
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(matches!(
        device.reply,
        rtk_api::dto::Reply::Completed { .. }
    ));
    let keys = fixture
        .client
        .call::<rtk_api::ops::KeyList>(
            &rtk_api::dto::PrincipalPageRequest {
                principal,
                cursor: None,
                limit: 10,
            },
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(matches!(keys.reply, rtk_api::dto::Reply::Completed { .. }));
    let handle = fixture
        .client
        .call::<rtk_api::ops::HandleResolve>(
            &rtk_api::dto::HandleRequest {
                handle: "missing@example.invalid".into(),
            },
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(matches!(
        handle.reply,
        rtk_api::dto::Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            ..
        }
    ));
    #[cfg(target_os = "linux")]
    let broker_pid = {
        let parent = fixture.child.id().unwrap();
        let mut brokers = std::collections::BTreeSet::new();
        for task in std::fs::read_dir(format!("/proc/{parent}/task")).unwrap() {
            let children = std::fs::read_to_string(task.unwrap().path().join("children")).unwrap();
            for pid in children.split_whitespace() {
                let command = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
                if command.split(|byte| *byte == 0).any(|arg| arg == b"broker") {
                    brokers.insert(pid.parse::<i32>().unwrap());
                }
            }
        }
        assert_eq!(brokers.len(), 1, "up owns one separate broker process");
        brokers.into_iter().next().unwrap()
    };
    fixture.child.kill().await.unwrap();
    #[cfg(target_os = "linux")]
    {
        let stopped = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match std::fs::read_to_string(format!("/proc/{broker_pid}/stat")) {
                    Ok(stat) => {
                        let (_, fields) = stat.rsplit_once(") ").unwrap();
                        if matches!(fields.split_whitespace().next(), Some("Z" | "X")) {
                            break;
                        }
                    }
                    // A broker reaped between opening and reading stat yields ESRCH.
                    Err(error)
                        if matches!(
                            error.raw_os_error(),
                            Some(nix::libc::ENOENT | nix::libc::ESRCH)
                        ) =>
                    {
                        break;
                    }
                    Err(error) => panic!("broker process state: {error}"),
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        // A broken lifetime binding must fail without leaving this test's broker serving.
        if stopped.is_err() {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(broker_pid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
        stopped.expect("the embedded broker exits after abrupt daemon death");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn embedded_broker_refuses_an_already_missing_parent_before_loading_configuration() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rtkd"))
        .args(["broker", "--parent-pid", "1"])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(rtk_api::outcomes::exit_code(&Outcome::CapabilityAbsent) as i32)
    );
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("managed parent exited before child entry")
    );
}

#[tokio::test]
async fn real_custodian_has_private_state_distinct_creator_credentials_and_fails_closed_on_death() {
    let directory = tempfile::tempdir().unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(env!("CARGO_BIN_EXE_rtkd")),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(SystemClock),
        directory.path().to_path_buf(),
    )
    .unwrap();
    let mut handle = supervisor.role(ProcessRole::Custodian).unwrap();
    let running = handle.wait_running().await.unwrap();
    let RoleState::Running { pid, .. } = running else {
        panic!("custodian did not run")
    };
    assert_ne!(pid, std::process::id());
    let peer = CustodianPeer::Local(handle.clone());
    let info = peer.describe().await.unwrap();
    assert_eq!(
        info.conformance.statement.earned_once_published,
        rtk_types::CustodianClass::Sc3
    );
    assert!(!info.conformance.statement.attested);
    info.conformance
        .verify(&info.identity.statement_key)
        .unwrap();
    let principal = rtk_types::PrincipalId::from_bytes([17; 16]);
    let creator = peer.creator(principal).await.unwrap();
    let other = peer.creator(principal).await.unwrap();
    assert_ne!(creator.socket(), other.socket());
    assert_ne!(creator.token().as_bytes(), other.token().as_bytes());
    assert!(
        rtk_ipc::connect_unix(creator.socket(), other.token())
            .await
            .is_err()
    );
    // A creator credential must never authenticate to the adjacent gate socket.
    assert!(
        rtk_ipc::connect_unix(
            creator.socket().with_file_name("gate.sock"),
            creator.token()
        )
        .await
        .is_err()
    );
    let (context, request, canary) = imported(principal, info.identity.custodian_key);
    let answer = rtk_custodian::serve::put_secret(
        creator.socket(),
        creator.token(),
        context,
        request,
        zeroize::Zeroizing::new(canary.clone()),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            answer,
            rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
        ),
        "first import must await the independent activation ceremony"
    );
    let http = peer.http_creator(principal).await.unwrap();
    let (creator_context, import, http_canary) = imported(principal, info.identity.custodian_key);
    let metadata = serde_json::to_vec(&rtkd_core::ingest_http::HttpImport {
        creator: creator_context,
        request: import,
    })
    .unwrap();
    let (status, _) =
        http_import_request(http.socket(), other.token(), "POST", "/v1/imports", &[]).await;
    assert_eq!(status, 401);
    let mut value_field: serde_json::Value = serde_json::from_slice(&metadata).unwrap();
    value_field["value"] = serde_json::json!("values never belong to metadata");
    let (_, malformed) = http_import_request(
        http.socket(),
        http.token(),
        "POST",
        "/v1/imports",
        &serde_json::to_vec(&value_field).unwrap(),
    )
    .await;
    assert!(matches!(
        serde_json::from_slice::<rtk_custodian::protocol::IngestAnswer>(&malformed).unwrap(),
        rtk_custodian::protocol::IngestAnswer::Refused(Outcome::Malformed)
    ));
    let mut foreign: rtkd_core::ingest_http::HttpImport =
        serde_json::from_slice(&metadata).unwrap();
    foreign.creator.principal = rtk_types::PrincipalId::from_bytes([16; 16]);
    let (_, denied) = http_import_request(
        http.socket(),
        http.token(),
        "POST",
        "/v1/imports",
        &serde_json::to_vec(&foreign).unwrap(),
    )
    .await;
    assert!(matches!(
        serde_json::from_slice::<rtk_custodian::protocol::IngestAnswer>(&denied).unwrap(),
        rtk_custodian::protocol::IngestAnswer::Refused(Outcome::PolicyDenied)
    ));
    let (status, body) = http_import_request(
        http.socket(),
        http.token(),
        "POST",
        "/v1/imports",
        &metadata,
    )
    .await;
    assert_eq!(status, 200);
    let plan: rtkd_core::ingest_http::HttpImportPlan = serde_json::from_slice(&body).unwrap();
    let path = format!("/v1/imports/{}", plan.request);
    let (status, body) =
        http_import_request(http.socket(), http.token(), "PUT", &path, &http_canary).await;
    assert_eq!(status, 200);
    let answer: rtk_custodian::protocol::IngestAnswer = serde_json::from_slice(&body).unwrap();
    assert!(matches!(
        answer,
        rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
    ));
    let (_, repeated) = http_import_request(http.socket(), http.token(), "PUT", &path, &[]).await;
    assert!(matches!(
        serde_json::from_slice::<rtk_custodian::protocol::IngestAnswer>(&repeated).unwrap(),
        rtk_custodian::protocol::IngestAnswer::Refused(Outcome::NotFound)
    ));
    // No canary bytes are persisted unsealed in the custodian's SQLite/WAL or key files.
    for entry in std::fs::read_dir(directory.path().join("custodian")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let bytes = std::fs::read(entry.path()).unwrap();
            assert!(!bytes.windows(canary.len()).any(|window| window == canary));
            assert!(
                !bytes
                    .windows(http_canary.len())
                    .any(|window| window == http_canary)
            );
        }
    }
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    let lost = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if handle.check().is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(lost.is_ok());
    assert_eq!(
        peer.describe().await.unwrap_err().outcome(),
        Outcome::TargetUnavailable
    );
    supervisor.shutdown().await.unwrap();
    assert!(!creator.socket().exists());
}

fn imported(
    principal: rtk_types::PrincipalId,
    key: rtk_crypto::X25519Public,
) -> (
    rtk_custodian::protocol::CreatorContext,
    rtk_proto::IngestRequest,
    Vec<u8>,
) {
    use rtk_secrets::{
        budget::{BudgetMode, BudgetPolicy, Rate},
        custody::CapabilityEvidence,
        ledger::Charge,
        policy::{
            Acknowledgments, ContainedForm, Destination, PolicyCredential, Recipient, Reveal,
            UseClause, UseForm, UsePolicy,
        },
    };
    use rtk_types::*;
    let now = SystemClock.now();
    let mut entropy = zeroize::Zeroizing::new([0; 32]);
    rand_core::OsRng.fill_bytes(&mut *entropy);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&entropy);
    let holder =
        rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Session);
    let mut canary = vec![0; 64];
    rand_core::OsRng.fill_bytes(&mut canary);
    let mut id = [0; 16];
    rand_core::OsRng.fill_bytes(&mut id);
    let policy = UsePolicy {
        handle: SecretHandleId::from_bytes(id),
        lineage: LineageId::from_bytes(id),
        creator: principal,
        generation: Generation(1),
        evidence: CapabilityEvidence {
            kind: SecretKind::Opaque,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            device: None,
            principal,
            agent: false,
            custodian: rtk_secrets::CustodianId::from(key),
        }],
        uses: vec![UseClause {
            name: "http-header".into(),
            form: UseForm::Contained {
                form: ContainedForm::HttpHeader,
                position: "authorization".into(),
                method: Some("GET".into()),
                path_prefix: Some("/resource".into()),
            },
            destination: Destination::Origin {
                origin: "https://example.org".into(),
                identity_pin: [3; 32],
            },
            class: UseClass::Mediated(MraClass::Mra4),
            parameters: Default::default(),
            effect: EffectClass::E1,
            charged: false,
            response_alphabet: Charge::bits(1).unwrap(),
            rate: Some(Rate {
                count: 1,
                per: DurationMs::from_mins(1),
            }),
            twin: None,
        }],
        relay: None,
        depth: 0,
        budget: BudgetPolicy {
            carry: None,
            grown: None,
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
        },
        expires: now.saturating_add(DurationMs::from_hours(1)),
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    };
    let credential = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder.verifying_key().to_bytes(),
        now,
        policy.expires,
        &mut rand_core::OsRng,
    )
    .unwrap();
    let policy = rtk_custodian::PolicyBundle {
        pair: None,
        policy,
        root: None,
        relays: Vec::new(),
        token: credential.token().to_bytes(),
        grant: None,
        activation: None,
        grants: Vec::new(),
    }
    .encode()
    .unwrap();
    let context = rtk_custodian::protocol::CreatorContext {
        principal,
        root: issuer.root().unwrap(),
        source: rtk_custodian::protocol::ValueSource::Stdin,
        unconfined_same_user_agent: true,
    };
    let request = rtk_proto::IngestRequest {
        space: SpaceId::from_bytes([18; 16]),
        display_name: "test import".into(),
        kind: SecretKind::Opaque,
        origin: rtk_proto::IngestOrigin::Import,
        declared_entropy_bits: Some(128),
        policy,
        recipients: vec![rtk_proto::CustodianRecipient {
            principal,
            device: DeviceId::from_bytes([19; 16]),
            custodian_key: key,
        }],
        value_len: canary.len() as u64,
    };
    (context, request, canary)
}

#[tokio::test]
async fn run_serves_typed_http_with_a_real_custodian_and_sigterm_reaps_it() {
    use tokio::io::AsyncWriteExt;
    let directory = tempfile::tempdir().unwrap();
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::OsRng.fill_bytes(&mut *seed);
    let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtkd"))
        .args(["run", "--state-dir"])
        .arg(directory.path())
        .arg("--token-stdin")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    daemon
        .stdin
        .take()
        .unwrap()
        .write_all(&*seed)
        .await
        .unwrap();
    let pid = daemon.id().unwrap();
    let socket = directory.path().join("api/rtkd.sock");
    let mut client = rtk_api::LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
    client.set_token(token.authorization_header());
    tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            assert!(
                daemon.try_wait().unwrap().is_none(),
                "daemon exited during startup"
            );
            if let Ok(answer) = client
                .call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {}, Duration::from_secs(5))
                .await
            {
                let rtk_api::dto::Reply::Completed { result } = answer.reply else {
                    panic!("status refused")
                };
                assert!(
                    result
                        .running
                        .contains(&rtk_api::dto::DaemonRole::Custodian)
                );
                assert_eq!(result.classes.custodian, rtk_types::CustodianClass::Sc3);
                assert_eq!(result.classes.construction_id.as_deref(), Some("none"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    if std::process::Command::new("curl")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
    {
        let mut curl = tokio::process::Command::new("curl")
            .env_clear()
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--header",
                "Content-Type: application/json",
                "--config",
                "-",
                "--unix-socket",
            ])
            .arg(&socket)
            .args([
                "--request",
                "POST",
                "--data-binary",
                "{}",
                "http://localhost/v1/operations/daemon.status",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let header = token.authorization_header();
        let config =
            zeroize::Zeroizing::new(format!("header = \"Authorization: {}\"\n", header.as_str()));
        curl.stdin
            .take()
            .unwrap()
            .write_all(config.as_bytes())
            .await
            .unwrap();
        let output = tokio::time::timeout(Duration::from_secs(30), curl.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "curl could not reach the real daemon"
        );
        let response: rtk_api::dto::Response<rtk_api::dto::DaemonStatus> =
            serde_json::from_slice(&output.stdout).unwrap();
        let rtk_api::dto::Reply::Completed { result } = response.reply else {
            panic!("curl status refusal")
        };
        assert!(
            result
                .running
                .contains(&rtk_api::dto::DaemonRole::Custodian)
        );
    }
    let initial = client
        .call::<rtk_api::ops::ConfigGet>(&rtk_api::dto::Empty {}, Duration::from_secs(5))
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result: initial } = initial.reply else {
        panic!("configuration read")
    };
    assert!(!initial.restart_required);
    let document = rtk_api::dto::ConfigDocument {
        toml: "[loopback]\nallowed_origins = [\"https://frontend.example\"]\n".into(),
    };
    let changed = client
        .call::<rtk_api::ops::ConfigSet>(&document, Duration::from_secs(5))
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result: changed } = changed.reply else {
        panic!("configuration write")
    };
    assert!(changed.restart_required);
    let read = client
        .call::<rtk_api::ops::ConfigGet>(&rtk_api::dto::Empty {}, Duration::from_secs(5))
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result: read } = read.reply else {
        panic!("configuration read after replace")
    };
    assert_eq!(changed, read);
    let persisted =
        rtkd_core::config::DaemonConfig::load(directory.path().join("daemon.toml")).unwrap();
    assert_eq!(persisted.to_toml().unwrap(), changed.toml);
    for invalid in [
        "credential_value = \"forbidden\"".to_owned(),
        format!(
            "broker_endpoint = \"https://example.org/{}{}\"",
            ["gh", "p_"].concat(),
            "a".repeat(32)
        ),
    ] {
        let refused = client
            .call::<rtk_api::ops::ConfigSet>(
                &rtk_api::dto::ConfigDocument { toml: invalid },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(matches!(
            refused.reply.outcome(),
            Some(Outcome::Malformed | Outcome::PolicyDenied)
        ));
        assert_eq!(
            rtkd_core::config::DaemonConfig::load(directory.path().join("daemon.toml"))
                .unwrap()
                .to_toml()
                .unwrap(),
            changed.toml
        );
    }
    let answer = client
        .call::<rtk_api::ops::Pair>(&Default::default(), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(answer.reply.outcome(), Some(&Outcome::CapabilityAbsent));
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(30), daemon.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(
        !socket.exists(),
        "SIGTERM must close and remove the local API socket"
    );
}

async fn http_import_request(
    socket: &std::path::Path,
    token: &rtk_ipc::ClientToken,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    http_import_authorized(
        socket,
        token.authorization_header().as_str(),
        method,
        path,
        body,
    )
    .await
}
async fn http_import_authorized(
    socket: &std::path::Path,
    authorization: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let header = zeroize::Zeroizing::new(format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        authorization,
        body.len()
    ));
    stream.write_all(header.as_bytes()).await.unwrap();
    // Several writes exercise streaming without forwarding a value through any control IPC.
    for part in body.chunks(7) {
        if let Err(error) = stream.write_all(part).await {
            assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ),
                "HTTP body write: {error}"
            );
            break;
        }
    }
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        stream.take(2 * 1024 * 1024).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let split = response.windows(4).position(|s| s == b"\r\n\r\n").unwrap();
    let header = std::str::from_utf8(&response[..split]).unwrap();
    let status = header.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, response[split + 4..].to_vec())
}

// A subprocess fixture owns the real custodian and never has the creator's value. The parent
// test is the creator/scanner. This avoids a false negative from scanning a different daemon
// or a false positive from retaining the test canary in the supervisor's own test stack.
#[test]
#[ignore = "subprocess fixture for direct HTTP ingestion"]
fn http_ingest_supervisor_fixture() {
    use std::io::Write;
    let directory = std::env::var_os("RTK_HTTP_INGEST_FIXTURE").expect("subprocess-only fixture");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let supervisor = Supervisor::start_in(
            SupervisorPlan::user(env!("CARGO_BIN_EXE_rtkd")),
            RestartPolicy {
                max_restarts: 0,
                start_timeout: Duration::from_secs(180),
                ..Default::default()
            },
            Arc::new(SystemClock),
            std::path::PathBuf::from(directory),
        )
        .unwrap();
        let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
        let RoleState::Running { pid, .. } = role.wait_running().await.unwrap() else {
            panic!("custodian readiness")
        };
        let peer = CustodianPeer::Local(role);
        let info = peer.describe().await.unwrap();
        let lease = peer
            .http_creator(rtk_types::PrincipalId::from_bytes([17; 16]))
            .await
            .unwrap();
        let header = lease.token().authorization_header();
        // A private pipe to the creator, not logs; no value is sent back on this pipe.
        println!(
            "INGEST-FIXTURE:{}",
            serde_json::to_string(&(
                lease.socket(),
                header.as_str(),
                info.identity.custodian_key,
                pid
            ))
            .unwrap()
        );
        std::io::stdout().flush().unwrap();
        let mut stop = [0; 1];
        std::io::Read::read_exact(&mut std::io::stdin(), &mut stop).unwrap();
        supervisor.shutdown().await.unwrap();
    });
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_import_value_is_present_only_in_the_custodian_process() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let directory = tempfile::tempdir().unwrap();
    let mut endpoint = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "http_ingest_supervisor_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env_clear()
        .env("RTK_HTTP_INGEST_FIXTURE", directory.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let endpoint_pid = endpoint.id().unwrap();
    let mut lines = BufReader::new(endpoint.stdout.take().unwrap()).lines();
    let (socket, authorization, key, custodian_pid): (
        std::path::PathBuf,
        String,
        rtk_crypto::X25519Public,
        u32,
    ) = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            let line = lines
                .next_line()
                .await
                .unwrap()
                .expect("fixture closed before readiness");
            if let Some(json) = line.strip_prefix("INGEST-FIXTURE:") {
                break serde_json::from_str(json).unwrap();
            }
        }
    })
    .await
    .unwrap();
    let authorization = zeroize::Zeroizing::new(authorization);
    let (creator, mut request, canary) =
        imported(rtk_types::PrincipalId::from_bytes([17; 16]), key);
    // Hold the upload after the canary while the custodian is awaiting its final bytes. The
    // positive control proves the scanner can see the value on the actual ingest path.
    request.value_len += 1;
    let metadata =
        serde_json::to_vec(&rtkd_core::ingest_http::HttpImport { creator, request }).unwrap();
    let (status, body) =
        http_import_authorized(&socket, &authorization, "POST", "/v1/imports", &metadata).await;
    assert_eq!(status, 200);
    let plan: rtkd_core::ingest_http::HttpImportPlan = serde_json::from_slice(&body).unwrap();
    let mut upload = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let header = zeroize::Zeroizing::new(format!(
        "PUT /v1/imports/{} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        plan.request,
        authorization.as_str(),
        canary.len() + 1
    ));
    upload.write_all(header.as_bytes()).await.unwrap();
    upload.write_all(&canary).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if process_contains(custodian_pid, &canary) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("scanner positive control did not observe the custodian upload");
    assert!(
        !process_contains(endpoint_pid, &canary),
        "secret bytes reached the endpoint supervisor"
    );
    let environment = std::fs::read(format!("/proc/{endpoint_pid}/environ")).unwrap();
    assert!(
        !environment
            .windows(canary.len())
            .any(|bytes| bytes == canary)
    );
    upload.write_all(&[1]).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), upload.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let split = reply.windows(4).position(|s| s == b"\r\n\r\n").unwrap();
    assert!(matches!(
        serde_json::from_slice::<rtk_custodian::protocol::IngestAnswer>(&reply[split + 4..])
            .unwrap(),
        rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
    ));
    assert!(!process_contains(endpoint_pid, &canary));
    endpoint
        .stdin
        .take()
        .unwrap()
        .write_all(&[1])
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(30), endpoint.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(!socket.exists());
}

#[cfg(target_os = "linux")]
fn process_contains(pid: u32, canary: &[u8]) -> bool {
    use std::os::unix::fs::FileExt;
    struct Frozen(nix::unistd::Pid);
    impl Drop for Frozen {
        fn drop(&mut self) {
            let _ = nix::sys::signal::kill(self.0, nix::sys::signal::Signal::SIGCONT);
        }
    }
    let process = nix::unistd::Pid::from_raw(pid as i32);
    nix::sys::signal::kill(process, nix::sys::signal::Signal::SIGSTOP).unwrap();
    let _frozen = Frozen(process);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let stopped = std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .all(|entry| {
                let path = entry.unwrap().path().join("status");
                let Ok(status) = std::fs::read_to_string(path) else {
                    return false;
                };
                status
                    .lines()
                    .any(|line| line.starts_with("State:") && line.contains("T (stopped)"))
            });
        if stopped {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "process did not stop for a coherent memory scan"
        );
        std::thread::yield_now();
    }
    // rtk-testkit in this checkout has no CanaryScanner. Scan every readable userspace map
    // through procfs, with overlapping bounded buffers so chunk boundaries cannot hide a hit.
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let memory = std::fs::File::open(format!("/proc/{pid}/mem"))
        .expect("process memory access is required for the canary proof");
    let pages = std::fs::File::open(format!("/proc/{pid}/pagemap")).unwrap();
    let smaps = std::fs::read_to_string(format!("/proc/{pid}/smaps")).unwrap();
    let page_size = smaps
        .lines()
        .find_map(|line| {
            line.strip_prefix("KernelPageSize:")
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap()
        * 1024;
    let finder = memchr::memmem::Finder::new(canary);
    let mut page_flags = vec![0; 4096 * 8];
    let mut buffer = zeroize::Zeroizing::new(vec![0; 1024 * 1024 + canary.len()]);
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap();
        if !fields.next().unwrap().starts_with('r') || line.contains("[vvar") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let mut at = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        while at < end {
            let count = usize::try_from((end - at).min(buffer.len() as u64)).unwrap();
            let count = match memory.read_at(&mut buffer[..count], at) {
                Ok(count) => count,
                Err(error) => {
                    let entries = ((end - at).div_ceil(page_size)).min(4096) as usize;
                    pages
                        .read_exact_at(&mut page_flags[..entries * 8], (at / page_size) * 8)
                        .unwrap();
                    // Linux 6.15+ pagemap bit 58 identifies MADV_GUARD_INSTALL pages. Recent
                    // glibc keeps those inaccessible guards inside otherwise rw-p VMAs.
                    // They contain no readable storage; every other error fails the proof.
                    let guarded = page_flags[..entries * 8]
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .take_while(|entry| u64::from_le_bytes(**entry) & (1 << 58) != 0)
                        .count();
                    if guarded != 0 {
                        at = (at / page_size + guarded as u64) * page_size;
                        continue;
                    }
                    panic!("readable process {pid} map {line} at {at:x}: {error}");
                }
            };
            assert_ne!(count, 0, "short process map read");
            if finder.find(&buffer[..count]).is_some() {
                return true;
            }
            if at + count as u64 == end {
                break;
            }
            at += (count - (canary.len() - 1).min(count - 1)) as u64;
        }
    }
    false
}
