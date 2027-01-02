#![cfg(any(unix, windows))]

use rtk_api::{Operation, ops};
use serde_json::{Value, json};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

const WAIT: Duration = Duration::from_secs(30);

async fn request(stream: &mut rtk_ipc::LocalStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0_u8; 4096];
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        assert!(bytes.len() < 64 * 1024);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&bytes[..end]);
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")?
                        .parse::<usize>()
                        .ok()
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return bytes;
            }
        }
    }
}

async fn answer(stream: &mut rtk_ipc::LocalStream, value: &Value) {
    let body = serde_json::to_vec(value).unwrap();
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
}

/// The connection of the command itself, and its request. Before it, on a connection of its own, a
/// command asks the daemon what was not renewed in time, to tell whoever runs it (PRD §4.7).
async fn asked(listener: &rtk_ipc::PeerListener) -> (rtk_ipc::LocalStream, Vec<u8>) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let bytes = request(&mut stream).await;
    let status = rtk_api::OperationId::DaemonStatus;
    assert!(
        String::from_utf8_lossy(&bytes)
            .starts_with(&format!("POST {} HTTP/1.1\r\n", status.spec().path()))
    );
    let nothing = rtk_cli::reported(status, rtk_types::Outcome::TargetUnavailable, None);
    answer(&mut stream, &nothing).await;
    let (mut stream, _) = listener.accept().await.unwrap();
    let bytes = request(&mut stream).await;
    (stream, bytes)
}

fn rtk(socket: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rtk"));
    command
        .env_clear()
        .env("RTK_API_SOCKET", socket)
        .env("RTK_API_TOKEN", "Bearer test")
        .kill_on_drop(true);
    command
}

/// PRD §6.12: both locator URL forms resolve through the existing authenticated local API.
#[tokio::test]
async fn native_and_web_locators_reach_the_local_resolver() {
    use rtk_api::dto::LocatorResolveRequest;
    use rtk_proto::{LocatorKind, LocatorTarget};
    use rtk_types::{HeaderDigest, Seq, SpaceId};
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let mut rng = rtk_crypto::SeededRng::from_u64(42);
    let locator = rtk_links::locator::LocatorKey::generate(&mut rng)
        .seal(
            &LocatorTarget {
                space: SpaceId::from_bytes([7; 16]),
                kind: LocatorKind::Message,
                seq: Seq(5),
                header_digest: HeaderDigest::from_bytes([9; 32]),
            },
            &mut rng,
        )
        .unwrap();
    let expected = locator.clone();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, bytes) = asked(&listener).await;
            let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let headers = String::from_utf8_lossy(&bytes[..end]);
            assert!(headers.starts_with(&format!(
                "POST {} HTTP/1.1\r\n",
                rtk_api::OperationId::LocatorResolve.spec().path()
            )));
            let input: LocatorResolveRequest = serde_json::from_slice(&bytes[end..]).unwrap();
            assert_eq!(input.locator.decode().unwrap(), expected);
            answer(
                &mut stream,
                &rtk_cli::reported(
                    rtk_api::OperationId::LocatorResolve,
                    rtk_types::Outcome::NotVisible,
                    None,
                ),
            )
            .await;
        }
    });
    let native = rtk_links::locator::native(&locator);
    for url in [
        native.clone(),
        rtk_sdk::web_locator(&native, "https://broker.example").unwrap(),
    ] {
        let output = tokio::time::timeout(WAIT, rtk(&path).args(["--json", "open", &url]).output())
            .await
            .unwrap()
            .unwrap();
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(3), "{value}");
        assert_eq!(value["operation"], "locator.resolve");
        assert_eq!(value["reply"]["outcome"], "not-visible");
    }
    server.await.unwrap();
}

#[tokio::test]
async fn real_watch_emits_a_response_while_the_stream_remains_open() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let first = rtk_cli::reported(
        rtk_api::OperationId::StateWatch,
        rtk_types::Outcome::NotFound,
        None,
    );
    let (end, finish) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, bytes) = asked(&listener).await;
        assert!(String::from_utf8_lossy(&bytes).contains("accept: text/event-stream"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        stream
            .write_all(format!("event: response\ndata: {first}\n\n").as_bytes())
            .await
            .unwrap();
        finish.await.unwrap();
        stream.write_all(b"event: end\ndata: {}\n\n").await.unwrap();
    });
    let mut child = rtk(&path).args([
        "--json", "state", "watch", "--args",
        r#"{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1}"#,
    ]).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    tokio::time::timeout(WAIT, output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["operation"],
        "state.watch"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "output precedes stream termination"
    );
    end.send(()).unwrap();
    tokio::time::timeout(WAIT, child.wait())
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn daemon_uid_mismatch_sends_no_http_bytes_for_unary_or_watch() {
    for streaming in [false, true] {
        let dir = rtk_testkit::private_tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
            .await
            .unwrap();
        let server = tokio::spawn(async move {
            // `daemon status` itself is not preceded by the question of what was not renewed.
            let connections = if streaming { 2 } else { 1 };
            for _ in 0..connections {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut byte = [0_u8; 1];
                assert_eq!(
                    stream.read(&mut byte).await.unwrap(),
                    0,
                    "no bearer or arguments reach an unexpected peer"
                );
            }
        });
        let mut command = rtk(&path);
        command.args(["--json"]).env(
            "RTK_SERVER_UID",
            (rtk_ipc::current_user_id() + 1).to_string(),
        );
        if streaming {
            command.args(["state", "watch", "--args", r#"{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1}"#]);
        } else {
            command.args(["daemon", "status"]);
        }
        let output = tokio::time::timeout(WAIT, command.output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["reply"]["outcome"],
            "policy-denied"
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn generated_send_key_can_be_reused_after_an_unknown_outcome() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (mut stream, bytes) = asked(&listener).await;
            let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let body: Value = serde_json::from_slice(&bytes[end..]).unwrap();
            seen.push(body["idempotency_key"].clone());
            answer(
                &mut stream,
                &rtk_cli::reported(
                    rtk_api::OperationId::MessageSend,
                    rtk_types::Outcome::OutcomeUnknown { reason: None },
                    None,
                ),
            )
            .await;
        }
        assert_eq!(seen[0], seen[1]);
    });
    let first = rtk(&path)
        .args([
            "--json",
            "send",
            "--space",
            "space:aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--text",
            "hello",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(first.status.code(), Some(6));
    let stderr = String::from_utf8(first.stderr).unwrap();
    let key = stderr.trim().strip_prefix("idempotency-key=").unwrap();
    let _: rtk_types::RequestId = key.parse().unwrap();
    let retry = rtk(&path)
        .args([
            "--json",
            "send",
            "--space",
            "space:aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--text",
            "hello",
            "--idempotency-key",
            key,
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(retry.status.code(), Some(6));
    assert!(retry.stderr.is_empty());
    server.await.unwrap();
}

/// A daemon that is not running takes no request: its person is told so, and how to start it.
#[tokio::test]
async fn a_stopped_daemon_behind_a_named_socket_says_how_to_start_it() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let output = tokio::time::timeout(
        WAIT,
        rtk(&dir.path().join("api.sock"))
            .args(["--json", "inbox"])
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "target-unavailable", "{value}");
    assert_eq!(output.status.code(), Some(4));
    let reason = value["reply"]["reason"].as_str().unwrap();
    for part in ["nothing was carried out", "`rtk daemon run`"] {
        assert!(reason.contains(part), "{reason}");
    }
}

#[tokio::test]
async fn api_token_stdin_reads_one_bounded_line_without_waiting_for_eof() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let bytes = request(&mut stream).await;
        assert!(String::from_utf8_lossy(&bytes).contains("authorization: Bearer test"));
        answer(
            &mut stream,
            &rtk_cli::reported(
                rtk_api::OperationId::DaemonStatus,
                rtk_types::Outcome::TargetUnavailable,
                None,
            ),
        )
        .await;
    });
    let mut child = rtk(&path)
        .env_remove("RTK_API_TOKEN")
        .args(["--json", "--api-token-stdin", "daemon", "status"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"Bearer test\n").await.unwrap();
    let output = tokio::time::timeout(WAIT, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    drop(input);
    server.await.unwrap();
}

#[tokio::test]
async fn real_secret_put_preserves_refusal_and_rejects_untrusted_handoffs() {
    for (plan_mismatch, uid_mismatch) in [(false, false), (true, false), (false, true)] {
        let dir = rtk_testkit::private_tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let custody = dir.path().join("custodian.sock");
        let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
            .await
            .unwrap();
        let custodian = rtk_ipc::PeerListener::bind(&custody, rtk_ipc::current_user_id())
            .await
            .unwrap();
        let plan_socket = if plan_mismatch {
            dir.path().join("other.sock")
        } else {
            custody.clone()
        };
        let server = tokio::spawn(async move {
            let (mut stream, bytes) = asked(&listener).await;
            assert!(!bytes.windows(16).any(|part| part == b"value-from-stdin"));
            let start = bytes.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
            let plan_args: Value = serde_json::from_slice(&bytes[start..]).unwrap();
            assert_eq!(plan_args["source"], "file");
            let plan = ops::SecretPut::response(rtk_api::dto::Reply::Completed {
                result: rtk_api::dto::SecretPutResult::Handoff(rtk_api::dto::SecretIngestPlan {
                    custodian_socket: plan_socket.display().to_string(),
                    request: rtk_types::RequestId::from_bytes([7; 16]),
                    proposal: None,
                }),
            })
            .unwrap();
            answer(&mut stream, &serde_json::to_value(plan).unwrap()).await;
        });
        let (cancel, canceled) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            tokio::select! {
                connection = custodian.accept() => {
                    let (mut stream, _) = connection.unwrap();
                    if uid_mismatch || plan_mismatch {
                        let mut byte = [0_u8; 1];
                        assert_eq!(stream.read(&mut byte).await.unwrap(), 0,
                            "refusal happens before the bearer or value is written");
                    } else {
                        let bytes = request(&mut stream).await;
                        assert!(bytes.ends_with(b"value-from-stdin"));
                        let refused = rtk_custodian::protocol::IngestAnswer::Refused(rtk_types::Outcome::PolicyDenied);
                        answer(&mut stream, &serde_json::to_value(refused).unwrap()).await;
                    }
                }
                _ = canceled => assert!(plan_mismatch),
            }
        });
        let value_path = dir.path().join("value");
        std::fs::write(&value_path, b"value-from-stdin").unwrap();
        let metadata = json!({"metadata": {
            "declared_entropy_bits": null, "display_name": "test", "kind": "token",
            "origin": "import", "recipients": ["principal:aaaaaaaaaaaaaaaaaaaaaaaaaa"],
            "space": "space:aaaaaaaaaaaaaaaaaaaaaaaaaa", "value_len": 16,
            "production": false, "creator_declares_minting": false,
            "policy": {"bound_uses": [], "contained_uses": [], "veiled_uses": [],
                "relay_to": [], "max_relay_depth": 0, "budget": {"mode":"none"},
                "expiry": 1000, "reveal": "never", "acknowledgments": [], "adapter_domain": null,
                "require_charged": true, "q_l": 16, "high_value": false, "require_attested": false}
        }});
        let output = tokio::time::timeout(
            WAIT,
            rtk(&path)
                .args([
                    "--json",
                    "secret",
                    "put",
                    "--metadata",
                    &metadata.to_string(),
                    "--value-file",
                ])
                .arg(&value_path)
                .env("RTK_CUSTODIAN_SOCKET", &custody)
                .env("RTK_CUSTODIAN_TOKEN", "Bearer test")
                .env(
                    "RTK_CUSTODIAN_UID",
                    (rtk_ipc::current_user_id() + u32::from(uid_mismatch)).to_string(),
                )
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["reply"]["outcome"], "policy-denied", "{response}");
        assert_eq!(output.status.code(), Some(3));
        let _ = cancel.send(());
        server.await.unwrap();
        peer.await.unwrap();
    }
}

/// PRD §17.5: a command that takes one request as `--args` sends that request to its operation, and
/// hands on the daemon's typed answer with the exit status the table gives it.
#[tokio::test]
async fn every_plain_command_sends_its_request_and_exits_by_the_table() {
    fn plain(of: &clap::Command, path: &[String], found: &mut Vec<Vec<String>>) {
        for command in of.get_subcommands() {
            let path = [path, &[command.get_name().to_owned()]].concat();
            if command.has_subcommands() {
                plain(command, &path, found);
            } else if command
                .get_arguments()
                .map(|arg| arg.get_id().as_str())
                .eq(["args"])
            {
                found.push(path);
            }
        }
    }
    let mut commands = Vec::new();
    let grammar = <rtk_cli::command::Cli as clap::CommandFactory>::command();
    plain(&grammar, &[], &mut commands);
    let requests: Value =
        serde_json::from_str(include_str!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let codes: Vec<(String, i32)> =
        serde_json::from_str(include_str!("../../rtk-api/tests/golden/exit-codes.json")).unwrap();
    // Those with a parameter have their own spelling. A ceremony adds steps on this side, and an
    // overloaded daemon is asked again.
    let codes: Vec<_> = codes
        .into_iter()
        .filter(|(outcome, _)| {
            !outcome.contains([':', ' ', ','])
                && !["ceremony-required", "overloaded"].contains(&outcome.as_str())
        })
        .collect();

    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let mut tried = 0;
    for command in commands {
        let typed = command.join(" ");
        let wrong = rtk(&path)
            .arg("--json")
            .args(&command)
            .arg("--no-such-option")
            .output()
            .await
            .unwrap();
        let wrong: Value = serde_json::from_slice(&wrong.stdout).unwrap();
        let name = wrong["operation"].as_str().unwrap();
        let operation = rtk_api::operation(name).unwrap();
        let request = &requests[name];
        // Its status is what every command asks for first.
        if request.is_null() || operation.id == rtk_api::OperationId::DaemonStatus {
            continue;
        }
        let (outcome, code) = &codes[tried % codes.len()];
        tried += 1;
        let mut reply = rtk_cli::reported(operation.id, rtk_types::Outcome::Failed, None);
        reply["reply"]["outcome"] = json!(outcome);
        let child = rtk(&path)
            .arg("--json")
            .args(&command)
            .args(["--args", &request.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let served = async {
            let (mut stream, bytes) = asked(&listener).await;
            answer(&mut stream, &reply).await;
            bytes
        };
        let (bytes, output) = tokio::time::timeout(WAIT, async {
            tokio::join!(served, child.wait_with_output())
        })
        .await
        .unwrap_or_else(|_| panic!("{typed} did not ask its operation"));
        let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(
            String::from_utf8_lossy(&bytes[..end])
                .starts_with(&format!("POST {} HTTP/1.1\r\n", operation.path())),
            "{typed}"
        );
        let mut sent: Value = serde_json::from_slice(&bytes[end..]).unwrap();
        // The key a repeat of the command uses is added where none was given.
        if request.get("idempotency_key").is_none() {
            sent.as_object_mut().unwrap().remove("idempotency_key");
        }
        assert_eq!(&sent, request, "{typed}");
        let output = output.unwrap();
        assert_eq!(output.status.code(), Some(*code), "{typed}: {outcome}");
        let got: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(got["operation"], name, "{typed}");
        assert_eq!(got["reply"]["outcome"], json!(outcome), "{typed}");
    }
    assert!(tried > 100, "{tried}");
}

/// PRD §9.4. The caller sees the warning even while the daemon still holds the answer.
#[tokio::test]
async fn warn_about_expired_file_keys_before_reporting() {
    use rtk_types::{HeaderDigest, MessageRef, PrincipalId, Seq, SpaceId};
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let message = MessageRef {
        space: SpaceId::from_bytes([3; 16]),
        seq: Seq(2),
        header_digest: HeaderDigest::from_bytes([4; 32]),
    };
    let args = json!({
        "messages":[message], "moderator":PrincipalId::from_bytes([5; 16]), "reason":"private text"
    })
    .to_string();
    let mut child = rtk(&path)
        .args(["--json", "report", "--args", &args])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut stream, bytes) = tokio::time::timeout(WAIT, asked(&listener)).await.unwrap();
    let operation = rtk_api::OperationId::Report;
    assert!(
        String::from_utf8_lossy(&bytes).starts_with(&format!("POST {} ", operation.spec().path()))
    );
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let warning = tokio::time::timeout(WAIT, lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        warning.contains("file keys") && warning.contains("expired"),
        "{warning}"
    );
    assert!(!warning.contains("private text"));
    answer(
        &mut stream,
        &rtk_cli::reported(operation, rtk_types::Outcome::NotVisible, None),
    )
    .await;
    let output = tokio::time::timeout(WAIT, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["reply"]["outcome"], "not-visible");
}
