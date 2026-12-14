#![cfg(any(unix, windows))]

use rtk_api::{LocalClient, dto::Empty, ops};
use std::{process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

struct Daemon {
    _state: TempDir,
    child: tokio::process::Child,
    socket: std::path::PathBuf,
    authorization: String,
}

impl Daemon {
    async fn start() -> Self {
        let state = rtk_testkit::private_tempdir().unwrap();
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let authorization = token.authorization_header().as_str().to_owned();
        let mut child = Command::new(rtk_testkit::bin_path("rtkd", "rtkd"))
            .args(["run", "--state-dir"])
            .arg(state.path())
            .arg("--token-stdin")
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).await.unwrap();
        let socket = state.path().join("api/rtkd.sock");
        let mut client = LocalClient::new(&socket, rtk_ipc::current_user_id());
        client.set_token(token.authorization_header());
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if client
                    .call::<ops::DaemonStatus>(&Empty {}, Duration::from_secs(5))
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        Self {
            _state: state,
            child,
            socket,
            authorization,
        }
    }
}

#[tokio::test]
async fn real_cli_and_mcp_sessions_share_the_daemon_contract() {
    let mut daemon = Daemon::start().await;
    let rtk = rtk_testkit::bin_path("rtk-cli", "rtk");
    let cli = Command::new(&rtk)
        .args(["--json", "daemon", "status"])
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_API_SOCKET", &daemon.socket)
        .env("RTK_API_TOKEN", &daemon.authorization)
        .output()
        .await
        .unwrap();
    assert!(
        cli.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(response["operation"], "daemon.status");
    assert_eq!(response["reply"]["status"], "completed");

    let mcp = rtk_testkit::bin_path("rtk-mcp", "rtk-mcp");
    let mut process = Command::new(mcp)
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_API_SOCKET", &daemon.socket)
        .env("RTK_API_TOKEN", &daemon.authorization)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap());
    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .await
        .unwrap();
    let mut line = String::new();
    output.read_line(&mut line).await.unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&line).unwrap()["result"]["serverInfo"]["name"],
        "rtk-mcp"
    );
    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"pair\",\"arguments\":{}}}\n")
        .await
        .unwrap();
    line.clear();
    output.read_line(&mut line).await.unwrap();
    let pair: serde_json::Value = serde_json::from_str(&line).unwrap();
    let text = pair["result"]["content"][0]["text"].as_str().unwrap();
    let pair_response: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(pair_response["reply"]["outcome"], "capability-absent");

    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"daemon_status\",\"arguments\":{}}}\n")
        .await
        .unwrap();
    line.clear();
    output.read_line(&mut line).await.unwrap();
    let mcp_status: serde_json::Value = serde_json::from_str(&line).unwrap();
    let mcp_status_text = mcp_status["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_status_response: serde_json::Value = serde_json::from_str(mcp_status_text).unwrap();
    assert_eq!(mcp_status_response["operation"], response["operation"]);
    assert_eq!(
        mcp_status_response["reply"]["status"],
        response["reply"]["status"]
    );
    assert_eq!(
        mcp_status_response["reply"]["outcome"],
        response["reply"]["outcome"]
    );
    assert_eq!(
        mcp_status_response["reply"]["result"],
        response["reply"]["result"]
    );
    assert_eq!(mcp_status["result"]["isError"], false);

    let message_args = serde_json::json!({
        "space": "space:aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "text": "hello",
        "idempotency_key": "request:aaaaaaaaaaaaaaaaaaaaaaaaaa"
    });
    let cli_message = Command::new(&rtk)
        .args([
            "--json",
            "send",
            "--space",
            "space:aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--text",
            "hello",
            "--idempotency-key",
            "request:aaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_API_SOCKET", &daemon.socket)
        .env("RTK_API_TOKEN", &daemon.authorization)
        .output()
        .await
        .unwrap();
    let cli_message_value: serde_json::Value = serde_json::from_slice(&cli_message.stdout).unwrap();
    assert_eq!(cli_message_value["operation"], "message.send");
    assert!(cli_message_value["reply"]["outcome"].is_string());

    let message_call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "message_send", "arguments": message_args}
    });
    input
        .write_all(format!("{}\n", message_call).as_bytes())
        .await
        .unwrap();
    line.clear();
    output.read_line(&mut line).await.unwrap();
    let mcp_message: serde_json::Value = serde_json::from_str(&line).unwrap();
    let mcp_message_text = mcp_message["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let mcp_message_response: serde_json::Value = serde_json::from_str(mcp_message_text).unwrap();
    assert_eq!(
        mcp_message_response["operation"],
        cli_message_value["operation"]
    );
    assert_eq!(
        mcp_message_response["reply"]["status"],
        cli_message_value["reply"]["status"]
    );
    assert_eq!(
        mcp_message_response["reply"]["outcome"],
        cli_message_value["reply"]["outcome"]
    );
    assert_eq!(
        mcp_message["result"]["isError"],
        cli_message.status.code().unwrap_or(6) != 0 && cli_message.status.code() != Some(8)
    );
    let _ = process.kill().await;
    let _ = daemon.child.kill().await;
}

#[path = "e2e/network.rs"]
mod network;
