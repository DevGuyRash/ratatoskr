#![cfg(unix)]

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
        let state = tempfile::tempdir().unwrap();
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let authorization = token.authorization_header().as_str().to_owned();
        let mut child = Command::new(rtk_testkit::bin_path("rtkd", "rtkd"))
            .args(["run", "--state-dir"])
            .arg(state.path())
            .arg("--token-stdin")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).await.unwrap();
        let socket = state.path().join("api/rtkd.sock");
        let mut client = LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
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
    let _ = process.kill().await;
    let _ = daemon.child.kill().await;
}
