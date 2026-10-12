#![cfg(target_os = "linux")]

use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

#[tokio::test]
async fn stdio_sigterm_reaps_its_owned_daemon() {
    let state = tempfile::tempdir().unwrap();
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"))
        .env_clear()
        .env("RTKD_BIN", binary)
        .args(["--start-daemon", "--state-dir"])
        .arg(state.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = mcp.stdin.take().unwrap();
    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .await
        .unwrap();
    let mut output = BufReader::new(mcp.stdout.take().unwrap());
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(90), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&line).unwrap()["id"],
        1
    );
    let owned = std::fs::read_dir(format!("/proc/{}/task", mcp.id().unwrap()))
        .unwrap()
        .flat_map(|entry| {
            std::fs::read_to_string(entry.unwrap().path().join("children"))
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(owned.len(), 1);
    assert!(
        std::process::Command::new("/usr/bin/kill")
            .args(["-TERM", &mcp.id().unwrap().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let status = tokio::time::timeout(Duration::from_secs(30), mcp.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    assert!(
        !std::path::Path::new(&format!("/proc/{}", owned[0])).exists(),
        "stdio signal cleanup reaps the lease"
    );
    drop(input);
}
