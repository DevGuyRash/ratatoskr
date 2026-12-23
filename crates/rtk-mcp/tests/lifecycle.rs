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

/// A harness's stdio server on the installation in `state`.
struct Harness {
    child: tokio::process::Child,
    input: tokio::process::ChildStdin,
    output: BufReader<tokio::process::ChildStdout>,
}

impl Harness {
    fn start(state: &std::path::Path, agent: Option<&str>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"));
        command
            .env_clear()
            .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
            .args(["--start-daemon", "--state-dir"])
            .arg(state);
        if let Some(agent) = agent {
            command.env("RTK_AGENT", agent);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    /// The agent this server acts as, as the daemon sees it.
    async fn acts_as(&mut self) -> String {
        self.input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"adapter_status\",\"arguments\":{}}}\n")
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(90), self.output.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let answer: serde_json::Value = serde_json::from_str(&line).unwrap();
        answer["result"]["structuredContent"]["reply"]["result"]["agents"][0]["principal"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}"))
            .to_owned()
    }

    async fn close(mut self) {
        drop(self.input);
        let status = tokio::time::timeout(Duration::from_secs(30), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }
}

#[tokio::test]
async fn a_harness_outlives_the_daemon_that_another_one_started() {
    let state = tempfile::tempdir().unwrap();
    let mut first = Harness::start(state.path(), None);
    let owner = first.acts_as().await;
    let added = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
        .env_clear()
        .current_dir(state.path())
        .args(["--json", "--agent", "helper", "--state-dir"])
        .arg(state.path())
        .arg("up")
        .output()
        .await
        .unwrap();
    assert!(added.status.success(), "{added:?}");
    let mut second = Harness::start(state.path(), Some("helper"));
    let helper = second.acts_as().await;
    assert_ne!(helper, owner);
    // The daemon ends with the first harness, and every credential it gave out with it.
    first.close().await;
    assert_eq!(second.acts_as().await, helper);
    second.close().await;
}

#[tokio::test]
async fn a_token_and_an_agent_name_together_are_refused() {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"))
        .env_clear()
        .env("RTK_API_TOKEN", "Bearer of-one-agent")
        .env("RTK_AGENT", "another")
        .args(["--start-daemon", "--state-dir"])
        .arg(state.path())
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already names the agent"));
}
