#![cfg(unix)]
//! PRD §13.10. One invocation owns the staged bytes and passphrase across daemon restarts.
#[path = "support/ops_daemon.rs"]
mod daemon;
#[path = "support/governance.rs"]
mod governance;
#[path = "support/link_holder.rs"]
mod link_holder;
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_env::failpoints::{self, Action};
use rtkd_core::api::SharedToken;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

static BROKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const HOLD: &str = "broker.after_send_commit";
const TEXT: &[u8] = b"send once, even across restart";

fn shared(daemon: &daemon::Daemon) -> SharedToken {
    let (_, token) = rtkd_core::api::bootstrap_token(daemon.authorization_seed.clone()).unwrap();
    SharedToken::publish(daemon.state.path(), &token).unwrap()
}

enum Finish {
    Restart,
    GiveUp,
    Interrupt,
}

async fn paste(finish: Finish) {
    let _guard = BROKER.lock().await;
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-cli", "rtk"))
        .await
        .unwrap();
    let (state, runtime, server, solo, _) = support::broker_runtime().await;
    let route = format!("wss://127.0.0.1:{}/v1/ws", server.local_addr().port());
    runtime.shutdown().await;
    drop(runtime);
    std::fs::write(
        state.path().join("daemon.toml"),
        format!("broker_endpoint = {route:?}\n"),
    )
    .unwrap();
    let mut daemon = daemon::Daemon::start_in(state).await;
    let mut shared = Some(shared(&daemon));
    failpoints::set(HOLD, Action::Sleep(34_000));
    let mut child = tokio::process::Command::new(binary)
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .args(["--json", "--state-dir"])
        .arg(daemon.state.path())
        .args(["--timeout-seconds", "1", "paste", "--passphrase"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(TEXT).await.unwrap();
    let mut errors = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut waits = 0;
    let mut warned = false;
    while let Some(line) = tokio::time::timeout(Duration::from_secs(90), errors.next_line())
        .await
        .unwrap()
        .unwrap()
    {
        warned |= explains(&line);
        if line.contains("Waiting for the server") {
            waits += 1;
            assert!(waits <= 2, "unbounded retries");
            if matches!(finish, Finish::Interrupt) {
                use nix::sys::signal::{Signal, kill};
                kill(
                    nix::unistd::Pid::from_raw(child.id().unwrap() as i32),
                    Signal::SIGINT,
                )
                .unwrap();
            }
            if matches!(finish, Finish::Restart) && waits == 1 {
                failpoints::remove(HOLD);
                drop(shared.take());
                daemon.restart().await;
                shared = Some(self::shared(&daemon));
            }
        }
    }
    let output = child.wait_with_output().await.unwrap();
    failpoints::remove(HOLD);
    if matches!(finish, Finish::Interrupt) {
        assert!(warned, "interruption left no guidance");
        assert_eq!(output.status.code(), Some(130));
        daemon.stop();
        drop(shared);
        server.shutdown().await;
        return;
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let reply = &value["reply"];
    assert!(waits > 0, "no retry, outcome {}", reply["outcome"]);
    if matches!(finish, Finish::Restart) {
        assert!(
            output.status.success(),
            "paste outcome {}",
            reply["outcome"]
        );
        let result = &reply["result"];
        let url = result["share_url"].as_str().unwrap();
        let pass = result["passphrase"].as_str().unwrap();
        let links = daemon::completed(
            daemon
                .call::<rtk_api::ops::LinkList>(&daemon::page(None, 10))
                .await,
        );
        assert_eq!(links.items.len(), 1);
        daemon.stop();
        let reopened = governance::open_runtime(daemon.state.path()).await;
        let bytes = link_holder::open(daemon.state.path(), &reopened, url, false, Some(pass))
            .await
            .unwrap();
        assert_eq!(bytes, TEXT);
        let mut spaces = reopened.endpoint().spaces().await.unwrap();
        spaces.retain(|space| *space != solo);
        assert_eq!(spaces.len(), 1);
        let history = reopened.endpoint().history(spaces[0]).await.unwrap();
        assert_eq!(
            history
                .iter()
                .filter(|m| m.kind == rtk_types::Kind::Text)
                .count(),
            1
        );
    } else {
        assert!(!output.status.success());
        assert_eq!(reply["outcome"], rtk_types::Outcome::TimedOut.to_string());
        let reason = reply["reason"].as_str().unwrap();
        assert!(explains(reason));
        assert_eq!(waits, 2);
        daemon.stop();
    }
    drop(shared);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn one_paste_retries_after_restart_with_its_original_passphrase() {
    paste(Finish::Restart).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn one_paste_gives_up_and_explains_what_may_remain() {
    paste(Finish::GiveUp).await;
}

fn explains(text: &str) -> bool {
    ["encrypted", "expires", "nobody a link", "new paste"]
        .iter()
        .all(|word| text.contains(word))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn interrupting_a_retry_explains_what_may_remain() {
    paste(Finish::Interrupt).await;
}
