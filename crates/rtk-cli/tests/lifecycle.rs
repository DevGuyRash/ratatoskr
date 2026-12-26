#![cfg(target_os = "linux")]

use std::{os::unix::fs::PermissionsExt, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

const WAIT: Duration = Duration::from_secs(90);

fn signal(pid: u32, name: &str) {
    assert!(
        std::process::Command::new("/usr/bin/kill")
            .args([name, &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
}

fn children(pid: u32) -> Vec<u32> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .flat_map(|entry| {
            let path = entry.unwrap().path().join("children");
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .split_whitespace()
                .map(|child| child.parse().unwrap())
                .collect::<Vec<u32>>()
        })
        .collect()
}

#[tokio::test]
async fn cli_signals_reap_an_owned_daemon_while_startup_is_pending() {
    for kind in ["-INT", "-TERM"] {
        let dir = tempfile::tempdir().unwrap();
        let gate = dir.path().join("started");
        let daemon = dir.path().join("rtkd");
        std::fs::write(
            &daemon,
            b"#!/bin/sh\nprintf '%s\\n' \"$$\" > \"$RTK_TEST_STARTED\"\nexec /bin/sleep 300\n",
        )
        .unwrap();
        std::fs::set_permissions(&daemon, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut cli = Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .env("RTKD_BIN", &daemon)
            .env("RTK_TEST_STARTED", &gate)
            .args(["--json", "--start-daemon", "--state-dir"])
            .arg(dir.path())
            .args(["daemon", "status"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let daemon_pid = tokio::time::timeout(WAIT, async {
            loop {
                if let Ok(pid) = std::fs::read_to_string(&gate) {
                    break pid.trim().parse::<u32>().unwrap();
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        assert!(children(cli.id().unwrap()).contains(&daemon_pid));
        signal(cli.id().unwrap(), kind);
        tokio::time::timeout(WAIT, cli.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            !std::path::Path::new(&format!("/proc/{daemon_pid}")).exists(),
            "startup cancellation reaps its child"
        );
    }
}

#[tokio::test]
async fn cli_signals_reap_its_real_daemon_during_a_live_watch() {
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    for kind in ["-INT", "-TERM"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cli = Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear().env("RTKD_BIN", &binary)
            .args(["--json", "--start-daemon", "--state-dir"]).arg(dir.path())
            .args(["state", "watch", "--args", r#"{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1}"#])
            .stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
        let mut output = BufReader::new(cli.stdout.take().unwrap());
        let mut line = String::new();
        tokio::time::timeout(WAIT, output.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["operation"],
            "state.watch"
        );
        let owned = children(cli.id().unwrap());
        assert_eq!(owned.len(), 1);
        signal(cli.id().unwrap(), kind);
        tokio::time::timeout(WAIT, cli.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            !std::path::Path::new(&format!("/proc/{}", owned[0])).exists(),
            "the live-watch lease is reaped"
        );
    }
}

#[tokio::test]
async fn signal_ends_a_watch_that_waited_for_another_daemon() {
    let state = rtk_testkit::private_tempdir().unwrap();
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rtk"));
        cmd.env_clear()
            .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
            .args(["--json", "--state-dir"])
            .arg(state.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd
    };
    let mut owner = command().args(["daemon", "run"]).spawn().unwrap();
    let wait_for = async |stderr: tokio::process::ChildStderr, text: &str| {
        let mut lines = BufReader::new(stderr).lines();
        tokio::time::timeout(WAIT, async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.contains(text) {
                    return;
                }
            }
            panic!("CLI exited before reporting {text}");
        })
        .await
        .unwrap();
        lines
    };
    let _owner_log = wait_for(owner.stderr.take().unwrap(), "is running;").await;
    // Make the lock visible before the socket, as during startup.
    let socket = state.path().join("api/rtkd.sock");
    let parked = socket.with_extension("waiting");
    std::fs::rename(&socket, &parked).unwrap();
    let mut watch = command()
        .args(["--start-daemon", "inbox", "watch"])
        .spawn()
        .unwrap();
    let _watch_log = wait_for(watch.stderr.take().unwrap(), "Another daemon").await;
    std::fs::rename(&parked, &socket).unwrap();
    let mut pages = BufReader::new(watch.stdout.take().unwrap()).lines();
    let page = tokio::time::timeout(WAIT, pages.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(&page).unwrap();
    assert_eq!(reply["operation"], "inbox.watch");
    assert_eq!(reply["reply"]["status"], "completed");
    assert!(children(watch.id().unwrap()).is_empty());
    signal(watch.id().unwrap(), "-TERM");
    let ended = tokio::time::timeout(Duration::from_secs(5), watch.wait()).await;
    if ended.is_err() {
        watch.kill().await.unwrap();
    }
    let status = tokio::time::timeout(WAIT, command().args(["daemon", "status"]).output()).await;
    let alive = owner.try_wait().unwrap().is_none();
    if alive {
        signal(owner.id().unwrap(), "-TERM");
        tokio::time::timeout(WAIT, owner.wait())
            .await
            .unwrap()
            .unwrap();
    }
    assert!(alive);
    assert!(status.unwrap().unwrap().status.success());
    assert_eq!(
        ended
            .expect("SIGTERM must end a joined watch")
            .unwrap()
            .code(),
        Some(130)
    );
}
