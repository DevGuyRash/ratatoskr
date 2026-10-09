//! The public C header and a real C process, linked to the FFI and trusted Rust test host.
#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

async fn run(command: &mut Command, timeout: Duration) -> std::process::Output {
    command.kill_on_drop(true);
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .expect("child command completed before its watchdog")
        .expect("start child command");
    assert!(
        output.status.success(),
        "child failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[tokio::test]
async fn c_client_sends_and_receives_over_tls_on_sqlite_and_postgresql() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = run(
        Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .current_dir(root)
            .args([
                "build",
                "-p",
                "rtk-ffi",
                "--example",
                "c_fixture",
                "--message-format=json",
            ]),
        Duration::from_secs(900),
    )
    .await;
    let artifact: PathBuf = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| {
            event["reason"] == "compiler-artifact" && event["target"]["name"] == "c_fixture"
        })
        .flat_map(|event| event["filenames"].as_array().cloned().unwrap_or_default())
        .filter_map(|name| name.as_str().map(PathBuf::from))
        .find(|name| name.extension().is_some_and(|extension| extension == "a"))
        .expect("Cargo reported the static test host artifact");
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("c-client");
    run(
        Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"])
            .arg("-I")
            .arg(root.join("include"))
            .arg(root.join("tests/support/client.c"))
            .arg(artifact)
            .args(["-lpthread", "-ldl", "-lm", "-lrt", "-lutil"])
            .arg("-o")
            .arg(&program),
        Duration::from_secs(120),
    )
    .await;
    run(
        Command::new("c++")
            .args([
                "-std=c++11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                "-fsyntax-only",
                "-x",
                "c++",
            ])
            .arg(root.join("include/rtk.h")),
        Duration::from_secs(30),
    )
    .await;
    for backend in ["sqlite", "postgres"] {
        let output = run(
            Command::new(&program)
                .arg(backend)
                .env("TMPDIR", dir.path())
                .stdin(Stdio::null()),
            Duration::from_secs(120),
        )
        .await;
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("C ABI enrollment, messaging, streams and ownership passed")
        );
    }
}
