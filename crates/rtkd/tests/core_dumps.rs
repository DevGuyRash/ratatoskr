//! PRD §7.9, §8.10: what a daemon has opened stays in the places it declares. A crash leaves no
//! file with its memory.
#![cfg(target_os = "linux")]
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn a_daemon_started_by_hand_writes_no_core_dump() {
    let state = tempfile::tempdir().unwrap();
    // The shell allows as much as its own hard limit does, as a developer's machine would.
    let mut daemon = Command::new("sh")
        .args(["-c", "ulimit -S -c $(ulimit -H -c); exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_rtkd"))
        .args(["run", "--state-dir"])
        .arg(state.path())
        .arg("--token-stdin")
        // It waits for its token until this end closes.
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let process = std::path::PathBuf::from(format!("/proc/{}", daemon.id()));
    let since = Instant::now();
    let forbidden = loop {
        let limits = std::fs::read_to_string(process.join("limits")).unwrap();
        let program = std::fs::read_link(process.join("exe")).unwrap();
        let soft = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max core file size"))
            .and_then(|line| line.split_whitespace().next())
            .unwrap();
        if program.ends_with("rtkd") && soft == "0" {
            break true;
        }
        if since.elapsed() > Duration::from_secs(60) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    assert!(forbidden, "a crash would write the daemon's memory to disk");
}
