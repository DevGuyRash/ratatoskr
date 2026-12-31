//! PRD §16.2 (d): logs are size-limited. A service manager that holds the file of a service's
//! standard error open for good cannot limit it, so the service does.
#![cfg(unix)]
use std::{
    io::Write,
    os::unix::fs::OpenOptionsExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn a_service_empties_the_file_of_its_standard_error_past_a_megabyte() {
    let state = tempfile::tempdir().unwrap();
    let logs = tempfile::tempdir().unwrap();
    let start = |name: &str, size: usize, told: bool| {
        let path = logs.path().join(name);
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        log.write_all(&vec![b'x'; size]).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtkd"));
        command
            .args(["run", "--state-dir"])
            .arg(state.path().join(name))
            .arg("--token-stdin")
            .env_remove("RTKD_LOG_FILE")
            // It waits for its token until this end closes.
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(log);
        if told {
            command.env("RTKD_LOG_FILE", &path);
        }
        (command.spawn().unwrap(), path)
    };
    let size = |path: &std::path::Path| std::fs::metadata(path).unwrap().len();
    // A person who sends the output into a file of theirs keeps all of it.
    let (mut untold, kept) = start("kept", 3 << 20, false);
    let (mut small, short) = start("short", 1 << 10, true);
    let (mut large, long) = start("long", 3 << 20, true);
    let since = Instant::now();
    while size(&long) > 1 << 20 {
        assert!(since.elapsed() < Duration::from_secs(60), "never emptied");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(size(&short) >= 1 << 10, "emptied without need");
    assert!(size(&kept) >= 3 << 20, "emptied a file it was not told of");
    for process in [&mut untold, &mut small, &mut large] {
        process.kill().unwrap();
        process.wait().unwrap();
    }
}
