//! §§7.5, 9.3, 17.5. Only the human CLI can read these files.
use rtk_testkit::{bin_path, ordinary_bin, test_logs};
use std::{fs, process::Command};

#[test]
fn one_command_in_three_processes() {
    let cli = bin_path("rtk-cli", "rtk");
    let daemon = bin_path("rtkd", "rtkd");
    let state = rtk_testkit::private_tempdir().unwrap();
    let run = Command::new(&cli)
        .env_remove("RTK_API_TOKEN")
        .env_remove("RTK_API_SOCKET")
        .env("RTKD_BIN", daemon)
        .env("RTK_LOG_DIRECTORY", test_logs())
        .args(["--start-daemon", "--state-dir"])
        .arg(state.path())
        .args(["daemon", "status"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stderr).contains("writes private contents"));
    let rows =
        rtk_crypto::log::read(rtk_crypto::log::PRIVATE, &test_logs(), Default::default()).unwrap();
    let entry = rows
        .iter()
        .find(|row| row["program"] == "cli" && row["step"] == "client")
        .unwrap();
    let id = entry["story"].as_str().unwrap();
    let read = Command::new(&cli)
        .env_remove("RTK_API_TOKEN")
        .env_remove("RTK_API_SOCKET")
        .env("RTK_LOG_DIRECTORY", test_logs())
        .args(["logs", "--id", id, "--level", "info", "--since", "1"])
        .output()
        .unwrap();
    assert!(read.status.success());
    let entries: Vec<serde_json::Value> = read
        .stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert!(
        entries
            .windows(2)
            .all(|pair| pair[0]["time_us"].as_u64() <= pair[1]["time_us"].as_u64())
    );
    for role in ["cli", "daemon", "custodian"] {
        assert!(
            entries
                .iter()
                .any(|e| e["program"] == role && e["story"] == id),
            "{role}"
        );
    }
    assert!(entries.iter().all(|e| e["level"] == "info"));
    assert!(entries.iter().any(|e| e["program"] == "daemon"
        && e["step"] == "api"
        && e["event"] == "stop"
        && e["elapsed_us"].is_number()
        && e["limit_us"].is_number()));
    assert!(rtk_api::operation("logs").is_err());
    let denied = Command::new(cli)
        .env("RTK_API_SOCKET", state.path())
        .arg("logs")
        .output()
        .unwrap();
    assert!(!denied.status.success() && denied.stdout.is_empty());
}

#[test]
fn ordinary_executable_cannot_enable_detail() {
    let cli = ordinary_bin("rtk-cli", "rtk");
    let marker = b"RTK DEV-LOGS:";
    let binary = fs::read(&cli).unwrap();
    assert!(!binary.windows(marker.len()).any(|w| w == marker));
    let root = rtk_testkit::private_tempdir().unwrap();
    let logs = root.path().join("logs");
    let output = Command::new(cli)
        .env("RTK_LOG_DIRECTORY", &logs)
        .env("RUST_LOG", "trace")
        .env("RTK_DEV_LOGS", "1")
        .args(["--state-dir", "not-in-diagnostics", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private contents"));
    let rows = rtk_crypto::log::read(rtk_crypto::log::PRIVATE, &logs, Default::default()).unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        assert_eq!(row["dev"], false);
        assert!(row.get("detail").is_none());
        assert!(!row.to_string().contains("not-in-diagnostics"));
    }
}
