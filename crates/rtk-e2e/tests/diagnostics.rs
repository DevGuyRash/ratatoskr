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
    assert!(entries.iter().all(|e| e["level"] != "debug"));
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

#[test]
fn write_story() {
    if std::env::var_os("RTK_TEST_WRITE_STORY").is_none() {
        return;
    }
    use rtk_crypto::log::{self, Context, Program, Step, note};
    use rtk_types::{
        BrokerId, Contradiction, DeviceId, DurationMs, EffectClass, Generation, HeaderDigest,
        MessageRef, OrgId, Outcome, SandboxLayer, Seq, SpaceId, Timestamp, X2Withheld,
    };
    use std::time::Duration;
    log::init(Program::Broker, None);
    let space = SpaceId::from_bytes([1; 16]);
    let device = DeviceId::from_bytes([2; 16]);
    Context::incoming(None).enter(|| {
        let message = MessageRef {
            space,
            seq: Seq(17),
            header_digest: HeaderDigest::from_bytes([3; 32]),
        };
        note!(
            Debug,
            Step::Delivery,
            "checking delivery",
            message,
            at = Timestamp::from_millis(123),
            class = EffectClass::E2,
            peer = BrokerId::from_bytes([4; 32]),
            withheld = X2Withheld::CustodianSilent,
            layer = SandboxLayer::Landlock,
            found = Contradiction::MissingControl,
            org = None::<OrgId>
        );
        note!(
            Change,
            Step::Session,
            "session generation",
            from = Generation(3),
            to = Generation(4),
            device
        );
        note!(
            Wait,
            Step::Journal,
            "journal acknowledgment",
            limit = Duration::from_secs(2),
            elapsed = Duration::from_micros(37),
            retry = DurationMs::from_millis(10)
        );
        note!(
            Refused,
            Step::Delivery,
            "queue limit reached",
            count = 8,
            limit = 8,
            full = true,
            outcome = Outcome::Overloaded,
            development_detail = "cause #2\nnext line".into()
        );
        note!(Error, Step::Session, "session abandoned");
    });
    // A generation shared by unrelated sessions is not a causal link.
    Context::incoming(None).enter(|| {
        note!(
            Error,
            Step::Session,
            "unrelated session",
            generation = Generation(3)
        );
    });
    log::exit(true);
}

#[test]
fn find_story_by_space_and_device() {
    let cli = bin_path("rtk-cli", "rtk");
    let root = rtk_testkit::private_tempdir().unwrap();
    let logs = root.path().join("logs");
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "write_story"])
        .env("RTK_LOG_DIRECTORY", &logs)
        .env("RTK_TEST_WRITE_STORY", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    let read = |id: &str, args: &[&str]| {
        let output = Command::new(&cli)
            .env_remove("RTK_API_TOKEN")
            .env_remove("RTK_API_SOCKET")
            .env_remove("RTK_MCP_OAUTH_TOKEN")
            .env("RTK_LOG_DIRECTORY", &logs)
            .args(["logs", "--id", id])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let space = rtk_types::SpaceId::from_bytes([1; 16]).to_string();
    let device = rtk_types::DeviceId::from_bytes([2; 16]).to_string();
    let json = read(&space, &[]);
    assert_eq!(json, read(&device, &[]));
    assert_eq!(json, read("seq:17", &[]));
    assert_eq!(json, read("generation:4", &[]));
    assert_eq!(
        json,
        read(
            &rtk_types::HeaderDigest::from_bytes([3; 32]).to_string(),
            &[]
        )
    );
    let rows: Vec<serde_json::Value> = json
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|r| r["file"] == "crates/rtk-e2e/tests/diagnostics.rs"
                && r["story"] == rows[0]["story"])
    );
    assert_eq!(rows[0]["fields"]["at"]["unix_ms"], 123);
    assert_eq!(rows[0]["fields"]["class"], "E2");
    // A broker stands there as an operator sees it, and selects the story by that.
    let broker = "04".repeat(32);
    assert_eq!(rows[0]["fields"]["peer"]["broker"], broker);
    assert_eq!(json, read(&broker, &[]));
    assert_eq!(rows[0]["fields"]["withheld"], "custodian-silent");
    assert_eq!(rows[0]["fields"]["layer"], "landlock");
    assert_eq!(rows[0]["fields"]["found"], "missing-control");
    assert!(rows[0]["fields"].get("org").is_none());
    assert_eq!(rows[1]["event"], "change");
    assert_eq!(rows[1]["fields"]["from"]["generation"], 3);
    assert_eq!(rows[1]["fields"]["to"]["generation"], 4);
    assert_eq!(rows[2]["event"], "wait");
    assert_eq!(rows[2]["limit_us"], 2_000_000);
    assert_eq!(rows[2]["elapsed_us"], 37);
    assert_eq!(rows[2]["fields"]["retry"]["ms"], 10);
    assert_eq!(rows[3]["event"], "refused");
    assert_eq!(rows[3]["fields"]["full"], true);
    let human = read(&device, &["--level", "warn", "--human"]);
    let lines: Vec<_> = human.lines().collect();
    assert_eq!(lines.len(), 2);
    for part in [
        "Z broker[",
        "warn crates/rtk-e2e/tests/diagnostics.rs:",
        "queue limit reached",
        "count=8",
        "limit=8",
        "overloaded",
    ] {
        assert!(lines[0].contains(part), "{human}");
    }
    assert_eq!(lines[0].contains("cause #2"), rtk_env::log::DEVELOPMENT);
    assert!(lines[1].contains("error") && lines[1].contains("session abandoned"));
}
