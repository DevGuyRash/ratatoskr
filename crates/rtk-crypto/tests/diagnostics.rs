//! §§7.11, 9.3, 16.2d. Exercise the public process boundary in a fresh address space.
use rtk_crypto::log::{self, Context, Filter, Program, Step};
use rtk_types::{Outcome, RuleId};
use std::{fs, process::Command};

#[test]
fn record() {
    if std::env::var_os("RTK_TEST_RECORD").is_none() {
        return;
    }
    log::init(Program::Cli, None);
    let rule = "outside-data".parse::<RuleId>().unwrap();
    log::refusal(Step::Policy, &Outcome::ProhibitedCombination { rule });
    log::development_detail(Step::Client, || "dev-canary#fragment-canary".into());
    Context::current().sealed().enter(|| {
        log::failure(Step::Custodian, &Outcome::PolicyDenied);
        log::development_detail(Step::Custodian, || "charged-canary".into());
    });
    log::exit(true);
}

#[test]
fn private_records_and_sealed_scope() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("logs");
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "record", "--nocapture"])
        .env("RTK_TEST_RECORD", "1")
        .env("RTK_LOG_DIRECTORY", &dir)
        .env("RUST_LOG", "trace")
        .env("RTK_DEV_LOGS", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).contains("writes private contents"),
        log::DEVELOPMENT
    );
    let rows = log::read(log::PRIVATE, &dir, Filter::default()).unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["event"], "start");
    assert_eq!(rows[1]["outcome"], "prohibited-combination");
    assert_eq!(rows[3]["event"], "exit");
    let path = dir.read_dir().unwrap().next().unwrap().unwrap().path();
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.contains("dev-canary"), log::DEVELOPMENT);
    for forbidden in [
        "charged-canary",
        "outside-data",
        "fragment-canary",
        "policy-denied",
    ] {
        assert!(!text.contains(forbidden));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    }
}
