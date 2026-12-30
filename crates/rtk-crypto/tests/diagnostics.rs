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

#[test]
fn pressure() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    static OPEN: AtomicBool = AtomicBool::new(false);
    static FIRST: AtomicBool = AtomicBool::new(true);
    if std::env::var_os("RTK_TEST_PRESSURE").is_none() {
        return;
    }
    let files = log::Files {
        create: |file| {
            while !OPEN.load(SeqCst) {
                std::thread::yield_now();
            }
            if FIRST.swap(false, SeqCst) {
                return Err(std::io::ErrorKind::StorageFull.into());
            }
            (log::PRIVATE.create)(file)
        },
        ..log::PRIVATE
    };
    log::start(Program::Daemon, None, files);
    for index in 0..4096 {
        log::retry(Step::Connect, index, &Outcome::TimedOut);
    }
    OPEN.store(true, SeqCst);
    log::exit(false);
}

#[test]
fn saturation_and_storage_recovery() {
    let root = rtk_testkit::private_tempdir().unwrap();
    let dir = root.path().join("events");
    (log::PRIVATE.directory)(&dir).unwrap();
    let old = dir.join("events-1-1.jsonl");
    drop((log::PRIVATE.create)(&old).unwrap());
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "pressure"])
        .env("RTK_TEST_PRESSURE", "1")
        .env("RTK_LOG_DIRECTORY", &dir)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!old.exists());
    let rows = log::read(log::PRIVATE, &dir, Filter::default()).unwrap();
    let missing: u64 = rows
        .iter()
        .filter(|r| r["event"] == "lost")
        .map(|r| r["number"].as_u64().unwrap())
        .sum();
    let kept = rows.iter().filter(|r| r["event"] != "lost").count();
    assert!(missing > 0);
    assert_eq!(kept as u64 + missing, 4098);
    assert_eq!(rows.last().unwrap()["event"], "exit");
    for file in dir.read_dir().unwrap() {
        assert!(file.unwrap().metadata().unwrap().len() <= 1024 * 1024);
    }
}

#[test]
fn crash() {
    if std::env::var_os("RTK_TEST_CRASH").is_none() {
        return;
    }
    log::init(Program::Broker, None);
    let _task = log::Span::begin(Step::Journal, Some(std::time::Duration::from_secs(1)));
    let _ = log::transaction::<(), _>(Err(Outcome::Fenced));
    panic!("panic-payload-canary");
}

#[test]
fn panic_retains_typed_failure_without_the_payload() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("events");
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash"])
        .env("RTK_TEST_CRASH", "1")
        .env("RTK_LOG_DIRECTORY", &dir)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let rows = log::read(
        log::PRIVATE,
        &dir,
        Filter {
            level: Some("error"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        rows.iter()
            .any(|r| r["step"] == "transaction" && r["outcome"] == "fenced")
    );
    assert!(rows.iter().any(|r| r["event"] == "panic"));
    assert!(
        rows.iter()
            .all(|r| !r.to_string().contains("panic-payload-canary"))
    );
}
