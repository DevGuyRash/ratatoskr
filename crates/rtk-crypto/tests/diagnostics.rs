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
    let mut evaluated = false;
    log::note!(
        Refused,
        Step::Policy,
        "combination prohibited",
        outcome = Outcome::ProhibitedCombination { rule },
        development_detail = {
            evaluated = true;
            "dev-canary#42 <https://invalid.test/path?q#fragment-canary> after #7\nratatoskr:loc/a#fragment-canary end".into()
        }
    );
    assert_eq!(evaluated, log::DEVELOPMENT);
    log::note!(
        Info,
        Step::Client,
        "continuing",
        actor = rtk_types::PrincipalId::from_bytes([1; 16]),
        org = rtk_types::OrgId::from_bytes([2; 16]),
        thread = rtk_types::ThreadId::from_bytes([3; 16]),
        request = rtk_types::RequestId::from_bytes([4; 16]),
        attempt = rtk_types::AttemptId::from_bytes([5; 16]),
        effect = rtk_types::EffectId::from_bytes([6; 32]),
        proposal = rtk_types::ProposalId::from_bytes([7; 16]),
        handle = rtk_types::SecretHandleId::from_bytes([8; 16]),
        registration = rtk_types::RegistrationId::from_bytes([9; 16])
    );
    Context::current().sealed().enter(|| {
        log::failure(Step::Custodian, &Outcome::PolicyDenied);
        log::note!(
            Warn,
            Step::Custodian,
            "charged-canary",
            development_detail = "charged-canary".into()
        );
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
    assert_eq!(rows[1]["event"], "refused");
    assert_eq!(rows[1]["sentence"], "combination prohibited");
    if log::DEVELOPMENT {
        assert_eq!(
            rows[1]["detail"],
            "dev-canary#42 <https://invalid.test/path?q> after #7\nratatoskr:loc/a end"
        );
    } else {
        assert_eq!(rows[1]["detail_omitted"], true);
        assert!(rows[1].get("detail").is_none());
    }
    assert_eq!(log::human(&rows[1]).lines().count(), 1);
    assert_eq!(
        log::human(&rows[1]).contains("dev-canary#42"),
        log::DEVELOPMENT
    );
    let identifiers = rows[2]["fields"].as_object().unwrap();
    assert_eq!(identifiers.len(), 9);
    for id in identifiers.values() {
        let mut selected = rows.clone();
        log::select(
            &mut selected,
            Filter {
                id: Some(id.as_str().unwrap()),
                level: Some("warn"),
                ..Default::default()
            },
        );
        assert_eq!(selected, [rows[1].clone()]);
    }
    assert_eq!(rows[3]["event"], "exit");
    for row in &rows {
        assert_eq!(row["file"], "crates/rtk-crypto/tests/diagnostics.rs");
        assert!(row["line"].as_u64().unwrap() > 0);
    }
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
    let panic = rows.iter().find(|r| r["event"] == "panic").unwrap();
    assert_eq!(panic["file"], "crates/rtk-crypto/tests/diagnostics.rs");
    assert!(
        include_str!("diagnostics.rs")
            .lines()
            .nth(panic["line"].as_u64().unwrap() as usize - 1)
            .unwrap()
            .contains("panic-payload-canary")
    );
    assert!(
        rows.iter()
            .all(|r| !r.to_string().contains("panic-payload-canary"))
    );
}
