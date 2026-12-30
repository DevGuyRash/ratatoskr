//! Shipped operator commands and first-device enrollment at a separate authority (PRD §4.2, §18.6).
use super::authority::{Daemon, Org, binary};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

#[path = "first_device.rs"]
mod first_device;

/// One offline step: `input` on its standard input, then the code it shows, typed back. Returns
/// what it printed after that, or what it said when it refused.
pub fn step(args: &[&str], input: &str) -> Result<Vec<Value>, String> {
    let mut child = Command::new(binary())
        .arg("org-root")
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    if !input.is_empty() {
        let _ = writeln!(stdin, "{}", input.trim());
    }
    let mut printed = Vec::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let value: Value = serde_json::from_str(&line.unwrap()).unwrap();
        match value["code"].as_str() {
            Some(code) => {
                let rendered = value["rendered"].as_str().unwrap();
                if args[0] == "invite" {
                    assert!(rendered.contains("Invite one person"), "{rendered}");
                } else if args[0] == "revoke" {
                    assert!(rendered.contains(args[args.len() - 1]), "{rendered}");
                } else {
                    assert!(rendered.contains("oot: "));
                }
                // Who signs a rotation sees which online keys it certifies, and until when.
                if ["rotate", "sign"].contains(&args[0]) {
                    assert!(rendered.contains(" until 20"), "{rendered}");
                }
                writeln!(stdin, "CONFIRM {code}").unwrap();
            }
            None => printed.push(value),
        }
    }
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        Ok(printed)
    } else {
        assert!(printed.is_empty(), "a refused step printed {printed:?}");
        Err(String::from_utf8(output.stderr).unwrap())
    }
}

pub async fn host(org: &Org) -> Daemon {
    use rtk_api::dto::{DaemonRole, Empty, Reply};
    let daemon = if org.configuration.postgres.is_some() {
        let binary = rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["postgres"]);
        Daemon::start_shared_with(org.state.path(), &binary).await
    } else {
        Daemon::start_shared(org.state.path()).await
    };
    let client = daemon.client();
    let wait = std::time::Duration::from_secs(5);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        loop {
            if let Ok(response) = client
                .call::<rtk_api::ops::DaemonStatus>(&Empty {}, wait)
                .await
                && let Reply::Completed { result } = response.reply
                && result.running.contains(&DaemonRole::Broker)
                && result.running.contains(&DaemonRole::Authority)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the org's broker and authority are ready");
    daemon
}

pub fn operator(org: &Org, key: &Path, action: &str, args: &[&str]) -> Value {
    let common = [
        action,
        "--state-dir",
        org.state.path().to_str().unwrap(),
        "--key-dir",
        key.to_str().unwrap(),
    ];
    step(&[common.as_slice(), args].concat(), "")
        .unwrap()
        .remove(0)
}

pub fn invite(org: &Org, key: &Path, state: &Path, path: &Path) -> (Value, String) {
    let principal =
        operator(org, key, "invite", &["--out", path.to_str().unwrap()])["principal"].clone();
    let mut command = Command::new(binary());
    command
        .env_clear()
        .args(["device", "enroll", "--state-dir"])
        .arg(state)
        .arg("--invitation")
        .arg(path);
    // The simulated browser uses a blocking HTTP client outside the Tokio runtime.
    let code = std::thread::spawn(move || {
        let page = std::fs::File::create(
            Path::new(env!("CARGO_TARGET_TMPDIR")).join("first-device-page.lock"),
        )
        .unwrap();
        page.lock().unwrap();
        let mut enrolling = first_device::Enrolling::start(command);
        enrolling.confirm();
        enrolling.finish()
    })
    .join()
    .unwrap();
    assert!(!code.is_empty());
    (principal, code)
}
