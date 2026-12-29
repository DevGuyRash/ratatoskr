//! A service manager loses the foreground server and starts it again (PRD §5.1, §17.5).
//! The member keeps the same daemon throughout. Only the shipped commands touch the state.
#![cfg(any(unix, windows))]

use serde_json::{Value, json};
use std::{
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Running(Child, std::fs::File);

impl Running {
    fn spawn(command: &mut Command) -> Self {
        // A pipe could fill or stay open in a grandchild after a forced stop.
        let log = tempfile::tempfile().unwrap();
        let child = command.stderr(log.try_clone().unwrap()).spawn().unwrap();
        Self(child, log)
    }

    fn stderr_tail(&mut self) -> String {
        let len = self.1.metadata().unwrap().len();
        self.1
            .seek(SeekFrom::Start(len.saturating_sub(4096)))
            .unwrap();
        let mut tail = Vec::new();
        (&mut self.1).take(4096).read_to_end(&mut tail).unwrap();
        String::from_utf8_lossy(&tail).into_owned()
    }

    fn kill(&mut self) {
        self.0.kill().unwrap();
        assert!(!self.0.wait().unwrap().success());
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn rtkd() -> Command {
    Command::new(rtk_testkit::bin_path("rtkd", "rtkd"))
}

struct Machine<'a>(&'a Path);

impl Machine<'_> {
    fn ask(&self, args: &[&str]) -> Value {
        let output = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
            .current_dir(self.0)
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
            .args(["--json", "--state-dir"])
            .arg(self.0)
            .args(args)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "rtk {}: {}",
                args[0],
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    fn done(&self, args: &[&str]) -> Value {
        let mut reply = self.ask(args)["reply"].take();
        assert_eq!(reply["status"], "completed", "rtk {}: {reply}", args[0]);
        reply["result"].take()
    }

    fn ready(&self, process: &mut Running, stage: &str) {
        // bin_path builds the CLI on first use. Only time the actual probes.
        rtk_testkit::bin_path("rtk-cli", "rtk");
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            let answer = self.ask(&["daemon", "status"]);
            let exit = process.0.try_wait().unwrap();
            if exit.is_none() && answer["reply"]["status"] == "completed" {
                return;
            }
            assert!(
                exit.is_none() && Instant::now() < deadline,
                "{stage}: exit {exit:?}, last rtk daemon status: {answer}, rtkd stderr: {}",
                process.stderr_tail()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn daemon(&self, extra: &[&str]) -> Running {
        let mut daemon = Running::spawn(
            rtkd()
                .args(["run", "--state-dir"])
                .arg(self.0)
                .args(["--token-stdin", "--share-token"])
                .args(extra)
                .stdin(Stdio::piped()),
        );
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        daemon.0.stdin.as_mut().unwrap().write_all(&*seed).unwrap();
        self.ready(&mut daemon, "direct daemon start");
        daemon
    }
}

/// Exercise the pipe used on Windows and macOS even where the kernel can signal parent death.
#[test]
fn the_operator_daemon_stops_when_the_server_closes_its_pipe() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let mut daemon = Machine(disk.path()).daemon(&["--parent-stdin"]);
    drop(daemon.0.stdin.take());
    let status = eventually("the daemon to exit", || daemon.0.try_wait().unwrap());
    assert!(status.success(), "{status}");
}

fn server(dir: &Path, step: &str) -> Command {
    let mut command = rtkd();
    command.args(["server", step, "--dir"]).arg(dir);
    command
}

fn initialize(dir: &Path, addr: &str) -> String {
    let init = server(dir, "init")
        .args(["--domain", "example.org", "--address", addr])
        .args(["--listen", addr, "--member-address", "127.0.0.1"])
        .args(["--operator", "Example Org", "--jurisdiction", "NL"])
        .args(["--infrastructure", "local rack"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    String::from_utf8(init.stdout).unwrap()
}

#[test]
fn a_standalone_operator_is_neither_displaced_nor_reported_as_the_new_daemon() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let dir = disk.path();
    initialize(dir, &format!("127.0.0.1:{}", rtk_testkit::free_port()));
    let state = dir.join("operator");
    let operator = Machine(&state);
    let mut standalone = operator.daemon(&[]);
    let refused = server(dir, "run").output().unwrap();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(
        refused.status.code(),
        Some(i32::from(rtk_api::outcomes::exit_code(
            &rtk_types::Outcome::PolicyDenied
        ))),
        "{said}"
    );
    assert!(
        said.contains("operator's daemon is still running"),
        "{said}"
    );
    assert!(!said.contains("are running"), "{said}");
    operator.ready(&mut standalone, "standalone operator after refusal");
}

#[test]
fn a_forced_server_restart_delivers_the_waiting_message_once() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let dir = disk.path();
    let addr = format!("127.0.0.1:{}", rtk_testkit::free_port());
    let said = initialize(dir, &addr);
    let state = dir.join("operator");
    let operator = Machine(&state);
    let start = |stage| {
        let mut service = Running::spawn(&mut server(dir, "run"));
        operator.ready(&mut service, stage);
        service
    };
    let mut service = start("initial server start");
    operator.done(&["up"]);
    let second = server(dir, "run").output().unwrap();
    assert!(!second.status.success());
    let reason = String::from_utf8_lossy(&second.stderr);
    assert!(
        reason.contains("policy-denied: this server is running"),
        "{reason}"
    );

    let member_disk = rtk_testkit::private_tempdir().unwrap();
    let member = Machine(member_disk.path());
    let file = dir.join("connection.toml");
    let file = file.to_str().unwrap();
    let fingerprint = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("Fingerprint"))
        .unwrap()
        .trim();
    assert_eq!(
        member.ask(&["connect", file, "--fingerprint", fingerprint])["installed"],
        true
    );
    let ticket = operator.done(&["enroll", "--issue-ticket"]);
    member.done(&[
        "--start-daemon",
        "enroll",
        "--ticket",
        ticket["handoff"].as_str().unwrap(),
    ]);
    let mut daemon = member.daemon(&[]);
    // Ordinary clients close the bootstrap pipe immediately and keep running.
    drop(daemon.0.stdin.take());
    let up = member.done(&["up"]);
    let review = member.ask(&["consent", "review"]);
    let (_, code) = review["reply"]["reason"]
        .as_str()
        .unwrap()
        .rsplit_once("Code: ")
        .unwrap();
    assert_eq!(
        member.ask(&["consent", "review", "--code", code])["reply"]["outcome"],
        "durably-queued"
    );
    let team = operator.done(&["space", "create", "--name", "team", "--without-separation"]);
    let space = team["space"].as_str().unwrap();
    operator.done(&["invite", space, up["principal"].as_str().unwrap()]);
    let page = json!({"limit": 50, "cursor": null, "space": null}).to_string();
    eventually("the member to join", || {
        member
            .done(&["space", "list", "--args", &page])
            .to_string()
            .contains(space)
            .then_some(())
    });

    service.kill();
    eventually("both children to leave", || {
        (std::net::TcpStream::connect(addr.as_str()).is_err()
            && operator.ask(&["daemon", "status"])["reply"]["status"] != "completed")
            .then_some(())
    });
    let key = rtk_types::RequestId::from_bytes([7; 16]).to_string();
    let send = [
        "send",
        "--space",
        space,
        "--text",
        "waiting",
        "--idempotency-key",
        &key,
    ];
    let queued = member.ask(&send);
    assert_eq!(queued["reply"]["outcome"], "durably-queued", "{queued}");
    assert!(
        queued["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("goes out by itself")
    );

    let mut restarted = start("server restart after forced stop");
    let query = json!({"space": space, "query": "waiting", "page": {"limit": 10}}).to_string();
    let messages = || operator.done(&["message", "search", "--args", &query])["items"].take();
    // No up or resend on either side until the recipient actually has it.
    let delivered = eventually("automatic delivery", || {
        let items = messages();
        (items[0]["text"] == "waiting").then(|| items[0]["message"].clone())
    });
    assert!(!delivered.is_null());
    let retry = eventually("the sender's acknowledgment", || {
        let mut reply = member.ask(&send)["reply"].take();
        if reply["outcome"] == "durably-queued" {
            return None;
        }
        assert_eq!(reply["status"], "completed", "{reply}");
        Some(reply["result"].take())
    });
    assert_eq!(retry["message"], delivered);
    assert_eq!(retry["idempotency_key"], key);
    assert_eq!(messages().as_array().unwrap().len(), 1);
    assert_eq!(daemon.0.try_wait().unwrap(), None);
    restarted.kill();
}

#[cfg(windows)]
#[test]
fn the_user_service_has_one_registration_for_both_state_paths() {
    use rtkd_core::user_service::UserService;
    let disk = rtk_testkit::private_tempdir().unwrap();
    let state = disk.path();
    let canonical = state.canonicalize().unwrap();
    assert_eq!(
        UserService::new(state).unwrap().name(),
        UserService::new(&canonical).unwrap().name()
    );
}
