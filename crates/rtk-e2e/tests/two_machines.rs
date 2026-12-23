#![cfg(unix)]
//! A team on several machines through the shipped programs alone (PRD §4.1 to §4.6, §7.6, §18.1,
//! §19, §20.1): what `docs/operations.md` tells an operator to type, typed. Each machine is its own
//! state directory and working directory. This test writes no state file itself: everything on a
//! machine was made there by a command or carried to it as a person would carry it.
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn rtk() -> PathBuf {
    rtk_testkit::bin_path("rtk-cli", "rtk")
}
fn rtkd() -> PathBuf {
    rtk_testkit::bin_path("rtkd", "rtkd")
}

/// A process this test ends as a service manager would.
struct Service(Child);
impl Service {
    fn stop(mut self) {
        self.terminate();
        let status = self.0.wait().unwrap();
        assert!(status.success(), "service ended with {status}");
    }
    fn terminate(&self) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.0.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            self.terminate();
            let _ = self.0.wait();
        }
    }
}

struct Machine {
    disk: tempfile::TempDir,
    state: PathBuf,
}
impl Machine {
    fn new() -> Self {
        let disk = tempfile::tempdir().unwrap();
        let state = disk.path().join("state");
        Self { disk, state }
    }
    fn command(&self, program: PathBuf) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(self.disk.path())
            .env_clear()
            .env("RTKD_BIN", rtkd())
            .env("RUST_LOG", "warn");
        command
    }
    /// Run `rtk` on this machine and return its whole JSON answer.
    fn rtk(&self, args: &[&str]) -> Value {
        let output = self
            .command(rtk())
            .args(["--json", "--state-dir"])
            .arg(&self.state)
            .args(args)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "rtk {args:?} answered {:?}: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }
    /// The result of a command that has to complete.
    fn done(&self, args: &[&str]) -> Value {
        let mut value = self.rtk(args);
        assert_eq!(
            value["reply"]["status"], "completed",
            "rtk {args:?}: {value}"
        );
        value["reply"]["result"].take()
    }
    /// Repeat a read until it shows what `found` looks for.
    fn wait_for<T>(&self, args: &[&str], found: impl Fn(&Value) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let value = self.rtk(args);
            if let Some(found) = found(&value["reply"]["result"]) {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "rtk {args:?} still answers {value}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    fn daemon(&self) -> Service {
        let child = self
            .command(rtk())
            .arg("--state-dir")
            .arg(&self.state)
            .args(["daemon", "run"])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let service = Service(child);
        self.wait_for(&["daemon", "status"], |status| {
            status["running"].is_array().then_some(())
        });
        service
    }
    /// Take a file another machine's owner sent.
    fn receive(&self, from: &Path, name: &str) -> String {
        std::fs::copy(from, self.disk.path().join(name)).unwrap();
        name.to_owned()
    }
}

/// The operator's server on its own machine, and the operator's daemon on it.
struct Server {
    machine: Machine,
    directory: PathBuf,
    fingerprint: String,
}
impl Server {
    fn set_up(port: u16) -> Self {
        let mut machine = Machine::new();
        let directory = machine.disk.path().join("server");
        let output = machine
            .command(rtkd())
            .args(["server", "init", "--dir"])
            .arg(&directory)
            .args(["--domain", "example.org", "--address"])
            .arg(format!("127.0.0.1:{port}"))
            .args(["--listen", &format!("127.0.0.1:{port}")])
            .args(["--member-address", "127.0.0.1", "--operator", "Example Org"])
            .args(["--jurisdiction", "NL", "--infrastructure", "our own rack"])
            .output()
            .unwrap();
        let said = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let fingerprint = said
            .lines()
            .find_map(|line| line.trim().strip_prefix("Fingerprint"))
            .unwrap()
            .trim()
            .to_owned();
        machine.state = directory.join("operator");
        Self {
            machine,
            directory,
            fingerprint,
        }
    }
    fn run(&self) -> Service {
        let child = self
            .machine
            .command(rtkd())
            .args(["server", "run", "--dir"])
            .arg(&self.directory)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let service = Service(child);
        self.machine.wait_for(&["daemon", "status"], |status| {
            status["running"].is_array().then_some(())
        });
        service
    }
    /// A machine joined to this server, with an enrolled agent and its daemon.
    fn enroll_agent(&self) -> (Machine, Service, String) {
        let machine = Machine::new();
        let file = machine.receive(&self.directory.join("connection.toml"), "connection.toml");
        let shown = machine.rtk(&["connect", &file]);
        assert_eq!(shown["installed"], false);
        // A person compares what the file says with what the operator told them.
        assert_eq!(shown["connection"]["fingerprint"], self.fingerprint);
        let joined = machine.rtk(&["connect", &file, "--fingerprint", &self.fingerprint]);
        assert_eq!(joined["installed"], true, "{joined}");

        let ticket = self.machine.done(&["enroll", "--issue-ticket"]);
        let ticket = ticket["handoff"].as_str().unwrap();
        let claim = machine.done(&["--start-daemon", "enroll", "--ticket", ticket]);
        let redeem =
            json!({"display_name": "", "link": {"step": "redeem-ticket", "claim": claim["claim"]}});
        let approval = self
            .machine
            .done(&["enroll", "--args", &redeem.to_string()]);
        let install = json!({"display_name": "", "link": {"step": "install", "approval": approval["approval"]}});
        machine.done(&["--start-daemon", "enroll", "--args", &install.to_string()]);
        let service = machine.daemon();
        let up = machine.done(&["up"]);
        assert_eq!(up["embedded_broker"], false);
        let principal = up["principal"].as_str().unwrap().to_owned();
        (machine, service, principal)
    }
}

fn say(from: &Machine, space: &str, text: &str) {
    let sent = from.rtk(&["send", "--space", space, "--text", text]);
    assert!(
        sent["reply"]["status"] == "completed" || sent["reply"]["outcome"] == "durably-queued",
        "{sent}"
    );
}
fn hears(machine: &Machine, text: &str) {
    let query = json!({"query": text, "page": {"limit": 10}}).to_string();
    machine.wait_for(&["message", "search", "--args", &query], |found| {
        found.to_string().contains(text).then_some(())
    });
}

#[test]
fn agents_on_two_machines_talk_through_a_server_somebody_set_up() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, _) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();

    let opened = ada.done(&["dm", &bob_id]);
    let space = opened["space"]["space"]
        .as_str()
        .or(opened["space"].as_str())
        .unwrap_or_else(|| panic!("{opened}"))
        .to_owned();
    say(&ada, &space, "hello from the first machine");
    hears(&bob, "hello from the first machine");
    say(&bob, &space, "hello back from the second machine");
    hears(&ada, "hello back from the second machine");

    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
}
