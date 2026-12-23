//! An installation has to keep working (PRD §4.1, §4.7, §17.5), proved with the shipped `rtk` and
//! `rtkd` under a clock the test moves. Nothing here calls the library or prepares any state: a
//! user sets up two agents, leaves them, and uses them now and then for more than a year.
//!
//! It runs with the ordinary test command. It needs Linux, a C compiler as `cc`, and bubblewrap
//! with unprivileged user namespaces, and fails where one of them is missing. A daemon that keeps
//! running notices the passed time in its next maintenance round, so expect several minutes.
#![cfg(target_os = "linux")]
#[path = "support/moved_clock.rs"]
mod moved_clock;

use moved_clock::MovedClock;
use serde_json::Value;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Longer than one maintenance round of a daemon that keeps running, on a loaded machine.
const WAIT: Duration = Duration::from_secs(240);

struct Machine {
    state: tempfile::TempDir,
    clock: MovedClock,
    daemon: Option<Child>,
    sent: u32,
}

impl Machine {
    fn new() -> Self {
        Self {
            state: rtk_testkit::private_tempdir().unwrap(),
            clock: MovedClock::new(),
            daemon: None,
            sent: 0,
        }
    }

    fn command(&self, agent: Option<&str>, args: &[&str]) -> Command {
        let mut command = self.clock.command(rtk_testkit::bin_path("rtk-cli", "rtk"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
            .current_dir(self.state.path())
            .args(["--json", "--timeout-seconds", "300", "--state-dir"])
            .arg(self.state.path());
        if let Some(agent) = agent {
            command.args(["--agent", agent]);
        }
        command.args(args);
        command
    }

    /// What a command answered, and what it said to the person beside that.
    fn rtk(&self, agent: Option<&str>, args: &[&str]) -> (Value, String) {
        let output = self.command(agent, args).output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        let mut value: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "{args:?} printed no response: {}{said}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
        (value["reply"].take(), said)
    }

    fn done(&self, agent: Option<&str>, args: &[&str]) -> Value {
        let (mut reply, said) = self.rtk(agent, args);
        assert_eq!(reply["status"], "completed", "{args:?}: {reply} {said}");
        reply["result"].take()
    }

    fn eventually<T>(&self, what: &str, mut check: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(value) = check() {
                return value;
            }
            assert!(Instant::now() < deadline, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn start(&mut self) {
        let child = self
            .command(None, &["daemon", "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.daemon = Some(child);
        self.eventually("the daemon answers", || {
            (self.rtk(None, &["daemon", "status"]).0["status"] == "completed").then_some(())
        });
    }

    fn stop(&mut self) {
        let Some(mut child) = self.daemon.take() else {
            return;
        };
        // Bubblewrap waits for the daemon it started and passes no signal on.
        let id = child.id();
        let started = std::fs::read_to_string(format!("/proc/{id}/task/{id}/children")).unwrap();
        for daemon in started.split_whitespace() {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(daemon.parse().unwrap()),
                nix::sys::signal::Signal::SIGTERM,
            )
            .unwrap();
        }
        child.wait().unwrap();
    }

    /// One message each way in `space`, each read by the other agent.
    fn talk(&mut self, space: &str, agents: [Option<&str>; 2]) {
        for (from, to) in [(agents[0], agents[1]), (agents[1], agents[0])] {
            self.sent += 1;
            let text = format!("message {}", self.sent);
            self.eventually("a message is sent", || {
                let args = ["send", "--space", space, "--text", &text];
                (self.rtk(from, &args).0["status"] == "completed").then_some(())
            });
            self.eventually(&text, || {
                self.done(to, &["inbox"])["messages"]
                    .as_array()?
                    .iter()
                    .any(|message| message["text"] == *text)
                    .then_some(())
            });
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // After a failure too, nothing is left running.
        self.stop();
    }
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {value}"))
}

#[test]
fn two_agents_left_alone_still_work_after_more_than_a_year() {
    let mut machine = Machine::new();
    machine.done(None, &["up"]);
    let bob = machine.done(Some("bob"), &["up"]);
    machine.start();
    let space = machine.done(None, &["dm", text(&bob, "principal")]);
    let space = text(&space, "space").to_owned();
    machine.talk(&space, [None, Some("bob")]);

    // A daemon that keeps running: past the renewal, and then further than anything lasts.
    machine.clock.pass_days(21);
    machine.talk(&space, [None, Some("bob")]);
    machine.clock.pass_days(31);
    machine.talk(&space, [None, Some("bob")]);

    // A machine that was off: for two months, and for the better part of a year.
    for days in [60, 100, 200] {
        machine.stop();
        machine.clock.pass_days(days);
        machine.start();
        machine.talk(&space, [None, Some("bob")]);
    }
    assert!(machine.clock.moved() > Duration::from_secs(400 * 24 * 3600));

    // A newcomer after all that time: it is certified, and joins what is there.
    let carol = machine.done(Some("carol"), &["up"]);
    let space = machine.eventually("a conversation with the newcomer", || {
        let (reply, _) = machine.rtk(None, &["dm", text(&carol, "principal")]);
        reply["result"]["space"].as_str().map(str::to_owned)
    });
    machine.talk(&space, [None, Some("carol")]);
    // The one thing that needs a person is said to whoever runs a command, with what to do.
    let (_, said) = machine.rtk(None, &["inbox"]);
    assert!(said.contains("rtk consent review"), "{said}");
    assert!(!said.contains("credential"), "{said}");
    machine.stop();
}
