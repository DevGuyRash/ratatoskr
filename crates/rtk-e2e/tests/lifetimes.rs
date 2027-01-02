//! An installation has to keep working (PRD §4.1, §4.7, §17.5), proved with the shipped `rtk` and
//! `rtkd` under a clock the test moves. The long-journal case seeds signed notices through the SDK. Otherwise a
//! user sets up two agents, leaves them, and uses them now and then for more than a year.
//!
//! It runs with the ordinary test command. It needs Linux, a C compiler as `cc`, and bubblewrap
//! with unprivileged user namespaces, and fails where one of them is missing. A daemon that keeps
//! running notices the passed time in its next maintenance round, so expect several minutes.
#![cfg(target_os = "linux")]
#[path = "support/moved_clock.rs"]
mod moved_clock;
#[path = "support/second_device.rs"]
mod second_device;

use moved_clock::MovedClock;
use nix::sys::signal::Signal;
use rtk_api::dto::Rce;
use rtk_labels::inventory::CryptographicMembershipInventory;
use second_device::SecondDevice;
use second_device::recovery_client::Client;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Longer than one maintenance round of a daemon that keeps running, on a loaded machine.
const WAIT: Duration = Duration::from_secs(240);

struct Machine {
    _disk: tempfile::TempDir,
    state: PathBuf,
    /// The directory of the organization's server, where this machine runs that beside its
    /// operator's daemon.
    server: Option<PathBuf>,
    clock: Rc<MovedClock>,
    daemon: Option<Child>,
    /// What the daemon says, which a failed test shows.
    log: File,
    sent: u32,
    /// Whether its programs record what they decide from the next start on.
    traced: bool,
}

impl Machine {
    fn new() -> Self {
        Self::at(Rc::new(MovedClock::new()))
    }

    /// A machine that shares `clock` with another one.
    fn at(clock: Rc<MovedClock>) -> Self {
        let disk = rtk_testkit::private_tempdir().unwrap();
        std::fs::write(
            disk.path().join("daemon.toml"),
            "[consent]\ninitial_direct_introductions = true\n",
        )
        .unwrap();
        Self {
            state: disk.path().to_owned(),
            _disk: disk,
            server: None,
            clock,
            daemon: None,
            log: tempfile::tempfile().unwrap(),
            sent: 0,
            traced: false,
        }
    }

    fn command(&self, agent: Option<&str>, args: &[&str]) -> Command {
        let mut command = self.clock.command(rtk_testkit::bin_path("rtk-cli", "rtk"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
            .current_dir(&self.state)
            .args(["--json", "--timeout-seconds", "300", "--state-dir"])
            .arg(&self.state);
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
        // The arguments and output may include a pairing code or a handover.
        let mut value: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!("{:?} printed no response ({})", args.first(), output.status)
        });
        (value["reply"].take(), said)
    }

    fn done(&self, agent: Option<&str>, args: &[&str]) -> Value {
        let (mut reply, _) = self.rtk(agent, args);
        assert_eq!(
            reply["status"],
            "completed",
            "{:?} returned {}",
            args.first(),
            reply["outcome"]
        );
        reply["result"].take()
    }

    /// Ask for a change of a space until the daemon took it, at once or for the next connection.
    fn change(&self, agent: Option<&str>, command: &[&str], arguments: &Value) -> Value {
        let arguments = arguments.to_string();
        let args = [command, &["--args", &arguments]].concat();
        self.eventually(&format!("{command:?}"), || {
            let (mut reply, _) = self.rtk(agent, &args);
            let taken = reply["status"] == "completed" || reply["outcome"] == "durably-queued";
            taken.then(|| reply["result"].take())
        })
    }

    /// What this member says the space is: what its members have to agree on.
    fn space(&self, agent: Option<&str>, space: &str) -> Value {
        let named = json!({"space": space}).to_string();
        let listed = json!({"cursor": null, "limit": 50, "space": space}).to_string();
        let view = self.done(agent, &["space", "get", "--args", &named]);
        json!({
            "name": view["name"], "label": view["label"],
            "policy_generation": view["policy_generation"],
            "roles": self.done(agent, &["role", "list", "--args", &listed]),
        })
    }

    fn texts(&self, agent: Option<&str>) -> Vec<String> {
        let inbox = self.done(agent, &["inbox"]);
        let messages = inbox["messages"].as_array().unwrap();
        messages
            .iter()
            .filter_map(|message| message["text"].as_str().map(str::to_owned))
            .collect()
    }

    fn belongs(&self, agent: Option<&str>, space: &str) -> bool {
        let page = json!({"cursor": null, "limit": 50, "space": null}).to_string();
        let (reply, _) = self.rtk(agent, &["space", "list", "--args", &page]);
        reply["result"].to_string().contains(space)
    }

    /// Whoever is in `space`, as this member knows it.
    fn members(&self, space: &str) -> Vec<String> {
        let asked = json!({"space": space}).to_string();
        let shown = self.done(None, &["space", "inventory", "--args", &asked]);
        let roster: Rce<CryptographicMembershipInventory> =
            serde_json::from_value(shown["roster"].clone()).unwrap();
        let members = roster.decode().unwrap().members.into_iter();
        members
            .map(|member| member.certificate.principal.to_string())
            .collect()
    }

    /// The message `words`, once this member holds it.
    fn message(&self, space: &str, words: &str) -> Value {
        let page = json!({"space": space, "cursor": null, "limit": 50});
        let query = json!({"query": words, "space": space, "page": page}).to_string();
        self.eventually(words, || {
            let found = self.done(None, &["message", "search", "--args", &query]);
            let mut items = found["items"].as_array()?.iter();
            let held = items.find(|message| message["text"] == words)?;
            Some(held["message"].clone())
        })
    }

    /// Ask `who` for work in `space`, in the thread of the message `words`: the request's name.
    fn asks(&self, space: &str, words: &str, who: &str) -> Value {
        let inbox = self.done(None, &["inbox"]);
        let mut messages = inbox["messages"].as_array().unwrap().iter();
        let thread = messages.find(|message| message["text"] == words).unwrap();
        let mut id = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut id);
        let id = rtk_types::RequestId::from_bytes(id);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let ask = json!({
            "space": space, "thread": thread["thread"], "request": id, "operation": "send",
            "args": {"text": "please"}, "capability_ref": null, "parent_request": null,
            "deadline": (now + HOUR).as_millis() as u64, "wake": "none", "targets": [who],
            "idempotency_key": id,
        });
        self.done(None, &["request", "submit", "--args", &ask.to_string()]);
        json!({"space": space, "request": id})
    }

    /// Wait until `request` has arrived here. This only looks at it.
    fn holds(&self, request: &Value) {
        let named = request.to_string();
        self.eventually("the request", || {
            let (reply, _) = self.rtk(None, &["handling", "get", "--args", &named]);
            (reply["status"] == "completed").then_some(())
        });
    }

    /// Begin work on `request`, or how that was refused.
    fn begins(&self, request: &Value) -> Result<(), Value> {
        let (reply, _) = self.rtk(None, &["handling", "begin", "--args", &request.to_string()]);
        let taken = reply["status"] == "completed" || reply["outcome"] == "durably-queued";
        taken.then_some(()).ok_or(reply)
    }

    /// Whether what `agent` writes in `space` is taken.
    fn may_write(&self, agent: Option<&str>, space: &str, words: &str) -> bool {
        let (reply, _) = self.rtk(agent, &["send", "--space", space, "--text", words]);
        reply["status"] == "completed" || reply["outcome"] == "durably-queued"
    }

    /// Whether `agent` is told that it was removed from `space`.
    fn is_out(&self, agent: Option<&str>, space: &str) -> bool {
        let named = json!({"space": space}).to_string();
        self.done(agent, &["space", "get", "--args", &named])["removed"] == true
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

    /// The server of an organization, set up as its operator does.
    fn serving() -> Self {
        let mut machine = Self::new();
        let server = machine.state.join("server");
        let address = format!("127.0.0.1:{}", rtk_testkit::free_port());
        let made = machine
            .rtkd(&["server", "init", "--dir"])
            .arg(&server)
            .args(["--domain", "example.org", "--address", &address])
            .args(["--listen", &address, "--member-address", "127.0.0.1"])
            .args(["--operator", "Example Org", "--jurisdiction", "NL"])
            .args(["--infrastructure", "Example Org rack"])
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        machine.state = server.join("operator");
        machine.server = Some(server);
        machine
    }

    /// A machine whose agent the operator of `home` invited, enrolled there.
    fn joined(home: &Self) -> Self {
        Self::joined_at(home, home.clock.clone())
    }

    /// The same for a machine with a clock of its own.
    fn joined_at(home: &Self, clock: Rc<MovedClock>) -> Self {
        let machine = Self::at(clock);
        let file = home.server.as_ref().unwrap().join("connection.toml");
        let connect = |more: &[&str]| -> Value {
            let args = [&["connect", file.to_str().unwrap()], more].concat();
            let output = machine.command(None, &args).output().unwrap();
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let shown = connect(&[]);
        let fingerprint = text(&shown["connection"], "fingerprint");
        assert_eq!(connect(&["--fingerprint", fingerprint])["installed"], true);
        let ticket = home.done(None, &["enroll", "--issue-ticket"]);
        let ticket = text(&ticket, "handoff");
        let enrolled = machine.done(None, &["--start-daemon", "enroll", "--ticket", ticket]);
        assert!(enrolled["credential"].is_string(), "{enrolled}");
        machine
    }

    fn rtkd(&self, args: &[&str]) -> Command {
        let mut command = self.clock.command(rtk_testkit::bin_path("rtkd", "rtkd"));
        command.env_clear().env("PATH", "/usr/bin:/bin").args(args);
        command
    }

    /// The person who answers for `agent` accepts what it accepts for the next ninety days.
    fn review_consent(&self, agent: Option<&str>) {
        let (shown, _) = self.rtk(agent, &["consent", "review"]);
        let (_, code) = text(&shown, "reason").rsplit_once("Code: ").unwrap();
        let (approved, _) = self.rtk(agent, &["consent", "review", "--code", code]);
        assert_eq!(approved["outcome"], "durably-queued", "{approved}");
    }

    fn start(&mut self) {
        let mut command = match &self.server {
            Some(server) => {
                let mut command = self.rtkd(&["server", "run", "--dir"]);
                command.arg(server);
                command
            }
            None => self.command(None, &["daemon", "run"]),
        };
        if self.traced {
            command.env(rtk_env::JsonLinesSink::DECISION_TRACE, "1");
        }
        let child = command
            .env("RUST_LOG", "info,rtk_sdk=debug,rtkd_core=debug")
            .stdout(Stdio::null())
            .stderr(self.log.try_clone().unwrap())
            .spawn()
            .unwrap();
        self.daemon = Some(child);
        self.eventually("the daemon answers", || {
            (self.rtk(None, &["daemon", "status"]).0["status"] == "completed").then_some(())
        });
    }

    fn stop(&mut self) {
        self.end(Signal::SIGTERM);
    }

    fn end(&mut self, signal: Signal) {
        self.signal(signal);
        if let Some(mut child) = self.daemon.take() {
            child.wait().unwrap();
        }
    }

    fn signal(&self, signal: Signal) {
        let Some(child) = &self.daemon else {
            return;
        };
        // Bubblewrap waits for the daemon it started and passes no signal on.
        let id = child.id();
        let started = std::fs::read_to_string(format!("/proc/{id}/task/{id}/children")).unwrap();
        for daemon in started.split_whitespace() {
            let daemon = nix::unistd::Pid::from_raw(daemon.parse().unwrap());
            nix::sys::signal::kill(daemon, signal).unwrap();
        }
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
        let mut log = String::new();
        if std::thread::panicking()
            && self.log.rewind().is_ok()
            && self.log.read_to_string(&mut log).is_ok()
        {
            let lines: Vec<_> = log.lines().collect();
            let last = &lines[lines.len().saturating_sub(80)..];
            eprintln!("the daemon said last:\n{}", last.join("\n"));
        }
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

const HOUR: Duration = Duration::from_secs(3600);
/// A group space on machines whose agents nothing keeps from their controller's key.
const TEAM: [&str; 5] = ["space", "create", "--name", "team", "--without-separation"];

/// A daemon that nobody touches for an hour, a night and a week does each ordinary thing as it did
/// after its start. What it read then has long run out: the broker's revocations and burns after
/// minutes, the log's checkpoint after an hour, consent and membership declarations after days
/// (PRD §5.1, §7.6). Nothing here restarts it.
#[test]
fn a_daemon_left_alone_does_every_ordinary_thing_as_after_its_start() {
    let mut machine = Machine::new();
    machine.done(None, &["up"]);
    let bob = machine.done(Some("bob"), &["up"]);
    let bob = text(&bob, "principal").to_owned();
    machine.start();
    let direct = machine.done(None, &["dm", &bob]);
    let direct = text(&direct, "space").to_owned();
    let team = machine.done(None, &TEAM);
    let team = text(&team, "space").to_owned();
    machine.done(None, &["invite", &team, &bob]);

    for (round, quiet) in [HOUR, 10 * HOUR, 7 * 24 * HOUR].into_iter().enumerate() {
        machine.clock.pass(quiet);
        let today = |what: &str| format!("round {round}: {what}");
        let accepted = |space: &str, who: &str| {
            let sent = machine.done(None, &["airlock", "list"])["sent"].take();
            let sent = sent.as_array().unwrap().iter();
            let mut sent = sent.filter(|sent| sent["space"] == *space && sent["recipient"] == *who);
            sent.any(|sent| {
                assert!(sent["outcome"].is_null(), "round {round}: {sent}");
                sent["accepted"] == true
            })
            .then_some(())
        };
        // An invitation comes first, because it needs everything that can have run out.
        let name = format!("helper-{round}");
        let helper = machine.done(Some(&name), &["up"]);
        let helper = text(&helper, "principal").to_owned();
        machine.done(None, &["invite", &team, &helper]);
        machine.eventually(&today("a newcomer is admitted"), || {
            accepted(&team, &helper)
        });
        machine.eventually(&today("the newcomer has the space"), || {
            machine.belongs(Some(&name), &team).then_some(())
        });
        // Bob admits nobody, and he leaves and returns.
        assert!(machine.members(&team).contains(&bob));
        let leave = json!({"space": team}).to_string();
        machine.rtk(Some("bob"), &["space", "leave", "--args", &leave]);
        // Whoever does not know yet that he left invites a member, and that ends with his leave.
        machine.eventually(&today("Bob is out"), || {
            (!machine.members(&team).contains(&bob)).then_some(())
        });
        machine.eventually(&today("Bob is invited again"), || {
            let (reply, _) = machine.rtk(None, &["invite", &team, &bob]);
            (reply["status"] == "completed").then_some(())
        });
        machine.eventually(&today("Bob returns"), || accepted(&team, &bob));

        // A first contact, a space of one's own, and a link to what is said there.
        machine.eventually(&today("a first contact"), || {
            let (reply, _) = machine.rtk(Some(&name), &["dm", &bob]);
            (reply["status"] == "completed").then_some(())
        });
        let now = SystemTime::now() + machine.clock.moved();
        let now = now.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
        let link = json!({
            "space": team, "level": "L1", "verb": "post", "mode": "repeatable",
            "messages": [], "rights": [], "gateway": null, "approval": null, "shortener": null,
            "uses": 3, "expiry": now + 2 * HOUR.as_millis() as u64,
        });
        let link = machine.change(None, &["link", "create"], &link);
        assert!(link["share_url"].is_string(), "{link}");
        machine.talk(&direct, [None, Some("bob")]);
        machine.talk(&team, [None, Some(&name)]);
    }
    machine.stop();
}

/// One member's machine is off while everything happens in a space that can: somebody is added,
/// removed and added again, a role and the policy change, messages expire and are deleted, a file
/// is sent, and credentials are renewed. When it is back it reads and writes there, a message that was
/// on its way when it stopped arrives, and it says of the space what the others say (PRD §4.3, §5,
/// §6.13).
#[test]
fn a_member_that_was_away_comes_back_to_the_same_space_as_the_others() {
    let mut home = Machine::serving();
    home.start();
    home.done(None, &["up"]);
    let bob = home.done(Some("bob"), &["up"]);
    let carol = home.done(Some("carol"), &["up"]);
    let (bob, carol) = (text(&bob, "principal"), text(&carol, "principal"));
    let mut away = Machine::joined(&home);
    away.start();
    let mia = away.done(None, &["up"]);
    let mia = text(&mia, "principal");
    home.review_consent(Some("bob"));
    home.review_consent(Some("carol"));
    away.review_consent(None);

    let space = home.done(None, &TEAM);
    let space = text(&space, "space").to_owned();
    let member = |principal: &str| json!({"space": space, "principal": principal});
    // A member is somebody the others hear, and somebody who was removed is told and refused.
    let tried = std::cell::Cell::new(0);
    let hears = |home: &Machine, machine: &Machine, agent: Option<&str>, who: &str| {
        tried.set(tried.get() + 1);
        let words = format!("{who} is here, {}", tried.get());
        machine.eventually(&words, || {
            machine.may_write(agent, &space, &words).then_some(())
        });
        home.message(&space, &words);
    };
    let remove_carol = |home: &Machine| {
        home.change(None, &["space", "remove"], &member(carol));
        home.eventually("Carol is out", || {
            home.is_out(Some("carol"), &space).then_some(())
        });
        assert!(!home.may_write(Some("carol"), &space, "after all"));
    };
    home.done(None, &["invite", &space, bob]);
    home.done(None, &["invite", &space, mia]);
    hears(&home, &home, Some("bob"), "bob");
    hears(&home, &away, None, "mia");
    let send = |machine: &Machine, words: &str, more: Value| {
        let mut message = json!({
            "space": space, "thread": null, "text": words, "reply_to": null, "quote": null,
            "idempotency_key": rtk_types::RequestId::from_bytes(key_of(words)),
            "retention": null, "burn": null, "derivative_policy": null,
        });
        message
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        machine.change(None, &["send"], &message)
    };

    for (round, absence) in [2 * HOUR, 48 * HOUR, 31 * 24 * HOUR]
        .into_iter()
        .enumerate()
    {
        // Mia writes, and both machines stop before the server took it.
        let on_its_way = format!("on its way, round {round}");
        home.signal(Signal::SIGSTOP);
        send(&away, &on_its_way, json!({}));
        std::thread::sleep(Duration::from_secs(3));
        away.stop();
        home.end(Signal::SIGKILL);
        home.start();
        home.done(None, &["invite", &space, carol]);
        hears(&home, &home, Some("carol"), "carol");
        send(
            &home,
            &format!("a file, round {round}"),
            json!({"attachments": [{
                "name": "notes.txt", "media_type": "text/plain",
                "source": {"kind": "inline", "data": "bm90ZXM="},
            }]}),
        );
        send(
            &home,
            &format!("gone in a minute, round {round}"),
            json!({
                "burn": {
                    "triggers": [{"after-duration": {"after": 60_000}}],
                    "hide_until_floor": true,
                },
            }),
        );
        let taken_back = format!("taken back, round {round}");
        send(&home, &taken_back, json!({}));
        let sent = home.message(&space, &taken_back);
        home.change(
            None,
            &["burn"],
            &json!({
                "message": sent, "preserve_for_report": false,
            }),
        );
        remove_carol(&home);
        home.change(
            None,
            &["role", "create"],
            &json!({
                "space": space, "role": format!("helper-{round}"), "if_generation": 0,
                "rights": ["post"], "constraints": [], "holders": [bob], "parents": [],
                "expires": null, "reason": "somebody helps",
            }),
        );
        home.clock.pass(absence / 2);
        let generation = home.space(None, &space)["policy_generation"].clone();
        home.change(
            None,
            &["space", "update"],
            &json!({
                "space": space, "if_generation": generation,
                "kt_max_staleness": 3_600_000 + 60_000 * (round + 1),
                "archive_custodians": null, "confidentiality": null, "discoverability": null,
                "history_policy": null, "policy": null, "profile": null,
                "required_capabilities": null, "retention": null, "verified_within": null,
                "witnesses": null, "register_writers": null,
            }),
        );
        home.done(None, &["invite", &space, carol]);
        hears(&home, &home, Some("carol"), "carol");
        let words = format!("welcome back, round {round}");
        send(&home, &words, json!({}));
        home.clock.pass(absence / 2);

        away.start();
        away.eventually(&words, || away.texts(None).contains(&words).then_some(()));
        assert!(!away.texts(None).contains(&taken_back));
        // What she had written is there once, and does not hold back what she writes now.
        let answer = format!("thank you, round {round}");
        send(&away, &answer, json!({}));
        home.message(&space, &on_its_way);
        for agent in [None, Some("bob"), Some("carol")] {
            home.eventually(&answer, || {
                home.texts(agent).contains(&answer).then_some(())
            });
        }
        let read = home.texts(None);
        assert_eq!(read.iter().filter(|text| **text == on_its_way).count(), 1);
        let held = home.space(None, &space);
        assert_eq!(home.space(Some("bob"), &space), held);
        assert_eq!(away.space(None, &space), held);
        // Carol is out again, for the next time.
        remove_carol(&home);
    }
}

/// The idempotency key of `words`: asking twice sends them once.
fn key_of(words: &str) -> [u8; 16] {
    let digest = rtk_crypto::sha256(words.as_bytes());
    std::array::from_fn(|index| digest[index])
}

/// A person with a daemon for their agents and a phone that decides for them. Everything they own
/// lives under one clock.
struct Person {
    home: Machine,
    rtkd: std::path::PathBuf,
    place: tempfile::TempDir,
    principal: String,
    phone: SecondDevice,
    phone_id: String,
    /// The recovery code on their sheet of paper.
    written: String,
}

/// A device that took a recovery code, and what came of it.
struct Returned {
    device: SecondDevice,
    /// What the daemon is given to admit it.
    admission: String,
    /// The code that replaced the one typed.
    written: String,
    /// What the device said of itself while others could object.
    waiting: Value,
}

enum Link {
    Immediate,
    LostReply,
    LongJournal,
}

/// Run `work` with the stack an endpoint needs.
fn runs<T: Send + 'static, F: Future<Output = T>>(work: impl FnOnce() -> F + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(work())
        })
        .unwrap()
        .join()
        .unwrap()
}

/// While the daemon is stopped, journal real changes to the classes its device declares.
/// Fourteen 32 KiB entries exceed one 512 KiB page after base64 encoding.
async fn long_journal(state: &std::path::Path) {
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let endpoint = runtime.endpoint();
    let directory = state.join("broker");
    let mut config = rtk_broker::BrokerConfig::load(&directory.join("broker.toml")).unwrap();
    config.server.listen.set_port(0);
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    let connector =
        rtk_sdk::local_broker::connector(&directory, broker.local_addr.port(), endpoint.clock())
            .unwrap();
    let client = rtk_sdk::BrokerClient::start_bootstrap(endpoint.clone(), connector);
    client.connected(WAIT).await.unwrap();
    let host = rtkd_core::second_device::host_mark(runtime.principal());
    for n in 0..196 {
        let mut classes = rtkd_core::platform::device_classes(runtime.device());
        classes.unmediated_paths = [format!("path-{n}-{}", "x".repeat(32 * 1024))].into();
        endpoint
            .state_standing(&client, host, Some(classes), Vec::new())
            .await
            .unwrap();
    }
    let notices = endpoint.identity_notices().await.unwrap();
    assert!(rtk_codec::to_vec(&notices).unwrap().len() > 6 * 1024 * 1024);
    client.close().await;
    broker.shutdown().await;
}

impl Person {
    fn new() -> Self {
        Self::link(Link::Immediate)
    }

    fn link(case: Link) -> Self {
        let rtkd = rtk_testkit::bin_path("rtkd", "rtkd");
        let mut home = Machine::new();
        home.done(None, &["up"]);
        if matches!(case, Link::LongJournal) {
            let state = home.state.clone();
            runs(move || async move { long_journal(&state).await });
        }
        home.start();
        let up = home.done(None, &["up"]);
        let principal = text(&up, "principal").to_owned();
        let place = rtk_testkit::private_tempdir().unwrap();
        let phone =
            SecondDevice::new(&place.path().join("phone"), None).under(home.clock.starter());

        let invitation = home.done(None, &["enroll", "--add-device"]);
        let admit = phone.join(&rtkd, &invitation);
        let admit = admit.each_ref().map(String::as_str);
        let mut linked = None;
        if matches!(case, Link::LostReply) {
            drop(home.done(None, &admit));
            let devices = home.done(None, &["device", "list", &principal]);
            let items = devices["items"].as_array().unwrap();
            assert_eq!(items.len(), 2);
            let other = items
                .iter()
                .find(|item| item["this_device"] == false)
                .unwrap();
            linked = Some(text(other, "device").to_owned());
            home.stop();
            home.clock.pass_days(21);
            home.start(); // renew the 30-day credential and its authority certificate
            home.clock.pass_days(10);
        }
        // After a restart the daemon can answer status before its broker is back.
        // Repeat only the identical admission while the broker is unavailable.
        let admitted = home.eventually("the linked device is admitted", || {
            let (mut reply, _) = home.rtk(None, &admit);
            if reply["outcome"] == "target-unavailable" {
                return None;
            }
            // The broker can also disconnect with the request already in flight.
            if linked.is_some() && reply["outcome"] == "outcome-unknown" {
                assert!(text(&reply, "reason").contains("same answer and code"));
                return None;
            }
            assert_eq!(
                reply["status"], "completed",
                "admission returned {}",
                reply["outcome"]
            );
            Some(reply["result"].take())
        });
        let handover = text(&admitted, "handover");
        if matches!(case, Link::LongJournal) {
            assert!(handover.len() > 8 * 1024 * 1024);
            assert!(admitted.get("handover_next").is_none());
            let state = phone.state.to_str().unwrap();
            let mut interrupted =
                Client::start(phone.command(&rtkd, &["device", "finish", "--state-dir", state]));
            interrupted.say(&handover[..512 * 1024]);
            interrupted.refusal();
        }
        // The phone shows the code it made until the person has it on paper, and never after that.
        let finish = |confirm: bool| {
            let state = phone.state.to_str().unwrap();
            let mut client =
                Client::start(phone.command(&rtkd, &["device", "finish", "--state-dir", state]));
            client.say(handover);
            let shown = client.next();
            if confirm {
                client.say(&format!("CONFIRM {}", text(&shown, "code")));
            }
            client.finished();
            shown
        };
        let shown = finish(true);
        assert_eq!(shown["controllers"].as_array().unwrap().len(), 2);
        let written = shown["recovery"]["code"].as_str().unwrap().to_owned();
        assert!(finish(false)["recovery"].is_null());
        let phone_id = text(&shown, "device").to_owned();
        if let Some(original) = linked {
            assert_eq!(phone_id, original);
            let devices = home.done(None, &["device", "list", &principal]);
            assert_eq!(devices["items"].as_array().unwrap().len(), 2);
        }
        home.done(None, &["up"]);
        Self {
            home,
            rtkd,
            place,
            principal,
            phone,
            phone_id,
            written,
        }
    }

    /// Their proposal `asked` as the daemon shows it.
    fn shown(&self, asked: &Value) -> Value {
        assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
        let proposal = json!({"proposal": asked["proposal_id"]}).to_string();
        self.home
            .done(None, &["proposal", "get", "--args", &proposal])
    }

    /// What comes of it when `device` confirms that `daemon` belongs to them, which only the person
    /// decides.
    fn decided_by(&self, device: &SecondDevice, daemon: &Machine) -> Value {
        let step = |link: Value| {
            json!({"new_device": false, "display_name": "", "link": link}).to_string()
        };
        let invite = step(json!({"step": "invite"}));
        let invitation = self.home.done(None, &["enroll", "--args", &invite])["invitation"].take();
        let offer = step(json!({"step": "offer", "invitation": invitation}));
        let offer = daemon.done(None, &["--start-daemon", "enroll", "--args", &offer]);
        let approve = step(json!({
            "step": "approve", "invitation": invitation, "offer": offer["offer"],
        }));
        let asked = self.home.rtk(None, &["enroll", "--args", &approve]).0;
        let proposal = self.shown(&asked);
        let (_, confirmation) = device.confirm(&self.rtkd, "confirm", &proposal.to_string());
        self.home.rtk(None, &["confirm", "--args", &confirmation]).0["outcome"].take()
    }

    /// `device` decides from now on, on another daemon that is theirs.
    fn decides(&self, device: &SecondDevice) {
        let daemon = Machine::at(self.home.clock.clone());
        self.home.eventually("the device decides", || {
            (self.decided_by(device, &daemon) == "durably-queued").then_some(())
        });
    }

    fn does_not_decide(&self, device: &SecondDevice) {
        let daemon = Machine::at(self.home.clock.clone());
        assert_eq!(self.decided_by(device, &daemon), "separation-required");
    }

    /// What the daemon answers once the code `written` handed over to another, and that one.
    fn changes_code(&self, written: &str) -> (Value, String, String) {
        let ask = self.home.done(None, &["enroll", "--change-code"]);
        let mut client = Client::start(self.phone.command(&self.rtkd, &["recovery", "change"]));
        client.say(text(&ask, "handover"));
        let rendered = client.next();
        assert!(
            text(&rendered, "rendered").contains(&self.principal),
            "{rendered}"
        );
        let (sheet, proof) = client.spend(written);
        let changed = ["enroll", "--changed-code", text(&proof, "handover")];
        let (reply, _) = self.home.rtk(None, &changed);
        (
            reply,
            text(&sheet, "code").to_owned(),
            changed[2].to_owned(),
        )
    }

    /// Put another device in the phone's place with the code `written`.
    fn recover(&self, name: &str, written: &str) -> Returned {
        self.waits(self.takes(name, written))
    }

    /// The daemon admits `returned`, which then waits for whoever may object.
    fn waits(&self, mut returned: Returned) -> Returned {
        let (admitted, waiting) = self.ask(&returned);
        assert!(
            text(&admitted, "note").contains("can object until"),
            "{admitted}"
        );
        assert_eq!(waiting["controllers"], json!([]), "{waiting}");
        assert!(waiting["objection_until"].is_string(), "{waiting}");
        returned.waiting = waiting;
        returned
    }

    /// Another device takes the code `written` for a recovery that nobody admitted yet.
    fn takes(&self, name: &str, written: &str) -> Returned {
        let returned = self.takes_from(name, |client| client.spend(written), |command| command);
        assert!(returned.written != written, "a code works once");
        returned
    }

    /// The same with a code that comes from `person`, in a program that `prepared` starts.
    fn takes_from(
        &self,
        name: &str,
        person: impl FnOnce(&mut Client) -> (Value, Value),
        prepared: impl FnOnce(Command) -> Command,
    ) -> Returned {
        let ask = self.home.done(None, &["enroll", "--recover-device"]);
        let device =
            SecondDevice::new(&self.place.path().join(name), None).under(self.home.clock.starter());
        let state = device.state.to_str().unwrap();
        let mut client = Client::start(prepared(
            device.command(&self.rtkd, &["recovery", "use", "--state-dir", state]),
        ));
        client.say(text(&ask, "handover"));
        let comparison = client.next();
        assert!(text(&comparison, "rendered").contains(text(&ask, "code")));
        assert!(!device.state.join("remote-broker.rce").exists());
        client.say(text(&comparison, "code"));
        let rendered = client.next();
        assert!(
            text(&rendered, "rendered").contains(&self.principal),
            "{rendered}"
        );
        let (sheet, admission) = person(&mut client);
        Returned {
            device,
            admission: text(&admission, "handover").to_owned(),
            written: text(&sheet, "code").to_owned(),
            waiting: Value::Null,
        }
    }

    /// What the daemon says of `returned`, and what the device makes of it.
    fn ask(&self, returned: &Returned) -> (Value, Value) {
        let admit = ["enroll", "--admit-recovery", returned.admission.as_str()];
        let admitted = self.home.eventually("the recovery is admitted", || {
            let (mut reply, _) = self.home.rtk(None, &admit);
            (reply["status"] == "completed").then(|| reply["result"].take())
        });
        let finished = returned.device.run(
            &self.rtkd,
            ["recovery", "finish"],
            text(&admitted, "handover"),
        );
        (admitted, finished)
    }

    /// Remove `device`, which the person confirms on `decides`.
    fn removes(&self, device: &str, decides: &SecondDevice) {
        let device = json!({"device": device}).to_string();
        let remove = ["device", "revoke", "--args", &device];
        let proposal = self.shown(&self.home.rtk(None, &remove).0);
        let (_, confirmation) = decides.confirm(&self.rtkd, "confirm", &proposal.to_string());
        let (confirmed, _) = self.home.rtk(None, &["confirm", "--args", &confirmation]);
        assert_eq!(confirmed["outcome"], "durably-queued", "{confirmed}");
        self.home.done(None, &remove);
    }

    /// Put `value` in custody as a credential of their own, and let the phone activate it: what
    /// `rtk secret reveal` is asked with, but for the key.
    fn stores(&self, value: &str) -> Value {
        let golden: Value =
            serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json"))
                .unwrap();
        let mut metadata = golden["secret.put"]["metadata"].clone();
        let up = self.home.done(None, &["up"]);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + self.home.clock.moved();
        let expiry = now + 24 * 60 * HOUR;
        metadata["space"] = up["solo"]["space"].clone();
        metadata["recipients"] = json!([self.principal]);
        metadata["display_name"] = "their own credential".into();
        metadata["origin"] = "import".into();
        metadata["value_len"] = value.len().into();
        metadata["declared_entropy_bits"] = 128.into();
        let policy = &mut metadata["policy"];
        policy["reveal"] = "controller".into();
        policy["budget"] = json!({"mode": "none"});
        policy["expiry"] = json!(expiry.as_millis() as u64);
        policy["require_charged"] = false.into();
        policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
        policy["contained_uses"] = json!([{
            "form": {"kind": "http-header", "name": "authorization"},
            "destination": {
                "kind": "origin", "origin": "https://example.org",
                "method": "GET", "path_prefix": "/resource",
            },
            "rate": {"uses": 1, "per": 60_000},
        }]);
        let file = self.place.path().join("credential");
        std::fs::write(&file, value).unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let metadata = metadata.to_string();
        let file = file.to_str().unwrap();
        let put = [
            "secret",
            "put",
            "--metadata",
            &metadata,
            "--value-file",
            file,
        ];
        let asked = self.home.eventually("the credential is in custody", || {
            let (reply, _) = self.home.rtk(None, &put);
            (reply["outcome"] == "imported, pending-activation").then_some(reply)
        });
        let proposal = json!({"proposal": asked["proposal_id"]}).to_string();
        let shown = self
            .home
            .done(None, &["proposal", "get", "--args", &proposal]);
        let (_, confirmation) = self
            .phone
            .confirm(&self.rtkd, "confirm", &shown.to_string());
        self.home.done(None, &["confirm", "--args", &confirmation]);
        let proposal: Rce<rtk_proto::Proposal> =
            serde_json::from_value(shown["proposal"].clone()).unwrap();
        let decision = proposal.decode().unwrap().decision;
        let (policy, _) = rtkd_core::ops::secret::activation_decision(&decision).unwrap();
        json!({"handle": policy.handle, "recipient": self.principal})
    }

    /// How many reveals the authority says nobody objected to, in what it says of the phone. The
    /// daemon is stopped.
    fn settled(&self) -> usize {
        let state = self.home.state.clone();
        let phone = self.phone_id.parse().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + self.home.clock.moved();
        let now = rtk_types::Timestamp::from_millis(now.as_millis() as u64);
        runs(move || async move {
            let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now));
            let runtime = rtkd_core::endpoint::EndpointRuntime::open_at(
                &state,
                &rtkd_core::endpoint::EnrollAs::Agent,
                clock,
            )
            .await
            .unwrap();
            let declared = runtime.endpoint().posture(phone).await.unwrap();
            let issued = declared.and_then(|declared| declared.statement.issued);
            let named = issued.and_then(|issued| issued.named);
            named.map_or(0, |named| named.statement.settled.len())
        })
    }

    /// The phone, which holds one controller key, confirms that it shows `secret`: how the daemon is
    /// asked for it, the confirmation, and the statement their devices can object to.
    fn asks_to_see(&self, secret: &Value) -> (String, String, String) {
        let state = self.phone.state.to_str().unwrap();
        let reveal = ["device", "reveal", "--state-dir", state];
        let mut client = Client::start(self.phone.command(&self.rtkd, &reveal));
        let mut asked = secret.clone();
        asked["reveal_key"] = client.next()["reveal_key"].take();
        let asked = asked.to_string();
        let view = self
            .home
            .done(None, &["secret", "reveal", "--args", &asked]);
        assert!(view["sealed"].is_null(), "{view}");
        client.say(&view.to_string());
        let rendered = client.next();
        assert!(
            text(&rendered, "rendered").contains("can object for 72 hours"),
            "{rendered}"
        );
        client.say(&format!("CONFIRM {}", text(&rendered, "code")));
        let confirmation = client.next().to_string();
        let statement = client.next().to_string();
        client.finished();
        (asked, confirmation, statement)
    }
}

/// Somebody whose phone holds one controller key sees a credential of their own again once each of
/// their devices had 72 hours to object, and not at all when one did (PRD §12.9, §25 F1).
#[test]
fn a_person_with_one_controller_key_sees_their_credential_unless_a_device_objects() {
    let mut person = Person::new();
    let mut random = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let value = data_encoding::HEXLOWER.encode(&random);
    let secret = person.stores(&value);
    person.phone.hold_recovery(None);
    let confirms = |confirmation: &str| {
        let confirm = ["confirm", "--args", confirmation];
        person.home.rtk(None, &confirm).0
    };
    let waits = |confirmation: &str| {
        let refused = confirms(confirmation);
        assert_eq!(refused["outcome"], "ceremony-required", "{refused}");
        assert!(
            text(&refused, "reason").contains("can object to this reveal until"),
            "{refused}"
        );
    };
    let hands_in = |statement: &str| {
        let answer = ["consent", "answer", "--args", statement];
        let taken = person.home.rtk(None, &answer).0;
        assert_eq!(taken["outcome"], "durably-queued", "{taken}");
        taken["proposal_id"].clone()
    };

    // ---- One of their devices objects ----
    let (_, confirmation, statement) = person.asks_to_see(&secret);
    let refused = confirms(&confirmation);
    assert_eq!(refused["outcome"], "ceremony-required", "{refused}");
    assert_eq!(refused["reason"], "controller grant threshold");
    let waiting = hands_in(&statement);
    waits(&confirmation);
    let object = json!({"proposal": waiting}).to_string();
    let (objected, _) = person
        .home
        .rtk(None, &["controller", "object", "--args", &object]);
    assert_eq!(objected["outcome"], "durably-queued", "{objected}");
    person.home.clock.pass(73 * HOUR);
    person.home.eventually("the reveal is refused", || {
        let reply = confirms(&confirmation);
        assert_ne!(reply["status"], "completed", "{reply}");
        (reply["outcome"] == "policy-denied").then_some(())
    });

    // ---- None does ----
    let (asked, confirmation, statement) = person.asks_to_see(&secret);
    hands_in(&statement);
    waits(&confirmation);
    // Nobody undoes the wait by asking for another key.
    let mut other = secret.clone();
    other["reveal_key"] = data_encoding::HEXLOWER.encode(&[7; 32]).into();
    let other = other.to_string();
    let (refused, _) = person
        .home
        .rtk(None, &["secret", "reveal", "--args", &other]);
    assert_eq!(refused["outcome"], "policy-denied", "{refused}");
    person.home.clock.pass(71 * HOUR);
    person.home.eventually("the reveal still waits", || {
        let reply = confirms(&confirmation);
        assert_ne!(reply["status"], "completed", "{reply}");
        (reply["outcome"] == "ceremony-required").then_some(())
    });
    person.home.clock.pass(2 * HOUR);
    person.home.eventually("the value is sealed", || {
        (confirms(&confirmation)["status"] == "completed").then_some(())
    });
    let view = person
        .home
        .done(None, &["secret", "reveal", "--args", &asked]);
    assert!(!view.to_string().contains(&value));
    let state = person.phone.state.to_str().unwrap();
    let finish = ["device", "reveal", "--finish", "--state-dir", state];
    let show = || {
        let mut client = Client::start(person.phone.command(&person.rtkd, &finish));
        client.say(&view.to_string());
        client
    };
    let mut client = show();
    assert!(client.next()["value"] == *value, "the value they stored");
    client.finished();
    assert!(show().refusal().contains("no reveal of this secret waits"));

    // ---- Their identity authority says so to a custodian that does not believe the daemon ----
    let deadline = Instant::now() + WAIT;
    loop {
        person.home.stop();
        if person.settled() == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "the authority names the reveal");
        person.home.start();
        std::thread::sleep(Duration::from_secs(20));
    }
}

/// §4.3, §4.6, §12.9. Both devices need the decisions made at the end of the journal.
#[test]
fn a_long_journal_reaches_both_a_linked_and_a_replacing_device() {
    let mut person = Person::link(Link::LongJournal);
    person.decides(&person.phone);
    let next = person.recover("next", &person.written);
    person.home.clock.pass(73 * HOUR);
    let (admitted, finished) = person.ask(&next);
    assert!(text(&admitted, "handover").len() > 8 * 1024 * 1024);
    assert!(admitted.get("handover_next").is_none());
    assert_eq!(finished["controllers"].as_array().unwrap().len(), 2);
    person.decides(&next.device);
    person.home.stop();
}

/// §4.1, §4.3, §4.6. The phone saw no approval before the original credential expired.
#[test]
fn a_lost_link_reply_can_be_repeated_after_renewal() {
    let mut person = Person::link(Link::LostReply);
    person.decides(&person.phone);
    person.home.stop();
}

/// Somebody loses the device that decides for them, and no other of theirs may take its place by
/// itself: the recovery code on a third one brings that back after the 72 hours in which a device
/// they had before could have objected (PRD §4.6, §12.9, §20.1). Until then the lost one decides, and
/// from then on it decides nothing.
#[test]
fn a_person_who_lost_the_device_that_decides_gets_another_with_their_code() {
    let mut person = Person::new();
    let bob = person.home.done(Some("bob"), &["up"]);
    let write = ["dm", text(&bob, "principal")];
    let next = person.recover("next", &person.written);
    person.does_not_decide(&next.device);
    person.decides(&person.phone);
    // No device of theirs starts a conversation before that time is over, and they read when it is.
    let (refused, _) = person.home.rtk(None, &write);
    assert_eq!(refused["outcome"], "policy-denied", "{refused}");
    let until = text(&next.waiting, "objection_until");
    assert!(text(&refused, "reason").contains(until), "{refused}");

    person.home.clock.pass(71 * HOUR);
    person.does_not_decide(&next.device);
    person.home.clock.pass(2 * HOUR);
    person.decides(&next.device);
    person.home.eventually("the conversation opens", || {
        (person.home.rtk(None, &write).0["status"] == "completed").then_some(())
    });
    person.does_not_decide(&person.phone);
    let (_, decides) = person.ask(&next);
    assert_eq!(
        decides["controllers"].as_array().unwrap().len(),
        2,
        "{decides}"
    );
    assert!(decides["objection_until"].is_null(), "{decides}");

    // An agent on the daemon's machine takes no device away by itself, neither the new one nor the
    // lost phone: both are asked on the new one.
    let taken = json!({"device": decides["device"]}).to_string();
    let (asked, _) = person
        .home
        .rtk(None, &["device", "revoke", "--args", &taken]);
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    person.removes(&person.phone_id, &next.device);

    // The first replacement arrived after the local authority adopted this principal.
    let last = person.recover("last", &next.written);
    // Give the first replacement the pending announcement. Its keys still decide when
    // it shows the request, but the window closes before the person confirms.
    let (_, before) = person.ask(&next);
    assert_eq!(before["controllers"].as_array().unwrap().len(), 2);
    assert_eq!(before["objection_until"], last.waiting["objection_until"]);
    let of = json!({"principal": person.principal}).to_string();
    let view: rtk_api::dto::ControllerView = serde_json::from_value(
        person
            .home
            .done(None, &["controller", "get", "--args", &of]),
    )
    .unwrap();
    let body = rtk_proto::ControllerStatementBody::ControllerChange {
        base_version: view.controller_set.decode().unwrap().version(),
        change: rtk_proto::ControllerSetChange::SetThresholds {
            use_threshold: 2,
            change_threshold: 2,
        },
        proposed_at: rtk_types::Timestamp::from_millis(
            (SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + person.home.clock.moved())
                .as_millis() as u64,
        ),
    };
    let mut signing = Client::start(next.device.command(
        &person.rtkd,
        &[
            "device",
            "sign",
            "--state-dir",
            next.device.state.to_str().unwrap(),
        ],
    ));
    signing.say(&serde_json::to_string(&body).unwrap());
    let shown = signing.next();
    person.home.clock.pass(73 * HOUR);
    signing.say(&format!("CONFIRM {}", text(&shown, "code")));
    let refusal = signing.refusal();
    assert!(refusal.contains("separation-required"));
    assert!(refusal.contains("rtkd recovery finish"));
    person.decides(&last.device);
    let (_, current) = person.ask(&last);
    let previous = text(&decides, "device");
    let devices = |home: &Machine| {
        home.done(None, &["device", "list", &person.principal])["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| text(item, "device").to_owned())
            .collect::<Vec<_>>()
    };
    assert!(
        devices(&person.home)
            .iter()
            .any(|device| device == previous)
    );
    person.removes(previous, &last.device);
    person.home.stop();
    person.home.start();
    let active = devices(&person.home);
    assert!(!active.contains(&person.phone_id));
    assert!(!active.iter().any(|device| device == previous));
    assert!(
        active
            .iter()
            .any(|device| device == text(&current, "device"))
    );
    person.decides(&last.device);
    person.home.stop();
}

/// §4.6. With the original sheet lost, the phone's controllers and the
/// daemon jointly replace it. A restart must preserve which sheet counts.
#[test]
fn controllers_replace_a_lost_code_on_a_separate_device() {
    let mut person = Person::new();
    person.decides(&person.phone);
    let ask = person.home.done(None, &["enroll", "--change-code"]);
    let mut client = Client::start(person.phone.command(
        &person.rtkd,
        &[
            "recovery",
            "change-by-controllers",
            "--state-dir",
            person.phone.state.to_str().unwrap(),
        ],
    ));
    client.say(text(&ask, "handover"));
    let confirm = client.next();
    assert!(text(&confirm, "rendered").contains(&person.principal));
    client.say(text(&confirm, "code"));
    let (sheet, proof) = client.writes_down();
    let changed = person.home.done(
        None,
        &["enroll", "--changed-code", text(&proof, "handover")],
    );
    assert!(text(&changed, "note").contains("counts from now on"));
    person.home.stop();
    person.home.start();
    let stolen = person.takes("stolen", &person.written);
    let admit = ["enroll", "--admit-recovery", stolen.admission.as_str()];
    assert_ne!(person.home.rtk(None, &admit).0["status"], "completed");
    let next = person.recover("next", text(&sheet, "code"));
    person.home.clock.pass(73 * HOUR);
    person.decides(&next.device);
    person.home.stop();
}

/// Somebody thinks that another person saw their recovery code, and still has it and their devices:
/// they replace it. From then on the old one brings nobody back, and the new one does (PRD §4.6,
/// §4.11).
#[test]
fn a_person_changes_their_code_while_they_have_it_and_their_devices() {
    let mut person = Person::new();
    let (changed, written, first) = person.changes_code(&person.written);
    assert_eq!(changed["status"], "completed", "{changed}");
    assert!(written != person.written);
    let (changed, current, _) = person.changes_code(&written);
    assert_eq!(changed["status"], "completed");
    assert!(text(&changed["result"], "note").contains("counts from now on"));
    let repeated = person
        .home
        .done(None, &["enroll", "--changed-code", &first]);
    let note = text(&repeated, "note");
    assert!(note.contains("no longer") && !note.contains("make a new backup"));

    // The change itself carries what the new code seals to, even across a restart.
    person.home.stop();
    person.home.start();
    let args = json!({"declaration": rtk_custodian::keys::BACKUP_DECLARATION}).to_string();
    let made = person
        .home
        .done(None, &["secret", "backup", "--args", &args]);
    let sealed: rtk_api::dto::Rce<rtk_proto::CustodyBackup> =
        serde_json::from_value(made["backup"].clone()).unwrap();
    let backup = sealed.decode().unwrap();
    let opens = |paper: &str| {
        let bytes = rtkd_core::recovery::typed(paper).unwrap();
        let code = rtk_identity::RecoveryCode::from_bytes(bytes.as_ref()).unwrap();
        rtk_custodian::backup::unwrap_key(&backup, &code.backup_key()).is_ok()
    };
    assert!(opens(&written));
    assert!(!opens(&person.written));

    // Whoever types the old one is told before anything new is shown.
    let ask = person.home.done(None, &["enroll", "--change-code"]);
    let mut client = Client::start(person.phone.command(&person.rtkd, &["recovery", "change"]));
    client.say(text(&ask, "handover"));
    client.next();
    client.say(&person.written);
    let refused = client.refusal();
    assert!(
        refused.contains("not the code that counts now"),
        "{refused}"
    );
    let stolen = person.takes("stolen", &person.written);
    let admit = ["enroll", "--admit-recovery", stolen.admission.as_str()];
    let (refused, _) = person.home.rtk(None, &admit);
    assert_ne!(refused["status"], "completed", "{refused}");

    let stale = person.takes("stale", &written);
    let admit = ["enroll", "--admit-recovery", stale.admission.as_str()];
    assert_ne!(person.home.rtk(None, &admit).0["status"], "completed");

    let next = person.recover("next", &current);
    person.home.clock.pass(73 * HOUR);
    person.decides(&next.device);
    assert_eq!(person.changes_code(&next.written).0["status"], "completed");
    let repeated = person
        .home
        .done(None, &["enroll", "--admit-recovery", &next.admission]);
    let note = text(&repeated, "note");
    assert!(note.contains("no longer") && !note.contains("make a new backup"));
    person.home.stop();
}

#[path = "support/decisions.rs"]
mod decisions;
#[path = "support/security_key.rs"]
mod security_key;
use security_key::SecurityKey;

/// Somebody keeps their recovery code under a security key as well. When the device that decides for
/// them is lost, the key and the file bring another in its place without the paper; another key does
/// not open the file (PRD §4.6, §4.11).
#[test]
fn a_person_recovers_with_the_code_their_security_key_keeps() {
    let mut person = Person::new();
    let place = person.place.path();
    let key = SecurityKey::new(place.join("key"), "one");
    let another = SecurityKey::new(place.join("another-key"), "two");
    let file = place.join("code.sealed").to_str().unwrap().to_owned();
    let seal = [
        "recovery",
        "seal",
        "--principal",
        &person.principal,
        "--out",
        &file,
    ];
    let mut client = Client::start(key.plugged_in(person.phone.command(&person.rtkd, &seal)));
    client.next();
    client.say(&person.written);
    let confirm = client.next();
    let rendered = text(&confirm, "rendered");
    assert!(rendered.contains("unrecoverable: identity"), "{confirm}");
    client.say(&format!("CONFIRM {}", text(&confirm, "code")));
    assert_eq!(client.next()["sealed"], file);
    client.finished();
    let sealed = std::fs::read_to_string(&file).unwrap();
    assert!(sealed.contains(&person.principal) && !sealed.contains(&person.written));

    let with = |key: &SecurityKey, mut command: Command| {
        command.args(["--sealed", &file]);
        key.plugged_in(command)
    };
    let open = person.phone.command(&person.rtkd, &["recovery", "use"]);
    let refused = Client::start(with(&another, open)).refusal();
    assert!(refused.contains("does not open this file"), "{refused}");

    let next =
        person.waits(person.takes_from("next", Client::writes_down, |command| with(&key, command)));
    person.home.clock.pass(73 * HOUR);
    person.decides(&next.device);
    person.does_not_decide(&person.phone);
    person.home.stop();
}

/// Somebody objects to a recovery, as whoever has the lost phone or an agent on the daemon's machine
/// can. Waiting does not help the person then. Their daemon and their code together settle it: they
/// remove the phone, which neither could alone, and the next recovery has its own 72 hours (§4.6,
/// §4.11).
#[test]
fn a_person_settles_a_contested_recovery_with_their_daemon_and_their_code() {
    let mut person = Person::new();
    person.home.stop();
    person.home.traced = true;
    person.home.start();
    let next = person.recover("next", &person.written);
    let of = json!({"principal": person.principal}).to_string();
    let pending = person
        .home
        .done(None, &["controller", "get", "--args", &of])["pending"]
        .take();
    let object = json!({"proposal": pending[0], "recovery": null}).to_string();
    let (objected, _) = person
        .home
        .rtk(None, &["controller", "object", "--args", &object]);
    assert_eq!(objected["outcome"], "durably-queued", "{objected}");
    let (admitted, _) = person.ask(&next);
    assert!(text(&admitted, "note").contains("objected"), "{admitted}");
    person.home.clock.pass(73 * HOUR);
    person.does_not_decide(&next.device);

    // The daemon alone does not remove the phone: that is asked on it.
    let phone = json!({"device": person.phone_id}).to_string();
    let (asked, _) = person
        .home
        .rtk(None, &["device", "revoke", "--args", &phone]);
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let ask = person
        .home
        .done(None, &["enroll", "--remove-with-code", &person.phone_id]);
    let settle = |code: &str| {
        let mut client = Client::start(next.device.command(&person.rtkd, &["recovery", "settle"]));
        client.say(text(&ask, "handover"));
        let rendered = client.next();
        assert!(
            text(&rendered, "rendered").contains(&person.phone_id),
            "{rendered}"
        );
        let (sheet, proof) = client.spend(code);
        let proof = text(&proof, "handover").to_owned();
        let (reply, _) = person.home.rtk(None, &["enroll", "--settle", &proof]);
        (reply, text(&sheet, "code").to_owned())
    };
    // The code that was used up says nothing any more.
    let (refused, _) = settle(&person.written);
    assert_ne!(refused["status"], "completed", "{refused}");
    let (settled, written) = settle(&next.written);
    assert_eq!(settled["status"], "completed", "{settled}");

    let third = person.recover("third", &written);
    person.home.clock.pass(73 * HOUR);
    person.decides(&third.device);
    person.does_not_decide(&next.device);
    person.home.stop();

    // ---- The device and the server decided all of it by what they recorded (§15.4) ----
    let mut records = decisions::recorded(&person.home.state);
    if let Some(server) = &person.home.server {
        records.extend(decisions::recorded(server));
    }
    let controllers = rtk_sdk::controller_trace::MACHINE;
    for machine in [controllers, rtk_broker::identity_trace::MACHINE] {
        assert!(decisions::decided_again(&records, machine) > 0, "{machine}");
        // The objection, the settlement and the third device each changed what was decided.
        let mut decided: Vec<_> = (records.iter())
            .filter(|record| record.machine == machine)
            .map(|record| &record.decision)
            .collect();
        decided.dedup();
        assert!(decided.len() > 3, "{machine} decided {}", decided.len());
    }
}

/// The clocks of two machines never agree exactly (§3.9). Whoever joins the server with one that is
/// 50 seconds behind or 400 ms ahead is enrolled at the first try, lets somebody into a space and
/// begins what it is asked at the first try. Two minutes behind, or six ahead, the machine refuses
/// to begin work and says why.
#[test]
fn a_member_whose_clock_is_a_little_off_does_everything_and_one_far_off_is_told() {
    let mut home = Machine::serving();
    home.start();
    home.done(None, &["up"]);
    let bob = text(&home.done(Some("bob"), &["up"]), "principal").to_owned();
    home.review_consent(Some("bob"));
    let team = text(&home.done(None, &TEAM), "space").to_owned();

    for (name, off) in [("behind", -50_000), ("ahead", 400)] {
        let clock = Rc::new(MovedClock::new());
        clock.set_off(off);
        let mut member = Machine::joined_at(&home, clock);
        let config = member.state.join("daemon.toml");
        let mut accepts = std::fs::read_to_string(&config).unwrap();
        accepts.push_str("\n[consent]\noperations = [\"send\"]\n");
        std::fs::write(&config, accepts).unwrap();
        member.start();
        let who = text(&member.done(None, &["up"]), "principal").to_owned();
        member.review_consent(None);
        home.done(None, &["invite", &team, &who]);
        member.eventually("the team", || member.belongs(None, &team).then_some(()));

        let own = ["space", "create", "--name", name, "--without-separation"];
        let own = text(&member.done(None, &own), "space").to_owned();
        member.done(None, &["invite", &own, &bob]);
        home.eventually("bob is let in", || {
            home.belongs(Some("bob"), &own).then_some(())
        });

        member.done(None, &["send", "--space", &team, "--text", name]);
        home.message(&team, name);
        let first = home.asks(&team, name, &who);
        member.holds(&first);
        member.begins(&first).unwrap();
        let mut claim = first.clone();
        claim["generation"] = Value::Null;
        claim["lease"] = json!(300_000);
        member.done(None, &["claim", "--args", &claim.to_string()]);

        let second = home.asks(&team, name, &who);
        member.holds(&second);
        for wrong in [-120_000, 360_000] {
            member.clock.set_off(wrong);
            let refused = member.begins(&second).unwrap_err();
            assert_eq!(refused["outcome"], "policy-input-stale", "{refused}");
            let why = text(&refused, "reason");
            assert!(why.contains("clocks"), "{why}");
        }
        member.clock.set_off(off);
        member.begins(&second).unwrap();
        member.stop();
    }
}
