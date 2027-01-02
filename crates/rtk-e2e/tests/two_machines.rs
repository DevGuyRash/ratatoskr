#![cfg(unix)]
//! A team on several machines through the shipped programs alone (PRD §4.1 to §4.6, §7.6, §18.1,
//! §19, §20.1): what `docs/operations.md` tells an operator to type, typed. Each machine is its own
//! state directory and working directory. The compatibility test removes a layout marker to
//! represent an earlier development database. Other state comes from the shipped programs.
#[path = "support/first_device.rs"]
mod first_device;
#[path = "support/journal_witness.rs"]
mod journal_witness;
#[cfg(target_os = "linux")]
#[path = "support/lost_server.rs"]
mod lost_server;
#[path = "support/oidc.rs"]
mod oidc;
#[path = "support/second_device.rs"]
mod second_device;
#[cfg(target_os = "linux")]
#[path = "support/server_copies.rs"]
mod server_copies;

#[path = "support/security_key.rs"]
mod security_key;
use first_device::Enrolling;
#[cfg(target_os = "linux")]
use rtk_env::{Clock, SystemClock};
#[cfg(target_os = "linux")]
use rtk_types::DurationMs;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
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
    /// End it as a power cut does.
    #[cfg(target_os = "linux")]
    fn lose(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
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
    /// A file with this machine's ID, where the test needs one that differs.
    id: Option<PathBuf>,
}
impl Machine {
    fn new() -> Self {
        let disk = tempfile::tempdir().unwrap();
        let state = disk.path().join("state");
        Self {
            disk,
            state,
            id: None,
        }
    }
    /// A machine that another ID tells apart from every other one.
    #[cfg(target_os = "linux")]
    fn with_id(id: &str) -> Self {
        let mut machine = Self::new();
        let file = machine.disk.path().join("machine-id");
        std::fs::write(&file, format!("{}\n", id.repeat(32))).unwrap();
        machine.id = Some(file);
        machine
    }
    fn command(&self, program: PathBuf) -> Command {
        let mut command = match &self.id {
            None => Command::new(program),
            Some(id) => {
                let mut command = Command::new("/usr/bin/unshare");
                let mount = "/usr/bin/mount --bind \"$1\" /etc/machine-id && shift && exec \"$@\"";
                command.args(["--user", "--map-root-user", "--mount", "/usr/bin/sh", "-c"]);
                command.args([mount, "machine"]).arg(id).arg(program);
                command
            }
        };
        command
            .current_dir(self.disk.path())
            .env_clear()
            .env("RTKD_BIN", rtkd());
        command
    }
    /// Run `rtk` on this machine and return its whole JSON answer.
    fn rtk(&self, args: &[&str]) -> Value {
        // Each agent works in a directory of its own, which enrollment binds to it (§4.4).
        let agent = match args {
            ["--agent", name, ..] => name,
            _ => "first",
        };
        let workspace = self.disk.path().join("work").join(agent);
        std::fs::create_dir_all(&workspace).unwrap();
        let output = self
            .command(rtk())
            .current_dir(workspace)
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
        self.wait_within(Duration::from_secs(90), args, found)
    }
    fn wait_within<T>(
        &self,
        limit: Duration,
        args: &[&str],
        found: impl Fn(&Value) -> Option<T>,
    ) -> T {
        let deadline = Instant::now() + limit;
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
    /// Run this machine's daemon and bring its endpoint up. Returns its principal.
    fn up(&self) -> (Service, String) {
        let service = self.daemon();
        let up = self.done(&["up"]);
        assert_eq!(up["embedded_broker"], false);
        (service, up["principal"].as_str().unwrap().to_owned())
    }
    /// Whoever controls an agent of this machine decides that its organization may write to it. On
    /// a joined machine nobody has decided that for them (§25 F3).
    fn review_consent(&self, agent: &[&str]) {
        let shown = self.rtk(&[agent, &["consent", "review"]].concat());
        let decision = shown["reply"]["reason"].as_str().unwrap().to_owned();
        // The daemon approved nothing in their name, however often it renewed.
        let unsigned = "No controller has signed this version";
        assert!(decision.contains(unsigned), "{decision}");
        assert!(
            decision.contains("accept direct introductions"),
            "{decision}"
        );
        let (_, code) = decision.rsplit_once("Code: ").unwrap();
        let approved = self.rtk(&[agent, &["consent", "review", "--code", code]].concat());
        assert_eq!(approved["reply"]["outcome"], "durably-queued", "{approved}");
    }
    /// Expel `member` from the organization this machine runs, as its operator who read what that
    /// does.
    fn expel(&self, member: &str) -> Value {
        self.expel_with(member, &[])
    }
    fn expel_with(&self, member: &str, options: &[&str]) -> Value {
        let expel = [&["enroll", "--expel", member], options].concat();
        let asked = self.rtk(&expel);
        assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
        let proposal = asked["reply"]["proposal_id"].as_str().unwrap();
        let shown = self.rtk(&["confirm", proposal]);
        let decision = shown["reply"]["reason"].as_str().unwrap();
        let (hints, signed) = decision
            .split_once("\nDecision covered by the code:\n")
            .unwrap();
        assert!(hints.starts_with("Local hints only (not covered by the code)"));
        assert!(hints.contains(member), "{hints}");
        assert!(signed.contains(member), "{signed}");
        let (_, code) = decision.rsplit_once("Code: ").unwrap();
        let confirmed = self.rtk(&["confirm", proposal, "--code", code]);
        assert_eq!(
            confirmed["reply"]["outcome"], "durably-queued",
            "{confirmed}"
        );
        if options.contains(&"--keep-principal") {
            return confirmed;
        }
        // Asked again, it finishes what might have been cut off.
        self.done(&expel)
    }
    /// `rtkd recovery ARGUMENTS`, whose person types `code` once they read what it is for. Returns
    /// what it answers, or what it said when it refused.
    fn with_code(&self, args: &[&str], code: &str) -> Result<Value, String> {
        let mut client = self
            .command(rtkd())
            .arg("recovery")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(client.stdin.take().unwrap(), "{code}").unwrap();
        let output = client.wait_with_output().unwrap();
        if !output.status.success() {
            return Err(String::from_utf8(output.stderr).unwrap());
        }
        let said = String::from_utf8(output.stdout).unwrap();
        let (asked, answer) = said.trim().split_once('\n').unwrap();
        assert!(asked.contains("Type the recovery code"), "{asked}");
        Ok(serde_json::from_str(answer).unwrap())
    }
    /// Where this machine's owner keeps the invitation they were sent.
    fn invitation(&self) -> PathBuf {
        self.disk.path().join("invitation")
    }
    /// Take a file another machine's owner sent. Returns where it is: commands run in an agent's own
    /// directory below.
    fn receive(&self, from: &Path, name: &str) -> String {
        let file = self.disk.path().join(name);
        std::fs::copy(from, &file).unwrap();
        file.to_str().unwrap().to_owned()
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
        Self::set_up_on(Machine::new(), port)
    }
    fn set_up_on(machine: Machine, port: u16) -> Self {
        Self::set_up_for(machine, port, "example.org")
    }
    fn set_up_for(machine: Machine, port: u16, domain: &str) -> Self {
        Self::set_up_with(machine, port, domain, &[])
    }
    /// What `rtkd server init` answers on `machine`, with `more` arguments.
    fn init(machine: &Machine, port: u16, domain: &str, more: &[&str]) -> std::process::Output {
        machine
            .command(rtkd())
            .args(["server", "init", "--dir"])
            .arg(machine.disk.path().join("server"))
            .args(["--domain", domain, "--address"])
            .arg(format!("127.0.0.1:{port}"))
            .args(["--listen", &format!("127.0.0.1:{port}")])
            .args(["--member-address", "127.0.0.1", "--operator", "Example Org"])
            .args(["--jurisdiction", "NL", "--infrastructure", "our own rack"])
            .args(more)
            .output()
            .unwrap()
    }
    fn set_up_with(mut machine: Machine, port: u16, domain: &str, more: &[&str]) -> Self {
        let directory = machine.disk.path().join("server");
        let output = Self::init(&machine, port, domain, more);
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
    /// A new machine whose user compared the connection file with what the operator told them.
    fn join(&self) -> Machine {
        let machine = Machine::new();
        let file = machine.receive(&self.directory.join("connection.toml"), "connection.toml");
        let shown = machine.rtk(&["connect", &file]);
        assert_eq!(shown["installed"], false);
        assert_eq!(shown["connection"]["fingerprint"], self.fingerprint);
        let joined = machine.rtk(&["connect", &file, "--fingerprint", &self.fingerprint]);
        assert_eq!(joined["installed"], true, "{joined}");
        std::fs::write(
            machine.state.join("daemon.toml"),
            "[consent]\ninitial_direct_introductions = true\n",
        )
        .unwrap();
        machine
    }
    fn invitation(&self, kind: &[&str]) -> String {
        let ticket = self
            .machine
            .done(&[&["enroll", "--issue-ticket"], kind].concat());
        ticket["handoff"].as_str().unwrap().to_owned()
    }
    /// A joined machine with an enrolled agent and its daemon.
    fn enroll_agent(&self) -> (Machine, Service, String) {
        let agent = self.enroll_undecided_agent();
        agent.0.review_consent(&[]);
        agent
    }
    /// The same before anybody decided whom the agent hears.
    fn enroll_undecided_agent(&self) -> (Machine, Service, String) {
        self.enroll_invited(&[])
    }
    fn enroll_invited(&self, kind: &[&str]) -> (Machine, Service, String) {
        let machine = self.join();
        let enrolled = machine.done(&[
            "--start-daemon",
            "enroll",
            "--ticket",
            &self.invitation(kind),
        ]);
        assert!(enrolled["credential"].is_string(), "{enrolled}");
        let (service, principal) = machine.up();
        (machine, service, principal)
    }
    /// A joined computer whose owner enrolled it as their first device. Returns the recovery code
    /// they wrote down.
    /// Another machine, which comes back as `principal` with the recovery code `written`.
    /// A new machine that took the code `written`, and the code that replaced it.
    fn recovered(&self, principal: &str, written: &str) -> (Machine, String) {
        let new = self.join();
        let asked = new.done(&["--start-daemon", "enroll", "--recover", principal]);
        let mut client = new
            .command(rtkd())
            .args(["recovery", "use"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut typed = client.stdin.take().unwrap();
        let mut said = BufReader::new(client.stdout.take().unwrap()).lines();
        let mut next =
            || -> Value { serde_json::from_str(&said.next().unwrap().unwrap()).unwrap() };
        writeln!(typed, "{}", asked["handover"].as_str().unwrap()).unwrap();
        let rendered = next();
        assert!(rendered["rendered"].as_str().unwrap().contains(principal));
        writeln!(typed, "{written}").unwrap();
        let sheet = next();
        assert_eq!(sheet["principal"], principal);
        assert_ne!(sheet["code"], written, "a code works once");
        let confirm = next();
        writeln!(typed, "CONFIRM {}", confirm["code"].as_str().unwrap()).unwrap();
        let proof = next();
        assert!(client.wait().unwrap().success());
        // The organization's server admits the new device by itself.
        let admitted = new.done(&[
            "--start-daemon",
            "enroll",
            "--recovery-proof",
            proof["handover"].as_str().unwrap(),
        ]);
        assert!(admitted["credential"].is_string(), "{admitted}");
        (new, sheet["code"].as_str().unwrap().to_owned())
    }
    fn recover(&self, principal: &str, written: &str) -> Machine {
        self.recovered(principal, written).0
    }
    fn enroll_person(&self) -> (Machine, Service, String, String) {
        let machine = self.join();
        std::fs::write(machine.invitation(), self.invitation(&["--human"])).unwrap();
        let (_page, mut client) = enrolling(&machine);
        let begun = Instant::now();
        client.confirm();
        let code = client.finish();
        // The programs' share of the minute that enrolling may take a person (PRD §20.1).
        let took = begun.elapsed();
        assert!(took < Duration::from_secs(60), "it took {took:?}");
        let (service, principal) = machine.up();
        (machine, service, principal, code)
    }
}

/// `rtkd device enroll` on `machine`. The page has one port on a computer, and these machines share
/// one: it is this person's as long as the file is held.
fn enrolling(machine: &Machine) -> (std::fs::File, Enrolling) {
    (page_lock(), Enrolling::start(enroll_command(machine)))
}

fn page_lock() -> std::fs::File {
    let page = std::fs::File::create(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("first-device-page.lock"),
    )
    .unwrap();
    page.lock().unwrap();
    page
}

fn enroll_command(machine: &Machine) -> Command {
    let mut command = machine.command(rtkd());
    command
        .args(["device", "enroll", "--state-dir"])
        .arg(&machine.state)
        .arg("--invitation")
        .arg(machine.invitation());
    command
}

/// The key agent a person already has, with a new key of theirs. It ends with the test.
#[cfg(target_os = "linux")]
struct KeyAgent {
    agent: std::process::Child,
    socket: PathBuf,
    selection: PathBuf,
}
#[cfg(target_os = "linux")]
impl KeyAgent {
    fn start(directory: &Path) -> Self {
        let (socket, key) = (directory.join("agent"), directory.join("key"));
        let agent = Command::new("ssh-agent")
            .args(["-D", "-a"])
            .arg(&socket)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status();
        assert!(made.unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the key agent never listened");
            std::thread::sleep(Duration::from_millis(20));
        }
        let added = Command::new("ssh-add")
            .arg("-q")
            .arg(&key)
            .env("SSH_AUTH_SOCK", &socket)
            .status();
        assert!(added.unwrap().success());
        // The agent alone holds it now.
        std::fs::remove_file(&key).unwrap();
        let selection = directory.join("selection.json");
        let public = json!({"agent": "ssh", "public_key": key.with_extension("pub")});
        std::fs::write(&selection, public.to_string()).unwrap();
        Self {
            agent,
            socket,
            selection,
        }
    }
}
#[cfg(target_os = "linux")]
impl Drop for KeyAgent {
    fn drop(&mut self) {
        let _ = self.agent.kill();
        let _ = self.agent.wait();
    }
}

/// §3.9 and §4.11: a person binds a key they already have while they enroll, and the binding lasts no
/// longer than their deployment allows, though no daemon ran on this computer before.
#[cfg(target_os = "linux")]
#[test]
fn a_key_bound_at_enrollment_ends_with_the_deployments_bound() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let machine = server.join();
    std::fs::write(
        machine.state.join("daemon.toml"),
        "[bounds]\nexternal-key-role-binding-lifetime = \"240h\"\n",
    )
    .unwrap();
    std::fs::write(machine.invitation(), server.invitation(&["--human"])).unwrap();
    let keys = KeyAgent::start(machine.disk.path());
    let page = page_lock();
    let mut command = enroll_command(&machine);
    command
        .arg("--attest")
        .arg(&keys.selection)
        .env("SSH_AUTH_SOCK", &keys.socket);
    let mut client = Enrolling::start(command);
    client.confirm();
    drop(page);

    // The enrollment client waits for a response here. Match the JSON
    // object independently of the order in which its fields were written.
    let shown = client
        .said
        .by_ref()
        .find_map(|line| {
            let line = line.unwrap();
            assert!(!line.contains("Recovery code"), "attestation was skipped");
            serde_json::from_str::<Value>(&line)
                .ok()
                .filter(|value| value["rendered"].is_string() && value["code"].is_string())
        })
        .expect("external key binding decision");
    let rendered = shown["rendered"].as_str().unwrap();
    let (_, dates) = rendered.split_once(", from ").unwrap();
    let (_, rest) = dates.split_once(" until ").unwrap();
    let (until, _) = rest.split_once(". ").unwrap();
    // Dates in this form sort as text.
    let latest = SystemClock.now().saturating_add(DurationMs::from_days(10));
    let earliest = latest.checked_sub(DurationMs::from_mins(10)).unwrap();
    assert!(
        *until > *earliest.rfc3339() && *until <= *latest.rfc3339(),
        "{rendered}"
    );
    let code = shown["code"].as_str().unwrap();
    writeln!(client.client.stdin.as_mut().unwrap(), "CONFIRM {code}").unwrap();
    let (_, code) = client.line_with("To confirm, type CONFIRM ");
    writeln!(client.client.stdin.as_mut().unwrap(), "CONFIRM {code}").unwrap();
    let (said, _) = client.line_with("Identity attestation submitted");
    assert!(!said.contains("Recovery code"), "{said}");
    client.finish();
    running.stop();
}

/// How long an introduction takes at most. An entry of the log counts once its witnesses signed it,
/// which they do once a minute, and one that came in meanwhile makes everybody wait another round.
const INTRODUCED: Duration = Duration::from_secs(200);

/// Ask for a direct space. The other machine answers by the consent its owner approved, and the
/// space is there once it did.
fn open_direct(from: &Machine, to: &str) -> String {
    let asked = from.rtk(&["dm", to]);
    if asked["reply"]["status"] != "completed" {
        assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
        from.wait_within(INTRODUCED, &["airlock", "list"], |airlock| {
            airlock["sent"].as_array()?.iter().find_map(|sent| {
                // By a name there is only one introduction to wait for.
                let theirs = sent["recipient"] == to || to.contains('@');
                (theirs && sent["accepted"] == true).then_some(())
            })
        });
    }
    let opened = from.done(&["dm", to]);
    opened["space"].as_str().unwrap().to_owned()
}

fn say(from: &Machine, space: &str, text: &str) {
    let sent = from.rtk(&["send", "--space", space, "--text", text]);
    assert!(
        sent["reply"]["status"] == "completed"
            || matches!(
                sent["reply"]["outcome"].as_str(),
                Some("durably-queued" | "verification-stale")
            ),
        "{sent}"
    );
}
fn hears(machine: &Machine, text: &str) {
    let query = json!({"query": text, "page": {"limit": 10}}).to_string();
    machine.wait_within(
        INTRODUCED,
        &["message", "search", "--args", &query],
        |found| found.to_string().contains(text).then_some(()),
    );
}

#[test]
fn agents_on_two_machines_talk_through_a_server_somebody_set_up() {
    let port = rtk_testkit::free_port();
    let server = Server::set_up_with(
        Machine::new(),
        port,
        "example.org",
        &[
            "--at-rest-encryption",
            "LUKS2 on both volumes",
            "--encryption-layer",
            "volume",
            "--backup-retention-days",
            "13",
        ],
    );
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_invited(&["--may-add-agents"]);
    ada.review_consent(&[]);
    let (bob, bob_daemon, bob_id) = server.enroll_agent();

    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "hello from the first machine");
    hears(&bob, "hello from the first machine");
    let view = bob.done(&[
        "space",
        "get",
        "--args",
        &json!({"space": space}).to_string(),
    ]);
    let label = view["label_text"].as_str().unwrap();
    let statement = format!("https://127.0.0.1:{port}/v1/operator-statement");
    assert_eq!(label.matches(&statement).count(), 1, "{label}");
    let inventory = bob.done(&[
        "space",
        "inventory",
        "--args",
        &json!({"space": space}).to_string(),
    ]);
    let storage = inventory["operator_statements"].to_string();
    assert!(storage.contains("§19 storage: declared"), "{storage}");
    assert!(storage.contains(&statement), "{storage}");
    assert!(storage.contains("LUKS2 on both volumes"), "{storage}");
    assert!(
        storage.contains("file associations for up to 13 days after removal"),
        "{storage}"
    );
    let query =
        json!({"space": space, "query":"hello from the first machine", "page":{"limit":10}});
    let found = bob.done(&["message", "search", "--args", &query.to_string()]);
    let id = found["items"][0]["message"].to_string();
    let explained = bob.done(&["explain", "message", &id]);
    let limits = explained["detail"]["message"]["disclosures"]["limits"].to_string();
    assert!(
        limits.contains("§19 storage: declared")
            && limits.contains("LUKS2 on both volumes")
            && limits.contains("file associations for up to 13 days after deletion"),
        "{limits}"
    );
    say(&bob, &space, "hello back from the second machine");
    hears(&ada, "hello back from the second machine");
    // A server that runs answers before the command does; a very busy one may take longer once.
    let answered = (0..5).any(|time| {
        let text = format!("is this one out {time}");
        ada.rtk(&["send", "--space", &space, "--text", &text])["reply"]["status"] == "completed"
    });
    assert!(answered, "what a running server took is not called saved");

    // Ada's machine can't certify a further agent. It asks the organization as the agent's parent
    // (§4.2), and what it got for that doesn't stay on the disk. Bob's agent wasn't allowed to.
    let refused = bob.rtk(&["--agent", "erin", "up"]);
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    assert!(
        refused.to_string().contains("--may-add-agents"),
        "{refused}"
    );
    let erin = ada.done(&["--agent", "erin", "up"]);
    let made: Vec<_> = std::fs::read_dir(ada.state.join("agents"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(made.len(), 1);
    assert!(!made[0].join("unfinished").exists());
    let roster = server.machine.done(&["org-root", "members"]);
    assert!(
        roster["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["principal"] == erin["principal"] && row["agent_of"] == ada_id),
        "{roster}"
    );
    // A person or a service comes in by the operator's word alone.
    let refused = ada.rtk(&["enroll", "--issue-ticket", "--human"]);
    assert_eq!(
        refused["reply"]["outcome"], "target-unavailable",
        "{refused}"
    );
    let invitation = ada.disk.path().join("invitation");
    std::fs::write(&invitation, server.invitation(&[])).unwrap();
    let with = format!("@{}", invitation.display());
    let carol = ada.done(&["--agent", "carol", "up", "--ticket", &with]);
    let nested = ada.disk.path().join("work/carol/src");
    std::fs::create_dir_all(&nested).unwrap();
    let output = ada
        .command(rtk())
        .current_dir(nested)
        .args(["--json", "--state-dir"])
        .arg(&ada.state)
        .arg("inbox")
        .output()
        .unwrap();
    let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    assert!(
        refused["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("another agent"),
        "{refused}"
    );
    let carol = carol["principal"].as_str().unwrap();
    // The operator gives names in the organization's domain (§13.9). Bob starts a conversation with
    // one, and nobody finds a name that was never given or was given up.
    let name = |principal: &str, handle: &str| {
        json!({ "principal": principal, "handle": handle }).to_string()
    };
    let give = name(carol, "Carol@example.org");
    let given = server.machine.done(&["handle", "issue", "--args", &give]);
    assert_eq!(given["canonical_handle"], "carol@example.org");
    let roster = server.machine.done(&["org-root", "members"]);
    assert!(
        roster["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["principal"] == carol && row["name"] == "carol@example.org"),
        "{roster}"
    );
    let resolve = |machine: &Machine, handle: &str| {
        let asked = json!({ "handle": handle }).to_string();
        machine.rtk(&["handle", "resolve", "--args", &asked])["reply"].take()
    };
    // Carol has to have been online with the name once.
    let asked = json!({ "handle": "carol@example.org" }).to_string();
    bob.wait_for(&["handle", "resolve", "--args", &asked], |found| {
        (found["principal"] == carol).then_some(())
    });
    let nobody = resolve(&bob, "nobody@example.org");
    assert_eq!(nobody["outcome"], "target-unavailable", "{nobody}");
    let reason = nobody["reason"].as_str().unwrap();
    assert!(reason.contains("nobody has this name"), "{reason}");
    // A name that looks like one that is taken is refused, and so is anybody but the operator.
    let taken = server.machine.rtk(&[
        "handle",
        "issue",
        "--args",
        &name(&bob_id, "caro1@example.org"),
    ]);
    assert_eq!(taken["reply"]["outcome"], "handle-unavailable", "{taken}");
    let own = bob.rtk(&[
        "handle",
        "issue",
        "--args",
        &name(&bob_id, "boss@example.org"),
    ]);
    assert_eq!(own["reply"]["outcome"], "not-admitted", "{own}");
    let rename = json!({
        "principal": carol, "from": "carol@example.org", "to": "carolyn@example.org",
        "forward_until": null,
    });
    server
        .machine
        .done(&["handle", "rename", "--args", &rename.to_string()]);
    assert_eq!(
        resolve(&bob, "carolyn@example.org")["result"]["principal"],
        carol
    );
    // The new name proves the cached binding has been retired too.
    assert_eq!(
        resolve(&bob, "carol@example.org")["outcome"],
        "handle-retired"
    );
    // Also asked by somebody who did not look it up before.
    assert_eq!(
        resolve(&ada, "carol@example.org")["outcome"],
        "handle-retired"
    );
    // It works once.
    let again = ada.rtk(&["--agent", "dave", "up", "--ticket", &with]);
    assert_eq!(again["reply"]["outcome"], "not-admitted", "{again}");
    ada.review_consent(&["--agent", "carol"]);
    let space = open_direct(&bob, "carolyn@example.org");
    say(&bob, &space, "welcome to the first machine");
    let carol_hears = |text: &str| {
        let query = json!({"query": text, "page": {"limit": 10}}).to_string();
        let args = ["--agent", "carol", "message", "search", "--args", &query];
        ada.wait_for(&args, |found| {
            found.to_string().contains(text).then_some(())
        });
    };
    carol_hears("welcome to the first machine");

    // The machine starts while the server is away. Once the server is there again, every agent of
    // the machine is reached, and nobody has to bring one up.
    ada_daemon.stop();
    running.stop();
    let ada_daemon = ada.daemon();
    let running = server.run();
    say(&bob, &space, "the server is back");
    carol_hears("the server is back");

    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
    // Each of them watched the log for entries about itself (§7.6), the further agent too.
    let agents = ada.state.join("agents");
    let further = std::fs::read_dir(agents)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|agent| std::fs::read(agent.join("name")).unwrap() == b"carol")
        .unwrap();
    for state in [ada.state.clone(), bob.state.clone(), further.clone()] {
        let output = ada
            .command(rtkd())
            .args(["transparency-status", "--state-dir"])
            .arg(&state)
            .output()
            .unwrap();
        let seen: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{state:?}: {}", String::from_utf8_lossy(&output.stderr)));
        // Carol looked again when her machine was back, and is told of the names the operator gave
        // her, which she did not add herself.
        let (expected, names): (_, &[_]) = if state == further {
            ("Alert", &["carol@example.org", "carolyn@example.org"])
        } else {
            ("Fresh", &[])
        };
        assert_eq!(seen["state"], expected, "{state:?}: {seen}");
        let told: Vec<_> = seen["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|alert| &alert["unexpected-attribute"]["handle"]["handle"])
            .collect();
        assert_eq!(told, names, "{state:?}: {seen}");
    }
}

/// An operator's view of what the server is, and a second start that keeps everything.
/// §12.9: what waited for the person who controls an agent is decided by their approval. Nobody has
/// to write again, and the conversation opens on both machines.
#[test]
fn an_introduction_that_waited_opens_once_its_controller_approved() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_undecided_agent();

    let asked = ada.rtk(&["dm", &bob_id]);
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    bob.wait_for(&["airlock", "list"], |airlock| {
        let waits = airlock.to_string().contains(&ada_id);
        waits.then_some(())
    });
    bob.review_consent(&[]);
    ada.wait_for(&["airlock", "list"], |airlock| {
        let sent = airlock["sent"].as_array()?;
        let accepted = |sent: &Value| sent["recipient"] == *bob_id && sent["accepted"] == true;
        sent.iter().any(accepted).then_some(())
    });
    // Whoever asks now is given the one conversation there is.
    let space = open_direct(&ada, &bob_id);
    assert_eq!(open_direct(&bob, &ada_id), space);
    say(&ada, &space, "you kept me waiting");
    hears(&bob, "you kept me waiting");
    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
}

#[cfg(target_os = "linux")]
fn move_server(old: Server) -> Server {
    let mut machine = Machine::with_id("b");
    let carried = machine.disk.path().join("carried");
    let directory = machine.disk.path().join("server");
    let keep = |machine: &Machine, step: &str, paths: [(&str, &Path); 2], last: &[&str]| {
        let mut command = machine.command(rtkd());
        command.args(["server", step]).args(last);
        for (name, path) in paths {
            command.arg(name).arg(path);
        }
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{step}: {said}");
    };
    let paths = [("--dir", &*old.directory), ("--to", &*carried)];
    keep(&old.machine, "backup", paths, &["--final"]);
    let fingerprint = old.fingerprint.clone();
    drop(old);
    let paths = [("--from", &*carried), ("--dir", &*directory)];
    keep(&machine, "restore", paths, &[]);
    machine.state = directory.join("operator");
    Server {
        machine,
        directory,
        fingerprint,
    }
}

/// A final backup moves the server to another computer, also when nothing of the old one is left: the
/// operator's keys, which are bound to the machine they were made on, go with it (§19).
#[cfg(target_os = "linux")]
#[test]
fn a_server_moves_to_another_machine() {
    let old = Server::set_up_on(Machine::with_id("a"), rtk_testkit::free_port());
    let running = old.run();
    let (ada, ada_daemon, ada_id) = old.enroll_agent();
    let (bob, bob_daemon, bob_id) = old.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before the move");
    hears(&bob, "before the move");
    running.stop();

    let new = move_server(old);
    let running = new.run();
    say(&ada, &space, "after the move");
    hears(&bob, "after the move");
    let (carol, carol_daemon, _) = new.enroll_agent();
    let direct = open_direct(&carol, &ada_id);
    say(&carol, &direct, "I joined at the new place");
    hears(&ada, "I joined at the new place");
    running.stop();
    let running = new.run();
    say(&bob, &space, "after its restart");
    hears(&ada, "after its restart");
    for service in [carol_daemon, bob_daemon, ada_daemon, running] {
        service.stop();
    }
}

#[test]
fn monitoring_never_replaces_a_missing_broker_seed() {
    let server = Server::set_up(rtk_testkit::free_port());
    let seed = server.directory.join("broker/broker.seed");
    std::fs::remove_file(&seed).unwrap();
    let output = server
        .machine
        .command(rtkd())
        .args(["server", "check", "--dir"])
        .arg(&server.directory)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!seed.try_exists().unwrap());
    assert!(String::from_utf8_lossy(&output.stdout).contains("broker.seed"));
    let out = server.directory.join("local.toml");
    let local = server
        .machine
        .command(rtkd())
        .args(["server", "local-connection", "--state-dir"])
        .arg(&server.directory)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(!local.status.success());
    assert!(!seed.try_exists().unwrap() && !out.try_exists().unwrap());
    let config =
        rtk_broker::BrokerConfig::load(&server.directory.join("broker/broker.toml")).unwrap();
    assert!(rtk_broker::logged_principals(&config).is_err());
    assert!(!seed.try_exists().unwrap());
}

fn monitor(server: &Server) -> (bool, String) {
    let output = server
        .machine
        .command(rtkd())
        .args(["server", "check", "--dir"])
        .arg(&server.directory)
        .output()
        .unwrap();
    (
        output.status.success(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

#[test]
fn monitoring_checks_the_served_certificate_until_restart() {
    let server = Server::set_up(rtk_testkit::free_port());
    let broker = server.directory.join("broker");
    let key = |file| {
        let pem = zeroize::Zeroizing::new(std::fs::read_to_string(broker.join(file)).unwrap());
        rcgen::KeyPair::from_pem(&pem).unwrap()
    };
    let ca = std::fs::read_to_string(broker.join("ca.pem")).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca, key("ca-key.pem")).unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    leaf.not_after = rcgen::date_time_ymd(1970, 1, 1)
        + Duration::from_millis(now.as_millis())
        + Duration::from_secs(86_400);
    let cert = leaf.signed_by(&key("tls-key.pem"), &issuer).unwrap();
    std::fs::write(broker.join("tls.pem"), cert.pem()).unwrap();
    let running = server.run();
    step(
        &server.machine,
        &[
            "server",
            "certificate",
            "--dir",
            server.directory.to_str().unwrap(),
        ],
    );
    let (usable, said) = monitor(&server);
    assert!(!usable && said.contains("The broker answers at"), "{said}");
    assert!(
        said.contains("BROKEN  The certificate served to members"),
        "{said}"
    );
    assert!(said.contains("ok      The certificate on disk"), "{said}");
    running.stop();
    let running = server.run();
    let (usable, said) = monitor(&server);
    assert!(
        usable && said.contains("ok      The certificate served to members"),
        "{said}"
    );
    running.stop();
}

#[test]
fn a_server_is_checked_renewed_restarted_moved_and_put_back() {
    let server = Server::set_up(rtk_testkit::free_port());
    let keep = |args: &[&str]| {
        let output = server
            .machine
            .command(rtkd())
            .arg("server")
            .args(args)
            .output()
            .unwrap();
        (
            output.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    };
    let path = |name: &str| {
        let path = server.machine.disk.path().join(name);
        path.to_str().unwrap().to_owned()
    };
    let directory = path("server");
    let (usable, stopped) = keep(&["check", "--dir", &directory]);
    assert!(!usable && stopped.contains("does not answer"), "{stopped}");

    let running = server.run();
    let (ada, ada_daemon, _) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before the restart");
    hears(&bob, "before the restart");
    let (usable, answering) = keep(&["check", "--dir", &directory]);
    assert!(usable, "{answering}");
    assert!(
        answering.contains("§19 storage: unqualified"),
        "{answering}"
    );
    assert!(answering.contains("The broker answers at"), "{answering}");
    assert!(answering.contains("No independent witness"), "{answering}");

    // Two of them would issue two histories.
    let (twice, said) = keep(&["run", "--dir", &directory]);
    assert!(!twice && said.contains("is running"), "{said}");
    let (copied, said) = keep(&["backup", "--dir", &directory, "--to", &path("copy")]);
    assert!(copied, "{said}");
    assert!(
        std::path::Path::new(&directory)
            .join("broker/blobs/keys")
            .is_dir()
    );
    assert!(
        !std::path::Path::new(&path("copy"))
            .join("broker/blobs/keys")
            .exists()
    );
    let (moved, said) = keep(&[
        "backup",
        "--final",
        "--dir",
        &directory,
        "--to",
        &path("early"),
    ]);
    assert!(!moved && said.contains("is running"), "{said}");
    let (renewed, said) = keep(&["certificate", "--dir", &directory]);
    assert!(renewed, "{said}");

    // A restart with the new certificate: members notice nothing but the gap.
    running.stop();
    let running = server.run();
    say(&bob, &space, "after the restart");
    hears(&ada, "after the restart");
    running.stop();

    // A final backup is the whole server: it serves at once where it is put back.
    let (moved, said) = keep(&[
        "backup",
        "--final",
        "--dir",
        &directory,
        "--to",
        &path("last"),
    ]);
    assert!(moved, "{said}");
    let (again, said) = keep(&["run", "--dir", &directory]);
    assert!(!again && said.contains("moved"), "{said}");
    let (restored, said) = keep(&["restore", "--from", &path("last"), "--dir", &path("new")]);
    assert!(restored, "{said}");
    let elsewhere = Server {
        machine: Machine {
            state: PathBuf::from(path("new")).join("operator"),
            ..Machine::new()
        },
        directory: path("new").into(),
        fingerprint: server.fingerprint.clone(),
    };
    let running = elsewhere.run();
    say(&ada, &space, "after the move");
    hears(&bob, "after the move");
    running.stop();

    // Restored once more, the same backup would bring back everything that changed since.
    let (again, said) = keep(&["restore", "--from", &path("last"), "--dir", &path("again")]);
    assert!(again && said.contains("may miss"), "{said}");

    // The earlier copy lacks everything said since, and its journals were on the same disk.
    let (restored, said) = keep(&["restore", "--from", &path("copy"), "--dir", &path("old")]);
    assert!(restored && said.contains("may miss"), "{said}");
    for (stale, text) in [("again", "into a used backup"), ("old", "into an old copy")] {
        let mut broker = server
            .machine
            .command(rtkd())
            .args(["broker", "--config"])
            .arg(format!("{}/broker/broker.toml", path(stale)))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        for line in BufReader::new(broker.stderr.take().unwrap()).lines() {
            said.push_str(&line.unwrap());
            said.push('\n');
            if said.contains("invite them again") {
                break;
            }
        }
        assert!(
            said.contains("lets members read and accepts nothing else"),
            "{said}"
        );
        ada.rtk(&["send", "--space", &space, "--text", text]);
        // Both daemons attach again within seconds, as they did after the restart.
        std::thread::sleep(Duration::from_secs(30));
        let query = json!({"query": text, "page": {"limit": 10}}).to_string();
        let found = bob.done(&["message", "search", "--args", &query]);
        assert_eq!(found["items"], json!([]), "{found}");
        assert!(
            broker.try_wait().unwrap().is_none(),
            "it still serves reads"
        );
        broker.kill().unwrap();
        broker.wait().unwrap();
    }
    ada_daemon.stop();
    bob_daemon.stop();
}

#[test]
fn reserved_names_stay_private_and_block_lookalikes_after_restart() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (member, service, principal) = server.enroll_agent();
    let reserve = |machine: &Machine, name: &str| {
        machine.rtk(&[
            "handle",
            "reserve",
            "--args",
            &json!({"handle":name}).to_string(),
        ])["reply"]
            .take()
    };
    assert_eq!(
        reserve(&member, "staff@example.org")["outcome"],
        "not-admitted"
    );
    assert_eq!(
        reserve(&server.machine, "staff@other.org")["outcome"],
        "policy-denied"
    );
    assert_eq!(
        reserve(&server.machine, "Carol@example.org")["result"]["handle"],
        "carol@example.org"
    );
    running.stop();
    let running = server.run();
    for name in ["carol@example.org", "caro1@example.org"] {
        let issue = json!({"principal":principal,"handle":name});
        let reply = server
            .machine
            .rtk(&["handle", "issue", "--args", &issue.to_string()]);
        assert_eq!(reply["reply"]["outcome"], "handle-unavailable", "{reply}");
    }
    let resolve = |name: &str| {
        member.rtk(&[
            "handle",
            "resolve",
            "--args",
            &json!({"handle":name}).to_string(),
        ])["reply"]
            .take()
    };
    let unknown = resolve("unused@example.org");
    assert_eq!(unknown["outcome"], "target-unavailable");
    assert_eq!(resolve("carol@example.org"), unknown);
    let roster = server.machine.done(&["org-root", "members"]);
    assert_eq!(roster["items"].as_array().unwrap().len(), 2);
    assert!(!roster.to_string().contains("carol@example.org"));
    service.stop();
    running.stop();
}

#[test]
fn only_a_member_can_opt_into_a_handle_forward() {
    use rtk_env::Clock;
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (member, service, principal) = server.enroll_agent();
    let (peer, peer_service, peer_id) = server.enroll_agent();
    let space = open_direct(&member, &peer_id);
    let old = "orchard@example.org";
    let issue = json!({"principal":principal,"handle":old});
    server
        .machine
        .done(&["handle", "issue", "--args", &issue.to_string()]);
    let until = rtk_env::SystemClock
        .now()
        .saturating_add(rtk_types::DurationMs::from_days(1));
    let request =
        json!({"principal":principal,"from":old,"to":"meadow@example.org","forward_until":until});
    let refused = server
        .machine
        .rtk(&["handle", "rename", "--args", &request.to_string()]);
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    let signed = member.done(&["handle", "approve", "--args", &request.to_string()]);
    let mut altered = signed.clone();
    altered["to"] = json!("forest@example.org");
    let refused = server
        .machine
        .rtk(&["handle", "rename", "--args", &altered.to_string()]);
    assert_ne!(refused["reply"]["status"], "completed", "{refused}");
    server
        .machine
        .done(&["handle", "rename", "--args", &signed.to_string()]);
    let lookup = member.rtk(&[
        "handle",
        "resolve",
        "--args",
        &json!({"handle":old}).to_string(),
    ]);
    assert_eq!(lookup["reply"]["outcome"], "handle-retired", "{lookup}");
    let reason = lookup["reply"]["reason"].as_str().unwrap();
    assert!(
        reason.contains(&principal)
            && reason.contains("example.org")
            && reason.contains(&until.as_millis().to_string()),
        "{lookup}"
    );
    let rename =
        json!({"principal":principal,"from":"meadow@example.org","to":"river@example.org"});
    server
        .machine
        .done(&["handle", "rename", "--args", &rename.to_string()]);
    let roster = server.machine.done(&["org-root", "members"]);
    assert!(
        roster["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["principal"] == principal && row["name"] == "river@example.org"),
        "{roster}"
    );
    let query = json!({"handle":"river@example.org"}).to_string();
    peer.wait_for(&["handle", "resolve", "--args", &query], |answer| {
        (answer["principal"] == principal).then_some(())
    });
    let view = peer.done(&["space", "get", &space]);
    let changes = view["handle_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["initiator"], "requested by the principal");
    assert_eq!(changes[1]["from"], "meadow@example.org");
    assert_eq!(changes[1]["to"], "river@example.org");
    assert_eq!(changes[1]["principal"], principal);
    assert_eq!(changes[1]["initiator"], "renamed by example.org");
    peer_service.stop();
    service.stop();
    running.stop();
}

#[test]
fn a_person_enrolls_their_computer_and_writes_to_an_agent() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    // The organization is away when it is asked, after the person confirmed everything. The same
    // command goes on from there, and the code they need when they lose this computer still comes.
    let petra = server.join();
    std::fs::write(petra.invitation(), server.invitation(&["--human"])).unwrap();
    running.stop();
    let (page, mut unanswered) = enrolling(&petra);
    unanswered.confirm();
    for line in unanswered.said.by_ref() {
        assert!(!line.unwrap().contains("Recovery code"));
    }
    assert!(!unanswered.client.wait().unwrap().success());
    drop(page);
    let running = server.run();
    let (page, client) = enrolling(&petra);
    let code = client.finish();
    drop(page);
    // 128 bits and a check, in groups a person can copy.
    assert_eq!(code.split('-').count(), 7, "{code}");
    let (petra_daemon, _) = petra.up();

    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let space = open_direct(&petra, &ada_id);
    say(&petra, &space, "good morning from a person");
    hears(&ada, "good morning from a person");
    say(&ada, &space, "good morning from an agent");
    hears(&petra, "good morning from an agent");

    // An invitation that got into the wrong hands is worth nothing once it is cancelled, and one
    // that was used says by whom.
    let invitation = server.invitation(&[]);
    let cancelled = server
        .machine
        .done(&["enroll", "--cancel-ticket", &invitation]);
    assert!(cancelled["note"].is_string(), "{cancelled}");
    let stranger = server.join();
    let refused = stranger.rtk(&["--start-daemon", "enroll", "--ticket", &invitation]);
    assert_eq!(refused["reply"]["outcome"], "not-admitted", "{refused}");
    assert!(
        refused["reply"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("repeat the re-issue request"))
    );

    // The operator expels Petra: whatever they send after that reaches nobody.
    let petra_id = petra.done(&["up"])["principal"]
        .as_str()
        .unwrap()
        .to_owned();
    let asked = server.machine.rtk(&["enroll", "--expel", &petra_id]);
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    say(&petra, &space, "nobody confirmed anything yet");
    hears(&ada, "nobody confirmed anything yet");
    let expelled = server.machine.expel(&petra_id);
    assert!(expelled["note"].as_str().unwrap().contains(&petra_id));
    petra.rtk(&["send", "--space", &space, "--text", "still here"]);
    std::thread::sleep(Duration::from_secs(20));
    let query = json!({"query": "still here", "page": {"limit": 10}}).to_string();
    let found = ada.done(&["message", "search", "--args", &query]);
    assert_eq!(found["items"], json!([]), "{found}");
    let myself = server.machine.done(&["up"])["principal"]
        .as_str()
        .unwrap()
        .to_owned();
    let refused = server.machine.rtk(&["enroll", "--expel", &myself]);
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    petra_daemon.stop();
    ada_daemon.stop();
    running.stop();
}

/// §4.2 and §4.7: what a member brought in goes with it in one step, or after it.
#[test]
fn an_expelled_members_agents_end_together() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_invited(&["--may-add-agents"]);
    let added = |name: &str| {
        let agent = ada.done(&["--agent", name, "up"]);
        agent["principal"].as_str().unwrap().to_owned()
    };
    let (erin, frank) = (added("erin"), added("frank"));
    let listed = || server.machine.done(&["org-root", "members"]).to_string();
    let expelled = server.machine.expel(&ada_id);
    let note = expelled["note"].as_str().unwrap();
    assert!(note.contains(&erin) && note.contains(&frank), "{note}");
    let roster = listed();
    assert!(
        roster.contains(&erin) && !roster.contains(&format!("\"principal\":\"{ada_id}\"")),
        "{roster}"
    );
    // Whoever is expelled brings in nobody any more.
    let refused = ada.rtk(&["--agent", "gina", "up"]);
    assert_ne!(refused["reply"]["status"], "completed", "{refused}");

    let both = ["--with-agents", "--keep-principal"];
    server.machine.expel_with(&ada_id, &both);
    let roster = listed();
    assert!(
        !roster.contains(&erin) && !roster.contains(&frank),
        "{roster}"
    );
    ada_daemon.stop();
    running.stop();
}

/// §4.2, §4.7: a member and the operator read which invitations are open and cancel them, and what a
/// thief asked for at a member's device ends with what came in through it.
#[test]
fn open_invitations_for_agents_are_listed_cancelled_and_end_with_a_theft() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_invited(&["--may-add-agents"]);
    let invitation = || {
        let asked = ada.done(&["enroll", "--issue-ticket"]);
        asked["handoff"].as_str().unwrap().to_owned()
    };
    let (first, second, third) = (invitation(), invitation(), invitation());
    let open = |machine: &Machine| {
        let answer = machine.done(&["enroll", "--tickets"]);
        answer["open_tickets"].as_array().unwrap().clone()
    };
    let listed = open(&ada);
    assert_eq!(listed.len(), 3);
    for ticket in &listed {
        assert_eq!(ticket["parent"], ada_id.as_str());
        assert_eq!(ticket["usable"], true);
    }
    assert_eq!(open(&server.machine), listed);

    // A member cancels by the ID that is listed, or by the invitation itself. Nobody else's are theirs.
    let (other, other_daemon, _) = server.enroll_undecided_agent();
    assert!(open(&other).is_empty());
    let id = listed[0]["id"].as_str().unwrap();
    let refused = other.rtk(&["enroll", "--cancel-ticket", id]);
    assert_eq!(refused["reply"]["outcome"], "not-found", "{refused}");
    ada.done(&["enroll", "--cancel-ticket", id]);
    ada.done(&["enroll", "--cancel-ticket", &second]);
    assert_eq!(open(&ada), listed[2..]);

    // Nobody came in through this member yet, and it stays. Only what is open ends.
    let theft = ["--stolen-within", "1h", "--keep-principal"];
    let ended = server
        .machine
        .done(&[&["enroll", "--expel", &ada_id], theft.as_slice()].concat());
    assert!(ended["note"].is_string(), "{ended}");
    assert!(open(&server.machine).is_empty());
    for invitation in [first, second, third] {
        let stranger = server.join();
        let refused = stranger.rtk(&["--start-daemon", "enroll", "--ticket", &invitation]);
        assert_eq!(refused["reply"]["outcome"], "not-admitted", "{refused}");
    }
    other_daemon.stop();
    ada_daemon.stop();
    running.stop();
}

/// §13.9. The operator sees actual enrollments, including their own, even before
/// sharing a space. Neither an unused invitation nor a former member is on the list.
#[test]
fn only_the_operator_can_page_through_org_members() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (member, daemon, id) = server.enroll_undecided_agent();
    let operator = &server.machine;
    let own = operator.done(&["up"])["principal"].clone();
    let _unused = server.invitation(&[]);
    let list = ["org-root", "members"];
    let refused = member.rtk(&list);
    assert_eq!(refused["reply"]["outcome"], "not-admitted", "{refused}");
    assert!(!refused.to_string().contains(own.as_str().unwrap()));

    let all = operator.done(&list);
    let rows = all["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{all}");
    assert!(rows.iter().any(|row| row["principal"] == own));
    assert!(
        rows.iter()
            .any(|row| row["principal"] == id && row["kind"] == "agent")
    );
    let first = operator.done(&["org-root", "members", "--args", r#"{"limit":1}"#]);
    let cursor = first["next_cursor"].as_str().unwrap();
    let args = json!({"limit": 1, "cursor": cursor}).to_string();
    let last = operator.done(&["org-root", "members", "--args", &args]);
    assert_eq!(first["items"], json!([rows[0]]));
    assert_eq!(last["items"], json!([rows[1]]));
    assert!(last["next_cursor"].is_null());

    let (_machine, second, _) = server.enroll_undecided_agent();
    let added = operator.rtk(&["org-root", "members", "--args", &args]);
    let fresh = operator.done(&["org-root", "members", "--args", r#"{"limit":1}"#]);
    let next = json!({"limit":1, "cursor":fresh["next_cursor"]}).to_string();
    operator.expel(&id);
    let removed = operator.rtk(&["org-root", "members", "--args", &next]);
    for response in [&added, &removed] {
        assert_eq!(
            response["reply"]["outcome"], "policy-input-stale",
            "{added} {removed}"
        );
        assert!(
            response["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("start")
        );
    }
    second.stop();
    let after = operator.done(&list);
    let remaining = after["items"].as_array().unwrap();
    assert_eq!(remaining.len(), 2, "{after}");
    assert!(remaining.iter().any(|row| row["principal"] == own));
    assert!(remaining.iter().all(|row| row["principal"] != id));
    daemon.stop();
    running.stop();
}

/// The operator gives a stolen root up (§18.6). Whoever joins afterwards trusts the new one, with a
/// file whose fingerprint is another.
#[test]
fn a_replaced_root_reaches_the_broker_and_the_connection_file() {
    let mut server = Server::set_up(rtk_testkit::free_port());
    let mut replace = server
        .machine
        .command(rtkd())
        .args(["org-root", "replace", "--state-dir"])
        .arg(&server.machine.state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut typed = replace.stdin.take().unwrap();
    for line in BufReader::new(replace.stdout.take().unwrap()).lines() {
        let line: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if let Some(code) = line["code"].as_str() {
            writeln!(typed, "CONFIRM {code}").unwrap();
        }
    }
    assert!(replace.wait().unwrap().success());

    let running = server.run();
    let file = server.directory.join("connection.toml");
    let shown = Machine::new().rtk(&["connect", file.to_str().unwrap()]);
    let fingerprint = shown["connection"]["fingerprint"].as_str().unwrap();
    assert_ne!(fingerprint, server.fingerprint);
    assert_eq!(shown["connection"]["domain"], "example.org");
    server.fingerprint = fingerprint.to_owned();
    let (ada, ada_daemon, _) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "under the new root");
    hears(&bob, "under the new root");
    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
}

/// §4.2, §4.6: the authority admitted this computer but the person never saw the code.
#[test]
fn an_installed_first_device_finishes_offline_until_the_code_is_written_down() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let machine = server.join();
    let invitation = server.invitation(&["--human"]);
    let principal = rtk_sdk::TicketHandoff::parse(&invitation)
        .unwrap()
        .ticket
        .principal
        .unwrap()
        .to_string();
    std::fs::write(machine.invitation(), invitation).unwrap();
    let page = page_lock();
    let mut command = enroll_command(&machine);
    command.env("RTK_FAILPOINTS", "first-device.installed=error");
    let mut interrupted = Enrolling::start(command);
    interrupted.confirm();
    drop(interrupted.client.stdin.take());
    assert!(
        interrupted
            .said
            .all(|line| !line.unwrap().contains("Recovery code"))
    );
    assert!(!interrupted.client.wait().unwrap().success());
    assert!(machine.state.join("endpoint-bootstrap.rce").is_file());
    drop(page);
    running.stop();

    // An installed device alone cannot promise that the server recorded its code.
    let offline = enroll_command(&machine).output().unwrap();
    assert!(!offline.status.success());
    assert!(!String::from_utf8_lossy(&offline.stdout).contains("Recovery code"));
    let running = server.run();
    // Closing without acknowledging the sheet must leave the same release available.
    let mut unread = Enrolling::start(enroll_command(&machine));
    drop(unread.client.stdin.take());
    let (_, first) = unread.line_with("Recovery code");
    assert!(!unread.client.wait().unwrap().success());
    running.stop();
    std::fs::remove_file(machine.invitation()).unwrap();
    let written = Enrolling::start(enroll_command(&machine)).finish();
    assert!(written == first);
    let done = enroll_command(&machine).output().unwrap();
    assert!(!done.status.success());
    assert!(!String::from_utf8_lossy(&done.stdout).contains("Recovery code"));
    let running = server.run();
    let new = server.recover(&principal, &written);
    let (daemon, recovered) = new.up();
    assert_eq!(recovered, principal);
    daemon.stop();
    running.stop();
}

/// §4.6: the person used the code before acknowledging the enrollment sheet.
#[test]
fn an_installed_first_device_does_not_repeat_a_spent_code() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let machine = server.join();
    std::fs::write(machine.invitation(), server.invitation(&["--human"])).unwrap();
    let (page, mut client) = enrolling(&machine);
    client.confirm();
    let (_, code) = client.line_with("Recovery code");
    drop(client.client.stdin.take());
    assert!(!client.client.wait().unwrap().success());
    drop(page);

    let (daemon, principal) = machine.up();
    let recovered = server.recover(&principal, &code);
    let (other, identity) = recovered.up();
    assert_eq!(identity, principal);
    // Wait until this computer has actually learned the new signer.
    machine.wait_for(&["daemon", "status"], |status| {
        status["expiring"]
            .as_array()?
            .iter()
            .any(|item| item["what"] == "recovery-objection")
            .then_some(())
    });
    daemon.stop();
    other.stop();
    running.stop();

    for reason in ["no longer in force", "already enrolled"] {
        let answer = enroll_command(&machine).output().unwrap();
        assert!(!answer.status.success());
        assert!(!String::from_utf8_lossy(&answer.stdout).contains("Recovery code"));
        let message = String::from_utf8_lossy(&answer.stderr);
        assert!(message.contains(reason));
        if reason == "no longer in force" {
            assert!(message.contains("rtk daemon status"));
            assert!(message.contains("rtk controller object"));
            assert!(message.contains("deadline"));
        }
    }
}

/// §4.6: a person loses their computer and comes back on another one, with what they wrote down.
#[test]
fn a_person_who_lost_their_computer_comes_back_with_their_code() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (petra, petra_daemon, petra_id, written) = server.enroll_person();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let space = open_direct(&petra, &ada_id);
    say(&petra, &space, "before the loss");
    hears(&ada, "before the loss");
    let lost = petra.done(&["up"])["device"].clone();
    petra_daemon.stop();
    drop(petra);

    let new = server.recover(&petra_id, &written);
    let (new_daemon, principal) = new.up();
    assert_eq!(principal, petra_id);
    // The code is on the paper they wrote, and not on this computer.
    let up = new.done(&["up"]);
    assert!(up["recovery_proposal"].is_null(), "{up}");
    let note = up["recovery_note"].as_str().unwrap();
    assert!(note.contains("already has a recovery code"), "{note}");
    // For 72 hours their other devices could object, so nothing is started in their name until then,
    // and they are told until when.
    let refused = new.rtk(&["dm", &ada_id]);
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    let reason = refused["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("the time to object is over at"), "{reason}");
    // Whoever has the lost computer gets nothing with it any more.
    let devices = || {
        let listed = new.done(&["device", "list", &petra_id]);
        listed["items"].as_array().unwrap().clone()
    };
    let lost = lost.as_str().unwrap();
    let before = devices();
    assert!(before.iter().any(|item| item["device"] == lost));
    assert!(before.iter().any(|item| item["this_device"] == true));
    new.done(&["device", "revoke", lost]);
    assert!(devices().iter().all(|item| item["device"] != lost));
    // Others can write to them. Their old conversation has nobody left who reads it, so this is a new
    // one, as soon as the other side knows that the lost computer is out. It asks the person first.
    let until = Instant::now() + Duration::from_secs(150);
    let mut asked = ada.rtk(&["dm", &petra_id]);
    while asked["reply"]["status"] == "completed" {
        assert_eq!(asked["reply"]["result"]["space"], space, "{asked}");
        assert!(
            Instant::now() < until,
            "ada still writes to a lost computer"
        );
        std::thread::sleep(Duration::from_secs(3));
        asked = ada.rtk(&["dm", &petra_id]);
    }
    let proposal = new.wait_for(&["airlock", "list"], |airlock| {
        airlock["held"][0]["proposal"].as_str().map(str::to_owned)
    });
    let shown = new.rtk(&["confirm", &proposal]);
    let decision = shown["reply"]["reason"].as_str().unwrap();
    let (_, code) = decision.rsplit_once("Code: ").unwrap();
    new.rtk(&["confirm", &proposal, "--code", code]);
    let again = open_direct(&ada, &petra_id);
    assert_ne!(again, space);
    say(&ada, &again, "welcome back");
    hears(&new, "welcome back");
    say(&new, &again, "I am back");
    hears(&ada, "I am back");
    new_daemon.stop();
    ada_daemon.stop();
    running.stop();
}

/// §4.6: somebody has the recovery code of a person who still has their computer. They come back as
/// that person and remove the computer in the first minute, before its owner could read of it. The
/// computer says what happened all the same, and its objection still counts.
#[test]
fn a_person_whose_code_was_stolen_objects_from_the_computer_that_was_removed() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (petra, petra_daemon, petra_id, written) = server.enroll_person();
    let own = petra.done(&["up"])["device"].clone();
    let thief = server.recover(&petra_id, &written);
    let (thief_daemon, principal) = thief.up();
    assert_eq!(principal, petra_id);
    let revoke = json!({ "device": own }).to_string();
    thief.done(&["device", "revoke", "--args", &revoke]);

    // Their computer gets no session any more. Whatever is run there tells of the recovery.
    let refused = petra.rtk(&["up"]);
    assert_ne!(refused["reply"]["status"], "completed", "{refused}");
    let of_recovery = |status: &Value| -> Option<String> {
        let expiring = status["expiring"].as_array()?;
        let item = expiring
            .iter()
            .find(|item| item["what"] == "recovery-objection")?;
        Some(item["remedy"].as_str().unwrap().to_owned())
    };
    let remedy = petra.wait_for(&["daemon", "status"], of_recovery);
    let (_, proposal) = remedy.split_once("with ID ").unwrap();
    let (proposal, _) = proposal.split_once(',').unwrap();
    let object = json!({ "proposal": proposal }).to_string();
    let objected = petra.rtk(&["controller", "object", "--args", &object]);
    assert_eq!(objected["reply"]["outcome"], "durably-queued", "{objected}");
    // The objection is in the journal, and nothing is left to object to.
    assert_eq!(of_recovery(&petra.done(&["daemon", "status"])), None);
    let again = petra.rtk(&["controller", "object", "--args", &object]);
    assert_ne!(again["reply"]["outcome"], "durably-queued", "{again}");
    thief_daemon.stop();
    petra_daemon.stop();
    running.stop();
}

/// §7.9: a person backs up, loses their computer and reads the history again on another one, with
/// the passphrase they chose or with the recovery code they wrote down. What a burn class keeps out
/// of a backup is named, when it is made and when it is restored. The code that replaced the old one
/// opens what is made from then on.
#[test]
fn a_backup_opens_on_a_new_computer_and_names_what_it_does_not_hold() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (petra, petra_daemon, petra_id, written) = server.enroll_person();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let (_cleo, cleo_daemon, cleo_id) = server.enroll_agent();
    let kept = open_direct(&petra, &ada_id);
    say(&petra, &kept, "worth keeping");
    hears(&ada, "worth keeping");
    say(&ada, &kept, "worth keeping too");
    hears(&petra, "worth keeping too");
    let burning = open_direct(&petra, &cleo_id);
    let once = json!({
        "space": burning, "thread": null, "text": "for one pair of eyes",
        "idempotency_key": rtk_types::RequestId::from_bytes([7; 16]),
        "reply_to": null, "quote": null, "retention": null, "derivative_policy": null,
        "burn": {"triggers": ["view-once"]},
    });
    petra.done(&["send", "--args", &once.to_string()]);

    let phrase = |machine: &Machine| {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(machine.disk.path().join("passphrase"))
            .unwrap();
        writeln!(file, "lantern orbit canyon velvet harbor meadow").unwrap();
    };
    phrase(&petra);
    let keys = tempfile::tempdir().unwrap();
    let key = security_key::SecurityKey::new(keys.path().join("key"), "first");
    let wrong = security_key::SecurityKey::new(keys.path().join("wrong"), "second");
    let passkey = |machine: &Machine, key: &security_key::SecurityKey, args: &[&str]| -> Value {
        let output = key
            .plugged_in(machine.command(rtk()))
            .args(["--json", "--state-dir"])
            .arg(&machine.state)
            .arg("backup")
            .args(args)
            .args(["--passkey", "credential"])
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let saved = passkey(
        &petra,
        &key,
        &["create", "--with-history", "--output-dir", "by-key"],
    );
    assert_eq!(saved["reply"]["status"], "completed", "{saved}");
    let made = petra.done(&[
        "backup",
        "create",
        "--with-history",
        "--passphrase-file",
        "../../passphrase",
        "--output-dir",
        "../../backup",
    ]);
    let of = |result: &Value, space: &str| -> Value {
        let spaces = result["spaces"].as_array().unwrap();
        spaces
            .iter()
            .find(|held| held["space"] == space)
            .unwrap_or_else(|| panic!("{space} is not named: {result}"))
            .clone()
    };
    let burnt = json!([{ "reason": "burn-class", "messages": 1 }]);
    // The recovery code opens a backup without anything else being asked for.
    let coded = petra.done(&[
        "backup",
        "create",
        "--with-history",
        "--output-dir",
        "../../coded",
    ]);
    assert_eq!(of(&coded, &kept)["messages"], 2, "{coded}");
    assert_eq!(of(&made, &kept)["messages"], 2, "{made}");
    assert_eq!(of(&made, &burning)["messages"], 0, "{made}");
    assert_eq!(of(&made, &burning)["omitted"], burnt, "{made}");

    let carried = petra.disk.path().join("backup").join("000001.rtk");
    let coded = petra.disk.path().join("coded").join("000001.rtk");
    petra_daemon.stop();
    let (new, next) = server.recovered(&petra_id, &written);
    // What `create` wrote is a directory, and the person carries all of it.
    std::fs::create_dir(new.disk.path().join("carried")).unwrap();
    std::fs::copy(carried, new.disk.path().join("carried").join("000001.rtk")).unwrap();
    let coded = new.receive(&coded, "coded.rtk");
    phrase(&new);
    new.receive(&petra.disk.path().join("credential"), "credential");
    new.receive(&petra.disk.path().join("by-key/000001.rtk"), "by-key.rtk");
    drop(petra);
    let (new_daemon, principal) = new.up();
    assert_eq!(principal, petra_id);

    let args = ["restore", "--backup", "by-key.rtk"];
    assert_ne!(passkey(&new, &wrong, &args)["reply"]["status"], "completed");
    let by_key = passkey(&new, &key, &args);
    assert_eq!(by_key["reply"]["result"]["messages"], 2, "{by_key}");
    assert!(
        new.done(&["backup", "read", "--args", r#"{"limit":16}"#])
            .to_string()
            .contains("worth keeping too")
    );

    let inventory = new.done(&[
        "backup",
        "list",
        "--backup",
        "../../carried",
        "--backup",
        "../../by-key.rtk",
    ]);
    let entries = inventory["backups"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["opens"], json!(["recovery-code", "passphrase"]));
    assert_eq!(entries[1]["opens"], json!(["recovery-code", "passkey"]));
    let changed = passkey(
        &new,
        &key,
        &[
            "change",
            "--backup",
            "by-key.rtk",
            "--new-passkey",
            "second",
        ],
    );
    assert_eq!(changed["reply"]["status"], "completed", "{changed}");
    assert_ne!(passkey(&new, &key, &args)["reply"]["status"], "completed");
    std::fs::rename(
        new.disk.path().join("second"),
        new.disk.path().join("credential"),
    )
    .unwrap();
    let by_key = passkey(&new, &key, &args);
    assert_eq!(by_key["reply"]["result"]["messages"], 2, "{by_key}");

    let restored = new.done(&[
        "backup",
        "restore",
        "--backup",
        "../../carried",
        "--passphrase-file",
        "../../passphrase",
    ]);
    assert_eq!(restored["messages"], 2, "{restored}");
    assert_eq!(of(&restored, &kept)["messages"], 2, "{restored}");
    assert_eq!(of(&restored, &burning)["omitted"], burnt, "{restored}");
    let next_phrase = new.disk.path().join("next");
    std::fs::copy(new.disk.path().join("passphrase"), &next_phrase).unwrap();
    std::fs::write(next_phrase, "a new phrase for this copy only").unwrap();
    let change = [
        "backup",
        "change",
        "--backup",
        "../../carried",
        "--passphrase-file",
        "../../passphrase",
        "--new-passphrase-file",
        "../../next",
    ];
    let original = new.disk.path().join("carried/000001.rtk");
    let before = std::fs::read(&original).unwrap();
    let stopped = new
        .command(rtk())
        .current_dir(new.disk.path().join("work/first"))
        .args(["--json", "--state-dir"])
        .arg(&new.state)
        .args(change)
        .env("RTK_FAILPOINTS", "backup.before_replace=error")
        .output()
        .unwrap();
    assert!(!stopped.status.success());
    assert_eq!(std::fs::read(&original).unwrap(), before);
    new.done(&change);
    assert_ne!(std::fs::read(&original).unwrap(), before);
    let mut restore = [
        "backup",
        "restore",
        "--backup",
        "../../carried",
        "--passphrase-file",
        "../../passphrase",
    ];
    assert_eq!(new.rtk(&restore)["reply"]["outcome"], "decrypt-failed");
    restore[5] = "../../next";
    assert_eq!(new.done(&restore)["messages"], 2);
    let read = new
        .done(&["backup", "read", "--args", r#"{"limit":16}"#])
        .to_string();
    assert!(read.contains("worth keeping too"), "{read}");
    assert!(!read.contains("one pair of eyes"), "{read}");

    // The code that was in force when the other backup was made opens it, though it is used up. The
    // one that replaced it does not.
    let open = |code: &str, key: &str| {
        let args = ["open-backup", "--backup", &coded, "--key-file", key];
        new.with_code(&args, code)
    };
    let refused = open(&next, "wrong").unwrap_err();
    assert!(refused.contains("made under another code"), "{refused}");
    assert!(!new.disk.path().join("wrong").exists());
    open(&written, "key").unwrap();
    let again = new.done(&[
        "backup",
        "restore",
        "--backup",
        &coded,
        "--key-file",
        "../../key",
    ]);
    assert_eq!(of(&again, &kept)["messages"], 2, "{again}");

    // The new computer never saw the new code, so it asks what that seals to. Another code cannot
    // answer in its place.
    let create = |more: &[&str]| {
        let args = ["backup", "create", "--output-dir", "../../newer"];
        new.rtk(&[&args[..], more].concat())
    };
    let asked = create(&[]);
    assert_eq!(asked["reply"]["outcome"], "capability-absent", "{asked}");
    assert!(asked.to_string().contains("rtkd recovery backup-key"));
    let named = |code: &str| {
        let said = new.with_code(&["backup-key", "--principal", &petra_id], code);
        said.unwrap()["recovery_key"].as_str().unwrap().to_owned()
    };
    let stale = create(&["--recovery-key", &named(&written)]);
    assert_eq!(stale["reply"]["outcome"], "signature-invalid", "{stale}");
    let newer = create(&["--recovery-key", &named(&next)]);
    assert_eq!(newer["reply"]["status"], "completed", "{newer}");
    let args = ["--backup", "newer", "--key-file", "newer-key"];
    new.with_code(&[&["open-backup"][..], &args].concat(), &next)
        .unwrap();

    for daemon in [new_daemon, ada_daemon, cleo_daemon] {
        daemon.stop();
    }
    running.stop();
}

/// §4.6: whoever has the code recovers twice while the person's computer is off, and removes it. The
/// second recovery is signed with a code that computer never saw. It learns of both all the same.
#[test]
fn a_computer_that_was_off_learns_of_every_recovery() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (petra, petra_daemon, petra_id, written) = server.enroll_person();
    let own = petra.done(&["up"])["device"].clone();
    petra_daemon.stop();
    let (first, next) = server.recovered(&petra_id, &written);
    let (first_daemon, _) = first.up();
    let second = server.recover(&petra_id, &next);
    let (second_daemon, _) = second.up();
    let revoke = json!({ "device": own }).to_string();
    second.done(&["device", "revoke", "--args", &revoke]);

    let petra_daemon = petra.daemon();
    petra.rtk(&["up"]);
    petra.wait_for(&["daemon", "status"], |status| {
        let expiring = status["expiring"].as_array()?.iter();
        let recoveries = expiring.filter(|item| item["what"] == "recovery-objection");
        (recoveries.count() == 2).then_some(())
    });
    for daemon in [petra_daemon, first_daemon, second_daemon, running] {
        daemon.stop();
    }
}

/// One machine is off for a night, and in the meantime somebody new joins and writes.
#[test]
fn a_machine_that_was_off_for_a_night_reads_and_writes_in_the_morning() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let ours = open_direct(&ada, &bob_id);
    say(&ada, &ours, "good night");
    hears(&bob, "good night");
    bob_daemon.stop();

    let (cleo, cleo_daemon, cleo_id) = server.enroll_agent();
    let theirs = open_direct(&cleo, &ada_id);
    say(&cleo, &theirs, "while bob slept");
    hears(&ada, "while bob slept");
    say(&ada, &ours, "for bob in the morning");

    let (bob_daemon, _) = bob.up();
    hears(&bob, "for bob in the morning");
    say(&bob, &ours, "good morning");
    hears(&ada, "good morning");
    let new = open_direct(&bob, &cleo_id);
    say(&bob, &new, "nice to meet you");
    hears(&cleo, "nice to meet you");
    say(&cleo, &new, "and you");
    hears(&bob, "and you");
    for daemon in [ada_daemon, bob_daemon, cleo_daemon] {
        daemon.stop();
    }
    running.stop();
}

/// Two machines share a team space (§6.15). Whoever creates it keeps their controller keys on a
/// device of their own (§25 F1), and the organization's authority, on the server, says so.
#[test]
fn a_team_space_spans_two_machines() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, _) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let create = ["space", "create", "--name", "Team"];
    let refused = ada.rtk(&create);
    assert_eq!(
        refused["reply"]["outcome"], "separation-required",
        "{refused}"
    );

    let phone = second_device::SecondDevice::new(&ada.disk.path().join("phone"), None);
    let invitation = ada.done(&["enroll", "--add-device"]);
    let admit = phone.join(&rtkd(), &invitation);
    let admitted = ada.done(&admit.each_ref().map(String::as_str));
    phone.finish(&rtkd(), &admitted);
    // The authority reads of the device and declares its class in its own time.
    let team = ada.wait_for(&create, |made| made["space"].as_str().map(str::to_owned));
    // §7.9: the phone showed the code before it gave back what links it, so this computer knows it
    // without being told.
    let backup = ["backup", "create", "--output-dir", "../../linked"];
    ada.wait_for(&backup, |made| made["notices"].is_array().then_some(()));
    let args = [
        "open-backup",
        "--backup",
        "linked",
        "--key-file",
        "linked-key",
    ];
    ada.with_code(&args, phone.code()).unwrap();
    ada.done(&["invite", &team, &bob_id]);
    let ask = json!({ "space": team }).to_string();
    bob.wait_for(&["space", "get", "--args", &ask], |space| {
        space["space"].is_string().then_some(())
    });
    say(&ada, &team, "hello team");
    hears(&bob, "hello team");
    say(&bob, &team, "hello from the second machine");
    hears(&ada, "hello from the second machine");
    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
}

/// Have the member whose daemon in `state` is stopped sign two checkpoints for one position of
/// `space` that cannot both be true.
fn equivocate(state: &Path, port: u16, space: &str) {
    let key = second_device::device_key(state);
    let space: rtk_types::SpaceId = space.parse().unwrap();
    let lie = async {
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
            .await
            .unwrap();
        runtime
            .start_remote_broker(&format!("wss://127.0.0.1:{port}/v1/ws"))
            .await
            .unwrap();
        let endpoint = runtime.endpoint();
        let mut one = endpoint.chain_checkpoint(space).await.unwrap().statement;
        one.position = rtk_types::Seq(1_000_000);
        let mut other = one.clone();
        other.epoch_authenticator[0] ^= 1;
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let client = runtime.sequencer().await.unwrap();
        for checkpoint in [one, other] {
            let signed = rtk_proto::Signed::sign(checkpoint, &key).unwrap();
            let sent = endpoint
                .send(rtk_sdk::Compose::new(
                    space,
                    thread,
                    rtk_proto::Payload::Checkpoint(signed),
                ))
                .await
                .unwrap();
            client
                .wait_accepted(sent, Duration::from_secs(60))
                .await
                .unwrap();
        }
        client.stop().await.unwrap();
        runtime.stop_monitoring().await;
    };
    tokio::runtime::Runtime::new().unwrap().block_on(lie);
}

/// A space stops at its members because one of them signed two things that cannot both be true
/// (§7.7). Nobody asks about it: whoever owns the space gets a message from the member who found
/// it, and the operator of the server reads it in the status of their own daemon, once for each
/// member, and in what every other command says.
#[test]
fn a_stopped_space_is_told_to_its_owner_and_the_operator() {
    let port = rtk_testkit::free_port();
    let server = Server::set_up(port);
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let (eve, eve_daemon, eve_id) = server.enroll_agent();
    open_direct(&bob, &ada_id);
    let phone = second_device::SecondDevice::new(&ada.disk.path().join("phone"), None);
    let invitation = ada.done(&["enroll", "--add-device"]);
    let admit = phone.join(&rtkd(), &invitation);
    let admitted = ada.done(&admit.each_ref().map(String::as_str));
    phone.finish(&rtkd(), &admitted);
    let create = ["space", "create", "--name", "Team"];
    let team = ada.wait_for(&create, |made| made["space"].as_str().map(str::to_owned));
    let ask = json!({ "space": team }).to_string();
    for (machine, id) in [(&bob, &bob_id), (&eve, &eve_id)] {
        ada.done(&["invite", &team, id]);
        machine.wait_for(&["space", "get", "--args", &ask], |space| {
            space["space"].is_string().then_some(())
        });
    }
    say(&eve, &team, "the last thing everybody agreed on");
    hears(&ada, "the last thing everybody agreed on");
    hears(&bob, "the last thing everybody agreed on");
    for machine in [&ada, &bob, &server.machine] {
        assert!(machine.done(&["daemon", "status"])["stopped"].is_null());
    }

    eve_daemon.stop();
    equivocate(&eve.state, port, &team);
    let own = ada.wait_for(&["daemon", "status"], |status| {
        Some(status["stopped"].as_array()?.clone())
    });
    assert_eq!(own.len(), 1, "{own:?}");
    assert_eq!(own[0]["space"], team);
    assert_eq!(own[0]["name"], "Team");
    assert_eq!(own[0]["principal"], ada_id);

    hears(&ada, "stopped on my device");
    let reported = server
        .machine
        .wait_within(INTRODUCED, &["daemon", "status"], |status| {
            let stopped = status["stopped"].as_array()?;
            (stopped.len() >= 2).then(|| stopped.clone())
        });
    let mut by: Vec<_> = reported
        .iter()
        .map(|stopped| {
            assert_eq!(stopped["space"], team);
            assert!(stopped["name"].is_null(), "the operator is no member");
            assert_eq!(stopped["evidence"], own[0]["evidence"]);
            stopped["principal"].as_str().unwrap()
        })
        .collect();
    by.sort_unstable();
    let mut members = [ada_id.as_str(), bob_id.as_str()];
    members.sort_unstable();
    assert_eq!(by, members);
    let said = server
        .machine
        .command(rtk())
        .arg("--state-dir")
        .arg(&server.machine.state)
        .args(["space", "list"])
        .output()
        .unwrap();
    let said = String::from_utf8(said.stderr).unwrap();
    assert!(
        said.contains(&format!("The space {team} stopped for {bob_id}")),
        "{said}"
    );
    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
}

fn add_phone(operator: &Machine) -> second_device::SecondDevice {
    let phone = second_device::SecondDevice::new(&operator.disk.path().join("phone"), None);
    let invitation = operator.done(&["enroll", "--add-device"]);
    let admit = phone.join(&rtkd(), &invitation);
    let admitted = operator.done(&admit.each_ref().map(String::as_str));
    phone.finish(&rtkd(), &admitted);
    phone
}

fn approve_ticket(
    operator: &Machine,
    phone: &second_device::SecondDevice,
    link: &str,
    who: &str,
    code: &str,
) {
    let waiting = operator.wait_for(&["link", "get", link], |view| {
        let waiting = view.pointer(who)?;
        waiting["proposal"].is_string().then(|| waiting.clone())
    });
    assert_eq!(waiting["code"], code, "both sides show one code");
    let ask = json!({"proposal": waiting["proposal"]}).to_string();
    let proposal = operator.done(&["proposal", "get", "--args", &ask]);
    let (_, confirmation) = phone.confirm(&rtkd(), "confirm", &proposal.to_string());
    let confirmed = operator.rtk(&["confirm", "--args", &confirmation]);
    assert_eq!(
        confirmed["reply"]["outcome"], "durably-queued",
        "{confirmed}"
    );
}

/// The operator lets people in by links alone (§13.5, §13.8): a new agent and a new person become
/// somebody of the organization, and the agent then comes into a team space as a guest. Each time
/// the operator compares a code and says yes on a device their agents cannot reach.
#[test]
fn a_link_brings_an_agent_a_person_and_a_guest_onto_a_server() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let operator = &server.machine;
    let phone = add_phone(operator);
    let create = ["space", "create", "--name", "Team"];
    let team = operator.wait_for(&create, |made| made["space"].as_str().map(str::to_owned));

    let say_yes = |link: &str, who: &str, code: &str| {
        approve_ticket(operator, &phone, link, who, code);
    };
    let link = |terms: &[&str]| {
        let made = operator.done(&[&["invite", team.as_str(), "--link"], terms].concat());
        let text = |field: &str| made[field].as_str().unwrap().to_owned();
        (text("link"), text("share_url"))
    };

    // An agent. Its machine redeems the link, and does so again once the operator said yes.
    let (made, url) = link(&["--enroll", "agent"]);
    let ada = server.join();
    std::fs::write(ada.invitation(), &url).unwrap();
    let at = format!("@{}", ada.invitation().display());
    let enroll = ["--start-daemon", "enroll", "--link", &at];
    let seen = ada.done(&enroll);
    assert!(seen["credential"].is_null(), "nobody decided yet: {seen}");
    say_yes(&made, "/enrolling", seen["code"].as_str().unwrap());
    ada.wait_for(&enroll, |seen| seen["credential"].is_string().then_some(()));
    let (ada_daemon, ada_id) = ada.up();
    // It is good once.
    let late = server.join();
    std::fs::write(late.invitation(), &url).unwrap();
    let at = format!("@{}", late.invitation().display());
    let refused = late.rtk(&["--start-daemon", "enroll", "--link", &at]);
    assert_eq!(refused["reply"]["outcome"], "not-found", "{refused}");

    // A person, on a computer of theirs, with their passkey and their recovery code.
    let (made, url) = link(&["--enroll", "person"]);
    let petra = server.join();
    std::fs::write(petra.invitation(), url).unwrap();
    let (_page, mut client) = enrolling(&petra);
    client.confirm();
    let (_, code) = client.line_with("Code ");
    say_yes(&made, "/enrolling", &code);
    let written = client.finish();
    assert_eq!(written.split('-').count(), 7, "{written}");
    let (petra_daemon, _) = petra.up();

    // Nobody came into the space by that. A join link brings the agent in, as a guest.
    let ask = json!({ "space": team }).to_string();
    let space = operator.done(&["space", "get", "--args", &ask]).to_string();
    assert!(!space.contains(&ada_id), "{space}");
    let (made, url) = link(&[]);
    std::fs::write(ada.invitation(), url).unwrap();
    let at = format!("@{}", ada.invitation().display());
    let joining = ada.done(&["join", &at]);
    assert_eq!(joining["guest_of"]["space_name"], "Team", "{joining}");
    say_yes(
        &made,
        "/join/redeemers/0",
        joining["code"].as_str().unwrap(),
    );
    ada.wait_for(&["space", "get", "--args", &ask], |space| {
        space["space"].is_string().then_some(())
    });
    say(&ada, &team, "hello from a guest");
    hears(operator, "hello from a guest");
    say(operator, &team, "welcome in");
    hears(&ada, "welcome in");
    operator.done(&["link", "revoke", &made, "--remove-guests"]);
    operator.wait_for(&["link", "get", &made], |view| {
        (view["join"]["guests"] == json!([])).then_some(())
    });
    ada_daemon.stop();
    petra_daemon.stop();
    running.stop();
}

/// Have two independent parties, on machines of their own, watch the log of `server`, whose
/// connection file is another one from then on. It has to stand still meanwhile.
fn watched(server: &mut Server) -> Vec<(Machine, Service)> {
    let ca = rtk_testkit::TestCa::new();
    let certificate = ca.issue_localhost();
    let mut running = Vec::new();
    let mut records = Vec::new();
    for name in ["north", "south"] {
        let party = Machine::new();
        let file = |name: &str| party.disk.path().join(name);
        party.receive(&server.directory.join("connection.toml"), "connection.toml");
        let configured = journal_witness::configure(
            party.command(rtkd()),
            party.disk.path(),
            name,
            &certificate,
        );
        // What the party sends the operator.
        let sent = server.machine.disk.path().join(format!("{name}.json"));
        std::fs::write(&sent, configured).unwrap();
        records.push(sent.to_str().unwrap().to_owned());
        let mut witness = party.command(rtkd());
        witness
            .args(["witness", "--state-dir"])
            .arg(file("witness"));
        let service = Service(witness.stdin(Stdio::null()).spawn().unwrap());
        running.push((party, service));
    }
    let authority = server.machine.disk.path().join("witnesses-ca.pem");
    std::fs::write(&authority, ca.cert_pem()).unwrap();
    let mut join = server.machine.command(rtkd());
    join.args(["server", "witnesses", "--dir"]);
    join.arg(&server.directory);
    for record in &records {
        let authority = authority.display();
        join.arg("--witness");
        join.arg(format!("{record},address=127.0.0.1,authority={authority}"));
    }
    let joined = join.output().unwrap();
    let said = String::from_utf8_lossy(&joined.stderr);
    assert!(joined.status.success(), "{said}");

    let file = server.directory.join("connection.toml");
    let shown = Machine::new().rtk(&["connect", file.to_str().unwrap()]);
    assert_eq!(shown["connection"]["required_witnesses"], 2, "{shown}");
    let fingerprint = shown["connection"]["fingerprint"].as_str().unwrap();
    assert_ne!(fingerprint, server.fingerprint);
    server.fingerprint = fingerprint.to_owned();
    running
}

/// Two independent parties watch the server's log on machines of their own (§7.6). Members who
/// connect with the new file require both of them.
#[test]
fn independent_witnesses_watch_a_server() {
    let mut server = Server::set_up(rtk_testkit::free_port());
    let mut running = watched(&mut server);
    let service = server.run();
    // Enrollment and an introduction rest on a log that both witnesses signed.
    let (ada, ada_daemon, _) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "watched by two");
    hears(&bob, "watched by two");
    let args = json!({"space": space}).to_string();
    bob.wait_for(&["space", "inventory", "--args", &args], |inventory| {
        let statements = inventory["operator_statements"].to_string();
        (statements.contains("Verified operator statement") && statements.contains("(logged)"))
            .then_some(())
    });
    // The journals' heads go to the witnesses once a minute.
    let deadline = Instant::now() + Duration::from_secs(130);
    while !server.directory.join("witnessed/heads.rce").exists() {
        assert!(Instant::now() < deadline, "no head was witnessed");
        std::thread::sleep(Duration::from_secs(2));
    }
    // The operator sees whether the witnesses keep up.
    let check = || {
        let mut check = server.machine.command(rtkd());
        check.args(["server", "check", "--dir"]);
        let checked = check.arg(&server.directory).output().unwrap();
        String::from_utf8(checked.stdout).unwrap()
    };
    while !check().contains("Enough witnesses signed") {
        assert!(Instant::now() < deadline, "{}", check());
        std::thread::sleep(Duration::from_secs(2));
    }
    // One of two is not enough.
    running.pop().unwrap().1.stop();
    server.enroll_undecided_agent().1.stop();
    let said = check();
    assert!(said.contains("Too few witnesses signed"), "{said}");
    for daemon in [ada_daemon, bob_daemon, service] {
        daemon.stop();
    }
}

/// One offline step of `rtkd` on `machine`, which has to succeed. A code it shows is typed back.
fn step(machine: &Machine, args: &[&str]) -> String {
    let mut output = String::new();
    let mut child = machine
        .command(rtkd())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut typed = child.stdin.take().unwrap();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        output.push_str(&line);
        output.push('\n');
        let shown = serde_json::from_str::<Value>(&line).unwrap_or_default();
        if let Some(code) = shown["code"].as_str() {
            writeln!(typed, "CONFIRM {code}").unwrap();
        }
    }
    assert!(child.wait().unwrap().success(), "rtkd {args:?}");
    output
}

/// Send a file through the CLI. The receiver must find the exact message in the
/// shared space, then read the bytes through its own broker (§7.9, §18.7).
fn send_file(sender: &Machine, space: &str, name: &str, bytes: &[u8]) {
    let mut key = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
    let send = json!({
        "space": space, "text": name,
        "idempotency_key": rtk_types::RequestId::from_bytes(key),
        "attachments": [{
            "name": "notes.txt", "media_type": "text/plain",
            "source": {"kind": "inline", "data": data_encoding::BASE64.encode(bytes)}
        }]
    });
    // A restarted peer can still be reconnecting. Keep one submission key and
    // stop immediately on acceptance. The receiver checks for duplicate messages.
    let send = send.to_string();
    let deadline = Instant::now() + INTRODUCED;
    loop {
        let sent = sender.rtk(&["send", "--args", &send]);
        if sent["reply"]["status"] == "completed"
            || matches!(
                sent["reply"]["outcome"].as_str(),
                Some("durably-queued" | "verification-stale")
            )
        {
            return;
        }
        assert!(
            sent["reply"]["outcome"] == "target-unavailable" && Instant::now() < deadline,
            "sending {name}: {sent}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn read_file(receiver: &Machine, space: &str, name: &str, bytes: &[u8]) {
    let query = json!({"query": name, "space": space, "page": {"space": space, "limit": 10}});
    let reference = receiver.wait_for(
        &["message", "search", "--args", &query.to_string()],
        |found| {
            let mut matches = found["items"]
                .as_array()?
                .iter()
                .filter(|entry| entry["text"] == name);
            let message = matches.next()?["message"].clone();
            assert!(matches.next().is_none(), "file duplicated after reconnect");
            Some(message)
        },
    );
    let range = json!({"message": reference, "index": 0, "offset": 0, "length": bytes.len()});
    let chunk = receiver.done(&["attachment", "read", "--args", &range.to_string()]);
    assert_eq!(chunk["complete"], true);
    assert_eq!(chunk["data"], data_encoding::BASE64.encode(bytes));
}

fn accept_partner_group(
    guest: &Machine,
    sender: &str,
    controller: &second_device::SecondDevice,
    space: &str,
) {
    let proposal = guest.wait_within(INTRODUCED, &["airlock", "list"], |airlock| {
        let invitation = airlock["held"]
            .as_array()?
            .iter()
            .find(|held| held["space"] == space)?;
        assert_eq!(invitation["sender"], sender);
        invitation["proposal"].as_str().map(str::to_owned)
    });
    let ask = json!({"proposal": proposal}).to_string();
    let deadline = Instant::now() + INTRODUCED;
    loop {
        let proposal = guest.done(&["proposal", "get", "--args", &ask]);
        let (shown, confirmation) = controller.confirm(&rtkd(), "confirm", &proposal.to_string());
        assert!(
            shown.to_string().contains("metadata for the entire space"),
            "{shown}"
        );
        let accepted = guest.rtk(&["confirm", "--args", &confirmation]);
        if accepted["reply"]["outcome"] == "separation-required" && Instant::now() < deadline {
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        assert_eq!(accepted["reply"]["outcome"], "durably-queued", "{accepted}");
        break;
    }
    let query = json!({"space": space}).to_string();
    guest.wait_within(INTRODUCED, &["space", "get", "--args", &query], |view| {
        (view["space"] == space).then_some(())
    });
}

/// The public box and the reservation belong to the creator's server.
/// The redeeming person stays connected to their own (§13.5, §13.8, §18.7).
fn partner_guest(
    host: &Machine,
    phone: &second_device::SecondDevice,
    guest: &Machine,
    controller: &second_device::SecondDevice,
    other: &Server,
) {
    let team = host.done(&["space", "create", "--name", "Visiting"]);
    let space = team["space"].as_str().unwrap();
    let made = host.done(&["invite", space, "--link"]);
    let link = made["link"].as_str().unwrap();
    let redeem = |user: &Machine| {
        std::fs::write(user.invitation(), made["share_url"].as_str().unwrap()).unwrap();
        let at = format!("@{}", user.invitation().display());
        user.rtk(&["join", "--accept-disclosure", &at])["reply"].take()
    };
    let (unlisted, daemon, _, _) = other.enroll_person();
    assert_eq!(redeem(&unlisted)["outcome"], "target-mismatch");
    daemon.stop();
    let joined = redeem(guest);
    assert_eq!(joined["status"], "completed", "{joined}");
    let view = &joined["result"];
    assert_eq!(view["guest_of"]["space_name"], "Visiting");
    let notice = view["next_step"].as_str().unwrap();
    assert!(
        notice.contains("network address") && notice.contains("identity card"),
        "{notice}"
    );
    assert_eq!(redeem(guest)["result"]["request"], view["request"]);
    approve_ticket(
        host,
        phone,
        link,
        "/join/redeemers/0",
        view["code"].as_str().unwrap(),
    );
    accept_partner_group(
        guest,
        host.done(&["up"])["principal"].as_str().unwrap(),
        controller,
        space,
    );
    say(guest, space, "one guest from another server");
    hears(host, "one guest from another server");
    say(host, space, "hello to our visitor");
    hears(guest, "hello to our visitor");
    assert_eq!(redeem(&other.machine)["outcome"], "not-found");
    host.done(&["link", "revoke", link, "--remove-guests"]);
    host.wait_for(&["link", "get", link], |view| {
        (view["join"]["guests"] == json!([])).then_some(())
    });
    assert_eq!(redeem(&other.machine)["outcome"], "not-found");
}

/// Each operator pins the other and installs the signed list before restarting.
fn peer_operators(here: &Server, there: &Server) -> [Service; 2] {
    let running = [here.run(), there.run()];
    for server in [here, there] {
        let dir = server.directory.to_str().unwrap();
        let place = format!("127.0.0.1:{}", rtk_testkit::free_port());
        let open = ["server", "peer", "open", "--dir", dir];
        let at = ["--listen", &place, "--address", &place];
        step(&server.machine, &[&open[..], &at].concat());
    }
    for (server, partner) in [(here, there), (there, here)] {
        let dir = server.directory.to_str().unwrap();
        let sent = |file: &str| {
            let name = format!("their-{file}");
            server.machine.receive(&partner.directory.join(file), &name)
        };
        let (connection, peering) = (sent("connection.toml"), sent("peering.toml"));
        let add = ["server", "peer", "add", "--dir", dir];
        let files = ["--connection", &connection, "--peering", &peering];
        let told = ["--fingerprint", &partner.fingerprint];
        let next = step(&server.machine, &[&add[..], &files, &told].concat());
        // Stop a replacement after staging. Only a successful switch may
        // change the paths the next broker start will follow.
        let config = server.directory.join("broker/broker.toml");
        let pins = std::fs::read(&config).unwrap();
        let interrupted = server
            .machine
            .command(rtkd())
            .args([&add[..], &files, &told].concat())
            .env("RTK_FAILPOINTS", "server.peer.staged=error")
            .output()
            .unwrap();
        assert!(!interrupted.status.success());
        assert_eq!(std::fs::read(&config).unwrap(), pins);
        step(&server.machine, &[&add[..], &files, &told].concat());
        assert_ne!(std::fs::read(&config).unwrap(), pins);
        let (before_restart, _) = next.split_once("rtkd server run").unwrap();
        assert!(
            before_restart.contains("With journal witnessing enabled"),
            "{next}"
        );
        assert!(
            before_restart.contains("even outside shared spaces"),
            "{next}"
        );
        assert!(before_restart.contains("rtkd org-root partners"), "{next}");
        assert!(before_restart.contains("install --partner-orgs"), "{next}");
    }
    for service in running {
        service.stop();
    }
    for server in [here, there] {
        let theirs = server.machine.disk.path().join("their-connection.toml");
        let (state, out) = (
            server.machine.state.to_str().unwrap(),
            server.machine.disk.path().join("partners.rce"),
        );
        let sign = ["org-root", "partners", "--state-dir", state, "--out"];
        let files = [out.to_str().unwrap(), theirs.to_str().unwrap()];
        let signed = step(&server.machine, &[&sign[..], &files].concat());
        let prompt = signed
            .lines()
            .find_map(|line| {
                let shown = serde_json::from_str::<Value>(line).ok()?;
                shown["code"].as_str()?;
                shown["rendered"].as_str().map(str::to_owned)
            })
            .expect("confirmation before signing a partner list");
        assert!(prompt.contains("metadata for the entire space"), "{prompt}");
        assert!(prompt.contains("home broker"), "{prompt}");
        assert!(prompt.contains("forwarding broker"), "{prompt}");
        assert!(prompt.contains("revocation identifiers"), "{prompt}");
        assert!(
            prompt.contains("With journal witnessing enabled"),
            "{prompt}"
        );
        assert!(prompt.contains("even outside shared spaces"), "{prompt}");
        let install = ["install", "--partner-orgs", files[0]];
        server.machine.done(&install);
        step(
            &server.machine,
            &[
                "server",
                "peer",
                "publish",
                "--dir",
                server.directory.to_str().unwrap(),
            ],
        );
    }
    [here.run(), there.run()]
}

fn partner_member(server: &Server) -> (Machine, Service, String) {
    let (machine, daemon, principal, _) = server.enroll_person();
    daemon.stop();
    machine.done(&["install", "--fetch-partners"]);
    assert_eq!(
        std::fs::read(machine.state.join(rtkd_core::partners::FILE)).unwrap(),
        std::fs::read(server.machine.disk.path().join("partners.rce")).unwrap()
    );
    let (daemon, _) = machine.up();
    (machine, daemon, principal)
}

#[test]
fn successor_statements_need_both_organizations_members_and_transfer_no_membership() {
    use rtk_env::Clock;
    let mut here = Server::set_up_on(Machine::new(), rtk_testkit::free_port());
    let mut there = Server::set_up_for(Machine::new(), rtk_testkit::free_port(), "example.net");
    let _watching = [watched(&mut here), watched(&mut there)];
    let running = peer_operators(&here, &there);
    let (old, left, old_id) = partner_member(&here);
    let (new, right, new_id) = partner_member(&there);
    let space = old.done(&["space", "create", "--name", "Private"])["space"].clone();
    for (server, principal, name) in [
        (&here, &old_id, "past@example.org"),
        (&there, &new_id, "next@example.net"),
    ] {
        server.machine.done(&[
            "handle",
            "issue",
            "--args",
            &json!({"principal":principal,"handle":name}).to_string(),
        ]);
    }
    let expiry = rtk_env::SystemClock
        .now()
        .saturating_add(rtk_types::DurationMs::from_days(1));
    let input = json!({"action":"sign","from_principal":old_id,"to_principal":new_id,"from":"past@example.org","to":"next@example.net","expiry":expiry,"forward_until":expiry});
    let sign = |machine: &Machine, request: &Value| {
        machine.wait_within(
            INTRODUCED,
            &["handle", "successor", "--args", &request.to_string()],
            |reply| reply.get("request").cloned(),
        )
    };
    let mut draft = input.clone();
    draft["action"] = json!("prepare");
    let mut unsigned = sign(&old, &draft);
    assert!(unsigned["proof"].is_string());
    unsigned["action"] = json!("sign");
    let first = sign(&old, &unsigned);
    let mut incomplete = first.clone();
    incomplete["action"] = json!("verify");
    let refusal = here
        .machine
        .rtk(&["handle", "successor", "--args", &incomplete.to_string()]);
    assert_ne!(refusal["reply"]["status"], "completed", "{refusal}");
    let mut both = sign(&new, &first);
    both["action"] = json!("publish");
    let published = here
        .machine
        .done(&["handle", "successor", "--args", &both.to_string()]);
    assert_eq!(published["verified"], true);
    let ask = json!({"handle":"past@example.org"});
    let retired = new.rtk(&["handle", "resolve", "--args", &ask.to_string()]);
    assert_eq!(retired["reply"]["outcome"], "handle-retired", "{retired}");
    let reason = retired["reply"]["reason"].as_str().unwrap();
    assert!(
        reason.contains(&new_id) && reason.contains("example.net"),
        "{reason}"
    );
    both["action"] = json!("verify");
    let view = new.done(&["handle", "successor", "--args", &both.to_string()]);
    assert_eq!(view["verified"], true);
    assert!(
        view["statement"]
            .as_str()
            .unwrap()
            .contains("No authority or membership")
    );
    let denied = new.rtk(&["space", "get", space.as_str().unwrap()]);
    assert_ne!(denied["reply"]["status"], "completed", "{denied}");
    left.stop();
    right.stop();
    for service in running {
        service.stop();
    }
}

/// A person of this server writes to one of `there` by their name, and that one accepts. Returns
/// their conversation, which the first one's server runs.
fn meet(
    there: &Server,
    (petra, petra_id): (&Machine, &str),
    (nils, nils_id): (&Machine, &str),
) -> String {
    let give = json!({ "principal": nils_id, "handle": "nils@example.net" }).to_string();
    there.machine.done(&["handle", "issue", "--args", &give]);
    let ask = json!({ "handle": "nils@example.net" }).to_string();
    petra.wait_for(&["handle", "resolve", "--args", &ask], |found| {
        (found["principal"] == *nils_id).then_some(())
    });
    let asked = petra.rtk(&["dm", "nils@example.net"]);
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let proposal = nils.wait_for(&["airlock", "list"], |airlock| {
        let mut held = airlock["held"].as_array()?.iter();
        let hers = held.find(|held| held["sender"] == *petra_id)?;
        hers["proposal"].as_str().map(str::to_owned)
    });
    let shown = nils.rtk(&["confirm", &proposal]);
    let decision = shown["reply"]["reason"].as_str().unwrap();
    // Before accepting, the person knows which server sequences this space
    // and how much of the route each operator sees (§18.7).
    for disclosure in [
        "Another organization's broker runs this space",
        "metadata for the entire space",
        "membership, who writes and when",
        "home broker",
        "forwarding broker",
    ] {
        assert!(decision.contains(disclosure), "{decision}");
    }
    let (_, code) = decision.rsplit_once("Code: ").unwrap();
    let said = nils.rtk(&["confirm", &proposal, "--code", code]);
    assert_eq!(said["reply"]["outcome"], "durably-queued", "{said}");
    petra.wait_for(&["dm", "nils@example.net"], |opened| {
        opened["space"].as_str().map(str::to_owned)
    })
}

/// The server of `server` replaces its keys with everything of its own stopped, and its witnesses
/// take the change. Nobody else is given anything.
fn replace_server_keys(
    server: &mut Server,
    service: Service,
    watching: Vec<(Machine, Service)>,
) -> (Service, Vec<(Machine, Service)>) {
    service.stop();
    step(
        &server.machine,
        &[
            "server",
            "rotate-keys",
            "--dir",
            server.directory.to_str().unwrap(),
        ],
    );
    let change = server.directory.join("server-keys.rce");
    let watching = watching
        .into_iter()
        .map(|(party, witness)| {
            witness.stop();
            let path = party.receive(&change, "change.rce");
            let state = party.disk.path().join("witness");
            let state = state.to_str().unwrap();
            let follow = ["server", "follow-keys", "--change", &path];
            step(
                &party,
                &[&follow[..], &["--state-dir", state, "--witness"]].concat(),
            );
            let mut witness = party.command(rtkd());
            witness.args(["witness", "--state-dir", state]);
            let service = Service(witness.stdin(Stdio::null()).spawn().unwrap());
            (party, service)
        })
        .collect();
    let file = server.directory.join("connection.toml");
    let shown = Machine::new().rtk(&["connect", file.to_str().unwrap()]);
    let fingerprint = shown["connection"]["fingerprint"].as_str().unwrap();
    assert_ne!(fingerprint, server.fingerprint);
    server.fingerprint = fingerprint.to_owned();
    (server.run(), watching)
}

/// PRD §§7.6, 18.1. Each of two partner servers replaces its keys in turn: first the one that runs
/// the conversation, then the other. No operator or member of the partner is given anything. The
/// partner's server takes the change from the greeting, its member from the other server, and both
/// only with the word of the witnesses they pinned for that organization.
#[test]
fn a_conversation_between_organizations_goes_on_after_each_server_changed_its_keys() {
    let mut here = Server::set_up_on(Machine::new(), rtk_testkit::free_port());
    let there = Machine::new();
    let mut there = Server::set_up_for(there, rtk_testkit::free_port(), "example.net");
    let (watching_here, watching_there) = (watched(&mut here), watched(&mut there));
    let [home, away] = peer_operators(&here, &there);
    let (petra, petra_daemon, petra_id) = partner_member(&here);
    let (nils, nils_daemon, nils_id) = partner_member(&there);
    let space = meet(&there, (&petra, &petra_id), (&nils, &nils_id));
    say(&petra, &space, "under the first keys");
    hears(&nils, "under the first keys");

    let (home, watching_here) = replace_server_keys(&mut here, home, watching_here);
    say(&petra, &space, "the home server has a new key");
    hears(&nils, "the home server has a new key");
    say(&nils, &space, "an answer to the new key");
    hears(&petra, "an answer to the new key");

    let (away, watching_there) = replace_server_keys(&mut there, away, watching_there);
    say(&nils, &space, "the other server has a new key too");
    hears(&petra, "the other server has a new key too");
    say(&petra, &space, "an answer across both changes");
    hears(&nils, "an answer across both changes");

    // What came in under the first keys still opens, and a later start needs no second proof.
    nils_daemon.stop();
    away.stop();
    let away = there.run();
    let (nils_daemon, still_nils) = nils.up();
    assert_eq!(still_nils, nils_id);
    hears(&nils, "under the first keys");
    say(&petra, &space, "after another start");
    hears(&nils, "after another start");
    for daemon in [petra_daemon, nils_daemon, home, away] {
        daemon.stop();
    }
    for (_, witness) in watching_here.into_iter().chain(watching_there) {
        witness.stop();
    }
}

/// Two operators peer their servers and list each other's organization (§18.1), with nothing but
/// the commands and the files they send each other. Then a person of one writes to a person of the
/// other by their name there.
#[test]
fn people_of_two_servers_talk_once_their_operators_peered() {
    let mut here = Server::set_up_on(Machine::new(), rtk_testkit::free_port());
    let there = Machine::new();
    let mut there = Server::set_up_for(there, rtk_testkit::free_port(), "example.net");
    let _watching = [watched(&mut here), watched(&mut there)];
    let running = peer_operators(&here, &there);
    let (_, said) = monitor(&here);
    assert!(
        said.contains("ok      The certificate served to example.net"),
        "{said}"
    );
    let (petra, petra_daemon, petra_id) = partner_member(&here);
    let (nils, nils_daemon, nils_id) = partner_member(&there);
    let status = petra.done(&["daemon", "status"]);
    let there_org = status["partners"][0]["org"].as_str().unwrap().to_owned();
    let here_org = nils.done(&["daemon", "status"])["partners"][0]["org"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(status["partners"][0]["domain"], "example.net", "{status}");
    assert_eq!(status["partners"][0]["witnesses"], 2, "{status}");

    let space = meet(&there, (&petra, &petra_id), (&nils, &nils_id));
    say(&petra, &space, "greetings from example.org");
    hears(&nils, "greetings from example.org");
    say(&nils, &space, "greetings from example.net");
    hears(&petra, "greetings from example.net");
    let phone = add_phone(&here.machine);
    let controller = add_phone(&nils);
    let create = ["space", "create", "--name", "Visitors"];
    // The organization declares the second device's class asynchronously.
    let group = here.machine.wait_within(INTRODUCED, &create, |made| {
        made["space"].as_str().map(str::to_owned)
    });
    here.machine.done(&["invite", &group, &nils_id]);
    // The operator just linked a phone. A card sent before witnesses cover
    // that update must become usable without a second invitation.
    let sender = here.machine.done(&["up"]);
    accept_partner_group(
        &nils,
        sender["principal"].as_str().unwrap(),
        &controller,
        &group,
    );
    say(&nils, &group, "a member of both spaces");
    hears(&here.machine, "a member of both spaces");
    here.machine.done(&["space", "remove", &group, &nils_id]);
    let removed = json!({"space": group}).to_string();
    nils.wait_within(INTRODUCED, &["space", "get", "--args", &removed], |view| {
        (view["removed"] == true && view["removal"]["signed"] == true).then_some(())
    });
    say(&here.machine, &group, "only the remaining members");
    hears(&here.machine, "only the remaining members");
    say(&petra, &space, "still in the direct space");
    hears(&nils, "still in the direct space");
    let query = json!({"query": "only the remaining members", "page": {"limit": 10}});
    let result = nils.done(&["message", "search", "--args", &query.to_string()]);
    assert_eq!(result["items"], json!([]), "{result}");

    partner_guest(&here.machine, &phone, &nils, &controller, &there);

    // Only the sequencer stays online. Confirm local acceptance while the
    // other side is down, and let the other side catch up without resending.
    let [home, away] = running;
    away.stop();
    let notes = b"while the other server was away";
    send_file(&petra, &space, "morning notes", notes);
    hears(&petra, "morning notes");
    say(&petra, &space, "second message during the outage");
    hears(&petra, "second message during the outage");
    let away = there.run();
    hears(&nils, "second message during the outage");
    read_file(&nils, &space, "morning notes", notes);

    // In the other direction the upload crosses the peer link. The
    // sequencer must keep the ciphertext through its own restart.
    let reply = b"the reply from another organization";
    send_file(&nils, &space, "evening notes", reply);
    hears(&petra, "evening notes");
    home.stop();
    step(
        &here.machine,
        &[
            "server",
            "certificate",
            "--dir",
            here.directory.to_str().unwrap(),
        ],
    );
    let home = here.run();
    say(&petra, &space, "the sequencer is back");
    hears(&nils, "the sequencer is back");
    say(&nils, &space, "after certificate renewal");
    hears(&petra, "after certificate renewal");
    read_file(&petra, &space, "evening notes", reply);

    // Move the sequencer to a fresh machine at its existing address.
    // Neither the members nor the other operator should have to repin it.
    #[cfg(target_os = "linux")]
    let (here, home) = {
        home.stop();
        let here = move_server(here);
        let home = here.run();
        say(&petra, &space, "from the new machine");
        hears(&nils, "from the new machine");
        say(&nils, &space, "to the new machine");
        hears(&petra, "to the new machine");
        (here, home)
    };

    let running = [home, away];
    // End trust on both sides. A machine that is off gets the new list
    // before its daemon runs again, including each operator's own machine.
    petra_daemon.stop();
    nils_daemon.stop();
    for service in running {
        service.stop();
    }
    for (server, member) in [(&here, &petra), (&there, &nils)] {
        let file = server.machine.disk.path().join("none.rce");
        let path = file.to_str().unwrap();
        let state = server.machine.state.to_str().unwrap();
        step(
            &server.machine,
            &["org-root", "partners", "--state-dir", state, "--out", path],
        );
        server.machine.done(&["install", "--partner-orgs", path]);
        let local = member.receive(&file, "none.rce");
        member.done(&["install", "--partner-orgs", &local]);
    }
    for (server, org) in [(&here, &there_org), (&there, &here_org)] {
        let dir = server.directory.to_str().unwrap();
        let next = step(
            &server.machine,
            &[
                "server",
                "peer",
                "remove",
                "--dir",
                dir,
                "--organization",
                org,
            ],
        );
        let (before_restart, _) = next.split_once("rtkd server run").unwrap();
        assert!(before_restart.contains("install --partner-orgs"), "{next}");
    }
    for (server, member, principal) in [(&here, &petra, &petra_id), (&there, &nils, &nils_id)] {
        let service = server.run();
        let (daemon, current) = member.up();
        assert_eq!(&current, principal);
        let status = member.done(&["daemon", "status"]);
        assert!(status["partners"].is_null(), "{status}");
        assert!(status["partners_refused"].is_null(), "{status}");
        let up = member.done(&["up"]);
        let local = up["solo"]["space"].as_str().unwrap();
        say(member, local, "home after separation");
        hears(member, "home after separation");
        daemon.stop();
        service.stop();
    }
}

/// Whoever sets up a server says which domain is theirs. An organization that says ours is refused
/// as a partner, or `rtk dm` to a name of ours could lead to its people (§13.9, §18.1).
#[test]
fn a_partner_that_claims_our_domain_is_refused() {
    let ours = Server::set_up_on(Machine::new(), rtk_testkit::free_port());
    let theirs = Server::set_up_on(Machine::new(), rtk_testkit::free_port());
    let place = format!("127.0.0.1:{}", rtk_testkit::free_port());
    for server in [&ours, &theirs] {
        let dir = server.directory.to_str().unwrap();
        let open = ["server", "peer", "open", "--dir", dir];
        let at = ["--listen", &place, "--address", &place];
        step(&server.machine, &[&open[..], &at].concat());
    }
    let sent = |name: &str| ours.machine.receive(&theirs.directory.join(name), name);
    let (connection, peering) = (sent("connection.toml"), sent("peering.toml"));
    let list = ours.machine.disk.path().join("partners.rce");
    let (dir, state) = (&ours.directory, &ours.machine.state);
    let sign = [
        "org-root",
        "partners",
        "--state-dir",
        state.to_str().unwrap(),
        "--out",
        list.to_str().unwrap(),
        &connection,
    ];
    let add = [
        "server",
        "peer",
        "add",
        "--dir",
        dir.to_str().unwrap(),
        "--connection",
        &connection,
        "--peering",
        &peering,
        "--fingerprint",
        &theirs.fingerprint,
    ];
    let before = std::fs::read(dir.join("broker/broker.toml")).unwrap();
    for refused in [&sign[..], &add] {
        let output = ours.machine.command(rtkd()).args(refused).output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "rtkd {refused:?}");
        assert!(
            said.contains("the domain of your own organization"),
            "{said}"
        );
    }
    assert!(!list.exists());
    assert_eq!(
        std::fs::read(dir.join("broker/broker.toml")).unwrap(),
        before
    );
}

#[test]
fn monitoring_audit_reads_the_requested_range_without_initializing_a_database() {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    use rtk_retention::audit::{AuditEvent, AuditKind, AuditSubject};
    use rtk_types::{Generation, SpaceId, Timestamp};
    let machine = Machine::new();
    let path = machine.disk.path().join("audit.db");
    let space = SpaceId::from_bytes([3; 16]);
    let scope = rtk_proto::Scope::Space(space);
    let read = || {
        machine
            .command(rtkd())
            .args(["audit-log", "--database"])
            .arg(&path)
            .args(["--space", &space.to_string(), "--from", "2"])
            .output()
            .unwrap()
    };
    let key = SigningKey::generate(&mut SeededRng::from_seed([17; 32]), KeyClass::Broker);
    let audit = rtk_broker::audit::AuditStore::open(&path).unwrap();
    for id in [1u8, 2] {
        let event = AuditEvent {
            kind: AuditKind::RoleChanged,
            subject: AuditSubject::Policy(Generation(u64::from(id))),
            actor: None,
            at: Timestamp::from_millis(10_000),
            recorded_after_move: false,
        };
        audit
            .append(scope, [id; 32], event, Generation(1), &key)
            .unwrap();
    }
    let all = audit.read(scope, 1, 256).unwrap();
    assert_eq!(all.len(), 2);
    let output = read();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!(&all[1..])
    );
    drop(audit);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, []).unwrap();
    let output = read();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    assert!(!output.status.success());
}

#[test]
fn monitoring_witness_key_is_the_key_used_in_the_signed_declaration() {
    let server = Server::set_up(rtk_testkit::free_port());
    let party = Machine::new();
    party.receive(&server.directory.join("connection.toml"), "connection.toml");
    let name = "north";
    let output = party
        .command(rtkd())
        .args(["witness-key", "--state-dir"])
        .arg(party.disk.path().join("witness"))
        .args(["--name", name])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let public: rtk_kt::TransparencyPublicKey = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(public.name(), name);
    let ca = rtk_testkit::TestCa::new();
    let configured = journal_witness::configure(
        party.command(rtkd()),
        party.disk.path(),
        name,
        &ca.issue_localhost(),
    );
    let record: rtk_kt::WitnessRecord = serde_json::from_slice(&configured).unwrap();
    record.verify_declaration().unwrap();
    assert_eq!(record.public_key, public);
}

/// The same agents and the same independent witnesses continue without a
/// second enrollment, including after publication was interrupted (§7.6).
#[test]
fn members_and_witnesses_follow_a_server_key_change() {
    let mut server = Server::set_up(rtk_testkit::free_port());
    let watching = watched(&mut server);
    let service = server.run();
    let (ada, first, ada_id) = server.enroll_agent();
    let (bob, second, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before rotation");
    hears(&bob, "before rotation");
    let heads = server.directory.join("witnessed/heads.rce");
    let deadline = Instant::now() + Duration::from_secs(130);
    while !heads.exists() {
        assert!(Instant::now() < deadline, "missing witness snapshot");
        std::thread::sleep(Duration::from_secs(2));
    }
    for daemon in [first, second, service] {
        daemon.stop();
    }
    let parties: Vec<_> = watching
        .into_iter()
        .map(|(party, service)| {
            service.stop();
            party
        })
        .collect();
    let monitored = server.join();
    let original = rtkd_core::connection::read(&monitored.state.join("connection.toml")).unwrap();
    let monitor_file = monitored.state.join("monitoring.rce");
    let mut monitor = rtkd_core::monitoring::MonitoringConfiguration {
        kt: original.kt,
        broker: original.broker.origin(),
        release: None,
        ca: vec![original.broker.ca],
        internal_destinations: Vec::new(),
    };
    let save = |config: &rtkd_core::monitoring::MonitoringConfiguration| {
        std::fs::write(&monitor_file, rtk_codec::to_vec(config).unwrap()).unwrap();
    };
    let rotate = |resume: bool| {
        let mut command = server.machine.command(rtkd());
        command
            .args(["server", "rotate-keys", "--dir"])
            .arg(&server.directory);
        if resume {
            command.arg("--resume");
        }
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    // A public connection can have much larger witness routes than the operator's.
    // Leave room for the old pins but not the signed change. The stopped server
    // must still have its old keys, so a normal rotation succeeds after trimming.
    let public = server.directory.join("connection.toml");
    let mut full = rtkd_core::connection::read(&public).unwrap();
    let saved = full.to_toml().unwrap();
    let (mut low, mut high) = (0, rtk_sdk::provision::MAX_CONNECTION);
    let mut text = saved.clone();
    while low + 1 < high {
        let size = low + (high - low) / 2;
        for route in full.witness_routes.values_mut() {
            route.ca.resize(size, 0);
        }
        // Use the reader's limit independently of the writer under test.
        match full.to_toml() {
            Ok(candidate) if candidate.len() <= rtk_sdk::provision::MAX_CONNECTION => {
                text = candidate;
                low = size;
            }
            _ => high = size,
        }
    }
    assert!(rtk_sdk::provision::MAX_CONNECTION - text.len() < 32);
    std::fs::write(&public, &text).unwrap();
    rtkd_core::connection::read(&public).unwrap();
    let blocked = server
        .machine
        .command(rtkd())
        .args(["server", "rotate-keys", "--dir"])
        .arg(&server.directory)
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert_eq!(std::fs::read_to_string(&public).unwrap(), text);
    std::fs::write(&public, saved).unwrap();
    rotate(false);
    let change = server.directory.join("server-keys.rce");
    let bytes = std::fs::read(&change).unwrap();
    std::fs::remove_file(&change).unwrap();
    rotate(true);
    assert_eq!(std::fs::read(&change).unwrap(), bytes);
    let follow = |machine: &Machine, witness: bool, valid: bool| {
        let path = machine.receive(&change, "change.rce");
        if !valid {
            let mut forged = bytes.clone();
            let middle = forged.len() / 2;
            forged[middle] ^= 1;
            std::fs::write(&path, forged).unwrap();
        }
        let mut command = machine.command(rtkd());
        command.args(["server", "follow-keys", "--change", &path, "--state-dir"]);
        if witness {
            command
                .arg(machine.disk.path().join("witness"))
                .arg("--witness");
        } else {
            command.arg(&machine.state);
        }
        let result = command.output().unwrap();
        assert_eq!(
            result.status.success(),
            valid,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    let origin = monitor.kt.origin.clone();
    monitor.kt.origin.push_str("-unrelated");
    save(&monitor);
    follow(&monitored, false, false);
    assert_eq!(
        std::fs::read(&monitor_file).unwrap(),
        rtk_codec::to_vec(&monitor).unwrap()
    );
    monitor.kt.origin = origin;
    save(&monitor);
    follow(&monitored, false, true);
    follow(&monitored, false, true);
    let changed = rtkd_core::connection::read(&server.directory.join("connection.toml")).unwrap();
    assert_ne!(monitor.kt.log_key, changed.kt.log_key);
    let followed = rtkd_core::connection::read(&monitored.state.join("connection.toml")).unwrap();
    assert_eq!(
        followed.broker.server_rotations,
        changed.broker.server_rotations
    );
    assert_eq!(followed.broker.server_rotations.len(), 1);
    assert_eq!(
        followed.broker.server_rotations[0]
            .verify()
            .unwrap()
            .previous,
        original.broker.broker
    );
    monitor.kt.log_key = changed.kt.log_key;
    assert_eq!(
        std::fs::read(&monitor_file).unwrap(),
        rtk_codec::to_vec(&monitor).unwrap()
    );
    // Ada takes the change from a file. Bob gets it from the server when he connects.
    follow(&ada, false, false);
    follow(&ada, false, true);
    let mut witnesses = Vec::new();
    for party in &parties {
        follow(party, true, false);
        follow(party, true, true);
        witnesses.push(Service(
            party
                .command(rtkd())
                .args(["witness", "--state-dir"])
                .arg(party.disk.path().join("witness"))
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        ));
    }
    let file = server.directory.join("connection.toml");
    let shown = Machine::new().rtk(&["connect", file.to_str().unwrap()]);
    let fingerprint = shown["connection"]["fingerprint"].as_str().unwrap();
    assert_ne!(fingerprint, server.fingerprint);
    server.fingerprint = fingerprint.to_owned();
    let running = server.run();
    let (first, still_ada) = ada.up();
    let (second, still_bob) = bob.up();
    assert_eq!((still_ada, still_bob), (ada_id, bob_id));
    say(&ada, &space, "after rotation");
    hears(&bob, "after rotation");
    hears(&bob, "before rotation");
    server.enroll_agent().1.stop();
    for daemon in [first, second, running] {
        daemon.stop();
    }
    for witness in witnesses {
        witness.stop();
    }
}

/// Nobody hands these members a file. They were away through two changes, and the server's own
/// signed line brings them to its present key with the conversation whole.
#[test]
fn members_who_were_away_through_two_key_changes_follow_by_connecting() {
    let server = Server::set_up(rtk_testkit::free_port());
    let service = server.run();
    let (ada, first, _) = server.enroll_agent();
    let (bob, second, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before two changes");
    hears(&bob, "before two changes");
    second.stop();
    // The receiver will first meet this old-key annotation under the new pin.
    say(&ada, &space, "accepted while away");
    hears(&ada, "accepted while away");
    for daemon in [first, service] {
        daemon.stop();
    }
    for _ in 0..2 {
        let result = server
            .machine
            .command(rtkd())
            .args(["server", "rotate-keys", "--dir"])
            .arg(&server.directory)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let running = server.run();
    let (first, _) = ada.up();
    let (second, _) = bob.up();
    hears(&bob, "accepted while away");
    say(&ada, &space, "after two changes");
    hears(&bob, "after two changes");
    hears(&bob, "before two changes");
    // They keep what they followed: another start needs no proof again.
    first.stop();
    let (first, _) = ada.up();
    say(&ada, &space, "after another start");
    hears(&bob, "after another start");
    for daemon in [first, second, running] {
        daemon.stop();
    }
}
