//! A message wakes an agent of the installed service, which starts under the operator's account in
//! the operator's session (PRD §11.7, §17.5). Everything here is done with the shipped commands
//! and the shipped user unit.
use super::*;

/// An agent the operator minted: its principal and its credential.
struct Minted(String);
impl Minted {
    fn new() -> Self {
        let minted = Self(must(as_user(OPERATOR, program("rtkd")).args([
            "token",
            "--service",
            "endpoint",
        ])));
        eventually("the agent is attached", || {
            let up = minted.ask(&["up"]);
            (up["reply"]["status"] == "completed")
                .then_some(())
                .ok_or_else(|| up.to_string())
        });
        minted
    }
    fn principal(&self) -> &str {
        self.0.lines().next().unwrap()
    }
    fn credential(&self) -> &str {
        self.0.lines().nth(1).unwrap()
    }
    fn ask(&self, words: &[&str]) -> Value {
        let words: Vec<_> = words.iter().map(|word| (*word).to_owned()).collect();
        as_agent(&self.0, &words)
    }
    /// Send `text` to `woken` in `space` as a wake.
    fn wake(&self, space: &Value, woken: &Self, text: &str) -> Value {
        let message = json!({
            "space": space, "thread": null, "text": text,
            "idempotency_key": rtk_types::RequestId::from_bytes(common::random16()),
            "reply_to": null, "quote": null, "wake": "normal",
            "wake_targets": [woken.principal()], "retention": null, "burn": null,
            "derivative_policy": null,
        });
        let sent = result(self.ask(&["send", "--args", &message.to_string()]));
        assert_eq!(sent["granted"], "normal", "{sent}");
        assert_eq!(sent["wake_outcome"], Value::Null, "{sent}");
        sent["message"].clone()
    }
}

/// What the operator is shown of `agent`.
fn shown(agent: &Minted) -> Value {
    let status = result(rtk(
        OPERATOR,
        &["--service", "endpoint", "adapter", "status"],
        b"",
    ));
    status["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|view| view["principal"] == agent.principal())
        .unwrap()
        .clone()
}

/// The operator's session: their own systemd, as a login starts it.
fn session() {
    let runtime = format!("/run/user/{OPERATOR}");
    fs::create_dir_all(&runtime).unwrap();
    chown(&runtime, Some(OPERATOR), Some(OPERATOR)).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        "/etc/systemd/system/operator-session.service",
        format!(
            "[Service]\nType=notify\nUser={OPERATOR}\nGroup={OPERATOR}\nDelegate=yes\nEnvironment=XDG_RUNTIME_DIR={runtime} HOME=/home/operator\nWorkingDirectory=/home/operator\nExecStart=/usr/lib/systemd/systemd --user\nKillMode=mixed\n"
        ),
    )
    .unwrap();
    systemctl(&["daemon-reload"]);
    systemctl(&["start", "operator-session.service"]);
}
fn in_session(arguments: &[&str]) -> String {
    must(
        as_user(OPERATOR, "/usr/bin/systemctl")
            .env("XDG_RUNTIME_DIR", format!("/run/user/{OPERATOR}"))
            .env("HOME", "/home/operator")
            .arg("--user")
            .args(arguments),
    )
}

/// Present `credential` as an agent starter would, and print the answer.
pub fn starter(credential: &str) {
    use std::io::Read;
    let mut stream =
        std::os::unix::net::UnixStream::connect(Service::Endpoint.starter_socket()).unwrap();
    let length = u32::try_from(credential.len()).unwrap();
    // The service may have closed the connection by now.
    let _ = stream.write_all(&length.to_be_bytes());
    let _ = stream.write_all(credential.as_bytes());
    let mut length = [0; 4];
    if stream.read_exact(&mut length).is_err() {
        println!("closed");
        return;
    }
    let mut answer = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut answer).unwrap();
    println!("{}", String::from_utf8(answer).unwrap());
}

pub fn waking(report: &mut Report) {
    installed_journey::configure_consent(Service::Endpoint, "initial_direct_introductions = true");
    let (alice, bob) = (Minted::new(), Minted::new());
    let configuration = result(rtk(
        OPERATOR,
        &["--service", "endpoint", "config", "get"],
        b"",
    ));
    let configured = json!({
        "toml": format!(
            "{}\n[agents.\"{}\"]\nwake_tier = \"D\"\nwake = \"normal\"\n",
            configuration["toml"].as_str().unwrap(),
            bob.principal()
        ),
    });
    result(rtk(
        OPERATOR,
        &[
            "--service",
            "endpoint",
            "config",
            "set",
            "--args",
            &configured.to_string(),
        ],
        b"",
    ));
    systemctl(&["restart", "rtkd-run.service"]);
    let space = eventually("the two agents can talk", || {
        let opened = alice.ask(&["dm", bob.principal()]);
        (opened["reply"]["status"] == "completed")
            .then(|| opened["reply"]["result"]["space"].clone())
            .ok_or_else(|| opened.to_string())
    });

    // ---- Nothing starts it yet ----
    let first = alice.wake(&space, &bob, "please deploy");
    eventually("the wake arrived", || {
        let inbox = bob.ask(&["inbox"]);
        inbox
            .to_string()
            .contains("please deploy")
            .then_some(())
            .ok_or_else(|| inbox.to_string())
    });
    let view = shown(&bob);
    assert_eq!(view["wake_tier"], "E", "{view}");
    let reason = view["unavailable"]["reason"].as_str().unwrap();
    assert!(
        reason.contains("systemctl --user enable --now rtkd-starter"),
        "{view}"
    );

    // ---- Who may start agents ----
    let operator = fs::read_to_string("/etc/ratatoskr/operator/endpoint.authorization").unwrap();
    let present = |user: u32, credential: &str| {
        must(as_user(user, program("program")).args(["starter", credential]))
    };
    assert!(present(OPERATOR, bob.credential()).contains("refused"));
    assert_eq!(present(OTHER, &operator).trim(), "closed");
    report.step("neither an agent's credential nor another account can take the place of the operator's session");

    // ---- The operator's session starts it ----
    let home = Path::new("/home/operator");
    must(as_user(OPERATOR, "/usr/bin/mkdir").args([
        "-p",
        "/home/operator/agent",
        "/home/operator/.config/ratatoskr",
    ]));
    let write = |path: &Path, text: &str, mode: u32| {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        chown(path, Some(OPERATOR), Some(OPERATOR)).unwrap();
    };
    let script = home.join("agent/agent.sh");
    write(
        &script,
        &format!(
            r#"#!/bin/sh
cat > briefing
id -u > account
env > environment
if [ -e wait ]; then
    echo $$ >> runs
    exec sleep 600
fi
echo $$ >> runs
ref=$(sed -n 's/^- wake, .* ref \({{.*}}\)$/\1/p' briefing | head -n 1)
printf '%s' "$ref" > acknowledged
{rtk} --json ack --args "{{\"message\": $ref}}" > ack
{rtk} --json config set --args '{{"toml": ""}}' > config
[ "$?" -eq 3 ]
"#,
            rtk = program("rtk").display()
        ),
        0o755,
    );
    write(
        &home.join(".config/ratatoskr/agents.toml"),
        &format!(
            "[agents.\"{}\"]\ncommand = [{script:?}]\nworkspace = \"/home/operator/agent\"\nconfined = false\n",
            bob.principal()
        ),
        0o600,
    );
    session();
    in_session(&["enable", "--now", STARTER_UNIT]);
    let completed = |what: &str| {
        eventually(what, || {
            let view = shown(&bob);
            (view["activation"]["last"]["detail"] == "completed")
                .then_some(())
                .ok_or_else(|| view.to_string())
        });
    };
    completed("the wake that waited starts the agent");
    let read = |name: &str| fs::read_to_string(home.join("agent").join(name)).unwrap();
    assert_eq!(read("account").trim(), OPERATOR.to_string());
    assert!(read("briefing").contains("  | please deploy\n"));
    assert!(!read("environment").contains(operator.trim()));
    let answer = |name: &str| serde_json::from_str::<Value>(&read(name)).unwrap();
    assert_eq!(answer("acknowledged"), first);
    refused(&answer("ack"), "durably-queued");
    refused(&answer("config"), "policy-denied");
    let view = shown(&bob);
    assert_eq!(view["wake_tier"], "D", "{view}");
    assert_eq!(view["enforcement"], "X0", "{view}");
    report.step("a message wakes an agent of the installed service, which runs in the operator's session under the operator's account, with a credential of its own that administers nothing");

    // ---- A session that ends, and a service that restarts ----
    let last = || read("runs").lines().last().unwrap().to_owned();
    let gone = |pid: &str| {
        eventually("the agent is gone", || {
            (!Path::new("/proc").join(pid).exists())
                .then_some(())
                .ok_or_else(|| pid.to_owned())
        });
    };
    let runs_again = |before: usize| {
        eventually("the agent runs", || {
            let runs = read("runs");
            (runs.lines().count() > before).then_some(()).ok_or(runs)
        });
    };
    write(&home.join("agent/wait"), "", 0o600);
    std::thread::sleep(Duration::from_secs(3));
    let before = read("runs").lines().count();
    let second = alice.wake(&space, &bob, "one more thing");
    runs_again(before);
    let interrupted = last();
    in_session(&["stop", STARTER_UNIT]);
    gone(&interrupted);
    in_session(&["start", STARTER_UNIT]);
    runs_again(before + 1);
    let interrupted = last();
    let before_restart = read("runs").lines().count();
    for file in ["briefing", "ack", "acknowledged"] {
        fs::remove_file(home.join("agent").join(file)).unwrap();
    }
    fs::remove_file(home.join("agent/wait")).unwrap();
    systemctl(&["restart", "rtkd-run.service"]);
    gone(&interrupted);
    runs_again(before_restart);
    eventually("the new agent queues its acknowledgement", || {
        let raw = fs::read_to_string(home.join("agent/ack")).map_err(|e| e.to_string())?;
        let reply: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        refused(&reply, "durably-queued");
        Ok(())
    });
    assert_eq!(answer("acknowledged"), second);
    completed("the wake is taken once nothing interrupts it");
    assert!(read("briefing").contains("  | one more thing\n"));
    report.step("an agent ends with the operator's session or with the service, and its wake is tried again when both are there");
    administered(report, &alice, &bob, &space);
}

/// The installed keeper calls this program inside the sandbox.
pub fn confined_agent() {
    let briefing = std::io::read_to_string(std::io::stdin()).unwrap();
    assert_eq!(std::env::current_dir().unwrap(), Path::new("/workspace"));
    assert_eq!(std::env::var("HOME").unwrap(), "/workspace");
    for private in ["/home/operator", "/etc/ratatoskr", "/var/lib/rtk-endpoint"] {
        assert!(!Path::new(private).exists());
    }
    let status = must(Command::new("rtk").args(["--json", "daemon", "status"]));
    let classes = result(serde_json::from_str(&status).unwrap())["classes"].clone();
    assert_eq!(classes["custodian"], "SC-2", "{classes}");
    fs::write("briefing", briefing).unwrap();
}

/// The same agent, this time with a program selected by the administrator.
fn administered(report: &mut Report, alice: &Minted, bob: &Minted, space: &Value) {
    let workspace = Path::new("/srv/agent");
    fs::create_dir_all(workspace).unwrap();
    chown(workspace, Some(uid(&Service::Endpoint.user())), None).unwrap();
    fs::set_permissions(workspace, fs::Permissions::from_mode(0o700)).unwrap();
    let overrides = Path::new("/etc/systemd/system/rtkd-run.service.d");
    fs::create_dir_all(overrides).unwrap();
    fs::write(
        overrides.join("workspace.conf"),
        "[Service]\nReadWritePaths=/srv/agent\n",
    )
    .unwrap();
    systemctl(&["daemon-reload"]);
    fs::create_dir_all("/usr/local/bin").unwrap();
    std::os::unix::fs::symlink(program("rtk"), "/usr/local/bin/rtk").unwrap();
    let list = Service::Endpoint.configured("agents", "toml");
    let entry = format!(
        "[agents.\"{}\"]\ncommand = [{:?}, \"confined-agent\"]\nworkspace = {workspace:?}\n",
        bob.principal(),
        program("program"),
    );
    let restart = || {
        systemctl(&["restart", "rtkd-run.service"]);
        earns_sc2("endpoint");
    };
    let unavailable = |reason: &str| {
        eventually(reason, || {
            let view = shown(bob);
            view["unavailable"]["reason"]
                .as_str()
                .is_some_and(|message| message.contains(reason))
                .then_some(())
                .ok_or_else(|| view.to_string())
        });
    };
    fs::write(&list, &entry).unwrap();
    fs::set_permissions(&list, fs::Permissions::from_mode(0o666)).unwrap();
    restart();
    unavailable("root alone");
    fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&list, format!("{entry}confined = false\n")).unwrap();
    restart();
    unavailable("needs an absolute command, confinement");
    fs::write(&list, &entry).unwrap();
    restart();
    unavailable("listed in both");
    let session_runs = || fs::read_to_string("/home/operator/agent/runs").unwrap();
    let before = session_runs();
    alice.wake(space, bob, "administrator launch");
    eventually("the disputed wake waits", || {
        let inbox = bob.ask(&["inbox"]).to_string();
        inbox
            .contains("administrator launch")
            .then_some(())
            .ok_or(inbox)
    });
    unavailable("listed in both");
    assert!(!workspace.join("briefing").exists());
    fs::remove_file("/home/operator/.config/ratatoskr/agents.toml").unwrap();
    in_session(&["stop", STARTER_UNIT]);
    // Restart clears the observation of the unconfined inbox call above.
    restart();
    eventually("the installation alone can now start it", || {
        let view = shown(bob);
        (view["enforcement"] == "X2" && view["activation"]["last"]["detail"] == "completed")
            .then_some(())
            .ok_or_else(|| view.to_string())
    });
    assert_eq!(session_runs(), before);
    let briefing = fs::read_to_string(workspace.join("briefing")).unwrap();
    assert!(briefing.contains("  | administrator launch\n"));
    let standing = |confined: bool| {
        let args = json!({"space": space}).to_string();
        eventually("the sender sees the installed agent's class", || {
            let view = result(alice.ask(&["space", "get", "--args", &args]));
            view["member_classes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["principal"] == bob.principal())
                .and_then(|row| row["declared_enforcement"].as_str())
                .filter(|class| (*class == "X2") == confined)
                .map(|_| ())
                .ok_or_else(|| view.to_string())
        });
    };
    standing(true);
    result(bob.ask(&["daemon", "status"]));
    standing(false);
    fs::remove_file(&list).unwrap();
    unavailable("agents-endpoint.toml changed");
    report.step("the administrator's agent runs confined without a session, a duplicate listing blocks it, and independent use withdraws X2");
}
