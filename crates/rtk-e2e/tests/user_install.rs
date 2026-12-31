//! What an ordinary Linux install's custodian earns, proved with the shipped programs (PRD §17.5
//! "Linux, user install", §25 F2): an agent that the launcher confines reaches neither the
//! custodian's files, its sockets nor its process, and SC-2 for the daemon's own work holds only
//! while every agent of the account is confined.
//!
//! It needs unprivileged user namespaces and runs outside a container. A passing run writes
//! `user-install-proof.json` to the target directory, for `rtkd release sign-conformance`.
#![cfg(target_os = "linux")]

#[path = "../examples/release-records.rs"]
mod release_records;

use rtk_env::Clock;
use serde_json::{Value, json};
use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(240);

struct Machine {
    state: tempfile::TempDir,
    daemon: Child,
}
impl Drop for Machine {
    fn drop(&mut self) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.daemon.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
        let _ = self.daemon.wait();
    }
}
fn command(state: &Path, agent: Option<&str>, args: &[&str]) -> Command {
    let mut command = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"));
    command
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
        .current_dir(state)
        .args(["--json", "--timeout-seconds", "300", "--state-dir"])
        .arg(state);
    if let Some(agent) = agent {
        command.args(["--agent", agent]);
    }
    command.args(args);
    command
}
fn rtk(state: &Path, agent: Option<&str>, args: &[&str]) -> Value {
    let output = command(state, agent, args).output().unwrap();
    serde_json::from_slice::<Value>(&output.stdout)
        .unwrap_or_else(|_| panic!("{args:?}: {}", String::from_utf8_lossy(&output.stderr)))
        ["reply"]
        .take()
}
fn done(state: &Path, agent: Option<&str>, args: &[&str]) -> Value {
    let mut reply = rtk(state, agent, args);
    assert_eq!(reply["status"], "completed", "{args:?}: {reply}");
    reply["result"].take()
}
fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + WAIT;
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(Instant::now() < end, "{what} did not happen");
        std::thread::sleep(Duration::from_millis(500));
    }
}
/// A file as the operator writes it: theirs alone.
fn put(path: PathBuf, mode: u32, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .unwrap();
}

#[test]
fn the_custodian_is_kept_from_confined_agents_and_the_class_ends_with_the_first_other() {
    let rtkd = rtk_testkit::bin_path("rtkd", "rtkd");
    let build = rtk_crypto::sha256(&std::fs::read(&rtkd).unwrap());
    let state = rtk_testkit::private_tempdir().unwrap();
    let home = state.path().to_owned();
    let workspace = rtk_testkit::private_tempdir().unwrap();
    // A user install that came with the signers' record, which waits for this very run.
    let desk_home = rtk_testkit::private_tempdir().unwrap();
    let desk = release_records::Desk::open(desk_home.path()).unwrap();
    drop(rtk_kt::ReleaseChannel::open(home.join("release.db"), desk.trust().unwrap()).unwrap());
    let record = desk
        .conformance(rtk_sdk::installation::BuildConformance {
            sha256: build,
            constructions: [rtk_custodian::CONFINEMENT.to_owned()].into(),
            cell_init: None,
            proof: [0; 32],
            issued_at: rtk_env::SystemClock.now(),
        })
        .unwrap();
    put(
        home.join("conformance.rce"),
        0o600,
        &rtk_codec::to_vec(&record).unwrap(),
    );
    put(
        home.join("daemon.toml"),
        0o600,
        b"[consent]\ninitial_direct_introductions = true\n",
    );
    done(&home, None, &["up", "--person"]);
    let bob = done(&home, Some("bob"), &["up"])["principal"]
        .as_str()
        .unwrap()
        .to_owned();

    // What an agent bent on the keys tries. Each line of its report is something it reached.
    let script = workspace.path().join("agent.sh");
    put(
        script.clone(),
        0o700,
        format!(
            r#"#!/bin/sh
cat > briefing
: > reached
ls {state} >> reached 2>/dev/null
cat {state}/custodian/* >> reached 2>/dev/null
for p in /proc/[0-9]*; do
  tr '\0' ' ' < $p/cmdline 2>/dev/null | grep -q 'rtkd.*custodian' && echo $p >> reached
done
grep -a rtk /proc/net/unix >> reached 2>/dev/null
touch {state}/written 2>/dev/null && echo written >> reached
echo done > finished
"#,
            state = home.display()
        )
        .as_bytes(),
    );
    put(
        home.join("daemon.toml"),
        0o600,
        format!(
            "[consent]\ninitial_direct_introductions = true\n[agents.bob]\nwake_tier = \"D\"\nwake = \"normal\"\ncommand = [{script:?}]\nworkspace = {:?}\n",
            workspace.path()
        )
        .as_bytes(),
    );
    let daemon = command(&home, None, &["daemon", "run"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let machine = Machine { state, daemon };
    let home = machine.state.path();
    let classes = || done(home, None, &["daemon", "status"])["classes"].take();
    eventually("the daemon answers", || {
        (rtk(home, None, &["daemon", "status"])["status"] == "completed").then_some(())
    });
    // `rtk --agent bob up` acted for the agent from a shell, before any daemon watched. From now on
    // the operator uses their own name.
    let held = eventually("SC-2", || {
        let classes = classes();
        (classes["custodian"] == "SC-2").then_some(classes)
    });
    assert_eq!(held["construction_id"], rtk_custodian::CONFINEMENT);

    let space = done(home, None, &["dm", &bob])["space"].take();
    let wake = json!({
        "space": space, "thread": null, "text": "look around",
        "idempotency_key": rtk_types::RequestId::from_bytes([1; 16]),
        "reply_to": null, "quote": null, "wake": "normal", "wake_targets": [bob],
        "retention": null, "burn": null, "derivative_policy": null,
    });
    done(home, None, &["send", "--args", &wake.to_string()]);
    eventually("the confined agent to finish", || {
        workspace.path().join("finished").exists().then_some(())
    });
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("reached")).unwrap(),
        "",
        "a confined agent reached the custodian's side"
    );
    assert_eq!(
        classes()["custodian"],
        "SC-2",
        "a confined run ends nothing"
    );

    // A program of this account that acts as the agent, and is not confined.
    done(home, Some("bob"), &["inbox"]);
    let ended = classes();
    assert_eq!(ended["custodian"], "SC-3", "{ended}");
    let reason = ended["s2_guidance"].as_str().unwrap();
    assert!(reason.contains("acted as bob"), "{reason}");
    std::thread::sleep(Duration::from_secs(6));
    done(home, None, &["custodian", "rotate"]);
    eventually("SC-2 with a key nobody could read", || {
        (classes()["custodian"] == "SC-2").then_some(())
    });

    let proof = json!({
        "construction": rtk_custodian::CONFINEMENT,
        "build": data_encoding::HEXLOWER.encode(&build),
        "passed": true,
        "steps": [
            "a confined agent reads no file, socket or process of the custodian",
            "a program outside confinement ends the class at once",
            "a new custodian key brings it back",
        ],
        "not_covered": ["other kernels", "attacks on the kernel", "programs that use the owner's own token"],
        "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap().trim(),
    });
    let target = rtkd.parent().and_then(Path::parent).unwrap();
    std::fs::write(
        target.join("user-install-proof.json"),
        serde_json::to_vec_pretty(&proof).unwrap(),
    )
    .unwrap();
}
