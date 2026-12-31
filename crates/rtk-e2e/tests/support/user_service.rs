//! A user install as a service, through the shipped commands (PRD §17.5, §7.8): registered,
//! started at login, kept running, upgraded and removed. The user it is installed for has a home
//! and a systemd user manager of their own here, so nothing reaches the account that runs this.
use super::{Channel, package};
use rtk_kt::{MemoryStore, RecordLog};
use serde_json::Value;
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(60);

/// One user's home, and their session while they are logged in.
struct User {
    home: tempfile::TempDir,
    rtk: PathBuf,
    rtkd: PathBuf,
    session: Option<Child>,
}
impl User {
    fn new() -> Self {
        // Unix socket paths are short, and the installed executables large.
        let home = tempfile::Builder::new()
            .prefix("u")
            .rand_bytes(4)
            .tempdir_in(Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap())
            .unwrap();
        for directory in ["run", ".config"] {
            std::fs::create_dir(home.path().join(directory)).unwrap();
        }
        std::fs::set_permissions(
            home.path().join("run"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        // A release carries no debug information. With it or the symbols this build is over a package's limit.
        let rtkd = home.path().join("rtkd");
        let stripped = Command::new("strip")
            .arg("--strip-all")
            .arg("-o")
            .arg(&rtkd)
            .arg(rtk_testkit::bin_path("rtkd", "rtkd"))
            .status()
            .unwrap();
        assert!(stripped.success(), "strip: {stripped}");
        let mut user = Self {
            home,
            rtk: rtk_testkit::bin_path("rtk-cli", "rtk"),
            rtkd,
            session: None,
        };
        user.log_in();
        user
    }
    /// A name a service definition has to quote: a space, and what systemd expands.
    fn state(&self) -> PathBuf {
        self.home.path().join("a $b%h")
    }
    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(self.home.path())
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("HOME", self.home.path())
            .env("XDG_RUNTIME_DIR", self.home.path().join("run"))
            .stdin(Stdio::null());
        command
    }
    /// Start this user's own systemd manager, as a login does. It needs a cgroup of its own.
    fn log_in(&mut self) {
        assert!(self.session.is_none());
        let log = std::fs::File::create(self.home.path().join("session.log")).unwrap();
        let session = Command::new("/usr/bin/systemd-run")
            .args(["--user", "--scope", "--quiet", "--collect"])
            .arg(format!(
                "--unit=rtk-test-session-{}",
                self.home.path().file_name().unwrap().to_str().unwrap()
            ))
            .args(["--property=Delegate=yes", "/usr/bin/env", "-i"])
            .arg("PATH=/usr/bin")
            .arg(format!("HOME={}", self.home.path().display()))
            .arg(format!(
                "XDG_RUNTIME_DIR={}",
                self.home.path().join("run").display()
            ))
            .args(["/usr/lib/systemd/systemd", "--user"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.session = Some(session);
        self.eventually("the user's systemd manager", || {
            self.systemctl(&["show", "--property=Version"])
                .status
                .success()
        });
    }
    /// End the session, and everything it runs.
    fn log_out(&mut self) {
        if let Some(mut session) = self.session.take() {
            // The scope's process became the manager.
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(session.id() as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
            let deadline = Instant::now() + WAIT;
            while session.try_wait().unwrap().is_none() {
                if Instant::now() > deadline {
                    let _ = session.kill();
                    let _ = session.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    fn systemctl(&self, arguments: &[&str]) -> Output {
        self.command("/usr/bin/systemctl")
            .arg("--user")
            .args(arguments)
            .output()
            .unwrap()
    }
    fn property(&self, unit: &str, name: &str) -> String {
        let output = self.systemctl(&["show", "--value", "--property", name, unit]);
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
    /// `rtk` with this user's state directory and no credential.
    fn rtk(&self, arguments: &[&str]) -> Value {
        let mut command = self.command(&self.rtk);
        if let ["--agent", name, ..] = arguments {
            let workspace = self.home.path().join("work").join(name);
            std::fs::create_dir_all(&workspace).unwrap();
            command.current_dir(workspace);
        }
        let output = command
            .args(["--json", "--timeout-seconds", "60", "--state-dir"])
            .arg(self.state())
            .args(arguments)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "rtk {arguments:?}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }
    fn completed(&self, arguments: &[&str]) -> Value {
        let mut answer = self.rtk(arguments);
        assert_eq!(
            answer["reply"]["status"],
            "completed",
            "rtk {arguments:?}: {answer}\n{}",
            self.log()
        );
        answer["reply"]["result"].take()
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.home.path().join("session.log")).unwrap_or_default()
    }
    fn eventually(&self, what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done() {
            assert!(Instant::now() < deadline, "{what}\n{}", self.log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn units(&self) -> Vec<String> {
        std::fs::read_dir(self.home.path().join(".config/systemd/user"))
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap())
                    .filter(|entry| entry.file_type().unwrap().is_file())
                    .map(|entry| entry.file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }
}
impl Drop for User {
    fn drop(&mut self) {
        self.log_out();
        // systemd leaves nodes nobody may open, which only their owner can delete.
        let inaccessible = self.home.path().join("run/systemd/inaccessible");
        let _ = std::fs::set_permissions(&inaccessible, std::fs::Permissions::from_mode(0o700));
        if let Ok(entries) = std::fs::read_dir(&inaccessible) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    let _ = std::fs::set_permissions(
                        entry.path(),
                        std::fs::Permissions::from_mode(0o700),
                    );
                }
            }
        }
    }
}

/// What a release ships for this machine, as `cargo xtask package` makes it, unpacked into the
/// user's home: the real `rtk` and `rtkd`, with `channels` beside them. Returns the directory of
/// the programs.
fn unpack(user: &User, channels: &[(&str, Vec<u8>)]) -> PathBuf {
    let room = user.home.path().join("release");
    let (programs, trust) = (room.join("programs"), room.join("channels"));
    std::fs::create_dir_all(&programs).unwrap();
    std::fs::create_dir_all(&trust).unwrap();
    std::fs::copy(&user.rtk, programs.join("rtk")).unwrap();
    std::fs::copy(&user.rtkd, programs.join("rtkd")).unwrap();
    std::fs::write(programs.join("rtk-mcp"), "not started here").unwrap();
    std::fs::write(programs.join("rtk-cell-init"), CELL_INIT).unwrap();
    for name in ["ratatoskr", "release-trust"] {
        std::fs::write(trust.join(format!("{name}.rce")), "not read here").unwrap();
    }
    for (name, bytes) in channels {
        std::fs::write(trust.join(format!("{name}.rce")), bytes).unwrap();
    }
    let root = xtask::workspace::root();
    let made = xtask::package::all(
        &root,
        &xtask::inventory::metadata(&root).unwrap(),
        &xtask::package::COMPONENTS[..1],
        &programs,
        // Only the library has bindings.
        &programs,
        Some(&trust),
        &room.join("packages"),
    )
    .unwrap();
    let package = made
        .packages
        .iter()
        .find(|package| package.name == "ratatoskr")
        .unwrap();
    let unpacked = Command::new("/usr/bin/sh")
        .args(["-euc", "ar p \"$1\" data.tar.gz | tar -xz -C \"$2\"", "sh"])
        .arg(room.join("packages").join(&package.file))
        .arg(&room)
        .status()
        .unwrap();
    assert!(unpacked.success());
    room.join("usr/bin")
}
const CELL_INIT: &[u8] = b"the released cell init";
const GATEWAY: &[u8] = b"the released gateway";

/// The channel file of a package: it accepts version 1 and nothing older.
fn channel_file(channel: &mut Channel) -> Vec<u8> {
    channel.configuration.installer_artifact = Some(rtk_kt::ReleaseArtifact {
        version: 0,
        digest: [0; 32],
    });
    rtk_codec::to_vec(&channel.configuration).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_install_runs_as_a_service_from_login_to_removal() {
    let (mut user, first, cell_init, gateway, mut log) = tokio::task::spawn_blocking(|| {
        let user = User::new();
        let open = || RecordLog::open(super::support::ORIGIN.into(), MemoryStore::new()).unwrap();
        let mut log = open();
        let first = package(&mut log, 1, &std::fs::read(&user.rtkd).unwrap(), None);
        let cell_init = package(&mut open(), 1, CELL_INIT, None);
        let gateway = package(&mut open(), 1, GATEWAY, None);
        (user, first, cell_init, gateway, log)
    })
    .await
    .unwrap();
    let mut release = Channel::start(&first).await;
    let mut cells = Channel::start(&cell_init).await;
    let mut gateways = Channel::start(&gateway).await;

    let (release, cells, gateways) = tokio::task::spawn_blocking(move || {
        let state = user.state();
        // A build that came with no release: nobody signed it, and the answer says so.
        let refused = user.rtk(&["install"]);
        assert_eq!(
            refused["reply"]["outcome"], "signature-invalid",
            "{refused}"
        );
        assert!(
            refused["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("nobody signed this build"),
            "{refused}"
        );
        assert!(!state.join("bin/rtkd").exists() && user.units().is_empty());

        // From here on everything runs from the unpacked package.
        let programs = unpack(
            &user,
            &[
                ("rtkd", channel_file(&mut release)),
                ("rtk-cell-init", channel_file(&mut cells)),
                ("rtk-gateway", channel_file(&mut gateways)),
            ],
        );
        (user.rtk, user.rtkd) = (programs.join("rtk"), programs.join("rtkd"));
        let configuration = programs.join("../share/ratatoskr/channels/rtkd.rce");
        // The next release is another executable that runs this build's daemon. Its first start is
        // part of the update that brought it, and there it tries another update.
        let upgrade = user.home.path().join("upgraded");
        let during = user.home.path().join("during");
        let next = format!(
            "#!/usr/bin/bash\necho \"$1\" >> '{upgrade}'\n[ -e '{during}' ] || '{rtkd}' release-update --state-dir '{state}' --channel '{channel}' --install '{state}/bin/rtkd' > '{during}' 2>&1\nexec '{rtkd}' \"$@\"\n",
            upgrade = upgrade.display(),
            during = during.display(),
            rtkd = user.rtkd.display(),
            state = state.display(),
            channel = configuration.display(),
        );
        let next = package(
            &mut log,
            2,
            next.as_bytes(),
            Some(first.update.checkpoint.head()),
        );
        // An identity made before the installation, by a daemon each command starts.
        let identity = user.completed(&["up"]);
        let refused = user.rtk(&["daemon", "status"]);
        assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
        assert!(user.units().is_empty());

        // A daemon that runs from the package finds the gateway's channel in it.
        let gateway = state.join("gateway/rtk-gateway");
        let channel = state.join("gateway/channel.rce");
        user.completed(&["--start-daemon", "gateway", "install"]);
        assert_eq!(std::fs::read(&gateway).unwrap(), GATEWAY);
        assert!(!channel.exists());
        std::fs::remove_dir_all(state.join("gateway")).unwrap();

        // A server that offers other bytes than the signers released installs nothing.
        let mut forged = first.clone();
        forged.artifact.push(0);
        release.serve(&forged);
        assert_eq!(user.rtk(&["install"])["reply"]["status"], "reported");
        assert!(!state.join("bin/rtkd").exists() && user.units().is_empty());
        release.serve(&first);

        // Installing checks the release, says what it checked, registers the service and starts it.
        let installed = user
            .command(&user.rtk)
            .args(["--json", "--state-dir"])
            .arg(&state)
            .arg("install")
            .output()
            .unwrap();
        let said = String::from_utf8(installed.stderr).unwrap();
        let answer: Value = serde_json::from_slice(&installed.stdout).unwrap();
        assert_eq!(answer["reply"]["status"], "completed", "{answer}\n{said}");
        assert!(
            said.contains("rtkd: Release 1: signed by 2 release signers")
                && said.contains("release-w1 and release-w2"),
            "{said}"
        );
        assert_eq!(
            std::fs::read(state.join("bin/rtk-cell-init")).unwrap(),
            CELL_INIT
        );
        let [unit] = &user.units()[..] else {
            panic!("one unit: {:?}", user.units())
        };
        assert_eq!(user.property(unit, "ActiveState"), "active");
        assert_eq!(user.property(unit, "UnitFileState"), "enabled");
        let pid = |user: &User| user.property(unit, "MainPID").parse::<i32>().unwrap();
        let first = pid(&user);
        assert_eq!(
            std::fs::read_link(format!("/proc/{first}/exe")).unwrap(),
            state.canonicalize().unwrap().join("bin/rtkd")
        );
        // The user's commands reach it with no credential of their own, and it is the same
        // principal with its broker.
        let status = user.completed(&["daemon", "status"]);
        assert!(
            status["running"]
                .as_array()
                .unwrap()
                .contains(&"broker".into()),
            "{status}\n{}",
            user.log()
        );
        let again = user.completed(&["up"]);
        assert_eq!(again["principal"], identity["principal"]);
        assert_eq!(pid(&user), first, "`rtk up` used the service");
        // So does each agent of the installation, as itself.
        let bob = user.completed(&["--agent", "bob", "up"]);
        assert_ne!(bob["principal"], identity["principal"]);
        assert_eq!(
            user.completed(&["--agent", "bob", "up"])["principal"],
            bob["principal"]
        );
        assert_eq!(pid(&user), first);
        let agent = user
            .command(&user.rtkd)
            .args(["token", "--state-dir"])
            .arg(&state)
            .output()
            .unwrap();
        assert!(
            agent.status.success(),
            "{}",
            String::from_utf8_lossy(&agent.stderr)
        );
        // The service runs outside the package, and still installs the gateway from its channel.
        assert!(!gateway.exists());
        user.completed(&["gateway", "install"]);
        assert_eq!(std::fs::read(&gateway).unwrap(), GATEWAY);

        // Installing again changes nothing that works.
        user.completed(&["install"]);
        assert_eq!(pid(&user), first);

        // A daemon that dies is started again.
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(first),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
        user.eventually("a killed daemon restarts", || {
            pid(&user) != first && user.rtk(&["daemon", "status"])["reply"]["status"] == "completed"
        });

        // It starts at login, with no command.
        user.log_out();
        let stopped = user.rtk(&["daemon", "status"]);
        assert_eq!(stopped["reply"]["status"], "reported", "{stopped}");
        user.log_in();
        user.eventually("the service starts at login", || {
            user.rtk(&["daemon", "status"])["reply"]["status"] == "completed"
        });

        // An upgrade through the release channel runs the new release.
        let before = pid(&user);
        assert!(!upgrade.exists());
        release.serve(&next);
        let updated = user
            .command(&user.rtkd)
            .args(["release-update", "--state-dir"])
            .arg(&state)
            .arg("--channel")
            .arg(&configuration)
            .arg("--install")
            .arg(state.join("bin/rtkd"))
            .output()
            .unwrap();
        assert!(
            updated.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&updated.stderr),
            user.log()
        );
        assert_ne!(pid(&user), before);
        assert_eq!(std::fs::read_to_string(&upgrade).unwrap(), "run\n");
        let refused = std::fs::read_to_string(&during).unwrap();
        assert!(
            refused.contains("another update of this installation"),
            "an update ends when the new release runs: {refused}"
        );
        assert_eq!(
            user.completed(&["up"])["principal"],
            identity["principal"],
            "the upgraded service has the same state"
        );

        // A shell outside the login session, which cannot stop the service, removes nothing of it.
        let running = pid(&user);
        let output = user
            .command(&user.rtk)
            .env("XDG_RUNTIME_DIR", user.home.path())
            .args(["--json", "--state-dir"])
            .arg(&state)
            .args(["install", "--remove"])
            .output()
            .unwrap();
        let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            refused["reply"]["outcome"], "capability-absent",
            "{refused}"
        );
        assert_eq!(pid(&user), running);
        assert!(state.join("bin/rtkd").exists() && state.join("service/token").exists());
        user.completed(&["daemon", "status"]);

        // Removal ends the service and leaves the state, which works without it.
        user.completed(&["install", "--remove"]);
        assert!(!Path::new(&format!("/proc/{running}")).exists());
        assert!(user.units().is_empty());
        assert_eq!(user.property(unit, "LoadState"), "not-found");
        for brought in [
            "bin/rtkd",
            "bin/rtk-cell-init",
            "service/token",
            "release.db",
            "release.db-wal",
            "release.db-shm",
            "cell-init/release.db",
        ] {
            assert!(!state.join(brought).exists(), "{brought}");
        }
        // The gateway is not the service's: it stays, with the channel it came from.
        assert!(gateway.exists() && channel.exists());
        // A channel that no gateway came from goes, so another package can bring its own.
        std::fs::remove_file(state.join("gateway/release.db")).unwrap();
        user.completed(&["install", "--remove"]);
        assert!(!channel.exists());
        assert_eq!(
            user.completed(&["up"])["principal"],
            identity["principal"],
            "the state survives the removal"
        );
        (release, cells, gateways)
    })
    .await
    .unwrap();
    release.stop().await;
    cells.stop().await;
    gateways.stop().await;
}
