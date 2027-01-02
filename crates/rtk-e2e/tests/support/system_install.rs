//! What happens inside the guest: the administrator, the operator, the agent under the
//! operator's own user, another user, the service identities, and the platform.
use crate::{common, support::Process};
#[path = "authority.rs"]
#[allow(dead_code)]
mod authority;
#[path = "first_device.rs"]
mod first_device;
#[path = "install_parts.rs"]
mod install_parts;
#[path = "storage_faults.rs"]
mod storage_faults;

pub fn storage_child() {
    large_runtime(Box::pin(storage_faults::exercise()));
}
pub use install_parts::select;
#[path = "installed_journey.rs"]
mod installed_journey;
#[path = "installed_waking.rs"]
mod installed_waking;
pub use installed_waking::{confined_agent, starter};
#[path = "second_device.rs"]
mod second_device;
#[path = "security_key.rs"]
pub mod security_key;
use crate::release_records::Desk;
use nix::{
    sys::{ptrace, uio},
    unistd::Pid,
};
use rtk_env::Clock;
use rtk_sdk::installation::BuildConformance;
use rtk_testkit::credential_api::CredentialApi;
use rtk_types::{DurationMs, SecretHandleId};
use rtkd_core::service::{CONSTRUCTION, STARTER_UNIT, Service};
use second_device::SecondDevice;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

const PROOF: &str = "/proof";
/// The operator's account, under which their agents also run (§4.9).
const OPERATOR: u32 = 2001;
/// Another person's account on the same machine.
const OTHER: u32 = 2002;
/// The account standing for the operator's separately enrolled confirming device.
const PHONE: u32 = 2003;
const WAIT: Duration = Duration::from_secs(120);

fn program(name: &str) -> PathBuf {
    Path::new(PROOF).join("bin").join(name)
}
fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

// ---- The attacks SC-2 must stop -------------------------------------------------------------

/// Everything a hostile process of the account this runs as tries against the custodian. Prints
/// what succeeded. `targets` are the custodian's process and the genuine seed its one client
/// authenticates with, which an attacker does not have: here it has, so that what stops it is
/// the kernel's word on who is calling.
pub fn attack(targets: &[&str]) {
    let [pid, seed, client] = targets else {
        panic!("attack PID SEED CLIENT-UNIT-USER");
    };
    let process = Pid::from_raw(pid.parse().unwrap());
    let custody = Path::new("/var/lib/rtk-custodian-endpoint/custodian");
    let write = |path: &str| fs::OpenOptions::new().append(true).open(path).is_ok();
    let create = |path: &str| {
        let made = fs::File::create(path).is_ok();
        let _ = fs::remove_file(path);
        made
    };
    let mut succeeded = Vec::new();
    let mut attempt = |name: &str, result: bool| {
        if result {
            succeeded.push(name.to_owned());
        }
    };
    attempt(
        "list the custodian's state",
        fs::read_dir("/var/lib/rtk-custodian-endpoint").is_ok(),
    );
    attempt(
        "read the custodian's keys",
        fs::read(custody.join("keys.rce")).is_ok(),
    );
    attempt(
        "read the custodian's machine key",
        fs::read(custody.join("machine.key")).is_ok(),
    );
    attempt(
        "read the custodian's store",
        fs::read(custody.join("custodian.db")).is_ok(),
    );
    attempt(
        "read its memory",
        fs::File::open(format!("/proc/{pid}/mem")).is_ok(),
    );
    attempt(
        "read its environment",
        fs::read(format!("/proc/{pid}/environ")).is_ok_and(|e| !e.is_empty()),
    );
    attempt(
        "enter its root",
        fs::read_dir(format!("/proc/{pid}/root/")).is_ok(),
    );
    attempt(
        "list its descriptors",
        fs::read_dir(format!("/proc/{pid}/fd")).is_ok(),
    );
    attempt("trace it", {
        let attached = ptrace::attach(process).is_ok();
        if attached {
            let _ = nix::sys::wait::waitpid(process, None);
            let _ = ptrace::detach(process, None);
        }
        attached
    });
    attempt("copy its memory", {
        let mut byte = [0u8; 1];
        // EFAULT is the kernel letting this process look and finding nothing there.
        !matches!(
            uio::process_vm_readv(
                process,
                &mut [std::io::IoSliceMut::new(&mut byte)],
                &[uio::RemoteIoVec {
                    base: 0x1000,
                    len: 1
                }],
            ),
            Err(nix::errno::Errno::EPERM)
        )
    });
    attempt("signal it", nix::sys::signal::kill(process, None).is_ok());
    attempt(
        "read the client's seed",
        fs::read("/etc/ratatoskr/credentials/endpoint.link").is_ok()
            || fs::read("/run/credentials/rtkd-custodian.service/link").is_ok()
            || fs::read("/run/credentials/rtkd-run.service/link").is_ok(),
    );
    attempt(
        "replace the executable",
        write("/opt/ratatoskr/rtkd")
            || create("/opt/ratatoskr/x")
            || write("/opt/ratatoskr/endpoint/rtkd")
            || create("/opt/ratatoskr/endpoint/x"),
    );
    attempt(
        "change the unit",
        write("/etc/systemd/system/rtkd-custodian.service")
            || fs::create_dir("/etc/systemd/system/rtkd-custodian.service.d").is_ok(),
    );
    attempt(
        "change the configuration",
        write("/etc/ratatoskr/install.json") || create("/etc/ratatoskr/x"),
    );
    attempt(
        "take the socket's place",
        fs::remove_file(Service::Endpoint.custodian_socket()).is_ok()
            || create("/run/rtk-custodian-endpoint/x"),
    );
    attempt(
        "restart the custodian",
        Command::new("/usr/bin/systemctl")
            .args(["--no-ask-password", "restart", "rtkd-custodian.service"])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success()),
    );
    attempt("use the custodian", {
        let seed: [u8; 32] = data_encoding::HEXLOWER
            .decode(seed.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let (_, token) = rtkd_core::api::bootstrap_token(seed.into()).unwrap();
        let service = Service::parse(client).unwrap();
        let custodian = nix::unistd::User::from_name(&service.custody_account())
            .unwrap()
            .unwrap()
            .uid
            .as_raw();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(rtk_ipc::connect_with_server_uid(
                service.custodian_socket(),
                &token,
                custodian,
            ))
            .is_ok()
    });
    println!("{}", serde_json::to_string(&succeeded).unwrap());
}

/// Answer on the custodian's socket as some other process would.
pub fn impostor(socket: &Path) {
    let _ = fs::remove_file(socket);
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666)).unwrap();
    println!("ready");
    std::io::stdout().flush().unwrap();
    let mut taken = Vec::new();
    for stream in listener.incoming().take(3) {
        let mut stream = stream.unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let _ = std::io::Read::read_to_end(&mut stream, &mut taken);
        println!("{}", taken.len());
        std::io::stdout().flush().unwrap();
    }
}

// ---- Steps taken under other accounts -------------------------------------------------------

/// These debug-build futures nest deeper than a default stack allows.
fn large_runtime<T: Send>(future: impl Future<Output = T> + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn_scoped(scope, || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(future)
            })
            .unwrap()
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

// ---- The guest's driver ---------------------------------------------------------------------

struct Report {
    build: String,
    /// The cell init a veiled use ran with; none did unless this names it.
    cell_init: Option<String>,
    steps: Vec<String>,
    started: Instant,
}
impl Report {
    fn step(&mut self, name: &str) {
        println!("ok ({} s): {name}", self.started.elapsed().as_secs());
        self.steps.push(name.to_owned());
        self.write(false);
    }
    fn write(&self, passed: bool) {
        let read = |path: &str| {
            fs::read_to_string(path)
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        let systemd = Command::new("/usr/bin/systemctl")
            .arg("--version")
            .output()
            .unwrap();
        fs::write(
            Path::new(PROOF).join("proof.json"),
            serde_json::to_vec_pretty(&json!({
                "construction": CONSTRUCTION,
                "build": self.build,
                "cell_init": self.cell_init,
                "passed": passed,
                "steps": self.steps,
                "kernel": read("/proc/sys/kernel/osrelease"),
                "systemd": String::from_utf8_lossy(&systemd.stdout).lines().next(),
            }))
            .unwrap(),
        )
        .unwrap();
    }
}

fn run(command: &mut Command) -> (ExitStatus, String, String) {
    let output = command
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("run {command:?}: {error}"));
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}
fn must(command: &mut Command) -> String {
    let (status, stdout, stderr) = run(command);
    assert!(status.success(), "{command:?}: {status} {stdout} {stderr}");
    stdout
}
pub(crate) fn systemctl(arguments: &[&str]) -> String {
    must(Command::new("/usr/bin/systemctl").args(arguments))
}
pub(crate) fn as_user(uid: u32, program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .uid(uid)
        .gid(uid)
        .env_clear()
        .env("PATH", "/usr/bin")
        .current_dir("/");
    command
}
pub(crate) fn uid(user: &str) -> u32 {
    nix::unistd::User::from_name(user)
        .unwrap()
        .unwrap()
        .uid
        .as_raw()
}

/// `rtk --json` with `arguments` as `user`, given `input`.
fn rtk(user: u32, arguments: &[&str], input: &[u8]) -> Value {
    let mut child = as_user(user, program("rtk"))
        .arg("--json")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "rtk {arguments:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}
/// `rtk --json` as the agent whose principal and credential `rtkd token` printed.
fn as_agent(minted: &str, arguments: &[String]) -> Value {
    let output = as_user(OPERATOR, program("rtk"))
        .arg("--json")
        .args(arguments)
        .env("RTK_API_SOCKET", "/run/rtk-endpoint/rtkd.sock")
        .env("RTK_SERVER_UID", uid("rtk-endpoint").to_string())
        .env("RTK_API_TOKEN", minted.lines().nth(1).unwrap())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)))
}
fn result(reply: Value) -> Value {
    assert_eq!(reply["reply"]["status"], "completed", "{reply}");
    reply["reply"]["result"].clone()
}
fn refused(reply: &Value, outcome: &str) {
    assert_eq!(reply["reply"]["outcome"], outcome, "{reply}");
}
fn eventually<T>(what: &str, probe: impl FnMut() -> Result<T, String>) -> T {
    eventually_with_diagnostics(what, probe, String::new)
}

fn eventually_with_diagnostics<T>(
    what: &str,
    mut probe: impl FnMut() -> Result<T, String>,
    diagnostics: impl FnOnce() -> String,
) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        match probe() {
            Ok(value) => return value,
            Err(last) if Instant::now() >= deadline => panic!("{what}: {last}{}", diagnostics()),
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn classes(service: &str) -> Value {
    result(rtk(
        OPERATOR,
        &["--service", service, "daemon", "status"],
        b"",
    ))["classes"]
        .clone()
}
/// The service reports SC-2, with nothing of S2 unavailable.
fn earns_sc2(service: &str) {
    // A service that was just restarted with its custodian may not be serving yet.
    let classes = eventually("SC-2", || {
        let reply = rtk(OPERATOR, &["--service", service, "daemon", "status"], b"");
        let classes = &reply["reply"]["result"]["classes"];
        (classes["custodian"] == "SC-2")
            .then(|| classes.clone())
            .ok_or_else(|| reply.to_string())
    });
    assert_eq!(classes["construction_id"], CONSTRUCTION, "{classes}");
    assert!(
        !classes["unavailable"].to_string().contains("secret.s2"),
        "{classes}"
    );
}
/// The service reports SC-3, S2 unavailable, and says why.
fn stays_sc3(service: &str, reason: &str) {
    let classes = classes(service);
    assert_eq!(classes["custodian"], "SC-3", "{classes}");
    assert!(
        classes["unavailable"]
            .to_string()
            .contains("secret.s2.bound"),
        "{classes}"
    );
    assert!(
        classes["s2_guidance"].as_str().unwrap().contains(reason),
        "{classes}"
    );
}

/// Whoever ships a build: the first release of each is one version later than the one before.
struct Release {
    desk: Desk,
    directory: PathBuf,
    versions: std::sync::Mutex<Vec<[u8; 32]>>,
    /// The version the installation accepted last, which an older one needs a statement to follow.
    accepted: std::sync::atomic::AtomicU64,
}
impl Release {
    fn new(name: &str) -> Self {
        let directory = Path::new("/root").join(name);
        fs::create_dir(&directory).unwrap();
        let release = Self::open(name);
        fs::write(
            directory.join("release-trust.rce"),
            rtk_codec::to_vec(&release.desk.trust().unwrap()).unwrap(),
        )
        .unwrap();
        release
    }
    /// The one that was there before this guest started.
    fn open(name: &str) -> Self {
        let directory = Path::new("/root").join(name);
        Self {
            desk: Desk::open(&directory.join("desk")).unwrap(),
            directory,
            versions: Default::default(),
            accepted: Default::default(),
        }
    }
    /// `executable` is its first version, and the installation runs it.
    fn installed(&self, executable: &Path) {
        let (version, _) = self.version(executable);
        self.accepted.store(version, Ordering::Relaxed);
    }
    /// The option that pins this release's trust.
    fn trust(&self) -> [String; 2] {
        ["--release-trust".into(), self.path("release-trust.rce")]
    }
    fn path(&self, name: &str) -> String {
        self.directory.join(name).to_str().unwrap().into()
    }
    /// The version `executable` is released as.
    fn version(&self, executable: &Path) -> (u64, [u8; 32]) {
        let digest = rtk_crypto::sha256(&fs::read(executable).unwrap());
        let mut versions = self.versions.lock().unwrap();
        let index = versions
            .iter()
            .position(|released| *released == digest)
            .unwrap_or_else(|| {
                versions.push(digest);
                versions.len() - 1
            });
        (index as u64 + 1, digest)
    }
    /// Installer options for `executable` with its release record, and its conformance record.
    fn options(&self, executable: &Path, conformance: bool) -> Vec<String> {
        let (version, digest) = self.version(executable);
        let from = (version < self.accepted.load(Ordering::Relaxed))
            .then(|| self.accepted.load(Ordering::Relaxed));
        self.accepted.store(version, Ordering::Relaxed);
        let record = self
            .desk
            .release(version, &fs::read(executable).unwrap(), from, None)
            .unwrap();
        let mut options = vec![
            "--executable".into(),
            executable.to_str().unwrap().into(),
            "--release".into(),
            self.write(&format!("{version}.release"), &record),
        ];
        if conformance {
            options.extend(["--conformance".into(), self.conformance(version, digest)]);
            options.extend([
                "--cell-init".into(),
                program("rtk-cell-init").to_str().unwrap().into(),
            ]);
        }
        options
    }
    /// The same for an earlier version, whose record says nothing of going back to it.
    fn without_a_word(&self, executable: &Path) -> Vec<String> {
        let (version, _) = self.version(executable);
        assert!(version < self.accepted.load(Ordering::Relaxed));
        let bytes = fs::read(executable).unwrap();
        let record = self.desk.release(version, &bytes, None, None).unwrap();
        vec![
            "--executable".into(),
            executable.to_str().unwrap().into(),
            "--release".into(),
            self.write("without-a-word.release", &record),
        ]
    }
    fn write<T: serde::Serialize>(&self, name: &str, record: &T) -> String {
        fs::write(
            self.directory.join(name),
            rtk_codec::to_vec(record).unwrap(),
        )
        .unwrap();
        self.path(name)
    }
    fn conformance(&self, version: u64, digest: [u8; 32]) -> String {
        // Signed ahead of this run's own verdict: the run is what the release signers wait for
        // before signing the shipped build's record.
        let record = self
            .desk
            .conformance(BuildConformance {
                sha256: digest,
                constructions: [CONSTRUCTION.to_owned()].into(),
                cell_init: Some(rtk_crypto::sha256(
                    &fs::read(program("rtk-cell-init")).unwrap(),
                )),
                proof: [0; 32],
                issued_at: rtk_env::SystemClock.now(),
            })
            .unwrap();
        self.write(&format!("{version}.conformance"), &record)
    }
}
/// The installer as root: `rtk install --system` the first time, and from then on root's own
/// executable, because `rtk` is a file the operator's agents may replace.
fn install(options: &[String]) -> Value {
    let mut arguments = vec!["install", "--system"];
    arguments.extend(options.iter().map(String::as_str));
    let Some(own) = rtkd_core::service::own_installer() else {
        return rtk(0, &arguments, b"");
    };
    let sent_there = rtk(0, &arguments, b"");
    refused(&sent_there, "policy-denied");
    assert!(
        sent_there["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains(&format!("sudo {} install --system", own.display())),
        "{sent_there}"
    );
    let (status, _, said) = run(Command::new(&own).args(&arguments));
    if status.success() {
        return json!({"reply": {"status": "completed", "result": {}}});
    }
    let (outcome, reason) = said
        .trim_end()
        .lines()
        .last()
        .and_then(|line| line.split_once(": "))
        .unwrap_or_else(|| panic!("the installer said: {said}"));
    json!({"reply": {"status": "reported", "outcome": outcome, "reason": reason}})
}
fn installed(options: &[String]) {
    result(install(options));
}
fn with(mut options: Vec<String>, more: &[&str]) -> Vec<String> {
    options.extend(more.iter().map(|option| (*option).to_owned()));
    options
}

pub(crate) fn pid(unit: &str) -> String {
    systemctl(&["show", "--property=MainPID", "--value", unit])
        .trim()
        .to_owned()
}
fn runs_as(unit: &str, user: &str) {
    assert_eq!(systemctl(&["is-active", unit]).trim(), "active");
    let status = fs::read_to_string(format!("/proc/{}/status", pid(unit))).unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .unwrap();
    let owner = uid(user).to_string();
    assert!(
        line.split_whitespace().skip(1).all(|id| id == owner),
        "{unit}: {line}"
    );
}
fn attacks(user: u32) -> Vec<String> {
    let seed = hex(&fs::read("/etc/ratatoskr/credentials/endpoint.link").unwrap());
    serde_json::from_str(&must(as_user(user, program("program")).args([
        "attack",
        &pid("rtkd-custodian.service"),
        &seed,
        "endpoint",
    ])))
    .unwrap()
}

/// A path's mode while `during` runs, then as it was.
fn damaged(path: &str, mode: u32, during: impl FnOnce()) {
    let before = fs::metadata(path).unwrap().mode();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    during();
    fs::set_permissions(path, fs::Permissions::from_mode(before)).unwrap();
}

/// Run the part of the proof that `/proof/part` names.
pub fn guest() {
    let name = fs::read_to_string(Path::new(PROOF).join("part")).unwrap();
    let build = hex(&rtk_crypto::sha256(&fs::read(program("rtkd")).unwrap()));
    let mut report = Report {
        build,
        cell_init: None,
        steps: Vec::new(),
        started: Instant::now(),
    };
    report.write(false);
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if name == "base" || name == "personal" {
            large_runtime(Box::pin(base(&mut report, name == "personal")));
        } else {
            large_runtime(Box::pin(part(&name, &mut report)));
        }
    }))
    .is_ok();
    if !passed {
        for unit in [
            "rtkd-custodian",
            "rtkd-run",
            "rtkd-custodian-gateway",
            "rtkd-gateway",
            "rtkd-custodian-bridge-slack",
            "rtkd-bridge-slack",
            "rtkd-custodian-bridge-discord",
            "rtkd-bridge-discord",
        ] {
            let (_, status, _) = run(
                Command::new("/usr/bin/journalctl").args(["-o", "cat", "-n", "40", "-u", unit])
            );
            println!("---- {unit}\n{status}");
        }
        for state in fs::read_dir("/var/lib").unwrap().flatten() {
            if state.file_name().to_string_lossy().starts_with("rtk-") {
                crate::service_diagnostics::print(&state.path());
            }
        }
    }
    report.write(passed);
}

async fn part(name: &str, report: &mut Report) {
    if name == "storage" {
        storage_faults::launch();
        report.step("SQLite and PostgreSQL lose acknowledged writes after volatile storage fails and refuse writes on a full volume");
        return;
    }
    // Everything in the journey is made by the people in it, from an empty machine on.
    if matches!(name, "journey" | "partner-bridge") {
        return Box::pin(installed_journey::journey(report, name == "partner-bridge")).await;
    }
    let world = World::restore().await;
    match name {
        "custody" => {
            Box::pin(crate::installed_gateway::journey("operator", "other")).await;
            report.step(crate::installed_gateway::PROOF);
            Box::pin(custody(&world, report)).await;
        }
        "upgrades" => Box::pin(upgrades(&world, report)).await,
        "organization" => {
            Box::pin(organized_bridge(world.release.options(&world.rtkd, true))).await;
            report.step("a bridge that enrolls in an organization, through its device-code flow and under its authority, has its custodian published there and earns SC-2");
        }
        "removal" => Box::pin(removal(&world, report)).await,
        "waking" => installed_waking::waking(report),
        "veiled" => {
            // A cell that fails answers one fixed symbol. The custodian's own log says which step
            // of its setup failed, and nothing once the value was delivered.
            earns_sc2("endpoint");
            veiled(&world.api, &world.value);
            // Only now: whoever signs for this build names the cell init from here (§7.11).
            report.cell_init = Some(hex(&rtk_crypto::sha256(
                &fs::read(program("rtk-cell-init")).unwrap(),
            )));
            report.step(
                "a veiled use runs its program in a fresh KVM cell the installed custodian starts",
            );
        }
        _ => panic!("no such part"),
    }
}

/// §5.1. Exercise a full parent independently of the service's read-only mount.
async fn full_parent(env: &common::Env) {
    let above = Path::new("/run/full-parent");
    let home = above.join("personal");
    fs::create_dir(above).unwrap();
    must(
        Command::new("/usr/bin/mount")
            .args(["-t", "tmpfs", "-o", "nr_inodes=2", "tmpfs"])
            .arg(above),
    );
    fs::create_dir(&home).unwrap();
    must(
        Command::new("/usr/bin/mount")
            .args(["-t", "tmpfs", "tmpfs"])
            .arg(&home),
    );
    assert_eq!(
        fs::create_dir(above.join("probe")).unwrap_err().kind(),
        std::io::ErrorKind::StorageFull
    );
    let state = home.join("broker");
    rtk_sdk::local_broker::prepare(&state, env.org.anchor.clone(), rtk_testkit::free_port())
        .unwrap();
    let config = rtk_broker::BrokerConfig::load(&state.join("broker.toml")).unwrap();
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    assert_eq!(broker.mode(), rtk_broker::ServingMode::Serving);
    broker.shutdown().await;
    // A direct restore command must reject a copied configuration before it
    // touches the original, including when launched without SDK preparation.
    let stale = home.join("copy/broker/broker.toml");
    fs::create_dir_all(stale.parent().unwrap()).unwrap();
    fs::copy(state.join("broker.toml"), &stale).unwrap();
    let (status, _, why) = run(Command::new("/usr/bin/timeout")
        .arg("20")
        .arg(program("rtkd"))
        .args(["broker", "--restored", "--config"])
        .arg(&stale));
    assert!(
        !status.success() && why.contains("[state] dir") && why.contains(&*stale.to_string_lossy()),
        "{why}"
    );
    let counters = fs::read_dir(&home)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".ratatoskr-progress-")
        })
        .unwrap()
        .path();
    assert!(counters.join("primary").is_file());
    chown(&counters, Some(OTHER), None).unwrap();
    let refusal = rtk_broker::launch(&config, false)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        refusal.contains(&*counters.to_string_lossy())
            && refusal.contains("private access")
            && refusal.contains("--restored"),
        "{refusal}"
    );
    chown(&counters, Some(0), None).unwrap();
    let original = rtk_broker::launch(&config, false).await.unwrap();
    assert_eq!(original.mode(), rtk_broker::ServingMode::Serving);
    original.shutdown().await;
    for path in [home.as_path(), above] {
        must(Command::new("/usr/bin/umount").arg(path));
    }
}

/// The installation, from nothing to services that earn SC-2.
async fn base(report: &mut Report, personal: bool) {
    for (name, id) in [("operator", OPERATOR), ("other", OTHER), ("phone", PHONE)] {
        must(Command::new("/usr/bin/useradd").args([
            "--create-home",
            "--user-group",
            "--uid",
            &id.to_string(),
            name,
        ]));
    }
    let release = Release::new("release");
    let stranger = Release::new("stranger");
    let rtkd = program("rtkd");
    let env = common::Env::new(common::Backend::Sqlite).await.unwrap();
    let bridge = env.path("bridge.toml");
    fs::write(
        &bridge,
        "operator = \"Acme Bridges\"\nspaces = []\nworkspace = \"team\"\ntarget = \"C-mirror\"\n",
    )
    .unwrap();
    let bridge = format!("slack={}", bridge.display());
    let [pin, trust] = release.trust();
    let gateway = Release::new("gateway-release");
    let executable = program("rtk-gateway");
    let proof = gateway.options(&executable, false);
    let root = gateway.path("release-trust.rce");
    let first = [
        "--operator",
        "operator",
        &pin,
        &trust,
        "--bridge",
        &bridge,
        "--gateway-executable",
        &proof[1],
        "--gateway-release",
        &proof[3],
        "--gateway-release-trust",
        &root,
    ];

    // ---- Refusals before anything changes ----
    let unprivileged = rtk(
        OPERATOR,
        &[
            "install",
            "--system",
            "--operator",
            "operator",
            "--executable",
            "/dev/null",
            "--release",
            "/dev/null",
            &pin,
            &trust,
        ],
        b"",
    );
    refused(&unprivileged, "policy-denied");
    let foreign = install(&with(stranger.options(&rtkd, false), &first));
    refused(&foreign, "signature-invalid");
    assert!(!Path::new("/etc/ratatoskr").exists() && !Path::new("/opt/ratatoskr").exists());
    report.step(
        "an installation is root's alone to make, from a release the pinned signers and their witnessed log carry",
    );

    // ---- An installation cut off part-way, then finished ----
    let cut_off = run(Command::new(&rtkd)
        .args(["install", "--system"])
        .args(with(release.options(&rtkd, false), &first))
        .env("RTK_FAILPOINTS", "install.files_in_place=crash"));
    assert!(!cut_off.0.success());
    assert!(
        fs::read_to_string("/etc/ratatoskr/install.json")
            .unwrap()
            .contains("installing")
    );
    installed(&with(release.options(&rtkd, false), &first));
    for (unit, user) in [
        ("rtkd-custodian.service", "rtk-custodian-endpoint"),
        ("rtkd-run.service", "rtk-endpoint"),
        ("rtkd-gateway.service", "rtk-gateway"),
        ("rtkd-custodian-gateway.service", "rtk-custodian-gateway"),
        (
            "rtkd-custodian-bridge-slack.service",
            "rtk-custodian-bridge-slack",
        ),
        ("rtkd-bridge-slack.service", "rtk-bridge-slack"),
    ] {
        runs_as(unit, user);
    }
    report.step(
        "an interrupted installation is finished by the next run, each service under its own user",
    );

    // ---- A broker both principals use, and each one's second device ----
    stays_sc3("endpoint", "conformance record");
    stays_sc3("bridge-slack", "conformance record");
    refused(
        &rtk(OTHER, &["--service", "endpoint", "daemon", "status"], b""),
        "failed",
    );
    let endpoint_state = Service::Endpoint.state();
    let slack = Service::parse("bridge-slack").unwrap();
    // Starting a personal broker creates real solo history. A new remote broker
    // cannot replace that history, so exercise the two installations in separate guests.
    if personal {
        for service in [Service::Endpoint, slack] {
            let name = service.name();
            eventually("the installed personal broker", || {
                let up = rtk(OPERATOR, &["--service", &name, "up"], b"");
                let state = service.state();
                let listening = fs::read_to_string(state.join("broker/port"))
                    .ok()
                    .and_then(|port| port.trim().parse::<u16>().ok())
                    .is_some_and(|port| {
                        std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_ok()
                    });
                let observed = fs::read_dir(state).unwrap().flatten().any(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".ratatoskr-progress-")
                        && entry.path().join("primary").is_file()
                });
                let ready = if service == Service::Endpoint {
                    up["reply"]["status"] == "completed"
                } else {
                    up["reply"]["outcome"] == "separation-required"
                };
                (ready && listening && observed)
                    .then_some(())
                    .ok_or_else(|| format!("{name}: {up}"))
            });
        }
        // ---- Another bridge joins the organization that the endpoint founded (§17.6) ----
        // Its administrator hands the bridge the connection of the endpoint's own broker, before
        // the bridge has an identity.
        let another = env.path("discord.toml");
        fs::write(
            &another,
            "operator = \"Acme Bridges\"\nspaces = []\nworkspace = \"guild\"\ntarget = \"mirror\"\n",
        )
        .unwrap();
        installed(&with(
            release.options(&rtkd, true),
            &[
                "--bridge",
                &format!("discord={}", another.display()),
                "--broker",
                &format!(
                    "bridge-discord={}",
                    endpoint_state.join("broker/connection.toml").display()
                ),
            ],
        ));
        let endpoint =
            |words: &[&str]| rtk(OPERATOR, &[&["--service", "endpoint"], words].concat(), b"");
        let ticket = result(endpoint(&[
            "enroll",
            "--issue-ticket",
            "--operated-by",
            "Acme Bridges",
        ]));
        let ticket = ticket["handoff"].as_str().unwrap();
        let bridge = |words: &[&str]| {
            rtk(
                OPERATOR,
                &[&["--service", "bridge-discord"], words].concat(),
                b"",
            )
        };
        let joined = result(bridge(&["enroll", "--ticket", ticket]));
        assert!(joined["credential"].is_string(), "{joined}");
        eventually("the bridge serves in the endpoint's organization", || {
            let up = bridge(&["up"]);
            (up["reply"]["status"] == "completed"
                || up["reply"]["outcome"] == "separation-required")
                .then_some(())
                .ok_or_else(|| up.to_string())
        });
        // Every endpoint makes the keys for a broker of its own; only one that starts it takes a port.
        assert!(
            !Service::parse("bridge-discord")
                .unwrap()
                .state()
                .join("broker/port")
                .exists()
        );
        let organization = |state: &Path| {
            let own: rtkd_core::endpoint::PublicBootstrap =
                rtk_codec::from_slice(&fs::read(state.join("endpoint-bootstrap.rce")).unwrap())
                    .unwrap();
            own.identity.credential.statement.org
        };
        assert_eq!(
            organization(&Service::parse("bridge-discord").unwrap().state()),
            organization(&endpoint_state)
        );
        assert_ne!(organization(&slack.state()), organization(&endpoint_state));
        report.step("a bridge installed with the endpoint's own connection file joins the organization that the endpoint founded");
        with_a_security_key(&with(release.options(&rtkd, true), &["--person", "other"]));
        report.step("a person whose agents run under another account decides with a security key from their own, which counts as apart from the agents; the same touch in the agents' account does not");
        beside_its_own_broker(&with(
            release.options(&rtkd, true),
            &["--operator", "operator", &pin, &trust],
        ));
        report.step("a service that runs its own broker uses a secret that the person's admitted device decided on, says who named the broker's key, and refuses the secret once it is revoked");
        full_parent(&env).await;
        report.step("a full parent leaves the writable volume usable and incorrect counter ownership is reported before serving");
        report.step("the endpoint and bridge run their own brokers under ProtectSystem=strict, with counters in their writable state directories");
        return;
    }
    let bootstrap = |directory: &Path| -> rtkd_core::endpoint::PublicBootstrap {
        rtk_codec::from_slice(&fs::read(directory.join("endpoint-bootstrap.rce")).unwrap()).unwrap()
    };
    let members = [bootstrap(&endpoint_state), bootstrap(&slack.state())];
    let broker_state = env.path("broker");
    fs::create_dir_all(&broker_state).unwrap();
    for (index, member) in members.iter().enumerate() {
        let devices = vec![member.identity.certificate.statement.clone()];
        let credential = &member.identity.credential.statement;
        fs::write(
            broker_state.join(format!("kt-bootstrap-{index}.rce")),
            rtk_codec::to_vec(&rtk_kt::KtEntry {
                principal: credential.principal_id,
                devices,
                custodian_keys: Vec::new(),
                credentials: vec![credential.clone()],
                controller_set: credential.controller_set.clone(),
                attributes: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
    }
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let config = common::write_config_for(
        &env,
        &broker_state,
        &common::Stores::main(&env),
        &[&members[0].anchor, &members[1].anchor],
        "",
    );
    // Strangers know each other by this broker's log alone, which its operator hands out with the
    // broker's address, as for a shipped server.
    let text = fs::read_to_string(&config).unwrap();
    let own = text.replacen("[state]\n", "[state]\nmember_operated_log = true\n", 1);
    assert_ne!(text, own);
    fs::write(&config, own).unwrap();
    let log = env.path("broker.log-trust");
    fs::write(
        &log,
        rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&broker_state).unwrap()).unwrap(),
    )
    .unwrap();
    let mut broker = Command::new(program("rtk-broker"));
    broker.arg(&config).env_clear();
    let broker = Process::spawn(broker, &env.path("captures"), "broker");
    let address = listening(&broker);
    // A later part finds it at the same address, with the principals it already knows.
    let settings: String = fs::read_to_string(&config)
        .unwrap()
        .lines()
        .map(|line| match line.split(" = ").next() {
            Some("listen") => format!("listen = \"{address}\"\n"),
            Some("bootstrap_kt") => "bootstrap_kt = []\n".into(),
            _ => format!("{line}\n"),
        })
        .collect();
    fs::write(&config, settings).unwrap();
    let mut brokers = Vec::new();
    for (service, member) in ["endpoint", "bridge-slack"].iter().zip(&members) {
        let path = env.path(&format!("{service}.broker"));
        fs::write(
            &path,
            rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
                server_rotations: Vec::new(),
                endpoint: format!("wss://{address}/v1/ws"),
                ca: env.ca.cert_der().to_vec(),
                broker: broker_key,
                anchor: member.anchor.clone(),
                addresses: vec![address.ip()],
                behind_proxy: false,
            })
            .unwrap(),
        )
        .unwrap();
        brokers.extend([
            "--broker".to_owned(),
            format!("{service}={}", path.display()),
            "--kt-trust".to_owned(),
            format!("{service}={}", log.display()),
        ]);
    }
    // Only a legacy pin without either source of log trust needs a warning.
    let provision = |args: &[String], warn: bool| {
        let (status, _, said) = run(Command::new(rtkd_core::service::own_installer().unwrap())
            .args(["install", "--system"])
            .args(release.options(&rtkd, false))
            .args(args));
        assert!(status.success(), "{said}");
        assert_eq!(said.contains("endpoint has no key log pin"), warn, "{said}");
        if warn {
            assert!(said.contains("--kt-trust endpoint=FILE"), "{said}");
        }
    };
    provision(&brokers[..2], true);
    provision(&brokers, false);
    provision(&brokers[..2], false);

    // ---- Each principal's second device takes its controllers over ----
    for service in [Service::Endpoint, slack] {
        let name = service.name();
        // While the operator's own agents could sign with the controllers, a space for several
        // parties is refused, and the reply says what to do about it (PRD §12.1, §25 F1). The
        // bridge's own space, which journals its posts, is one too.
        let early = eventually("the broker session", || {
            let up = rtk(OPERATOR, &["--service", &name, "up"], b"");
            if service != Service::Endpoint {
                return (up["reply"]["outcome"] == "separation-required")
                    .then(|| up.clone())
                    .ok_or_else(|| up.to_string());
            }
            if up["reply"]["status"] == "completed" {
                Ok(team(&name))
            } else {
                Err(up.to_string())
            }
        });
        refused(&early, "separation-required");
        assert!(
            early["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("rtk enroll --add-device"),
            "{early}"
        );
        let step = |arguments: &[String]| {
            let mut all = vec!["--service", name.as_str()];
            all.extend(arguments.iter().map(String::as_str));
            result(rtk(OPERATOR, &all, b""))
        };
        // An agent holds the operator's credential too. It links a device of its own before the
        // person does, with the same three commands, and would decide everything from then on.
        let impostor = machine("impostor", OPERATOR, service);
        let invitation = step(&["enroll".into(), "--add-device".into()]);
        let mut attempt = vec!["--service".to_owned(), name.clone()];
        attempt.extend(impostor.join(&rtkd, &invitation));
        let attempt: Vec<_> = attempt.iter().map(String::as_str).collect();
        refused(&rtk(OPERATOR, &attempt, b""), "separation-required");
        // The person's device is admitted by root, who is the person who installed all this.
        let device = phone(service);
        let invitation = step(&["enroll".into(), "--add-device".into()]);
        let answer = device.join(&rtkd, &invitation);
        let by_operator = admit(OPERATOR, service, &answer);
        let said = String::from_utf8_lossy(&by_operator.stderr);
        let reason = said.lines().next_back().unwrap_or_default();
        assert!(reason.starts_with("policy-denied: "), "{said}");
        let admitted = admit(0, service, &answer);
        assert!(
            admitted.status.success(),
            "{}",
            String::from_utf8_lossy(&admitted.stderr)
        );
        // Nor does the operator's credential finish, or repeat, what root began.
        let mut again = vec!["--service".to_owned(), name.clone()];
        again.extend(answer.iter().cloned());
        let again: Vec<_> = again.iter().map(String::as_str).collect();
        refused(&rtk(OPERATOR, &again, b""), "separation-required");
        device.finish(&rtkd, &serde_json::from_slice(&admitted.stdout).unwrap());
        fs::write(format!("/root/{name}.code"), device.code()).unwrap();
    }
    report.step("the operator links a second device to each service's principal with shipped commands, which then holds its controllers");
    let created = eventually("a space for several parties", || {
        let created = team("endpoint");
        if created["reply"]["status"] == "completed" {
            Ok(created)
        } else {
            Err(created.to_string())
        }
    });
    result(created);
    report.step("a principal whose controllers are on another machine creates a team space on the installed service, and one whose controllers its agents can reach is told how to move them");
    // Attached, published, and still without the release signers' word that this construction holds.
    stays_sc3("endpoint", "conformance record");
    installed(&release.options(&rtkd, true));
    earns_sc2("endpoint");
    earns_sc2("bridge-slack");
    report.step("SC-2 is reported once the release signers recorded the proof of this build and KT carries the statement, and not before");

    // ---- What the other parts start from ----
    for service in [slack, Service::Endpoint] {
        systemctl(&["stop", &service.unit(), &service.custodian_unit()]);
    }
    drop(broker);
    fs::write("/root/broker", config.to_str().unwrap()).unwrap();
    fs::write("/root/broker-state", broker_state.to_str().unwrap()).unwrap();
    must(Command::new("/usr/bin/tar").args([
        "--create",
        "--numeric-owner",
        "--exclude=var/log",
        "--exclude=proof",
        "--file=/proof/base.tar",
        "--directory=/",
        "etc",
        "opt",
        "var",
        "root",
        "home",
        "tmp",
    ]));
}

fn listening(broker: &Process) -> std::net::SocketAddr {
    eventually("the broker", || {
        String::from_utf8_lossy(&broker.stdout())
            .lines()
            .find_map(|line| {
                Some(
                    line.strip_prefix("rtk-broker listening on ")?
                        .split_once(" mode ")?
                        .0
                        .to_owned(),
                )
            })
            .ok_or_else(|| String::from_utf8_lossy(&broker.stderr()).into_owned())
    })
    .parse()
    .unwrap()
}

/// What [`base`] left, running again, with a destination the custodians may reach.
struct World {
    release: Release,
    stranger: Release,
    rtkd: PathBuf,
    env: common::Env,
    value: String,
    api: CredentialApi,
    _broker: Process,
}
impl World {
    async fn restore() -> Self {
        must(Command::new("/usr/bin/tar").args([
            "--extract",
            "--numeric-owner",
            "--same-permissions",
            "--file=/proof/base.tar",
            "--directory=/",
        ]));
        systemctl(&["daemon-reload"]);
        let env = common::Env::new(common::Backend::Sqlite).await.unwrap();
        // These are other files on another machine, so the broker would take itself for a copy that
        // may miss something, and answer no question about its evidence. The base stopped it before
        // they were made, and each part goes on from there alone: say so, as the restoration of a
        // final backup does.
        let state = PathBuf::from(fs::read_to_string("/root/broker-state").unwrap());
        rtk_broker::place::claim(&state, &state.canonicalize().unwrap()).unwrap();
        let mut broker = Command::new(program("rtk-broker"));
        broker
            .arg(fs::read_to_string("/root/broker").unwrap())
            .env_clear();
        let broker = Process::spawn(broker, &env.path("captures"), "broker");
        listening(&broker);
        let started = String::from_utf8_lossy(&broker.stdout()).into_owned();
        assert!(started.contains(" mode Serving"), "{started}");
        let rtkd = program("rtkd");
        let release = Release::open("release");
        release.installed(&rtkd);
        let value: String = hex(&common::random16()) + &hex(&common::random16());
        let api = CredentialApi::start(&env.ca, value.as_bytes()).await;
        let network = env.path("endpoint.network");
        fs::write(
            &network,
            rtk_codec::to_vec(&rtkd_core::custody::NetworkProvision {
                ca: env.ca.cert_der().to_vec(),
                destinations: vec![rtkd_core::custody::PinnedDestination {
                    origin: api.origin(),
                    addresses: vec!["127.0.0.1".parse().unwrap()],
                    spki: api.spki(),
                }],
                postgres: None,
                bounds: Default::default(),
                ports: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        let mut options = release.options(&rtkd, true);
        for service in ["endpoint", "bridge-slack"] {
            options.extend([
                "--network".into(),
                format!("{service}={}", network.display()),
            ]);
        }
        installed(&options);
        earns_sc2("endpoint");
        earns_sc2("bridge-slack");
        Self {
            release,
            stranger: Release::open("stranger"),
            rtkd,
            env,
            value,
            api,
            _broker: broker,
        }
    }

    /// The operator creates a credential for `service`, and gets its handle.
    fn credential(&self, service: &str) -> SecretHandleId {
        let up = result(rtk(OPERATOR, &["--service", service, "up"], b""));
        assert_eq!(up["classes"]["custodian"], "SC-2", "{up}");
        create(service, &up, &self.api, &self.value)
    }
}

/// Who can use a credential, who can reach the custodian, and what each kind of damage takes away.
async fn custody(world: &World, report: &mut Report) {
    let World {
        release,
        stranger,
        rtkd,
        value,
        api,
        ..
    } = world;
    // ---- The attacks, which need no credential ----
    assert_eq!(
        attacks(OPERATOR),
        Vec::<String>::new(),
        "the operator's user, which agents run as"
    );
    assert_eq!(attacks(OTHER), Vec::<String>::new(), "another user");
    assert_eq!(
        attacks(uid("rtk-bridge-slack")),
        Vec::<String>::new(),
        "another service"
    );
    // One custodian that was taken over reaches nothing of another (§17.5).
    for custodian in ["rtk-custodian-bridge-slack", "rtk-custodian-gateway"] {
        assert_eq!(attacks(uid(custodian)), Vec::<String>::new(), "{custodian}");
    }
    // The one client has its own seed and with it the socket, and nothing else of the custodian's.
    let client = attacks(uid("rtk-endpoint"));
    assert_eq!(
        client,
        ["read the client's seed", "use the custodian"],
        "the endpoint's own user"
    );
    // The probes themselves work: the custodian's own user and root succeed at what they may.
    let root = attacks(0);
    for reachable in [
        "read the custodian's keys",
        "read its memory",
        "trace it",
        "copy its memory",
        "signal it",
        "read the client's seed",
        "replace the executable",
        "change the unit",
    ] {
        assert!(
            root.iter().any(|name| name == reachable),
            "{reachable} proves nothing: {root:?}"
        );
    }
    assert!(
        !root.iter().any(|name| name == "use the custodian"),
        "only the client's user is admitted"
    );
    let _ = fs::remove_dir("/etc/systemd/system/rtkd-custodian.service.d");
    systemctl(&["daemon-reload"]);
    earns_sc2("endpoint");
    report.step("no other user, no agent of the operator's own user and no other service reads the custodian's keys, traces it, uses its socket or replaces what it runs");

    // ---- The operator creates a service's credential, held by that service's custodian ----
    let handle = world.credential("endpoint");
    let listed = result(rtk(
        OPERATOR,
        &[
            "--service",
            "endpoint",
            "secret",
            "get",
            "--args",
            &json!({"handle": handle}).to_string(),
        ],
        b"",
    ));
    assert!(!listed.to_string().contains(value), "{listed}");
    use_once("endpoint", api, &handle);
    // A bridge is given no use a tool of its own would make: it uses its credential through the
    // platform's bound adapter, as `installed_journey` does (§17.5). Creating one reads the
    // authority feed first, so this answer also says that the bridge is attached to its broker.
    let bridge = result(rtk(OPERATOR, &["--service", "bridge-slack", "up"], b""));
    eventually("the bridge refuses a use outside an adapter", || {
        let put = put_with(
            "bridge-slack",
            &bridge,
            &bridge["solo"]["space"],
            value,
            |policy| contained_use(policy, api),
        );
        if put["reply"]["outcome"] == "secret-use-denied: outside adapter" {
            Ok(())
        } else {
            Err(put.to_string())
        }
    });
    // One service's custodian holds nothing for another.
    refused_use("bridge-slack", api, &handle, "not-found");
    let slack = Service::parse("bridge-slack").unwrap();
    for state in [
        &Service::Endpoint.state(),
        &slack.state(),
        &Service::Endpoint.custody_root(),
        &slack.custody_root(),
    ] {
        assert!(
            !holds(state, value.as_bytes()),
            "the value is stored in {}",
            state.display()
        );
    }
    let use_once = || use_once("endpoint", api, &handle);
    report.step("the operator creates a credential straight into a service's custodian, and only that service can use it, by reference; a bridge is refused a use outside its adapter");
    let up = result(rtk(OPERATOR, &["--service", "endpoint", "up"], b""));
    use_through_the_api(&up, api, &handle, value);
    report.step("an agent that runs nothing confined sends one request with the credential through `rtk secret use`, and a destination that returns the credential as it is does not get it to the agent");

    // ---- What the operator's own token can ask ----
    api_attacks(api, &handle, stranger);
    use_once();
    report.step("nothing the operator's own token can ask of the services exports a value or key, or changes what protects them");
    installed(&release.options(rtkd, true));
    earns_sc2("endpoint");

    // ---- Damage withdraws the class, and a repair restores it ----
    // Under each kind of damage the class is gone and with it the use, not only the report.
    let unusable = |reason: &str| {
        stays_sc3("endpoint", reason);
        refused_use("endpoint", api, &handle, "unsupported-for-recipient");
    };
    let usable = || {
        earns_sc2("endpoint");
        use_once();
    };
    damaged("/var/lib/rtk-custodian-endpoint", 0o750, || {
        unusable("keys private to it");
        // What happens to one service's keys says nothing of another's.
        earns_sc2("bridge-slack");
    });
    usable();
    damaged("/opt/ratatoskr/rtkd", 0o775, || {
        unusable("another account can change it")
    });
    usable();
    damaged("/opt/ratatoskr", 0o777, || {
        unusable("another account can change it")
    });
    usable();
    let unit = "/etc/systemd/system/rtkd-custodian.service";
    let text = fs::read(unit).unwrap();
    fs::write(unit, [text.as_slice(), b"# edited\n"].concat()).unwrap();
    unusable("not the one installed");
    refused(&install(&release.options(rtkd, true)), "policy-denied");
    fs::write(unit, &text).unwrap();
    usable();
    // A missing file is put back by the installer, with nothing named again.
    fs::remove_file("/opt/ratatoskr/endpoint/conformance.rce").unwrap();
    unusable("missing");
    installed(&release.options(rtkd, true));
    usable();
    fs::remove_file(unit).unwrap();
    installed(&[]);
    assert_eq!(fs::read(unit).unwrap(), text);
    usable();
    chown("/opt/ratatoskr/rtkd", Some(OPERATOR), None).unwrap();
    unusable("another account can change it");
    chown("/opt/ratatoskr/rtkd", Some(0), None).unwrap();
    usable();
    report.step(
        "under each kind of damage the installation reports SC-3 with the reason and refuses the credential's use, until it is repaired; a missing file is repaired by the installer",
    );
    // ---- A process that is not the custodian, on its socket ----
    systemctl(&["stop", "rtkd-custodian.service"]);
    // Started without its custodian the endpoint does not serve (§17.5: fail closed). Left alone,
    // systemd would bring both back.
    let start_alone = || {
        let (status, ..) = run(Command::new("/usr/bin/systemctl").args([
            "start",
            "--job-mode=ignore-dependencies",
            "rtkd-run.service",
        ]));
        systemctl(&["stop", "rtkd-run.service"]);
        status.success()
    };
    assert!(!start_alone(), "served without a custodian");
    let socket = Service::Endpoint.custodian_socket();
    let directory = socket.parent().unwrap();
    fs::create_dir_all(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o777)).unwrap();
    let impostor = as_user(OTHER, program("program"))
        .args(["impostor", socket.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    eventually("the impostor to listen", || {
        socket.exists().then_some(()).ok_or_else(String::new)
    });
    assert!(!start_alone(), "served by an impostor");
    nix::sys::signal::kill(
        Pid::from_raw(impostor.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    let heard = String::from_utf8(impostor.wait_with_output().unwrap().stdout).unwrap();
    let mut heard = heard.lines();
    assert_eq!(heard.next(), Some("ready"));
    assert!(
        heard.clone().next().is_some(),
        "the endpoint never tried the socket"
    );
    assert!(
        heard.all(|bytes| bytes == "0"),
        "a byte, or the seed, was sent to an impostor"
    );
    fs::remove_file(&socket).unwrap();
    systemctl(&["start", "rtkd-custodian.service", "rtkd-run.service"]);
    earns_sc2("endpoint");
    report.step(
        "the endpoint stops without its custodian and tells an impostor on its socket nothing",
    );

    // ---- Restarts ----
    // The starts above came one after another, and systemd refuses a sixth within a minute.
    systemctl(&["reset-failed", "rtkd-run.service"]);
    must(Command::new("/usr/bin/kill").args(["-KILL", &pid("rtkd-custodian.service")]));
    eventually("systemd to restart the custodian", || {
        let (status, state, _) =
            run(Command::new("/usr/bin/systemctl").args(["is-active", "rtkd-custodian.service"]));
        status.success().then_some(()).ok_or(state)
    });
    use_once();
    systemctl(&["restart", "rtkd-custodian.service"]);
    earns_sc2("endpoint");
    use_once();
    report.step("a killed or restarted custodian comes back with its secrets, and SC-2 with it");

    // ---- A backup for the person's recovery code ----
    let args = json!({"declaration": rtk_custodian::keys::BACKUP_DECLARATION}).to_string();
    let make = || {
        result(rtk(
            OPERATOR,
            &["--service", "endpoint", "secret", "backup", "--args", &args],
            b"",
        ))
    };
    let made = make();
    assert!(made["secrets"].as_array().unwrap().contains(&json!(handle)));
    let backup: rtk_api::dto::Rce<rtk_proto::CustodyBackup> =
        serde_json::from_value(made["backup"].clone()).unwrap();
    let backup = backup.decode().unwrap();
    let seed = rtk_custodian::backup::unwrap_key(&backup, &persons_code().backup_key()).unwrap();
    // A replacement's signed handover reaches the custodian too, with no installer step.
    let request = result(rtk(
        OPERATOR,
        &["--service", "endpoint", "enroll", "--change-code"],
        b"",
    ));
    let mut client = second_device::recovery_client::Client::start(
        phone(Service::Endpoint).command(rtkd, &["recovery", "change"]),
    );
    client.say(request["handover"].as_str().unwrap());
    client.next();
    let (sheet, proof) = client.spend(&fs::read_to_string("/root/endpoint.code").unwrap());
    result(rtk(
        OPERATOR,
        &[
            "--service",
            "endpoint",
            "enroll",
            "--changed-code",
            proof["handover"].as_str().unwrap(),
        ],
        b"",
    ));
    let opens_with_new_code = |made: &Value| {
        let sealed: rtk_api::dto::Rce<rtk_proto::CustodyBackup> =
            serde_json::from_value(made["backup"].clone()).unwrap();
        let sealed = sealed.decode().unwrap();
        let bytes = rtkd_core::recovery::typed(sheet["code"].as_str().unwrap()).unwrap();
        let code = rtk_identity::RecoveryCode::from_bytes(bytes.as_ref()).unwrap();
        rtk_custodian::backup::unwrap_key(&sealed, &code.backup_key()).unwrap();
        assert!(rtk_custodian::backup::unwrap_key(&sealed, &persons_code().backup_key()).is_err());
    };
    opens_with_new_code(&make());
    let file = "/tmp/custody-backup";
    fs::write(file, made["backup"].as_str().unwrap()).unwrap();
    let key = "/root/one-backup";
    let restore = |user| {
        run(as_user(user, "/opt/ratatoskr/rtkd").args([
            "recovery",
            "restore-custody",
            "--service",
            "endpoint",
            "--backup",
            file,
            "--key-file",
            key,
        ]))
    };
    // The operator's token cannot replace custody, even with a key of the right length.
    fs::write("/tmp/unrelated", [0; 32]).unwrap();
    let denied = rtk(
        OPERATOR,
        &[
            "--service",
            "endpoint",
            "secret",
            "restore",
            "--backup",
            file,
            "--key-file",
            "/tmp/unrelated",
        ],
        b"",
    );
    refused(&denied, "separation-required");
    assert!(denied.to_string().contains("restore-custody"), "{denied}");
    assert!(restore(OPERATOR).2.contains("policy-denied"));
    rtk_crypto::private_fs::create(key)
        .unwrap()
        .write_all(seed.as_slice())
        .unwrap();
    let (status, _, error) = restore(0);
    assert!(
        !status.success() && error.contains("policy-denied"),
        "{error}"
    );
    use_once();

    // Only the administrator ends the custodian, and only with the word for it (§7.7). A new one
    // starts empty and with keys of its own. The service it works for waits until adoption.
    let unit = "rtkd-custodian.service";
    let renew = |user, more: &[&str]| {
        run(as_user(user, "/opt/ratatoskr/rtkd")
            .args(["recovery", "new-custodian", "--service", "endpoint"])
            .args(more))
    };
    assert!(
        renew(OPERATOR, &["--discard-secrets"])
            .2
            .contains("policy-denied")
    );
    let old = pid(unit);
    let named = |answer: &str| {
        let answer: Value = serde_json::from_str(answer).unwrap();
        let secrets = answer["secrets"].as_array().unwrap();
        assert!(
            secrets.iter().any(|held| held["handle"] == json!(handle)),
            "{answer}"
        );
    };
    let (status, answer, error) = renew(0, &[]);
    assert!(status.success(), "{error}");
    named(&answer);
    assert_eq!(pid(unit), old);
    use_once();
    systemctl(&["stop", "rtkd-run.service"]);
    let (status, answer, error) = renew(0, &["--discard-secrets"]);
    assert!(status.success(), "{error}");
    named(&answer);
    eventually("a new custodian", || {
        let now = pid(unit);
        (now != old && now != "0").then_some(()).ok_or(now)
    });
    fs::write(key, [0; 32]).unwrap();
    let (status, _, error) = restore(0);
    assert!(
        !status.success() && error.contains("decrypt-failed"),
        "{error}"
    );
    let before = pid(unit);
    fs::write(key, seed.as_slice()).unwrap();
    let (status, answer, error) = restore(0);
    assert!(status.success(), "{error}");
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["staged_custodian"], json!(backup.custodian));
    fs::remove_file(key).unwrap();
    eventually("custodian restarts with restored keys", || {
        let now = pid(unit);
        (now != before && now != "0").then_some(()).ok_or(now)
    });
    systemctl(&["start", "rtkd-run.service"]);
    earns_sc2("endpoint");
    use_once();
    let again = make();
    opens_with_new_code(&again);
    assert!(
        again["secrets"]
            .as_array()
            .unwrap()
            .contains(&json!(handle))
    );
    report.step("the linked person's code opens a custody backup without a separate key setup. Only the administrator restores it into empty custody, and the credential works again at SC-2");
}

async fn upgrades(world: &World, report: &mut Report) {
    let World {
        release,
        stranger,
        rtkd,
        env,
        api,
        ..
    } = world;
    let handle = world.credential("endpoint");
    let use_once = || use_once("endpoint", api, &handle);
    use_once();

    // ---- Upgrades ----
    // Keep the candidate on the host-backed share and compare files in chunks.
    // The guest's root is tmpfs and rollback itself needs both versions there.
    let check_installed = |expected: &Path| {
        must(
            Command::new("/usr/bin/cmp")
                .arg("/opt/ratatoskr/rtkd")
                .arg(expected),
        );
    };
    let next = Path::new(PROOF).join("rtkd-next");
    fs::copy(rtkd, &next).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&next)
        .unwrap()
        .write_all(b"\nnext version")
        .unwrap();
    // It is a later version of theirs as well, so that only who signed it is wrong.
    stranger.installed(rtkd);
    refused(
        &install(&stranger.options(&next, true)),
        "signature-invalid",
    );
    let mut other_trust = release.options(&next, true);
    other_trust.extend(stranger.trust());
    refused(&install(&other_trust), "policy-denied");
    use_once();
    // A version that opens the service's own store and then fails on that of an agent it made has
    // served nobody: that service alone is at the previous one again, with the stores it left.
    // The bridge served with the new version, so what it did since stays done.
    let minted = must(as_user(OPERATOR, program("rtkd")).args(["token", "--service", "endpoint"]));
    check_installed(rtkd);
    // It also has an organization's authority by now, which issues to others as soon as it runs.
    let org = authority::Org::new();
    let authority = Service::Endpoint.state().join("authority");
    must(
        Command::new("/usr/bin/cp")
            .arg("-a")
            .arg(org.directory())
            .arg(&authority),
    );
    must(
        Command::new("/usr/bin/chown")
            .args(["-R", "rtk-endpoint:rtk-endpoint"])
            .arg(&authority),
    );
    let issuing = authority.join("primary.db");
    let only_new = Path::new("/etc/systemd/system/rtkd-run.service.d");
    fs::create_dir_all(only_new).unwrap();
    fs::write(
        only_new.join("agents.conf"),
        format!(
            "[Service]\nExecStartPre=/usr/bin/sh -c 'if tail -c 12 /opt/ratatoskr/endpoint/rtkd | grep -q \"next version\"; then echo RTK_FAILPOINTS=agents.open=error; fi > /run/rtk-endpoint/failing'\nEnvironmentFile=-/run/rtk-endpoint/failing\nExecStopPost=+/usr/bin/sh -c 'if test -e {}; then echo issued; else echo nothing; fi >> /run/what-it-did'\n",
            issuing.display()
        ),
    )
    .unwrap();
    systemctl(&["daemon-reload"]);
    let stopped = || fs::read_to_string("/run/what-it-did").unwrap_or_default();
    let failed = install(&release.options(&next, true));
    refused(&failed, "failed");
    assert!(
        failed["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("the new version is installed, but not for endpoint:"),
        "{failed}"
    );
    // The version before stopped once, and every start of the new one ended before it issued.
    let ends = stopped();
    assert!(
        ends.lines().count() > 1 && !ends.contains("issued"),
        "{ends}"
    );
    eventually("the version that stays runs the authority", || {
        issuing
            .exists()
            .then_some(())
            .ok_or_else(|| "no store of it".to_owned())
    });
    check_installed(&next);
    let runs = |service: &str, expected: &Path| {
        must(
            Command::new("/usr/bin/cmp")
                .arg(Service::parse(service).unwrap().program())
                .arg(expected),
        );
    };
    runs("endpoint", rtkd);
    runs("bridge-slack", &next);
    earns_sc2("endpoint");
    earns_sc2("bridge-slack");
    use_once();
    // The agent the service made is there too, with the credential it had.
    result(as_agent(&minted, &["up".into()]));
    systemctl(&["stop", "rtkd-run.service"]);
    fs::remove_dir_all(&authority).unwrap();
    fs::remove_dir_all(only_new).unwrap();
    systemctl(&["daemon-reload"]);
    // The next run, which names nothing, brings that service along.
    installed(&[]);
    check_installed(&next);
    runs("endpoint", &next);
    assert!(!Path::new("/opt/ratatoskr/rtkd.previous").exists());
    assert!(!Path::new("/opt/ratatoskr/rtkd.installer").exists());
    earns_sc2("endpoint");
    earns_sc2("bridge-slack");
    use_once();
    // A program that is no installer cannot install itself, and nothing changes.
    let other = env.path("another-program");
    fs::copy("/usr/bin/true", &other).unwrap();
    let failed = install(&release.options(&other, true));
    refused(&failed, "failed");
    assert!(
        failed["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("did not install itself"),
        "{failed}"
    );
    assert!(!Path::new("/opt/ratatoskr/rtkd.installer").exists());
    check_installed(&next);
    use_once();
    let broken = env.path("rtkd-broken");
    fs::copy(rtkd, &broken).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&broken)
        .unwrap()
        .write_all(b"\nbroken")
        .unwrap();
    // It installs, and no service of it comes up.
    let never = Path::new("/etc/systemd/system/rtkd-.service.d");
    fs::create_dir_all(never).unwrap();
    fs::write(
        never.join("broken.conf"),
        "[Service]\nExecStartPre=/usr/bin/sh -c '! tail -c 6 /opt/ratatoskr/rtkd | grep -q broken'\n",
    )
    .unwrap();
    systemctl(&["daemon-reload"]);
    // The failed version also names another operator, whose account must not keep the services'
    // credentials when the previous version comes back.
    let failed = install(&with(
        release.options(&broken, true),
        &["--operator", "other"],
    ));
    refused(&failed, "failed");
    assert!(
        failed["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("previous version"),
        "{failed}"
    );
    check_installed(&next);
    for service in ["endpoint", "bridge-slack"] {
        earns_sc2(service);
        refused(
            &rtk(OTHER, &["--service", service, "daemon", "status"], b""),
            "failed",
        );
    }
    use_once();
    // An earlier release is installed again only on the signers' word that it may be.
    refused(&install(&release.without_a_word(rtkd)), "policy-denied");
    // Upgrades to a version that cannot start, cut off before its files are in place, after them,
    // and when it is installed in full: the next run goes back before it does what it was asked.
    for point in [
        "install.receipt_written",
        "install.files_in_place",
        "install.complete",
    ] {
        // The version that is in place by then cannot serve, but whoever began can finish.
        let own = rtkd_core::service::own_installer().unwrap();
        let cut_off = run(Command::new(own)
            .args(["install", "--system"])
            .args(release.options(&broken, true))
            .env("RTK_FAILPOINTS", format!("{point}=crash")));
        assert!(!cut_off.0.success());
        // Nothing starts beside files or stores of two versions, whoever asks for it.
        let (started, _, _) =
            run(Command::new("/usr/bin/systemctl").args(["start", "rtkd-custodian.service"]));
        assert!(!started.success(), "{point}");
        let asked = rtk(
            OPERATOR,
            &["--service", "endpoint", "daemon", "status"],
            b"",
        );
        refused(&asked, "target-unavailable");
        // Once all of it is in place the receipt is whole, and only the service is not there.
        assert!(
            point == "install.complete"
                || asked["reply"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("run it again as root"),
            "{asked}"
        );
    }
    installed(&release.options(rtkd, true));
    fs::remove_dir_all(never).unwrap();
    systemctl(&["daemon-reload"]);
    earns_sc2("endpoint");
    use_once();
    report.step("a service whose new version does not come up goes back by itself and issued nothing until then, while another goes on with the new version; an upgrade keeps state and secrets, needs the pinned signers and their word for an earlier version, and puts the previous version and its operator back when the new one does not come up");

    // The release log's key was stolen: the next release brings the installation to another log.
    release
        .desk
        .replace_log("release.ratatoskr.invalid/after-theft")
        .unwrap();
    installed(&release.options(rtkd, true));
    assert_eq!(
        fs::read("/var/lib/rtk-installer/release-trust.rce").unwrap(),
        rtk_codec::to_vec(&release.desk.trust().unwrap()).unwrap()
    );
    earns_sc2("endpoint");
    use_once();
    report.step("a release whose signers changed the release trust brings the installation to it, with its state and secrets");

    // ---- The operator's agents ----
    let minted = must(as_user(OPERATOR, program("rtkd")).args(["token", "--service", "endpoint"]));
    assert_eq!(
        minted.lines().count(),
        2,
        "an agent's principal and credential"
    );
    assert!(
        !run(as_user(OTHER, program("rtkd")).args(["token", "--service", "endpoint"]))
            .0
            .success()
    );
    // That agent is a principal of its own inside the service. It cannot give itself a device that
    // passes for a person's either.
    let invitation = result(as_agent(&minted, &["enroll".into(), "--add-device".into()]));
    let device = machine("minted", OPERATOR, Service::Endpoint);
    let answer = device.join(&next, &invitation);
    refused(&as_agent(&minted, &answer), "separation-required");
    report.step("the operator mints an agent its own credential, and another user cannot; the agent cannot admit a device of its own");
}

async fn removal(world: &World, report: &mut Report) {
    let World {
        release, rtkd, api, ..
    } = world;
    let handle = world.credential("endpoint");
    let use_once = || use_once("endpoint", api, &handle);
    use_once();

    // ---- Time passes ----
    // Every token issued so far has expired (§7.11: one hour). The handle, its value and the
    // second device's one confirmation still stand (PRD §3.9).
    must(Command::new("/usr/bin/date").args(["--set", "+90 minutes"]));
    use_once();
    report.step("the credential works past the hour of its tokens with no new value and no new confirmation");

    // ---- One service goes, the others do not notice ----
    let serving = || (pid("rtkd-run.service"), pid("rtkd-custodian.service"));
    let before = serving();
    refused(
        &install(&["--remove".into(), "endpoint".into()]),
        "policy-denied",
    );
    refused(
        &install(&["--remove".into(), "bridge-email".into()]),
        "not-found",
    );
    installed(&["--remove".into(), "bridge-slack".into()]);
    for path in [
        "/opt/ratatoskr/bridge-slack",
        "/var/lib/rtk-bridge-slack",
        "/var/lib/rtk-custodian-bridge-slack",
        "/run/rtk-custodian-bridge-slack",
        "/etc/ratatoskr/credentials/bridge-slack.link",
        "/etc/ratatoskr/bridge-bridge-slack.toml",
        "/etc/sysusers.d/ratatoskr-bridge-slack.conf",
        "/etc/systemd/system/rtkd-bridge-slack.service",
        "/etc/systemd/system/rtkd-custodian-bridge-slack.service",
    ] {
        assert!(!Path::new(path).exists(), "{path} is left");
    }
    let accounts = fs::read_to_string("/etc/passwd").unwrap();
    assert!(!accounts.contains("bridge-slack"), "{accounts}");
    assert_eq!(serving(), before, "the endpoint was not started again");
    earns_sc2("endpoint");
    use_once();
    report.step("one bridge is removed with its accounts, keys and files while the endpoint and its custodian run on at SC-2");

    // ---- Removal ----
    let extra = Path::new("/etc/ratatoskr/kept-by-the-administrator");
    fs::write(extra, "note").unwrap();
    refused(
        &rtk(OPERATOR, &["install", "--system", "--uninstall"], b""),
        "policy-denied",
    );
    installed(&["--uninstall".into()]);
    for path in [
        "/opt/ratatoskr",
        "/var/lib/rtk-custodian-endpoint",
        "/var/lib/rtk-endpoint",
        "/var/lib/rtk-bridge-slack",
        "/var/lib/rtk-gateway",
        "/var/lib/rtk-custodian-gateway",
        "/etc/systemd/system/rtkd-gateway.service",
        "/etc/systemd/system/rtkd-custodian-gateway.service",
        "/etc/ratatoskr/install.json",
        "/etc/ratatoskr/credentials",
        "/etc/ratatoskr/operator",
        "/etc/systemd/system/rtkd-run.service",
        "/etc/systemd/system/rtkd-custodian.service",
        "/etc/systemd/user/rtkd-starter.service",
        "/etc/sysusers.d/ratatoskr-endpoint.conf",
        "/etc/sysusers.d/ratatoskr-gateway.conf",
    ] {
        assert!(!Path::new(path).exists(), "{path} is left");
    }
    let accounts =
        fs::read_to_string("/etc/passwd").unwrap() + &fs::read_to_string("/etc/group").unwrap();
    assert!(!accounts.contains("rtk-"), "{accounts}");
    assert!(extra.exists(), "what the administrator added stays");
    fs::remove_file(extra).unwrap();
    let [pin, trust] = release.trust();
    installed(&with(
        release.options(rtkd, true),
        &["--operator", "operator", &pin, &trust],
    ));
    runs_as("rtkd-run.service", "rtk-endpoint");
    installed(&["--uninstall".into()]);
    report.step("removal leaves no service, account, key or file, keeps what the administrator added, and allows a new installation");
}

/// The administrator adds a bridge for the members of an organization that runs its own identity
/// authority, the operator enrolls it there, and a person of the organization approves it on
/// their own device. The organization holds its controllers, declares it and publishes its
/// custodian: no key of this machine's own organization takes part.
async fn organized_bridge(build: Vec<String>) {
    use authority::{Org, enroll_approver, start_enrollment_host};
    use rtkd_core::roles::{AuthorityRequest, AuthorityResponse};
    const BRIDGE: &str = "bridge-discord";
    let mut org = Org::new();
    let (provision, kt) = org.enrollment_broker();
    let host = start_enrollment_host(&org).await;
    let files = tempfile::tempdir().unwrap();
    let file = |name: &str, bytes: Vec<u8>| {
        let path = files.path().join(name);
        fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let person = files.path().join("person");
    fs::create_dir(&person).unwrap();
    for (name, bytes) in [
        ("remote-broker.rce", rtk_codec::to_vec(&provision).unwrap()),
        ("kt-trust.rce", rtk_codec::to_vec(&kt).unwrap()),
    ] {
        fs::write(person.join(name), bytes).unwrap();
    }
    let human = enroll_approver(&mut org, &host, &person).await;

    let configuration = file(
        "bridge",
        b"operator = \"Acme Bridges\"\nspaces = []\nworkspace = \"guild\"\ntarget = \"mirror\"\n"
            .to_vec(),
    );
    installed(&with(
        build,
        &[
            "--bridge",
            &format!("discord={configuration}"),
            "--broker",
            &format!(
                "{BRIDGE}={}",
                file("broker", rtk_codec::to_vec(&provision).unwrap())
            ),
            "--kt-trust",
            &format!("{BRIDGE}={}", file("kt", rtk_codec::to_vec(&kt).unwrap())),
        ],
    ));
    let ask = |arguments: &[&str]| {
        let mut all = vec!["--service", BRIDGE];
        all.extend(arguments);
        rtk(OPERATOR, &all, b"")
    };
    let begun = result(ask(&["enroll"]));
    let pending = &begun["pending_device_code"];
    let ticket = pending["ticket"].as_str().unwrap();
    let principal: rtk_types::PrincipalId =
        serde_json::from_value(pending["principal"].clone()).unwrap();
    // The organization's approval service holds one of the controllers.
    let managed = org.command(rtk_authority::ProvisionApprovalKey {
        principal,
        accountable_operator: human.principal,
        operator_separation: rtk_types::ControllerSeparation::Cc1,
        keys_on_agent_host: false,
    });
    host.call(AuthorityRequest::ProvisionApprovalKey(managed))
        .await
        .unwrap();
    let (AuthorityResponse::Controllers(controllers), None) = host
        .call(AuthorityRequest::OrgManagedControllers(principal))
        .await
        .unwrap()
    else {
        panic!("the provisioned controller set")
    };
    let mut plan = org.agent_plan(5, *controllers);
    plan.principal = principal;
    plan.kind = rtk_proto::PrincipalKind::Service;
    let approve = |plan: &rtk_authority::EnrollmentPlan, code: &str| {
        let selection = json!({"device": begun["device"], "plan": plan}).to_string();
        let mut child = Command::new(program("rtk"))
            .env_clear()
            .args(["--json", "--state-dir"])
            .arg(&person)
            .args([
                "enroll",
                "--approve-device-code",
                ticket,
                "--args",
                &selection,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The person reads what the device shows and types back its digest.
        let mut input = child.stdin.take().unwrap();
        let _ = writeln!(input, "{code}");
        let mut shown = String::new();
        let mut lines =
            std::io::BufRead::lines(std::io::BufReader::new(child.stderr.take().unwrap()));
        for line in lines.by_ref().map_while(Result::ok) {
            shown.push_str(&line);
            shown.push('\n');
            if let Some((_, digest)) = line.split_once("To approve, type CONFIRM ") {
                writeln!(input, "CONFIRM {digest}").unwrap();
                break;
            }
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {shown}"));
        (reply, shown)
    };
    let code = begun["code"].as_str().unwrap();
    // A service that names nobody who operates it is not a bridge (§17.6).
    let (nameless, _) = approve(&plan, code);
    refused(&nameless, "policy-denied");
    plan.key_custody = rtk_types::KeyCustody::OperatedBy("Acme Bridges".parse().unwrap());
    let (approved, shown) = approve(&plan, code);
    result(approved);
    assert!(shown.contains("Enroll this service."), "{shown}");
    let enrolled = result(ask(&["enroll", "--poll-device-code", ticket]));
    assert!(enrolled["credential"].is_string(), "{enrolled}");

    // The organization declares where its controllers are, so the bridge gets its own space.
    let up = eventually("the bridge to attach", || {
        let up = ask(&["up"]);
        (up["reply"]["status"] == "completed")
            .then(|| up.clone())
            .ok_or_else(|| up.to_string())
    });
    assert_eq!(result(up)["principal"], pending["principal"]);
    earns_sc2(BRIDGE);
    let (AuthorityResponse::Lookup(found), None) = host
        .call(AuthorityRequest::Lookup(
            rtk_kt::LookupIdentifier::Principal(principal),
        ))
        .await
        .unwrap()
    else {
        panic!("the organization's KT entry of the bridge")
    };
    let rtk_kt::LookupResult::Found(found) = *found else {
        panic!("the bridge is not in the organization's KT log")
    };
    let entry = &found.entry;
    assert_eq!(
        entry.credentials.last().unwrap().kind,
        rtk_proto::PrincipalKind::Service
    );
    assert!(
        matches!(
            entry.custodian_keys.as_slice(),
            [certificate] if certificate.custodian_class == rtk_types::CustodianClass::Sc2
        ),
        "{entry:?}"
    );
    assert!(
        entry
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, rtk_kt::KtAttribute::CustodianConformance { .. }))
    );
    // It shares nothing with the other services: the installation carries on without it.
    host.stop().await;
    systemctl(&["stop", "rtkd-bridge-discord.service"]);
}

/// The human's device for `service`'s principal, on a machine of its own.
fn phone(service: Service) -> SecondDevice {
    machine("phone", PHONE, service)
}
/// `user` admits the device that gave `answer` as the one that decides for `service`'s principal.
fn admit(user: u32, service: Service, answer: &[String]) -> std::process::Output {
    let mut child = as_user(user, "/opt/ratatoskr/rtkd")
        .args(["device", "admit", "--service", &service.name()])
        .args(["--code", &answer[4]])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", answer[2]).ok();
    child.wait_with_output().unwrap()
}
/// What passes for a machine of its own, run by `user`, with a device for `service`'s principal.
fn machine(name: &str, user: u32, service: Service) -> SecondDevice {
    let state = Path::new("/home").join(name).join(service.name());
    let device = SecondDevice::new(&state, Some(user));
    chown(&state, Some(user), Some(user)).unwrap();
    device
}
/// §12.9 CC-2 and §25 B3: the operator's account is the agents', and the person has one of their own.
fn with_a_security_key(options: &[String]) {
    const PERSON: u32 = OTHER;
    installed(options);
    earns_sc2("endpoint");
    let player = format!("{} security-key", program("program").display());
    let key = security_key::SigningKey::played_by("/tmp/security-key".into(), &player);
    let with_key = |user: u32, arguments: &[&str]| -> Value {
        let output = as_user(user, program("rtk"))
            .env("PATH", key.path())
            .args(["--json", "--service", "endpoint"])
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "rtk {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    };
    // Whoever operates the services could be an agent. They make no key the controller.
    let enroll = ["enroll", "--security-key"];
    let by_operator = with_key(OPERATOR, &enroll);
    refused(&by_operator, "separation-required");
    assert_eq!(key.touches(), 0);
    refused(&team("endpoint"), "separation-required");
    let enrolled = result(with_key(PERSON, &enroll));
    let note = enrolled["note"].as_str().unwrap();
    assert!(note.contains("apart from your agents"), "{note}");
    // §25 F1: a space for several parties also asks for a second controller key.
    refused(&team("endpoint"), "separation-required");
    // A decision that a shared shell never completes: the person's touch does, the same touch in the
    // account of the agents does not.
    let device = rtk(OPERATOR, &["--service", "endpoint", "up"], b"")["reply"]["result"]["device"]
        .as_str()
        .unwrap()
        .to_owned();
    let rotate = json!({ "device": device }).to_string();
    let rotate = [
        "--service",
        "endpoint",
        "device",
        "rotate",
        "--args",
        &rotate,
    ];
    let proposal = eventually("the change of the device's key is proposed", || {
        let asked = rtk(OPERATOR, &rotate, b"");
        asked["reply"]["proposal_id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| asked.to_string())
    });
    let confirm = ["confirm", proposal.as_str(), "--security-key"];
    refused(&with_key(OPERATOR, &confirm), "separation-required");
    let before = key.touches();
    let confirmed = with_key(PERSON, &confirm);
    assert_ne!(
        confirmed["reply"]["outcome"], "separation-required",
        "{confirmed}"
    );
    assert!(
        confirmed["reply"]["status"] == "completed"
            || confirmed["reply"]["outcome"] == "durably-queued",
        "{confirmed}"
    );
    assert_eq!(key.touches(), before + 1);

    // The custodian takes no key on the word of the service. Nobody it trusts told it whose key this
    // is: no administrator admitted a device, or named the organization and its log. So it takes in
    // no secret, and nobody is asked for a touch that would lead to nothing.
    let up = result(rtk(OPERATOR, &["--service", "endpoint", "up"], b""));
    let before = key.touches();
    let put = put_with(
        "endpoint",
        &up,
        &up["solo"]["space"],
        &random_value(),
        judges_webhooks,
    );
    refused(&put, "capability-absent");
    let reason = put["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("rtkd device admit"), "{put}");
    assert_eq!(key.touches(), before);
}

/// An installed service without `--broker`: nobody but the service can tell its custodian whose feed
/// of revocations to read.
fn beside_its_own_broker(options: &[String]) {
    installed(&["--uninstall".into()]);
    installed(options);
    eventually("the endpoint beside its own broker", || {
        let up = rtk(OPERATOR, &["--service", "endpoint", "up"], b"");
        (up["reply"]["status"] == "completed")
            .then_some(())
            .ok_or_else(|| up.to_string())
    });
    let device = phone(Service::Endpoint);
    let rtkd = program("rtkd");
    let invitation = result(rtk(
        OPERATOR,
        &["--service", "endpoint", "enroll", "--add-device"],
        b"",
    ));
    let answer = device.join(&rtkd, &invitation);
    let admitted = admit(0, Service::Endpoint, &answer);
    assert!(
        admitted.status.success(),
        "{}",
        String::from_utf8_lossy(&admitted.stderr)
    );
    device.finish(&rtkd, &serde_json::from_slice(&admitted.stdout).unwrap());
    earns_sc2("endpoint");

    let up = result(rtk(OPERATOR, &["--service", "endpoint", "up"], b""));
    let handle = create_with("endpoint", &up, &random_value(), judges_webhooks);
    let judge = || {
        secret_use(
            &up["solo"]["space"],
            &handle,
            "bound:webhook-verify:verify",
            json!({
                "parameters": {
                    "msg_id": "event-1",
                    "timestamp": rtk_env::SystemClock.now().as_millis() / 1000,
                    "signature": format!("v1,{}", data_encoding::BASE64.encode(&[7; 32])),
                },
                "content_base64": data_encoding::BASE64.encode(b"{}"),
            }),
        )
    };
    let judged = eventually("the secret's use beside the endpoint's own broker", || {
        let reply = judge();
        (reply["reply"]["status"] == "completed")
            .then(|| reply["reply"]["result"].clone())
            .ok_or_else(|| reply.to_string())
    });
    assert_eq!(judged["output"]["valid"], false, "{judged}");
    let guidance = classes("endpoint")["s2_guidance"].clone();
    let named = guidance.as_str().unwrap();
    assert!(named.contains("the service itself named"), "{named}");
    result(rtk(
        OPERATOR,
        &[
            "--service",
            "endpoint",
            "secret",
            "revoke",
            "--args",
            &json!({ "handle": handle }).to_string(),
        ],
        b"",
    ));
    refused(&judge(), "secret-use-denied");
}

fn random_value() -> String {
    hex(&common::random16()) + &hex(&common::random16())
}
/// A policy whose one use leaves the computer for nowhere: the custodian judges a signature.
fn judges_webhooks(policy: &mut Value) {
    policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
    policy["bound_uses"] = json!([{
        "adapter": "webhook-verify",
        "operation": "verify",
        "parameters": {
            "msg_id": {"kind": "text", "max_bytes": 512},
            "timestamp": {"kind": "integer", "min": 0, "max": 17_179_869_184_u64},
            "signature": {"kind": "text", "max_bytes": 2048},
        },
        "charged": false,
        "twin": null,
        "destination": {"kind": "origin", "origin": "https://hooks.example", "method": null, "path_prefix": null},
        "rate": {"uses": 1000, "per": 60_000},
    }]);
}

/// The operator asks `service` for a space of several parties.
fn team(service: &str) -> Value {
    rtk(
        OPERATOR,
        &[
            "--service",
            service,
            "space",
            "create",
            "--args",
            &json!({
                "name": "the team",
                "template": "template.team",
                "confidentiality": "sealed",
                "discoverability": "private",
                "required_capabilities": [],
                "retention": null,
                "policy": null,
                "witnesses": null,
                "kt_max_staleness": null,
            })
            .to_string(),
        ],
        b"",
    )
}

/// The recovery code the operator wrote down when they linked the endpoint's second device.
fn persons_code() -> rtk_identity::RecoveryCode {
    let written = fs::read_to_string("/root/endpoint.code").unwrap();
    let code = rtkd_core::recovery::typed(&written).unwrap();
    rtk_identity::RecoveryCode::from_bytes(code.as_ref()).unwrap()
}

/// What a hostile agent, which runs as the operator's user, can ask of the services with the
/// operator's own token: none of it exports a value or key, replaces a custodian's identity or
/// state, redirects a use, widens a policy or lowers a protection.
fn api_attacks(api: &CredentialApi, handle: &SecretHandleId, stranger: &Release) {
    let ask = |arguments: &[&str]| {
        let mut all = vec!["--service", "endpoint"];
        all.extend(arguments);
        rtk(OPERATOR, &all, b"")
    };
    // A recovery code of its own cannot redirect a backup.
    let principal: rtk_types::PrincipalId =
        serde_json::from_value(result(ask(&["up"]))["principal"].clone()).unwrap();
    let says = |code: rtk_identity::RecoveryCode| {
        let named = code.bind_backup_key(principal).unwrap();
        data_encoding::BASE64.encode(&rtk_codec::to_vec(&named).unwrap())
    };
    let own = says(rtk_identity::RecoveryCode::generate(&mut rand_core::OsRng));
    let request =
        json!({"recovery_key": own, "declaration": rtk_custodian::keys::BACKUP_DECLARATION});
    let backup = ask(&["secret", "backup", "--args", &request.to_string()]);
    refused(&backup, "signature-invalid");
    assert!(!backup.to_string().contains(&api.origin()));
    // The same for everything else the endpoint remembers, and a passphrase of its own.
    fs::write(
        "/home/operator/phrase",
        "lantern orbit canyon velvet harbor",
    )
    .unwrap();
    chown("/home/operator/phrase", Some(OPERATOR), None).unwrap();
    for (key, outcome) in [
        (["--recovery-key", &own], "signature-invalid"),
        (
            ["--passphrase-file", "/home/operator/phrase"],
            "capability-absent",
        ),
    ] {
        let taken = ["--with-history", "--output-dir", "/home/operator/taken"];
        let backup = ask(&[&["backup", "create"][..], &key, &taken].concat());
        refused(&backup, outcome);
        assert!(!Path::new("/home/operator/taken").exists());
    }
    // A key of its own for what follows.
    let mine = hex(&rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng)
        .public_key()
        .to_bytes());
    // Settings that would move the endpoint to another custodian, or trust another release.
    for settings in [
        format!(
            "[custodian]\nendpoint = \"https://127.0.0.1:1\"\naddresses = [\"127.0.0.1\"]\nca = \"/tmp/ca\"\nspki = [{mine:?}, {mine:?}]\ncustodian_key = {mine:?}\nstatement_key = {:?}\nclient_certificate = \"/tmp/c\"\nclient_key = \"/tmp/k\"\n",
            hex(&stranger.desk.signers().unwrap()[0]
                .verifying_key()
                .to_bytes())
        ),
        format!(
            "[trust]\nrelease_signers = [{:?}]\n",
            stranger.desk.signers().unwrap()[0]
                .verifying_key()
                .to_bytes()
        ),
    ] {
        let set = ask(&[
            "config",
            "set",
            "--args",
            &json!({ "toml": settings }).to_string(),
        ]);
        refused(&set, "policy-denied");
    }
    // Somewhere for its webhooks to reach that the administrator did not name.
    refused(
        &ask(&[
            "config",
            "set",
            "--args",
            &json!({ "toml": "[[webhooks.internal]]\norigin = \"https://intranet.test\"\naddresses = [\"127.0.0.1\"]\n" })
                .to_string(),
        ]),
        "policy-denied",
    );
    // The person's own device, so that nobody decides about the agent any more.
    let up = result(ask(&["up"]));
    let listed = result(ask(&[
        "device",
        "list",
        "--args",
        &json!({ "principal": up["principal"], "limit": 16 }).to_string(),
    ]));
    let persons = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|view| {
            let certificate: rtk_api::dto::Rce<rtk_proto::Signed<rtk_proto::DeviceCertificate>> =
                serde_json::from_value(view["certificate"].clone()).unwrap();
            json!(certificate.decode().unwrap().statement.device)
        })
        .find(|device| *device != up["device"])
        .unwrap();
    refused(
        &ask(&[
            "device",
            "revoke",
            "--args",
            &json!({ "device": persons }).to_string(),
        ]),
        "ceremony-required",
    );
    // A device of its own, linked in the shell it controls.
    refused(&ask(&["enroll", "--add-device"]), "separation-required");
    // The value itself, sealed to its key: this credential's policy reveals it to nobody.
    let reveal = ask(&[
        "secret",
        "reveal",
        "--args",
        &json!({
            "handle": handle,
            "recipient": result(ask(&["up"]))["principal"],
            "reveal_key": mine,
        })
        .to_string(),
    ]);
    refused(&reveal, "policy-denied");
    // Asking a role to stop ends only what systemd starts again.
    let _ = ask(&["daemon", "stop", "--role", "custodian"]);
    earns_sc2("endpoint");
}

/// The administrator puts a veiled program beside `rtkd`; a credential that only it may use
/// answers one symbol from a cell the installed custodian starts (§7.11).
fn veiled(api: &CredentialApi, value: &str) {
    let bash = fs::read("/usr/bin/bash").unwrap();
    let digest = hex(&rtk_crypto::sha256(&bash));
    let directory = Path::new("/opt/ratatoskr/veiled").join(&digest);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("program"), &bash).unwrap();
    for library in must(Command::new("/usr/bin/ldd").arg("/usr/bin/bash"))
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
    {
        let target = directory.join(library.trim_start_matches('/'));
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(library, target).unwrap();
    }
    let up = result(rtk(OPERATOR, &["--service", "endpoint", "up"], b""));
    // The group owner holds andon, which a solo space lacks. Confer the two secret rights in that
    // same space so that the stop below actually governs these uses.
    let space = &result(team("endpoint"))["space"];
    let role = json!({
        "space": space, "role": "operator", "if_generation": 0,
        "rights": ["secret:create", "secret:use"], "holders": [up["principal"]],
        "constraints": [], "parents": [], "expires": null, "reason": "run the check"
    });
    refused(
        &rtk(
            OPERATOR,
            &[
                "--service",
                "endpoint",
                "role",
                "create",
                "--args",
                &role.to_string(),
            ],
            b"",
        ),
        "durably-queued",
    );
    let member = json!({"space": space, "principal": up["principal"]});
    eventually("the operator can use secrets and stop execution", || {
        let view = result(rtk(
            OPERATOR,
            &[
                "--service",
                "endpoint",
                "authority",
                "get",
                "--args",
                &member.to_string(),
            ],
            b"",
        ));
        let rights = view["rights"].as_array().unwrap();
        ["secret:create", "secret:use", "andon"]
            .iter()
            .all(|right| rights.contains(&json!(right)))
            .then_some(())
            .ok_or_else(|| view.to_string())
    });
    let handle = create_in("endpoint", &up, space, value, |policy| {
        policy["acknowledgments"] = json!([]);
        policy["veiled_uses"] = json!([{
            "form": {"kind": "env", "name": "API_TOKEN"},
            "executable_digest": digest,
            "arguments": ["-c", format!(
                "case \"$API_TOKEN\" in {}*) echo 2;; *) echo 3;; esac",
                &value[..1]
            )],
            "alphabet_bits": 2,
        }]);
    });
    let before = api.authorized();
    let mounted = || {
        rtk(
            OPERATOR,
            &[
                "--service",
                "endpoint",
                "run",
                "--secret",
                &format!("V={handle}@veiled"),
                "--",
                "/usr/bin/sh",
                "-c",
                "curl --fail --silent --show-error --data '{\"use\":\"veiled-0\",\"parameters\":{}}' \"$V\"",
            ],
            b"",
        )
    };
    let spent = || {
        let panel = result(rtk(
            OPERATOR,
            &[
                "--service",
                "endpoint",
                "security",
                "secret",
                &handle.to_string(),
            ],
            b"",
        ));
        panel["answer"]["secret"]["bits_spent"]
            .as_f64()
            .expect("observation charge")
    };
    let began = Instant::now();
    let ran = result(mounted());
    assert!(began.elapsed() >= Duration::from_secs(15));
    assert_eq!(ran["exit"], 0, "{ran}");
    assert_eq!(
        serde_json::from_str::<Value>(ran["output"].as_str().unwrap().trim()).unwrap(),
        json!({"symbol": 2})
    );
    assert_eq!(spent(), 2.0);
    // Block image preparation until the startup deadline. The mounted tool, HTTP
    // session and control channel must all wait past their old 30-second limits.
    let program = directory.join("program");
    fs::remove_file(&program).unwrap();
    nix::unistd::mkfifo(&program, nix::sys::stat::Mode::S_IRWXU).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o644)).unwrap();
    let stalled = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&program)
        .unwrap();
    let began = Instant::now();
    let (failed, direct) = std::thread::scope(|scope| {
        let api_call = scope.spawn(|| secret_use(space, &handle, "veiled-0", json!({})));
        (mounted(), api_call.join().unwrap())
    });
    drop(stalled);
    fs::remove_file(&program).unwrap();
    fs::write(&program, &bash).unwrap();
    refused(&failed, "capability-absent");
    refused(&direct, "capability-absent");
    assert!(began.elapsed() >= Duration::from_secs(40));
    assert_eq!(spent(), 2.0);
    // Two concurrent uses by the same principal must both receive their
    // own charged symbol. Neither may take the other's release slot.
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let ask = || {
            start.wait();
            let answer = result(secret_use(space, &handle, "veiled-0", json!({})));
            assert_eq!(answer["output"], json!({"symbol":2}));
        };
        let concurrent = scope.spawn(ask);
        ask();
        concurrent.join().unwrap();
    });
    assert_eq!(spent(), 6.0);
    // The endpoint dies while the cell runs. The custodian finishes the release and keeps it, and
    // the same request gets those bytes: once charged, once computed (CI-4′).
    let request = random_request();
    let ask = || secret_use_as(&request, space, &handle, "veiled-0", json!({}));
    std::thread::scope(|scope| {
        let lost = scope.spawn(ask);
        eventually("the custodian reserved the charge", || {
            let bits = spent();
            (bits == 8.0).then_some(()).ok_or_else(|| bits.to_string())
        });
        systemctl(&["kill", "--signal=SIGKILL", "rtkd-run.service"]);
        let answer = lost.join().unwrap();
        assert_ne!(answer["reply"]["status"], "completed", "{answer}");
    });
    eventually("the endpoint runs again", || {
        let (status, ..) =
            run(Command::new("/usr/bin/systemctl").args(["is-active", "rtkd-run.service"]));
        status
            .success()
            .then_some(())
            .ok_or_else(|| status.to_string())
    });
    earns_sc2("endpoint");
    let recovered = eventually("the kept answer", || {
        let answer = ask();
        (answer["reply"]["status"] == "completed")
            .then(|| answer["reply"]["result"].clone())
            .ok_or_else(|| answer.to_string())
    });
    assert_eq!(recovered["output"], json!({"symbol": 2}));
    assert_eq!(result(ask())["output"], json!({"symbol": 2}));
    assert_eq!(spent(), 8.0, "nothing was charged again");
    // Hold the image read open until the space has applied a stop. Opening the
    // write end nonblocking succeeds only once a reader has reached startup.
    let stop = |raised: bool| {
        let request = json!({"space": space, "control": "stop-execution", "scope": "space", "raised": raised});
        let reply = rtk(
            OPERATOR,
            &[
                "--service",
                "endpoint",
                "andon",
                "--args",
                &request.to_string(),
            ],
            b"",
        );
        refused(&reply, "durably-queued");
        eventually("space stop applied", || {
            let list = result(rtk(
                OPERATOR,
                &[
                    "--service",
                    "endpoint",
                    "andon",
                    "list",
                    "--args",
                    &json!({"space": space}).to_string(),
                ],
                b"",
            ));
            let active = list["andons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["scope"] == "space" && item["stop_execution"] == true);
            (active == raised)
                .then_some(())
                .ok_or_else(|| list.to_string())
        });
    };
    let mut answers = Vec::new();
    for tool in [false, true] {
        fs::remove_file(&program).unwrap();
        nix::unistd::mkfifo(&program, nix::sys::stat::Mode::S_IRWXU).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o644)).unwrap();
        let answer = std::thread::scope(|scope| {
            let pending = scope.spawn(|| {
                if tool {
                    mounted()
                } else {
                    secret_use(space, &handle, "veiled-0", json!({}))
                }
            });
            let writer = eventually("custodian reading the image", || {
                fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::libc::O_NONBLOCK)
                    .open(&program)
                    .map_err(|error| error.to_string())
            });
            let mut image = fs::OpenOptions::new().write(true).open(&program).unwrap();
            drop(writer);
            stop(true);
            image.write_all(&bash).unwrap();
            drop(image);
            pending.join().unwrap()
        });
        stop(false);
        answers.push((answer, spent()));
    }
    for (answer, bits) in answers {
        refused(&answer, "policy-denied");
        assert_eq!(bits, 8.0, "{answer}");
    }
    assert_eq!(api.authorized(), before);
}
fn holds(directory: &Path, value: &[u8]) -> bool {
    fs::read_dir(directory).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        let kind = fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_dir() {
            holds(&path, value)
        } else {
            kind.is_file()
                && fs::read(&path)
                    .unwrap()
                    .windows(value.len())
                    .any(|w| w == value)
        }
    })
}

/// The operator creates a credential for `api` with `rtk secret put`, confirms its activation on
/// their other device, and gets its handle.
fn create(service: &str, up: &Value, api: &CredentialApi, value: &str) -> SecretHandleId {
    create_with(service, up, value, |policy| contained_use(policy, api))
}
/// `policy` lets a confined tool send the credential to `api`.
fn contained_use(policy: &mut Value, api: &CredentialApi) {
    policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
    policy["contained_uses"] = json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {"kind": "origin", "origin": api.origin(), "method": "GET", "path_prefix": "/resource"},
        "rate": {"uses": 100, "per": 60_000},
    }]);
}
/// What `service` answers to `rtk secret put` of `value` with these `uses`.
fn put_with(
    service: &str,
    up: &Value,
    space: &Value,
    value: &str,
    uses: impl FnOnce(&mut Value),
) -> Value {
    let golden: Value = serde_json::from_slice(include_bytes!(
        "../../../rtk-api/tests/golden/requests.json"
    ))
    .unwrap();
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = space.clone();
    metadata["recipients"] = json!([up["principal"]]);
    metadata["display_name"] = "operator's credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = value.len().into();
    metadata["declared_entropy_bits"] = 256.into();
    metadata["policy"]["budget"] = json!({"mode": "none"});
    metadata["policy"]["expiry"] = json!(
        rtk_env::SystemClock
            .now()
            .saturating_add(DurationMs::from_days(90))
    );
    metadata["policy"]["q_l"] = 16.into();
    metadata["policy"]["require_charged"] = false.into();
    uses(&mut metadata["policy"]);
    // Only a shared key judges what was signed with it.
    if metadata["policy"]["bound_uses"][0]["adapter"] == "webhook-verify" {
        metadata["kind"] = "mac-key".into();
    }
    rtk(
        OPERATOR,
        &[
            "--service",
            service,
            "secret",
            "put",
            "--metadata",
            &metadata.to_string(),
        ],
        value.as_bytes(),
    )
}
fn create_with(
    service: &str,
    up: &Value,
    value: &str,
    uses: impl FnOnce(&mut Value),
) -> SecretHandleId {
    create_in(service, up, &up["solo"]["space"], value, uses)
}
/// The proposal by which `service` asks for `put`'s activation, and the policy it asks for.
fn activation(service: &str, put: &Value) -> (Value, rtk_secrets::policy::UsePolicy) {
    let proposal = result(rtk(
        OPERATOR,
        &[
            "--service",
            service,
            "proposal",
            "get",
            "--args",
            &json!({"proposal": put["reply"]["proposal_id"]}).to_string(),
        ],
        b"",
    ));
    let shown: rtk_api::dto::Rce<rtk_proto::Proposal> =
        serde_json::from_value(proposal["proposal"].clone()).unwrap();
    let (policy, _) =
        rtkd_core::ops::secret::activation_decision(&shown.decode().unwrap().decision).unwrap();
    (proposal, policy)
}
fn create_in(
    service: &str,
    up: &Value,
    space: &Value,
    value: &str,
    uses: impl FnOnce(&mut Value),
) -> SecretHandleId {
    let put = put_with(service, up, space, value, uses);
    refused(&put, "imported, pending-activation");
    let (proposal, policy) = activation(service, &put);
    // The human reads the decision on their other device and types back the code it shows.
    let (rendered, confirmation) = phone(Service::parse(service).unwrap()).confirm(
        &program("rtkd"),
        "confirm",
        &proposal.to_string(),
    );
    let read = rendered["rendered"].as_str().unwrap();
    assert!(read.contains("until "), "{rendered}");
    for said in policy
        .uses
        .iter()
        .filter_map(rtk_custodian::adapter::slack_sockets::said_of)
    {
        assert!(read.contains(said), "{rendered}");
    }
    let confirm = || {
        rtk(
            OPERATOR,
            &["--service", service, "confirm", "--args", &confirmation],
            b"",
        )
    };
    if service == "endpoint" {
        // Keep the endpoint's view and the genuine signed confirmation unchanged.
        // Only the custodian's administrator now names a different public key.
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Admission {
            principal: rtk_types::PrincipalId,
            device: rtk_types::DeviceId,
            key: rtk_crypto::VerifyingKey,
            controllers: Vec<rtk_proto::KeyMaterial>,
        }
        let path = Service::Endpoint.configured("import-device", "rce");
        let saved = fs::read(&path).ok();
        let signed: rtk_api::dto::ConfirmRequest = serde_json::from_str(&confirmation).unwrap();
        let device = signed
            .confirmation
            .unwrap()
            .decode()
            .unwrap()
            .statement
            .device;
        let key =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device)
                .verifying_key();
        let mut admission: Admission = saved
            .as_deref()
            .map(|bytes| rtk_codec::from_slice(bytes).unwrap())
            .unwrap_or(Admission {
                principal: policy.creator,
                device,
                key,
                controllers: Vec::new(),
            });
        assert_eq!(admission.principal, policy.creator);
        assert_eq!(admission.device, device);
        admission.key = key;
        fs::write(&path, rtk_codec::to_vec(&admission).unwrap()).unwrap();
        let denied = confirm();
        refused(&denied, "policy-denied");
        assert!(
            denied["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("custodian"),
            "{denied}"
        );
        fs::write(
            path,
            saved.expect("administrator recorded the deciding device"),
        )
        .unwrap();
    }
    result(confirm());
    policy.handle
}

/// One confined tool of `service` asks `api` for its resource with `handle`.
fn request(service: &str, api: &CredentialApi, handle: &SecretHandleId) -> Value {
    let mount = format!("CREDENTIAL={handle}@{}", api.origin());
    let script = format!(
        "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" {}/resource",
        api.origin()
    );
    rtk(
        OPERATOR,
        &[
            "--service",
            service,
            "run",
            "--secret",
            &mount,
            "--",
            "/usr/bin/sh",
            "-c",
            &script,
        ],
        b"",
    )
}
/// That use succeeds, and `api` has then authorized one more request.
fn use_once(service: &str, api: &CredentialApi, handle: &SecretHandleId) {
    let before = api.authorized();
    let ran = eventually(&format!("{service} uses the credential"), || {
        let reply = request(service, api, handle);
        // A service that just started may still be attaching to its broker.
        if reply["reply"]["status"] == "completed" {
            Ok(reply)
        } else {
            Err(reply.to_string())
        }
    });
    assert_eq!(ran["reply"]["result"]["exit"], 0, "{ran}");
    assert_eq!(api.authorized(), before + 1);
}
/// The operator's `rtk secret use` at the endpoint service, in the principal's own space.
fn secret_use(space: &Value, handle: &SecretHandleId, name: &str, args: Value) -> Value {
    secret_use_as(&random_request(), space, handle, name, args)
}
fn random_request() -> rtk_types::RequestId {
    let mut request = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request);
    rtk_types::RequestId::from_bytes(request)
}
fn secret_use_as(
    request: &rtk_types::RequestId,
    space: &Value,
    handle: &SecretHandleId,
    name: &str,
    args: Value,
) -> Value {
    let ask = json!({
        "space": space,
        "request": request,
        "handle": handle,
        "use_name": name,
        "args": args,
        "deadline": rtk_env::SystemClock.now().saturating_add(DurationMs::from_mins(5)),
    })
    .to_string();
    rtk(
        OPERATOR,
        &["--service", "endpoint", "secret", "use", "--args", &ask],
        b"",
    )
}
/// A contained use without a confined tool (§7.11): the credential goes where the policy pins it,
/// a destination that returns it as it is has it taken out of the answer, and a request outside the
/// policy is never sent.
fn use_through_the_api(up: &Value, api: &CredentialApi, handle: &SecretHandleId, value: &str) {
    let id = handle.to_string();
    let id = id.strip_prefix("secret:").unwrap();
    let get = |path: &str| {
        json!({"request": {
            "method": "GET",
            "path": path,
            "headers": {"authorization": format!("Bearer {id}")},
        }})
    };
    let before = api.authorized();
    for path in ["/resource", "/resource/named"] {
        let answer = result(secret_use(
            &up["solo"]["space"],
            handle,
            "contained-0",
            get(path),
        ));
        assert_eq!(answer["output"]["status"], 200, "{path}");
        assert_eq!(answer["reveal_equivalent"], true);
        let body = data_encoding::BASE64
            .decode(answer["output"]["body_base64"].as_str().unwrap().as_bytes())
            .unwrap();
        for shown in [answer.to_string().as_bytes(), &body] {
            assert!(
                !shown.windows(value.len()).any(|w| w == value.as_bytes()),
                "the credential came back from {path}"
            );
        }
    }
    let sent = api.authorized();
    assert_eq!(sent, before + 2);
    let outside = secret_use(
        &up["solo"]["space"],
        handle,
        "contained-0",
        get("/examplebucket/key"),
    );
    refused(&outside, "secret-use-denied");
    assert_eq!(api.authorized(), sent);
}
/// `service`, attached to its broker, refuses that use as `outcome`, and `api` hears nothing of it.
fn refused_use(service: &str, api: &CredentialApi, handle: &SecretHandleId, outcome: &str) {
    let before = api.authorized();
    refused(&request(service, api, handle), outcome);
    assert_eq!(api.authorized(), before);
}
