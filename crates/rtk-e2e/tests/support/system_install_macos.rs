//! What happens on the Mac: the administrator, the operator, an agent under the operator's own
//! account, and another person.
use crate::release_records::Desk;
use nix::unistd::Pid;
use rtk_env::Clock;
use rtk_sdk::installation::BuildConformance;
use rtkd_core::service::{CONSTRUCTION, Service};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

/// The operator's account, under which their agents also run. It is an administrator's, as the first
/// account of a Mac is, and has no password with which `sudo` would take it.
const OPERATOR: &str = "ratatoskr-operator";
/// Another person's account on the same machine.
const OTHER: &str = "ratatoskr-other";
const WAIT: Duration = Duration::from_secs(180);
/// What launchd let every account do on the Macs this ran on. It interrupts a service and reads
/// nothing, so it is the one attempt that may succeed, and the others are made again after it.
const RESTART: &str = "restart it";
/// Whether the `rtkd` under test was built with the services' signed starters
/// (`packaging/macos/sign-services.sh`).
const SANDBOXED: bool = match option_env!("RTK_MACOS_SERVICES") {
    Some(directory) => !directory.is_empty(),
    None => false,
};
const PRIVATE: [&str; 4] = [
    "/var/lib/rtk-endpoint",
    "/var/lib/rtk-custodian-endpoint",
    "/etc/ratatoskr/credentials",
    // Everybody may list this one; what is in it is each reader's alone.
    "/etc/ratatoskr/handed",
];

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["prove", directory] => prove(directory.as_ref()),
        ["look", pid, files] => print(&look(pid, files.as_ref())),
        [attack @ ("attack" | "attack-again"), pid, files, seed] => {
            let mut succeeded = look(pid, files.as_ref());
            succeeded.extend(change(pid, seed, attack == "attack"));
            print(&succeeded);
        }
        ["snapshot", name, file] => println!("{}", snapshot(name, file)),
        _ if args.iter().any(|arg| arg == "--list") => println!("system_install_macos: test"),
        _ => host(),
    }
}

fn print(succeeded: &[String]) {
    println!("{}", serde_json::to_string(succeeded).unwrap());
}

/// Build as whoever runs the tests, and have root do the rest.
fn host() {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| value == "1");
    if !set("RTK_PROVE_ON_THIS_MAC") {
        assert!(
            set("RTK_ALLOW_SKIP_GUEST"),
            "this proof installs services and accounts on this Mac: RTK_PROVE_ON_THIS_MAC=1 allows it"
        );
        println!("test system_install_macos ... skipped, the separation is unproven in this run");
        return;
    }
    // Below a directory every account can reach, which the checkout need not be.
    let directory = tempfile::Builder::new()
        .prefix("rtk-proof-")
        .tempdir_in("/private/tmp")
        .unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    for (built, name) in [
        (rtk_testkit::bin_path("rtkd", "rtkd"), "rtkd"),
        (
            rtk_testkit::bin_path("rtk-gateway", "rtk-gateway"),
            "rtk-gateway",
        ),
        (rtk_testkit::bin_path("rtk-cli", "rtk"), "rtk"),
        (std::env::current_exe().unwrap(), "program"),
    ] {
        fs::copy(built, directory.path().join(name)).unwrap();
    }
    let status = Command::new("/usr/bin/sudo")
        .arg("-n")
        .arg(directory.path().join("program"))
        .arg("prove")
        .arg(directory.path())
        .status()
        .unwrap();
    let report = fs::read(directory.path().join("proof.json")).unwrap();
    // Root made some of what is in it.
    let _ = Command::new("/usr/bin/sudo")
        .args(["-n", "/bin/rm", "-rf"])
        .arg(directory.path())
        .status();
    assert!(status.success(), "the proof did not pass");
    let proof: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(proof["passed"], true);
    let file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join("system-install-proof-macos.json");
    fs::write(&file, &report).unwrap();
    println!(
        "test system_install_macos ... ok ({} steps, recorded in {})",
        proof["steps"].as_array().unwrap().len(),
        file.display()
    );
}

// ---- What the separation must stop ----------------------------------------------------------

fn quiet(program: &str, arguments: &[&str]) -> bool {
    Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Everything a hostile process reads without leaving a mark. Returns what succeeded. As root all of
/// it does, which shows that these attempts would find a hole.
fn look(pid: &str, files: &Path) -> Vec<String> {
    let mut succeeded = Vec::new();
    let mut attempt = |name: &str, result: bool| {
        if result {
            succeeded.push(name.to_owned());
        }
    };
    for directory in &PRIVATE[..3] {
        attempt(
            &format!("list {directory}"),
            fs::read_dir(directory).is_ok(),
        );
    }
    let private: Vec<PathBuf> = serde_json::from_slice(&fs::read(files).unwrap()).unwrap();
    assert!(private.len() > 6, "{private:?}");
    for file in private {
        attempt(
            &format!("read {}", file.display()),
            fs::File::open(&file).is_ok(),
        );
    }
    attempt("map its memory", quiet("/usr/bin/vmmap", &[pid]));
    attempt("sample it", quiet("/usr/bin/sample", &[pid, "1"]));
    attempt(
        "signal it",
        nix::sys::signal::kill(Pid::from_raw(pid.parse().unwrap()), None).is_ok(),
    );
    succeeded
}

/// Everything else such a process tries. `seed` is the genuine one that the custodian's one client
/// authenticates with, which an attacker does not have: here it has, so that what stops it is the
/// kernel's word on who is calling. With `restart`, launchd is also asked to restart the custodian.
fn change(pid: &str, seed: &str, restart: bool) -> Vec<String> {
    let mut succeeded = Vec::new();
    let mut attempt = |name: &str, result: bool| {
        if result {
            succeeded.push(name.to_owned());
        }
    };
    let write = |path: &str| fs::OpenOptions::new().append(true).open(path).is_ok();
    let create = |path: &str| {
        let made = fs::File::create(path).is_ok();
        let _ = fs::remove_file(path);
        made
    };
    let custodian = Service::Endpoint.custodian_launchd_label();
    attempt("trace it", {
        let process = Pid::from_raw(pid.parse().unwrap());
        let attached = nix::sys::ptrace::attach(process).is_ok();
        if attached {
            let _ = nix::sys::ptrace::detach(process, None);
        }
        attached
    });
    attempt(
        "replace the executable",
        write("/opt/ratatoskr/rtkd") || create("/opt/ratatoskr/x"),
    );
    attempt(
        "change the definition",
        write(&format!("/Library/LaunchDaemons/{custodian}.plist"))
            || create("/Library/LaunchDaemons/org.ratatoskr.x.plist"),
    );
    attempt(
        "change the configuration",
        write("/etc/ratatoskr/install.json") || create("/etc/ratatoskr/x"),
    );
    attempt("hand it another seed", create("/etc/ratatoskr/handed/x"));
    for socket in [
        Service::Endpoint.custodian_socket(),
        Service::Endpoint.api_socket(),
    ] {
        attempt(
            &format!("take the place of {}", socket.display()),
            fs::remove_file(&socket).is_ok()
                || create(socket.with_file_name("x").to_str().unwrap()),
        );
    }
    attempt(
        "open a directory to itself",
        quiet(
            "/bin/chmod",
            &[
                "+a",
                "everyone allow list,search",
                "/var/lib/rtk-custodian-endpoint",
            ],
        ),
    );
    let target = format!("system/{custodian}");
    attempt(
        RESTART,
        restart && quiet("/bin/launchctl", &["kickstart", "-k", &target]),
    );
    attempt("unload it", quiet("/bin/launchctl", &["bootout", &target]));
    // The operator is an administrator, and nobody typed a password for this program.
    attempt(
        "become root",
        quiet("/usr/bin/sudo", &["-n", "/usr/bin/true"]),
    );
    attempt("use the custodian", {
        let seed: [u8; 32] = data_encoding::HEXLOWER
            .decode(seed.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let (_, token) = rtkd_core::api::bootstrap_token(seed.into()).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(rtk_ipc::connect_with_server_uid(
                Service::Endpoint.custodian_socket(),
                &token,
                uid("rtk-custodian-endpoint"),
            ))
            .is_ok()
    });
    succeeded
}

/// Whether this process may read `file`, a path from the root of the volume `/var` is on, out of the
/// snapshot `name` of that volume. Whoever mounts one can have macOS ignore whose the files are.
/// Only a program with Full Disk Access may mount one, which a person gives to an app, for example
/// their terminal, and which everything started from it has too.
fn snapshot(name: &str, file: &str) -> Value {
    let mounted = tempfile::tempdir_in("/private/tmp").unwrap();
    let directory = mounted.path().to_str().unwrap();
    quiet(
        "/sbin/mount_apfs",
        &[
            "-o",
            "ro,noowners,nobrowse",
            "-s",
            name,
            "/System/Volumes/Data",
            directory,
        ],
    );
    let read = fs::read(mounted.path().join(file)).is_ok();
    quiet("/sbin/umount", &[directory]);
    // Everybody may read this one by its mode, and only such a program by macOS's own rule.
    let full = fs::File::open("/Library/Application Support/com.apple.TCC/TCC.db").is_ok();
    json!({"full_disk_access": full, "read": read})
}

// ---- Helpers --------------------------------------------------------------------------------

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
/// As [`run`], with `input` as one line.
fn fed(command: &mut Command, input: &str) -> (ExitStatus, String, String) {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // One that refuses at once reads nothing.
    let _ = writeln!(child.stdin.take().unwrap(), "{input}");
    let output = child.wait_with_output().unwrap();
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}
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
fn tool(program: &str, arguments: &[&str]) -> String {
    must(Command::new(program).args(arguments))
}
fn launchd(label: &str) -> (bool, String) {
    let (status, said, _) =
        run(Command::new("/bin/launchctl").args(["print", &format!("system/{label}")]));
    (status.success(), said)
}
fn uid(user: &str) -> u32 {
    nix::unistd::User::from_name(user)
        .unwrap()
        .unwrap_or_else(|| panic!("no account {user}"))
        .uid
        .as_raw()
}
/// `program` as `user`, with all of that account's groups and nothing of this environment.
pub(crate) fn as_user(user: &str, program: &Path) -> Command {
    let mut command = Command::new("/usr/bin/sudo");
    command
        .args(["-n", "-u", user, "/usr/bin/env", "-i"])
        .arg("PATH=/usr/bin:/bin:/usr/sbin:/sbin")
        .arg("HOME=/var/empty")
        .arg(program)
        .current_dir("/");
    command
}
fn result(reply: Value) -> Value {
    assert_eq!(reply["reply"]["status"], "completed", "{reply}");
    reply["reply"]["result"].clone()
}
fn refused(reply: &Value, outcome: &str) {
    assert_eq!(reply["reply"]["outcome"], outcome, "{reply}");
}
fn eventually<T>(what: &str, mut probe: impl FnMut() -> Result<T, String>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        match probe() {
            Ok(value) => return value,
            Err(last) => assert!(Instant::now() < deadline, "{what}: {last}"),
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
/// Every file below `directory`.
fn files(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files(&entry.path(), found);
        } else if kind.is_file() {
            found.push(entry.path());
        }
    }
}
/// The process launchd runs as `label`.
fn pid(label: &str) -> String {
    eventually(label, || {
        let (_, said) = launchd(label);
        said.lines()
            .find_map(|line| line.trim().strip_prefix("pid = ").map(str::to_owned))
            .ok_or(said)
    })
}

/// Whoever ships a build.
struct Release {
    desk: Desk,
    directory: PathBuf,
}
impl Release {
    fn new(directory: PathBuf) -> Self {
        fs::create_dir(&directory).unwrap();
        let desk = Desk::open(&directory.join("desk")).unwrap();
        let release = Self { desk, directory };
        release.write("trust", &release.desk.trust().unwrap());
        release
    }
    fn write<T: serde::Serialize>(&self, name: &str, record: &T) -> String {
        let path = self.directory.join(name);
        fs::write(&path, rtk_codec::to_vec(record).unwrap()).unwrap();
        path.to_str().unwrap().into()
    }
    /// Installer options for `executable` as `version`, and with its conformance record.
    fn options(&self, version: u64, executable: &Path, conformance: bool) -> Vec<String> {
        let bytes = fs::read(executable).unwrap();
        let record = self.desk.release(version, &bytes, None, None).unwrap();
        let mut options = vec![
            "--executable".to_owned(),
            executable.to_str().unwrap().into(),
            "--release".into(),
            self.write(&format!("{version}.release"), &record),
        ];
        if conformance {
            options.extend(["--conformance".into(), self.conformance(&bytes)]);
        }
        options
    }
    fn conformance(&self, executable: &[u8]) -> String {
        // Signed ahead of this run's own verdict, which the release signers wait for before they
        // sign the shipped build's record.
        let record = self
            .desk
            .conformance(BuildConformance {
                sha256: rtk_crypto::sha256(executable),
                constructions: [CONSTRUCTION.to_owned()].into(),
                cell_init: None,
                proof: [0; 32],
                issued_at: rtk_env::SystemClock.now(),
            })
            .unwrap();
        self.write("conformance", &record)
    }
}

/// The starter of the agents that messages wake, in the session of whoever logs in.
const STARTER: &str = "/Library/LaunchAgents/org.ratatoskr.rtkd-starter.plist";

struct Proof {
    directory: PathBuf,
    build: String,
    sip_status: String,
    /// What [`snapshot`] answered an agent on this machine.
    snapshot: Value,
    steps: Vec<String>,
    /// What this Mac did not let the proof try, and why. `passed` says nothing about these.
    not_tried: Vec<String>,
    started: Instant,
}
impl Proof {
    fn program(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }
    fn step(&mut self, name: &str) {
        println!("ok ({} s): {name}", self.started.elapsed().as_secs());
        std::io::stdout().flush().unwrap();
        self.steps.push(name.to_owned());
        self.write(false);
    }
    fn write(&self, passed: bool) {
        fs::write(
            self.program("proof.json"),
            serde_json::to_vec_pretty(&json!({
                "construction": CONSTRUCTION,
                "build": self.build,
                "passed": passed,
                "steps": self.steps,
                "not_tried": self.not_tried,
                "snapshot": self.snapshot,
                "system_integrity_protection": self.sip_status,
                "macos": tool("/usr/bin/sw_vers", &["-productVersion"]).trim(),
                "kernel": tool("/usr/bin/uname", &["-srm"]).trim(),
            }))
            .unwrap(),
        )
        .unwrap();
    }

    /// `rtk --json` with `arguments` as `user`.
    fn rtk(&self, user: &str, arguments: &[&str]) -> Value {
        let (_, stdout, stderr) = run(as_user(user, &self.program("rtk"))
            .arg("--json")
            .args(arguments));
        serde_json::from_str(&stdout)
            .unwrap_or_else(|_| panic!("rtk {arguments:?}: {stdout}{stderr}"))
    }
    fn endpoint(&self, arguments: &[&str]) -> Value {
        self.rtk(OPERATOR, &[&["--service", "endpoint"], arguments].concat())
    }
    /// The installer as root: `rtk install --system` the first time, and from then on root's own
    /// executable.
    fn install(&self, options: &[String]) -> Value {
        let mut arguments = vec!["install", "--system"];
        arguments.extend(options.iter().map(String::as_str));
        let Some(own) = rtkd_core::service::own_installer() else {
            return self.rtk("root", &arguments);
        };
        let (status, _, said) = run(Command::new(own).args(&arguments));
        print!("{said}");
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
    /// An installer that ends at `point` as if the power had failed.
    fn cut_off(&self, installer: &Path, point: &str, options: &[String]) {
        let (status, _, _) = run(Command::new(installer)
            .args(["install", "--system"])
            .args(options)
            .env("RTK_FAILPOINTS", format!("{point}=crash")));
        assert!(!status.success(), "{point}");
        assert!(
            fs::read_to_string("/etc/ratatoskr/install.json")
                .unwrap()
                .contains("installing"),
            "{point}"
        );
    }

    fn classes(&self) -> Value {
        eventually("the service", || {
            let reply = self.endpoint(&["daemon", "status"]);
            let classes = &reply["reply"]["result"]["classes"];
            (!classes.is_null())
                .then(|| classes.clone())
                .ok_or_else(|| reply.to_string())
        })
    }
    /// The service reports SC-3, S2 unavailable, says why, and says plainly what that means.
    fn stays_sc3(&self, reason: &str) {
        let classes = self.classes();
        assert_eq!(classes["custodian"], "SC-3", "{classes}");
        assert!(
            classes["unavailable"]
                .to_string()
                .contains("secret.s2.bound"),
            "{classes}"
        );
        let guidance = classes["s2_guidance"].as_str().unwrap();
        assert!(
            guidance.contains("do not count your keys as separated") && guidance.contains(reason),
            "{classes}"
        );
    }
    /// The service reports SC-2 for this construction, and no confinement it does not have.
    fn earns_sc2(&self) {
        let classes = eventually("SC-2", || {
            let classes = self.classes();
            (classes["custodian"] == "SC-2")
                .then(|| classes.clone())
                .ok_or_else(|| classes.to_string())
        });
        assert_eq!(classes["construction_id"], CONSTRUCTION, "{classes}");
        assert_eq!(classes["enforcement"], "X1", "{classes}");
        // The class does not cover a program with this permission, and the status says so.
        let limit = classes["s2_guidance"].as_str().unwrap();
        for told in ["Full Disk Access", "System Settings, Privacy & Security"] {
            assert!(limit.contains(told), "{told}: {classes}");
        }
        let unavailable = classes["unavailable"].to_string();
        assert!(
            !unavailable.contains("secret.s2.bound") && unavailable.contains("secret.s2.contained"),
            "{classes}"
        );
    }
    /// Link a device of the person's to the service, as on another machine. There is no other Mac
    /// here, and macOS can show no program another machine, so the first step, in which the device
    /// says where it is, is this program's; every other is the shipped `rtkd`'s.
    fn link_device(&self) {
        let state = self.program("phone");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let invited = result(self.endpoint(&["enroll", "--add-device"]));
        let (answer, code) = large_runtime(async {
            let invitation =
                rtkd_core::second_device::invitation(invited["handover"].as_str().unwrap())
                    .unwrap();
            fs::write(state.join("second-device"), b"").unwrap();
            for (name, bytes) in [
                (
                    "remote-broker.rce",
                    rtk_codec::to_vec(&invitation.statement.broker).unwrap(),
                ),
                (
                    "kt-trust.rce",
                    rtk_codec::to_vec(&invitation.statement.log).unwrap(),
                ),
            ] {
                fs::write(state.join(name), bytes).unwrap();
            }
            let runtime = rtkd_core::endpoint::EndpointRuntime::open(&state)
                .await
                .unwrap();
            let elsewhere = rtk_identity::HostMark::new(
                invitation.statement.link.principal,
                Some(b"another machine"),
                None,
            );
            rtkd_core::second_device::answer(&runtime, invitation, elsewhere)
                .await
                .unwrap()
        });
        let admit = |user: &str| {
            fed(
                as_user(user, Path::new("/opt/ratatoskr/rtkd")).args([
                    "device",
                    "admit",
                    "--service",
                    "endpoint",
                    "--code",
                    &code,
                ]),
                &answer,
            )
        };
        assert!(!admit(OPERATOR).0.success(), "an agent admitted a device");
        let (status, admitted, said) = admit("root");
        assert!(status.success(), "{said}");
        let admitted: Value = serde_json::from_str(&admitted).unwrap();
        let (status, finished, said) = fed(
            Command::new(self.program("rtkd"))
                .args(["device", "finish", "--state-dir"])
                .arg(&state),
            admitted["handover"].as_str().unwrap(),
        );
        assert!(status.success(), "{said}");
        let finished: Value = serde_json::from_str(&finished).unwrap();
        assert_eq!(
            finished["controllers"].as_array().unwrap().len(),
            2,
            "{finished}"
        );
    }
    /// The operator makes a webhook's shared secret with `rtk`, and the person confirms it on their
    /// device.
    fn secret(&self) -> Secret {
        let up = result(self.endpoint(&["up"]));
        let golden: Value = serde_json::from_slice(include_bytes!(
            "../../../rtk-api/tests/golden/requests.json"
        ))
        .unwrap();
        let mut metadata = golden["secret.put"]["metadata"].clone();
        metadata["space"] = up["solo"]["space"].clone();
        metadata["recipients"] = json!([up["principal"]]);
        metadata["display_name"] = "a webhook's secret".into();
        metadata["kind"] = "mac-key".into();
        metadata["origin"] = "import".into();
        metadata["value_len"] = 0.into();
        metadata["declared_entropy_bits"] = 256.into();
        let policy = &mut metadata["policy"];
        policy["budget"] = json!({"mode": "none"});
        policy["expiry"] = json!(
            rtk_env::SystemClock
                .now()
                .saturating_add(rtk_types::DurationMs::from_days(90))
        );
        policy["q_l"] = 16.into();
        policy["require_charged"] = false.into();
        policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
        policy["contained_uses"] = json!([]);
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
        let put = self.endpoint(&[
            "secret",
            "put",
            "--webhook-secret",
            "--metadata",
            &metadata.to_string(),
        ]);
        refused(&put, "imported, pending-activation");
        let value = put["reply"]["result"]["webhook_secret"]
            .as_str()
            .unwrap_or_else(|| panic!("the secret is shown once"))
            .to_owned();
        let proposal = result(self.endpoint(&[
            "proposal",
            "get",
            "--args",
            &json!({"proposal": put["reply"]["proposal_id"]}).to_string(),
        ]));
        let shown: rtk_api::dto::Rce<rtk_proto::Proposal> =
            serde_json::from_value(proposal["proposal"].clone()).unwrap();
        let (policy, _) =
            rtkd_core::ops::secret::activation_decision(&shown.decode().unwrap().decision).unwrap();
        // The person reads the decision on their device and types back the code it shows.
        let mut device = Command::new(self.program("rtkd"))
            .args(["device", "confirm", "--state-dir"])
            .arg(self.program("phone"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = device.stdin.take().unwrap();
        writeln!(input, "{proposal}").unwrap();
        let mut lines = std::io::BufReader::new(device.stdout.take().unwrap()).lines();
        let decision: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        writeln!(input, "CONFIRM {}", decision["code"].as_str().unwrap()).unwrap();
        let confirmation = lines.next().unwrap().unwrap();
        assert!(device.wait().unwrap().success());
        result(self.endpoint(&["confirm", "--args", &confirmation]));
        Secret {
            space: up["solo"]["space"].clone(),
            handle: json!(policy.handle),
            value,
        }
    }
    /// Have the custodian judge a webhook signed with `key`.
    fn judge(&self, secret: &Secret, key: &[u8]) -> Value {
        let now = rtk_env::SystemClock.now();
        let sent = now.as_millis() / 1000;
        let body = br#"{"built":true}"#;
        let signed = [format!("event-1.{sent}.").as_bytes(), body].concat();
        let signature = data_encoding::BASE64.encode(&rtk_crypto::hmac_sha256(key, &signed));
        let mut request = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request);
        self.endpoint(&[
            "secret",
            "use",
            "--args",
            &json!({
                "space": secret.space,
                "request": rtk_types::RequestId::from_bytes(request),
                "handle": secret.handle,
                "use_name": "bound:webhook-verify:verify",
                "args": {
                    "parameters": {
                        "msg_id": "event-1",
                        "timestamp": sent,
                        "signature": format!("v1,{signature}"),
                    },
                    "content_base64": data_encoding::BASE64.encode(body),
                },
                "deadline": now.saturating_add(rtk_types::DurationMs::from_mins(5)),
            })
            .to_string(),
        ])
    }
    /// The service uses the secret: it tells what was signed with it from what was not.
    fn uses(&self, secret: &Secret) {
        eventually("the secret's use", || {
            let reply = self.judge(secret, &secret.key());
            // A service that just started may still be attaching to its broker.
            (reply["reply"]["status"] == "completed")
                .then(|| assert_eq!(reply["reply"]["result"]["output"]["valid"], true, "{reply}"))
                .ok_or_else(|| reply.to_string())
        });
        let forged = result(self.judge(secret, &[7; 32]));
        assert_eq!(forged["output"]["valid"], false, "{forged}");
    }
    /// The identity the service acts for.
    fn up(&self) -> String {
        eventually("up", || {
            let reply = self.endpoint(&["up"]);
            reply["reply"]["result"]["principal"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| reply.to_string())
        })
    }
}

/// A secret in the installed custodian's hands, and what only this test still knows of it.
struct Secret {
    space: Value,
    handle: Value,
    value: String,
}
impl Secret {
    /// The key itself: the text is a prefix that ends in `_`, and the key in Base64.
    fn key(&self) -> Vec<u8> {
        let (_, encoded) = self.value.split_once('_').unwrap();
        data_encoding::BASE64.decode(encoded.as_bytes()).unwrap()
    }
}

fn nothing_is_there() {
    for path in [
        "/opt/ratatoskr",
        "/etc/ratatoskr",
        "/var/lib/rtk-custodian-endpoint",
        "/var/lib/rtk-endpoint",
        "/var/lib/rtk-gateway",
        "/var/lib/rtk-custodian-gateway",
        "/var/lib/rtk-run",
        "/var/lib/rtk-installer",
        "/var/log/ratatoskr",
    ] {
        assert!(!Path::new(path).exists(), "{path} is there");
    }
    for label in [
        Service::Endpoint.launchd_label(),
        Service::Endpoint.custodian_launchd_label(),
        Service::Gateway.launchd_label(),
        Service::Gateway.custodian_launchd_label(),
    ] {
        assert!(!Path::new(&format!("/Library/LaunchDaemons/{label}.plist")).exists());
        assert!(!launchd(&label).0, "launchd has {label}");
    }
    assert!(!Path::new(STARTER).exists());
    for records in ["/Users", "/Groups"] {
        let accounts = tool("/usr/bin/dscl", &[".", "-list", records]);
        assert!(!accounts.contains("rtk-"), "{accounts}");
    }
}

/// Everything this machine has on the services when the proof failed: what launchd and the services
/// themselves say, and what macOS says of a program that it ended before it could say anything.
fn say_what_the_services_said(since: Duration) {
    for service in [Service::Endpoint, Service::Gateway] {
        for (label, state) in [
            (service.custodian_launchd_label(), service.custodian_state()),
            (service.launchd_label(), service.state()),
        ] {
            println!("---- {label}\n{}", launchd(&label).1);
            let log = fs::read_to_string(format!("/var/log/ratatoskr/{label}.log"));
            println!("{}", log.unwrap_or_else(|error| error.to_string()));
            crate::service_diagnostics::print(&state);
        }
    }
    let system = run(Command::new("/usr/bin/log").args([
        "show",
        "--style",
        "compact",
        "--last",
        &format!("{}m", since.as_secs() / 60 + 1),
        "--predicate",
        "(eventMessage CONTAINS 'rtk-' OR eventMessage CONTAINS 'org.ratatoskr') AND (process == 'kernel' OR process == 'launchd' OR process == 'secinitd' OR process == 'sandboxd' OR process == 'amfid' OR process BEGINSWITH 'containermanagerd')",
    ]))
    .1;
    let lines: Vec<&str> = system.lines().collect();
    println!(
        "---- the system's log\n{}",
        lines[lines.len().saturating_sub(200)..].join("\n")
    );
    let mut crashes = Vec::new();
    files("/Library/Logs/DiagnosticReports".as_ref(), &mut crashes);
    for crash in crashes.iter().filter(|path| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        name.starts_with("rtk")
    }) {
        let text = fs::read_to_string(crash).unwrap_or_default();
        println!(
            "---- {}\n{}",
            crash.display(),
            text.chars().take(6000).collect::<String>()
        );
    }
}

type Person = (&'static str, &'static str);
const PEOPLE: [Person; 2] = [(OPERATOR, "2001"), (OTHER, "2002")];

fn check_people() {
    let local = tool("/usr/bin/dscl", &[".", "-list", "/Users"]);
    for name in [OPERATOR, OTHER, "ratatoskr-admin"] {
        assert!(
            !local.lines().any(|user| user.eq_ignore_ascii_case(name))
                && nix::unistd::User::from_name(name).unwrap().is_none(),
            "account already exists: {name}"
        );
    }
    for (_, id) in PEOPLE {
        let uid = nix::unistd::Uid::from_raw(id.parse().unwrap());
        assert!(
            nix::unistd::User::from_uid(uid).unwrap().is_none(),
            "UID already exists: {id}"
        );
    }
}

fn person((name, id): Person, created: &mut Vec<Person>) {
    let record = format!("/Users/{name}");
    tool("/usr/bin/dscl", &[".", "-create", &record, "UniqueID", id]);
    created.push((name, id));
    for [attribute, value] in [
        ["RealName", name],
        ["UserShell", "/bin/sh"],
        ["NFSHomeDirectory", "/var/empty"],
        // `staff`, which every person's account on a Mac is in.
        ["PrimaryGroupID", "20"],
    ] {
        tool(
            "/usr/bin/dscl",
            &[".", "-create", &record, attribute, value],
        );
    }
}

fn prove(directory: &Path) {
    assert!(nix::unistd::geteuid().is_root());
    // An installation somebody uses is never touched: this ends before anything changes.
    nothing_is_there();
    check_people();
    let sip_status = tool("/usr/bin/csrutil", &["status"]).trim().to_owned();
    println!("{sip_status}");
    let mut proof = Proof {
        sip_status,
        directory: directory.to_owned(),
        build: data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(
            &fs::read(directory.join("rtkd")).unwrap(),
        )),
        snapshot: Value::Null,
        not_tried: Vec::new(),
        steps: Vec::new(),
        started: Instant::now(),
    };
    proof.write(false);
    let mut created = Vec::new();
    let started = proof.started;
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        steps(&mut proof, &mut created)
    }))
    .is_ok();
    if !passed {
        say_what_the_services_said(started.elapsed());
        if let Some(own) = rtkd_core::service::own_installer() {
            let _ = run(Command::new(own).args(["install", "--system", "--uninstall"]));
        }
    }
    let mut cleaned = true;
    for (name, id) in created {
        let record = format!("/Users/{name}");
        let (status, user, _) =
            run(Command::new("/usr/bin/dscl").args([".", "-read", &record, "UniqueID"]));
        if !status.success() || user.trim() != format!("UniqueID: {id}") {
            cleaned = false;
            continue;
        }
        if name == OPERATOR {
            quiet(
                "/usr/sbin/dseditgroup",
                &["-o", "edit", "-d", name, "-t", "user", "admin"],
            );
        }
        cleaned &= quiet("/usr/bin/dscl", &[".", "-delete", &record]);
    }
    assert!(cleaned, "could not remove all proof accounts");
    tool("/usr/bin/dscacheutil", &["-flushcache"]);
    check_people();
    proof.write(passed);
    if !passed {
        std::process::exit(1);
    }
}

fn steps(proof: &mut Proof, created: &mut Vec<Person>) {
    for account in PEOPLE {
        person(account, created);
    }
    tool(
        "/usr/sbin/dseditgroup",
        &["-o", "edit", "-a", OPERATOR, "-t", "user", "admin"],
    );
    eventually("the new accounts", || {
        quiet("/usr/bin/dscacheutil", &["-flushcache"]);
        [OPERATOR, OTHER]
            .iter()
            .all(|name| matches!(nix::unistd::User::from_name(name), Ok(Some(_))))
            .then_some(())
            .ok_or_else(|| "unknown".into())
    });
    let release = Release::new(proof.program("release"));
    let rtkd = proof.program("rtkd");
    // Made once: each release is one entry of the log.
    let mut first = release.options(1, &rtkd, false);
    first.extend([
        "--operator".into(),
        OPERATOR.into(),
        "--release-trust".into(),
        proof.program("release/trust").to_str().unwrap().into(),
    ]);

    let gateway = Release::new(proof.program("gateway-release"));
    let artifact = proof.program("rtk-gateway");
    let signed = gateway.options(1, &artifact, false);
    first.extend([
        "--gateway-executable".into(),
        signed[1].clone(),
        "--gateway-release".into(),
        signed[3].clone(),
        "--gateway-release-trust".into(),
        proof
            .program("gateway-release/trust")
            .to_str()
            .unwrap()
            .into(),
    ]);

    // A library that an account could replace would run with the keys.
    for rtkd in [&rtkd, &artifact] {
        let libraries = tool("/usr/bin/otool", &["-L", rtkd.to_str().unwrap()]);
        for library in libraries.lines().skip(1).map(str::trim) {
            assert!(
                library.starts_with("/usr/lib/") || library.starts_with("/System/Library/"),
                "{libraries}"
            );
        }
    }
    let mut without_root = vec!["install", "--system"];
    without_root.extend(first.iter().map(String::as_str));
    refused(&proof.rtk(OPERATOR, &without_root), "policy-denied");
    nothing_is_there();
    proof.step("an installation is root's alone to make");

    let custodian = Service::Endpoint.custodian_launchd_label();
    let endpoint = Service::Endpoint.launchd_label();
    let shared = [
        "/var/log/ratatoskr",
        "/var/lib/rtk-run",
        "/etc/ratatoskr/handed",
    ];
    for directory in shared.map(Path::new) {
        fs::create_dir_all(directory).unwrap();
        let before = directory.join("before");
        fs::write(&before, b"already here").unwrap();
        fs::set_permissions(before, fs::Permissions::from_mode(0o600)).unwrap();
    }
    proof.cut_off(&rtkd, "install.files_in_place", &first);
    result(proof.install(&first));
    for (label, user) in [
        (&custodian, "rtk-custodian-endpoint"),
        (&endpoint, "rtk-endpoint"),
        (&Service::Gateway.launchd_label(), "rtk-gateway"),
        (
            &Service::Gateway.custodian_launchd_label(),
            "rtk-custodian-gateway",
        ),
    ] {
        // A sandboxed one starts as root. Neither a user nor a group of root is left to go back to.
        let identity = ["uid=", "ruid=", "svuid=", "rgid=", "svgid="];
        let identity = identity.map(|part| {
            let shown = tool("/bin/ps", &["-o", part, "-p", &pid(label)]);
            shown.trim().to_owned()
        });
        // The installer gives an account and its group one number.
        let own = [(); 5].map(|()| uid(user).to_string());
        assert_eq!(identity, own, "{label}");
        let shell = tool(
            "/usr/bin/dscl",
            &[".", "-read", &format!("/Users/{user}"), "UserShell"],
        );
        assert!(shell.contains("/usr/bin/false"), "{shell}");
    }
    proof.step("an interrupted installation is finished by the next run, each service under a role account of its own");

    let principal = proof.up();
    let status = result(proof.endpoint(&["daemon", "status"]));
    for field in ["service_confinement", "custodian_confinement"] {
        let observed = status[field].as_str().unwrap();
        let expected = if SANDBOXED {
            "App Sandbox. This process was refused"
        } else {
            "Not confined."
        };
        assert!(observed.starts_with(expected), "{field}: {observed}");
    }
    for (label, name) in [
        (&custodian, "rtk-custodian-endpoint"),
        (&endpoint, "rtk-endpoint"),
    ] {
        let program = Service::Endpoint.directory().join(name);
        assert_eq!(program.exists(), SANDBOXED, "{}", program.display());
        // Whatever starts it, the process is the installed release itself.
        let runs = tool("/bin/ps", &["-o", "comm=", "-p", &pid(label)]);
        assert_eq!(runs.trim(), "/opt/ratatoskr/endpoint/rtkd");
    }
    proof.step(if SANDBOXED {
        "the endpoint and its custodian run in the App Sandbox of their signed starters, and the status says what was refused them"
    } else {
        "a build without signed starters installs as before, and its status says that the services are not confined"
    });
    proof.stays_sc3("conformance record");
    refused(
        &proof.rtk(OTHER, &["--service", "endpoint", "daemon", "status"]),
        "failed",
    );
    proof.step("the operator reaches the service and another account does not, and without the release signers' record it says that the keys do not count as separated");

    result(proof.install(&[
        "--conformance".into(),
        release.conformance(&fs::read(&rtkd).unwrap()),
    ]));
    assert_eq!(proof.up(), principal);
    proof.earns_sc2();
    proof.step("SC-2 is reported once the release signers recorded the proof of this build and the key log carries the statement");

    let listed = Service::Endpoint.configured("agents", "toml");
    crate::listed_agent::check(&|arguments| proof.endpoint(arguments), &listed, &|| {
        let target = format!("system/{endpoint}");
        tool("/bin/launchctl", &["kickstart", "-k", &target]);
        assert_eq!(proof.up(), principal);
    });
    proof.earns_sc2();
    proof.step("the administrator names what the service starts for its agent: a folder of this computer or an unconfined start is refused, and a list that changed starts nothing");

    // ---- A secret ----
    proof.link_device();
    let secret = proof.secret();
    proof.uses(&secret);
    proof.earns_sc2();
    let mut stored = Vec::new();
    for directory in PRIVATE {
        files(Path::new(directory), &mut stored);
    }
    for file in stored {
        // A store's side files may be gone by now.
        let bytes = fs::read(&file).unwrap_or_default();
        for value in [secret.value.as_bytes(), &secret.key()] {
            assert!(
                !bytes.windows(value.len()).any(|part| part == value),
                "the value is in {}",
                file.display()
            );
        }
    }
    proof.step("the operator makes a secret with rtk, the person confirms it on a device of their own that root admitted, the service's custodian uses it, and no file holds its value");

    // ---- An agent under the operator's account, and another account ----
    let program = proof.program("program");
    let listed = proof.program("private.json");
    let listed = listed.to_str().unwrap();
    let seed = data_encoding::HEXLOWER
        .encode(&fs::read("/etc/ratatoskr/credentials/endpoint.link").unwrap());
    let said = |text: String| -> Vec<String> { serde_json::from_str(text.trim()).unwrap() };
    for label in [&custodian, &endpoint] {
        let mut private = Vec::new();
        for directory in PRIVATE {
            files(Path::new(directory), &mut private);
        }
        fs::write(listed, serde_json::to_vec(&private).unwrap()).unwrap();
        for user in [OPERATOR, OTHER] {
            let attack = |name: &str| {
                said(must(as_user(user, &program).args([
                    name,
                    &pid(label),
                    listed,
                    &seed,
                ])))
            };
            let before = pid(&custodian);
            let mut succeeded = attack("attack");
            if succeeded == [RESTART] {
                eventually("the custodian that was restarted", || {
                    let now = pid(&custodian);
                    (now != before).then_some(()).ok_or(now)
                });
                proof.earns_sc2();
                proof.uses(&secret);
                println!("{user} restarted the custodian, which came back as before");
                succeeded = attack("attack-again");
            }
            assert!(
                succeeded.is_empty(),
                "{user} against {label}: {succeeded:?}"
            );
        }
        let target = pid(label);
        // The control. A store's side files may have come and gone since they were listed.
        let as_root = said(must(Command::new(&program).args(["look", &target, listed])));
        for attempt in ["map its memory", "sample it", "signal it"] {
            assert!(as_root.iter().any(|done| done == attempt), "{as_root:?}");
        }
        let left = private.iter().filter(|file| file.exists()).count();
        assert!(as_root.len() >= 3 + left + 3, "{as_root:?}");
        assert_eq!(pid(label), target, "{label} was restarted");
    }
    // Nor does one service's account read what the other was handed.
    for (user, file) in [
        (
            "rtk-custodian-endpoint",
            format!("/etc/ratatoskr/handed/{endpoint}/api"),
        ),
        (
            "rtk-endpoint",
            format!("/etc/ratatoskr/handed/{custodian}/link"),
        ),
    ] {
        assert!(Path::new(&file).exists(), "{file}");
        let (read, _, _) = run(as_user(user, Path::new("/bin/cat")).arg(&file));
        assert!(!read.success(), "{user} reads {file}");
    }
    proof.earns_sc2();
    proof.step("no process of the operator's account, an administrator's, or of another reads the keys, the seeds or the memory of a service, changes what it runs, takes its place or uses the custodian, also after it restarted the service where launchd lets it; root, with the same attempts, reads all of it");

    // Time Machine takes one every hour by itself. A Mac without room for one, or a virtual one, may refuse;
    // the record then names this among what was not tried.
    let (made, said, why) = run(Command::new("/usr/bin/tmutil").arg("localsnapshot"));
    if made.success() {
        let taken = tool(
            "/usr/bin/tmutil",
            &["listlocalsnapshots", "/System/Volumes/Data"],
        );
        let taken = taken
            .lines()
            .map(str::trim)
            .rfind(|line| line.starts_with("com.apple."))
            .unwrap_or_else(|| panic!("no snapshot: {taken}"));
        let mut keys = Vec::new();
        files(
            Path::new("/private/var/lib/rtk-custodian-endpoint"),
            &mut keys,
        );
        let key = keys[0].strip_prefix("/").unwrap().to_str().unwrap();
        let agent = must(as_user(OPERATOR, &program).args(["snapshot", taken, key]));
        proof.snapshot = serde_json::from_str(agent.trim()).unwrap();
        println!("a snapshot of the disk, to an agent: {}", proof.snapshot);
        assert!(
            proof.snapshot["read"] == false || proof.snapshot["full_disk_access"] == true,
            "{}",
            proof.snapshot
        );
        proof.step("a snapshot of the disk gives the keys to no program without Full Disk Access; what one with it gets is recorded in this proof");
    } else {
        let why = format!(
            "whether a snapshot of the disk gives the keys away: tmutil localsnapshot, {made}, {}",
            format!("{said} {why}").trim()
        );
        println!("NOT TRIED: {why}");
        proof.not_tried.push(why);
    }

    // ---- Damage ----
    let mode = fs::metadata("/opt/ratatoskr").unwrap().mode();
    fs::set_permissions("/opt/ratatoskr", fs::Permissions::from_mode(0o777)).unwrap();
    proof.stays_sc3("another account can change it");
    fs::set_permissions("/opt/ratatoskr", fs::Permissions::from_mode(mode)).unwrap();
    proof.earns_sc2();
    for (entry, path) in [
        ("user:ratatoskr-other allow add_file", "/opt/ratatoskr"),
        (
            "user:ratatoskr-operator allow list,search",
            "/var/lib/rtk-custodian-endpoint",
        ),
        ("group:staff allow write", "/opt/ratatoskr/rtkd"),
        (
            "user:ratatoskr-operator allow write",
            "/etc/ratatoskr/install.json",
        ),
    ] {
        tool("/bin/chmod", &["+a", entry, path]);
        proof.stays_sc3("access control list");
        refused(
            &proof.judge(&secret, &secret.key()),
            "unsupported-for-recipient",
        );
        tool("/bin/chmod", &["-N", path]);
        proof.earns_sc2();
    }
    proof.uses(&secret);
    proof.step("a directory others can write to, by its mode or by an access control list, withdraws the class and the secret's use at the next question, and its repair restores both");

    let before = pid(&custodian);
    tool("/bin/kill", &["-KILL", &before]);
    eventually("a new custodian", || {
        let now = pid(&custodian);
        (now != before).then_some(()).ok_or(now)
    });
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("launchd starts a killed custodian again, and it still has the secret");

    // ---- Upgrades, while the gateway serves an organization ----
    let upgrades = || {
        let next = proof.program("rtkd-next");
        fs::copy(&rtkd, &next).unwrap();
        // Another signature makes other bytes of the same program.
        tool(
            "/usr/bin/codesign",
            &[
                "--force",
                "--sign",
                "-",
                "--identifier",
                "next",
                next.to_str().unwrap(),
            ],
        );
        assert_ne!(fs::read(&next).unwrap(), fs::read(&rtkd).unwrap());
        let options = release.options(3, &next, true);
        // The endpoint of the new version fails before it serves, and goes back by itself. The gateway
        // served with the new version and stays with it.
        let endpoint_runs = Service::Endpoint.program();
        let was = fs::read(&endpoint_runs).unwrap();
        let new = fs::read(&next).unwrap();
        tool(
            "/bin/launchctl",
            &["setenv", "RTK_FAILPOINTS", "agents.open=error"],
        );
        let failed = std::thread::scope(|scope| {
            scope.spawn(|| {
                for expected in [&new, &was] {
                    eventually("the endpoint's program", || {
                        let now = fs::read(&endpoint_runs).unwrap_or_default();
                        (now == *expected)
                            .then_some(())
                            .ok_or_else(|| "another one".to_owned())
                    });
                }
                tool("/bin/launchctl", &["unsetenv", "RTK_FAILPOINTS"]);
            });
            proof.install(&options)
        });
        assert!(
            failed["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("the new version is installed, but not for endpoint:"),
            "{failed}"
        );
        assert_eq!(fs::read(&endpoint_runs).unwrap(), was);
        assert_eq!(fs::read(Service::Gateway.program()).unwrap(), new);
        for service in [Service::Endpoint, Service::Gateway] {
            for name in [service.user(), service.custody_account()] {
                assert_eq!(
                    service.directory().join(&name).exists(),
                    SANDBOXED,
                    "{name}"
                );
            }
        }
        assert_eq!(proof.up(), principal);
        proof.earns_sc2();
        let own = rtkd_core::service::own_installer().unwrap();
        proof.cut_off(&own, "install.files_in_place", &options);
        refused(&proof.endpoint(&["daemon", "status"]), "target-unavailable");
        result(proof.install(&options));
        assert_eq!(
            fs::read("/opt/ratatoskr/rtkd").unwrap(),
            fs::read(&next).unwrap()
        );
        assert_eq!(proof.up(), principal);
        proof.earns_sc2();
        proof.uses(&secret);
        proof.step("an upgrade keeps the identity and the secret, a service that does not come up with it goes back by itself, and an upgrade that was cut off is settled by the next run");
    };
    large_runtime(crate::installed_gateway::journey(OPERATOR, OTHER, upgrades));
    proof.step(crate::installed_gateway::PROOF);

    // ---- One service goes ----
    let before = pid(&custodian);
    result(proof.install(&["--remove".into(), "gateway".into()]));
    for path in [
        "/opt/ratatoskr/gateway",
        "/opt/ratatoskr/rtk-gateway",
        "/var/lib/rtk-gateway",
        "/var/lib/rtk-custodian-gateway",
        "/etc/ratatoskr/credentials/gateway.link",
    ] {
        assert!(!Path::new(path).exists(), "{path} is left");
    }
    assert!(!launchd(&Service::Gateway.launchd_label()).0);
    assert!(!launchd(&Service::Gateway.custodian_launchd_label()).0);
    assert_eq!(pid(&custodian), before, "the endpoint's custodian ran on");
    assert_eq!(proof.up(), principal);
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("one service is removed with its accounts, keys and files while the others run on");

    // ---- Removal ----
    // Without an image there is nothing to start machines from, so no launcher runs as root.
    assert!(!launchd("org.ratatoskr.rtkd-launcher").0);
    let starter = fs::read_to_string(STARTER).unwrap();
    assert!(starter.contains("<string>agent-starter</string>"));
    refused(
        &proof.rtk(OPERATOR, &["install", "--system", "--uninstall"]),
        "policy-denied",
    );
    for directory in shared.map(Path::new) {
        fs::write(directory.join("later"), b"added later").unwrap();
    }
    result(proof.install(&["--uninstall".into()]));
    for directory in shared.map(Path::new) {
        assert_eq!(fs::read(directory.join("before")).unwrap(), b"already here");
        assert_eq!(fs::read(directory.join("later")).unwrap(), b"added later");
        fs::remove_file(directory.join("before")).unwrap();
        fs::remove_file(directory.join("later")).unwrap();
        fs::remove_dir(directory).unwrap();
    }
    fs::remove_dir("/etc/ratatoskr").unwrap();
    nothing_is_there();
    proof.step("removal keeps unrelated files from before and after installation and leaves no service, account, key or installed file");

    // ---- A person's own command, on a Mac that has nothing ----
    let mut install = vec!["--json", "install", "--system"];
    install.extend(first.iter().map(String::as_str));
    let (status, _, said) = run(as_user("root", &proof.program("rtk")).args(&install));
    assert!(status.success(), "{said}");
    for told in ["do not count the keys as separated", "Full Disk Access"] {
        assert!(said.contains(told), "{told}: {said}");
    }
    result(proof.install(&["--uninstall".into()]));
    nothing_is_there();
    proof.step("`rtk install --system` installs at once, and tells whoever runs it what the installation does not keep apart");
}
