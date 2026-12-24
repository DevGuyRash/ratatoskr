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
    io::Write,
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
const PRIVATE: [&str; 4] = [
    "/var/lib/rtk-endpoint",
    "/var/lib/rtk-custodian",
    "/etc/ratatoskr/credentials",
    // Everybody may list this one; what is in it is each reader's alone.
    "/etc/ratatoskr/handed",
];

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["prove", directory] => prove(directory.as_ref()),
        ["look", pid, files] => print(&look(pid, files.as_ref())),
        ["attack", pid, files, seed] => {
            let mut succeeded = look(pid, files.as_ref());
            succeeded.extend(change(pid, seed));
            print(&succeeded);
        }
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
/// kernel's word on who is calling.
fn change(pid: &str, seed: &str) -> Vec<String> {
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
            &["+a", "everyone allow list,search", "/var/lib/rtk-custodian"],
        ),
    );
    let target = format!("system/{custodian}");
    attempt(
        "restart it",
        quiet("/bin/launchctl", &["kickstart", "-k", &target]),
    );
    attempt("unload it", quiet("/bin/launchctl", &["bootout", &target]));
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
                uid("rtk-custodian"),
            ))
            .is_ok()
    });
    succeeded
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
fn as_user(user: &str, program: &Path) -> Command {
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

struct Proof {
    directory: PathBuf,
    build: String,
    steps: Vec<String>,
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
        let unavailable = classes["unavailable"].to_string();
        assert!(
            !unavailable.contains("secret.s2.bound") && unavailable.contains("secret.s2.contained"),
            "{classes}"
        );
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

fn nothing_is_there() {
    for path in [
        "/opt/ratatoskr",
        "/etc/ratatoskr",
        "/var/lib/rtk-custodian",
        "/var/lib/rtk-endpoint",
        "/var/lib/rtk-run",
        "/var/lib/rtk-installer",
        "/var/log/ratatoskr",
    ] {
        assert!(!Path::new(path).exists(), "{path} is there");
    }
    for label in [
        Service::Endpoint.launchd_label(),
        Service::Endpoint.custodian_launchd_label(),
    ] {
        assert!(!Path::new(&format!("/Library/LaunchDaemons/{label}.plist")).exists());
        assert!(!launchd(&label).0, "launchd has {label}");
    }
    for records in ["/Users", "/Groups"] {
        let accounts = tool("/usr/bin/dscl", &[".", "-list", records]);
        assert!(!accounts.contains("rtk-"), "{accounts}");
    }
}

fn person(name: &str, id: &str) {
    let record = format!("/Users/{name}");
    for attribute in [
        &[][..],
        &["RealName", name],
        &["UserShell", "/bin/sh"],
        &["NFSHomeDirectory", "/var/empty"],
        // `staff`, which every person's account on a Mac is in.
        &["PrimaryGroupID", "20"],
        &["UniqueID", id],
    ] {
        tool(
            "/usr/bin/dscl",
            &[&[".", "-create", &record], attribute].concat(),
        );
    }
}

fn prove(directory: &Path) {
    assert!(nix::unistd::geteuid().is_root());
    // An installation somebody uses is never touched: this ends before anything changes.
    nothing_is_there();
    let mut proof = Proof {
        directory: directory.to_owned(),
        build: data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(
            &fs::read(directory.join("rtkd")).unwrap(),
        )),
        steps: Vec::new(),
        started: Instant::now(),
    };
    proof.write(false);
    let passed =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| steps(&mut proof))).is_ok();
    if !passed {
        for label in [
            Service::Endpoint.custodian_launchd_label(),
            Service::Endpoint.launchd_label(),
        ] {
            let log = fs::read_to_string(format!("/var/log/ratatoskr/{label}.log"));
            println!(
                "---- {label}\n{}\n{}",
                launchd(&label).1,
                log.unwrap_or_else(|error| error.to_string())
            );
        }
        if let Some(own) = rtkd_core::service::own_installer() {
            let _ = run(Command::new(own).args(["install", "--system", "--uninstall"]));
        }
    }
    for name in [OPERATOR, OTHER] {
        quiet(
            "/usr/bin/dscl",
            &[".", "-delete", &format!("/Users/{name}")],
        );
    }
    proof.write(passed);
    if !passed {
        std::process::exit(1);
    }
}

fn steps(proof: &mut Proof) {
    person(OPERATOR, "2001");
    person(OTHER, "2002");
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

    // A library that an account could replace would run with the keys.
    let libraries = tool("/usr/bin/otool", &["-L", rtkd.to_str().unwrap()]);
    for library in libraries.lines().skip(1).map(str::trim) {
        assert!(
            library.starts_with("/usr/lib/") || library.starts_with("/System/Library/"),
            "{libraries}"
        );
    }

    let mut without_root = vec!["install", "--system"];
    without_root.extend(first.iter().map(String::as_str));
    refused(&proof.rtk(OPERATOR, &without_root), "policy-denied");
    nothing_is_there();
    proof.step("an installation is root's alone to make");

    let custodian = Service::Endpoint.custodian_launchd_label();
    let endpoint = Service::Endpoint.launchd_label();
    proof.cut_off(&rtkd, "install.files_in_place", &first);
    result(proof.install(&first));
    for (label, user) in [(&custodian, "rtk-custodian"), (&endpoint, "rtk-endpoint")] {
        let owner = tool("/bin/ps", &["-o", "uid=", "-p", &pid(label)]);
        assert_eq!(owner.trim(), uid(user).to_string(), "{label}");
        let shell = tool(
            "/usr/bin/dscl",
            &[".", "-read", &format!("/Users/{user}"), "UserShell"],
        );
        assert!(shell.contains("/usr/bin/false"), "{shell}");
    }
    proof.step("an interrupted installation is finished by the next run, each service under a role account of its own");

    let principal = proof.up();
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
        let target = pid(label);
        for user in [OPERATOR, OTHER] {
            let succeeded = said(must(
                as_user(user, &program).args(["attack", &target, listed, &seed]),
            ));
            assert!(
                succeeded.is_empty(),
                "{user} against {label}: {succeeded:?}"
            );
        }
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
            "rtk-custodian",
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
    proof.step("no process of the operator's account, an administrator's, or of another reads the keys, the seeds or the memory of a service, changes what it runs, takes its place or uses the custodian; root, with the same attempts, reads all of it");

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
            "/var/lib/rtk-custodian",
        ),
        ("group:staff allow write", "/opt/ratatoskr/rtkd"),
    ] {
        tool("/bin/chmod", &["+a", entry, path]);
        proof.stays_sc3("access control list");
        tool("/bin/chmod", &["-N", path]);
        proof.earns_sc2();
    }
    proof.step("a directory others can write to, by its mode or by an access control list, withdraws the class at the next question, and its repair restores it");

    let before = pid(&custodian);
    tool("/bin/kill", &["-KILL", &before]);
    eventually("a new custodian", || {
        let now = pid(&custodian);
        (now != before).then_some(()).ok_or(now)
    });
    proof.earns_sc2();
    proof.step("launchd starts a killed custodian again");

    // ---- Upgrades ----
    let broken = proof.program("rtkd-broken");
    fs::copy("/usr/bin/true", &broken).unwrap();
    let failed = proof.install(&release.options(2, &broken, true));
    assert!(
        failed["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("the previous version is installed again"),
        "{failed}"
    );
    assert_eq!(proof.up(), principal);
    proof.earns_sc2();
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
    proof.step("an upgrade keeps the identity, one that does not come up is taken back, and one that was cut off is settled by the next run");

    // ---- Removal ----
    refused(
        &proof.rtk(OPERATOR, &["install", "--system", "--uninstall"]),
        "policy-denied",
    );
    result(proof.install(&["--uninstall".into()]));
    nothing_is_there();
    proof.step("removal leaves no service, account, key or file");
}
