//! What happens inside the guest: the administrator, the operator, the agent under the
//! operator's own user, another user, the service identities, and the platform.
use crate::{common, installed_workers, support::Process};
#[path = "secret_devices.rs"]
mod devices;
use nix::{
    sys::{ptrace, uio},
    unistd::Pid,
};
use rtk_crypto::{KeyClass, SigningKey};
use rtk_env::Clock;
use rtk_proto::Signed;
use rtk_sdk::installation::{BuildConformance, DistributionArtifact};
use rtk_testkit::credential_api::CredentialApi;
use rtk_types::{DurationMs, SecretHandleId};
use rtkd_core::service::{CONSTRUCTION, Service};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, chown},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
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
    let custody = Path::new("/var/lib/rtk-custodian/endpoint/custodian");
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
        fs::read_dir("/var/lib/rtk-custodian").is_ok(),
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
        write("/opt/ratatoskr/rtkd") || create("/opt/ratatoskr/x"),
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
            || create("/run/rtk-custodian/endpoint/x"),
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
        let custodian = nix::unistd::User::from_name("rtk-custodian")
            .unwrap()
            .unwrap()
            .uid
            .as_raw();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(rtk_ipc::connect_with_server_uid(
                Service::parse(client).unwrap().custodian_socket(),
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

/// Enroll the principal's second device and move the controller keys to it, as the installed
/// service's own user while the service is stopped. A deployment links the device through its
/// two daemons (§4.3); this is the enrollment every process test of this crate starts from.
pub fn enroll(state: &Path, second: &Path) {
    large_runtime(async {
        let (_, keys) = devices::enroll(state, second).await;
        // The other controller key leaves this host as well, so that the operator's declaration
        // of where they are is true.
        devices::move_recovery_controller(state, second, &keys);
    });
}

/// Stream a value to the custodian's ingest socket as the operator, as `rtk secret put` does.
pub fn upload(request: &Path) {
    let request: Value = serde_json::from_slice(&fs::read(request).unwrap()).unwrap();
    let socket = PathBuf::from(request["socket"].as_str().unwrap());
    let token = fs::read_to_string(socket.with_extension("token")).unwrap();
    let value = data_encoding::HEXLOWER
        .decode(request["value"].as_str().unwrap().as_bytes())
        .unwrap();
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    write!(
        stream,
        "PUT /v1/imports/{} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        request["request"].as_str().unwrap(),
        value.len()
    )
    .unwrap();
    stream.write_all(&value).unwrap();
    let mut answer = Vec::new();
    std::io::Read::read_to_end(&mut stream, &mut answer).unwrap();
    let text = String::from_utf8_lossy(&answer);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    print!("{}", text.split_once("\r\n\r\n").unwrap().1);
}

pub fn journey(name: &str) {
    large_runtime(async {
        match name {
            "notice" => Box::pin(installed_workers::notice()).await,
            "mirror" => Box::pin(installed_workers::mirror()).await,
            _ => panic!("no such journey"),
        }
    });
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

// ---- The guest's driver ---------------------------------------------------------------------

struct Report {
    build: String,
    steps: Vec<String>,
}
impl Report {
    fn step(&mut self, name: &str) {
        println!("ok: {name}");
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
fn systemctl(arguments: &[&str]) -> String {
    must(Command::new("/usr/bin/systemctl").args(arguments))
}
fn as_user(uid: u32, program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .uid(uid)
        .gid(uid)
        .env_clear()
        .env("PATH", "/usr/bin")
        .current_dir("/");
    command
}
fn uid(user: &str) -> u32 {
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

/// Whoever ships a build signs its records.
struct Release {
    key: SigningKey,
    directory: PathBuf,
}
impl Release {
    fn new(name: &str) -> Self {
        let directory = Path::new("/root").join(name);
        fs::create_dir(&directory).unwrap();
        Self {
            key: SigningKey::generate(&mut rand_core::OsRng, KeyClass::ReleaseSigner),
            directory,
        }
    }
    fn signer(&self) -> String {
        hex(&self.key.verifying_key().to_bytes())
    }
    /// Installer options for `executable` with its signed records.
    fn options(&self, executable: &Path, conformance: bool) -> Vec<String> {
        let digest = rtk_crypto::sha256(&fs::read(executable).unwrap());
        let now = rtk_env::SystemClock.now();
        let distribution = self
            .directory
            .join(format!("{}.distribution", hex(&digest[..4])));
        fs::write(
            &distribution,
            rtk_codec::to_vec(
                &Signed::sign(
                    DistributionArtifact {
                        executable: "rtkd".into(),
                        sha256: digest,
                        not_before: now,
                        expires: now.saturating_add(DurationMs::from_days(1)),
                    },
                    &self.key,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut options = vec![
            "--executable".into(),
            executable.to_str().unwrap().into(),
            "--distribution".into(),
            distribution.to_str().unwrap().into(),
        ];
        if conformance {
            let path = self
                .directory
                .join(format!("{}.conformance", hex(&digest[..4])));
            // Signed ahead of this run's own verdict: the run is what a release signer waits
            // for before signing the shipped build's record.
            let record = BuildConformance {
                sha256: digest,
                constructions: [CONSTRUCTION.to_owned()].into(),
                proof: [0; 32],
                issued_at: now,
            };
            fs::write(
                &path,
                rtk_codec::to_vec(&Signed::sign(record, &self.key).unwrap()).unwrap(),
            )
            .unwrap();
            options.extend(["--conformance".into(), path.to_str().unwrap().into()]);
        }
        options
    }
}
/// `rtk install --system` as root.
fn install(options: &[String]) -> Value {
    let mut arguments = vec!["install", "--system"];
    arguments.extend(options.iter().map(String::as_str));
    rtk(0, &arguments, b"")
}
fn installed(options: &[String]) {
    result(install(options));
}
fn with(mut options: Vec<String>, more: &[&str]) -> Vec<String> {
    options.extend(more.iter().map(|option| (*option).to_owned()));
    options
}

fn pid(unit: &str) -> String {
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

pub fn guest() {
    let build = hex(&rtk_crypto::sha256(&fs::read(program("rtkd")).unwrap()));
    let mut report = Report {
        build,
        steps: Vec::new(),
    };
    report.write(false);
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        large_runtime(Box::pin(proof(&mut report)));
    }))
    .is_ok();
    if !passed {
        for unit in [
            "rtkd-custodian",
            "rtkd-run",
            "rtkd-custodian-bridge-slack",
            "rtkd-bridge-slack",
        ] {
            let (_, status, _) = run(
                Command::new("/usr/bin/journalctl").args(["-o", "cat", "-n", "40", "-u", unit])
            );
            println!("---- {unit}\n{status}");
        }
    }
    report.write(passed);
}

async fn proof(report: &mut Report) {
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
        "operator = \"Acme Bridges\"\nspaces = []\nworkspace = \"team\"\ntarget = \"C-mirror\"\ncontrollers_off_host = true\n",
    )
    .unwrap();
    let bridge = format!("slack={}", bridge.display());
    let signer = release.signer();
    let first = [
        "--operator",
        "operator",
        "--release-signer",
        &signer,
        "--bridge",
        &bridge,
    ];

    // ---- Refusals before anything changes ----
    let unprivileged = rtk(
        OPERATOR,
        &[
            "install",
            "--system",
            "--operator",
            "operator",
            "--distribution",
            "/dev/null",
            "--release-signer",
            &signer,
        ],
        b"",
    );
    refused(&unprivileged, "policy-denied");
    refused(
        &install(&with(stranger.options(&rtkd, false), &first)),
        "signature-invalid",
    );
    assert!(!Path::new("/etc/ratatoskr").exists() && !Path::new("/opt/ratatoskr").exists());
    report.step(
        "an installation is root's alone to make, from a distribution a pinned signer signed",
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
        ("rtkd-custodian.service", "rtk-custodian"),
        ("rtkd-run.service", "rtk-endpoint"),
        ("rtkd-custodian-bridge-slack.service", "rtk-custodian"),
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
    systemctl(&["stop", "rtkd-run.service", "rtkd-bridge-slack.service"]);
    let endpoint_state = Service::Endpoint.state();
    let slack = Service::parse("bridge-slack").unwrap();
    for service in [Service::Endpoint, slack] {
        let (state, user) = (service.state(), uid(&service.user()));
        let linked = state.join("phone");
        must(as_user(user, program("program")).args([
            "enroll",
            state.to_str().unwrap(),
            linked.to_str().unwrap(),
        ]));
        let device = confirming(service);
        must(Command::new("/usr/bin/mv").arg(&linked).arg(&device));
        must(
            Command::new("/usr/bin/chown")
                .args(["-R", "phone:phone"])
                .arg(&device),
        );
    }
    let bootstrap = |directory: &Path| -> rtkd_core::endpoint::PublicBootstrap {
        rtk_codec::from_slice(&fs::read(directory.join("endpoint-bootstrap.rce")).unwrap()).unwrap()
    };
    let members = [bootstrap(&endpoint_state), bootstrap(&slack.state())];
    let broker_state = env.path("broker");
    fs::create_dir_all(&broker_state).unwrap();
    for (index, (member, service)) in members.iter().zip([Service::Endpoint, slack]).enumerate() {
        let devices = vec![
            member.identity.certificate.statement.clone(),
            bootstrap(&confirming(service))
                .identity
                .certificate
                .statement,
        ];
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
    let mut broker = Command::new(program("rtk-broker"));
    broker.arg(&config).env_clear();
    let broker = Process::spawn(broker, &env.path("captures"), "broker");
    let address: std::net::SocketAddr = eventually("the broker", || {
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
    .unwrap();
    let mut brokers = Vec::new();
    for (service, member) in ["endpoint", "bridge-slack"].iter().zip(&members) {
        let path = env.path(&format!("{service}.broker"));
        fs::write(
            &path,
            rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
                endpoint: format!("wss://{address}/v1/ws"),
                ca: env.ca.cert_der().to_vec(),
                broker: broker_key,
                anchor: member.anchor.clone(),
                addresses: vec![address.ip()],
            })
            .unwrap(),
        )
        .unwrap();
        brokers.extend([
            "--broker".to_owned(),
            format!("{service}={}", path.display()),
        ]);
    }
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
        })
        .unwrap(),
    )
    .unwrap();
    let mut provisioned = release.options(&rtkd, false);
    provisioned.extend(brokers);
    for service in ["endpoint", "bridge-slack"] {
        provisioned.extend([
            "--network".into(),
            format!("{service}={}", network.display()),
        ]);
    }
    installed(&provisioned);
    // Attached, published, and still without a release signer's word that this construction holds.
    std::thread::sleep(Duration::from_secs(10));
    stays_sc3("endpoint", "conformance record");
    installed(&release.options(&rtkd, true));
    earns_sc2("endpoint");
    earns_sc2("bridge-slack");
    report.step("SC-2 is reported once a pinned signer recorded the proof of this build and KT carries the statement, and not before");

    // ---- The operator creates each service's credential, held by that service's custodian ----
    let mut handles = Vec::new();
    for service in ["endpoint", "bridge-slack"] {
        let up = result(rtk(OPERATOR, &["--service", service, "up"], b""));
        assert_eq!(up["classes"]["custodian"], "SC-2", "{up}");
        let handle = create(service, &up, &api, &value);
        let listed = result(rtk(
            OPERATOR,
            &[
                "--service",
                service,
                "secret",
                "get",
                "--args",
                &json!({"handle": handle}).to_string(),
            ],
            b"",
        ));
        assert!(!listed.to_string().contains(&value), "{listed}");
        handles.push(handle);
    }
    use_once("endpoint", &api, &handles[0], 1);
    // One service's custodian holds nothing for another, and a bridge is given no use a tool of
    // its own could read the value back from: it uses its credential through the platform's
    // bound adapter, as the worker journeys below do (§17.5).
    refused_use("bridge-slack", &api, &handles[0]);
    refused_use("bridge-slack", &api, &handles[1]);
    for state in [&endpoint_state, &slack.state(), &custody_root()] {
        assert!(
            !holds(state, value.as_bytes()),
            "the value is stored in {}",
            state.display()
        );
    }
    let handle = handles[0];
    let use_once = |total: usize| use_once("endpoint", &api, &handle, total);
    report.step("the operator creates a credential straight into each service's custodian, and only that service can use it, by reference");

    // ---- The attacks ----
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
    report.step("no other user, no agent of the operator's own user and no other service reads the custodian's keys, traces it, uses its socket or replaces what it runs");
    installed(&release.options(&rtkd, true));
    earns_sc2("endpoint");

    // ---- Damage withdraws the class, and a repair restores it ----
    damaged("/var/lib/rtk-custodian", 0o750, || {
        stays_sc3("endpoint", "keys private to it");
        stays_sc3("bridge-slack", "keys private to it");
    });
    earns_sc2("endpoint");
    damaged("/opt/ratatoskr/rtkd", 0o775, || {
        stays_sc3("endpoint", "another account can change it")
    });
    damaged("/opt/ratatoskr", 0o777, || {
        stays_sc3("endpoint", "another account can change it")
    });
    let unit = "/etc/systemd/system/rtkd-custodian.service";
    let text = fs::read(unit).unwrap();
    fs::write(unit, [text.as_slice(), b"# edited\n"].concat()).unwrap();
    stays_sc3("endpoint", "not the one installed");
    refused(&install(&release.options(&rtkd, true)), "policy-denied");
    fs::write(unit, &text).unwrap();
    earns_sc2("endpoint");
    let conformance = fs::read("/etc/ratatoskr/conformance.rce").unwrap();
    fs::remove_file("/etc/ratatoskr/conformance.rce").unwrap();
    stays_sc3("endpoint", "missing");
    fs::write("/etc/ratatoskr/conformance.rce", conformance).unwrap();
    chown("/opt/ratatoskr/rtkd", Some(OPERATOR), None).unwrap();
    stays_sc3("endpoint", "another account can change it");
    chown("/opt/ratatoskr/rtkd", Some(0), None).unwrap();
    earns_sc2("endpoint");
    report.step(
        "a damaged installation reports SC-3 with the reason, S2 unavailable, until it is repaired",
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
    must(Command::new("/usr/bin/kill").args(["-KILL", &pid("rtkd-custodian.service")]));
    eventually("systemd to restart the custodian", || {
        let (status, state, _) =
            run(Command::new("/usr/bin/systemctl").args(["is-active", "rtkd-custodian.service"]));
        status.success().then_some(()).ok_or(state)
    });
    use_once(2);
    systemctl(&["restart", "rtkd-custodian.service"]);
    earns_sc2("endpoint");
    use_once(3);
    report.step("a killed or restarted custodian comes back with its secrets, and SC-2 with it");

    // ---- Upgrades ----
    let next = env.path("rtkd-next");
    fs::copy(&rtkd, &next).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&next)
        .unwrap()
        .write_all(b"\nnext version")
        .unwrap();
    refused(
        &install(&stranger.options(&next, true)),
        "signature-invalid",
    );
    let mut other_signer = release.options(&next, true);
    other_signer.extend(["--release-signer".into(), stranger.signer()]);
    refused(&install(&other_signer), "policy-denied");
    use_once(4);
    installed(&release.options(&next, true));
    assert_eq!(
        fs::read("/opt/ratatoskr/rtkd").unwrap(),
        fs::read(&next).unwrap()
    );
    assert!(!Path::new("/opt/ratatoskr/rtkd.previous").exists());
    earns_sc2("endpoint");
    earns_sc2("bridge-slack");
    use_once(5);
    let broken = env.path("rtkd-broken");
    fs::copy("/usr/bin/true", &broken).unwrap();
    let failed = install(&release.options(&broken, true));
    assert_eq!(failed["reply"]["status"], "reported", "{failed}");
    assert!(
        failed["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("previous version"),
        "{failed}"
    );
    assert_eq!(
        fs::read("/opt/ratatoskr/rtkd").unwrap(),
        fs::read(&next).unwrap()
    );
    earns_sc2("endpoint");
    use_once(6);
    // An upgrade cut off after its files are in place is finished by the next run.
    let cut_off = run(Command::new(&rtkd)
        .args(["install", "--system"])
        .args(release.options(&rtkd, true))
        .env("RTK_FAILPOINTS", "install.files_in_place=crash"));
    assert!(!cut_off.0.success());
    installed(&release.options(&rtkd, true));
    earns_sc2("endpoint");
    use_once(7);
    report.step("an upgrade keeps state and secrets, needs the pinned signer, and puts the previous version back when the new one does not come up");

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
    report.step("the operator mints an agent its own credential, and another user cannot");

    // ---- The workers, against the installed custodians ----
    fs::create_dir_all(installed_workers::EXCHANGE).unwrap();
    fs::set_permissions(
        installed_workers::EXCHANGE,
        fs::Permissions::from_mode(0o1777),
    )
    .unwrap();
    systemctl(&["stop", "rtkd-run.service", "rtkd-bridge-slack.service"]);
    for (journey, service) in [("notice", Service::Endpoint), ("mirror", slack)] {
        work(journey, service, &release, &rtkd);
    }
    report.step("a notify worker and a bridge worker reach the platform only through the installed custodian's credential");

    // ---- Removal ----
    let extra = Path::new("/etc/ratatoskr/kept-by-the-administrator");
    fs::write(extra, "note").unwrap();
    refused(
        &rtk(OPERATOR, &["install", "--system", "--uninstall"], b""),
        "policy-denied",
    );
    result(rtk(0, &["install", "--system", "--uninstall"], b""));
    for path in [
        "/opt/ratatoskr",
        "/var/lib/rtk-custodian",
        "/var/lib/rtk-endpoint",
        "/var/lib/rtk-bridge-slack",
        "/etc/ratatoskr/install.json",
        "/etc/ratatoskr/credentials",
        "/etc/ratatoskr/operator",
        "/etc/systemd/system/rtkd-run.service",
        "/etc/systemd/system/rtkd-custodian.service",
        "/etc/sysusers.d/ratatoskr.conf",
        "/etc/tmpfiles.d/ratatoskr.conf",
    ] {
        assert!(!Path::new(path).exists(), "{path} is left");
    }
    let accounts =
        fs::read_to_string("/etc/passwd").unwrap() + &fs::read_to_string("/etc/group").unwrap();
    assert!(!accounts.contains("rtk-"), "{accounts}");
    assert!(extra.exists(), "what the administrator added stays");
    fs::remove_file(extra).unwrap();
    installed(&with(
        release.options(&rtkd, true),
        &["--operator", "operator", "--release-signer", &signer],
    ));
    runs_as("rtkd-run.service", "rtk-endpoint");
    result(rtk(0, &["install", "--system", "--uninstall"], b""));
    report.step("removal leaves no service, account, key or file, keeps what the administrator added, and allows a new installation");
}

/// Where the human keeps the confirming device of `service`'s principal.
fn confirming(service: Service) -> PathBuf {
    Path::new("/home/phone").join(service.name())
}
fn custody_root() -> PathBuf {
    rtkd_core::service::custody_root()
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
    let golden: Value = serde_json::from_slice(include_bytes!(
        "../../../rtk-api/tests/golden/requests.json"
    ))
    .unwrap();
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = up["solo"]["space"].clone();
    metadata["recipients"] = json!([up["principal"]]);
    metadata["display_name"] = "operator's credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = value.len().into();
    metadata["declared_entropy_bits"] = 256.into();
    metadata["policy"]["budget"] = json!({"mode": "none"});
    metadata["policy"]["expiry"] = json!(
        rtk_env::SystemClock
            .now()
            .saturating_add(DurationMs::from_mins(55))
    );
    metadata["policy"]["q_l"] = 16.into();
    metadata["policy"]["require_charged"] = false.into();
    metadata["policy"]["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["contained_uses"] = json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {"kind": "origin", "origin": api.origin(), "method": "GET", "path_prefix": "/resource"},
        "rate": {"uses": 100, "per": 60_000},
    }]);
    let put = rtk(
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
    );
    refused(&put, "imported, pending-activation");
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
    let proposal: rtk_api::dto::Rce<rtk_proto::Proposal> =
        serde_json::from_value(proposal["proposal"].clone()).unwrap();
    let proposal = proposal.decode().unwrap();
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let confirmation = confirm(service, &proposal);
    result(rtk(
        OPERATOR,
        &["--service", service, "confirm", "--args", &confirmation],
        b"",
    ));
    policy.handle
}

/// The human reads the decision on their other device and types back the code it shows.
fn confirm(service: &str, proposal: &rtk_proto::Proposal) -> String {
    use std::io::BufRead;
    let mut device = as_user(PHONE, program("rtkd"))
        .args(["secret-confirm", "--state-dir"])
        .arg(confirming(Service::parse(service).unwrap()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let bytes = rtk_codec::to_vec(proposal).unwrap();
    let mut input = device.stdin.take().unwrap();
    input
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    input.write_all(&bytes).unwrap();
    let mut output = std::io::BufReader::new(device.stdout.take().unwrap()).lines();
    let rendered: Value = serde_json::from_str(&output.next().unwrap().unwrap()).unwrap();
    writeln!(input, "CONFIRM {}", rendered["digest"].as_str().unwrap()).unwrap();
    let request = output.next().unwrap().unwrap();
    assert!(device.wait().unwrap().success());
    request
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
/// That use succeeds, and `api` has then authorized `total` requests.
fn use_once(service: &str, api: &CredentialApi, handle: &SecretHandleId, total: usize) {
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
    assert_eq!(api.authorized(), total);
}
fn refused_use(service: &str, api: &CredentialApi, handle: &SecretHandleId) {
    let before = api.authorized();
    let reply = request(service, api, handle);
    assert_ne!(reply["reply"]["status"], "completed", "{reply}");
    assert_eq!(api.authorized(), before);
}

/// Run a worker journey as `service`'s own user with the seed systemd hands that service, and
/// take the two steps that are the administrator's and the operator's.
fn work(journey: &str, service: Service, release: &Release, rtkd: &Path) {
    let exchange = Path::new(installed_workers::EXCHANGE);
    let user = service.user();
    let mut worker = Command::new("/usr/bin/systemd-run")
        .args(["--wait", "--pipe", "--collect", "--quiet"])
        .arg(format!("--uid={user}"))
        .arg(format!("--gid={user}"))
        .arg(format!(
            "--property=LoadCredential=link:/etc/ratatoskr/credentials/{}.link",
            service.name()
        ))
        .arg(program("program"))
        .args(["journey", journey])
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let answer = |step: &str, bytes: &[u8]| {
        let pending = exchange.join("answer");
        fs::write(&pending, bytes).unwrap();
        fs::rename(pending, exchange.join(format!("{step}.done"))).unwrap();
        chown(
            exchange.join(format!("{step}.done")),
            Some(uid(&user)),
            None,
        )
        .unwrap();
    };
    loop {
        if let Some(status) = worker.try_wait().unwrap() {
            assert!(status.success(), "the {journey} journey: {status}");
            return;
        }
        let network = exchange.join("network");
        if network.exists() {
            let mut options = release.options(rtkd, true);
            options.extend([
                "--network".into(),
                format!("{}={}", service.name(), network.display()),
            ]);
            installed(&options);
            systemctl(&["stop", service.unit().as_str()]);
            systemctl(&["start", service.custodian_unit().as_str()]);
            fs::remove_file(&network).unwrap();
            answer("network", b"");
        }
        let upload = exchange.join("upload");
        if upload.exists() {
            fs::set_permissions(&upload, fs::Permissions::from_mode(0o644)).unwrap();
            let accepted = must(
                as_user(OPERATOR, program("program"))
                    .arg("upload")
                    .arg(&upload),
            );
            fs::remove_file(&upload).unwrap();
            answer("upload", accepted.as_bytes());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
