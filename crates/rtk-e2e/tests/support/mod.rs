//! Process ownership and captures for public-surface tests. No service implementation lives here.
#![allow(dead_code)]
use rtk_api::{
    Operation,
    dto::{Reply, Response},
};
use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

pub const WAIT: Duration = Duration::from_secs(60);

pub async fn wait_for_audit(state: &std::path::Path, space: rtk_types::SpaceId) {
    let scope = rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap();
    until("signed audit prefix", async || {
        let db = rusqlite::Connection::open_with_flags(
            state.join("audit.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_records WHERE scope=?1)",
            [&scope],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    })
    .await;
}

pub async fn until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(120), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// W5 and W7 require durable acknowledgments. The default disposable cluster
/// tests process crashes with disk flushes disabled.
/// The node must be stopped and already configured for TLS.
pub async fn start_durable_node(cluster: &mut rtk_testkit::PgCluster, name: &str) {
    OpenOptions::new()
        .append(true)
        .open(cluster.node(name).data_dir().join("postgresql.conf"))
        .unwrap()
        .write_all(b"\nfsync=on\nfull_page_writes=on\nsynchronous_commit=on\n")
        .unwrap();
    cluster.restart(name).await;
    let connection = cluster.node(name).connect("postgres").await;
    for setting in ["fsync", "full_page_writes", "synchronous_commit", "ssl"] {
        let row = connection
            .query_one(&format!("SHOW {setting}"), &[])
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(0), "on", "{name}: {setting}");
    }
}

pub fn local_https(ca: Vec<u8>, origin: &str) -> rtk_net::Network {
    use rtk_net::{Destination, InternalDestination, Network, NetworkPolicy, Protocol};
    use std::sync::Arc;
    let destination = Destination::parse(origin).unwrap();
    let mut policy = NetworkPolicy::default();
    policy.allowed_origins.insert(destination.origin().clone());
    policy
        .allowed_ports
        .insert((Protocol::Https, destination.port()));
    policy.internal_destinations.push(InternalDestination {
        origin: destination.origin().clone(),
        addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
    });
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.into()]),
        None,
        None,
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls)
}

pub async fn binary(package: &'static str, name: &'static str) -> PathBuf {
    tokio::task::spawn_blocking(move || rtk_testkit::bin_path(package, name))
        .await
        .unwrap()
}

/// The program a release ships, where the release job has built and audited it already (PRD §23.2:
/// evidence belongs to the exact build). Everywhere else the one of the test profile.
pub async fn released_binary(package: &'static str, name: &'static str) -> PathBuf {
    let released = std::env::var_os("RTK_RELEASE_PLATFORM").and_then(|_| {
        let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        Some(
            PathBuf::from(std::env::var_os("RTK_RESULTS_DIR")?)
                .join("binaries")
                .join(file),
        )
    });
    match released {
        Some(program) => program,
        None => binary(package, name).await,
    }
}

pub(super) async fn timed_binary(name: &'static str) -> PathBuf {
    tokio::task::spawn_blocking(move || {
        rtk_testkit::bin_path_with_features(name, name, &["test-clock"])
    })
    .await
    .unwrap()
}

pub struct Process {
    pub child: Child,
    pub stdout: PathBuf,
    pub stderr: PathBuf,
}
impl Process {
    pub fn spawn(mut command: Command, captures: &Path, name: &str) -> Self {
        std::fs::create_dir_all(captures).unwrap();
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stdout = captures.join(format!("{name}-{index}.stdout"));
        let stderr = captures.join(format!("{name}-{index}.stderr"));
        let output = |path: &Path| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap()
        };
        command
            .env("RTK_LOG_DIRECTORY", rtk_testkit::test_logs())
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(output(&stdout))
            .stderr(output(&stderr));
        Self {
            child: command.spawn().unwrap(),
            stdout,
            stderr,
        }
    }
    pub fn stdout(&self) -> Vec<u8> {
        std::fs::read(&self.stdout).unwrap()
    }
    pub fn stderr(&self) -> Vec<u8> {
        std::fs::read(&self.stderr).unwrap()
    }
    pub fn signal(&self, signal: nix::sys::signal::Signal) {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(self.child.id() as i32), signal).unwrap();
    }
    pub async fn wait(&mut self) -> ExitStatus {
        tokio::time::timeout(WAIT, async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("child exits within the process deadline")
    }
    pub async fn broker(
        config: &Path,
        captures: &Path,
        failpoints: Option<&str>,
        restore: bool,
    ) -> (Self, std::net::SocketAddr, String) {
        Self::broker_at(config, captures, failpoints, restore, 0).await
    }
    pub async fn broker_at(
        config: &Path,
        captures: &Path,
        failpoints: Option<&str>,
        restore: bool,
        elapsed_ms: u64,
    ) -> (Self, std::net::SocketAddr, String) {
        let executable = if elapsed_ms == 0 {
            binary("rtk-broker", "rtk-broker").await
        } else {
            timed_binary("rtk-broker").await
        };
        let mut command = rtk_testkit::crash_command(executable);
        if restore {
            command.arg("--restore");
        }
        command
            .arg(config)
            .env_clear()
            .env("RTK_TEST_ELAPSED_MS", elapsed_ms.to_string());
        if let Some(spec) = failpoints {
            command.env("RTK_FAILPOINTS", spec);
        }
        let mut process = Self::spawn(command, captures, "broker");
        let (addr, mode) = tokio::time::timeout(WAIT, async {
            loop {
                for line in String::from_utf8_lossy(&process.stdout()).lines().rev() {
                    if let Some(text) = line.strip_prefix("rtk-broker listening on ") {
                        let (addr, mode) = text.split_once(" mode ").unwrap();
                        return (addr.parse().unwrap(), mode.to_owned());
                    }
                }
                assert!(
                    process.child.try_wait().unwrap().is_none(),
                    "broker failed before listening: {}",
                    String::from_utf8_lossy(&process.stderr())
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("broker readiness");
        (process, addr, mode)
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let group = nix::unistd::Pid::from_raw(self.child.id() as i32);
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGTERM);
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Kill the owned group even if its leader crashed, then reap the direct child.
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
        let _ = self.child.wait();
    }
}

pub struct Daemon {
    pub state: tempfile::TempDir,
    pub process: Option<Process>,
    pub client: rtk_api::LocalClient,
    pub authorization: zeroize::Zeroizing<String>,
    executable: PathBuf,
    elapsed_ms: u64,
    failpoints: Option<String>,
    partner_cli: Option<PathBuf>,
}
impl Daemon {
    pub async fn start() -> Self {
        Self::resume(tempfile::tempdir().unwrap()).await
    }
    /// The daemon of a person, who decides in a shell what an agent's controller decides elsewhere.
    pub async fn start_person() -> Self {
        let state = tempfile::tempdir().unwrap();
        let executable = binary("rtkd", "rtkd").await;
        let (process, client, authorization) =
            Self::launch(state.path(), &executable, None, true, 0, false, true).await;
        Self {
            state,
            process: Some(process),
            client,
            authorization,
            executable,
            elapsed_ms: 0,
            failpoints: None,
            partner_cli: None,
        }
    }
    /// The `rtkd` executable this daemon runs.
    pub fn executable(&self) -> &std::path::Path {
        &self.executable
    }
    /// PRD §15.4: inject failures into the real daemon, including before readiness.
    pub async fn start_with_failpoints(spec: &str) -> Self {
        let executable = binary("rtkd", "rtkd").await;
        Self::resume_with_failpoints(tempfile::tempdir().unwrap(), executable, Some(spec.into()))
            .await
    }
    pub async fn resume(state: tempfile::TempDir) -> Self {
        let executable = binary("rtkd", "rtkd").await;
        Self::resume_binary(state, executable).await
    }
    pub async fn resume_binary(state: tempfile::TempDir, executable: PathBuf) -> Self {
        Self::resume_with_failpoints(state, executable, None).await
    }
    /// Start with failpoints configured (§15.4 fault injection) until the next restart.
    pub async fn resume_binary_with_failpoints(
        state: tempfile::TempDir,
        executable: PathBuf,
        failpoints: Option<&str>,
    ) -> Self {
        let mut daemon =
            Self::resume_with_failpoints(state, executable, failpoints.map(str::to_owned)).await;
        daemon.failpoints = None;
        daemon
    }
    async fn resume_with_failpoints(
        state: tempfile::TempDir,
        executable: PathBuf,
        failpoints: Option<String>,
    ) -> Self {
        Self::launch_local(state, executable, failpoints, true).await
    }
    pub async fn launch_local(
        state: tempfile::TempDir,
        executable: PathBuf,
        failpoints: Option<String>,
        expect_custodian: bool,
    ) -> Self {
        let (process, client, authorization) = Self::launch(
            state.path(),
            &executable,
            failpoints.as_deref(),
            false,
            0,
            false,
            expect_custodian,
        )
        .await;
        Self {
            state,
            process: Some(process),
            client,
            authorization,
            executable,
            elapsed_ms: 0,
            failpoints,
            partner_cli: None,
        }
    }
    fn spawn_daemon(
        state: &Path,
        executable: &Path,
        failpoints: Option<&str>,
        person: bool,
        elapsed_ms: u64,
        partner_test: bool,
    ) -> (Process, rtk_api::LocalClient, zeroize::Zeroizing<String>) {
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let authorization =
            zeroize::Zeroizing::new(token.authorization_header().as_str().to_owned());
        let mut command = rtk_testkit::crash_command(executable);
        command
            .args(["run", "--state-dir"])
            .arg(state)
            .arg("--token-stdin")
            // As an installed one: a command that names its agent finds the daemon by its state.
            .arg("--share-token")
            .args(person.then_some("--person"))
            .env_clear()
            .env("RTK_TEST_ELAPSED_MS", elapsed_ms.to_string());
        if let Some(spec) = failpoints {
            command.env("RTK_FAILPOINTS", spec);
        }
        if partner_test {
            command.env("RTK_E2E_PARTNERS", "1");
        }
        let mut process = Process::spawn(command, &state.join("captures"), "daemon");
        process
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(&*seed)
            .unwrap();
        let mut client =
            rtk_api::LocalClient::new(state.join("api/rtkd.sock"), nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        (process, client, authorization)
    }
    /// PRD §18.4. A status request can start background work itself.
    /// Leave the daemon entirely alone until an outside observer sees it act.
    pub fn restart_without_requests(&mut self) {
        drop(self.process.take());
        let (process, client, authorization) = Self::spawn_daemon(
            self.state.path(),
            &self.executable,
            self.failpoints.as_deref(),
            false,
            self.elapsed_ms,
            self.partner_cli.is_some(),
        );
        self.process = Some(process);
        self.client = client;
        self.authorization = authorization;
    }
    async fn launch(
        state: &Path,
        executable: &Path,
        failpoints: Option<&str>,
        person: bool,
        elapsed_ms: u64,
        partner_test: bool,
        expect_custodian: bool,
    ) -> (Process, rtk_api::LocalClient, zeroize::Zeroizing<String>) {
        let (mut process, client, authorization) = Self::spawn_daemon(
            state,
            executable,
            failpoints,
            person,
            elapsed_ms,
            partner_test,
        );
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if let Some(status) = process.child.try_wait().unwrap() {
                    let diagnostics = String::from_utf8_lossy(&process.stderr()).into_owned();
                    let outcomes: Vec<_> = diagnostics
                        .lines()
                        .filter_map(|line| line.split(": ").next())
                        .filter_map(|word| word.parse::<rtk_types::Outcome>().ok())
                        .collect();
                    panic!(
                        "daemon failed before readiness: {status}; typed diagnostics: {outcomes:?}"
                    );
                }
                if let Ok(response) = client
                    .call::<rtk_api::ops::DaemonStatus>(
                        &rtk_api::dto::Empty {},
                        Duration::from_secs(2),
                    )
                    .await
                {
                    let status = completed(response);
                    // One whose custodian is on another machine runs none (§17.5).
                    let remote = std::fs::read_to_string(state.join("daemon.toml"))
                        .is_ok_and(|text| text.contains("[custodian]"));
                    assert_eq!(
                        status
                            .running
                            .contains(&rtk_api::dto::DaemonRole::Custodian),
                        !remote && expect_custodian
                    );
                    assert!(status.running.contains(&rtk_api::dto::DaemonRole::Endpoint));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("daemon readiness");
        (process, client, authorization)
    }
    pub fn now(&self) -> rtk_types::Timestamp {
        rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_millis(self.elapsed_ms))
    }
    pub async fn restart_at(&mut self, elapsed_ms: u64) {
        assert!(elapsed_ms >= self.elapsed_ms);
        self.elapsed_ms = elapsed_ms;
        self.executable = timed_binary("rtkd").await;
        self.restart().await;
    }
    /// Only the two-server journey uses these test builds, from the next restart on.
    pub async fn enable_partner_test(&mut self) {
        let (daemon, cli) = tokio::task::spawn_blocking(|| {
            let features = &["rtkd-core/test-support"];
            (
                rtk_testkit::bin_path_with_features("rtkd", "rtkd", features),
                rtk_testkit::bin_path_with_features("rtk-cli", "rtk", features),
            )
        })
        .await
        .unwrap();
        self.executable = daemon;
        self.partner_cli = Some(cli);
    }
    /// Restart from a folder that holds `rtkd` and `rtk` side by side, as a package puts them.
    pub async fn restart_as_installed(&mut self, programs: &std::path::Path) {
        for (from, name) in [
            (self.executable.clone(), "rtkd"),
            (binary("rtk-cli", "rtk").await, "rtk"),
        ] {
            std::fs::copy(from, programs.join(name)).unwrap();
        }
        self.executable = programs.join("rtkd");
        self.restart().await;
    }
    pub async fn restart(&mut self) {
        let failpoints = self.failpoints.clone();
        self.relaunch(failpoints.as_deref(), true).await;
    }
    /// Restart with failpoints configured (§15.4 fault injection) until the next restart.
    pub async fn restart_with_failpoints(&mut self, spec: &str) {
        self.relaunch(Some(spec), true).await;
    }
    pub(super) async fn relaunch(&mut self, failpoints: Option<&str>, expect_custodian: bool) {
        drop(self.process.take());
        let (process, client, authorization) = Self::launch(
            self.state.path(),
            &self.executable,
            failpoints,
            false,
            self.elapsed_ms,
            self.partner_cli.is_some(),
            expect_custodian,
        )
        .await;
        self.process = Some(process);
        self.client = client;
        self.authorization = authorization;
    }
    pub fn public_bootstrap(&self) -> rtkd_core::endpoint::PublicBootstrap {
        rtk_codec::from_slice(
            &std::fs::read(self.state.path().join("endpoint-bootstrap.rce")).unwrap(),
        )
        .unwrap()
    }
    pub fn provision_remote(&self, provision: &rtkd_core::endpoint::RemoteBrokerProvision) {
        std::fs::write(
            self.state.path().join("remote-broker.rce"),
            rtk_codec::to_vec(provision).unwrap(),
        )
        .unwrap();
    }
    pub async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client.call::<O>(input, WAIT).await.unwrap()
    }
    pub async fn cli(&self, args: &[&str], input: Option<&[u8]>) -> (ExitStatus, Value) {
        let (status, bytes) = self.run_cli(true, args, input).await;
        let value = serde_json::from_slice(&bytes).expect("CLI returned its JSON envelope");
        (status, value)
    }
    /// Expel `member` from the organization this daemon runs, as its operator, a person who confirms it here.
    pub async fn expel(&self, member: &str) {
        let [proposal, code] = self.asked_to_expel(member).await;
        let confirm = ["confirm", &proposal, "--code", &code];
        let (_, confirmed) = self.cli(&confirm, None).await;
        assert_eq!(
            confirmed["reply"]["outcome"], "durably-queued",
            "{confirmed}"
        );
    }
    /// Ask to expel `member`: the proposal, and the code with which the operator confirms it.
    pub async fn asked_to_expel(&self, member: &str) -> [String; 2] {
        let expel = ["enroll", "--expel", member];
        let (_, asked) = self.cli(&expel, None).await;
        assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
        let proposal = asked["reply"]["proposal_id"].as_str().unwrap();
        let (_, shown) = self.cli(&["confirm", proposal], None).await;
        let decision = shown["reply"]["reason"].as_str().unwrap();
        let (_, code) = decision.rsplit_once("Code: ").unwrap();
        [proposal.to_owned(), code.to_owned()]
    }
    /// What a person reads: the CLI's output without `--json`.
    pub async fn cli_human(&self, args: &[&str]) -> (ExitStatus, String) {
        let (status, bytes) = self.run_cli(false, args, None).await;
        (status, String::from_utf8(bytes).expect("CLI wrote text"))
    }
    pub async fn run_cli(
        &self,
        json: bool,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> (ExitStatus, Vec<u8>) {
        let mut command = match &self.partner_cli {
            Some(cli) => Command::new(cli),
            None => Command::new(binary("rtk-cli", "rtk").await),
        };
        if json {
            command.arg("--json");
        }
        let state = self.state.path();
        command
            .env_clear()
            .env("RTK_LOG_DIRECTORY", rtk_testkit::test_logs())
            .env("RTK_API_SOCKET", state.join("api/rtkd.sock"));
        // `up` binds the folder it runs in to its device (§4.4), so each daemon has its own, and so
        // has an agent that the command names. That one's credential comes from the daemon.
        if let ["--agent", name, ..] = args {
            let work = state.join("work").join(name);
            std::fs::create_dir_all(&work).unwrap();
            command.current_dir(work).arg("--state-dir").arg(state);
        } else {
            command
                .current_dir(state)
                .env("RTK_API_TOKEN", self.authorization.as_str());
        }
        if self.partner_cli.is_some() {
            command.env("RTK_E2E_PARTNERS", "1");
        }
        command.args(args);
        let captures = tempfile::tempdir_in(self.state.path().join("captures")).unwrap();
        let mut process = Process::spawn(command, captures.path(), "cli");
        let mut stdin = process.child.stdin.take().unwrap();
        if let Some(input) = input {
            stdin.write_all(input).unwrap();
        }
        drop(stdin);
        let status = process.wait().await;
        let bytes = process.stdout();
        // Retain both streams until the fixture's complete-tree canary scan.
        std::fs::copy(
            &process.stdout,
            self.state
                .path()
                .join("captures")
                .join(format!("cli-{}.out", process.child.id())),
        )
        .unwrap();
        std::fs::copy(
            &process.stderr,
            self.state
                .path()
                .join("captures")
                .join(format!("cli-{}.err", process.child.id())),
        )
        .unwrap();
        (status, bytes)
    }
}
#[track_caller]
pub fn completed<T>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        Reply::Reported { outcome, .. } => {
            panic!("expected {} to complete, got {outcome}", response.operation)
        }
    }
}
pub fn write_json(path: &Path, value: &impl serde::Serialize) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
pub fn private(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

impl Drop for Daemon {
    fn drop(&mut self) {
        drop(self.process.take());
    }
}

/// Actual process/configuration evidence for PRD §21.4/§23.2. A passing API case is ordinary
/// implementation evidence; it grants neither runtime-fault/trace status nor independent review.
pub struct EvidenceCase {
    records: Vec<(PathBuf, rtk_labels::evidence::EvidenceRun)>,
    finished: bool,
}
impl EvidenceCase {
    fn write(&self, outcome: rtk_labels::evidence::RunOutcome) -> std::io::Result<()> {
        use rtk_env::Clock;
        for (path, run) in &self.records {
            let mut run = run.clone();
            run.outcome = outcome;
            run.completed_at = rtk_env::SystemClock.now();
            let bytes = rtk_codec::to_vec(&run)
                .map_err(|_| std::io::Error::other("evidence result encoding"))?;
            let temporary = path.with_extension("partial");
            std::fs::write(&temporary, bytes)?;
            std::fs::rename(temporary, path)?;
        }
        Ok(())
    }
    pub fn passed(mut self) {
        self.write(rtk_labels::evidence::RunOutcome::Passed)
            .expect("record actual process result");
        self.finished = true;
    }
}
impl Drop for EvidenceCase {
    fn drop(&mut self) {
        if !self.finished {
            let outcome = if std::thread::panicking() {
                rtk_labels::evidence::RunOutcome::Failed
            } else {
                rtk_labels::evidence::RunOutcome::Skipped
            };
            if let Err(error) = self.write(outcome) {
                eprintln!("process evidence collection: {error}");
            }
        }
    }
}
impl Daemon {
    /// Capture the running inode independently of the daemon's own evidence response. Artifact
    /// identity is fixed before restart; the response's configuration is the active deployment.
    pub async fn evidence_case(&self, case: &str, capabilities: &[&str]) -> EvidenceCase {
        let manifest = completed(
            self.call::<rtk_api::ops::Evidence>(&rtk_api::dto::Empty {})
                .await,
        )
        .manifest;
        #[cfg(target_os = "linux")]
        let executable = PathBuf::from(format!(
            "/proc/{}/exe",
            self.process.as_ref().unwrap().child.id()
        ));
        #[cfg(not(target_os = "linux"))]
        let executable = self.executable.clone();
        let hash = rtk_crypto::sha256(&std::fs::read(executable).unwrap());
        assert_eq!(
            manifest.build_hash, hash,
            "the evidence API identifies the bytes actually running"
        );
        EvidenceCase::begin(hash, &manifest.configuration, case, capabilities)
    }
}
impl EvidenceCase {
    /// A case for the program with these bytes in this configuration, unproven until it passed.
    pub fn begin(hash: [u8; 32], configuration: &str, case: &str, capabilities: &[&str]) -> Self {
        use rtk_env::Clock;
        let mut records = Vec::new();
        if let Some(directory) = std::env::var_os("RTK_RESULTS_DIR") {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let scope = PathBuf::from(directory)
                .join("capability-runs")
                .join(format!(
                    "{}-{}",
                    hex(&hash),
                    hex(&rtk_crypto::sha256(configuration.as_bytes()))
                ));
            std::fs::create_dir_all(&scope).unwrap();
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for capability in capabilities {
                let target =
                    rtk_labels::evidence::ResultTarget::Capability(capability.parse().unwrap());
                let run = rtk_labels::evidence::EvidenceRun {
                    build_hash: hash,
                    configuration: configuration.to_owned(),
                    case: case.into(),
                    completed_at: rtk_env::SystemClock.now(),
                    target,
                    kind: rtk_labels::evidence::EvidenceKind::Implementation,
                    outcome: rtk_labels::evidence::RunOutcome::Skipped,
                };
                let identity = rtk_crypto::sha256(
                    &rtk_codec::to_vec(&(case, capability, std::process::id(), sequence)).unwrap(),
                );
                records.push((scope.join(format!("runtime-{}.rce", hex(&identity))), run));
            }
        }
        let evidence = Self {
            records,
            finished: false,
        };
        evidence
            .write(rtk_labels::evidence::RunOutcome::Skipped)
            .expect("record incomplete process case");
        evidence
    }
}

/// Nearest-rank p50 and p99 for a non-empty workload sample.
pub fn measure(name: &str, latencies: &mut [Duration]) -> Duration {
    latencies.sort_unstable();
    let n = latencies.len();
    let p99 = latencies[(n * 99).div_ceil(100) - 1];
    eprintln!(
        "{name} n={n} p50={:?} p99={p99:?} max={:?}",
        latencies[n.div_ceil(2) - 1],
        latencies[n - 1]
    );
    p99
}
