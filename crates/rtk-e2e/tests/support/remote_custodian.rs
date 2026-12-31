//! A custodian on another machine (PRD §17.5 "Any platform, remote custodian", §7.11 SC-1, §25
//! F2), set up and served by the shipped `rtkd`. The other machine is a disposable guest with its
//! own kernel, identity and memory, reached through one forwarded port; this file only carries
//! text between the two, as the person who sets it up does.
use super::{guest, release_records, support};
use serde_json::Value;
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const PATIENCE: Duration = Duration::from_secs(300);

/// What the operator of the custodian's machine types there.
const OPERATOR: &str = include_str!("remote_custodian.sh");

/// Run one shipped `rtkd remote-custodian` step and read what it prints.
pub fn step(rtkd: &Path, arguments: &[&str], state: &Path, carried: Option<&str>) -> Value {
    let mut child = Command::new(rtkd)
        .args(["remote-custodian", arguments[0], "--state-dir"])
        .arg(state)
        .args(&arguments[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    std::io::Write::write_all(&mut input, carried.unwrap_or_default().as_bytes()).unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The records whoever ships this build signs once this suite has proved it (§25 F2).
fn records(directory: &Path, rtkd: &Path) {
    let desk = release_records::Desk::open(&directory.join("desk")).unwrap();
    let records = directory.join("records");
    std::fs::create_dir(&records).unwrap();
    let conformance = desk
        .conformance(rtk_sdk::installation::BuildConformance {
            sha256: rtk_crypto::sha256(&std::fs::read(rtkd).unwrap()),
            constructions: [rtkd_core::custody::REMOTE.to_owned()].into(),
            cell_init: None,
            proof: [0; 32],
            issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
        })
        .unwrap();
    for (name, bytes) in [
        (
            "release-trust.rce",
            rtk_codec::to_vec(&desk.trust().unwrap()).unwrap(),
        ),
        ("conformance.rce", rtk_codec::to_vec(&conformance).unwrap()),
    ] {
        std::fs::write(records.join(name), bytes).unwrap();
    }
}

/// Connect the daemon in `state` to a custodian this machine itself runs, with the same commands:
/// it works, and separates nothing.
pub fn beside(rtkd: &Path, custodian: &Path, state: &Path) -> (support::Process, Value) {
    let (home, port, answer) = provision(rtkd, rtkd, custodian, state);
    let mut serve = Command::new(rtkd);
    serve
        .args(["remote-custodian", "serve", "--state-dir"])
        .arg(&home);
    let serving = support::Process::spawn(serve, &custodian.join("captures"), "custodian");
    let deadline = Instant::now() + PATIENCE;
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            Instant::now() < deadline,
            "{}",
            String::from_utf8_lossy(&serving.stderr())
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let connected = step(
        rtkd,
        &["connect", "--code", answer["code"].as_str().unwrap()],
        state,
        answer["handover"].as_str(),
    );
    (serving, connected)
}

/// Record what a passing run proved of exactly this `rtkd` (§25 F2), as whoever signs its
/// conformance record reads it.
pub fn write_proof(rtkd: &Path) {
    let proof = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join("remote-custodian-proof.json");
    let build = rtk_crypto::sha256(&std::fs::read(rtkd).unwrap());
    let report = serde_json::json!({
        "construction": rtkd_core::custody::REMOTE,
        "build": data_encoding::HEXLOWER.encode(&build),
        "passed": true,
    });
    std::fs::write(&proof, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let proven = rtkd_core::release_desk::proven_conformance(rtkd, &proof, None, now).unwrap();
    assert!(proven.constructions.contains(rtkd_core::custody::REMOTE));
}

/// The other machine, running until it is told to stop.
pub struct Machine {
    share: tempfile::TempDir,
    guest: Option<std::thread::JoinHandle<String>>,
    /// What the custodian's operator reads on its screen.
    pub status: Value,
}
/// A real sealed backup for the guest to restore before pairing (§7.11).
async fn snapshot(directory: &Path) -> String {
    use rtk_crypto::OsRng;
    use rtk_custodian::{CellBackend, ConformanceInput, Custodian, CustodianConfig, StoreConfig};
    use rtk_secrets::custody::Conformance;
    use rtk_types::CustodianClass;
    use std::{num::NonZeroUsize, sync::Arc};
    let clock = Arc::new(rtk_env::SystemClock);
    let custodian = Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: Arc::new(rtk_crypto::MemoryKeyStore::new()),
        clock: clock.clone(),
        network: None,
        compute: Arc::new(
            rtk_crypto::ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap())
                .unwrap(),
        ),
        conformance: ConformanceInput {
            issued_at: rtk_env::Clock::now(&*clock),
            facts: Conformance {
                claimed: CustodianClass::Sc1,
                signed_build_statement: true,
                kt_digest_bound: true,
                every_construction_listed: true,
                reproducible_harness_pass: true,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec![rtkd_core::custody::REMOTE.into()],
        },
        cells: CellBackend::Unavailable,
        rng: Box::new(OsRng),
        gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();

    let recovery = rtk_crypto::X25519Secret::generate(&mut OsRng);
    let (backup, _) = custodian
        .backup_custody(
            recovery.public_key(),
            rtk_custodian::keys::BACKUP_DECLARATION,
            &Default::default(),
        )
        .await
        .unwrap();
    let seed = rtk_custodian::backup::unwrap_key(&backup, &recovery).unwrap();
    std::fs::write(
        directory.join("backup"),
        data_encoding::BASE64.encode(&rtk_codec::to_vec(&backup).unwrap()),
    )
    .unwrap();
    support::private(&directory.join("seed"), seed.as_slice());
    data_encoding::HEXLOWER.encode(&custodian.identity().custodian_key.to_bytes())
}
impl Machine {
    /// Start it with its clock `ahead` milliseconds ahead of this machine's.
    pub fn start(rtkd: &Path, ahead: i64, driver: &str) -> Self {
        let share = tempfile::Builder::new()
            .prefix("remote-custodian-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let bin = share.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::copy(rtkd, bin.join("rtkd")).unwrap();
        std::fs::write(bin.join("program"), OPERATOR).unwrap();
        std::fs::write(share.path().join("driver"), driver).unwrap();
        std::fs::write(share.path().join("clock"), ahead.to_string()).unwrap();
        std::fs::set_permissions(bin.join("program"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        records(share.path(), rtkd);
        let restored = tokio::runtime::Handle::current().block_on(snapshot(share.path()));
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(
            share.path().join("url"),
            format!("https://127.0.0.1:{port}"),
        )
        .unwrap();
        let directory = share.path().to_owned();
        let guest = std::thread::spawn(move || {
            guest::boot_with_network(
                &directory,
                Duration::from_secs(20 * 60),
                &format!(
                    "user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:8443"
                ),
            )
        });
        let mut machine = Self {
            share,
            guest: Some(guest),
            status: Value::Null,
        };
        machine.status = serde_json::from_slice(&machine.wait("status")).unwrap();
        assert_eq!(machine.status["custodian_key"], restored);
        machine
    }
    pub fn restart_after_rotation(&self, key: &Value) {
        std::fs::write(self.path("restart"), b"").unwrap();
        let current: Value = serde_json::from_slice(&self.wait("restarted")).unwrap();
        assert_eq!(&current["custodian_key"], key);
        assert_eq!(current["statement_key"], self.status["statement_key"]);
    }
    fn path(&self, name: &str) -> PathBuf {
        self.share.path().join(name)
    }
    /// Set its clock `ahead` milliseconds ahead of this machine's.
    pub fn set_clock(&self, ahead: i64) {
        std::fs::remove_file(self.path("kept")).unwrap();
        std::fs::write(self.path("clock.part"), ahead.to_string()).unwrap();
        std::fs::rename(self.path("clock.part"), self.path("clock")).unwrap();
        self.wait("kept");
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap_or_default()
    }
    fn wait(&self, name: &str) -> Vec<u8> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Ok(bytes) = std::fs::read(self.path(name)) {
                return bytes;
            }
            assert!(
                Instant::now() < deadline
                    && self
                        .guest
                        .as_ref()
                        .is_some_and(|guest| !guest.is_finished()),
                "the other machine's {name}: {}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    /// Carry the daemon's request there and the answer back, each with its code.
    pub fn connect(&self, rtkd: &Path, state: &Path) -> Value {
        // The test operator provisions the guest before handing it the daemon request.
        let pins = recipient_pins(state);
        std::fs::write(self.path("fingerprint"), pins.fingerprint().unwrap()).unwrap();
        std::fs::write(self.path("recipients.toml"), pins.to_toml().unwrap()).unwrap();
        let request = step(rtkd, &["request"], state, None);
        std::fs::write(self.path("code"), request["code"].as_str().unwrap()).unwrap();
        std::fs::write(
            self.path("request.part"),
            request["handover"].as_str().unwrap(),
        )
        .unwrap();
        std::fs::rename(self.path("request.part"), self.path("request")).unwrap();
        let proposal: Value = serde_json::from_slice(&self.wait("proposal")).unwrap();
        let unsigned: Value = serde_json::from_slice(&self.wait("unsigned")).unwrap();
        assert_eq!(unsigned["states"], "SC-3", "{unsigned}");
        let endorsement = endorse(rtkd, &proposal);
        let owner = endorsement["owner"].as_str().unwrap();
        std::fs::write(self.path("owner"), owner).unwrap();
        std::fs::write(
            self.path("endorsement.part"),
            endorsement["handover"].as_str().unwrap(),
        )
        .unwrap();
        std::fs::rename(self.path("endorsement.part"), self.path("endorsement")).unwrap();
        let answer: Value = serde_json::from_slice(&self.wait("answer")).unwrap();
        let placed: Value = serde_json::from_slice(&self.wait("placed")).unwrap();
        assert_eq!(placed["states"], "SC-1", "{placed}");
        assert_eq!(placed["basis"], "declared");
        // The custodian starts to serve once it has answered.
        let deadline = Instant::now() + PATIENCE;
        loop {
            let connected = step(
                rtkd,
                &[
                    "connect",
                    "--owner",
                    owner,
                    "--code",
                    answer["code"].as_str().unwrap(),
                ],
                state,
                answer["handover"].as_str(),
            );
            if connected["reached"] == true {
                return connected;
            }
            assert!(Instant::now() < deadline, "{connected}: {}", self.log());
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    /// End it, and report whether its own commands all succeeded.
    pub fn stop(mut self) {
        std::fs::write(self.path("stop"), b"").unwrap();
        let console = self.guest.take().unwrap().join().unwrap();
        let ended: Value = serde_json::from_slice(&self.wait("ended")).unwrap();
        assert_eq!(ended["states"], "SC-3");
        assert_eq!(ended["daemon_admitted"], false);
        assert!(
            self.path("finished").exists(),
            "the custodian's machine: {}\n{console}",
            self.log()
        );
    }
}
impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(guest) = self.guest.take() {
            let _ = std::fs::write(self.path(guest::ABANDONED), b"");
            let _ = guest.join();
        }
    }
}

/// Register the build that will serve and admit this daemon.
fn provision(
    rtkd: &Path,
    executable: &Path,
    custodian: &Path,
    state: &Path,
) -> (PathBuf, u16, Value) {
    let work = tempfile::tempdir_in(custodian).unwrap();
    records(work.path(), executable);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let home = custodian.join("custodian");
    let record = |name: &str| work.path().join("records").join(name).display().to_string();
    let made = step(
        rtkd,
        &[
            "init",
            "--url",
            &format!("https://127.0.0.1:{port}"),
            "--address",
            "127.0.0.1",
        ],
        &home,
        None,
    );
    assert_eq!(made["states"], "SC-3", "without the records: {made}");
    let recorded = step(
        rtkd,
        &[
            "records",
            "--release-trust",
            &record("release-trust.rce"),
            "--conformance",
            &record("conformance.rce"),
        ],
        &home,
        None,
    );
    assert_eq!(recorded["states"], "SC-3", "{recorded}");
    let request = step(rtkd, &["request"], state, None);
    let answer = step(
        rtkd,
        &["admit", "--code", request["code"].as_str().unwrap()],
        &home,
        request["handover"].as_str(),
    );
    (home, port, answer)
}

fn recipient_pins(state: &Path) -> rtk_sdk::provision::Connection {
    rtk_sdk::provision::Connection {
        broker: rtk_codec::from_slice(&std::fs::read(state.join("remote-broker.rce")).unwrap())
            .unwrap(),
        kt: rtk_codec::from_slice(&std::fs::read(state.join("kt-trust.rce")).unwrap()).unwrap(),
        witness_routes: Default::default(),
    }
}
fn endorse(rtkd: &Path, proposal: &Value) -> Value {
    // Synthetic ownership for exercising the protocol. This guest is controlled by the test host.
    let desk = rtk_testkit::private_tempdir().unwrap();
    step(
        rtkd,
        &[
            "endorse",
            "--code",
            proposal["code"].as_str().unwrap(),
            "--daemon-controller",
            "fixture-a",
            "--custodian-controller",
            "fixture-b",
        ],
        desk.path(),
        proposal["handover"].as_str(),
    )
}

/// Exercise the same independent placement and broker trust checks as the guest.
pub fn placed(rtkd: &Path, custodian: &Path, state: &Path) -> (PathBuf, u16, Value, String) {
    let (home, port, proposal) =
        provision(rtkd, &std::env::current_exe().unwrap(), custodian, state);
    let pins = recipient_pins(state);
    let path = custodian.join("recipients.toml");
    std::fs::write(&path, pins.to_toml().unwrap()).unwrap();
    step(
        rtkd,
        &[
            "trust",
            "--connection",
            path.to_str().unwrap(),
            "--fingerprint",
            &pins.fingerprint().unwrap(),
        ],
        &home,
        None,
    );
    let endorsement = endorse(rtkd, &proposal);
    let owner = endorsement["owner"].as_str().unwrap();
    let answer = step(
        rtkd,
        &["place", "--owner", owner],
        &home,
        endorsement["handover"].as_str(),
    );
    (home, port, answer, owner.to_owned())
}
