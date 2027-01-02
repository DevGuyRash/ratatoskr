//! An org's root changes hands with the shipped programs alone (PRD §18.6, §4.1): the offline
//! `rtkd org-root` steps on each key holder's machine, `rtk org-root` on a member's, the org's own
//! authority and broker, and a member that shares no space with whoever published the change.
#![cfg(unix)]
#[path = "support/org_commands.rs"]
mod org_commands;
#[path = "support/witness.rs"]
mod witness;
use org_commands::{host, step};
#[path = "support/authority.rs"]
#[allow(dead_code)]
mod authority;
#[path = "support/second_device.rs"]
mod second_device;
use authority as support;

use rtk_env::{Clock, SystemClock};
use rtkd_core::endpoint::RemoteBrokerProvision;
use rtkd_core::org_root::OrgTrust;
use rtkd_core::roles::AuthorityRequest;
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use support::{Daemon, Org, enrolled, issued};

fn trust_of(printed: &Value) -> OrgTrust {
    let bytes = data_encoding::BASE64
        .decode(printed["trust"].as_str().unwrap().as_bytes())
        .unwrap();
    rtk_codec::from_slice(&bytes).unwrap()
}

/// A member's device: its own state directory and the shipped CLI.
struct Member {
    state: tempfile::TempDir,
    workspace: tempfile::TempDir,
    agent_workspaces: tempfile::TempDir,
}
impl Member {
    fn new(provision: &RemoteBrokerProvision, watched: &Watched) -> Self {
        let kt = &watched.kt;
        let member = Self {
            state: tempfile::tempdir().unwrap(),
            workspace: tempfile::tempdir().unwrap(),
            agent_workspaces: tempfile::tempdir().unwrap(),
        };
        let connection = rtk_sdk::provision::Connection {
            broker: provision.clone(),
            kt: kt.clone(),
            witness_routes: watched.routes.clone(),
        };
        let file = member.workspace.path().join("connection.toml");
        std::fs::write(&file, connection.to_toml().unwrap()).unwrap();
        let output = member
            .command(&[
                "connect",
                "connection.toml",
                "--fingerprint",
                &connection.fingerprint().unwrap(),
            ])
            .output()
            .unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["installed"], true, "{reply}");
        member
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"));
        // Workspace lookup walks ancestors (§4.4). A named agent must
        // start outside the directory its parent bound during enrollment.
        let workspace = match args {
            ["--agent", name, ..] => self.agent_workspaces.path().join(name),
            _ => self.workspace.path().to_owned(),
        };
        std::fs::create_dir_all(&workspace).unwrap();
        command
            .current_dir(workspace)
            .env_clear()
            .env("RTKD_BIN", support::binary())
            .args(["--json", "--start-daemon", "--state-dir"])
            .arg(self.state.path())
            .args(args);
        command
    }
    fn run(&self, args: &[&str]) -> Value {
        let output = self.command(args).output().unwrap();
        let value: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "{:?}: {}",
                args.first(),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        value["reply"].clone()
    }
    fn done(&self, args: &[&str]) -> Value {
        let reply = self.run(args);
        assert_eq!(reply["status"], "completed", "{:?}: {reply}", args.first());
        reply["result"].clone()
    }
    /// Stop the daemon and wait until it let go of its keys, which it does after it answered.
    fn stop(&self) {
        self.done(&["daemon", "stop", "--role", "endpoint"]);
        self.wait_for_keys();
    }
    fn wait_for_keys(&self) {
        let directory = self.state.path().join("endpoint");
        let machine = rtk_crypto::MachineId::detect().unwrap();
        let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match rtk_crypto::FileKeyStore::open(
                &directory.join("keys.rce"),
                rtk_crypto::Unlock::MachineKey(&key),
                &machine,
            ) {
                Ok(_) => return,
                Err(rtk_crypto::KeyStoreError::InUse) => {
                    assert!(std::time::Instant::now() < deadline, "it still runs");
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(error) => panic!("the daemon's keys: {error}"),
            }
        }
    }
    fn root(&self) -> Value {
        self.done(&["org-root", "get"])
    }
    fn apply(&self, statement: &Value) -> Value {
        self.run(&["org-root", "apply", "--args", &statement.to_string()])
    }
    fn up(&self, provision: &RemoteBrokerProvision) -> Value {
        self.run(&["up", "--broker", &provision.endpoint])
    }
    fn enrollment_note(&self) -> String {
        // Bare enroll begins a device-code exchange. Here the owner is already enrolled.
        let request = serde_json::json!({"new_device": false, "display_name": "Owner"});
        let result = self.done(&["enroll", "--args", &request.to_string()]);
        result["note"].as_str().unwrap().to_owned()
    }
    /// Enroll here as human `n`, through the org's authority.
    async fn enroll(&self, org: &mut Org, host: &Daemon, n: u8) -> support::Human {
        let until = org.human_plan(n).credential_expiry;
        self.enroll_until(org, host, n, until).await
    }
    /// [`enroll`](Self::enroll) with a credential that ends at `until`.
    async fn enroll_until(
        &self,
        org: &mut Org,
        host: &Daemon,
        n: u8,
        until: rtk_types::Timestamp,
    ) -> support::Human {
        use rtk_crypto::KeyStore;
        let open = || rtkd_core::endpoint::EndpointRuntime::open(self.state.path());
        let device = open().await.unwrap().device();
        let directory = self.state.path().join("endpoint");
        let machine = rtk_crypto::MachineId::detect().unwrap();
        let unlock =
            rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
        let keys = rtk_crypto::FileKeyStore::open(
            &directory.join("keys.rce"),
            rtk_crypto::Unlock::MachineKey(&unlock),
            &machine,
        )
        .unwrap();
        let key = keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap();
        drop(keys);
        let plan = rtk_authority::EnrollmentPlan {
            credential_expiry: until,
            ..org.human_plan(n)
        };
        let (ticket, bearer) = issued(
            host.call(AuthorityRequest::IssueTicket(org.invitation(&plan)))
                .await
                .unwrap(),
        );
        let (human, redemption) = org.redeem_device(plan, ticket, bearer, device, key);
        let result = enrolled(
            host.call_with(redemption.request, Some(redemption.bearer.as_bytes()))
                .await
                .unwrap(),
        );
        let endpoint = open().await.unwrap();
        support::install_person(org, endpoint.endpoint(), &human, result).await;
        human
    }
}

/// What `rtkd recovery use` gives a person who types `code` for the device `request` is of, and the
/// code that replaces it.
fn recovered_with(code: &str, request: &Value) -> (String, String) {
    carried(&["recovery", "use"], code, request)
}

/// What the recovery client gives back for `request` once the person typed `code`, and the code that
/// replaces it.
fn carried(step: &[&str], code: &str, request: &Value) -> (String, String) {
    let mut command = Command::new(support::binary());
    command.args(step).env_clear();
    let mut client = second_device::recovery_client::Client::start(command);
    client.say(request["handover"].as_str().unwrap());
    client.next();
    let (sheet, proof) = client.spend(code);
    let text = |value: &Value, field: &str| value[field].as_str().unwrap().to_owned();
    (text(&proof, "handover"), text(&sheet, "code"))
}

/// The org's keys, each in its holder's own directory, and its present trust as printed.
struct Offline {
    directory: tempfile::TempDir,
    trust: Value,
}
impl Offline {
    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
    fn step(&self, args: &[&str], input: &Value) -> Result<Vec<Value>, String> {
        step(args, &input.to_string())
    }
    /// Rotate to a root in `next`, with each of `signers` signing after the root.
    fn rotate(&self, root: &str, next: &str, signers: &[&str]) -> Vec<Value> {
        let (root, next) = (self.path(root), self.path(next));
        let mut printed = self
            .step(
                &[
                    "rotate",
                    "--key-dir",
                    root.to_str().unwrap(),
                    "--new-key-dir",
                    next.to_str().unwrap(),
                ],
                &self.trust,
            )
            .unwrap();
        for signer in signers {
            printed = self.sign(signer, &printed[0]).unwrap();
        }
        printed
    }
    fn sign(&self, signer: &str, rotation: &Value) -> Result<Vec<Value>, String> {
        self.step(
            &["sign", "--key-dir", self.path(signer).to_str().unwrap()],
            rotation,
        )
    }
    /// Give the authority and its broker the trust in `printed`, as their operator does.
    fn install(&self, org: &mut Org, broker: &Path, printed: &Value) {
        self.step(
            &[
                "install",
                "--state-dir",
                org.state.path().to_str().unwrap(),
                "--anchor",
                broker.join("trust.rce").to_str().unwrap(),
            ],
            printed,
        )
        .unwrap();
        org.configuration = trust_of(printed).configuration;
    }
}

/// Each witness runs the shipped role with its own keys and state.
struct Watched {
    kt: rtk_sdk::KtTrust,
    routes: std::collections::BTreeMap<String, rtk_sdk::provision::WitnessRoute>,
    _roles: Vec<(rtkd_core::supervisor::Supervisor, tempfile::TempDir)>,
}

/// Certify the fixture's org with the shipped steps, its broker beside it.
async fn certified(org: &mut Org) -> (Offline, RemoteBrokerProvision, Watched, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    let make = |name: &str, signer: bool| {
        let directory = path(name);
        let mut args = vec!["create", "--key-dir", directory.to_str().unwrap()];
        if signer {
            args.push("--signer");
        }
        step(&args, "").unwrap()[0]["key"].clone()
    };
    make("root", false);
    let signers = [
        make("first", true),
        make("second", true),
        make("third", true),
    ];
    let mut pins = org.configuration.organization.statement.clone();
    let public = step(
        &[
            "operator-key",
            "--key-dir",
            path("operator").to_str().unwrap(),
        ],
        "",
    )
    .unwrap();
    pins.operators
        .push(serde_json::from_value(public[0]["key"].clone()).unwrap());
    let new = serde_json::json!({
        "authority": rtkd_core::roles::AuthorityPublicKeys {
            identity: pins.authority.key,
            kt_vrf: pins.kt_vrf,
            kt_log: pins.kt_log.clone(),
        },
        "namespace": pins.namespace,
        "operators": pins.operators,
        "feed_readers": pins.feed_readers,
        "security_owners": pins.security_owners,
        "org_recovery_controller": pins.org_recovery_controller,
        "reidentification_threshold": 1,
        "signers": signers,
        "signer_threshold": 2,
    });
    let trust = step(
        &["certify", "--key-dir", path("root").to_str().unwrap()],
        &new.to_string(),
    )
    .unwrap()
    .remove(0);
    let anchor = trust_of(&trust).anchor;
    org.org = anchor.org;
    let broker = org.directory().join("broker");
    let port = rtk_testkit::free_port();
    rtk_sdk::local_broker::prepare(&broker, anchor.clone(), port).unwrap();
    std::fs::copy(
        broker.join("broker.toml"),
        org.directory().join("enrollment-broker.toml"),
    )
    .unwrap();
    let provision = RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://127.0.0.1:{port}/v1/ws"),
        ca: std::fs::read(broker.join("tls.der")).unwrap(),
        broker: rtk_sdk::local_broker::key(&broker).unwrap(),
        anchor,
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        behind_proxy: false,
    };
    let origin = format!("rtk.{}/kt/1", pins.namespace);
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let ca = rtk_testkit::TestCa::new();
    let mut roles = Vec::new();
    let mut routes = std::collections::BTreeMap::new();
    let mut records = Vec::new();
    for seed in [71, 72] {
        let registration = rtkd_core::roles::WitnessLogRegistration {
            origin: origin.clone(),
            key: pins.kt_log.clone(),
        };
        let (dir, role, record, address) = witness::witness(&binary, seed, registration, &ca).await;
        routes.insert(
            rtk_sdk::provision::witness_origin(&record).unwrap(),
            rtk_sdk::provision::WitnessRoute {
                addresses: vec![address.ip()],
                ca: ca.cert_der().as_ref().to_vec(),
            },
        );
        records.push(record);
        roles.push((role, dir));
    }
    let host = rtk_sdk::local_broker::kt_trust(&broker)
        .unwrap()
        .witnesses
        .host_operator;
    let witnesses = rtk_kt::WitnessPolicy::new(2, records, host).unwrap();
    witnesses.validate_pins().unwrap();
    let kt = Watched {
        kt: rtk_sdk::KtTrust {
            origin,
            log_key: pins.kt_log,
            vrf: pins.kt_vrf,
            witnesses,
        },
        routes,
        _roles: roles,
    };
    // The enrollment broker must ask the very witnesses the members pin
    // about the authority's log, including after the broker restarts.
    let public = rtk_sdk::provision::Connection {
        broker: provision.clone(),
        kt: kt.kt.clone(),
        witness_routes: kt.routes.clone(),
    };
    std::fs::write(
        org.directory().join("connection.toml"),
        public.to_toml().unwrap(),
    )
    .unwrap();
    let offline = Offline { directory, trust };
    // The fixture signed a configuration for another root; the tool's replaces it whole.
    std::fs::remove_file(org.directory().join("configuration.rce")).unwrap();
    let trust = offline.trust.clone();
    offline.install(org, &broker, &trust);
    (offline, provision, kt, broker)
}

fn hex(key: rtk_crypto::VerifyingKey) -> Value {
    data_encoding::HEXLOWER.encode(&key.to_bytes()).into()
}

/// Wait until what `member` says of the org's root satisfies `holds`.
async fn learns(member: &Member, what: &str, holds: impl Fn(&Value) -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(150), async {
        while !holds(&member.root()) {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the member learns of {what}: {}", member.root()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_root_rotates_with_its_signers_and_a_stolen_one_is_given_up_and_pinned_again() {
    let mut org = Org::new();
    let (mut offline, mut provision, kt, broker) = certified(&mut org).await;
    let first = hex(provision.anchor.root);
    let running = host(&org).await;
    let publisher = Member::new(&provision, &kt);
    let stranger = Member::new(&provision, &kt);
    publisher.enroll(&mut org, &running, 2).await;
    stranger.enroll(&mut org, &running, 3).await;
    for member in [&publisher, &stranger] {
        let up = member.up(&provision);
        assert_eq!(up["status"], "completed", "{up}");
        let root = member.root();
        assert_eq!(root["root"], first);
        assert_eq!(root["generation"], 0);
        assert_eq!(root["signer_threshold"], 2);
    }

    // The old root and one signer are not enough.
    let short = offline.rotate("root", "next", &["first"]);
    assert_eq!(short.len(), 1);
    assert_eq!(short[0]["signatures_missing"], 1);
    // A signer that is none of the org's cannot add itself.
    let other = offline.path("other");
    step(
        &["create", "--signer", "--key-dir", other.to_str().unwrap()],
        "",
    )
    .unwrap();
    let refused = offline.sign("other", &short[0]).unwrap_err();
    assert!(refused.contains("signers"), "{refused}");
    let agreed = offline.sign("third", &short[0]).unwrap();
    let [_, statement, trust] = agreed.as_slice() else {
        panic!("a complete rotation: {agreed:?}")
    };
    let second = hex(trust_of(trust).anchor.root);
    assert_ne!(first, second);
    let certified = |trust: &OrgTrust| trust.configuration.organization.statement.authority.clone();
    let (before, after) = (
        certified(&trust_of(&offline.trust)),
        certified(&trust_of(trust)),
    );
    assert_eq!((before.key, before.issued_at), (after.key, after.issued_at));
    assert!(before.expiry < after.expiry);

    // The org's host dies while the statement is on its way: applying it again finishes it.
    let mut interrupted = publisher
        .command(&["org-root", "apply", "--args", &statement.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    drop(running);
    interrupted.wait().unwrap();
    let running = host(&org).await;
    let up = publisher.up(&provision);
    assert_eq!(up["status"], "completed", "{up}");
    let applied = publisher.apply(statement);
    assert_eq!(applied["status"], "completed", "{applied}");
    assert_eq!(applied["result"]["root"], second);
    assert_eq!(applied["result"]["generation"], 1);
    // The member that shares no space with the publisher learns it from the broker.
    assert_eq!(stranger.up(&provision)["status"], "completed");
    learns(&stranger, "the new root", |root| root["root"] == second).await;

    // The authority goes on under the new root, and a newcomer pins that root alone.
    running.stop().await;
    offline.install(&mut org, &broker, trust);
    offline.trust = trust.clone();
    provision.anchor = trust_of(trust).anchor;
    let running = host(&org).await;
    let newcomer = Member::new(&provision, &kt);
    newcomer.enroll(&mut org, &running, 4).await;
    for member in [&newcomer, &publisher, &stranger] {
        let up = member.up(&provision);
        assert_eq!(up["status"], "completed", "{up}");
        assert_eq!(member.root()["root"], second);
    }

    // The new root is stolen. Its declaration reaches everyone.
    let since = SystemClock.now().as_millis().to_string();
    let next = offline.path("next");
    let declared = offline
        .step(
            &[
                "compromise",
                "--key-dir",
                next.to_str().unwrap(),
                "--since",
                &since,
            ],
            &offline.trust,
        )
        .unwrap();
    let reply = newcomer.apply(&declared[0]);
    assert_eq!(reply["status"], "completed", "{reply}");
    let compromised = |root: &Value| !root["compromised_since"].is_null();
    assert!(compromised(&reply["result"]));
    assert_eq!(publisher.up(&provision)["status"], "completed");
    learns(&publisher, "the compromise", compromised).await;
    // Even with its signers' agreement, no root follows a stolen one by itself.
    let stolen = offline.rotate("next", "thief", &["first", "second"]);
    let blocked = publisher.apply(&stolen[1]);
    assert_eq!(blocked["outcome"], "policy-denied");
    for detail in [
        "compromise declaration",
        "signed rotation",
        "org-root repin",
    ] {
        assert!(blocked.to_string().contains(detail), "{blocked}");
    }
    // Nobody new is admitted in the org's name.
    let late = Member::new(&provision, &kt);
    late.enroll(&mut org, &running, 5).await;
    let up = late.up(&provision);
    assert_ne!(up["status"], "completed", "{up}");

    // A root made without the stolen one, pinned by hand at the org and at each member.
    let fresh = offline.path("fresh");
    let replaced = offline
        .step(
            &["replace", "--new-key-dir", fresh.to_str().unwrap()],
            &offline.trust,
        )
        .unwrap()
        .remove(0);
    let told = replaced["fingerprint"].as_str().unwrap();
    // A member pins it before the org's server has it. Whoever runs a command there is told which
    // server stayed behind.
    publisher.stop();
    let state = publisher.state.path().to_str().unwrap();
    offline
        .step(
            &["repin", "--state-dir", state, "--fingerprint", told],
            &replaced,
        )
        .unwrap();
    publisher.up(&provision);
    let differs = |member: &Member| member.done(&["daemon", "status"])["org_roots"].clone();
    tokio::time::timeout(std::time::Duration::from_secs(150), async {
        while differs(&publisher).is_null() {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the member notices the server's earlier root");
    let other = differs(&publisher)[0].clone();
    assert_eq!(other["root"], second, "{other}");
    assert_eq!(other["server_behind"], true, "{other}");
    let server = other["server"].as_str().unwrap();
    assert!(
        provision
            .endpoint
            .contains(server.trim_start_matches("https://"))
    );
    let told_again = publisher.command(&["org-root", "get"]).output().unwrap();
    let said = String::from_utf8(told_again.stderr).unwrap();
    assert!(
        said.contains(server) && said.contains("earlier root"),
        "{said}"
    );

    running.stop().await;
    offline.install(&mut org, &broker, &replaced);
    let running = host(&org).await;
    let wrong = if told.starts_with('0') {
        told.replacen('0', "1", 1)
    } else {
        format!("0{}", &told[1..])
    };
    for member in [&publisher, &late] {
        let state = member.state.path().to_str().unwrap();
        // A daemon that runs keeps its trust to itself.
        let repin = |told: &str| {
            offline.step(
                &["repin", "--state-dir", state, "--fingerprint", told],
                &replaced,
            )
        };
        member.stop();
        repin(&wrong).unwrap_err();
        repin(told).unwrap();
        let up = member.up(&provision);
        assert_eq!(up["status"], "completed", "{up}");
        let root = member.root();
        assert_eq!(root["root"], hex(trust_of(&replaced).anchor.root));
        assert_eq!(root["generation"], 2);
        assert!(!compromised(&root));
    }
    tokio::time::timeout(std::time::Duration::from_secs(150), async {
        while !differs(&publisher).is_null() {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the server has the present root");
    // One that was not pinned again still holds the org's admissions stale.
    assert!(compromised(&newcomer.root()));
    // An installed service is pinned through the file its administrator gives the installer.
    let copy = offline.path("broker-endpoint.rce");
    std::fs::copy(newcomer.state.path().join("remote-broker.rce"), &copy).unwrap();
    let copy = copy.to_str().unwrap();
    offline
        .step(
            &["repin", "--provision", copy, "--fingerprint", told],
            &replaced,
        )
        .unwrap();
    let pinned: RemoteBrokerProvision =
        rtk_codec::from_slice(&std::fs::read(copy).unwrap()).unwrap();
    assert_eq!(pinned.anchor, trust_of(&replaced).anchor);
    running.stop().await;
}

/// §4.3–§4.6. Submit from the same account concurrently. The sequencer's
/// receipts determine the order independently of the order the endpoint learns.
async fn check_device_history(
    member: &Member,
    connection: &rtk_sdk::provision::Connection,
    human: &support::Human,
    org: &Org,
    running: &Daemon,
) {
    use rtk_broker::wire::{IdentityReceipt, IdentitySubmit, KtCurrent, KtRead};
    use rtk_identity::{DeviceProof, DeviceSetChange, IdentityEvent, IdentityRecord};
    use rtk_proto::{Admitter, DeviceCertificate, Signed};
    use rtk_sdk::{BrokerClient, ChainEntry, IdentityNotice};
    use rtkd_core::endpoint::EndpointRuntime;
    use std::collections::BTreeMap;
    use std::time::Duration;

    let principal = human.principal;
    let connect = async |runtime: &EndpointRuntime| {
        let client = BrokerClient::start(
            runtime.endpoint().clone(),
            connection
                .connector(std::sync::Arc::new(SystemClock))
                .unwrap(),
        );
        client.connected(Duration::from_secs(30)).await.unwrap();
        client
    };
    let runtime = EndpointRuntime::open(member.state.path()).await.unwrap();
    let endpoint = runtime.endpoint();
    let client = connect(&runtime).await;
    assert!(endpoint.journal_first_code(&client).await.unwrap());
    assert_eq!(
        endpoint.recovery_code_recorded().await.unwrap().unwrap().0,
        rtk_identity::RecoveryCode::from_bytes(&human.recovery_code)
            .unwrap()
            .verifying_key()
    );
    let mut card = endpoint.identity_facts(principal).await.unwrap();
    let key =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let submit = async |n| {
        let certificate = Signed::sign(
            DeviceCertificate {
                device: rtk_types::DeviceId::from_bytes([n; 16]),
                device_key: key.verifying_key(),
                admitted_by: Admitter::Device(human.device),
                issued_at: SystemClock.now(),
                ..card.chain[0].certificate.statement.clone()
            },
            &human.device_key,
        )
        .unwrap();
        let proof = DeviceProof::direct(&certificate, &key).unwrap();
        let signer = human.device_key.verifying_key();
        let change = DeviceSetChange::Admitted {
            certificate: certificate.clone(),
            signer,
            proof: proof.clone(),
        };
        let event = IdentityEvent::Record(IdentityRecord::DeviceSet(change))
            .to_authority()
            .unwrap();
        let request = IdentitySubmit {
            event,
            authority: None,
        };
        let response: IdentityReceipt = client
            .request(&request, Duration::from_secs(30))
            .await
            .unwrap();
        (
            ChainEntry {
                certificate,
                signer,
                proof,
            },
            IdentityNotice {
                receipt: response.receipt,
                event: request.event,
            },
        )
    };
    let (a, b) = tokio::join!(submit(171), submit(172));
    let mut entries = [a, b];
    entries.sort_by_key(|(_, notice)| notice.receipt.statement.position);
    let [(winner, earlier), (loser, later)] = entries;
    assert!(earlier.receipt.statement.position < later.receipt.statement.position);
    let expected = BTreeMap::from([
        (human.device, human.device_key.verifying_key()),
        (winner.certificate.statement.device, key.verifying_key()),
    ]);
    let listed = |devices: Vec<DeviceCertificate>| {
        assert_eq!(devices.len(), expected.len());
        devices
            .into_iter()
            .map(|c| (c.device, c.device_key))
            .collect::<BTreeMap<_, _>>()
    };
    card.chain.push(loser.clone());
    endpoint.record_principal(card).await.unwrap();
    let held = endpoint.identity_facts(principal).await.unwrap();
    assert_eq!(held.chain.last(), Some(&loser));
    endpoint.take_identity_notices(vec![later]).await.unwrap();
    client.stop().await.unwrap();
    drop(client);
    drop(runtime);
    member.wait_for_keys();

    // The earlier receipt arrives after a restart. Then the endpoint reads the
    // complete journal in sequence, including the entries it heard separately.
    let runtime = EndpointRuntime::open(member.state.path()).await.unwrap();
    let endpoint = runtime.endpoint();
    endpoint.take_identity_notices(vec![earlier]).await.unwrap();
    let check = async || {
        let facts = endpoint.identity_facts(principal).await.unwrap();
        assert_eq!(facts.chain.last(), Some(&winner));
        assert_eq!(
            listed(
                facts
                    .chain
                    .into_iter()
                    .map(|entry| entry.certificate.statement)
                    .collect()
            ),
            expected
        );
    };
    check().await;
    let client = connect(&runtime).await;
    endpoint.sync_identity(&client).await.unwrap();
    check().await;
    let logged: KtCurrent = client
        .request(&KtRead { principal }, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(listed(logged.entry.unwrap().devices), expected);
    assert_eq!(listed(org.kt_devices(running, principal).await), expected);
    client.stop().await.unwrap();
}

/// §4.6: where the org runs its own authority, a member who lost every device comes back with one
/// command on the new one. The authority is away when it is first asked; asked again it admits the
/// device once, and the code is spent. The fixture enrolls the member and names its recovery
/// signer separately to exercise the direct authority API.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_comes_back_with_a_recovery_code_through_the_orgs_own_authority() {
    let mut org = Org::new();
    let (offline, provision, kt, broker) = certified(&mut org).await;
    let running = host(&org).await;
    let lost = Member::new(&provision, &kt);
    let human = lost.enroll(&mut org, &running, 2).await;
    // Direct enrollment must complete the same handoff as the commands.
    // Private registration alone gives other devices no journal evidence.
    {
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(lost.state.path())
            .await
            .unwrap();
        let endpoint = runtime.endpoint();
        let binding = endpoint
            .identity_facts(human.principal)
            .await
            .unwrap()
            .recovery_binding
            .unwrap();
        let key = rtk_identity::RecoveryCode::from_bytes(&human.recovery_code)
            .unwrap()
            .verifying_key();
        assert_eq!(binding.statement.key, key);
        running
            .call(AuthorityRequest::BindRecoverySigner(binding))
            .await
            .unwrap();
    }
    let principal = human.principal.to_string();
    let new = Member::new(&provision, &kt);
    let request = new.done(&["enroll", "--recover", &principal]);
    let written = |code: &[u8; 16]| rtkd_core::recovery::written(code).to_string();
    let (forged, _) = recovered_with(&written(&[7; 16]), &request);
    let refused = new.run(&["enroll", "--recovery-proof", &forged]);
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");

    let (genuine, following) = recovered_with(&written(&human.recovery_code), &request);
    let present = ["enroll", "--recovery-proof", genuine.as_str()];
    // Private registration alone cannot spend the code. After publication the
    // very same request and proof must still work, even on another server start.
    let pending = new.run(&present);
    assert_eq!(pending["outcome"], "not-admitted", "{pending}");
    let connection =
        rtkd_core::connection::read(&lost.state.path().join("connection.toml")).unwrap();
    check_device_history(&lost, &connection, &human, &org, &running).await;
    drop(lost);
    running.stop().await;
    assert_ne!(new.run(&present)["status"], "completed");
    let running = host(&org).await;
    let admitted = new.done(&present);
    assert!(admitted["credential"].is_string(), "{admitted}");
    // It never connects. The next one does, and finds both recoveries in the journal, each open to
    // its owner's objection: nobody comes back unheard (§4.6).
    let first = new;
    let new = Member::new(&provision, &kt);
    let request = new.done(&["enroll", "--recover", &principal]);
    let (genuine, _) = recovered_with(&following, &request);
    new.done(&["enroll", "--recovery-proof", &genuine]);
    let up = new.up(&provision);
    assert_eq!(up["status"], "completed", "{up}");
    assert_eq!(up["result"]["principal"], principal.as_str());
    let of = serde_json::json!({ "principal": principal }).to_string();
    let open = new.done(&["controller", "get", "--args", &of]);
    assert_eq!(open["pending"].as_array().unwrap().len(), 2, "{open}");
    assert_eq!(first.up(&provision)["status"], "completed");

    let thief = Member::new(&provision, &kt);
    let request = thief.done(&["enroll", "--recover", &principal]);
    let (spent, _) = recovered_with(&written(&human.recovery_code), &request);
    let refused = thief.run(&["enroll", "--recovery-proof", &spent]);
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");

    // The operator installs the next root before any member heard of it. The broker still takes
    // the rotation that ended in it, and the member follows (§18.6).
    let rotated = offline.rotate("root", "next", &["first", "second"]);
    running.stop().await;
    offline.install(&mut org, &broker, &rotated[2]);
    let running = host(&org).await;
    assert_eq!(new.up(&provision)["status"], "completed");
    let applied = new.apply(&rotated[1]);
    assert_eq!(applied["status"], "completed", "{applied}");
    assert_eq!(
        applied["result"]["root"],
        hex(trust_of(&rotated[2]).anchor.root)
    );
    running.stop().await;
}

/// §4.1, §4.6, §12.9: where the org runs its own authority, it knows the device a member links and
/// lists it. The member puts another recovery code in force. When every device is lost, that code
/// brings them back, and the one before it brings nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_orgs_own_authority_knows_a_second_device_and_a_changed_code() {
    let mut org = Org::new();
    let (_offline, provision, kt, _broker) = certified(&mut org).await;
    let running = host(&org).await;
    let home = Member::new(&provision, &kt);
    let human = home.enroll(&mut org, &running, 2).await;
    support::keep_controllers(home.state.path(), &human);
    // A contact known only on the first device. No shared space can supply it later.
    use rtkd_core::endpoint::EndpointRuntime;
    let other = Member::new(&provision, &kt);
    let peer = other.enroll(&mut org, &running, 3).await;
    let facts = EndpointRuntime::open(other.state.path())
        .await
        .unwrap()
        .endpoint()
        .identity_facts(peer.principal)
        .await
        .unwrap();
    EndpointRuntime::open(home.state.path())
        .await
        .unwrap()
        .endpoint()
        .record_principal(facts.clone())
        .await
        .unwrap();
    let up = home.up(&provision);
    assert_eq!(up["status"], "completed", "{up}");

    let words = "lantern orbit canyon velvet harbor meadow";
    phrase(&home, words);
    // The code was registered away from this device, so its person names it once (§7.9).
    let named = rtk_identity::RecoveryCode::from_bytes(&human.recovery_code)
        .unwrap()
        .bind_backup_key(human.principal)
        .unwrap();
    let named = data_encoding::BASE64.encode(&rtk_codec::to_vec(&named).unwrap());
    let create = [
        "backup",
        "create",
        "--at-authority",
        "--passphrase-file",
        "words",
        "--output-dir",
        "local",
    ];
    assert_eq!(home.run(&create)["outcome"], "capability-absent");
    let saved = home.done(&[&create[..], &["--recovery-key", &named]].concat());
    assert!(
        saved["notices"].to_string().contains("host path"),
        "{saved}"
    );
    assert!(!saved["spaces"].as_array().unwrap().is_empty());
    let rtkd = support::binary();
    let pocket = tempfile::tempdir().unwrap();
    let phone = second_device::SecondDevice::new(&pocket.path().join("phone"), None);
    let admit = phone.join(&rtkd, &home.done(&["enroll", "--add-device"]));
    phone.finish(&rtkd, &home.done(&admit.each_ref().map(String::as_str)));
    let listed = org.kt_devices(&running, human.principal).await;
    assert_eq!(listed.len(), 2, "{listed:?}");

    let first = rtkd_core::recovery::written(&human.recovery_code).to_string();
    let request = home.done(&["enroll", "--change-code"]);
    let (change, second) = carried(&["recovery", "change"], &first, &request);
    home.done(&["enroll", "--changed-code", &change]);

    let principal = human.principal.to_string();
    let recover = |code: &str| {
        let new = Member::new(&provision, &kt);
        let request = new.done(&["enroll", "--recover", &principal]);
        let (proof, _) = recovered_with(code, &request);
        let answer = new.run(&["enroll", "--recovery-proof", &proof]);
        (new, answer)
    };
    let (_, refused) = recover(&first);
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
    let (new, admitted) = recover(&second);
    assert_eq!(admitted["status"], "completed", "{admitted}");
    let up = new.up(&provision);
    assert_eq!(up["status"], "completed", "{up}");
    assert_eq!(up["result"]["principal"], principal.as_str());
    // No file from home is carried to the recovered device (§4.11, §7.9).
    let fetch = [
        "backup",
        "restore",
        "--at-authority",
        "--passphrase-file",
        "words",
    ];
    phrase(&new, "different words");
    let refused = new.run(&fetch);
    assert_eq!(refused["outcome"], "decrypt-failed", "{refused}");
    std::fs::remove_file(new.workspace.path().join("words")).unwrap();
    phrase(&new, words);
    let restored = new.done(&fetch);
    assert_eq!(restored["expires"], saved["expires"]);
    assert_eq!(restored["spaces"], saved["spaces"]);
    assert!(restored["contacts"].as_u64().unwrap() >= 1);
    new.stop();
    let held = EndpointRuntime::open(new.state.path())
        .await
        .unwrap()
        .endpoint()
        .identity_facts(peer.principal)
        .await
        .unwrap();
    assert_eq!(held.credential, facts.credential);
    running.stop().await;
}

/// §4.1, §4.7: the org's own authority renews its members, who do nothing for it: one whose
/// credential is about to end, and one whose credential ended while the machine was off. Somebody
/// revoked stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_orgs_own_authority_renews_its_members_and_nobody_it_revoked() {
    use rtk_types::DurationMs;
    let mut org = Org::new();
    let (offline, provision, kt, _broker) = certified(&mut org).await;
    let running = host(&org).await;
    let [present, away, revoked] = [(); 3].map(|()| Member::new(&provision, &kt));
    let start = SystemClock.now();
    let soon = start.saturating_add(DurationMs::from_days(2));
    let at_once = start.saturating_add(DurationMs::from_secs(45));
    let present_human = present.enroll_until(&mut org, &running, 2, soon).await;
    let away_human = away.enroll_until(&mut org, &running, 3, at_once).await;
    let revoked_human = revoked.enroll_until(&mut org, &running, 4, at_once).await;
    let decision = step(
        &[
            "revoke",
            "--state-dir",
            org.state.path().to_str().unwrap(),
            "--key-dir",
            offline.path("operator").to_str().unwrap(),
            "--principal",
            &revoked_human.principal.to_string(),
        ],
        "",
    )
    .unwrap();
    assert!(decision[0]["revoked"].is_object());

    assert_eq!(present.up(&provision)["status"], "completed");
    let left = at_once.saturating_since(SystemClock.now()).as_millis();
    tokio::time::sleep(std::time::Duration::from_millis(left + 1_000)).await;
    let back = away.up(&provision);
    assert_eq!(back["status"], "completed", "{back}");
    assert_ne!(revoked.up(&provision)["status"], "completed");

    let renewed = start.saturating_add(DurationMs::from_days(29));
    for human in [&present_human, &away_human] {
        let entry = org.kt_entry(&running, human.principal).await.unwrap();
        assert!(entry.credentials.iter().all(|held| held.expiry > renewed));
    }
    let entry = org.kt_entry(&running, revoked_human.principal).await;
    assert!(entry.is_none_or(|entry| entry.credentials.iter().all(|held| held.expiry <= at_once)));
    for member in [&present, &away] {
        let status = member.done(&["daemon", "status"]);
        assert!(status["expiring"].is_null(), "{status}");
    }
    running.stop().await;
}

/// An org whose authority's certificate is about to lapse has it certified again under the same root,
/// with the shipped steps. Nobody pins anything anew, and a member whose credential ended with the
/// earlier certificate comes back by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_authoritys_certificate_is_renewed_under_the_same_root() {
    use rtk_crypto::KeyStore;
    use rtk_types::DurationMs;
    let mut org = Org::new();
    let (mut offline, mut provision, kt, broker) = certified(&mut org).await;
    // The same org a year later: its certificate has a minute left.
    let ends = SystemClock.now().saturating_add(DurationMs::from_mins(1));
    let mut trust = trust_of(&offline.trust);
    {
        let directory = offline.path("root");
        let machine = rtk_crypto::MachineId::detect().unwrap();
        let unlock =
            rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
        let keys = rtk_crypto::FileKeyStore::open(
            &directory.join("keys.rce"),
            rtk_crypto::Unlock::MachineKey(&unlock),
            &machine,
        )
        .unwrap();
        let root = keys.signing_key("org-root").unwrap().unwrap();
        let mut organization = trust.configuration.organization.statement.clone();
        let held = &organization.authority;
        organization.authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
            held.org,
            held.key,
            held.issued_at,
            ends,
            &root,
        )
        .unwrap();
        organization.version += 1;
        trust.anchor.authorities = vec![organization.authority.clone()];
        trust.configuration.organization = rtk_proto::Signed::sign(organization, &root).unwrap();
    }
    let encoded = data_encoding::BASE64.encode(&rtk_codec::to_vec(&trust).unwrap());
    offline.trust = serde_json::json!({ "trust": encoded });
    let lapsing = offline.trust.clone();
    offline.install(&mut org, &broker, &lapsing);
    provision.anchor = trust.anchor.clone();
    let running = host(&org).await;
    let member = Member::new(&provision, &kt);
    let human = member.enroll(&mut org, &running, 2).await;
    assert_eq!(member.up(&provision)["status"], "completed");
    member.stop();
    running.stop().await;

    // Another root renews nothing.
    let renew = |offline: &Offline, key: &str| {
        let directory = offline.path(key);
        offline.step(
            &["renew", "--key-dir", directory.to_str().unwrap()],
            &offline.trust,
        )
    };
    let stranger = offline.path("stranger");
    step(&["create", "--key-dir", stranger.to_str().unwrap()], "").unwrap();
    assert!(renew(&offline, "stranger").is_err());
    let renewed = renew(&offline, "root").unwrap().remove(0);
    let (before, after) = (trust.anchor, trust_of(&renewed).anchor);
    assert_eq!(
        (after.root, after.generation, after.signers),
        (before.root, before.generation, before.signers)
    );
    offline.install(&mut org, &broker, &renewed);
    // What it replaced is not put back over it.
    let state = org.state.path().to_str().unwrap().to_owned();
    assert!(
        offline
            .step(&["install", "--state-dir", &state], &lapsing)
            .is_err()
    );

    let running = host(&org).await;
    let left = ends.saturating_since(SystemClock.now()).as_millis();
    tokio::time::sleep(std::time::Duration::from_millis(left + 1_000)).await;
    let back = member.up(&provision);
    assert_eq!(back["status"], "completed", "{back}");
    let entry = org.kt_entry(&running, human.principal).await.unwrap();
    assert!(entry.credentials.iter().all(|held| held.expiry > ends));
    running.stop().await;
}

#[path = "support/home.rs"]
mod homes;

fn enrolled_home(org: &Org, member: &Member, expected: &Value) -> [u8; 16] {
    let (organization, principal, number) = homes::home(member.state.path());
    assert_eq!(organization, org.org);
    assert_eq!(&serde_json::to_value(principal).unwrap(), expected);
    number
}

fn phrase(member: &Member, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(member.workspace.path().join("words"))
        .unwrap();
    writeln!(file, "{text}").unwrap();
}

impl Offline {
    fn invite(&self, org: &Org, member: &Member) -> (Value, String) {
        org_commands::invite(
            org,
            &self.path("operator"),
            member.state.path(),
            &member.workspace.path().join("invitation"),
        )
    }
}

/// §4.11, §7.9. A separately provisioned authority keeps the backup across
/// shutdown. Neither the first device nor its workspace exists for the second fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invited_person_fetches_the_backup_before_and_after_the_authority_restarts() {
    let mut org = Org::new();
    let (offline, provision, kt, _) = certified(&mut org).await;
    let running = host(&org).await;
    let home = Member::new(&provision, &kt);
    let (principal, code) = offline.invite(&org, &home);
    let number = enrolled_home(&org, &home, &principal);
    assert_eq!(home.up(&provision)["result"]["principal"], principal);
    let words = "stream forest valley ocean winter tide";
    phrase(&home, words);
    let saved = home.done(&[
        "backup",
        "create",
        "--at-authority",
        "--passphrase-file",
        "words",
        "--output-dir",
        "local",
    ]);
    assert!(!saved["spaces"].as_array().unwrap().is_empty());
    std::fs::remove_dir_all(home.workspace.path().join("local")).unwrap();
    let fetch = |member: &Member| {
        let restored = member.done(&[
            "backup",
            "restore",
            "--at-authority",
            "--passphrase-file",
            "words",
        ]);
        assert_eq!(restored["expires"], saved["expires"]);
        assert_eq!(restored["spaces"], saved["spaces"]);
    };
    fetch(&home);
    let list = ["backup", "list", "--at-authority"];
    let old = home.done(&list);
    assert_eq!(
        old["backups"][0]["opens"],
        serde_json::json!(["recovery-code", "opaque-passphrase"])
    );
    let change = [
        "backup",
        "change",
        "--at-authority",
        "--passphrase-file",
        "words",
        "--new-passphrase-file",
        "next",
    ];
    let remove = [
        "backup",
        "remove",
        "--at-authority",
        "--passphrase-file",
        "words",
    ];
    let lost_reply = |member: &Member, args: &[&str]| {
        let output = member
            .command(args)
            .env("RTK_FAILPOINTS", "backup.after_reply=error")
            .output()
            .unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["reply"]["outcome"], "outcome-unknown", "{reply}");
        assert!(
            reply["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("backup list")
        );
    };
    let next_words = "harvest rose chamber meadow ridge summer";
    let path = |name: &str| home.workspace.path().join(name);
    std::fs::rename(path("words"), path("next")).unwrap();
    phrase(&home, next_words);
    assert_eq!(home.run(&change)["outcome"], "decrypt-failed");
    assert_eq!(home.done(&list), old);
    std::fs::rename(path("words"), path("new")).unwrap();
    std::fs::rename(path("next"), path("words")).unwrap();
    std::fs::rename(path("new"), path("next")).unwrap();
    lost_reply(&home, &change);
    let changed = home.done(&list);
    assert_ne!(
        changed["backups"][0]["version"],
        old["backups"][0]["version"]
    );
    home.stop();
    drop(home);
    running.stop().await;

    let restarted = host(&org).await;
    let new = Member::new(&provision, &kt);
    let request = new.done(&["enroll", "--recover", principal.as_str().unwrap()]);
    let (proof, _) = recovered_with(&code, &request);
    new.done(&["enroll", "--recovery-proof", &proof]);
    assert_eq!(new.up(&provision)["result"]["principal"], principal);
    assert_eq!(new.done(&list), changed);
    // §7.9: the code written down opens this copy without the passphrase.
    new.done(&["backup", "fetch", "--output-dir", "sealed"]);
    let mut open = Command::new(support::binary());
    open.current_dir(new.workspace.path())
        .env_clear()
        .args(["recovery", "open-backup", "--backup", "sealed"])
        .args(["--key-file", "key"]);
    let mut open = second_device::recovery_client::Client::start(open);
    let asked = open.next();
    assert!(
        asked
            .to_string()
            .contains(changed["backups"][0]["recovery_key"].as_str().unwrap()),
        "{asked}"
    );
    open.say(&code);
    open.next();
    open.finished();
    let by_code = new.done(&[
        "backup",
        "restore",
        "--backup",
        "sealed",
        "--key-file",
        "key",
    ]);
    assert_eq!(by_code["spaces"], saved["spaces"]);
    phrase(&new, words);
    let restore = [
        "backup",
        "restore",
        "--at-authority",
        "--passphrase-file",
        "words",
    ];
    assert_eq!(new.run(&restore)["outcome"], "decrypt-failed");
    assert_eq!(new.run(&remove)["outcome"], "decrypt-failed");
    std::fs::remove_file(new.workspace.path().join("words")).unwrap();
    phrase(&new, next_words);
    fetch(&new);
    lost_reply(&new, &remove);
    assert_eq!(new.done(&list)["backups"], serde_json::json!([]));
    assert_ne!(new.run(&restore)["status"], "completed");
    assert_eq!(enrolled_home(&org, &new, &principal), number);
    new.stop();
    restarted.stop().await;
    let again = host(&org).await;
    assert_eq!(new.up(&provision)["result"]["principal"], principal);
    assert_eq!(new.done(&list)["backups"], serde_json::json!([]));
    assert_ne!(new.run(&restore)["status"], "completed");
    new.stop();
    again.stop().await;
}

/// Only the host setup supplies the pins. Every invitation, approval and
/// revocation goes through a shipped command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invited_people_meet_and_a_service_revocation_removes_only_the_named_device() {
    use rtk_api::{
        dto::{Reply, SecurityQuestion},
        ops,
    };
    use serde_json::json;
    use std::time::Duration;
    let mut org = Org::new();
    let (offline, provision, kt, _) = certified(&mut org).await;
    let host = host(&org).await;
    let operator = |action: &str, args: &[&str]| {
        org_commands::operator(&org, &offline.path("operator"), action, args)
    };
    let owner = Member::new(&provision, &kt);
    let guest = Member::new(&provision, &kt);
    let (owner_id, _) = offline.invite(&org, &owner);
    let (guest_id, _) = offline.invite(&org, &guest);
    assert_ne!(
        enrolled_home(&org, &owner, &owner_id),
        enrolled_home(&org, &guest, &guest_id),
    );
    let directory = operator("members", &[]);
    let members = directory["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0]["principal"], owner_id);
    assert_eq!(members[1]["principal"], guest_id);
    let guest_device = members[1]["devices"][0].as_str().unwrap();
    // A new member has no local copy of the other member's card. Verify
    // the server's actual checkpoint against the guest's independent pins.
    let connection =
        rtkd_core::connection::read(&guest.state.path().join("connection.toml")).unwrap();
    let source = connection
        .kt_source(std::sync::Arc::new(SystemClock))
        .unwrap();
    let url = format!("{}{}", source.broker, rtk_sdk::KT_CHECKPOINT_PATH);
    let response = source
        .network
        .send(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                rtk_net::Destination::parse(&url).unwrap(),
                zeroize::Zeroizing::new(Vec::new()),
            ),
            rtk_net::Limits::default(),
            rtk_net::SendProgress::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status,
        http::StatusCode::OK,
        "independent checkpoint"
    );
    let note = rtk_kt::CheckpointNote::from_note(response.body.to_vec()).unwrap();
    let trust = &connection.kt;
    let now = SystemClock.now();
    let freshness = rtk_kt::evaluate_freshness(
        &note,
        None,
        &[],
        &trust.witnesses,
        now,
        rtk_types::defaults::KT_MAX_STALENESS,
        &trust.origin,
        &trust.log_key,
    )
    .unwrap();
    assert_eq!(freshness.require_fresh(now).unwrap().counted(), 2);

    let owner_daemon = Daemon::start_shared(owner.state.path()).await;
    let guest_daemon = Daemon::start_shared(guest.state.path()).await;
    assert_eq!(owner.up(&provision)["result"]["principal"], owner_id);
    assert_eq!(guest.up(&provision)["result"]["principal"], guest_id);
    let until = |member: &Member, args: &[&str], ready: &dyn Fn(&Value) -> bool| {
        let end = std::time::Instant::now() + Duration::from_secs(180);
        let mut outcomes = std::collections::BTreeMap::new();
        loop {
            let reply = member.run(args);
            *outcomes.entry(reply["outcome"].to_string()).or_insert(0u32) += 1;
            if ready(&reply) {
                break reply["result"].clone();
            }
            if std::time::Instant::now() >= end {
                for role in [&owner_daemon, &guest_daemon, &host] {
                    for line in role
                        .errors()
                        .lines()
                        .filter(|line| {
                            line.contains("admission key")
                                || line.contains("policy publication")
                                || line.contains("transparency")
                                || line.contains("witness")
                        })
                        .take(6)
                    {
                        eprintln!("{line}");
                    }
                }
                panic!("{args:?} {outcomes:?}: {reply}");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    };
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = rtk_types::Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    policy.expansion_hold = false;
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    let create = json!({
        "name": "team", "template": "template.team", "confidentiality": policy.confidentiality,
        "discoverability": policy.discoverability, "required_capabilities": [],
        "retention": null, "policy": policy, "profile": "standard", "history_policy": "none",
        "archive_custodians": [], "witnesses": null, "kt_max_staleness": null, "verified_within": null,
    }).to_string();
    let completed = |reply: &Value| reply["status"] == "completed";
    let space = until(&owner, &["space", "create", "--args", &create], &completed)["space"].clone();
    let ask = json!({"space": space, "note": "let me in", "introduction": null}).to_string();
    let request = until(&guest, &["join", "--args", &ask], &completed)["request"].clone();
    let approve = json!({"request": request,"approve":true,"proposal":null}).to_string();
    until(&owner, &["join", "approve", "--args", &approve], &|reply| {
        reply["outcome"] == "durably-queued"
    });
    // Both people decide (§4.3, §12.9). Asking for entry did not accept an
    // invitation from a stranger on the guest's behalf.
    let held = |item: &Value| item["sender"] == owner_id && item["space"] == space;
    let airlock = until(&guest, &["airlock", "list"], &|reply| {
        reply["result"]["held"]
            .as_array()
            .is_some_and(|items| items.iter().any(held))
    });
    let invitation = airlock["held"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| held(item))
        .unwrap();
    assert_eq!(invitation["introduction"], true);
    let proposal = invitation["proposal"].as_str().unwrap();
    let shown = guest.run(&["confirm", proposal]);
    let decision = shown["reason"].as_str().unwrap();
    let (_, code) = decision.rsplit_once("Code: ").expect("guest confirmation");
    let accepted = guest.run(&["confirm", proposal, "--code", code]);
    assert_eq!(accepted["outcome"], "durably-queued");
    let get = json!({"space": space, "request": request}).to_string();
    until(&guest, &["request", "get", "--args", &get], &|reply| {
        let status = &reply["result"]["status"];
        assert!(status["outcome"].is_null(), "{status}");
        status["accepted"] == true
    });
    let read = json!({"space": space}).to_string();
    until(&guest, &["space", "get", "--args", &read], &completed);
    let question = SecurityQuestion::Readers {
        space: serde_json::from_value(space).unwrap(),
    };
    let readers = async || {
        let answer = owner_daemon
            .client()
            .call::<ops::SecurityAnswer>(&question, Duration::from_secs(10))
            .await
            .unwrap();
        let Reply::Completed { result } = answer.reply else {
            panic!("reader roster")
        };
        let rtk_labels::TypedAnswer::Confidentiality(view) = result.answer() else {
            panic!("reader roster")
        };
        (
            view.epoch,
            view.roster
                .iter()
                .map(|r| r.device.to_string())
                .collect::<Vec<_>>(),
        )
    };
    let (before, devices) = readers().await;
    assert!(devices.iter().any(|id| id == guest_device));
    guest_daemon.stop().await;
    {
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(guest.state.path())
            .await
            .unwrap();
        let posture = runtime
            .endpoint()
            .posture(runtime.device())
            .await
            .unwrap()
            .unwrap();
        let issued = posture.statement.issued.unwrap();
        let named = issued.named.expect("the service names the enrolled device");
        let root = provision.anchor.org_root().unwrap();
        let name =
            rtk_identity::NamedDevice::verify(&named, &issued.authority, &root, SystemClock.now())
                .unwrap();
        assert_eq!(name.device, runtime.device());
        assert_eq!(name.key, runtime.endpoint().device_key());

        // This broker's private index of admitted devices is a different log.
        // The signed revocation and burn snapshot must not assert its head as
        // the one this member witnessed from the organization's authority.
        use rtk_broker::endpoint_feeds::{FeedQuery, FeedSnapshot};
        runtime
            .start_remote_broker(&provision.endpoint)
            .await
            .unwrap();
        let client = runtime.sequencer().await.unwrap();
        let checkpoint = async || {
            let rtkd_core::roles::AuthorityResponse::Checkpoint(Some(note)) =
                host.call(AuthorityRequest::Checkpoint).await.unwrap().0
            else {
                panic!("missing authority checkpoint")
            };
            note.verify_log_signature(&trust.log_key).unwrap();
            (note.head().size, note.head().root)
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let before = checkpoint().await;
                let frame = client
                    .domain_request(
                        rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                        "endpoint.feeds".into(),
                        FeedQuery {
                            control_after: None,
                            nonce: [42; 32],
                            device: runtime.device(),
                            spaces: Vec::new(),
                            cursors: Vec::new(),
                        },
                    )
                    .await
                    .unwrap();
                let snapshot: rtk_proto::Signed<FeedSnapshot> =
                    rtk_codec::from_slice(&frame.body).unwrap();
                let snapshot = snapshot.verify(&provision.broker).unwrap();
                assert_eq!(snapshot.nonce, [42; 32]);
                let heads = snapshot
                    .feeds
                    .as_ref()
                    .unwrap()
                    .verify(&provision.broker)
                    .unwrap();
                assert!(heads.revocation_head.is_some() && heads.burn_head.is_some());
                if before == checkpoint().await {
                    let head = heads.kt_head.as_ref().expect("the log is available");
                    assert_eq!((head.tree_size, head.root_hash), before);
                    assert!(heads.kt_at.is_some());
                    break;
                }
            }
        })
        .await
        .expect("a stable authority checkpoint");
        runtime.shutdown().await;
    }
    operator(
        "revoke",
        &[
            "--principal",
            guest_id.as_str().unwrap(),
            "--device",
            guest_device,
        ],
    );
    let roster = operator("members", &[]);
    assert_eq!(roster["members"][1]["principal"], guest_id);
    assert_eq!(roster["members"][1]["devices"], json!([]));
    tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            let (after, devices) = readers().await;
            if !devices.iter().any(|id| id == guest_device) {
                assert_eq!(after, before + 1);
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("the owner removes the revoked device");
    owner_daemon.stop().await;
    host.stop().await;
}

/// §4.6. Local acceptance cannot rewrite an earlier private registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn separate_registration_disagreement_directs_the_owner_to_a_new_invitation() {
    use rtk_identity::{DeviceSetChange, IdentityRecord, RecoveryBinding, RecoveryCode};
    use rtk_proto::Signed;
    use serde_json::json;
    let mut org = Org::new();
    let (offline, provision, kt, _) = certified(&mut org).await;
    let running = host(&org).await;
    let home = Member::new(&provision, &kt);
    let human = home.enroll(&mut org, &running, 2).await;
    support::keep_controllers(home.state.path(), &human);
    let other = RecoveryCode::generate(&mut rtk_crypto::OsRng);
    {
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(home.state.path())
            .await
            .unwrap();
        let endpoint = runtime.endpoint();
        let original = endpoint
            .identity_facts(human.principal)
            .await
            .unwrap()
            .recovery_binding
            .unwrap();
        let registered = original.statement.key;
        running
            .call(AuthorityRequest::BindRecoverySigner(original))
            .await
            .unwrap();
        endpoint
            .recovery_binding_recorded(registered)
            .await
            .unwrap();
        let connection =
            rtkd_core::connection::read(&home.state.path().join("connection.toml")).unwrap();
        let client = rtk_sdk::BrokerClient::start(
            endpoint.clone(),
            connection
                .connector(std::sync::Arc::new(SystemClock))
                .unwrap(),
        );
        client
            .connected(std::time::Duration::from_secs(30))
            .await
            .unwrap();
        let binding = Signed::sign(
            RecoveryBinding {
                principal: human.principal,
                key: other.verifying_key(),
                bound_at: SystemClock.now(),
            },
            &human.device_key,
        )
        .unwrap();
        endpoint
            .submit_identity_record(
                &client,
                IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound {
                    binding: binding.clone(),
                }),
            )
            .await
            .unwrap();
        // A submission receipt alone does not establish which code was first.
        endpoint.sync_identity(&client).await.unwrap();
        assert!(endpoint.foreign_first_code().await.unwrap().is_some());
        assert!(
            running
                .call(AuthorityRequest::BindRecoverySigner(binding))
                .await
                .is_err()
        );
        client.stop().await.unwrap();
    }
    // Follow the alert's instructions on a real second device. The first
    // device alone cannot confirm this decision.
    assert_eq!(home.up(&provision)["status"], "completed");
    let rtkd = support::binary();
    let pocket = tempfile::tempdir().unwrap();
    let phone = second_device::SecondDevice::new(&pocket.path().join("phone"), None);
    let admit = phone.join(&rtkd, &home.done(&["enroll", "--add-device"]));
    let admitted = home.done(&admit.each_ref().map(String::as_str));
    let finished = phone.step(&rtkd, "finish", admitted["handover"].as_str().unwrap());
    assert!(finished["unconfirmed_code"].is_string());
    let status = home.done(&["daemon", "status"]);
    let alert = status["foreign_codes"][0]["alert"].as_str().unwrap();
    let args = json!({"alerts": [alert]}).to_string();
    // The authority publishes the new device's declaration asynchronously.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let asked = loop {
        let reply = home.run(&["device", "accept-alerts", "--args", &args]);
        if reply["outcome"] != "separation-required" || std::time::Instant::now() >= deadline {
            break reply;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let get = json!({"proposal": asked["proposal_id"]}).to_string();
    let shown = home.done(&["proposal", "get", "--args", &get]);
    let (_, confirmation) = phone.confirm(&rtkd, "confirm", &shown.to_string());
    let confirmed = home.run(&["confirm", "--args", &confirmation]);
    assert_eq!(confirmed["outcome"], "durably-queued", "{confirmed}");
    let up = home.up(&provision);
    let note = up["result"]["recovery_note"].as_str().unwrap();
    assert!(
        note.contains("different first code") && note.contains("new invitation"),
        "{note}"
    );
    let status = home.done(&["daemon", "status"]);
    assert!(
        status["accepted_codes"][0]["description"]
            .as_str()
            .unwrap()
            .contains("different first code")
    );
    let enrolled = home.enrollment_note();
    assert!(enrolled.contains("different first code") && !enrolled.contains("check-code"));
    home.stop();
    let replacement = Member::new(&provision, &kt);
    let (id, code) = offline.invite(&org, &replacement);
    assert_ne!(id, human.principal.to_string());
    assert_eq!(replacement.up(&provision)["result"]["principal"], id);
    replacement.stop();
    let returning = Member::new(&provision, &kt);
    let request = returning.done(&["enroll", "--recover", id.as_str().unwrap()]);
    let (proof, _) = recovered_with(&code, &request);
    returning.done(&["enroll", "--recovery-proof", &proof]);
    assert_eq!(returning.up(&provision)["result"]["principal"], id);
    returning.stop();
    running.stop().await;
}

/// A person's first device whose first code the journal has, while its organization's separate
/// authority, reached through `running`, did not confirm the registration to it.
async fn unconfirmed(
    org: &mut Org,
    provision: &RemoteBrokerProvision,
    kt: &Watched,
    running: &Daemon,
) -> Member {
    let home = Member::new(provision, kt);
    let human = home.enroll(org, running, 2).await;
    support::keep_controllers(home.state.path(), &human);
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(home.state.path())
        .await
        .unwrap();
    let endpoint = runtime.endpoint();
    let connection =
        rtkd_core::connection::read(&home.state.path().join("connection.toml")).unwrap();
    let client = rtk_sdk::BrokerClient::start(
        endpoint.clone(),
        connection
            .connector(std::sync::Arc::new(SystemClock))
            .unwrap(),
    );
    client
        .connected(std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert!(endpoint.journal_first_code(&client).await.unwrap());
    assert_eq!(
        endpoint.recovery_code_recorded().await.unwrap().unwrap().0,
        rtk_identity::RecoveryCode::from_bytes(&human.recovery_code)
            .unwrap()
            .verifying_key()
    );
    client.stop().await.unwrap();
    home
}

/// §4.6. The journal receipt alone is insufficient after the device lost
/// the reply from the authority. It can check again after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn separate_registration_is_confirmed_before_recommending_the_code() {
    let mut org = Org::new();
    let (_, provision, kt, _) = certified(&mut org).await;
    let running = host(&org).await;
    let home = unconfirmed(&mut org, &provision, &kt, &running).await;
    home.done(&["daemon", "status"]);
    running.stop().await;
    let note = home.enrollment_note();
    assert!(
        note.contains("authority") && !note.contains("check-code"),
        "{note}"
    );
    let running = host(&org).await;
    let ready = home.up(&provision);
    assert!(
        ready["result"]["recovery_note"]
            .as_str()
            .unwrap()
            .contains("check-code"),
        "{ready}"
    );
    home.stop();
    running.stop().await;
}

/// §4.6. A server put back from a copy answers no enrollment step, and says so as a server without
/// a separate authority does. The person still hears that nobody confirmed the code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_reaches_no_authority_does_not_confirm_the_code() {
    let mut org = Org::new();
    let (_, provision, kt, broker) = certified(&mut org).await;
    let running = host(&org).await;
    let home = unconfirmed(&mut org, &provision, &kt, &running).await;
    running.stop().await;
    rtk_broker::place::declare_copy(&broker).unwrap();
    let running = host(&org).await;
    // `up` itself ends here: the restored server has yet to be told what it lost.
    let up = home.up(&provision);
    assert_eq!(up["outcome"], "outcome-unknown: evidence-gap", "{up}");
    let note = home.enrollment_note();
    home.stop();
    running.stop().await;
    assert!(
        note.contains("cannot confirm") && !note.contains("check-code"),
        "{note}"
    );
}

/// §4.2. Only the operator uses the authority socket. The parent reaches its broker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invited_parent_adds_an_agent_under_the_separate_authoritys_live_limit() {
    let mut org = Org::new();
    let (offline, provision, kt, _) = certified(&mut org).await;
    let path = org.state.path().join("daemon.toml");
    let mut config = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(config, "\n[agent-tickets]\nlive = 1").unwrap();
    drop(config);
    let running = host(&org).await;
    let parent = Member::new(&provision, &kt);
    let (id, _) = offline.invite(&org, &parent);
    assert_eq!(parent.up(&provision)["result"]["principal"], id);
    let agent = parent.done(&["--agent", "first", "up"]);
    let refused = parent.run(&["--agent", "second", "up"]);
    assert_eq!(refused["outcome"], "overloaded", "{refused}");
    assert!(refused["retry_after"].is_number(), "{refused}");
    assert!(
        refused["reason"].as_str().unwrap().contains("`live`"),
        "{refused}"
    );
    let roster = org_commands::operator(&org, &offline.path("operator"), "members", &[]);
    let members = roster["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[1]["principal"], agent["principal"]);
    assert_eq!(members[1]["agent_of"], id);
    parent.stop();
    running.stop().await;
}

/// §4.2, §4.7: whoever operates the organization ends a whole family, also where the agent between
/// was revoked before, reads who is left otherwise, and reads and cancels open invitations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_family_ends_whole_though_the_agent_between_went_first() {
    let mut org = Org::new();
    let (offline, provision, kt, _) = certified(&mut org).await;
    let running = host(&org).await;
    let parent = Member::new(&provision, &kt);
    let (id, _) = offline.invite(&org, &parent);
    assert_eq!(parent.up(&provision)["result"]["principal"], id);
    let id = id.as_str().unwrap().to_owned();
    let asked = parent.done(&["enroll", "--issue-ticket", "--may-add-agents"]);
    let between = Member::new(&provision, &kt);
    between.done(&["enroll", "--ticket", asked["handoff"].as_str().unwrap()]);
    let up = between.up(&provision);
    let middle = up["result"]["principal"].as_str().unwrap().to_owned();
    let last = between.done(&["--agent", "last", "up"])["principal"].clone();

    // Two invitations for agents of the person stay open. They see both, and so does the operator.
    for _ in 0..2 {
        parent.done(&["enroll", "--issue-ticket"]);
    }
    let seen = parent.done(&["enroll", "--tickets"]);
    let own = seen["open_tickets"].as_array().unwrap();
    assert_eq!(own.len(), 2, "{seen}");
    assert!(own.iter().all(|ticket| ticket["parent"] == id.as_str()));
    let key = offline.path("operator");
    let tickets = |args: &[&str]| {
        let answer = org_commands::operator(&org, &key, "tickets", args);
        answer["open_tickets"].as_array().unwrap().clone()
    };
    assert_eq!(tickets(&[]).len(), 2);
    let first = own[0]["id"].as_str().unwrap();
    parent.done(&["enroll", "--cancel-ticket", first]);
    let left = tickets(&[]);
    assert_eq!(left.len(), 1);
    assert_ne!(left[0]["id"], first);

    let revoke = |args: &[&str]| {
        let common = [
            "revoke",
            "--state-dir",
            org.state.path().to_str().unwrap(),
            "--key-dir",
            key.to_str().unwrap(),
        ];
        step(&[common.as_slice(), args].concat(), "").unwrap()
    };
    let printed = revoke(&["--principal", &middle]);
    let named = printed.iter().find(|line| !line["agents_left"].is_null());
    assert_eq!(named.unwrap()["agents_left"], serde_json::json!([last]));

    let printed = revoke(&["--with-agents", "--principal", &id]);
    let revoked = printed.iter().filter(|line| line["revoked"].is_object());
    assert_eq!(revoked.count(), 2, "{printed:?}");
    assert!(
        printed
            .iter()
            .any(|line| line["withdrawn"] == left[0]["id"])
    );
    assert!(printed.iter().all(|line| line["agents_left"].is_null()));
    assert!(tickets(&[]).is_empty());
    let roster = org_commands::operator(&org, &key, "members", &[]);
    assert_eq!(roster["members"], serde_json::json!([]), "{roster}");
    parent.stop();
    between.stop();
    running.stop().await;
}
