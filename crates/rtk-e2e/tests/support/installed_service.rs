//! An installed service as its operator uses it, and whoever ships its build: what the proofs of the
//! system install have in common, whatever system runs the services (PRD §17.5, §7.11).
use crate::release_records::Desk;
use rtk_env::Clock;
use rtk_sdk::installation::BuildConformance;
use rtkd_core::service::CONSTRUCTION;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(180);

pub fn run(command: &mut Command) -> (ExitStatus, String, String) {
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
pub fn must(command: &mut Command) -> String {
    let (status, stdout, stderr) = run(command);
    assert!(status.success(), "{command:?}: {status} {stdout} {stderr}");
    stdout
}
/// As [`run`], with `input` as one line.
pub fn fed(command: &mut Command, input: &str) -> (ExitStatus, String, String) {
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
pub fn large_runtime<T: Send>(future: impl Future<Output = T> + Send) -> T {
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
pub fn result(reply: Value) -> Value {
    assert_eq!(reply["reply"]["status"], "completed", "{reply}");
    reply["reply"]["result"].clone()
}
pub fn refused(reply: &Value, outcome: &str) {
    assert_eq!(reply["reply"]["outcome"], outcome, "{reply}");
}
pub fn eventually<T>(what: &str, mut probe: impl FnMut() -> Result<T, String>) -> T {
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
pub fn files(directory: &Path, found: &mut Vec<PathBuf>) {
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

/// Whoever ships a build.
pub struct Release {
    desk: Desk,
    directory: PathBuf,
}
impl Release {
    pub fn new(directory: PathBuf) -> Self {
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
    pub fn options(&self, version: u64, executable: &Path, conformance: bool) -> Vec<String> {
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
    pub fn conformance(&self, executable: &[u8]) -> String {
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

/// A secret in the installed custodian's hands, and what only this test still knows of it.
pub struct Secret {
    pub space: Value,
    pub handle: Value,
    pub value: String,
}
impl Secret {
    /// The key itself: the text is a prefix that ends in `_`, and the key in Base64.
    pub fn key(&self) -> Vec<u8> {
        let (_, encoded) = self.value.split_once('_').unwrap();
        data_encoding::BASE64.decode(encoded.as_bytes()).unwrap()
    }
}

/// The operator of an installed service.
pub trait Operator {
    /// `rtk --json --service endpoint` with `arguments`, under the operator's account.
    fn endpoint(&self, arguments: &[&str]) -> Value;
    /// `rtkd device admit --service endpoint --code CODE` with `answer` on its input, as an
    /// administrator or under the operator's account: what it printed, or what it said.
    fn admit(&self, administrator: bool, code: &str, answer: &str) -> Result<String, String>;
    /// The program or directory `name` of this proof.
    fn program(&self, name: &str) -> PathBuf;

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
    /// Link a device of the person's to the service, as on another machine. There is no other
    /// machine here, and none of these systems can show a program another one, so the first step, in
    /// which the device says where it is, is this program's; every other is the shipped `rtkd`'s.
    fn link_device(&self) {
        let state = self.program("phone");
        rtk_ipc::ensure_secure_socket_dir(&state).unwrap();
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
        assert!(
            self.admit(false, &code, &answer).is_err(),
            "an agent admitted a device"
        );
        let admitted = self.admit(true, &code, &answer).unwrap();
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
