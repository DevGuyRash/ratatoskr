//! PRD §7.11 and A3. Each role has its own process and directory. Independence is declared.
use super::{Canary, completed, ops, ran, secret, use_once};
use serde_json::{Value, json};
use std::{
    io::Write,
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn facts(name: &str) -> Value {
    json!({"controlling_entity":name,"administrators":[name],"hosting_account":name,"state_backend":name,"infrastructure":[name]})
}
fn run(bin: &Path, state: &Path, action: &str, input: &Value, cut: &str) -> Result<Value, String> {
    let mut child = Command::new(bin)
        .arg(action)
        .arg("--state-dir")
        .arg(state)
        .env("RTK_FAILPOINTS", cut)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_null() {
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(input).unwrap());
    }
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&output.stdout).unwrap())
}
struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}
struct Party {
    state: PathBuf,
    listen: SocketAddr,
    process: Option<Service>,
}
impl Party {
    fn new(dir: &Path, name: &str) -> Self {
        Self {
            state: dir.join(name),
            listen: TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
            process: None,
        }
    }
    fn start(&mut self, bin: &Path, role: &str) {
        let child = Command::new(bin)
            .args([role, "--state-dir"])
            .arg(&self.state)
            .spawn()
            .unwrap();
        self.process = Some(Service(child));
        let start = Instant::now();
        while TcpStream::connect(self.listen).is_err() {
            assert!(start.elapsed() < Duration::from_secs(60));
            assert!(
                self.process
                    .as_mut()
                    .unwrap()
                    .0
                    .try_wait()
                    .unwrap()
                    .is_none()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}
struct Deployment {
    bin: PathBuf,
    room: tempfile::TempDir,
    ca: rtk_testkit::TestCa,
}
impl Deployment {
    async fn new() -> Self {
        Self {
            bin: super::support::binary("rtkd", "rtkd").await,
            room: tempfile::tempdir().unwrap(),
            ca: rtk_testkit::TestCa::new(),
        }
    }
    fn plan(&self, prefix: &str, generation: u32) -> (Vec<Party>, Value) {
        let mut parties = Vec::new();
        let mut members = Vec::new();
        let mut urls = Vec::new();
        let mut internal = Vec::new();
        for i in 0..3 {
            let name = format!("{prefix}-{i}");
            let party = Party::new(self.room.path(), &name);
            let declaration = run(
                &self.bin,
                &party.state,
                "verifier-key",
                &json!({"independence":facts(&name),"availability_commitment":"on call"}),
                "",
            )
            .unwrap();
            members.push(declaration);
            let origin = format!("https://{}", party.listen);
            urls.push(format!("{origin}/v"));
            internal.push(json!([origin, ["127.0.0.1"]]));
            parties.push(party);
        }
        let plan = json!({"generation":generation,"urls":urls,"network":{"ca":[self.ca.cert_der().as_ref()],"internal_destinations":internal},
            "configuration":{"members":members,"quorum":2,"host":facts("host"),"custodian":facts("custodian"),"trusted_clock":false,"bootstrap":false,"witnesses":[],"release_witness_quorum":0,"release_log":null}});
        (parties, plan)
    }
    fn install(&self, parties: &mut [Party], plan: &Value, previous: &Value, key: &Value) {
        for party in parties {
            let tls = self.ca.issue_localhost();
            let certificate = party.state.join("server.pem");
            let private = party.state.join("key.pem");
            std::fs::write(&certificate, tls.cert_pem()).unwrap();
            std::fs::write(&private, tls.key_pem()).unwrap();
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
            let spec = json!({"plan":plan,"previous":previous,"custodian":key,"listener":{"listen":party.listen,"certificate":certificate,"key":private}});
            run(&self.bin, &party.state, "verifier-install", &spec, "").unwrap();
            party.start(&self.bin, "verifier");
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_quorum_controls_a_real_use() {
    let deployment = Deployment::new().await;
    let bin = &deployment.bin;
    let state = tempfile::tempdir().unwrap();
    let (mut parties, plan) = deployment.plan("first", 0);
    let mut duplicate = plan.clone();
    duplicate["configuration"]["members"][2] = plan["configuration"]["members"][0].clone();
    assert!(run(bin, state.path(), "verifier-init", &duplicate, "").is_err());
    let init = run(bin, state.path(), "verifier-init", &plan, "").unwrap();
    assert_eq!(init["independence"], "declared");
    deployment.install(&mut parties, &plan, &Value::Null, &init["custodian"]);
    parties[0].process.take();
    let check = run(bin, state.path(), "verifier-check", &Value::Null, "").unwrap();
    assert_eq!(check["config"], init["config"]);
    assert_eq!(check["checked_signatures"], 2);
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_verifiers(state, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    parties[1].process.take();
    assert!(!ran(&use_once(&fixture, handle).await));
    assert_eq!(fixture.api.authorized(), 0);
    parties[1].start(bin, "verifier");
    assert!(ran(&use_once(&fixture, handle).await));
    assert_eq!(fixture.api.authorized(), 1);
    fixture.stop().await;
}
