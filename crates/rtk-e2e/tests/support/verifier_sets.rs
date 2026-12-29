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
        .args(action.split_ascii_whitespace())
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
            let installed = run(&self.bin, &party.state, "verifier-install", &spec, "").unwrap();
            let definition = std::fs::read_to_string(installed["unit"].as_str().unwrap()).unwrap();
            assert!(definition.contains(" verifier --state-dir "));
            assert!(definition.contains(party.state.to_str().unwrap()));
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
    parties[2].process.take();
    parties[2].start(bin, "verifier");
    parties[1].process.take();
    assert!(!ran(&use_once(&fixture, handle).await));
    assert_eq!(fixture.api.authorized(), 0);
    parties[0].start(bin, "verifier");
    assert!(ran(&use_once(&fixture, handle).await));
    assert_eq!(fixture.api.authorized(), 1);
    fixture.stop().await;
}

/// PRD §7.11, A3. The installed set authorizes a commit that never reaches the custodian's store,
/// as in a crash, a full disk or a refused database write. The custodian still stands on the head
/// before it, and has to be able to go on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authorized_commit_that_was_never_written_does_not_lock_the_custodian() {
    let deployment = Deployment::new().await;
    let bin = &deployment.bin;
    let state = tempfile::tempdir().unwrap();
    let (mut parties, plan) = deployment.plan("first", 0);
    let init = run(bin, state.path(), "verifier-init", &plan, "").unwrap();
    deployment.install(&mut parties, &plan, &Value::Null, &init["custodian"]);
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_verifiers(state, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    assert!(ran(&use_once(&fixture, handle).await));
    fixture
        .restart(Some("custodian.commit.after_v_authorization=error"))
        .await;
    assert!(!ran(&use_once(&fixture, handle).await));
    assert_eq!(fixture.api.authorized(), 1);
    // Every verifier is up and nothing is wrong with the store any more.
    fixture.restart(None).await;
    let used = use_once(&fixture, handle).await;
    assert!(ran(&used), "{used}");
    assert!(
        !ran(&use_once(&fixture, handle).await),
        "a third use exceeded the two-count policy"
    );
    assert_eq!(fixture.api.authorized(), 2);
    fixture.stop().await;
}

fn witnesses(deployment: &Deployment, state: &Path, plan: &mut Value) -> Vec<Party> {
    use rtkd_core::roles::{WitnessLogRegistration, configure_witness};
    let origin = "custody.example/transition";
    let log = run(
        &deployment.bin,
        state,
        "verifier-log-key",
        &json!({"origin":origin}),
        "",
    )
    .unwrap();
    plan["configuration"]["release_log"] = log.clone();
    plan["configuration"]["release_witness_quorum"] = 2.into();
    let mut parties = Vec::new();
    for name in ["observer-a", "observer-b"] {
        let mut party = Party::new(deployment.room.path(), name);
        let cert = deployment.ca.issue_localhost();
        let url = format!("https://{}", party.listen);
        plan["network"]["internal_destinations"]
            .as_array_mut()
            .unwrap()
            .push(json!([url, ["127.0.0.1"]]));
        let record=configure_witness(&party.state,serde_json::from_value(json!({
            "name":name,"operator":name,"infrastructure":name,"endpoint":format!("{url}/witness"),"independence":facts(name)
        })).unwrap(),vec![WitnessLogRegistration{origin:origin.into(),key:serde_json::from_value(log.clone()).unwrap()}],party.listen,cert.chain().into_iter().map(|der|der.to_vec()).collect()).unwrap();
        let key = party.state.join("witness/tls-key.der");
        std::fs::write(&key, cert.key_der().secret_der()).unwrap();
        std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
        plan["configuration"]["witnesses"]
            .as_array_mut()
            .unwrap()
            .push(json!(record));
        party.start(&deployment.bin, "witness");
        parties.push(party);
    }
    parties
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witnessed_change_recovers_without_a_second_live_set() {
    let d = Deployment::new().await;
    let bin = &d.bin;
    let state = tempfile::tempdir().unwrap();
    let (mut old, mut first) = d.plan("old", 0);
    let mut witnesses = witnesses(&d, state.path(), &mut first);
    let mut shared = first.clone();
    shared["configuration"]["host"] = facts("observer-a");
    assert!(run(bin, state.path(), "verifier-init", &shared, "").is_err());
    let initial = run(bin, state.path(), "verifier-init", &first, "").unwrap();
    d.install(&mut old, &first, &Value::Null, &initial["custodian"]);
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_verifiers(state, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    drop(fixture.daemon.process.take());
    let dir = fixture.daemon.state.path();
    let (mut new, next) = d.plan("new", 1);
    d.install(&mut new, &next, &first, &initial["custodian"]);
    let change = |plan: &Value, cut: &str| run(bin, dir, "verifier-change", plan, cut);
    old[2].process.take();
    let interrupt = |phase: &str| {
        let error = change(&next, &format!("verifier.{phase}=crash")).unwrap_err();
        assert!(
            error.contains(&format!("rtk failpoint verifier.{phase}: crash")),
            "{phase}: {error}"
        );
    };
    interrupt("reserved");
    interrupt("before_archive");
    interrupt("archived");
    old[0].process.take();
    old[0].start(bin, "verifier");
    witnesses[1].process.take();
    assert!(change(&next, "").is_err(), "a witness is missing");
    old[2].start(bin, "verifier");
    assert!(
        run(bin, dir, "verifier-check", &Value::Null, "").is_err(),
        "a straggling old V cannot commit"
    );
    let mut different = next.clone();
    different["configuration"]["quorum"] = 3.into();
    assert!(change(&different, "").is_err());
    witnesses[1].start(bin, "witness");
    new[2].process.take();
    interrupt("witnessed");
    old[0].process.take();
    old[1].process.take();
    interrupt("accepted");
    interrupt("activated");
    interrupt("adopted");
    interrupt("published");
    let changed = change(&next, "").unwrap();
    assert_ne!(initial["config"], changed["config"]);
    assert_eq!(changed["generation"], 1);
    assert_eq!(changed["counter"], 0);
    assert_eq!(changed["checked_witnesses"], 2);
    assert_eq!(changed["checked_signatures"], 2);
    assert!(run(bin, dir, "verifier-init", &first, "").is_err());
    new[0].process.take();
    assert!(
        run(bin, dir, "verifier-check", &Value::Null, "").is_err(),
        "one new and one old cannot form a quorum"
    );
    let mut stale_endpoint = next.clone();
    stale_endpoint["urls"][0] = first["urls"][2].clone();
    stale_endpoint["network"]["internal_destinations"][0] =
        first["network"]["internal_destinations"][2].clone();
    assert!(
        change(&stale_endpoint, "").is_err(),
        "a reachable old service cannot replace a missing member"
    );
    new[2].start(bin, "verifier");
    assert_eq!(change(&next, "").unwrap()["config"], changed["config"]);
    fixture.restart(None).await;
    let result = use_once(&fixture, handle).await;
    assert!(ran(&result), "{result}");
    assert_eq!(fixture.api.authorized(), 1);
    fixture.stop().await;
}

/// The host comes back between the freeze and the repeated command, and its daemon runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verifier_sets_change_survives_a_daemon_started_in_between() {
    let d = Deployment::new().await;
    let bin = &d.bin;
    let state = tempfile::tempdir().unwrap();
    let (mut old, mut first) = d.plan("old", 0);
    let _witnesses = witnesses(&d, state.path(), &mut first);
    let initial = run(bin, state.path(), "verifier-init", &first, "").unwrap();
    d.install(&mut old, &first, &Value::Null, &initial["custodian"]);
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_verifiers(state, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    drop(fixture.daemon.process.take());
    let (mut new, next) = d.plan("new", 1);
    d.install(&mut new, &next, &first, &initial["custodian"]);
    for phase in [
        "reserved",
        "before_archive",
        "archived",
        "witnessed",
        "accepted",
        "activated",
        "adopted",
        "published",
    ] {
        let interrupted = run(
            bin,
            fixture.daemon.state.path(),
            "verifier-change",
            &next,
            &format!("verifier.{phase}=crash"),
        )
        .unwrap_err();
        assert!(
            interrupted.contains(&format!("rtk failpoint verifier.{phase}: crash")),
            "{phase}: {interrupted}"
        );
        eprintln!("checking daemon after verifier.{phase}");
        if phase == "adopted" {
            // The head is new but the pins are still old. Custody must
            // refuse to open, while the endpoint remains available.
            fixture.daemon.relaunch(None, false).await;
            let up = completed(
                fixture
                    .daemon
                    .call::<ops::Up>(&rtk_api::dto::UpRequest {
                        broker: Some(fixture.remote.clone()),
                        display_name: None,
                    })
                    .await,
            );
            assert_eq!(up.principal, fixture.up.principal);
        } else {
            fixture.restart(None).await;
        }
        let result = use_once(&fixture, handle).await;
        assert_eq!(ran(&result), phase == "published", "{phase}: {result}");
        drop(fixture.daemon.process.take());
    }
    let repeated = run(
        bin,
        fixture.daemon.state.path(),
        "verifier-change",
        &next,
        "",
    );
    assert!(
        repeated.is_ok(),
        "the repeated change after a refused use: {repeated:?}"
    );
    fixture.restart(None).await;
    let used = use_once(&fixture, handle).await;
    assert!(ran(&used), "{used}");
    assert_eq!(fixture.api.authorized(), 2);
    fixture.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_child_reopens_the_pinned_custodian_and_refuses_missing_pins() {
    let d = Deployment::new().await;
    let state = tempfile::tempdir().unwrap();
    let (mut parties, plan) = d.plan("gateway", 0);
    let init = run(&d.bin, state.path(), "verifier-init --gateway", &plan, "").unwrap();
    d.install(&mut parties, &plan, &Value::Null, &init["custodian"]);
    let check = run(
        &d.bin,
        state.path(),
        "verifier-check --gateway",
        &Value::Null,
        "",
    )
    .unwrap();
    assert_eq!(check["checked_signatures"], 3);
    let binary = super::support::binary("rtk-gateway", "rtk-gateway").await;
    let spawn = || {
        rtk_gateway::CustodianProcess::spawn(
            &binary,
            state.path(),
            rtk_types::PrincipalId::from_bytes([17; 16]),
        )
    };
    let child = spawn().await.unwrap();
    let statement = child.client().conformance().await.unwrap();
    statement
        .verify(&serde_json::from_value(init["custodian"].clone()).unwrap())
        .unwrap();
    child.shutdown().await;
    std::fs::remove_file(
        state
            .path()
            .join(rtk_custodian::verifier::Installation::FILE),
    )
    .unwrap();
    assert!(spawn().await.is_err());
}

/// §7.11. The installed verifiers authorize a write and PostgreSQL refuses
/// its publication. A different member can relay the original signature but
/// does not have the first member's private statement key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_finishes_an_authorized_write_on_postgres() {
    recover_provision(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_verifier_outage_leaves_one_uncertain_provision() {
    recover_provision(true).await;
}

async fn recover_provision(outage: bool) {
    use deadpool_postgres::{Manager, Pool, Runtime};
    use rtk_crypto::{ComputePool, MemoryKeyStore, OsRng};
    use rtk_custodian::{Custodian, CustodianConfig, StoreConfig, verifier::Installation};
    use rtk_env::{Clock, SystemClock};
    use std::{num::NonZeroUsize, sync::Arc};

    let cluster = match rtk_testkit::PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let db = cluster.create_database().await;
    let pool = Pool::builder(Manager::new(cluster.config(&db), tokio_postgres::NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap();
    let deployment = Deployment::new().await;
    let state = tempfile::tempdir().unwrap();
    let (mut parties, plan) = deployment.plan("shared", 0);
    run(&deployment.bin, state.path(), "verifier-init", &plan, "").unwrap();
    let pins = Installation::read(&state.path().join("custodian"))
        .unwrap()
        .unwrap();
    let shared = Arc::new(MemoryKeyStore::new());
    let compute =
        Arc::new(ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap()).unwrap());
    let config = |key_store| CustodianConfig {
        deployment_keys: Some(shared.clone()),
        key_store,
        verifier: Some(pins.client(compute.clone(), Arc::new(SystemClock)).unwrap()),
        store: StoreConfig::Postgres(pool.clone()),
        clock: Arc::new(SystemClock),
        network: None,
        compute: compute.clone(),
        conformance: rtk_custodian::ConformanceInput {
            issued_at: SystemClock.now(),
            facts: rtk_secrets::custody::Conformance {
                claimed: rtk_types::CustodianClass::Sc3,
                signed_build_statement: false,
                kt_digest_bound: false,
                every_construction_listed: false,
                reproducible_harness_pass: false,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec!["shared store".into()],
        },
        cells: rtk_custodian::CellBackend::Unavailable,
        rng: Box::new(OsRng),
        gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    };
    let owner = Arc::new(MemoryKeyStore::new());
    let first = Custodian::open(config(owner.clone())).await.unwrap();
    let key = first.identity().statement_key;
    deployment.install(&mut parties, &plan, &Value::Null, &json!(key));
    let db = pool.get().await.unwrap();
    if outage {
        for party in &mut parties[..2] {
            party.process.take();
        }
    } else {
        db.batch_execute(
            "
        CREATE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'publication interrupted'; END $$;
        CREATE TRIGGER interrupt BEFORE UPDATE ON custodian_verifier
        FOR EACH ROW EXECUTE FUNCTION reject_write();
    ",
        )
        .await
        .unwrap();
    }
    let person = rtk_types::PrincipalId::from_bytes([1; 16]);
    let device = rtk_types::DeviceId::from_bytes([1; 16]);
    let error = first
        .provision_device(person, device, key, &[])
        .await
        .unwrap_err();
    if !outage {
        assert_eq!(error.reason, "write verifier state");
    }
    assert!(matches!(
        error.outcome,
        rtk_types::Outcome::OutcomeUnknown { .. }
    ));
    drop(first);
    let sequence = async || {
        db.query_one("SELECT sequence FROM custodian_head WHERE id=1", &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    assert_eq!(sequence().await, 0);
    if outage {
        for party in &mut parties[..2] {
            party.start(&deployment.bin, "verifier");
        }
    } else {
        db.batch_execute("DROP TRIGGER interrupt ON custodian_verifier")
            .await
            .unwrap();
    }
    let peer = Custodian::open(config(Arc::new(MemoryKeyStore::new())))
        .await
        .unwrap();
    assert_ne!(key, peer.identity().statement_key);
    assert_eq!(sequence().await, 1);
    let first = Custodian::open(config(owner)).await.unwrap();
    let other = rtk_types::DeviceId::from_bytes([2; 16]);
    assert_eq!(
        first
            .provision_device(person, other, key, &[])
            .await
            .unwrap_err()
            .outcome,
        rtk_types::Outcome::PolicyDenied
    );
    first
        .provision_device(person, device, key, &[])
        .await
        .unwrap();
    assert_eq!(sequence().await, 1);
}
