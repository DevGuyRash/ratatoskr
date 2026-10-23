#![allow(dead_code)]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_types::{E3Stance, OpClass};
use rtk_wasm::*;
use std::collections::BTreeSet;
pub fn manifest(caps: impl IntoIterator<Item = Capability>) -> Manifest {
    Manifest {
        namespace: "test.example".into(),
        side: Side::Endpoint,
        capabilities: caps.into_iter().collect(),
        kinds: BTreeSet::new(),
        operations: vec![OperationDescriptor {
            name: "test.example.run".parse().unwrap(),
            export: "run".into(),
            arguments_schema: "{}".into(),
            required_rights: BTreeSet::new(),
            op_class: OpClass::Inform,
            effect_class: None,
            e3_stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            external_retention: None,
            approval_required: false,
            human_ceremony: false,
        }],
        state: None,
        reentrant: false,
        output_destinations: BTreeSet::new(),
        log_destinations: BTreeSet::new(),
    }
}
pub fn signer() -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([42; 32]), KeyClass::ReleaseSigner)
}
use rtk_types::{PrincipalId, RegistrationId, RequestId, SpaceId, Timestamp};
pub fn scope() -> InvocationScope {
    InvocationScope {
        space: SpaceId::from_bytes([1; 16]),
        principal: PrincipalId::from_bytes([2; 16]),
        request: RequestId::from_bytes([3; 16]),
        operation: "test.example.run".parse().unwrap(),
    }
}
pub fn compiled(host: &dyn ExtensionHost, m: Manifest, wat: &str) -> CompiledExtension {
    let key = signer();
    let text = if wat.contains("export \"health_check\"") {
        wat.to_owned()
    } else {
        format!(
            "{} (func (export \"health_check\") (result i32) i32.const 0))",
            wat.trim().strip_suffix(')').unwrap()
        )
    };
    let wasm = wat::parse_str(text).unwrap();
    let pin = rtk_crypto::sha256(&wasm);
    let placement = ISOLATED
        .get()
        .copied()
        .map(Placement::Isolated)
        .unwrap_or_else(|| match m.side {
            Side::Broker => Placement::Broker,
            Side::Endpoint => Placement::Endpoint,
        });
    let p = ExtensionPackage::sign(m, wasm, &key).unwrap();
    host.compile(&p, &key.verifying_key(), pin, placement)
        .unwrap()
}
pub fn install(
    host: &dyn ExtensionHost,
    m: Manifest,
    wat: &str,
    budgets: Budgets,
) -> ExtensionInstance {
    ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(host, m, wat),
        Placement::Endpoint,
        budgets,
        HostServices::default(),
    )
    .unwrap()
}
pub fn authorize(instance: &ExtensionInstance, caps: impl IntoIterator<Item = Capability>) {
    let (a, grants) = grant_set(instance.generation().unwrap(), caps);
    for g in grants {
        instance.grant(&a, g).unwrap();
    }
}
pub fn grant_set(
    generation: rtk_types::Generation,
    caps: impl IntoIterator<Item = Capability>,
) -> (GrantAuthority, Vec<Grant>) {
    let s = scope();
    let caps: BTreeSet<_> = caps.into_iter().collect();
    let a = GrantAuthority {
        space: s.space,
        principal: s.principal,
        operations: [s.operation.clone()].into(),
        capabilities: caps.clone(),
        expires_at: Timestamp::from_millis(u64::MAX),
    };
    let grants = caps
        .into_iter()
        .map(|capability| Grant {
            instance: RegistrationId::from_bytes([4; 16]),
            generation,
            space: s.space,
            principal: s.principal,
            operation: s.operation.clone(),
            capability,
            invocation: None,
            expires_at: a.expires_at,
        })
        .collect();
    (a, grants)
}
pub fn runtimes() -> Vec<Box<dyn ExtensionHost>> {
    #[allow(unused_mut)]
    let mut hosts: Vec<Box<dyn ExtensionHost>> = vec![Box::new(WasmiHost::new())];
    #[cfg(feature = "wasmtime")]
    hosts.push(Box::new(WasmtimeHost::new().unwrap()));
    hosts
}
pub fn module(imports: &[&str], body: &str) -> String {
    let imports = imports
        .iter()
        .map(|s| format!("(import \"rtk\" \"{s}\" (func ${s} (param i64 i64 i64) (result i64)))"))
        .collect::<String>();
    format!(
        "(module {imports} (memory (export \"memory\") 1) (data (i32.const 0) \"hello\\00\\1b\") (func (export \"run\") (result i32) {body}) (func (export \"health_check\") (result i32) i32.const 0))"
    )
}

pub static ISOLATED: std::sync::OnceLock<IsolatedProcess> = std::sync::OnceLock::new();

/// Re-run the named test in a confined child, once per adopted runtime, and return `false` in
/// the parent after they pass; in the child, return `true` once it holds its proof. The child
/// can open no file and make no connection.
#[cfg(target_os = "linux")]
pub async fn isolate_test(name: &str) -> bool {
    isolate(name, false).await
}
/// As [`isolate_test`], for a test of the host's own network I/O: the child may still open
/// sockets.
#[cfg(target_os = "linux")]
pub async fn isolate_test_with_network(name: &str) -> bool {
    isolate(name, true).await
}
#[cfg(target_os = "linux")]
async fn isolate(name: &str, network: bool) -> bool {
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens
        .mint(&mut rtk_crypto::SeededRng::from_seed([93; 32]))
        .unwrap();
    if let Some(path) = std::env::var_os("RTK_ISOLATED_TEST_SOCKET") {
        let stream = rtk_ipc::connect_unix(path, &token).await.unwrap();
        let proof = if std::env::var_os("RTK_ISOLATED_TEST_NETWORK").is_some() {
            IsolatedProcess::from_authenticated_supervisor_with_network(&stream)
        } else {
            IsolatedProcess::from_authenticated_supervisor(&stream)
        };
        ISOLATED.set(proof.unwrap()).unwrap();
        // Keep this authenticated supervisor link alive for the child's test lifetime.
        static SUPERVISOR: std::sync::OnceLock<rtk_ipc::AuthenticatedUnixStream> =
            std::sync::OnceLock::new();
        assert!(SUPERVISOR.set(stream).is_ok());
        return true;
    }
    for runtime in test_runtime_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("supervisor.sock");
        let listener = rtk_ipc::UnixIpcListener::bind(
            &path,
            rtk_ipc::PeerAuthorization::new(nix::unistd::geteuid().as_raw(), tokens.clone()),
        )
        .await
        .unwrap();
        let child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("RTK_ISOLATED_TEST_SOCKET", &path)
            .env("RTK_TEST_RUNTIME", runtime)
            .envs(network.then_some(("RTK_ISOLATED_TEST_NETWORK", "1")))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let supervisor = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .unwrap()
        })
        .await
        .unwrap();
        let output =
            tokio::time::timeout(std::time::Duration::from_secs(30), child.wait_with_output())
                .await
                .unwrap()
                .unwrap();
        drop(supervisor);
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .contains("test result: ok. 1 passed; 0 failed;"),
            "isolated child did not report exactly one passing test:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    false
}
pub fn isolated_placement() -> Placement {
    Placement::Isolated(*ISOLATED.get().expect("test runs in confined child"))
}

pub fn test_runtime_names() -> &'static [&'static str] {
    if cfg!(feature = "wasmtime") {
        &["wasmi", "wasmtime"]
    } else {
        &["wasmi"]
    }
}
pub fn network_host() -> Box<dyn ExtensionHost> {
    select_runtime(&std::env::var("RTK_TEST_RUNTIME").unwrap()).unwrap()
}

/// A message header as a broker sees it, for the given space and request.
pub fn public_header(space: SpaceId, request: RequestId) -> rtk_proto::PublicHeader {
    use rtk_proto::*;
    use rtk_types::*;
    PublicHeader {
        space,
        thread: ThreadId::from_bytes([5; 16]),
        sender_device: DeviceId::from_bytes([6; 16]),
        kind: Kind::Text,
        op_class: OpClass::Inform,
        request_id: request,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space, &request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(1),
        size_bucket: SizeBucket(1024),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: Default::default(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([0; 16]),
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: ChainLink::GENESIS,
    }
}
