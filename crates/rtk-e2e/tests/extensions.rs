//! WASM extensions through the shipped daemon and broker (PRD §16, §24 T9).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
#[path = "support/succession.rs"]
mod succession;
mod support;
use rtk_api::{dto::*, ops};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_types::{
    DurationMs, E3Stance, EffectClass, Generation, OpClass, Outcome, PrincipalId, RequestId,
    SpaceId, ThreadId, Timestamp, WakeLevel,
};
use rtk_wasm::{
    BrokerPolicy, Budgets, Capability, ExtensionPackage, Manifest, OperationDescriptor, Runtime,
    Side,
};
use std::collections::BTreeSet;
use support::{Daemon, completed};

fn signer() -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([67; 32]), KeyClass::ReleaseSigner)
}
fn operation(name: &str, rights: &[&str]) -> OperationDescriptor {
    OperationDescriptor {
        name: name.parse().unwrap(),
        export: "run".into(),
        arguments_schema: "{}".into(),
        required_rights: rights.iter().map(|right| (*right).to_owned()).collect(),
        op_class: OpClass::Act,
        effect_class: Some(EffectClass::E1),
        e3_stance: E3Stance::AtMostOnce,
        duplicate_tolerant: false,
        external_retention: None,
        outcome_lookup: None,
        approval_required: false,
        human_ceremony: false,
        completion: BTreeSet::new(),
    }
}
fn manifest(
    side: Side,
    capabilities: impl IntoIterator<Item = Capability>,
    operations: Vec<OperationDescriptor>,
) -> Manifest {
    Manifest {
        namespace: "test.ext".into(),
        side,
        capabilities: capabilities.into_iter().collect(),
        kinds: BTreeSet::new(),
        operations,
        state: None,
        reentrant: false,
        output_destinations: BTreeSet::new(),
        log_destinations: BTreeSet::new(),
    }
}
fn package(manifest: Manifest, wat: &str) -> ExtensionPackage {
    ExtensionPackage::sign(manifest, wat::parse_str(wat).unwrap(), &signer()).unwrap()
}
fn thread_of(threads: Page<ThreadView>) -> ThreadId {
    threads.items[0].thread
}
async fn up(daemon: &Daemon) -> UpResult {
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
}
async fn main_thread(daemon: &Daemon, space: SpaceId) -> ThreadId {
    thread_of(completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                ..Default::default()
            })
            .await,
    ))
}
fn send_request(space: SpaceId, thread: ThreadId, tag: u8) -> RequestSubmitRequest {
    RequestSubmitRequest {
        budget_claim: None,
        role: None,
        independently_reproducible_evidence: false,
        space,
        thread,
        request: RequestId::from_bytes([tag; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text": "work"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(10)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([tag.wrapping_add(1); 16]),
    }
}

/// A header policy: scan the public header for the canonical encoding of a message kind and
/// refuse (1) when it is present. The module has no other input.
fn kind_policy(kind: rtk_types::Kind) -> String {
    let pattern = rtk_codec::to_vec(&kind).unwrap();
    let escaped: String = pattern.iter().map(|byte| format!("\\{byte:02x}")).collect();
    format!(
        r#"(module
  (import "rtk" "metadata_len" (func $len (param i64 i64 i64) (result i64)))
  (import "rtk" "metadata_read" (func $read (param i64 i64 i64) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "{escaped}")
  (func (export "run") (result i32)
    (local $n i32) (local $i i32) (local $j i32) (local $hit i32)
    (local.set $n (i32.wrap_i64 (call $len (i64.const 0) (i64.const 0) (i64.const 0))))
    (drop (call $read (i64.const 4096) (i64.const 0) (i64.extend_i32_u (local.get $n))))
    (block $done
      (loop $outer
        (br_if $done (i32.gt_u (i32.add (local.get $i) (i32.const {len})) (local.get $n)))
        (local.set $j (i32.const 0))
        (local.set $hit (i32.const 1))
        (block $mismatch
          (loop $inner
            (br_if $mismatch (i32.ge_u (local.get $j) (i32.const {len})))
            (if (i32.ne
                  (i32.load8_u (i32.add (i32.const 4096) (i32.add (local.get $i) (local.get $j))))
                  (i32.load8_u (i32.add (i32.const 1024) (local.get $j))))
              (then (local.set $hit (i32.const 0)) (br $mismatch)))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner)))
        (if (local.get $hit) (then (return (i32.const 1))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer)))
    (i32.const 0))
  (func (export "health_check") (result i32) (i32.const 0)))"#,
        len = pattern.len()
    )
}
fn provision_broker_policy(
    daemon: &Daemon,
    package: ExtensionPackage,
    spaces: &[SpaceId],
    budgets: Budgets,
) {
    let operation = package.manifest.operations[0].name.clone();
    let provision = rtkd_core::extension::BrokerProvision {
        signer: signer().verifying_key(),
        pin: rtk_crypto::sha256(&package.wasm),
        package,
        budgets,
        runtime: Runtime::Wasmi,
        policy: BrokerPolicy {
            options: None,
            operation,
            principal: PrincipalId::from_bytes([77; 16]),
            spaces: spaces.iter().copied().collect(),
        },
    };
    std::fs::write(
        daemon.state.path().join("broker/metadata-extension.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
}
async fn broker(daemon: &Daemon, start: bool) -> Reply<DaemonStatus> {
    let request = DaemonRequest {
        role: DaemonRole::Broker,
    };
    if start {
        daemon.call::<ops::DaemonStart>(&request).await.reply
    } else {
        daemon.call::<ops::DaemonStop>(&request).await.reply
    }
}
fn outcome_of<T: std::fmt::Debug>(reply: Reply<T>) -> Outcome {
    match reply {
        Reply::Reported { outcome, .. } => outcome,
        Reply::Completed { result } => panic!("expected a refusal, completed {result:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broker_applies_a_header_policy_to_exactly_the_provisioned_spaces() {
    let daemon = Daemon::start().await;
    let up = up(&daemon).await;
    let space = up.solo.space;
    let thread = main_thread(&daemon, space).await;
    completed(
        daemon
            .call::<ops::RequestSubmit>(&send_request(space, thread, 10))
            .await,
    );
    let policy = package(
        manifest(
            Side::Broker,
            [Capability::Metadata],
            vec![operation("test.ext.admit", &[])],
        ),
        &kind_policy(rtk_types::Kind::Request),
    );
    // A policy provisioned for some other space is never shown this space's headers.
    completed_status(broker(&daemon, false).await);
    provision_broker_policy(
        &daemon,
        policy.clone(),
        &[SpaceId::from_bytes([5; 16])],
        unhurried(),
    );
    completed_status(broker(&daemon, true).await);
    completed(
        daemon
            .call::<ops::RequestSubmit>(&send_request(space, thread, 20))
            .await,
    );
    // Provisioned for this space, the policy refuses what its header shows and only that.
    completed_status(broker(&daemon, false).await);
    // The operator installs this one with the shipped command.
    let files = tempfile::tempdir().unwrap();
    let file = |name: &str, bytes: Vec<u8>| {
        let path = files.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let module = file("policy.wasm", policy.wasm.clone());
    let manifest = file(
        "manifest.json",
        serde_json::to_vec(&policy.manifest).unwrap(),
    );
    let rules = file(
        "policy.json",
        serde_json::to_vec(&BrokerPolicy {
            options: None,
            operation: policy.manifest.operations[0].name.clone(),
            principal: PrincipalId::from_bytes([77; 16]),
            spaces: [space].into(),
        })
        .unwrap(),
    );
    let state = daemon.state.path().to_str().unwrap();
    let (status, provisioned) = daemon
        .cli(
            &[
                "--state-dir",
                state,
                "ext",
                "provision",
                "--module",
                &module,
                "--manifest",
                &manifest,
                "--broker-policy",
                &rules,
            ],
            None,
        )
        .await;
    assert!(status.success(), "{provisioned}");
    completed_status(broker(&daemon, true).await);
    assert_eq!(
        outcome_of(
            daemon
                .call::<ops::RequestSubmit>(&send_request(space, thread, 30))
                .await
                .reply
        ),
        Outcome::PolicyDenied
    );
    let text = completed_send(&daemon, space, "after the policy").await;
    assert!(text, "a message of another kind is still sequenced");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_module_that_asks_for_content_cannot_start_the_broker() {
    let daemon = Daemon::start().await;
    let up = up(&daemon).await;
    // The module imports the plaintext interface, which a broker-side host does not have.
    let nosy = package(
        manifest(
            Side::Broker,
            [Capability::Metadata],
            vec![operation("test.ext.admit", &[])],
        ),
        r#"(module
          (import "rtk" "plaintext_len" (func (param i64 i64 i64) (result i64)))
          (memory (export "memory") 1)
          (func (export "run") (result i32) i32.const 0)
          (func (export "health_check") (result i32) i32.const 0))"#,
    );
    completed_status(broker(&daemon, false).await);
    provision_broker_policy(&daemon, nosy, &[up.solo.space], unhurried());
    let started = broker(&daemon, true).await;
    assert!(
        matches!(started, Reply::Reported { .. }),
        "a broker whose provisioned policy cannot be installed must not serve"
    );
    let diagnostics =
        String::from_utf8_lossy(&daemon.process.as_ref().unwrap().stderr()).into_owned();
    assert!(
        diagnostics.contains("broker extension installation"),
        "the broker stopped because the module was refused: {diagnostics}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_that_overruns_its_budget_refuses_that_message_with_the_typed_axis() {
    let daemon = Daemon::start().await;
    let up = up(&daemon).await;
    let space = up.solo.space;
    let thread = main_thread(&daemon, space).await;
    let looping = package(
        manifest(
            Side::Broker,
            [Capability::Metadata],
            vec![operation("test.ext.admit", &[])],
        ),
        r#"(module
          (func (export "run") (result i32) (loop $forever (br $forever)) i32.const 0)
          (func (export "health_check") (result i32) i32.const 0))"#,
    );
    let mut budgets = unhurried();
    budgets.invocation.fuel = 10_000;
    completed_status(broker(&daemon, false).await);
    provision_broker_policy(&daemon, looping, &[space], budgets);
    completed_status(broker(&daemon, true).await);
    assert_eq!(
        outcome_of(
            daemon
                .call::<ops::RequestSubmit>(&send_request(space, thread, 40))
                .await
                .reply
        ),
        Outcome::ExtensionBudgetExceeded {
            axis: rtk_types::MeterAxis::Fuel
        }
    );
}
fn completed_status(reply: Reply<DaemonStatus>) {
    match reply {
        Reply::Completed { .. } => {}
        Reply::Reported {
            outcome, reason, ..
        } => panic!("daemon role change: {outcome}: {reason:?}"),
    }
}
async fn completed_send(daemon: &Daemon, space: SpaceId, text: &str) -> bool {
    completed_or_queued(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space,
                thread: None,
                text: text.into(),
                idempotency_key: RequestId::from_bytes([90; 16]),
                reply_to: None,
                automatic: None,
                quote: None,
                mentions: Vec::new(),
                role_mentions: Vec::new(),
                audience: Vec::new(),
                refs: Vec::new(),
                attachments: Vec::new(),
                wake: WakeLevel::None,
                wake_targets: Vec::new(),
                retention: None,
                burn: None,
                derivative_policy: None,
            })
            .await
            .reply,
    );
    let deadline = std::time::Instant::now() + support::WAIT;
    while std::time::Instant::now() < deadline {
        let page = completed(
            daemon
                .call::<ops::MessageSearch>(&SearchRequest {
                    space: Some(space),
                    query: text.into(),
                    page: PageRequest {
                        space: Some(space),
                        cursor: None,
                        limit: 8,
                    },
                })
                .await,
        );
        if page
            .items
            .iter()
            .any(|item| item.text.as_deref() == Some(text))
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}
fn completed_or_queued(reply: Reply<MessageSendResult>) {
    match reply {
        Reply::Completed { .. } => {}
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        } => {}
        Reply::Reported { outcome, .. } => panic!("send refused: {outcome}"),
    }
}

// ---- endpoint extensions ---------------------------------------------------------------

/// The default budgets, with time enough for an invocation on a busy machine: these tests ask what
/// an extension may do, not how fast. A test of the time limit itself sets its own.
fn unhurried() -> Budgets {
    let mut budgets = Budgets::default();
    budgets.invocation.wall_clock = DurationMs::from_secs(8);
    budgets
}

/// Writes the operator's catalog before the daemon starts: the registry is fixed at start.
fn provision(state: &std::path::Path, packages: Vec<ExtensionPackage>, budgets: Budgets) {
    provision_with_network(state, packages, budgets, Default::default());
}
fn state_and_output() -> Manifest {
    let mut definition = manifest(
        Side::Endpoint,
        [Capability::Plaintext, Capability::Output, Capability::State],
        vec![operation("test.ext.run", &["test:run"])],
    );
    definition.state = Some(rtk_wasm::StateSchema {
        name: "test.ext.state".parse().unwrap(),
        max_bytes: 32,
    });
    definition.output_destinations = ["request-result".to_owned()].into();
    definition
}
/// Emits its plaintext, then a one-byte counter it keeps as committed state.
const ECHO: &str = r#"(module
  (import "rtk" "plaintext_len" (func $len (param i64 i64 i64) (result i64)))
  (import "rtk" "plaintext_read" (func $read (param i64 i64 i64) (result i64)))
  (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
  (import "rtk" "state_len" (func $slen (param i64 i64 i64) (result i64)))
  (import "rtk" "state_read" (func $sread (param i64 i64 i64) (result i64)))
  (import "rtk" "state_write" (func $swrite (param i64 i64 i64) (result i64)))
  (memory (export "memory") 1)
  (func (export "run") (result i32) (local $n i64)
    i64.const 0 i64.const 0 i64.const 0 call $slen i64.eqz
    if else i64.const 512 i64.const 0 i64.const 1 call $sread drop end
    i32.const 512 i32.const 512 i32.load8_u i32.const 1 i32.add i32.store8
    i64.const 512 i64.const 1 i64.const 0 call $swrite drop
    i64.const 0 i64.const 0 i64.const 0 call $len local.set $n
    i64.const 0 i64.const 0 local.get $n call $read drop
    i64.const 0 local.get $n i64.const 0 call $emit drop
    i64.const 512 i64.const 1 i64.const 0 call $emit drop
    i32.const 0)
  (func (export "health_check") (result i32) i32.const 0)
  (func (export "export_state") (result i32) i32.const 0)
  (func (export "migrate") (result i32) i32.const 0))"#;

struct Endpoint {
    daemon: Daemon,
    space: SpaceId,
    thread: ThreadId,
    principal: PrincipalId,
}
async fn endpoint(packages: Vec<ExtensionPackage>, budgets: Budgets) -> Endpoint {
    let state = tempfile::tempdir().unwrap();
    provision(state.path(), packages, budgets);
    let daemon = Daemon::resume(state).await;
    let up = up(&daemon).await;
    let thread = main_thread(&daemon, up.solo.space).await;
    Endpoint {
        space: up.solo.space,
        principal: up.principal,
        thread,
        daemon,
    }
}
impl Endpoint {
    async fn authorize(&self, rights: &[&str]) {
        completed(
            self.daemon
                .call::<ops::ExtAuthorize>(&ExtensionAuthorizeRequest {
                    space: self.space,
                    principal: self.principal,
                    rights: rights.iter().map(|right| right.parse().unwrap()).collect(),
                })
                .await,
        );
    }
    async fn install(&self) -> ExtensionInstallation {
        self.install_namespace("test.ext").await
    }
    async fn install_namespace(&self, namespace: &str) -> ExtensionInstallation {
        completed(
            self.daemon
                .call::<ops::ExtInstall>(&ExtensionInstallRequest {
                    space: self.space,
                    namespace: namespace.into(),
                })
                .await,
        )
    }
    async fn submit(&self, tag: u8, args: serde_json::Value) -> RequestId {
        self.submit_to("test.ext.run", tag, args).await
    }
    async fn submit_to(&self, operation: &str, tag: u8, args: serde_json::Value) -> RequestId {
        let mut input = send_request(self.space, self.thread, tag);
        input.operation = operation.into();
        input.args = args;
        completed(self.daemon.call::<ops::RequestSubmit>(&input).await).request
    }
    #[allow(clippy::too_many_arguments)]
    fn grant_request(
        &self,
        installation: &ExtensionInstallation,
        tag: u8,
        capability: ExtensionCapability,
        invocation: Option<RequestId>,
    ) -> ExtensionGrantRequest {
        self.grant_request_for("test.ext.run", installation, tag, capability, invocation)
    }
    fn grant_request_for(
        &self,
        operation: &str,
        installation: &ExtensionInstallation,
        tag: u8,
        capability: ExtensionCapability,
        invocation: Option<RequestId>,
    ) -> ExtensionGrantRequest {
        ExtensionGrantRequest {
            space: self.space,
            thread: self.thread,
            request: RequestId::from_bytes([tag; 16]),
            instance: installation.instance,
            generation: installation.generation,
            principal: self.principal,
            operation: operation.into(),
            capability,
            invocation,
            expires_at: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(DurationMs::from_mins(5)),
            capability_ref: None,
        }
    }
    async fn grant(&self, input: ExtensionGrantRequest) -> RequestId {
        let answer = completed(self.daemon.call::<ops::ExtGrant>(&input).await);
        if matches!(input.capability, ExtensionCapability::Network { .. }) {
            let json = serde_json::to_value(&answer).unwrap();
            let disclosure = json["disclosure"].as_str().unwrap();
            for phrase in [
                "the request’s audience (all thread subscribers if the request names nobody)",
                "address",
                "content",
                "outcome is open",
                "more than",
            ] {
                assert!(disclosure.contains(phrase), "{disclosure}");
            }
        }
        answer.grant.request
    }
    async fn invoke(
        &self,
        request: RequestId,
        grants: Vec<RequestId>,
    ) -> Reply<ExtensionInvocation> {
        self.daemon
            .call::<ops::ExtInvoke>(&ExtensionInvokeRequest {
                space: self.space,
                request,
                grants,
            })
            .await
            .reply
    }
}
const ALL_RIGHTS: [&str; 5] = [
    "test:run",
    "ext:install",
    "ext:grant:plaintext",
    "ext:grant:output",
    "ext:grant:state",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_supervisor_reports_why_the_extension_host_could_not_start() {
    let e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    e.authorize(&ALL_RIGHTS).await;
    // The daemon loaded the catalog. The new child must still read its own copy.
    std::fs::remove_file(e.daemon.state.path().join("extensions.rce")).unwrap();
    let response = e
        .daemon
        .call::<ops::ExtInstall>(&ExtensionInstallRequest {
            space: e.space,
            namespace: "test.ext".into(),
        })
        .await;
    assert_eq!(outcome_of(response.reply), Outcome::TargetUnavailable);
    let rows = e.daemon.process.as_ref().unwrap().logged();
    assert!(rows.iter().any(|row| {
        row["step"] == "extension"
            && row["event"] == "refused"
            && row["fields"]["provision"] == true
            && row["outcome"] == "target-unavailable"
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installing_grants_nothing_and_each_capability_needs_its_own_bound_grant() {
    let e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    e.authorize(&ALL_RIGHTS).await;
    let installation = e.install().await;
    // A file staged after startup cannot relabel the running host.
    provision_runtime(
        e.daemon.state.path(),
        Runtime::Wasmtime,
        vec![package(state_and_output(), ECHO)],
        unhurried(),
        Default::default(),
    );
    assert_unproven_runtime(&e.daemon, "wasmi").await;
    provision(
        e.daemon.state.path(),
        vec![package(state_and_output(), ECHO)],
        unhurried(),
    );
    assert!(installation.plaintext_recipient);
    assert!(
        installation
            .destinations
            .contains(&"request-result".to_owned())
    );
    let args = serde_json::json!({"text": "first"});
    let request = e.submit(10, args.clone()).await;

    // Installed code holds no capability: the first host call it makes is refused.
    assert_eq!(
        outcome_of(e.invoke(request, vec![]).await),
        Outcome::CapabilityAbsent
    );

    // A grant is only the capability its signed request names, for the scope it names.
    let state = e
        .grant(e.grant_request(&installation, 20, ExtensionCapability::State, Some(request)))
        .await;
    assert_eq!(
        outcome_of(e.invoke(request, vec![state]).await),
        Outcome::CapabilityAbsent
    );

    // Every field of the binding is checked when the grant is used.
    type Mutation = fn(&mut ExtensionGrantRequest);
    let mutations: [(&str, Mutation); 5] = [
        ("generation", |g| {
            g.generation = Generation(g.generation.0 + 1)
        }),
        ("principal", |g| {
            g.principal = PrincipalId::from_bytes([9; 16])
        }),
        ("operation", |g| g.operation = "test.ext.other".into()),
        ("instance", |g| {
            g.instance = rtk_types::RegistrationId::from_bytes([9; 16])
        }),
        ("expiry", |g| g.expires_at = Timestamp::from_millis(1)),
    ];
    for (index, (field, mutate)) in mutations.into_iter().enumerate() {
        let mut bad = e.grant_request(
            &installation,
            30 + index as u8,
            ExtensionCapability::State,
            None,
        );
        mutate(&mut bad);
        let reply = e.daemon.call::<ops::ExtGrant>(&bad).await.reply;
        // Either the grant request itself is refused, or the executor refuses to use it.
        if let Reply::Completed { result } = reply {
            let outcome = outcome_of(e.invoke(request, vec![result.grant.request]).await);
            assert!(
                matches!(outcome, Outcome::PolicyDenied | Outcome::Malformed),
                "a grant with a wrong {field} must not be used: {outcome}"
            );
        }
    }

    let all = vec![
        e.grant(e.grant_request(
            &installation,
            40,
            ExtensionCapability::Plaintext,
            Some(request),
        ))
        .await,
        e.grant(e.grant_request(
            &installation,
            41,
            ExtensionCapability::Output,
            Some(request),
        ))
        .await,
        e.grant(e.grant_request(&installation, 42, ExtensionCapability::State, None))
            .await,
    ];
    let invoked = match e.invoke(request, all.clone()).await {
        Reply::Completed { result } => result,
        Reply::Reported {
            outcome, reason, ..
        } => panic!("invocation refused: {outcome}: {reason:?}"),
    };
    assert_eq!(
        invoked.output[0].bytes,
        rtk_sdk::encode_json(&args).unwrap()
    );
    assert_eq!(invoked.output[1].bytes, [1]);
    assert_eq!(invoked.output[0].trust_floor, ExtensionTrustFloor::External);
    assert_eq!(invoked.output[0].provenance.instance, installation.instance);
    assert_eq!(
        invoked.output[0].provenance.generation,
        installation.generation
    );
    assert!(invoked.completion.is_some());

    // The request is closed, and its one-invocation grants are spent: nothing runs twice.
    assert_eq!(
        outcome_of(e.invoke(request, all).await),
        Outcome::PolicyDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_needs_the_matching_grant_right_of_its_sender() {
    let e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    // The creator may grant plaintext access and nothing else.
    e.authorize(&["test:run", "ext:install", "ext:grant:plaintext"])
        .await;
    let installation = e.install().await;
    let request = e.submit(10, serde_json::json!({})).await;
    e.grant(e.grant_request(
        &installation,
        20,
        ExtensionCapability::Plaintext,
        Some(request),
    ))
    .await;
    let denied = e
        .daemon
        .call::<ops::ExtGrant>(&e.grant_request(
            &installation,
            21,
            ExtensionCapability::Output,
            Some(request),
        ))
        .await
        .reply;
    assert_eq!(outcome_of(denied), Outcome::PolicyDenied);

    // Extension rights are the only rights this operation can add: it is not a way to widen a
    // member's authority over the space.
    let widened = e
        .daemon
        .call::<ops::ExtAuthorize>(&ExtensionAuthorizeRequest {
            space: e.space,
            principal: e.principal,
            rights: vec!["space:admin".parse().unwrap()],
        })
        .await
        .reply;
    assert_eq!(outcome_of(widened), Outcome::PolicyDenied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provision_that_anyone_else_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let state = tempfile::tempdir().unwrap();
    provision(
        state.path(),
        vec![package(state_and_output(), ECHO)],
        unhurried(),
    );
    let file = state.path().join("extensions.rce");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let opened = rtkd_core::endpoint::EndpointRuntime::open(state.path()).await;
    assert_eq!(
        opened
            .err()
            .map(|error| rtk_types::HasOutcome::outcome(&error)),
        Some(Outcome::Malformed),
        "the key that code is trusted under must not be writable by others"
    );
    // Closed to others it loads.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        rtkd_core::endpoint::EndpointRuntime::open(state.path())
            .await
            .is_ok()
    );
}

impl Endpoint {
    /// This device's own signed declaration, as the space sees it.
    async fn declared(&self) -> rtk_labels::inventory::EgressDeclaration {
        let inventory = completed(
            self.daemon
                .call::<ops::SpaceInventory>(&SpaceRequest { space: self.space })
                .await,
        );
        inventory
            .egress_declarations
            .into_iter()
            .map(|view| view.declaration.decode().unwrap().statement)
            .next()
            .expect("the device has declared")
    }
    async fn granted_invocation(
        &self,
        installation: &ExtensionInstallation,
        request: RequestId,
        base: u8,
    ) -> Vec<RequestId> {
        vec![
            self.grant(self.grant_request(
                installation,
                base,
                ExtensionCapability::Plaintext,
                Some(request),
            ))
            .await,
            self.grant(self.grant_request(
                installation,
                base + 1,
                ExtensionCapability::Output,
                Some(request),
            ))
            .await,
            self.grant(self.grant_request(
                installation,
                base + 2,
                ExtensionCapability::State,
                Some(request),
            ))
            .await,
        ]
    }
    async fn ok(&self, request: RequestId, grants: Vec<RequestId>) -> ExtensionInvocation {
        match self.invoke(request, grants).await {
            Reply::Completed { result } => result,
            Reply::Reported {
                outcome, reason, ..
            } => panic!("invocation refused: {outcome}: {reason:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_recipient_is_declared_before_use_and_a_restart_keeps_state_but_revives_no_grant() {
    use rtk_labels::inventory::DestinationKind;
    let mut e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    e.authorize(&ALL_RIGHTS).await;
    let first = e.install().await;

    // Declared as a plaintext recipient, with its destinations, before any message exists.
    let declaration = e.declared().await;
    let line = completed(
        e.daemon
            .call::<ops::SpaceInventory>(&SpaceRequest { space: e.space })
            .await,
    )
    .declared_destinations;
    assert!(
        line.contains("test.ext ") && line.contains("projection to space:"),
        "the member's declared-destinations line names the extension: {line}"
    );
    assert!(declaration.persists_plaintext_to_disk);
    assert!(declaration.destinations.iter().any(|d| {
        d.kind == DestinationKind::PlaintextExtension && d.name.starts_with("test.ext ")
    }));
    assert!(declaration.destinations.iter().any(|d| {
        d.name == "request-result" && matches!(d.kind, DestinationKind::Projection { .. })
    }));

    let request = e.submit(10, serde_json::json!({"n": 1})).await;
    let old_grants = e.granted_invocation(&first, request, 20).await;
    assert_eq!(e.ok(request, old_grants).await.output[1].bytes, [1]);
    let old_instance_grant = e
        .grant(e.grant_request(&first, 30, ExtensionCapability::State, None))
        .await;

    // The process dies uncleanly. The restarted daemon installs under a fresh generation.
    e.daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGKILL);
    e.daemon.process.as_mut().unwrap().wait().await;
    e.daemon.restart().await;
    // `up` reattaches the broker the restarted daemon has not started yet.
    assert_eq!(up(&e.daemon).await.solo.space, e.space);
    let second = e.install().await;
    assert!(second.generation > first.generation);
    assert_eq!(second.instance, first.instance);
    assert!(
        e.declared()
            .await
            .destinations
            .iter()
            .any(|d| d.kind == DestinationKind::PlaintextExtension),
        "the recipient is declared again"
    );

    // A grant made for the earlier generation authorizes nothing now.
    let request = e.submit(11, serde_json::json!({"n": 2})).await;
    let fresh = e.granted_invocation(&second, request, 40).await;
    let stale = vec![fresh[0], fresh[1], old_instance_grant];
    assert_eq!(
        outcome_of(e.invoke(request, stale).await),
        Outcome::PolicyDenied
    );

    // Committed state survived, and the counter continues from it.
    let fresh = e.granted_invocation(&second, request, 50).await;
    let output = e.ok(request, fresh).await;
    // The module is given the request's arguments as they were sent, in the form that says itself
    // what each value is.
    assert_eq!(
        output.output[0].bytes,
        rtk_sdk::encode_json(&serde_json::json!({"n": 2})).unwrap()
    );
    assert_eq!(output.output[1].bytes, [2]);
}

/// One module that breaks exactly one limit, each under its own namespace.
fn offender(
    namespace: &str,
    capabilities: &[Capability],
    body: &str,
    imports: &str,
) -> ExtensionPackage {
    let mut definition = manifest(
        Side::Endpoint,
        capabilities.iter().cloned(),
        vec![operation(&format!("{namespace}.run"), &["test:run"])],
    );
    definition.namespace = namespace.into();
    if capabilities.contains(&Capability::Output) {
        definition.output_destinations = ["request-result".to_owned()].into();
    }
    package(
        definition,
        &format!(
            r#"(module {imports} (memory (export "memory") 1)
              (func (export "run") (result i32) {body})
              (func (export "health_check") (result i32) i32.const 0))"#
        ),
    )
}
fn hosts(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| {
            format!(r#"(import "rtk" "{name}" (func ${name} (param i64 i64 i64) (result i64)))"#)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_budget_reaches_the_isolated_process_and_a_fault_stops_nothing_else() {
    use rtk_types::MeterAxis::*;
    let cases: Vec<(
        &str,
        rtk_types::MeterAxis,
        ExtensionPackage,
        Option<ExtensionCapability>,
    )> = vec![
        (
            "test.fuel",
            Fuel,
            offender("test.fuel", &[], "(loop $l br $l) i32.const 0", ""),
            None,
        ),
        (
            "test.wall",
            WallClock,
            offender(
                "test.wall",
                &[Capability::Timer],
                "i64.const 5000 i64.const 0 i64.const 0 call $timer_new i64.const 0 i64.const 0 call $timer_wait drop i32.const 0",
                &hosts(&["timer_new", "timer_wait"]),
            ),
            Some(ExtensionCapability::Timer),
        ),
        (
            "test.memory",
            LinearMemory,
            offender(
                "test.memory",
                &[],
                "i32.const 32 memory.grow drop i32.const 0",
                "",
            ),
            None,
        ),
        (
            "test.alloc",
            HostAllocation,
            offender(
                "test.alloc",
                &[Capability::Resources],
                "i64.const 300000 i64.const 0 i64.const 0 call $buffer_new drop i32.const 0",
                &hosts(&["buffer_new"]),
            ),
            Some(ExtensionCapability::Resources),
        ),
        (
            "test.handles",
            Handles,
            offender(
                "test.handles",
                &[Capability::Resources],
                "i64.const 1 i64.const 0 i64.const 0 call $buffer_new drop i64.const 1 i64.const 0 i64.const 0 call $buffer_new drop i64.const 1 i64.const 0 i64.const 0 call $buffer_new drop i32.const 0",
                &hosts(&["buffer_new"]),
            ),
            Some(ExtensionCapability::Resources),
        ),
        (
            "test.output",
            Output,
            offender(
                "test.output",
                &[Capability::Output],
                "i64.const 0 i64.const 2000 i64.const 0 call $emit drop i32.const 0",
                &hosts(&["emit"]),
            ),
            Some(ExtensionCapability::Output),
        ),
    ];
    let healthy = offender("test.ok", &[], "i32.const 5", "");
    let mut budgets = unhurried();
    budgets.invocation.fuel = 200_000;
    budgets.instance.fuel = 100_000_000;
    budgets.invocation.wall_clock = DurationMs::from_millis(300);
    budgets.invocation.memory = 1024 * 1024;
    budgets.invocation.host_allocation = 256 * 1024;
    budgets.invocation.handles = 2;
    budgets.invocation.output = 1024;
    let mut packages: Vec<_> = cases.iter().map(|case| case.2.clone()).collect();
    packages.push(healthy);
    let e = endpoint(packages, budgets).await;
    let mut rights = vec![
        "test:run",
        "ext:install",
        "ext:grant:timer",
        "ext:grant:resources",
        "ext:grant:output",
    ];
    rights.dedup();
    e.authorize(&rights).await;
    let mut tag = 10u8;
    for (namespace, axis, _, capability) in &cases {
        let installation = e.install_namespace(namespace).await;
        let operation = format!("{namespace}.run");
        for attempt in 0..2 {
            tag += 8;
            let request = e.submit_to(&operation, tag, serde_json::json!({})).await;
            let grants = match capability {
                Some(capability) => vec![
                    e.grant(e.grant_request_for(
                        &operation,
                        &installation,
                        tag + 4,
                        capability.clone(),
                        Some(request),
                    ))
                    .await,
                ],
                None => vec![],
            };
            // The same typed outcome twice: the faulted instance is still serving.
            assert_eq!(
                outcome_of(e.invoke(request, grants.clone()).await),
                Outcome::ExtensionBudgetExceeded { axis: *axis },
                "{namespace} attempt {attempt}"
            );
            if !grants.is_empty() {
                // A grant spent by an invocation that trapped authorizes nothing again.
                assert_eq!(
                    outcome_of(e.invoke(request, grants).await),
                    Outcome::PolicyDenied,
                    "{namespace} replay"
                );
            }
        }
    }
    let installation = e.install_namespace("test.ok").await;
    let request = e.submit_to("test.ok.run", 200, serde_json::json!({})).await;
    assert_eq!(e.ok(request, vec![]).await.value, Some(5));
    completed(e.daemon.call::<ops::DaemonStatus>(&Empty {}).await);
    drop(installation);
}

fn children_of(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        for task in tasks.flatten() {
            if let Ok(text) = std::fs::read_to_string(task.path().join("children")) {
                found.extend(
                    text.split_whitespace()
                        .filter_map(|child| child.parse::<u32>().ok()),
                );
            }
        }
    }
    found
}
fn command_line(pid: u32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| String::from_utf8_lossy(&bytes).replace('\0', " "))
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_extension_runs_in_a_separate_confined_process_that_dies_with_the_daemon() {
    let mut e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    e.authorize(&ALL_RIGHTS).await;
    e.install().await;
    let daemon = e.daemon.process.as_ref().unwrap().child.id();
    let hosts: Vec<u32> = children_of(daemon)
        .into_iter()
        .filter(|pid| command_line(*pid).contains("ext-host"))
        .collect();
    assert_eq!(hosts.len(), 1, "one isolated process for the one instance");
    let host = hosts[0];
    assert_ne!(host, daemon);
    let status = std::fs::read_to_string(format!("/proc/{host}/status")).unwrap();
    assert!(
        status.contains("Seccomp:\t2"),
        "the key-access filter is installed: {status}"
    );
    assert!(status.contains("NoNewPrivs:\t1"));
    // It holds no descriptor into the endpoint's state: no key store, MLS state or database.
    for link in std::fs::read_dir(format!("/proc/{host}/fd"))
        .unwrap()
        .flatten()
    {
        let target = std::fs::read_link(link.path()).unwrap_or_default();
        assert!(
            !target.starts_with(e.daemon.state.path()),
            "the extension process holds {target:?}"
        );
    }
    // It never outlives the process that owns it.
    e.daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGKILL);
    e.daemon.process.as_mut().unwrap().wait().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while std::path::Path::new(&format!("/proc/{host}")).exists()
        && !std::fs::read_to_string(format!("/proc/{host}/status"))
            .is_ok_and(|s| s.contains("State:\tZ"))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the extension process was orphaned"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_declared_log_destinations_are_published_and_always_sanitized() {
    fn logger(namespace: &str, declared: bool, text: &[u8]) -> ExtensionPackage {
        let mut definition = manifest(
            Side::Endpoint,
            [Capability::Log],
            vec![operation(&format!("{namespace}.run"), &["test:run"])],
        );
        definition.namespace = namespace.into();
        if declared {
            definition.log_destinations = ["tracing".to_owned()].into();
        }
        let length = text.len();
        let text = escaped(text);
        package(
            definition,
            &format!(
                r#"(module {imports} (memory (export "memory") 1)
                  (data (i32.const 0) "{text}")
                  (func (export "run") (result i32)
                    i64.const 0 i64.const {length} i64.const 0 call $log drop
                    i64.const 0 i64.const 5000 i64.const 0 call $log drop i32.const 0)
                  (func (export "health_check") (result i32) i32.const 0))"#,
                imports = hosts(&["log"]),
            ),
        )
    }
    let e = endpoint(
        vec![
            logger("test.loud", true, b"loud\x07\x1b[31mred"),
            logger("test.quiet", false, b"quiet-secret"),
        ],
        unhurried(),
    )
    .await;
    e.authorize(&["test:run", "ext:install", "ext:grant:log"])
        .await;
    for (index, namespace) in ["test.loud", "test.quiet"].into_iter().enumerate() {
        let installation = e.install_namespace(namespace).await;
        let operation = format!("{namespace}.run");
        let tag = 10 + 20 * index as u8;
        let request = e.submit_to(&operation, tag, serde_json::json!({})).await;
        let grant = e
            .grant(e.grant_request_for(
                &operation,
                &installation,
                tag + 4,
                ExtensionCapability::Log,
                Some(request),
            ))
            .await;
        e.ok(request, vec![grant]).await;
    }
    let process = e.daemon.process.as_ref().unwrap();
    let rows = process.logged();
    let messages: Vec<_> = rows
        .iter()
        .filter(|row| row["sentence"] == "extension emitted a diagnostic")
        .map(|row| row["detail"].as_str().expect("development log detail"))
        .collect();
    // The second call reads 5000 bytes, including zero padding. Control
    // bytes become '?' and the diagnostic ends at the 1024-byte limit.
    let clean = "loud??[31mred";
    let padded = format!("{clean}{}", "?".repeat(1024 - clean.len()));
    assert_eq!(messages.len(), 2);
    assert!(messages.contains(&clean) && messages.contains(&padded.as_str()));
    assert!(
        !rows
            .iter()
            .any(|row| row.to_string().contains("quiet-secret"))
    );
    let stderr = process.stderr();
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        !stderr.contains("quiet-secret") && !stderr.contains('\x07') && !stderr.contains('\x1b')
    );
}

impl Endpoint {
    async fn swap(
        &self,
        module: &ExtensionPackage,
        grants: Vec<RequestId>,
    ) -> Response<ExtensionSwap> {
        self.daemon
            .call::<ops::ExtSwap>(&ExtensionSwapRequest {
                space: self.space,
                namespace: "test.ext".into(),
                module_hash: rtk_crypto::sha256(&module.wasm).to_vec(),
                grants,
            })
            .await
    }
    /// Instance-wide grants of the three capabilities ECHO needs, bound to `generation`.
    async fn generation_grants(
        &self,
        base: &ExtensionInstallation,
        generation: Generation,
        tag: u8,
    ) -> Vec<RequestId> {
        let mut at = base.clone();
        at.generation = generation;
        vec![
            self.grant(self.grant_request(&at, tag, ExtensionCapability::Plaintext, None))
                .await,
            self.grant(self.grant_request(&at, tag + 1, ExtensionCapability::Output, None))
                .await,
            self.grant(self.grant_request(&at, tag + 2, ExtensionCapability::State, None))
                .await,
        ]
    }
    async fn run_counter(&self, tag: u8, grants: Vec<RequestId>) -> Reply<ExtensionInvocation> {
        let request = self.submit(tag, serde_json::json!({})).await;
        let reply = self.invoke(request, grants).await;
        if let Reply::Reported {
            outcome: Outcome::JournalUnavailable,
            ..
        } = &reply
        {
            let log = self.daemon.process.as_ref().unwrap().stderr();
            eprintln!(
                "counter invocation {tag} daemon log\n{}",
                String::from_utf8_lossy(&log)
            );
        }
        reply
    }
}

fn echo_variant(extra: Option<Capability>, migrate: i32, tag: u8) -> ExtensionPackage {
    let mut definition = state_and_output();
    if let Some(extra) = extra {
        definition.capabilities.insert(extra);
    }
    let mut wasm = wat::parse_str(ECHO.replace(
        r#"(func (export "migrate") (result i32) i32.const 0)"#,
        &format!(r#"(func (export "migrate") (result i32) i32.const {migrate})"#),
    ))
    .unwrap();
    // A custom section changes the pinned bytes without changing behavior.
    wasm.extend_from_slice(&[0, 2, 1, tag]);
    ExtensionPackage::sign(definition, wasm, &signer()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_migrates_state_ends_every_old_grant_and_rolls_back_under_a_fresh_generation() {
    let v1 = echo_variant(None, 0, b'1');
    let v2 = echo_variant(Some(Capability::Log), 0, b'2');
    let v3 = echo_variant(Some(Capability::Log), 1, b'3');
    let mut e = endpoint(vec![v1, v2.clone(), v3.clone()], unhurried()).await;
    e.authorize(&[
        "test:run",
        "ext:install",
        "ext:grant:plaintext",
        "ext:grant:output",
        "ext:grant:state",
        "ext:grant:log",
    ])
    .await;
    let first = e.install().await;
    let g1 = first.generation;
    let old = e.generation_grants(&first, g1, 10).await;
    let counted = e.run_counter(14, old.clone()).await;
    assert_eq!(counter(counted), 1);

    // A capability the update adds is never implied by it: without its own grant the swap is
    // refused before anything changes.
    let next = Generation(g1.0 + 1);
    let at = |generation| {
        let mut shifted = first.clone();
        shifted.generation = generation;
        shifted
    };
    let wanted = e.generation_grants(&at(next), next, 20).await;
    assert_eq!(
        outcome_of(e.swap(&v2, wanted.clone()).await.reply),
        Outcome::PolicyDenied
    );
    assert_eq!(
        counter(e.run_counter(24, old.clone()).await),
        2,
        "the old module still runs"
    );

    let log = e
        .grant(e.grant_request(&at(next), 30, ExtensionCapability::Log, None))
        .await;
    let mut authorized = wanted.clone();
    authorized.push(log);
    let swapped = completed(e.swap(&v2, authorized.clone()).await);
    assert!(!swapped.rolled_back && swapped.old_generation == g1 && swapped.generation == next);

    // Everything bound to the old generation is dead; state crossed the migration.
    assert_eq!(
        outcome_of(e.run_counter(34, old.clone()).await),
        Outcome::PolicyDenied
    );
    let moved = e.run_counter(44, authorized.clone()).await;
    let Reply::Completed { result } = &moved else {
        panic!("invocation after swap: {moved:?}")
    };
    assert_eq!(result.output[0].provenance.generation, next);
    assert_eq!(
        result.output[0].provenance.module_hash,
        rtk_crypto::sha256(&v2.wasm)
    );
    assert_eq!(counter(moved), 3);

    // A migration the new module rejects rolls back to the old module and its state, under a
    // generation no handle or grant has held.
    let failing = Generation(next.0 + 1);
    let mut candidate = e.generation_grants(&at(failing), failing, 50).await;
    candidate.push(
        e.grant(e.grant_request(&at(failing), 60, ExtensionCapability::Log, None))
            .await,
    );
    let failed = completed(e.swap(&v3, candidate.clone()).await);
    assert!(failed.rolled_back);
    assert_eq!(failed.cause, Some(Outcome::Malformed));
    let restored = Generation(next.0 + 2);
    assert_eq!((failed.old_generation, failed.generation), (next, restored));
    assert_eq!(
        outcome_of(e.run_counter(64, candidate).await),
        Outcome::PolicyDenied,
        "grants for the failed candidate's generation authorize nothing"
    );
    assert_eq!(
        outcome_of(e.run_counter(74, authorized).await),
        Outcome::PolicyDenied,
        "revoked grants stay revoked"
    );
    let fresh = e.generation_grants(&at(restored), restored, 80).await;
    let back = e.run_counter(84, fresh).await;
    let Reply::Completed { result } = &back else {
        panic!("invocation after rollback: {back:?}")
    };
    assert_eq!(
        result.output[0].provenance.module_hash,
        rtk_crypto::sha256(&v2.wasm)
    );
    assert_eq!(counter(back), 4, "the pre-migration state was kept");

    // The activated module is the one that runs after a restart, under a newer generation.
    e.daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGKILL);
    e.daemon.process.as_mut().unwrap().wait().await;
    e.daemon.restart().await;
    assert_eq!(up(&e.daemon).await.solo.space, e.space);
    let again = e.install().await;
    assert_eq!(again.module_hash, rtk_crypto::sha256(&v2.wasm).to_vec());
    assert!(again.generation > restored);
    let fresh = e.generation_grants(&again, again.generation, 90).await;
    assert_eq!(
        counter(e.run_counter(94, fresh).await),
        5,
        "the swapped module resumes the state it migrated"
    );
}
fn counter(reply: Reply<ExtensionInvocation>) -> u8 {
    match reply {
        Reply::Completed { result } => result.output[1].bytes[0],
        Reply::Reported {
            outcome, reason, ..
        } => panic!("invocation refused: {outcome}: {reason:?}"),
    }
}

// ---- network effects --------------------------------------------------------------------

fn escaped(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("\\{byte:02x}")).collect()
}
fn origin_of(url: &str) -> String {
    rtk_net::Destination::parse(url)
        .unwrap()
        .origin()
        .as_str()
        .to_owned()
}
/// A module whose operations each make one fixed HTTPS POST and emit what came back. Its
/// operations declare no effect class, so each is an E3 at-most-once effect (AT-EXT-20).
/// A module whose operations each make one call. `completion` is every operation's contract: the
/// response statuses that mean its effect was done.
fn network_module(
    calls: &[(&str, &str, u32)],
    origins: &[String],
    tag: u8,
    completion: &[u16],
) -> ExtensionPackage {
    let mut exports = String::new();
    let mut operations = Vec::new();
    let mut offset = 0;
    let mut data = String::new();
    for (name, url, limit) in calls {
        let request = rtk_codec::to_vec(&rtk_wasm::NetworkRequest {
            destination: (*url).into(),
            body: b"payload".to_vec(),
            response_limit: *limit,
        })
        .unwrap();
        data.push_str(&format!(
            r#"(data (i32.const {offset}) "{}")"#,
            escaped(&request)
        ));
        exports.push_str(&format!(
            r#"(func (export "{name}") (result i32) (local $h i64) (local $n i64)
                 (local.set $h (call $http (i64.const {offset}) (i64.const {}) (i64.const 0)))
                 (local.set $n (call $buffer_read (local.get $h) (i64.const 8192) (i64.const 256)))
                 (drop (call $emit (i64.const 8192) (local.get $n) (i64.const 0)))
                 (i32.const 0))"#,
            request.len()
        ));
        let mut op = operation(&format!("test.net.{name}"), &["test:run"]);
        op.export = (*name).into();
        op.effect_class = None;
        op.completion = completion.iter().copied().collect();
        operations.push(op);
        offset += 1024;
    }
    let mut definition = manifest(
        Side::Endpoint,
        origins
            .iter()
            .map(|origin| Capability::Network {
                origin: origin.clone(),
            })
            .chain([Capability::Output]),
        operations,
    );
    definition.namespace = "test.net".into();
    definition.output_destinations = ["request-result".to_owned()].into();
    let mut wasm = wat::parse_str(format!(
        r#"(module {imports} (memory (export "memory") 1) {data} {exports}
             (func (export "health_check") (result i32) i32.const 0))"#,
        imports = hosts(&["http", "buffer_read", "emit"])
    ))
    .unwrap();
    // A custom section gives each variant its own pinned bytes without changing behavior.
    wasm.extend_from_slice(&[0, 2, 1, tag]);
    ExtensionPackage::sign(definition, wasm, &signer()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_reaches_only_its_pinned_origins_through_the_journal_and_the_network_policy() {
    use rtk_testkit::{Reply as SinkReply, TestCa, WebhookSink, destinations::Redirector};
    let ca = TestCa::new();
    let pinned = WebhookSink::start(&ca).await;
    let private = WebhookSink::start(&ca).await;
    let redirecting = Redirector::start(
        &ca,
        http::StatusCode::FOUND,
        http::HeaderValue::from_str(&pinned.url()).unwrap(),
    )
    .await;
    let (pinned_origin, private_origin, redirect_origin) = (
        origin_of(&pinned.url()),
        origin_of(&private.url()),
        origin_of(&redirecting.url()),
    );
    // The operator grants exactly two loopback origins as internal destinations. The third is
    // reachable by the module's declared capability and refused only by the network policy.
    let module = network_module(
        &[
            ("pinned", &pinned.url(), 4096),
            ("capped", &pinned.url(), 16),
            ("private", &private.url(), 4096),
            ("redirect", &redirecting.url(), 4096),
        ],
        &[
            pinned_origin.clone(),
            private_origin.clone(),
            redirect_origin.clone(),
        ],
        b'1',
        // The sinks answer 200, which these operations' contract accepts as done.
        &[200],
    );
    let state = tempfile::tempdir().unwrap();
    let mut budgets = unhurried();
    budgets.instance.external_requests = 3;
    provision_with_network(
        state.path(),
        vec![module],
        budgets,
        rtkd_core::extension::NetworkProvision {
            ca: vec![ca.cert_der().to_vec()],
            internal: vec![
                (pinned_origin.clone(), vec!["127.0.0.1".parse().unwrap()]),
                (redirect_origin.clone(), vec!["127.0.0.1".parse().unwrap()]),
            ],
        },
    );
    // An E3 dispatch is `ask` by default. The recipient consents to it the way an operator
    // does, through the endpoint, before the real process starts (PRD §12.9).
    consent_to_dispatch(state.path()).await;
    let daemon = Daemon::resume(state).await;
    let up = up(&daemon).await;
    let e = Endpoint {
        thread: main_thread(&daemon, up.solo.space).await,
        space: up.solo.space,
        principal: up.principal,
        daemon,
    };
    e.authorize(&[
        "test:run",
        "ext:install",
        "ext:grant:network",
        "ext:grant:output",
    ])
    .await;
    let installation = e.install_namespace("test.net").await;
    // The egress endpoints are declared, with the module, before any call.
    assert!(installation.destinations.contains(&pinned_origin));
    let declaration = e.declared().await;
    for origin in [&pinned_origin, &private_origin, &redirect_origin] {
        assert!(
            declaration.destinations.iter().any(|d| &d.name == origin),
            "{origin} is a declared egress endpoint"
        );
    }

    let mut tag = 10u8;
    let mut call = |operation: &'static str, origin: &str| {
        tag += 10;
        (tag, operation, origin.to_owned())
    };
    async fn run(
        e: &Endpoint,
        installation: &ExtensionInstallation,
        (tag, operation, origin): (u8, &str, String),
    ) -> Reply<ExtensionInvocation> {
        let operation = format!("test.net.{operation}");
        let request = e.submit_to(&operation, tag, serde_json::json!({})).await;
        let grants = vec![
            e.grant(e.grant_request_for(
                &operation,
                installation,
                tag + 2,
                ExtensionCapability::Network { origin },
                Some(request),
            ))
            .await,
            e.grant(e.grant_request_for(
                &operation,
                installation,
                tag + 4,
                ExtensionCapability::Output,
                Some(request),
            ))
            .await,
        ];
        e.invoke(request, grants).await
    }

    // A grant names its operation: one made for `capped` does not authorize `pinned`.
    {
        let request = e
            .submit_to("test.net.pinned", 5, serde_json::json!({}))
            .await;
        let elsewhere = e
            .grant(e.grant_request_for(
                "test.net.capped",
                &installation,
                7,
                ExtensionCapability::Network {
                    origin: pinned_origin.clone(),
                },
                Some(request),
            ))
            .await;
        assert_eq!(
            outcome_of(e.invoke(request, vec![elsewhere]).await),
            Outcome::PolicyDenied
        );
        assert!(pinned.deliveries().is_empty());
    }

    // The pinned origin is reached once, journaled first, and its answer comes back tagged.
    let reached = match run(&e, &installation, call("pinned", &pinned_origin)).await {
        Reply::Completed { result } => result,
        Reply::Reported {
            outcome, reason, ..
        } => {
            panic!("pinned call refused: {outcome}: {reason:?}")
        }
    };
    assert!(
        reached.completion.is_some(),
        "the request is closed by a sequenced result"
    );
    assert_eq!(reached.output[0].trust_floor, ExtensionTrustFloor::External);
    let seen = pinned.wait_for(1, std::time::Duration::from_secs(5)).await;
    assert_eq!(seen[0].body.as_ref(), b"payload");
    assert!(seen[0].headers.contains_key("idempotency-key"));

    // A grant for one origin does not reach another: no connection is made.
    let other = outcome_of(run(&e, &installation, call("private", &pinned_origin)).await);
    assert_eq!(other, Outcome::CapabilityAbsent);
    assert!(private.deliveries().is_empty());

    // Declared and granted, but a private address the operator did not allow is refused by
    // the network policy before a byte is sent.
    let refused = outcome_of(run(&e, &installation, call("private", &private_origin)).await);
    assert_eq!(refused, Outcome::PolicyDenied);
    assert!(
        private.deliveries().is_empty(),
        "nothing reached the private address"
    );

    // A redirect is a response, never a second request.
    let redirected = outcome_of(run(&e, &installation, call("redirect", &redirect_origin)).await);
    assert!(
        matches!(redirected, Outcome::OutcomeUnknown { .. }),
        "{redirected}"
    );
    assert_eq!(
        pinned.deliveries().len(),
        1,
        "the redirect was not followed"
    );

    // The response is capped at the size the guest asked for and the host allows.
    pinned.queue_reply(SinkReply::Slow {
        chunks: 200,
        every: std::time::Duration::from_millis(1),
    });
    let capped = outcome_of(run(&e, &installation, call("capped", &pinned_origin)).await);
    assert!(matches!(capped, Outcome::OutcomeUnknown { .. }), "{capped}");
    // The same answer within the cap is delivered whole: the cap, not the sink, stopped it.
    pinned.queue_reply(SinkReply::Slow {
        chunks: 200,
        every: std::time::Duration::from_millis(1),
    });
    let whole = match run(&e, &installation, call("pinned", &pinned_origin)).await {
        Reply::Completed { result } => result,
        Reply::Reported { outcome, .. } => panic!("pinned call refused: {outcome}"),
    };
    assert_eq!(whole.output[0].bytes.len(), 200);

    // Requests per window are metered per destination, across invocations.
    let metered = outcome_of(run(&e, &installation, call("pinned", &pinned_origin)).await);
    assert_eq!(
        metered,
        Outcome::ExtensionBudgetExceeded {
            axis: rtk_types::MeterAxis::ExternalRequests
        }
    );
}
fn provision_with_network(
    state: &std::path::Path,
    packages: Vec<ExtensionPackage>,
    budgets: Budgets,
    network: rtkd_core::extension::NetworkProvision,
) {
    provision_runtime(state, Runtime::Wasmi, packages, budgets, network);
}
fn approve_destinations(state: &std::path::Path, packages: &[ExtensionPackage]) {
    // On a new installation the operator approves the test packages' exact
    // plaintext recipients as well as provisioning their operations (§25 F3).
    // Staging a new catalog later must not change that policy.
    let config = state.join("daemon.toml");
    let current = if config.exists() {
        std::fs::read_to_string(&config).unwrap()
    } else {
        String::new()
    };
    if !toml::from_str::<toml::Table>(&current)
        .unwrap()
        .contains_key("consent")
    {
        let mut approved = BTreeSet::from([rtk_env::log::DEVELOPMENT_NOTICE.to_owned()]);
        for package in packages {
            let hash = rtk_crypto::sha256(&package.wasm);
            let declaration = rtk_wasm::Declaration::for_module(
                rtk_types::RegistrationId::from_bytes([0; 16]),
                Generation(1),
                &package.manifest,
                hash,
            );
            if declaration.plaintext_recipient {
                approved.insert(format!(
                    "{} {}",
                    package.manifest.namespace,
                    data_encoding::HEXLOWER.encode(&hash)
                ));
            }
            approved.extend(declaration.destinations);
        }
        let policy = rtkd_core::config::ConsentConfig {
            approved_destinations: approved,
            ..Default::default()
        };
        std::fs::write(
            config,
            format!(
                "{current}\n[consent]\n{}",
                toml::to_string(&policy).unwrap()
            ),
        )
        .unwrap();
    }
}
fn provision_runtime(
    state: &std::path::Path,
    runtime: Runtime,
    packages: Vec<ExtensionPackage>,
    budgets: Budgets,
    network: rtkd_core::extension::NetworkProvision,
) {
    approve_destinations(state, &packages);
    let provision = rtkd_core::extension::EndpointProvision {
        signer: signer().verifying_key(),
        runtime,
        budgets,
        packages: packages
            .into_iter()
            .map(|package| rtkd_core::extension::PinnedPackage {
                pin: rtk_crypto::sha256(&package.wasm),
                package,
            })
            .collect(),
        network,
    };
    std::fs::write(
        state.join("extensions.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
}
async fn consent_to_dispatch(state: &std::path::Path) {
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let now = runtime.endpoint().now();
    let rule = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Allow,
        None,
        rtk_proto::ConsentScope::Global,
        Some(now.saturating_add(DurationMs::from_days(1))),
        false,
        None,
        None,
    )
    .unwrap();
    runtime
        .endpoint()
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: runtime.principal(),
                version: 1,
                base_version: None,
                rules: vec![rule],
                issued_at: now,
            }),
            None,
        )
        .await
        .unwrap();
}

/// A running daemon with a loopback sink as the module's one pinned, operator-allowed origin.
struct Networked {
    e: Endpoint,
    installation: ExtensionInstallation,
    sink: rtk_testkit::WebhookSink,
    origin: String,
    first: ExtensionPackage,
    second: ExtensionPackage,
}
/// The sink answers 200 unless a case says otherwise, which the module's contract accepts as done.
async fn networked(budgets: Budgets) -> Networked {
    networked_with(budgets, &[200]).await
}
async fn networked_with(budgets: Budgets, completion: &[u16]) -> Networked {
    use rtk_testkit::{TestCa, WebhookSink};
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let origin = origin_of(&sink.url());
    let calls = [("pinned", sink.url(), 4096)];
    let calls: Vec<(&str, &str, u32)> =
        calls.iter().map(|(n, u, l)| (*n, u.as_str(), *l)).collect();
    let first = network_module(&calls, std::slice::from_ref(&origin), b'1', completion);
    let second = network_module(&calls, std::slice::from_ref(&origin), b'2', completion);
    let (e, installation) =
        installed(budgets, vec![first.clone(), second.clone()], &ca, &origin).await;
    Networked {
        e,
        installation,
        sink,
        origin,
        first,
        second,
    }
}
/// A running daemon with the first of `packages` installed and `origin`, vouched for by `ca`,
/// as its one operator-allowed loopback destination.
async fn installed(
    budgets: Budgets,
    packages: Vec<ExtensionPackage>,
    ca: &rtk_testkit::TestCa,
    origin: &str,
) -> (Endpoint, ExtensionInstallation) {
    let state = tempfile::tempdir().unwrap();
    provision_with_network(
        state.path(),
        packages,
        budgets,
        rtkd_core::extension::NetworkProvision {
            ca: vec![ca.cert_der().to_vec()],
            internal: vec![(origin.to_owned(), vec!["127.0.0.1".parse().unwrap()])],
        },
    );
    consent_to_dispatch(state.path()).await;
    let daemon = Daemon::resume(state).await;
    let up = up(&daemon).await;
    let e = Endpoint {
        thread: main_thread(&daemon, up.solo.space).await,
        space: up.solo.space,
        principal: up.principal,
        daemon,
    };
    e.authorize(&[
        "test:run",
        "ext:install",
        "ext:grant:network",
        "ext:grant:output",
    ])
    .await;
    let installation = e.install_namespace("test.net").await;
    (e, installation)
}
impl Endpoint {
    /// A request for `test.net.pinned` and its two one-invocation grants.
    async fn network_call(
        &self,
        installation: &ExtensionInstallation,
        origin: &str,
        tag: u8,
    ) -> (RequestId, Vec<RequestId>) {
        let request = self
            .submit_to("test.net.pinned", tag, serde_json::json!({}))
            .await;
        let grants = self
            .network_grants(installation, origin, tag, request)
            .await;
        (request, grants)
    }
    async fn network_grants(
        &self,
        installation: &ExtensionInstallation,
        origin: &str,
        tag: u8,
        request: RequestId,
    ) -> Vec<RequestId> {
        self.grants_for("test.net.pinned", installation, origin, tag, request)
            .await
    }
    async fn grants_for(
        &self,
        operation: &str,
        installation: &ExtensionInstallation,
        origin: &str,
        tag: u8,
        request: RequestId,
    ) -> Vec<RequestId> {
        let mut grants = Vec::new();
        for (offset, capability) in [
            (
                2,
                ExtensionCapability::Network {
                    origin: origin.to_owned(),
                },
            ),
            (4, ExtensionCapability::Output),
        ] {
            grants.push(
                self.grant(self.grant_request_for(
                    operation,
                    installation,
                    tag + offset,
                    capability,
                    Some(request),
                ))
                .await,
            );
        }
        grants
    }
}
impl Networked {
    async fn call(&self, tag: u8) -> (RequestId, Vec<RequestId>) {
        self.e
            .network_call(&self.installation, &self.origin, tag)
            .await
    }
    async fn swap_to(&self, module: &ExtensionPackage) -> Response<ExtensionSwap> {
        self.e
            .daemon
            .call::<ops::ExtSwap>(&ExtensionSwapRequest {
                space: self.e.space,
                namespace: "test.net".into(),
                module_hash: rtk_crypto::sha256(&module.wasm).to_vec(),
                grants: Vec::new(),
            })
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_waits_for_a_call_in_flight_and_reports_the_effects_it_leaves_unknown() {
    use rtk_testkit::Reply as SinkReply;
    let n = networked(unhurried()).await;

    // A swap issued while a call is mid-effect waits for it instead of cutting it off: the
    // effect completes and is closed by its sequenced result.
    n.sink
        .set_reply(SinkReply::Delay(std::time::Duration::from_secs(4)));
    let (request, grants) = n.call(10).await;
    let (late, late_grants) = n.call(60).await;
    let (invoked, swapped, refused) = tokio::join!(
        n.e.invoke(request, grants),
        async {
            n.sink.wait_for(1, std::time::Duration::from_secs(20)).await;
            n.swap_to(&n.second).await
        },
        async {
            n.sink.wait_for(1, std::time::Duration::from_secs(20)).await;
            // The swap is waiting for the call in flight: nothing new may start under the
            // generation it is about to revoke.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            n.e.invoke(late, late_grants).await
        }
    );
    assert_eq!(
        outcome_of(refused),
        Outcome::Overloaded,
        "a request that arrives during the drain is refused"
    );
    let Reply::Completed { result } = invoked else {
        panic!("the in-flight call must finish: {invoked:?}")
    };
    assert!(result.completion.is_some());
    let swapped = completed(swapped);
    assert!(!swapped.rolled_back);
    assert!(
        swapped.outstanding_effects.is_empty(),
        "the finished effect is not outstanding"
    );

    // An effect whose outcome cannot be told stays in the attempt journal. The swap does not
    // revoke it, and its report names it, whichever generation the call began in.
    n.sink.set_reply(SinkReply::Fail(503));
    let after = Generation(swapped.generation.0);
    let mut at = n.installation.clone();
    at.generation = after;
    let ambiguous =
        n.e.submit_to("test.net.pinned", 40, serde_json::json!({}))
            .await;
    let grants = vec![
        n.e.grant(n.e.grant_request_for(
            "test.net.pinned",
            &at,
            42,
            ExtensionCapability::Network {
                origin: n.origin.clone(),
            },
            Some(ambiguous),
        ))
        .await,
        n.e.grant(n.e.grant_request_for(
            "test.net.pinned",
            &at,
            44,
            ExtensionCapability::Output,
            Some(ambiguous),
        ))
        .await,
    ];
    let unknown = outcome_of(n.e.invoke(ambiguous, grants).await);
    assert!(
        matches!(unknown, Outcome::OutcomeUnknown { .. }),
        "{unknown}"
    );
    let again = completed(n.swap_to(&n.first).await);
    assert_eq!(again.outstanding_effects.len(), 1);
    let attempt = again.outstanding_effects[0].decode().unwrap();
    assert_eq!(attempt.request_id, ambiguous);
}

/// PRD §16.4: partial external effects follow their effect class (§10). A 2xx says the sink
/// accepted the request, and nothing follows about what it did with it (§17.3), so it is
/// completion only where the operation's declared contract says so. Without that contract the
/// effect is `outcome-unknown`, never success (§10.2, P8): it stays in the attempt journal for
/// its reconciler and the next swap names it. With a contract that accepts the same response, the
/// effect is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_response_the_operation_contract_does_not_accept_leaves_the_effect_unknown() {
    use rtk_testkit::Reply as SinkReply;
    let n = networked_with(unhurried(), &[]).await;
    n.sink.set_reply(SinkReply::Fail(202));
    let (request, grants) = n.call(10).await;
    let unknown = outcome_of(n.e.invoke(request, grants).await);
    assert!(
        matches!(unknown, Outcome::OutcomeUnknown { .. }),
        "a 202 with no contract is not completion: {unknown}"
    );
    assert_eq!(n.sink.deliveries().len(), 1, "the call was made once");
    let swapped = completed(n.swap_to(&n.second).await);
    assert_eq!(
        swapped
            .outstanding_effects
            .iter()
            .map(|effect| effect.decode().unwrap().request_id)
            .collect::<Vec<_>>(),
        [request],
        "the unknown effect stays for its reconciler"
    );

    // The same response, under an operation whose contract accepts it, is completion.
    let n = networked_with(unhurried(), &[202]).await;
    n.sink.set_reply(SinkReply::Fail(202));
    let (request, grants) = n.call(10).await;
    let invoked = n.e.invoke(request, grants).await;
    let Reply::Completed { result } = invoked else {
        panic!("the contract accepts a 202 as done: {invoked:?}")
    };
    assert!(result.completion.is_some());
    assert_eq!(n.sink.deliveries().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_invocations_beyond_the_instance_budget_are_refused_with_the_concurrency_axis() {
    use rtk_testkit::Reply as SinkReply;
    let mut budgets = unhurried();
    budgets.instance.concurrency = 2;
    let n = networked(budgets).await;
    n.sink
        .set_reply(SinkReply::Delay(std::time::Duration::from_secs(2)));
    let (first, first_grants) = n.call(10).await;
    let (second, second_grants) = n.call(30).await;
    let (a, b) = tokio::join!(n.e.invoke(first, first_grants), async {
        n.sink.wait_for(1, std::time::Duration::from_secs(20)).await;
        n.e.invoke(second, second_grants).await
    });
    assert!(
        matches!(a, Reply::Completed { .. }),
        "the first call finishes: {a:?}"
    );
    assert_eq!(
        outcome_of(b),
        Outcome::ExtensionBudgetExceeded {
            axis: rtk_types::MeterAxis::Concurrency
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_extension_process_stops_nothing_else_and_returns_under_a_fresh_generation() {
    let mut e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    e.authorize(&ALL_RIGHTS).await;
    let first = e.install().await;
    let grants = e.generation_grants(&first, first.generation, 10).await;
    assert_eq!(counter(e.run_counter(20, grants.clone()).await), 1);

    let daemon = e.daemon.process.as_ref().unwrap().child.id();
    let host = children_of(daemon)
        .into_iter()
        .find(|pid| command_line(*pid).contains("ext-host"))
        .expect("the extension process");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(host as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    // The fault is that one instance's: its next request is refused and the daemon serves on.
    assert_eq!(
        outcome_of(e.run_counter(30, grants).await),
        Outcome::TargetUnavailable
    );
    completed(e.daemon.call::<ops::DaemonStatus>(&Empty {}).await);
    let again = e.install().await;
    assert!(again.generation > first.generation);
    assert_eq!(again.instance, first.instance);

    // Its committed state survived the process, and nothing from before it was carried over.
    let fresh = e.generation_grants(&again, again.generation, 40).await;
    assert_eq!(counter(e.run_counter(50, fresh).await), 2);
    drop(e.daemon.process.take());
}

/// PRD §20: "A reconciliation inbox that lists every `outcome-unknown` effect". The daemon is
/// killed between an external call and the record of how it ended, the one state in which no
/// process can say what happened. The shipped CLI and the local API name the effect with its
/// attempt after a restart, before anything touches it again, and stop naming it once a
/// reconciler settles it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_effect_whose_process_was_killed_before_its_record_waits_in_the_reconciliation_inbox() {
    use rtk_labels::TypedAnswer;
    use rtk_testkit::Reply as SinkReply;
    let mut n = networked(unhurried()).await;
    let inbox = async |daemon: &Daemon| {
        let answer = completed(
            daemon
                .call::<ops::SecurityAnswer>(&SecurityQuestion::OutcomeUnknown { space: None })
                .await,
        );
        assert!(answer.not_established().is_empty(), "{answer:?}");
        let TypedAnswer::OutcomeUnknown(inbox) = answer.answer() else {
            panic!("{answer:?}")
        };
        inbox.clone()
    };
    assert!(inbox(&n.e.daemon).await.effects.is_empty());

    n.sink
        .set_reply(SinkReply::Delay(std::time::Duration::from_secs(20)));
    let (request, grants) = n.call(10).await;
    {
        let invocation = n.e.invoke(request, grants);
        tokio::pin!(invocation);
        tokio::select! {
            reply = &mut invocation => panic!("the call was still open: {reply:?}"),
            () = async {
                n.sink.wait_for(1, std::time::Duration::from_secs(20)).await;
                // While the call runs, it is running and not unknown.
                let running = inbox(&n.e.daemon).await;
                assert_eq!((running.effects.len(), running.in_progress), (0, 1));
                let process = n.e.daemon.process.as_ref().unwrap();
                process.signal(nix::sys::signal::Signal::SIGKILL);
            } => {}
        }
    }
    n.e.daemon.restart().await;

    let found = inbox(&n.e.daemon).await;
    assert_eq!(found.in_progress, 0);
    let [effect] = found.effects.as_slice() else {
        panic!("exactly the killed effect: {found:?}")
    };
    assert_eq!((effect.space, effect.request), (n.e.space, request));
    assert_eq!(effect.operation, "test.net.pinned");
    assert_eq!(effect.effect_class, Some(EffectClass::E3));
    assert_eq!(effect.call_started, Some(true));
    assert!(effect.may_reconcile && !effect.evidence_gap);
    assert_eq!(n.sink.deliveries().len(), 1, "nothing was sent again");

    // `rtk reconcile` lists the same effect, and settles it by the attempt it names.
    let (status, listed) = n.e.daemon.cli(&["reconcile"], None).await;
    assert!(status.success(), "{listed}");
    let listed = &listed["reply"]["result"]["answer"]["outcome-unknown"]["effects"];
    assert_eq!(listed[0]["request"], serde_json::json!(request));
    assert_eq!(listed[0]["attempt"], serde_json::json!(effect.attempt));
    let resolution = serde_json::json!({
        "request": request,
        "attempt": effect.attempt,
        "resolution": rtk_proto::Resolution::ConfirmedDone,
        "note": "the sink shows the delivery",
    })
    .to_string();
    let (_, settled) =
        n.e.daemon
            .cli(&["reconcile", "--args", &resolution], None)
            .await;
    assert_eq!(settled["reply"]["outcome"], "durably-queued", "{settled}");
    assert!(inbox(&n.e.daemon).await.effects.is_empty());
    // Why it was settled so is kept in the space, sealed, where its members read it. The answer
    // says that it is queued: a daemon that ends before it was sent sends it in its next life.
    let given_up = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !noted(&mut n.e, request, "the sink shows the delivery").await {
        assert!(
            std::time::Instant::now() < given_up,
            "the reconciler's note is not dropped"
        );
        n.e.daemon.restart().await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// Whether the space holds `note` as the reason `request` was settled. Ends the daemon to read it.
async fn noted(e: &mut Endpoint, request: RequestId, note: &str) -> bool {
    drop(e.daemon.process.take());
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(e.daemon.state.path())
        .await
        .unwrap();
    let endpoint = runtime.endpoint();
    for entry in endpoint.history(e.space).await.unwrap() {
        if entry.kind == rtk_types::Kind::Control
            && let Ok(held) = endpoint.visible_message(entry.message).await
            && let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) =
                held.payload
            && let Ok(found) = rtk_codec::from_slice::<(RequestId, String)>(&body)
            && found == (request, note.to_owned())
        {
            return true;
        }
    }
    false
}

/// PRD §16.4, §3.5: removing an extension ends its process and takes back what it declared, so
/// that the space no longer counts it among those who receive its content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_extension_is_stopped_and_no_longer_declared() {
    let n = networked(unhurried()).await;
    let declares = async || {
        let declared = n.e.declared().await;
        declared
            .destinations
            .iter()
            .any(|destination| destination.name == n.origin)
    };
    assert!(declares().await);
    let (request, grants) = n.call(10).await;
    let args = serde_json::json!({"space": n.e.space, "namespace": "test.net"}).to_string();
    let (status, removed) =
        n.e.daemon
            .cli(&["ext", "remove", "--args", &args], None)
            .await;
    assert!(status.success(), "{removed}");
    assert_eq!(
        removed["reply"]["result"]["instance"],
        serde_json::json!(n.installation.instance)
    );
    assert!(!declares().await, "what it declared is taken back");
    assert!(matches!(
        n.e.invoke(request, grants).await,
        Reply::Reported { .. }
    ));
    assert!(n.sink.deliveries().is_empty(), "nothing of it runs");
    let (status, again) =
        n.e.daemon
            .cli(&["ext", "remove", "--args", &args], None)
            .await;
    assert!(!status.success());
    assert_eq!(again["reply"]["outcome"], "not-found", "{again}");

    // The operator's module is still there to install, under a new generation.
    let installed = n.e.install_namespace("test.net").await;
    assert!(installed.generation > n.installation.generation);
    assert!(declares().await);
}

/// PRD §11.8: the error-watcher template "fingerprints errors and dispatches defect reports" and
/// "escalates through the owner's role when the same fingerprint keeps recurring". An operator
/// provisions it with the shipped CLI, and the space's owner receives the reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_error_watcher_reports_a_new_error_and_escalates_one_that_recurs() {
    let mut daemon = Daemon::start().await;
    let up = up(&daemon).await;
    let state = daemon.state.path().to_str().unwrap().to_owned();
    let (status, provisioned) = daemon
        .cli(
            &[
                "--state-dir",
                &state,
                "ext",
                "provision",
                "--template",
                "error-watcher",
            ],
            None,
        )
        .await;
    assert!(status.success(), "{provisioned}");
    assert_eq!(provisioned["namespace"], "ratatoskr.error-watcher");
    daemon.restart().await;
    let e = Endpoint {
        thread: main_thread(&daemon, up.solo.space).await,
        space: up.solo.space,
        principal: up.principal,
        daemon,
    };
    e.authorize(&[
        "defect:watch",
        "ext:install",
        "ext:grant:plaintext",
        "ext:grant:output",
        "ext:grant:state",
    ])
    .await;
    let watch = "ratatoskr.error-watcher.watch";
    let installation = e.install_namespace("ratatoskr.error-watcher").await;
    let mut grants = Vec::new();
    for (tag, capability) in [
        (200, ExtensionCapability::Plaintext),
        (202, ExtensionCapability::Output),
        (204, ExtensionCapability::State),
    ] {
        // Standing until they expire: a watcher sees every error, not one.
        grants.push(
            e.grant(e.grant_request_for(watch, &installation, tag, capability, None))
                .await,
        );
    }
    let mut tag = 10;
    let mut seen = async |observed: &str| {
        tag += 2;
        let request = e
            .submit_to(
                watch,
                tag,
                serde_json::json!({
                    "target": "nightly build",
                    "steps": ["cargo build"],
                    "observed": observed,
                    "expected": "the build passes",
                    "severity": "high",
                }),
            )
            .await;
        match e.invoke(request, grants.clone()).await {
            Reply::Completed { result } => result.value.expect("the guest ran"),
            Reply::Reported {
                outcome, reason, ..
            } => panic!("{outcome}: {reason:?}"),
        }
    };
    // The same error at other lines and times is one fingerprint; another code is another.
    assert_eq!(seen("error E0308 at main.rs:10 after 12 s").await, 1);
    assert_eq!(seen("error E0308 at main.rs:7421 after 3 s").await, 2);
    assert_eq!(seen("error E0499 at main.rs:10 after 12 s").await, 1);
    assert_eq!(seen("error E0308 at main.rs:11 after 9 s").await, 3);
    assert_eq!(seen("error E0308 at main.rs:12 after 8 s").await, 4);

    // Read what was sent from the endpoint's own history, once its daemon has stopped.
    let Endpoint {
        mut daemon, space, ..
    } = e;
    drop(daemon.process.take());
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(daemon.state.path())
        .await
        .unwrap();
    let mut reports = Vec::new();
    for entry in runtime.endpoint().history(space).await.unwrap() {
        if entry.kind != rtk_types::Kind::DefectReport {
            continue;
        }
        let message = entry.message;
        let held = runtime.endpoint().visible_message(message).await.unwrap();
        let rtk_proto::Payload::DefectReport(report) = held.payload else {
            panic!("a defect report's payload")
        };
        reports.push(report);
    }
    assert_eq!(
        reports
            .iter()
            .map(|report| report.observed.as_str())
            .collect::<Vec<_>>(),
        [
            "error E0308 at main.rs:10 after 12 s",
            "error E0499 at main.rs:10 after 12 s",
            "error E0308 at main.rs:12 after 8 s (seen 4 times)",
        ]
    );
    for report in &reports {
        assert_eq!(report.target, "nightly build");
        assert_eq!(report.steps, ["cargo build"]);
        assert_eq!(report.expected, "the build passes");
        assert_eq!(report.severity, rtk_proto::Severity::High);
        assert!(report.fingerprint.starts_with("ratatoskr.error-watcher:"));
    }
    assert_eq!(reports[0].fingerprint, reports[2].fingerprint);
    assert_ne!(reports[0].fingerprint, reports[1].fingerprint);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runtime_this_build_lacks_is_capability_absent_not_a_weaker_one() {
    let state = tempfile::tempdir().unwrap();
    provision_runtime(
        state.path(),
        Runtime::Wasmtime,
        vec![package(state_and_output(), ECHO)],
        unhurried(),
        Default::default(),
    );
    let daemon = Daemon::resume(state).await;
    let up = up(&daemon).await;
    let e = Endpoint {
        thread: main_thread(&daemon, up.solo.space).await,
        space: up.solo.space,
        principal: up.principal,
        daemon,
    };
    e.authorize(&ALL_RIGHTS).await;
    let installed = e
        .daemon
        .call::<ops::ExtInstall>(&ExtensionInstallRequest {
            space: e.space,
            namespace: "test.ext".into(),
        })
        .await;
    assert_eq!(outcome_of(installed.reply), Outcome::CapabilityAbsent);
    assert_unproven_runtime(&e.daemon, "wasmtime").await;
}

async fn assert_unproven_runtime(daemon: &Daemon, runtime: &str) {
    let evidence = completed(daemon.call::<ops::Evidence>(&Empty {}).await);
    let host = evidence
        .extension_runtimes
        .iter()
        .find(|host| host.capability == "extension.endpoint")
        .unwrap();
    assert_eq!(host.runtime, runtime);
    assert_eq!(host.evidence, "unproven in this build");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_space_gets_its_own_process_and_a_clean_shutdown_retires_the_declaration() {
    use rtk_labels::inventory::DestinationKind;
    let mut e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    let first_space = e.space;
    e.authorize(&ALL_RIGHTS).await;
    let first = e.install().await;
    let grants = e.generation_grants(&first, first.generation, 10).await;
    assert_eq!(counter(e.run_counter(20, grants).await), 1);

    // A second space is a separate privacy domain: its own process, its own state.
    let second_space = completed(
        e.daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                external_rejoin: false,
                name: "second".into(),
                template: "template.solo".parse().unwrap(),
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                required_capabilities: Vec::new(),
                required_proven: Vec::new(),
                keep_little: false,
                default_burn: None,
                retention: None,
                policy: None,
                profile: Default::default(),
                history_policy: Default::default(),
                archive_custodians: Vec::new(),
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            })
            .await,
    )
    .space;
    e.space = second_space;
    e.thread = main_thread(&e.daemon, second_space).await;
    e.authorize(&ALL_RIGHTS).await;
    let second = e.install().await;
    assert_ne!(second.instance, first.instance);
    let grants = e.generation_grants(&second, second.generation, 30).await;
    assert_eq!(
        counter(e.run_counter(40, grants).await),
        1,
        "the other space's state is not shared"
    );
    let daemon = e.daemon.process.as_ref().unwrap().child.id();
    let hosts = children_of(daemon)
        .into_iter()
        .filter(|pid| command_line(*pid).contains("ext-host"))
        .count();
    assert_eq!(hosts, 2, "one process for each space");

    // A clean shutdown takes the extension out of the member's declaration; a restart does not
    // find it declared before it is installed again.
    e.daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGTERM);
    assert!(e.daemon.process.as_mut().unwrap().wait().await.success());
    e.daemon.restart().await;
    // `up` reattaches the broker; with two solo spaces it may name either.
    up(&e.daemon).await;
    e.space = first_space;
    assert!(
        !e.declared()
            .await
            .destinations
            .iter()
            .any(|d| d.kind == DestinationKind::PlaintextExtension),
        "the retired recipient is no longer declared"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_stops_authorizing_when_it_expires() {
    let e = endpoint(vec![package(state_and_output(), ECHO)], unhurried()).await;
    e.authorize(&ALL_RIGHTS).await;
    let installation = e.install().await;
    let soon = rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_secs(6));
    let mut grants = Vec::new();
    for (tag, capability) in [
        ExtensionCapability::Plaintext,
        ExtensionCapability::Output,
        ExtensionCapability::State,
    ]
    .into_iter()
    .enumerate()
    {
        let mut grant = e.grant_request(&installation, 10 + tag as u8, capability, None);
        grant.expires_at = soon;
        grants.push(e.grant(grant).await);
    }
    assert_eq!(counter(e.run_counter(30, grants.clone()).await), 1);
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    assert_eq!(
        outcome_of(e.run_counter(40, grants).await),
        Outcome::PolicyDenied,
        "an expired grant authorizes nothing"
    );
}

/// §14.9, §16.4. Whoever gave a grant narrows it before it is used. What an operation starts with it
/// then keeps to that, although the operation's own request was never narrowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_narrowed_grant_starts_nothing_beyond_what_is_left_of_it() {
    let n = networked(unhurried()).await;
    let (request, grants) = n.call(10).await;
    let grant = RequestRef {
        space: n.e.space,
        request: grants[0],
    };
    let none = rtk_policy::InheritedConstraints::default()
        .attenuate([rtk_policy::Constraint::NoExternalEffects]);
    let narrowed =
        n.e.daemon
            .call::<ops::RequestConstraintsAdd>(&ConstraintAddRequest {
                space: grant.space,
                request: grant.request,
                additional: Rce::new(&none).unwrap(),
            })
            .await;
    completed(narrowed);
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let held = n.e.daemon.call::<ops::RequestConstraintsGet>(&grant).await;
            if completed(held).decode().unwrap() == none {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the daemon reads its own restriction");
    assert_eq!(
        outcome_of(n.e.invoke(request, grants).await),
        Outcome::PolicyDenied
    );
    assert!(n.sink.deliveries().is_empty());

    // Another grant of the same is as wide as it was given.
    let (request, grants) = n.call(40).await;
    completed_invocation(n.e.invoke(request, grants).await);
    assert_eq!(n.sink.deliveries().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invocation_that_succeeds_beside_a_running_one_still_returns_its_result() {
    let mut slow = operation("test.conc.slow", &["test:run"]);
    slow.export = "slow".into();
    let mut fast = operation("test.conc.fast", &["test:run"]);
    fast.export = "fast".into();
    let mut definition = manifest(Side::Endpoint, [Capability::Timer], vec![slow, fast]);
    definition.namespace = "test.conc".into();
    let module = package(
        definition,
        r#"(module
          (import "rtk" "timer_new" (func $new (param i64 i64 i64) (result i64)))
          (import "rtk" "timer_wait" (func $wait (param i64 i64 i64) (result i64)))
          (memory (export "memory") 1)
          (func (export "slow") (result i32)
            i64.const 1500 i64.const 0 i64.const 0 call $new
            i64.const 0 i64.const 0 call $wait drop
            i32.const 4)
          (func (export "fast") (result i32) i32.const 3)
          (func (export "health_check") (result i32) i32.const 0))"#,
    );
    let mut budgets = unhurried();
    budgets.instance.concurrency = 4;
    let e = endpoint(vec![module], budgets).await;
    e.authorize(&["test:run", "ext:install", "ext:grant:timer"])
        .await;
    let installation = e.install_namespace("test.conc").await;
    let long = e
        .submit_to("test.conc.slow", 10, serde_json::json!({}))
        .await;
    let short = e
        .submit_to("test.conc.fast", 20, serde_json::json!({}))
        .await;
    let timer = e
        .grant(e.grant_request_for(
            "test.conc.slow",
            &installation,
            30,
            ExtensionCapability::Timer,
            Some(long),
        ))
        .await;

    // Both are within the instance's concurrency budget, so both succeed: the second one
    // finishes while the first is still waiting, and that must not cost it its result.
    let (first, second) = tokio::join!(e.invoke(long, vec![timer]), async {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        e.invoke(short, vec![]).await
    });
    let first = match first {
        Reply::Completed { result } => result,
        other => panic!("the long invocation must complete: {other:?}"),
    };
    let second = match second {
        Reply::Completed { result } => result,
        other => panic!("the short invocation must complete beside a running one: {other:?}"),
    };
    assert_eq!((first.value, second.value), (Some(4), Some(3)));
    assert!(first.completion.is_some() && second.completion.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remote_that_answers_late_costs_the_invocation_no_more_than_its_wall_clock() {
    use rtk_testkit::Reply as SinkReply;
    let mut budgets = unhurried();
    budgets.invocation.wall_clock = DurationMs::from_millis(600);
    let n = networked(budgets).await;
    n.sink
        .set_reply(SinkReply::Delay(std::time::Duration::from_secs(6)));
    let (request, grants) = n.call(10).await;
    let started = std::time::Instant::now();
    let outcome = outcome_of(n.e.invoke(request, grants).await);
    let elapsed = started.elapsed();
    // Time blocked in a host call counts against the wall clock (§16.3): the endpoint stops
    // waiting for the remote end when the budget is spent, instead of when the remote answers.
    assert_eq!(
        outcome,
        Outcome::ExtensionBudgetExceeded {
            axis: rtk_types::MeterAxis::WallClock
        }
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "the invocation ended after {elapsed:?}, not when the remote answered"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_effect_stays_reported_by_swaps_through_process_and_daemon_restarts() {
    use rtk_testkit::Reply as SinkReply;
    let mut budgets = unhurried();
    budgets.invocation.wall_clock = DurationMs::from_secs(3);
    let mut n = networked(budgets).await;

    // Two effects begin and neither is known to have finished: one whose answer cannot be told
    // (the remote failed), and one the endpoint stopped waiting for at the wall clock.
    let mut unfinished = Vec::new();
    for (tag, reply, expected) in [
        (
            40,
            SinkReply::Fail(503),
            Outcome::OutcomeUnknown { reason: None },
        ),
        (
            50,
            SinkReply::Delay(std::time::Duration::from_secs(8)),
            Outcome::ExtensionBudgetExceeded {
                axis: rtk_types::MeterAxis::WallClock,
            },
        ),
    ] {
        n.sink.set_reply(reply);
        let (request, grants) = n.call(tag).await;
        let outcome = outcome_of(n.e.invoke(request, grants).await);
        assert!(
            matches!(
                (&outcome, &expected),
                (
                    Outcome::OutcomeUnknown { .. },
                    Outcome::OutcomeUnknown { .. }
                )
            ) || outcome == expected,
            "{outcome}"
        );
        unfinished.push(request);
    }
    n.sink.wait_for(2, std::time::Duration::from_secs(30)).await;

    let named = |swap: &ExtensionSwap| {
        let mut requests: Vec<RequestId> = swap
            .outstanding_effects
            .iter()
            .map(|effect| effect.decode().unwrap().request_id)
            .collect();
        requests.sort();
        requests
    };
    let mut expected = unfinished.clone();
    expected.sort();

    // The extension process is lost. Its replacement runs under a fresh generation and knows
    // nothing of the effects, yet the next swap still names both: they are the endpoint's
    // record and the journal's, not the process's.
    let daemon = n.e.daemon.process.as_ref().unwrap().child.id();
    let host = children_of(daemon)
        .into_iter()
        .find(|pid| command_line(*pid).contains("ext-host"))
        .expect("the extension process");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(host as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let again = n.e.install_namespace("test.net").await;
    assert!(again.generation > n.installation.generation);
    let swapped = completed(n.swap_to(&n.second).await);
    assert!(!swapped.rolled_back);
    assert_eq!(named(&swapped), expected);

    // Nor does the daemon's own restart end them: they stay reported by each later swap, under
    // each later generation, until a reconciler settles them.
    n.e.daemon.restart().await;
    // `up` reattaches the broker the restarted daemon has not started yet.
    assert_eq!(up(&n.e.daemon).await.solo.space, n.e.space);
    n.e.install_namespace("test.net").await;
    let swapped = completed(n.swap_to(&n.first).await);
    assert_eq!(named(&swapped), expected);

    // None of this ran either effect again.
    assert_eq!(n.sink.deliveries().len(), 2);
}
/// One version of a module for the declaration cases. Versions of a namespace share their
/// operation and differ in what they declare: whether they may log to `tracing`, which extra
/// log destination they name, and whether their code is a module at all.
fn declared_version(
    namespace: &str,
    tag: u8,
    log: bool,
    extra_log_destination: Option<&str>,
    wait_ms: u32,
    valid: bool,
) -> ExtensionPackage {
    let mut capabilities = vec![Capability::Timer];
    let mut log_destinations = BTreeSet::new();
    if log {
        capabilities.push(Capability::Log);
        log_destinations.insert("tracing".to_owned());
    }
    log_destinations.extend(extra_log_destination.map(str::to_owned));
    let mut definition = manifest(
        Side::Endpoint,
        capabilities,
        vec![operation(&format!("{namespace}.run"), &["test:run"])],
    );
    definition.namespace = namespace.into();
    definition.log_destinations = log_destinations;
    if !valid {
        return ExtensionPackage::sign(definition, b"not a module".to_vec(), &signer()).unwrap();
    }
    let imports = hosts(if log {
        &["timer_new", "timer_wait", "log"][..]
    } else {
        &["timer_new", "timer_wait"][..]
    });
    let say = if log {
        "i64.const 0 i64.const 5 i64.const 0 call $log drop"
    } else {
        ""
    };
    let mut wasm = wat::parse_str(format!(
        r#"(module {imports} (memory (export "memory") 1) (data (i32.const 0) "hello")
             (func (export "run") (result i32) {say}
               i64.const {wait_ms} i64.const 0 i64.const 0 call $timer_new
               i64.const 0 i64.const 0 call $timer_wait drop
               i32.const 0)
             (func (export "health_check") (result i32) i32.const 0))"#
    ))
    .unwrap();
    wasm.extend_from_slice(&[0, 2, 1, tag]);
    ExtensionPackage::sign(definition, wasm, &signer()).unwrap()
}
fn declared_names(declaration: &rtk_labels::inventory::EgressDeclaration) -> BTreeSet<String> {
    declaration
        .destinations
        .iter()
        .map(|destination| destination.name.clone())
        .collect()
}
impl Endpoint {
    async fn swap_namespace(
        &self,
        namespace: &str,
        module: &ExtensionPackage,
    ) -> Response<ExtensionSwap> {
        self.daemon
            .call::<ops::ExtSwap>(&ExtensionSwapRequest {
                space: self.space,
                namespace: namespace.into(),
                module_hash: rtk_crypto::sha256(&module.wasm).to_vec(),
                grants: Vec::new(),
            })
            .await
    }
}
const DECLARATION_RIGHTS: [&str; 4] = [
    "test:run",
    "ext:install",
    "ext:grant:timer",
    "ext:grant:log",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_keeps_the_old_declaration_until_the_old_generation_is_done_and_restores_it_when_refused()
 {
    let first = declared_version("test.sw", b'1', true, None, 6000, true);
    let second = declared_version("test.sw", b'2', false, None, 1, true);
    // Its manifest asks for one more log destination and its code is not a module.
    let broken = declared_version("test.sw", b'3', true, Some("audit-x"), 1, false);
    let mut budgets = unhurried();
    budgets.invocation.wall_clock = DurationMs::from_secs(15);
    let e = endpoint(vec![first, second.clone(), broken.clone()], budgets).await;
    e.authorize(&DECLARATION_RIGHTS).await;
    let installation = e.install_namespace("test.sw").await;
    assert!(declared_names(&e.declared().await).contains("tracing"));

    // A module the extension process cannot load is refused before anything changes, and what
    // it would have declared is not left behind: the running module's declaration stands.
    assert_eq!(
        outcome_of(e.swap_namespace("test.sw", &broken).await.reply),
        Outcome::Malformed
    );
    let after = declared_names(&e.declared().await);
    assert!(
        after.contains("tracing"),
        "the running module's log destination stands"
    );
    assert!(
        !after.contains("audit-x"),
        "the refused module's destination was retired again"
    );

    // While the old generation's invocation is still running it may log, so the destination
    // it logs to stays declared for as long as it can, and is retired only afterwards.
    let request = e.submit_to("test.sw.run", 10, serde_json::json!({})).await;
    let grants = vec![
        e.grant(e.grant_request_for(
            "test.sw.run",
            &installation,
            14,
            ExtensionCapability::Timer,
            Some(request),
        ))
        .await,
        e.grant(e.grant_request_for(
            "test.sw.run",
            &installation,
            16,
            ExtensionCapability::Log,
            Some(request),
        ))
        .await,
    ];
    // The destination must stay declared for as long as the old generation's request runs.
    // Once it has ended nothing can use the destination, and the swap may retire it at once, so
    // only samples that were taken while the request was still running are judged.
    let ended = std::sync::atomic::AtomicBool::new(false);
    let (invoked, swapped, samples) = tokio::join!(
        async {
            let invoked = e.invoke(request, grants).await;
            ended.store(true, std::sync::atomic::Ordering::SeqCst);
            invoked
        },
        async {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            e.swap_namespace("test.sw", &second).await
        },
        async {
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            let mut samples = Vec::new();
            while !ended.load(std::sync::atomic::Ordering::SeqCst) {
                let declared = declared_names(&e.declared().await).contains("tracing");
                if !ended.load(std::sync::atomic::Ordering::SeqCst) {
                    samples.push(declared);
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            samples
        }
    );
    assert!(
        matches!(invoked, Reply::Completed { .. }),
        "the old generation finishes: {invoked:?}"
    );
    assert!(!completed(swapped).rolled_back);
    assert!(samples.len() >= 2, "sampled during the swap: {samples:?}");
    assert!(
        samples.iter().all(|declared| *declared),
        "the old destination stayed declared while the old generation could still use it: {samples:?}"
    );
    assert!(
        !declared_names(&e.declared().await).contains("tracing"),
        "and was retired once nothing could use it"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_retires_a_destination_only_when_no_other_instance_still_uses_it() {
    let versions = |namespace: &str, tag: u8| {
        (
            declared_version(namespace, tag, true, None, 1, true),
            declared_version(namespace, tag + 1, false, None, 1, true),
        )
    };
    let (a_logs, a_quiet) = versions("test.a", b'1');
    let (b_logs, b_quiet) = versions("test.b", b'3');
    let e = endpoint(
        vec![a_logs, a_quiet.clone(), b_logs, b_quiet.clone()],
        unhurried(),
    )
    .await;
    e.authorize(&DECLARATION_RIGHTS).await;
    e.install_namespace("test.a").await;
    let b = e.install_namespace("test.b").await;
    assert!(declared_names(&e.declared().await).contains("tracing"));

    // One instance stops logging; the other still does, so the destination stays declared,
    // and the other can still export to it.
    assert!(!completed(e.swap_namespace("test.a", &a_quiet).await).rolled_back);
    assert!(
        declared_names(&e.declared().await).contains("tracing"),
        "test.b still logs to it"
    );
    let request = e.submit_to("test.b.run", 10, serde_json::json!({})).await;
    let grant = e
        .grant(e.grant_request_for(
            "test.b.run",
            &b,
            14,
            ExtensionCapability::Log,
            Some(request),
        ))
        .await;
    let timer = e
        .grant(e.grant_request_for(
            "test.b.run",
            &b,
            16,
            ExtensionCapability::Timer,
            Some(request),
        ))
        .await;
    e.ok(request, vec![grant, timer]).await;
    assert!(declared_names(&e.declared().await).contains("tracing"));

    // The last instance to stop retires it.
    assert!(!completed(e.swap_namespace("test.b", &b_quiet).await).rolled_back);
    assert!(
        !declared_names(&e.declared().await).contains("tracing"),
        "nothing uses it any more"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instances_installed_at_once_each_keep_their_own_declaration() {
    let a = declared_version("test.ca", b'1', true, Some("dest-a"), 1, true);
    let b = declared_version("test.cb", b'2', true, Some("dest-b"), 1, true);
    let c = declared_version("test.cc", b'3', true, Some("dest-c"), 1, true);
    let e = endpoint(vec![a, b, c], unhurried()).await;
    e.authorize(&DECLARATION_RIGHTS).await;
    // Their declarations are changes to one signed declaration of this device for the space,
    // so none may be lost to another's.
    let (_, _, _) = tokio::join!(
        e.install_namespace("test.ca"),
        e.install_namespace("test.cb"),
        e.install_namespace("test.cc")
    );
    let names = declared_names(&e.declared().await);
    for destination in ["dest-a", "dest-b", "dest-c", "tracing"] {
        assert!(names.contains(destination), "{destination} in {names:?}");
    }
}

/// The one call of [`network_module`] as an E2 operation, whose outcome the operator says is
/// looked up under `lookup` for `retention` (PRD §10.2, §16.4).
fn e2_module(url: &str, lookup: &str, retention: DurationMs) -> ExtensionPackage {
    let plain = network_module(&[("pinned", url, 4096)], &[origin_of(url)], b'e', &[200]);
    let mut definition = plain.manifest;
    let operation = &mut definition.operations[0];
    operation.effect_class = Some(EffectClass::E2);
    operation.external_retention = Some(retention);
    operation.outcome_lookup = Some(lookup.into());
    ExtensionPackage::sign(definition, plain.wasm, &signer()).unwrap()
}
/// A running daemon with an E2 extension whose one origin is an external system that keeps keys,
/// or one that only claims to.
struct Keyed {
    e: Endpoint,
    installation: ExtensionInstallation,
    fake: rtk_testkit::ExternalFake,
    origin: String,
}
impl Keyed {
    async fn start(
        mode: rtk_testkit::ExternalMode,
        lookup: Option<&str>,
        mut budgets: Budgets,
    ) -> Self {
        // One call can wait for two sends and three lookups.
        budgets.invocation.wall_clock = DurationMs::from_secs(15);
        let ca = rtk_testkit::TestCa::new();
        let fake = rtk_testkit::ExternalFake::start(&ca, mode).await;
        let url = fake.effect_url();
        let origin = origin_of(&url);
        let own = fake.outcome_url("");
        let module = e2_module(&url, lookup.unwrap_or(&own), DurationMs::from_days(30));
        let (e, installation) = installed(budgets, vec![module], &ca, &origin).await;
        Self {
            e,
            installation,
            fake,
            origin,
        }
    }
    async fn call(&self, tag: u8) -> Reply<ExtensionInvocation> {
        let (request, grants) = self
            .e
            .network_call(&self.installation, &self.origin, tag)
            .await;
        self.e.invoke(request, grants).await
    }
    async fn wait_for_unavailable_lookup(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            while self.fake.counts().lookups == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the worker asked during the lookup outage");
    }
    async fn remove_after_pb3(&mut self) -> RequestId {
        // While the old grant is live a normal miss permits the background
        // runner to use its last send. Only expose a miss after removal.
        self.fake.set_lookup_outage(true);
        self.e
            .daemon
            .restart_with_failpoints("executor.pb3=error")
            .await;
        assert_eq!(up(&self.e.daemon).await.solo.space, self.e.space);
        self.installation = self.e.install_namespace("test.net").await;
        let (request, grants) = self
            .e
            .network_call(&self.installation, &self.origin, 10)
            .await;
        assert!(matches!(
            self.e.invoke(request, grants).await,
            Reply::Reported { .. }
        ));
        self.wait_for_unavailable_lookup().await;
        assert_eq!(self.fake.counts().requests, 1);
        let args = serde_json::json!({"space": self.e.space, "namespace": "test.net"}).to_string();
        let (status, removed) = self
            .e
            .daemon
            .cli(&["ext", "remove", "--args", &args], None)
            .await;
        assert!(status.success(), "{removed}");
        assert_eq!(self.fake.counts().requests, 1, "{:?}", self.fake.requests());
        self.fake.set_lookup_outage(false);
        request
    }
    async fn interrupt(&mut self, failpoint: &str) -> RequestId {
        self.e.daemon.restart_with_failpoints(failpoint).await;
        assert_eq!(up(&self.e.daemon).await.solo.space, self.e.space);
        // Restart replaces the extension process. Grants must name the live generation.
        self.installation = self.e.install_namespace("test.net").await;
        let (request, grants) = self
            .e
            .network_call(&self.installation, &self.origin, 10)
            .await;
        assert_eq!(
            outcome_of(self.e.invoke(request, grants).await),
            Outcome::Failed
        );
        self.e.daemon.restart().await;
        assert_eq!(up(&self.e.daemon).await.solo.space, self.e.space);
        request
    }
    async fn result(
        &self,
        request: RequestId,
        expected: rtk_proto::ResultStatus,
        body: &[u8],
    ) -> rtk_types::MessageRef {
        self.result_with_duplicates(request, expected, body, 0)
            .await
    }
    async fn result_with_duplicates(
        &self,
        request: RequestId,
        expected: rtk_proto::ResultStatus,
        body: &[u8],
        duplicates: u64,
    ) -> rtk_types::MessageRef {
        use std::time::Duration;
        let query = RequestRef {
            space: self.e.space,
            request,
        };
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                let detail = completed(self.e.daemon.call::<ops::RequestGet>(&query).await);
                if let Some(ReadableMessage::Readable { message }) = detail.result {
                    assert_eq!(detail.status.state, RequestStateView::OperationallyClosed);
                    assert_eq!(detail.status.result, Some(message.message));
                    assert_eq!(message.thread, self.e.thread);
                    let Some(MessageContent::Result {
                        request: original,
                        status,
                        possible_duplicates,
                        output_unavailable: false,
                        output: ValueView::Opaque { bytes },
                    }) = message.content
                    else {
                        panic!("missing external result")
                    };
                    assert_eq!(original, request);
                    assert_eq!(status, expected);
                    assert_eq!(possible_duplicates, duplicates);
                    assert_eq!(bytes, body);
                    break message.message;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .expect("the original request received its result")
    }
    async fn unknown(&self) -> rtk_labels::ux::UnknownAnswer {
        let answer = completed(
            self.e
                .daemon
                .call::<ops::SecurityAnswer>(&SecurityQuestion::OutcomeUnknown { space: None })
                .await,
        );
        let rtk_labels::TypedAnswer::OutcomeUnknown(inbox) = answer.answer() else {
            panic!("{answer:?}")
        };
        inbox.clone()
    }
}
const KEEPS_KEYS: rtk_testkit::ExternalMode = rtk_testkit::ExternalMode::Conforming {
    retention: std::time::Duration::from_secs(3600),
};

/// The first send names the effect even when the system rejected it before acting.
fn effect_key(requests: &[rtk_testkit::ExternalRequest]) -> &str {
    let Some(rtk_testkit::ExternalRequest::Send(Some(key))) = requests.first() else {
        panic!("expected a keyed send: {requests:?}");
    };
    assert!(!key.is_empty());
    key
}

fn assert_redrive(requests: &[rtk_testkit::ExternalRequest]) {
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    let key = effect_key(requests);
    assert!(
        matches!(requests, [Send(_), Lookup(found), Send(Some(again)), ..]
        if found == key && again == key),
        "{requests:?}"
    );
}

/// PRD §10.2, §16.4: an extension's E2 effect whose answer was lost is looked up by its key, and
/// sent again under the same key only when the system says that it never acted on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_whose_answer_was_lost_is_looked_up_and_happens_once() {
    use rtk_testkit::Disposition;
    let k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;

    let mut request = send_request(k.e.space, k.e.thread, 10);
    request.operation = "test.net.pinned".into();
    request.args = serde_json::json!({});
    let preview = completed(
        k.e.daemon
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Request(request),
                cached_only: true,
            })
            .await,
    );
    assert_eq!(preview.effect, EffectClass::E2);
    assert!(k.fake.requests().is_empty());

    // The system acted and answered with an error: the lookup finds it, and nothing is sent again.
    k.fake.queue(Disposition::FailAfter(503));
    let found = match k.call(10).await {
        Reply::Completed { result } => result,
        Reply::Reported { outcome, .. } => panic!("the lookup shows the effect: {outcome}"),
    };
    assert!(found.completion.is_some(), "the request has its result");
    assert_eq!(found.output[0].bytes, br#"{"outcome":1}"#);
    let counts = k.fake.counts();
    assert_eq!((counts.requests, counts.performed), (1, 1));
    assert_eq!(counts.lookups, 1);
    let first = k.fake.requests();
    assert_eq!(
        first[1],
        rtk_testkit::ExternalRequest::Lookup(effect_key(&first).to_owned())
    );

    // The system failed before it acted: the lookup says so, and the second send does it.
    k.fake.queue(Disposition::FailBefore(503));
    completed_invocation(k.call(20).await);
    let counts = k.fake.counts();
    assert_eq!((counts.requests, counts.performed), (3, 2));
    let all = k.fake.requests();
    let retry = &all[first.len()..];
    assert_redrive(retry);
    assert_ne!(effect_key(retry), effect_key(&first));
    assert_eq!((counts.duplicates, counts.replayed), (0, 0));
    assert!(k.unknown().await.effects.is_empty());
}

/// PRD §10.2: a second send that the system refuses says nothing about the first, which may still
/// be on its way. Nobody is told that the effect did not happen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_whose_second_send_is_refused_stays_unknown() {
    use rtk_testkit::Disposition;
    let k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    k.fake.queue(Disposition::FailBefore(503));
    k.fake.queue(Disposition::FailBefore(403));
    let outcome = outcome_of(k.call(10).await);
    assert!(
        matches!(outcome, Outcome::OutcomeUnknown { .. }),
        "{outcome}"
    );
    assert_eq!(k.fake.counts().requests, 2);
    let inbox = k.unknown().await;
    assert_eq!(inbox.effects.len(), 1, "{inbox:?}");

    // Refused at the first send, it certainly did not happen, and nobody has to look into it.
    k.fake.queue(Disposition::FailBefore(403));
    let prior = k.fake.requests();
    assert_redrive(&prior);
    assert_eq!(outcome_of(k.call(20).await), Outcome::Failed);
    let all = k.fake.requests();
    let refused = &all[prior.len()..];
    assert_ne!(effect_key(refused), effect_key(&prior));
    assert_eq!(refused.len(), 1);
    assert_eq!(k.fake.counts().requests, 3);
    assert_eq!(k.unknown().await.effects.len(), 1);
}

/// PRD §10.2, §16.4: the capability to send ends with the invocation. The same request invoked again
/// under fresh grants looks first, and then sends under the same key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_left_open_is_finished_by_invoking_its_request_again() {
    use rtk_testkit::Disposition;
    let k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    for _ in 0..rtk_wasm::E2_SENDS {
        k.fake.queue(Disposition::FailBefore(503));
    }
    let (request, grants) = k.e.network_call(&k.installation, &k.origin, 10).await;
    let open = outcome_of(k.e.invoke(request, grants.clone()).await);
    assert!(matches!(open, Outcome::OutcomeUnknown { .. }), "{open}");
    assert_eq!(k.fake.counts().performed, 0);

    // The grants of the first invocation are spent.
    assert_eq!(
        outcome_of(k.e.invoke(request, grants).await),
        Outcome::PolicyDenied
    );
    let sends = u64::from(rtk_wasm::E2_SENDS);
    assert_eq!(k.fake.counts().requests, sends);

    let prior = k.fake.requests();
    assert_redrive(&prior);
    let fresh =
        k.e.network_grants(&k.installation, &k.origin, 20, request)
            .await;
    completed_invocation(k.e.invoke(request, fresh).await);
    let counts = k.fake.counts();
    assert_eq!((counts.requests, counts.performed), (sends + 1, 1));
    let all = k.fake.requests();
    let key = effect_key(&prior);
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    assert!(
        matches!(&all[prior.len()..], [Lookup(found), Send(Some(again)), ..]
        if found == key && again == key),
        "{all:?}"
    );
    assert!(k.unknown().await.effects.is_empty());
}
fn completed_invocation(reply: Reply<ExtensionInvocation>) {
    match reply {
        Reply::Completed { .. } => {}
        Reply::Reported { outcome, .. } => panic!("invocation refused: {outcome}"),
    }
}

/// PRD §10.2, §10.6: a daemon that died during an E2 call asks the system what became of it, and
/// settles the effect without sending it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_cut_off_by_a_crash_is_settled_by_its_key_and_not_sent_again() {
    use std::time::Duration;
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    k.fake
        .queue(rtk_testkit::Disposition::DelayAfter(Duration::from_secs(
            25,
        )));
    let (request, grants) = k.e.network_call(&k.installation, &k.origin, 10).await;
    {
        let call = k.e.invoke(request, grants);
        tokio::pin!(call);
        tokio::select! {
            reply = &mut call => panic!("the call was still open: {reply:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(30), k.fake.wait_for_performed(1))
                    .await
                    .expect("the effect happened");
                let process = k.e.daemon.process.as_ref().unwrap();
                process.signal(nix::sys::signal::Signal::SIGKILL);
            } => {}
        }
    }
    assert_eq!(k.fake.counts().lookups, 0);
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);

    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let inbox = k.unknown().await;
            if k.fake.counts().lookups > 0 && inbox.effects.is_empty() && inbox.in_progress == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("the daemon asks and settles the effect by itself");
    let status = rtk_proto::ResultStatus::Completed;
    let result = k.result(request, status.clone(), br#"{"outcome":1}"#).await;
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    assert_eq!(k.result(request, status, br#"{"outcome":1}"#).await, result);
    let counts = k.fake.counts();
    assert_eq!((counts.requests, counts.performed), (1, 1));
}

/// Lose the daemon after the keyed effect and lose its sequencer before
/// any lookup. The question and the eventual result need the new route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_extension_is_settled_only_once_after_succession() {
    interrupted_extension(common::Backend::Sqlite, false, false, KEEPS_KEYS).await;
}

/// After another member wrote past the executor's last checked position
/// the old journal and the original outside key still identify the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_appointment_checks_the_original_effect_once_after_restart() {
    interrupted_extension(common::Backend::Sqlite, true, false, KEEPS_KEYS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_fresh_appointment_checks_the_original_effect_after_opening() {
    interrupted_extension(common::Backend::Postgres, true, false, KEEPS_KEYS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_appointment_with_a_missing_outside_receipt_cannot_justify_repeating_the_action() {
    interrupted_extension(
        common::Backend::Sqlite,
        true,
        false,
        rtk_testkit::ExternalMode::NonConforming,
    )
    .await;
}

/// The outside system keeps no key for this call, so nobody can look it up (E3). It counts as
/// unknown after the move, and only a person's separate decision settles it at the new server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_settles_an_outside_action_of_the_lost_server_at_the_new_one() {
    interrupted_extension(common::Backend::Sqlite, true, true, KEEPS_KEYS).await;
}

// A live preflight waits for the receiver to apply the sequencer's
// current head. Only the read may repeat, never the grant or the effect.
async fn catch_up(executor: &Endpoint) {
    let preview = PreflightRequest {
        action: PreflightAction::Request(send_request(executor.space, executor.thread, 77)),
        cached_only: false,
    };
    succession::until("the executor has the current group history", async || {
        !completed(executor.daemon.call::<ops::Preflight>(&preview).await).cached_only
    })
    .await;
}

async fn interrupted_extension(
    backend: common::Backend,
    fresh: bool,
    once: bool,
    mode: rtk_testkit::ExternalMode,
) {
    use std::{fs, time::Duration};
    use succession::{approve, done, group, replacement_config};
    let Some(env) = common::Env::new(backend).await else {
        return;
    };
    let missing = matches!(mode, rtk_testkit::ExternalMode::NonConforming);
    let (mut people, mut old, remote) = if fresh && !missing {
        provisioned::recovery_team(&env).await
    } else {
        provisioned::moderated_team(&env, &["", ""], 0).await
    };
    let mut daemon = people.remove(0);
    let key = provisioned::device_key(&mut daemon).await;
    let mut returning = Vec::new();
    for member in people.iter_mut().skip(1) {
        let key = provisioned::device_key(member).await;
        let id = succession::up(member, &remote).await;
        returning.push((id.principal, id.device, key));
    }
    let fake = rtk_testkit::ExternalFake::start(&env.ca, mode).await;
    let url = fake.effect_url();
    let origin = origin_of(&url);
    let mut budgets = Budgets::default();
    budgets.invocation.wall_clock = DurationMs::from_secs(15);
    provision_with_network(
        daemon.state.path(),
        vec![if once {
            network_module(&[("pinned", &url, 4096)], &[origin_of(&url)], b'e', &[200])
        } else {
            e2_module(&url, &fake.outcome_url(""), DurationMs::from_days(30))
        }],
        budgets,
        rtkd_core::extension::NetworkProvision {
            ca: vec![env.ca.cert_der().to_vec()],
            internal: vec![(origin.clone(), vec!["127.0.0.1".parse().unwrap()])],
        },
    );
    daemon.restart().await;
    let owner = succession::up(&daemon, &remote).await;
    let space = group(&daemon).await;
    let name = space.to_string();
    let e = Endpoint {
        thread: main_thread(&daemon, space).await,
        space,
        principal: owner.principal,
        daemon,
    };
    // Creation can finish before the receiver applies the founding policy.
    catch_up(&e).await;
    e.authorize(&[
        "test:run",
        "ext:install",
        "ext:grant:network",
        "ext:grant:output",
    ])
    .await;
    let last_writer = if fresh {
        let key = provisioned::device_key(&mut people[0]).await;
        let who = succession::up(&people[0], &remote).await;
        for member in &people {
            succession::join_group(&e.daemon, member, space).await;
        }
        Some((key, who.device))
    } else {
        None
    };
    let (state, config, _) = replacement_config(&env, &remote);
    let path = config.to_str().unwrap();
    let (_, candidate) = e
        .daemon
        .cli(&["operator", "succession", "--config", path], None)
        .await;
    let broker = candidate["broker"].as_str().unwrap();
    // The group has one administrator. Naming the operator does not give
    // the operator that administrator's vote.
    done(&e.daemon, &["space", "successors", &name, "--name", broker]).await;
    // The declaration belongs to the generation that names the replacement.
    let installation = e.install_namespace("test.net").await;
    let mut k = Keyed {
        e,
        installation,
        fake,
        origin,
    };
    k.fake
        .queue(rtk_testkit::Disposition::DelayAfter(Duration::from_secs(
            25,
        )));
    let (request, grants) = k.e.network_call(&k.installation, &k.origin, 10).await;
    {
        let call = k.e.invoke(request, grants);
        tokio::pin!(call);
        tokio::select! {
            reply = &mut call => panic!("the call was still open: {reply:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(30), k.fake.wait_for_performed(1)).await.unwrap();
                // Fix the common point *after* the sealed attempt copies
                // and before this invocation has received any result. All
                // remaining work after this marker is on the other side of
                // the cut. Do not guess what a withheld control did.
                if let Some((signer, device)) = &last_writer {
                    succession::send_after_growth(&people[0], signer, *device, &name, "call in progress").await;
                    succession::receives(&k.e.daemon, "call in progress").await;
                } else {
                    // The broker accepted the attempt controls before the call,
                    // but this sole voter also needs to have read them all.
                    catch_up(&k.e).await;
                }
                k.e.daemon.process.as_ref().unwrap().signal(nix::sys::signal::Signal::SIGKILL);
            } => {}
        }
    }
    assert!(!k.e.daemon.process.as_mut().unwrap().wait().await.success());
    if let Some((key, device)) = last_writer {
        succession::send_after_growth(
            &people[0],
            &key,
            device,
            &name,
            "after the executor stopped",
        )
        .await;
        for member in people.iter().skip(1) {
            succession::receives(member, "after the executor stopped").await;
        }
    }
    support::wait_for_audit(&state, space).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    if fresh && !missing {
        succession::separate_home(&env, &state).await;
    } else {
        fs::remove_file(state.join("broker.seed")).unwrap();
    }
    k.e.daemon.restart().await;
    let (_, offer) =
        k.e.daemon
            .cli(
                &["operator", "succession", "--config", path, "--space", &name],
                None,
            )
            .await;
    if fresh {
        use serde_json::json;
        use succession::recovery_step;
        let daemon = &mut k.e.daemon;
        assert!(offer["offer"].is_string(), "inspection: {offer}");
        let report = recovery_step(daemon, json!({"step":"history","offer":offer["offer"]})).await;
        assert_eq!(report["status"], "completed", "{report}");
        let mut members = vec![owner.principal];
        members.extend(returning.iter().map(|(person, _, _)| *person));
        let appoint = json!({"step":"appoint","offer":offer["offer"],"reports":[report["result"]["handovers"][0]["text"]],"members":members});
        let draft = recovery_step(daemon, appoint.clone()).await;
        assert_eq!(draft["status"], "completed", "{draft}");
        assert!(draft["result"]["proposal"].is_null(), "{draft}");
        let agree = json!({"step":"agree","certificate":draft["result"]["handovers"][0]["text"]});
        let ask = recovery_step(daemon, agree.clone()).await;
        succession::separated(daemon, &key, owner.device, &ask["result"]["proposal"]).await;
        let agreement = recovery_step(daemon, agree.clone()).await;
        let mut signatures = vec![agreement["result"]["handovers"][0]["text"].clone()];
        for (member, (_, device, signer)) in people.iter_mut().skip(1).zip(&returning) {
            let ask = recovery_step(member, agree.clone()).await;
            assert_eq!(ask["status"], "completed", "{ask}");
            succession::separated(member, signer, *device, &ask["result"]["proposal"]).await;
            let signed = recovery_step(member, agree.clone()).await;
            signatures.push(signed["result"]["handovers"][0]["text"].clone());
        }
        let mut appoint = appoint;
        appoint["agreements"] = json!(signatures);
        let pending = recovery_step(daemon, appoint.clone()).await;
        assert_eq!(pending["status"], "completed", "{pending}");
        succession::separated(daemon, &key, owner.device, &pending["result"]["proposal"]).await;
        let ballot = recovery_step(daemon, appoint).await;
        let cert = recovery_step(daemon,json!({"step":"certify","offer":offer["offer"],"ballots":[ballot["result"]["handovers"][0]["text"]]})).await;
        let file = env.path("appointment.json");
        fs::write(&file, json!({"reply":cert}).to_string()).unwrap();
        let (_, inspected) = daemon
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    path,
                    "--appointment",
                    file.to_str().unwrap(),
                ],
                None,
            )
            .await;
        let review =
            json!({"step":"reconcile","space":space,"request":request,"work":inspected["work"]});
        assert_eq!(k.fake.counts().lookups, 0);
        assert_eq!(inspected["actions"][0]["space"], json!(space));
        assert_eq!(inspected["actions"][0]["request"], json!(request));
        assert_eq!(inspected["actions"][0]["epoch"], 0);
        assert_eq!(inspected["actions"][0]["review"], "outcome-unknown");
        // SQLite observes the receipt before activation. PostgreSQL
        // first looks it up after the new conversation is already live.
        let checks = if once || backend == common::Backend::Postgres {
            0
        } else {
            2
        };
        for repetition in 0..checks {
            daemon.restart().await;
            let result = recovery_step(daemon, review.clone()).await;
            if missing {
                assert_eq!(result["outcome"], "outcome-unknown", "{result}");
                assert!(result["reason"].as_str().unwrap().contains("Do not repeat"));
            } else {
                assert_eq!(
                    result["result"]["space"],
                    json!(space),
                    "check {repetition}, lookups {}: {result}",
                    k.fake.counts().lookups
                );
            }
            let calls = k.fake.requests();
            assert_eq!(calls.len(), if missing { 2 + repetition } else { 2 });
            assert!(calls[1..].iter().all(|call|matches!(call,rtk_testkit::ExternalRequest::Lookup(found) if found==effect_key(&calls))));
            assert_eq!(k.fake.counts().performed, 1);
        }
        if !missing {
            // After activation only the settlement operation can use the
            // retired journal. A lost reply must not repeat even the lookup.
            let certificate = &cert["result"]["handovers"][0]["text"];
            let assemble =
                json!({"step":"assemble","certificate":certificate,"agreements":signatures});
            let all = recovery_step(daemon, assemble.clone()).await;
            assert_eq!(all["status"], "completed", "{all}");
            for member in people.iter().skip(1) {
                let copy = recovery_step(member, assemble.clone()).await;
                assert_eq!(
                    copy["result"]["handovers"][0]["text"], all["result"]["handovers"][0]["text"],
                    "{copy}"
                );
            }
            fs::write(&file, json!({"reply":all}).to_string()).unwrap();
            let (_, list) = daemon
                .cli(
                    &[
                        "operator",
                        "succession",
                        "--config",
                        path,
                        "--agreements",
                        file.to_str().unwrap(),
                    ],
                    None,
                )
                .await;
            let dest = &list["agreed_destination"];
            assert_eq!(dest, &inspected["destination"], "{list}");
            let invitations =
                recovery_step(daemon, json!({"step":"invitations","space":dest})).await;
            let letters = invitations["result"]["handovers"].as_array().unwrap();
            assert_eq!(letters.len(), 2);
            let mut answers = Vec::new();
            for (member, (principal, _, _)) in people.iter_mut().skip(1).zip(&returning) {
                let letter = letters
                    .iter()
                    .find(|l| l["to"] == json!(principal))
                    .unwrap();
                let offer = recovery_step(
                    member,
                    json!({"step":"consent","invitation":letter["text"]}),
                )
                .await;
                assert_eq!(offer["status"], "completed", "{offer}");
                answers.push((*principal, offer["result"]["handovers"][0]["text"].clone()));
            }
            drop(people[2].process.take());
            let _home = succession::home_service(&env, daemon, 0).await;
            let opened = succession::open_after_stops(daemon, &name, dest, &file, path).await;
            let (initial, _, _) =
                support::Process::broker(&config, &env.path("captures"), None, false).await;
            let mut welcomes = Vec::new();
            for (index, (principal, answer)) in answers.into_iter().enumerate() {
                let point = if index == 0 {
                    "succession.admission_saved"
                } else {
                    "succession.admission_applied"
                };
                let welcome =
                    succession::admit_after_stop(daemon, principal, answer, Some(point)).await;
                welcomes.push((principal, welcome));
            }
            let [(peer, early), (agent, late)] = welcomes.as_slice() else {
                panic!("expected two Welcomes");
            };
            let enter = json!({"step":"enter","welcome":early,"receipt":opened["receipt"]});
            let joined = recovery_step(&people[1], enter.clone()).await;
            assert_eq!(&joined["result"]["space"], dest, "{joined}");
            drop(initial);
            let (mut replacement, _, _) = support::Process::broker_at(
                &config,
                &env.path("captures"),
                (!once).then_some("succession.settlement_applied=crash"),
                false,
                succession::THREE_DAYS,
            )
            .await;
            daemon.restart_at(succession::THREE_DAYS).await;
            people[1].restart_at(succession::THREE_DAYS).await;
            assert_eq!(joined, recovery_step(&people[1], enter).await);
            succession::no_admin(&people[1], dest.as_str().unwrap(), *peer).await;
            people[2].restart_at(succession::THREE_DAYS).await;
            let enter = json!({"step":"enter","welcome":late,"receipt":opened["receipt"]});
            let joined = recovery_step(&people[2], enter.clone()).await;
            assert_eq!(&joined["result"]["space"], dest, "{joined}");
            people[2].restart().await;
            assert_eq!(joined, recovery_step(&people[2], enter).await);
            succession::no_admin(&people[2], dest.as_str().unwrap(), *agent).await;
            let name = dest.as_str().unwrap();
            succession::send_after_growth(
                &people[1],
                &returning[0].2,
                returning[0].1,
                name,
                "work continues",
            )
            .await;
            succession::receives(&people[2], "work continues").await;
            succession::send_once(&people[2], name, "the agent is back").await;
            succession::receives(daemon, "the agent is back").await;
            // Neither activation nor the first exchange in the new space
            // may do the lookup on behalf of the retired executor.
            assert_eq!(
                k.fake.counts().lookups,
                u64::from(!once && backend == common::Backend::Sqlite)
            );
            if once {
                let action = &inspected["actions"][0];
                assert_eq!(action["class"], json!(EffectClass::E3));
                let resolve = json!({
                    "step":"resolve-attempt", "space":space, "request":request,
                    "attempt":action["attempt"], "resolution":"confirmed-done",
                    "work":inspected["work"]
                });
                let ask = recovery_step(daemon, resolve.clone()).await;
                assert_eq!(ask["outcome"], "ceremony-required", "{ask}");
                let (shown, settled) =
                    succession::decided(daemon, &key, owner.device, &ask["proposal_id"]).await;
                assert!(shown.contains(&request.to_string()), "{shown}");
                assert_eq!(settled["outcome"], "durably-queued", "{settled}");
                daemon.restart().await;
                // Asking again after an interruption brings the same decision and its receipt.
                let same = recovery_step(daemon, resolve.clone()).await;
                assert!(same["result"]["handovers"][0]["text"].is_string(), "{same}");
                let mut other = resolve;
                other["resolution"] = json!("abandoned");
                let again = recovery_step(daemon, other).await;
                assert_eq!(again["outcome"], "cas-conflict", "{again}");
                let reason = again["reason"].as_str().unwrap();
                assert!(reason.contains("already settled"), "{again}");
                let counts = k.fake.counts();
                assert_eq!(
                    (counts.requests, counts.performed, counts.lookups),
                    (1, 1, 0)
                );
                return;
            }
            let mut refused = serde_json::Value::Null;
            succession::until("the retired journal commits before the reply", async || {
                let reply = recovery_step(daemon, review.clone()).await;
                if reply["status"] == "reported" && refused != reply["outcome"] {
                    refused = reply["outcome"].clone();
                    eprintln!("Waiting for settlement: {refused} {}", reply["reason"]);
                }
                replacement.child.try_wait().unwrap().is_some()
            })
            .await;
            assert!(
                String::from_utf8_lossy(&replacement.stderr())
                    .contains("succession.settlement_applied: crash")
            );
            drop(replacement);
            let (_replacement, _, _) = support::Process::broker_at(
                &config,
                &env.path("captures"),
                None,
                false,
                succession::THREE_DAYS,
            )
            .await;
            let mut first = serde_json::Value::Null;
            for _ in 0..2 {
                daemon.restart().await;
                let mut answer = serde_json::Value::Null;
                succession::until("same journal receipt", async || {
                    let reply = recovery_step(daemon, review.clone()).await;
                    if reply["status"] == "reported" && answer["outcome"] != reply["outcome"] {
                        eprintln!(
                            "Waiting for the receipt: {} {}",
                            reply["outcome"], reply["reason"]
                        );
                    }
                    answer = reply;
                    answer["result"]["handovers"][0]["text"].is_string()
                })
                .await;
                assert_eq!(answer["result"]["space"], json!(space));
                if !first.is_null() {
                    assert_eq!(first, answer);
                }
                first = answer;
            }
            let calls = k.fake.requests();
            let key = effect_key(&calls);
            assert!(matches!(
                calls.as_slice(),
                [rtk_testkit::ExternalRequest::Send(_), rtk_testkit::ExternalRequest::Lookup(found)]
                    if found == key
            ));
            let counts = k.fake.counts();
            assert_eq!(
                (counts.requests, counts.performed, counts.lookups),
                (1, 1, 1)
            );
        }
        return;
    }
    let file = env.path("offer.json");
    fs::write(&file, serde_json::to_vec(&offer).unwrap()).unwrap();
    let ballot = approve(
        &k.e.daemon,
        &key,
        owner.device,
        &name,
        file.to_str().unwrap(),
        &offer,
    )
    .await;
    assert_eq!(k.fake.counts().lookups, 0);
    let vote = env.path("vote.json");
    fs::write(&vote, serde_json::to_vec(&ballot).unwrap()).unwrap();
    let (_, installed) =
        k.e.daemon
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    path,
                    "--vote",
                    vote.to_str().unwrap(),
                ],
                None,
            )
            .await;
    assert_eq!(installed["installed"], true, "{installed}");
    // A stopped daemon must start its own reconciler when only the
    // appointed route survives. No command or manual retry after startup
    // may be needed to make the first lookup.
    drop(k.e.daemon.process.take());
    let (_replacement, _, _) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    k.e.daemon.restart_without_requests();
    let seen = tokio::time::timeout(Duration::from_secs(240), async {
        while k.fake.counts().lookups == 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;
    let (_, route) = k.e.daemon.cli(&["space", "successors", &name], None).await;
    assert_eq!(route["reply"]["result"]["current"], broker, "{route}");
    if seen.is_err() {
        let inbox = k.unknown().await;
        let detail = completed(
            k.e.daemon
                .call::<ops::RequestGet>(&RequestRef { space, request })
                .await,
        );
        panic!(
            "the executor did not look up the existing key. State {:?}, open calls {}, gap and permission {:?}",
            detail.status.state,
            inbox.effects.len(),
            inbox
                .effects
                .iter()
                .map(|e| (e.evidence_gap, e.may_reconcile, e.call_started))
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(k.fake.counts().requests, 1);
    let status = rtk_proto::ResultStatus::Completed;
    let result = k.result(request, status.clone(), br#"{"outcome":1}"#).await;
    k.e.daemon.restart().await;
    assert_eq!(k.result(request, status, br#"{"outcome":1}"#).await, result);
    let counts = k.fake.counts();
    assert!(counts.lookups > 0);
    assert_eq!((counts.requests, counts.performed), (1, 1));
    let calls = k.fake.requests();
    let original = effect_key(&calls);
    assert!(
        calls[1..].iter().all(|call| matches!(call,
        rtk_testkit::ExternalRequest::Lookup(key) if key == original)),
        "{calls:?}"
    );
}

/// PB4 is after the outcome acknowledgement but before the result is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_interrupted_after_its_outcome_only_needs_the_result() {
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    let request = k.interrupt("executor.pb4=error").await;
    k.result(
        request,
        rtk_proto::ResultStatus::Completed,
        br#"{"outcome":1}"#,
    )
    .await;
    let counts = k.fake.counts();
    assert_eq!(
        (counts.requests, counts.performed, counts.lookups),
        (1, 1, 0)
    );
}

/// PB2 is after the journal acknowledgement and before the one-call permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_interrupted_before_start_continues_after_lookup() {
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    let request = k.interrupt("executor.pb2=error").await;
    k.result(
        request,
        rtk_proto::ResultStatus::Completed,
        br#"{"outcome":1}"#,
    )
    .await;
    assert!(k.fake.counts().lookups > 0);
    assert_eq!(k.fake.counts().requests, 1);
    assert!(k.unknown().await.effects.is_empty());
}

/// A crash after a transient failure spends the first permit even if
/// the guest never saw a response. Only one more POST is prepaid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_e2_resumes_the_original_post_under_the_same_key() {
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    k.e.daemon
        .restart_with_failpoints("executor.pb3=error")
        .await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    k.installation = k.e.install_namespace("test.net").await;
    k.fake.set_lookup_outage(true);
    k.fake.queue(rtk_testkit::Disposition::FailBefore(503));
    let (request, grants) = k.e.network_call(&k.installation, &k.origin, 10).await;
    assert!(matches!(
        k.e.invoke(request, grants).await,
        Reply::Reported { .. }
    ));
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    let fresh = k.e.install_namespace("test.net").await;
    assert!(fresh.generation > k.installation.generation);
    k.wait_for_unavailable_lookup().await;
    let restored = k.fake.set_lookup_outage(false);
    k.result_with_duplicates(
        request,
        rtk_proto::ResultStatus::Completed,
        br#"{"outcome":1}"#,
        1,
    )
    .await;
    // The worker can poll more than once during the forced lookup outage.
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    let requests = k.fake.requests();
    let key = effect_key(&requests);
    let same_lookup =
        |event: &rtk_testkit::ExternalRequest| matches!(event, Lookup(found) if found == key);
    assert!(restored > 1 && requests[1..restored].iter().all(same_lookup));
    let after = &requests[restored..];
    let polls = after.iter().take_while(|event| same_lookup(event)).count();
    assert!(polls > 0 && matches!(after.get(polls),Some(Send(Some(again))) if again == key));
    assert_eq!(
        (k.fake.counts().requests, k.fake.counts().performed),
        (2, 1)
    );
}

/// §10.4 and §21.3. A new guest gets its own generation and grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_invocation_can_look_up_the_same_call_and_reports_a_forgotten_key() {
    let mut k = Keyed::start(
        rtk_testkit::ExternalMode::NonConforming,
        None,
        Budgets::default(),
    )
    .await;
    let request = k.remove_after_pb3().await;
    assert_eq!(k.fake.counts().performed, 1);
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    let next = k.e.install_namespace("test.net").await;
    assert!(next.generation > k.installation.generation);
    let grants = k.e.network_grants(&next, &k.origin, 20, request).await;
    let before = k.fake.requests();
    assert_eq!(k.fake.counts().requests, 1, "{before:?}");
    completed_invocation(k.e.invoke(request, grants).await);
    let history = k.fake.requests();
    let key = effect_key(&before);
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    assert!(
        matches!(history.get(before.len()), Some(Lookup(found)) if found == key),
        "{history:?}"
    );
    assert!(
        history.iter().all(|request| match request {
            Lookup(found) | Send(Some(found)) => found == key,
            Send(None) => false,
        }),
        "{history:?}"
    );
    assert_eq!(k.fake.counts().requests, 2, "{history:?}");
    assert_eq!(k.fake.counts().duplicates, 1, "{history:?}");
    k.result_with_duplicates(
        request,
        rtk_proto::ResultStatus::Completed,
        br#"{"outcome":2}"#,
        1,
    )
    .await;
}

/// §16.4. A removed instance may still be asked about, but a miss
/// cannot authorize another send, even across a daemon restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_an_interrupted_e2_extension_allows_lookup_only() {
    use std::time::Duration;
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    k.fake.queue(rtk_testkit::Disposition::FailBefore(503));
    k.remove_after_pb3().await;
    let before = k.fake.counts().lookups;
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    tokio::time::timeout(Duration::from_secs(120), async {
        while k.fake.counts().lookups < before + 2 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the open key is still checked");
    assert_eq!(
        (k.fake.counts().requests, k.fake.counts().performed),
        (1, 0)
    );
    // While a look-up runs, the effect counts as in progress. It is never missing.
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let inbox = k.unknown().await;
            assert_eq!(inbox.effects.len() as u64 + inbox.in_progress, 1);
            if inbox.in_progress == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the effect waits for a decision between two look-ups");
}

/// A missing key alone permits a same-key retry inside the invocation. A final
/// negative after the invocation closes the original request without another POST.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_confirmed_absent_after_restart_fails_the_original_request_once() {
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    for _ in 0..rtk_wasm::E2_SENDS {
        k.fake.queue(rtk_testkit::Disposition::FailBefore(503));
    }
    let (request, grants) = k.e.network_call(&k.installation, &k.origin, 10).await;
    assert!(matches!(
        outcome_of(k.e.invoke(request, grants).await),
        Outcome::OutcomeUnknown { .. }
    ));
    assert_eq!(k.unknown().await.effects.len(), 1);
    drop(k.e.daemon.process.take());
    k.fake.confirm_absence(effect_key(&k.fake.requests()));
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    let status = rtk_proto::ResultStatus::Failed(Outcome::Failed);
    let result = k.result(request, status.clone(), &[]).await;
    assert!(k.unknown().await.effects.is_empty());
    k.e.daemon.restart().await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    assert_eq!(k.result(request, status, &[]).await, result);
    let counts = k.fake.counts();
    assert_eq!(
        (counts.requests, counts.performed),
        (u64::from(rtk_wasm::E2_SENDS), 0)
    );
}

/// PRD §10.2, §10.1: a system that breaks its contract gets a bounded number of sends. "Not found"
/// settles nothing, so the effect stays open for a person, and the daemon only ever asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_no_lookup_finds_stays_unknown_and_is_not_sent_without_end() {
    use rtk_testkit::{Disposition, ExternalMode};
    use std::time::Duration;
    let k = Keyed::start(ExternalMode::NonConforming, None, Budgets::default()).await;
    for _ in 0..8 {
        k.fake.queue(Disposition::FailAfter(503));
    }
    let outcome = outcome_of(k.call(10).await);
    assert!(
        matches!(outcome, Outcome::OutcomeUnknown { .. }),
        "{outcome}"
    );
    let sends = u64::from(rtk_wasm::E2_SENDS);
    let ended = k.fake.counts();
    assert_eq!((ended.requests, ended.lookups), (sends, sends));

    tokio::time::timeout(Duration::from_secs(120), async {
        while k.fake.counts().lookups == ended.lookups {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("the daemon asks once more");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(k.fake.counts().requests, sends, "nothing was sent again");
    let inbox = k.unknown().await;
    let [effect] = inbox.effects.as_slice() else {
        panic!("the one effect waits for a person: {inbox:?}")
    };
    assert_eq!(effect.effect_class, Some(EffectClass::E2));
    assert_eq!(effect.operation, "test.net.pinned");
}

/// PRD §16.3, §16.4: E2 is no way round the limits. The budget pays for every request one call can
/// cause before the first leaves, and the system that is asked is the system that is called.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_is_charged_beforehand_and_bound_to_the_origin_of_its_lookup() {
    let mut budgets = Budgets::default();
    // One less than two sends, a lookup after each and one before them.
    budgets.instance.external_requests = 4;
    let k = Keyed::start(KEEPS_KEYS, None, budgets).await;
    assert_eq!(
        outcome_of(k.call(10).await),
        Outcome::ExtensionBudgetExceeded {
            axis: rtk_types::MeterAxis::ExternalRequests
        }
    );
    assert_eq!(k.fake.counts(), Default::default());

    let k = Keyed::start(
        KEEPS_KEYS,
        Some("https://elsewhere.example/outcome/"),
        Budgets::default(),
    )
    .await;
    assert_eq!(outcome_of(k.call(10).await), Outcome::PolicyDenied);
    assert_eq!(k.fake.counts(), Default::default());
    let inbox = k.unknown().await;
    assert!(
        inbox.effects.is_empty() && inbox.in_progress == 0,
        "nothing was journaled: {inbox:?}"
    );
}

/// PRD §10.2: a system that forgets its keys before this endpoint's retries and redrives end is
/// E3, so an operator cannot provision it as E2.
#[test]
fn an_e2_operation_whose_system_forgets_its_keys_too_soon_is_not_provisioned() {
    let provision = |days| {
        let state = tempfile::tempdir().unwrap();
        let module = e2_module(
            "https://sink.example/effect",
            "https://sink.example/outcome/",
            DurationMs::from_days(days),
        );
        rtkd_core::extension::provision(state.path(), module.manifest, module.wasm)
            .map_err(|error| rtk_types::HasOutcome::outcome(&error))
    };
    assert_eq!(
        provision(7).unwrap_err(),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::DedupRetention
        }
    );
    provision(30).unwrap();
}

/// §16.5. The CLI only stages code. Wait for the live broker's own report,
/// then observe the decision through the endpoint and after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broker_swaps_live_and_keeps_only_a_healthy_candidate() {
    let daemon = Daemon::start().await;
    let up = up(&daemon).await;
    let space = up.solo.space;
    let thread = main_thread(&daemon, space).await;
    let manifest = manifest(
        Side::Broker,
        [Capability::Metadata],
        vec![operation("test.ext.admit", &[])],
    );
    let module = |verdict: u8, health: u8| {
        format!(
            r#"(module
        (func (export "run") (result i32) i32.const {verdict})
        (func (export "health_check") (result i32) i32.const {health}))"#
        )
    };
    completed_status(broker(&daemon, false).await);
    provision_broker_policy(
        &daemon,
        package(manifest.clone(), &module(0, 0)),
        &[space],
        unhurried(),
    );
    completed_status(broker(&daemon, true).await);
    completed(
        daemon
            .call::<ops::RequestSubmit>(&send_request(space, thread, 50))
            .await,
    );
    let files = tempfile::tempdir().unwrap();
    let wasm = files.path().join("candidate.wasm");
    let description = files.path().join("manifest.json");
    std::fs::write(&description, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let report = daemon
        .state
        .path()
        .join("broker/metadata-extension.report.json");
    for (health, generation) in [(1, 3), (0, 4)] {
        std::fs::write(&wasm, wat::parse_str(module(1, health)).unwrap()).unwrap();
        let (status, staged) = daemon
            .cli(
                &[
                    "--state-dir",
                    daemon.state.path().to_str().unwrap(),
                    "ext",
                    "provision",
                    "--module",
                    wasm.to_str().unwrap(),
                    "--manifest",
                    description.to_str().unwrap(),
                    "--swap-broker-policy",
                ],
                None,
            )
            .await;
        assert!(status.success(), "{staged}");
        assert_eq!(staged["staged"], true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                if let Ok(bytes) = std::fs::read(&report) {
                    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if value["request"] == staged["request"] {
                        break serde_json::from_value::<Result<rtk_wasm::SwapReport, Outcome>>(
                            value["result"].clone(),
                        )
                        .unwrap()
                        .unwrap();
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(result.generation, Generation(generation));
        assert!(result.effects.is_empty());
        let sent = daemon
            .call::<ops::RequestSubmit>(&send_request(space, thread, 60 + health))
            .await;
        if health == 1 {
            assert!(matches!(
                result.status,
                rtk_wasm::SwapStatus::RolledBack { .. }
            ));
            completed(sent);
        } else {
            assert!(matches!(result.status, rtk_wasm::SwapStatus::Activated));
            assert_eq!(outcome_of(sent.reply), Outcome::PolicyDenied);
        }
    }
    completed_status(broker(&daemon, false).await);
    completed_status(broker(&daemon, true).await);
    assert_eq!(
        outcome_of(
            daemon
                .call::<ops::RequestSubmit>(&send_request(space, thread, 70))
                .await
                .reply
        ),
        Outcome::PolicyDenied
    );
}

#[path = "support/org_daemons.rs"]
mod org_daemons;
#[path = "support/second_device.rs"]
mod second_device;
#[path = "support/whole_journey.rs"]
mod whole_journey;

/// §6.1, §6.4, §16.1, §16.2c: what a module declares is checked and kept. Arguments that do not fit
/// its schema start nothing, a kind it declares goes out as a message of that kind, and readers are
/// told of everything it made that the extension made it. Where that goes is declared without the
/// manifest naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_extension_declares_is_checked_and_what_it_made_names_it() {
    let mut definition = manifest(
        Side::Endpoint,
        [Capability::Output],
        vec![operation("test.ext.run", &["test:run"])],
    );
    definition.operations[0].arguments_schema = serde_json::json!({
        "type": "object", "required": ["text"], "additionalProperties": false,
        "properties": {"text": {"type": "string"}},
    })
    .to_string();
    definition.kinds = ["test.ext.note".parse().unwrap()].into();
    // The one declared kind has index 1.
    let module = r#"(module
      (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1) (data (i32.const 0) "noted")
      (func (export "run") (result i32)
        i64.const 0 i64.const 5 i64.const 1 call $emit drop i32.const 0)
      (func (export "health_check") (result i32) i32.const 0))"#;
    let e = endpoint(vec![package(definition, module)], unhurried()).await;
    e.authorize(&["test:run", "ext:install", "ext:grant:output"])
        .await;
    let installation = e.install().await;
    for declared in ["request-result", "message:test.ext.note"] {
        assert!(
            installation.destinations.iter().any(|to| to == declared),
            "{declared}: {:?}",
            installation.destinations
        );
    }

    for (tag, args) in [
        (10, serde_json::json!({})),
        (20, serde_json::json!({"text": 7})),
        (30, serde_json::json!({"text": "work", "more": true})),
    ] {
        let mut input = send_request(e.space, e.thread, tag);
        input.operation = "test.ext.run".into();
        input.args = args.clone();
        assert_eq!(
            outcome_of(e.daemon.call::<ops::RequestSubmit>(&input).await.reply),
            Outcome::Malformed,
            "{args}"
        );
    }

    let request = e.submit(40, serde_json::json!({"text": "work"})).await;
    let output = e
        .grant(e.grant_request(
            &installation,
            42,
            ExtensionCapability::Output,
            Some(request),
        ))
        .await;
    let ran = match e.invoke(request, vec![output]).await {
        Reply::Completed { result } => result,
        Reply::Reported {
            outcome, reason, ..
        } => panic!("invocation refused: {outcome}: {reason:?}"),
    };
    let mut e = e;
    drop(e.daemon.process.take());
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(e.daemon.state.path())
        .await
        .unwrap();
    let endpoint = runtime.endpoint();
    let kind = rtk_types::Kind::Extension("test.ext.note".parse().unwrap());
    let mut notes = Vec::new();
    for entry in endpoint.history(e.space).await.unwrap() {
        if entry.kind == kind {
            notes.push(endpoint.message_view(entry.message).await.unwrap());
        }
    }
    assert_eq!(
        notes.len(),
        1,
        "one message of the kind the module declared"
    );
    let result = endpoint
        .message_view(ran.completion.unwrap())
        .await
        .unwrap();
    for made in notes.into_iter().chain([result]) {
        let said = made.provenance.as_deref().unwrap_or_default();
        assert!(
            said.contains("made by the extension test.ext (module "),
            "{:?}: {said}",
            made.kind
        );
        assert_eq!(made.trust, TrustFloorView::External, "{:?}", made.kind);
    }
}

/// §10.2: a call whose connection was refused never left, so it is no attempt at the effect. The
/// same invocation makes it once the outside system can be reached, and exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_never_left_is_made_once_the_system_can_be_reached() {
    use rtk_testkit::{TestCa, WebhookSink};
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let served = origin_of(&sink.url());
    let served = served.strip_prefix("https://").unwrap().to_owned();
    // Nobody listens here yet.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let url = sink.url().replace(&served, &address.to_string());
    let origin = origin_of(&url);
    let module = network_module(
        &[("pinned", &url, 4096)],
        std::slice::from_ref(&origin),
        b'1',
        &[200],
    );
    let (e, installation) = installed(unhurried(), vec![module], &ca, &origin).await;
    let (request, grants) = e.network_call(&installation, &origin, 10).await;
    let opened = async {
        // After the first try, and before the last one.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(sink.deliveries().is_empty());
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let forwarding = tokio::spawn(async move {
            while let Ok((mut caller, _)) = listener.accept().await {
                let mut sink = tokio::net::TcpStream::connect(&served).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut caller, &mut sink).await;
            }
        });
        forwarding.abort_handle()
    };
    let (reply, forwarding) = tokio::join!(e.invoke(request, grants), opened);
    forwarding.abort();
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    assert_eq!(sink.deliveries().len(), 1);
}
