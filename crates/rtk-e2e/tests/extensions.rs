//! WASM extensions through the shipped daemon and broker (PRD §16, §24 T9).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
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
        approval_required: false,
        human_ceremony: false,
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
        Budgets::default(),
    );
    completed_status(broker(&daemon, true).await);
    completed(
        daemon
            .call::<ops::RequestSubmit>(&send_request(space, thread, 20))
            .await,
    );
    // Provisioned for this space, the policy refuses what its header shows and only that.
    completed_status(broker(&daemon, false).await);
    provision_broker_policy(&daemon, policy, &[space], Budgets::default());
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
    provision_broker_policy(&daemon, nosy, &[up.solo.space], Budgets::default());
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
    let mut budgets = Budgets::default();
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
                quote: None,
                mentions: Vec::new(),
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
fn completed_or_queued(reply: Reply<SendResult>) {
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

/// Writes the operator's catalog before the daemon starts: the registry is fixed at start.
fn provision(state: &std::path::Path, packages: Vec<ExtensionPackage>, budgets: Budgets) {
    let provision = rtkd_core::extension::EndpointProvision {
        signer: signer().verifying_key(),
        runtime: Runtime::Wasmi,
        budgets,
        packages: packages
            .into_iter()
            .map(|package| rtkd_core::extension::PinnedPackage {
                pin: rtk_crypto::sha256(&package.wasm),
                package,
            })
            .collect(),
        network: Default::default(),
    };
    std::fs::write(
        state.join("extensions.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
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
        completed(self.daemon.call::<ops::ExtGrant>(&input).await).request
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
async fn installing_grants_nothing_and_each_capability_needs_its_own_bound_grant() {
    let e = endpoint(vec![package(state_and_output(), ECHO)], Budgets::default()).await;
    e.authorize(&ALL_RIGHTS).await;
    let installation = e.install().await;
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
            let outcome = outcome_of(e.invoke(request, vec![result.request]).await);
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
    assert_eq!(invoked.output[0].bytes, rtk_codec::to_vec(&args).unwrap());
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
    let e = endpoint(vec![package(state_and_output(), ECHO)], Budgets::default()).await;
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
    let mut e = endpoint(vec![package(state_and_output(), ECHO)], Budgets::default()).await;
    e.authorize(&ALL_RIGHTS).await;
    let first = e.install().await;

    // Declared as a plaintext recipient, with its destinations, before any message exists.
    let declaration = e.declared().await;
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
    assert_eq!(
        output.output[0].bytes,
        rtk_codec::to_vec(&serde_json::json!({"n": 2})).unwrap()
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
    let mut budgets = Budgets::default();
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
                outcome_of(e.invoke(request, grants).await),
                Outcome::ExtensionBudgetExceeded { axis: *axis },
                "{namespace} attempt {attempt}"
            );
        }
    }
    let installation = e.install_namespace("test.ok").await;
    let request = e.submit_to("test.ok.run", 200, serde_json::json!({})).await;
    assert_eq!(e.ok(request, vec![]).await.value, 5);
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
    let mut e = endpoint(vec![package(state_and_output(), ECHO)], Budgets::default()).await;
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
    fn logger(namespace: &str, declared: bool, text: &str) -> ExtensionPackage {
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
            logger("test.loud", true, r"loud\07\1b[31mred"),
            logger("test.quiet", false, "quiet-secret"),
        ],
        Budgets::default(),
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
    let stderr = String::from_utf8_lossy(&e.daemon.process.as_ref().unwrap().stderr()).into_owned();
    assert!(
        stderr.contains("loud??[31mred"),
        "control bytes become '?': {stderr}"
    );
    assert!(!stderr.contains('\x07') && !stderr.contains('\x1b'));
    // An oversized log is cut to 1024 bytes, not passed through: the 5000-byte log is its
    // sanitized text and then padding, cut at the limit.
    let message_lengths: Vec<usize> = stderr
        .lines()
        .filter(|line| line.contains("rtk_extension:"))
        .filter_map(|line| line.split("extension=").nth(1)?.split_once(' '))
        .map(|(_, message)| message.len())
        .collect();
    assert_eq!(
        message_lengths.len(),
        2,
        "both logs of the declared module: {stderr}"
    );
    assert!(message_lengths.contains(&1024) && message_lengths.iter().all(|&n| n <= 1024));
    assert!(
        !stderr.contains("quiet-secret"),
        "an undeclared destination publishes nothing"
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
        self.invoke(request, grants).await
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
    let mut e = endpoint(vec![v1, v2.clone(), v3.clone()], Budgets::default()).await;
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
}
fn counter(reply: Reply<ExtensionInvocation>) -> u8 {
    match reply {
        Reply::Completed { result } => result.output[1].bytes[0],
        Reply::Reported {
            outcome, reason, ..
        } => panic!("invocation refused: {outcome}: {reason:?}"),
    }
}
