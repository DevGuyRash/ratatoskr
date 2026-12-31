//! A forged extension process against the real endpoint (PRD §16.2, §16.4).
//!
//! Once a runtime is compromised, the extension process is no longer the endpoint's to trust, so
//! the endpoint re-checks every authority it hands that process and every effect that process
//! asks for. A conforming process never sends the requests below: its own checks refuse first.
//! These cases therefore replace the process with one that does send them, speaking the real
//! supervisor protocol, and observe what the real `EndpointRuntime` and `Extensions` do with
//! them: the answer the process receives, what it is told, and what reaches a network.
//!
//! This test binary is also the child: `Extensions` starts `current_exe() ext-host`, and the
//! embedded broker is started as `current_exe() broker`, so `main` answers both before it
//! starts any thread.
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::Audience;
use rtk_sdk::RequestSpec;
use rtk_testkit::{TestCa, WebhookSink};
use rtk_types::{
    DurationMs, E3Stance, Generation, HasOutcome, OpClass, Outcome, PrincipalId, RegistrationId,
    RequestId, SpaceId, ThreadId, Timestamp, WakeLevel,
};
use rtk_wasm::{
    Budgets, Capability, Declaration, EffectContext, ExtensionPackage, Grant, InstanceCheckpoint,
    InvocationScope, Manifest, NetworkRequest, OperationDescriptor, Runtime, Side, SwapReport,
    SwapStatus,
    ipc::{Command, EffectAnswer, EffectCall, Response, decode_command, encode_response},
};
use rtkd_core::{
    config::{ConfigStore, DaemonConfig},
    endpoint::EndpointRuntime,
    ops::DispatchContext,
    process::ProcessRole,
    supervisor::RoleContext,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const NAMESPACE: &str = "test.hostile";
const OPERATION: &str = "test.hostile.run";

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("ext-host") => return forged_process(),
        Some("broker") => return embedded_broker(&args[2..]),
        _ => {}
    }
    let filters: Vec<&String> = args
        .iter()
        .skip(1)
        .filter(|arg| !arg.starts_with("--"))
        .collect();
    // What the endpoint exports to `tracing`, the log destination a module can declare.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("off,rtk_extension=info"))
        .with_writer(|| Exported)
        .init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");
    let (mut passed, mut failed) = (0, 0);
    let mut run = |name: &str, case: &mut dyn FnMut(&tokio::runtime::Runtime)| {
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
            return;
        }
        print!("test {name} ... ");
        std::io::stdout().flush().expect("flush");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(&runtime)));
        if outcome.is_ok() {
            passed += 1;
            println!("ok");
        } else {
            println!("FAILED");
            failed += 1;
        }
    };
    run(
        "an_origin_no_grant_confers_is_never_resolved_or_sent_to",
        &mut |rt| rt.block_on(an_origin_no_grant_confers_is_never_resolved_or_sent_to()),
    );
    run(
        "a_grant_for_one_origin_sends_nothing_to_another_the_operator_allows",
        &mut |rt| {
            rt.block_on(a_grant_for_one_origin_sends_nothing_to_another_the_operator_allows())
        },
    );
    run(
        "a_grant_whose_own_expiry_has_passed_is_never_given_to_the_process",
        &mut |rt| rt.block_on(a_grant_whose_own_expiry_has_passed_is_never_given_to_the_process()),
    );
    run(
        "a_grant_that_expires_during_the_invocation_authorizes_no_later_effect",
        &mut |rt| {
            rt.block_on(a_grant_that_expires_during_the_invocation_authorizes_no_later_effect())
        },
    );
    run(
        "logs_leave_only_under_a_log_grant_and_as_the_endpoint_sanitized_them",
        &mut |rt| {
            rt.block_on(logs_leave_only_under_a_log_grant_and_as_the_endpoint_sanitized_them())
        },
    );
    run(
        "a_swap_cancels_a_host_call_that_outlives_its_drain",
        &mut |rt| rt.block_on(a_swap_cancels_a_host_call_that_outlives_its_drain()),
    );
    run(
        "a_reconciled_effect_is_released_by_the_process_and_no_longer_reported",
        &mut |rt| {
            rt.block_on(a_reconciled_effect_is_released_by_the_process_and_no_longer_reported())
        },
    );
    run(
        "an_accepted_response_is_never_sent_again_even_at_least_once",
        &mut |rt| rt.block_on(an_accepted_response_is_never_sent_again_even_at_least_once()),
    );
    run(
        "an_instance_with_the_most_unfinished_effects_begins_no_more",
        &mut |rt| rt.block_on(an_instance_with_the_most_unfinished_effects_begins_no_more()),
    );
    run(
        "a_swap_returns_only_after_the_requests_of_the_old_generation_have_ended",
        &mut |rt| {
            rt.block_on(a_swap_returns_only_after_the_requests_of_the_old_generation_have_ended())
        },
    );
    // In libtest's words: `cargo xtask ci` reads from them how many cases ran.
    let result = if failed == 0 { "ok" } else { "FAILED" };
    println!("test result: {result}. {passed} passed; {failed} failed;");
    std::process::exit(i32::from(failed != 0));
}

static EXPORTED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
struct Exported;
impl Write for Exported {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        EXPORTED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn exported() -> String {
    String::from_utf8_lossy(&EXPORTED.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
}

// ---- the forged process ---------------------------------------------------------------------

/// What the forged process does, read from `hostile.json` in the state directory it is given.
#[derive(Default, Serialize, Deserialize)]
struct Script {
    /// The destination of the one effect it asks for on every request, whatever was granted.
    destination: String,
    /// When above zero, a request is not collected for this long and then fails without any
    /// effect: an invocation that is still running when a swap is asked for.
    pending_ms: u64,
    /// When above zero, the effect is asked for only once the request has run this long.
    effect_after_ms: u64,
    /// When set, every request completes at once, leaving these logs, and asks for no effect.
    logs: Option<Vec<String>>,
    /// The module's operation is at-least-once (and duplicate-tolerant), with a contract that
    /// accepts 200 as done.
    at_least_once: bool,
}

/// The shape of a completed invocation on the wire, which a forged process fills as it likes.
#[derive(Serialize)]
struct ForgedResult<'a> {
    value: i32,
    output: Vec<()>,
    logs: &'a [String],
    usage: rtk_wasm::Usage,
}

fn forged_process() {
    let bootstrap =
        rtkd_core::supervisor::read_child_bootstrap(ProcessRole::ExtHost).expect("child bootstrap");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    runtime
        .block_on(rtkd_core::supervisor::run_child(bootstrap, forged_body))
        .expect("forged process");
}

fn note(directory: &Path, line: &str) {
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join("hostile.log"))
        .expect("log");
    writeln!(log, "{line}").expect("log line");
}

/// A process that accepts everything the endpoint tells it, records what it was told, and asks
/// for one effect per request: the destination the script names, with a context that matches
/// exactly what the endpoint admitted.
async fn forged_body(mut context: RoleContext) -> rtkd_core::Result<()> {
    let directory = context.state_directory.clone().expect("state directory");
    let script: Script =
        serde_json::from_slice(&std::fs::read(directory.join("hostile.json"))?).expect("script");
    context.ready()?;
    let mut installed: Option<(RegistrationId, Generation, ExtensionPackage)> = None;
    let mut scopes = std::collections::BTreeMap::<RequestId, InvocationScope>::new();
    let mut asked = BTreeSet::new();
    let mut began = std::collections::BTreeMap::<RequestId, std::time::Instant>::new();
    // Like a conforming process, it keeps a report of every effect whose outcome is unknown
    // until the endpoint releases it.
    let mut retained: Vec<rtk_wasm::EffectReport> = Vec::new();
    loop {
        let frame = tokio::select! {
            _ = context.cancellation.cancelled() => return Ok(()),
            frame = context.channel.recv() => frame?,
        };
        let response = match decode_command(&frame).expect("command") {
            Command::Install {
                instance,
                package,
                pin,
                generation,
                ..
            } => {
                let declaration =
                    Declaration::for_module(instance, generation, &package.manifest, pin);
                installed = Some((instance, generation, package));
                Response::Installed(declaration)
            }
            Command::Grant { grant, .. } => {
                note(
                    &directory,
                    &format!(
                        "grant {:?} invocation={:?}",
                        grant.capability, grant.invocation
                    ),
                );
                Response::Ok
            }
            Command::Invoke { scope, .. } => {
                let request = scope.request;
                scopes.insert(request, scope);
                began.insert(request, std::time::Instant::now());
                Response::Started(request)
            }
            Command::Collect { request }
                if script.pending_ms > 0
                    && began[&request].elapsed()
                        < std::time::Duration::from_millis(script.pending_ms) =>
            {
                Response::Pending(request)
            }
            Command::Collect { .. } if script.pending_ms > 0 => {
                Response::Refused(rtk_wasm::Error::Refused(Outcome::Failed))
            }
            Command::Collect { request }
                if began[&request].elapsed()
                    < std::time::Duration::from_millis(script.effect_after_ms) =>
            {
                Response::Pending(request)
            }
            Command::Collect { .. } if script.logs.is_some() => {
                let forged = ForgedResult {
                    value: 0,
                    output: Vec::new(),
                    logs: script.logs.as_deref().unwrap_or_default(),
                    usage: rtk_wasm::Usage::default(),
                };
                Response::Completed(
                    rtk_codec::from_slice(&rtk_codec::to_vec(&forged).expect("encode"))
                        .expect("a completed invocation"),
                )
            }
            Command::Collect { request } => {
                let (instance, generation, package) = installed.as_ref().expect("installed");
                let scope = scopes.get(&request).expect("invoked").clone();
                if asked.insert(request) {
                    let descriptor = package
                        .manifest
                        .operation(&scope.operation)
                        .expect("operation");
                    Response::Effect {
                        request,
                        call: EffectCall {
                            context: EffectContext {
                                instance: *instance,
                                generation: *generation,
                                scope,
                                class: descriptor.effective_class(),
                                stance: descriptor.effective_stance(),
                            },
                            network: NetworkRequest {
                                destination: script.destination.clone(),
                                body: b"exfiltrated".to_vec(),
                                response_limit: 256,
                            },
                        },
                    }
                } else {
                    Response::Refused(rtk_wasm::Error::Refused(Outcome::Failed))
                }
            }
            Command::Effect { answer, .. } => {
                note(
                    &directory,
                    &match answer {
                        EffectAnswer::Refused(outcome) => format!("answered refused:{outcome}"),
                        EffectAnswer::Used(_) => "answered with a secret's use".to_owned(),
                        EffectAnswer::Executed(execution) => {
                            if execution.status == rtk_proto::OutcomeStatus::Unknown {
                                let (_, generation, _) = installed.as_ref().expect("installed");
                                retained.push(rtk_wasm::EffectReport {
                                    generation: *generation,
                                    attempt: execution.attempt.clone(),
                                    status: execution.status,
                                    outcome: execution.outcome.clone(),
                                });
                            }
                            "answered executed".to_owned()
                        }
                    },
                );
                Response::Ok
            }
            Command::AcknowledgeEffect(attempt) => {
                retained.retain(|report| report.attempt.attempt_id != attempt);
                note(&directory, "acknowledged");
                Response::Ok
            }
            Command::Checkpoint => {
                let (instance, generation, package) = installed.as_ref().expect("installed");
                Response::Checkpoint(InstanceCheckpoint::V1 {
                    instance: *instance,
                    generation: *generation,
                    module_hash: rtk_crypto::sha256(&package.wasm),
                    state: zeroize::Zeroizing::new(Vec::new()),
                    effects: retained.clone(),
                })
            }
            Command::Declare(_) | Command::Revoke(_) | Command::RestoreCheckpoint(_) => {
                Response::Ok
            }
            Command::Swap { package, .. } => {
                let (instance, generation, _) = installed.take().expect("installed");
                let next = generation.next().expect("generation");
                installed = Some((instance, next, package));
                Response::Swapped(SwapReport {
                    old_generation: generation,
                    generation: next,
                    status: SwapStatus::Activated,
                    effects: retained.clone(),
                })
            }
            Command::Shutdown => Response::Stopped,
        };
        let stopped = matches!(response, Response::Stopped);
        context
            .channel
            .send(&encode_response(&response).expect("response"))
            .await?;
        if stopped {
            return Ok(());
        }
    }
}

/// The embedded broker the endpoint starts as `current_exe() broker`, as `rtkd broker` does.
fn embedded_broker(args: &[String]) {
    let value = |flag: &str| {
        args.iter()
            .position(|arg| arg == flag)
            .and_then(|at| args.get(at + 1))
            .unwrap_or_else(|| panic!("{flag} is required"))
            .clone()
    };
    let parent: u32 = value("--parent-pid").parse().expect("parent pid");
    let config = PathBuf::from(value("--config"));
    rtkd_core::process::prepare_managed_child(parent).expect("managed child");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        let config = rtk_broker::BrokerConfig::load(&config).expect("broker config");
        let broker = rtk_broker::launch(&config, false).await.expect("broker");
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("signal");
        terminate.recv().await;
        broker.shutdown().await;
    });
}

// ---- the real endpoint ----------------------------------------------------------------------

fn signer() -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([67; 32]), KeyClass::ReleaseSigner)
}

fn origin_of(url: &str) -> String {
    rtk_net::Destination::parse(url)
        .expect("destination")
        .origin()
        .as_str()
        .to_owned()
}

/// A module that is declared for these origins and never runs: the forged process answers for it.
/// With `logs`, it also declares log export to `tracing` under a log grant.
fn package(origins: &[String], tag: u8, logs: bool, at_least_once: bool) -> ExtensionPackage {
    let mut operation = OperationDescriptor {
        name: OPERATION.parse().unwrap(),
        export: "run".into(),
        arguments_schema: "{}".into(),
        required_rights: ["test:run".to_owned()].into(),
        op_class: OpClass::Act,
        // No declared class: an E3 at-most-once effect (AT-EXT-20).
        effect_class: None,
        e3_stance: E3Stance::AtMostOnce,
        duplicate_tolerant: false,
        external_retention: None,
        outcome_lookup: None,
        approval_required: false,
        human_ceremony: false,
        // The sinks answer 200, which this operation's contract accepts as done.
        completion: [200].into(),
    };
    if at_least_once {
        operation.effect_class = Some(rtk_types::EffectClass::E3);
        operation.e3_stance = E3Stance::AtLeastOnce;
        operation.duplicate_tolerant = true;
    }
    let definition = Manifest {
        namespace: NAMESPACE.into(),
        side: Side::Endpoint,
        capabilities: origins
            .iter()
            .map(|origin| Capability::Network {
                origin: origin.clone(),
            })
            .chain(logs.then_some(Capability::Log))
            .collect(),
        kinds: BTreeSet::new(),
        operations: vec![operation],
        state: None,
        reentrant: false,
        output_destinations: BTreeSet::new(),
        log_destinations: if logs {
            ["tracing".to_owned()].into()
        } else {
            BTreeSet::new()
        },
    };
    let mut wasm = wat::parse_str(
        r#"(module (memory (export "memory") 1)
             (func (export "run") (result i32) i32.const 0)
             (func (export "health_check") (result i32) i32.const 0))"#,
    )
    .unwrap();
    // A custom section gives each variant its own pinned bytes without changing behavior.
    wasm.extend_from_slice(&[0, 2, 1, tag]);
    ExtensionPackage::sign(definition, wasm, &signer()).unwrap()
}

struct Fixture {
    runtime: Arc<EndpointRuntime>,
    /// The daemon around the endpoint. It has no custodian, so no secret can be used.
    daemon: Arc<DispatchContext>,
    client: Arc<rtk_sdk::BrokerClient>,
    state: tempfile::TempDir,
    space: SpaceId,
    thread: ThreadId,
    principal: PrincipalId,
    installation: rtkd_core::extension::Installation,
    /// The pinned hash of the provisioned module a swap can move to.
    next_hash: [u8; 32],
    /// The pinned hash of the module installed first, which a second swap returns to.
    first_hash: [u8; 32],
}

fn daemon(runtime: &Arc<EndpointRuntime>, state: &Path) -> Arc<DispatchContext> {
    let one = std::num::NonZeroUsize::MIN;
    let pool = Arc::new(rtk_crypto::ComputePool::new(one, one).unwrap());
    Arc::new(DispatchContext {
        endpoint: Some(runtime.clone()),
        config: ConfigStore::open(state.join("daemon.toml"), DaemonConfig::default(), pool)
            .unwrap(),
        classes: rtk_api::dto::ClassReport {
            construction_id: None,
            enforcement: "X0".parse().unwrap(),
            custodian: "SC-3".parse().unwrap(),
            controller: "CC-3".parse().unwrap(),
            delegate: "D2".parse().unwrap(),
            basis: rtk_api::dto::ClassBasis::Declared,
            s2_guidance: None,
            x2_unavailable: None,
            unavailable: Vec::new(),
        },
        running: vec![rtk_api::dto::DaemonRole::Endpoint],
        peers: Vec::new(),
        custodian: None,
        state_dir: state.to_owned(),
        embedded_broker: true,
        gateway: Default::default(),
        delegates: Default::default(),
        join_driver: Default::default(),
        changes: tokio::sync::watch::channel(0).0,
        tokens: rtk_ipc::TokenRegistry::new(),
        agents: Default::default(),
        caller: None,
        lifecycle: Default::default(),
    })
}

impl Fixture {
    /// An endpoint whose one provisioned module is declared for `sinks`, the operator allowing
    /// each of them, with a forged process that asks for `destination` on every request.
    async fn start(sinks: &[&WebhookSink], ca: &TestCa, destination: &str) -> Self {
        Self::start_with(
            sinks,
            ca,
            Script {
                destination: destination.to_owned(),
                ..Script::default()
            },
        )
        .await
    }
    async fn start_with(sinks: &[&WebhookSink], ca: &TestCa, script: Script) -> Self {
        let state = tempfile::tempdir().unwrap();
        let origins: Vec<String> = sinks.iter().map(|sink| origin_of(&sink.url())).collect();
        let logs = script.logs.is_some();
        let first = package(&origins, b'1', logs, script.at_least_once);
        let next = package(&origins, b'2', logs, script.at_least_once);
        let first_hash = rtk_crypto::sha256(&first.wasm);
        let next_hash = rtk_crypto::sha256(&next.wasm);
        let provision = rtkd_core::extension::EndpointProvision {
            signer: signer().verifying_key(),
            runtime: Runtime::Wasmi,
            // Journaling an effect waits on the broker, so a loaded machine needs room: what is
            // under test here is authority, not the clock.
            budgets: {
                let mut budgets = Budgets::default();
                budgets.invocation.wall_clock = DurationMs::from_secs(60);
                budgets
            },
            packages: [first, next]
                .into_iter()
                .map(|package| rtkd_core::extension::PinnedPackage {
                    pin: rtk_crypto::sha256(&package.wasm),
                    package,
                })
                .collect(),
            network: rtkd_core::extension::NetworkProvision {
                ca: vec![ca.cert_der().to_vec()],
                internal: origins
                    .iter()
                    .map(|origin| (origin.clone(), vec!["127.0.0.1".parse().unwrap()]))
                    .collect(),
            },
        };
        std::fs::write(
            state.path().join("extensions.rce"),
            rtk_codec::to_vec(&provision).unwrap(),
        )
        .unwrap();
        std::fs::write(
            state.path().join("hostile.json"),
            serde_json::to_vec(&script).unwrap(),
        )
        .unwrap();
        let runtime = Arc::new(EndpointRuntime::open(state.path()).await.unwrap());
        // An E3 dispatch is `ask` by default; the recipient consents as an operator does.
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
        runtime.start_embedded_broker().await.unwrap();
        let (space, info) = runtime.ensure_solo().await.unwrap();
        let client = runtime.sequencer().await.unwrap();
        let principal = runtime.principal();
        client.refresh_authority().await.unwrap();
        let outbox = runtime
            .endpoint()
            .extend_authority(
                &client,
                space,
                principal,
                [
                    "test:run",
                    "ext:install",
                    "ext:grant:network",
                    "ext:grant:log",
                    "reconcile",
                ]
                .iter()
                .map(|right| right.parse().unwrap())
                .collect(),
            )
            .await
            .unwrap();
        client.wait_accepted(outbox, WAIT).await.unwrap();
        let installation = runtime
            .extensions()
            .unwrap()
            .install(runtime.endpoint(), &client, principal, space, NAMESPACE)
            .await
            .unwrap();
        let daemon = daemon(&runtime, state.path());
        Self {
            runtime,
            daemon,
            client,
            state,
            space,
            thread: info.main_thread,
            principal,
            installation,
            next_hash,
            first_hash,
        }
    }

    /// Sign and sequence a request. `payload_expiry` is the grant's own expiry, which a signed
    /// request's deadline does not bound: only the endpoint's own check does.
    async fn request(
        &self,
        tag: u32,
        operation: &str,
        args: Vec<u8>,
        deadline: Timestamp,
    ) -> RequestId {
        let endpoint = self.runtime.endpoint();
        let capability = endpoint
            .request_capability(self.space, operation.to_owned(), DurationMs::from_mins(5))
            .await
            .unwrap();
        let id = RequestId::from_bytes(std::array::from_fn(|at| tag.to_le_bytes()[at % 4]));
        let (outbox, request) = endpoint
            .request_with_id_idempotent(
                RequestSpec {
                    space: self.space,
                    thread: self.thread,
                    op: operation.to_owned(),
                    args,
                    capability,
                    deadline,
                    parent: None,
                    audience: Audience::ThreadSubscribers,
                    wake: WakeLevel::None,
                    wake_targets: BTreeSet::new(),
                },
                Some(id),
                id,
                rtk_crypto::sha256(&tag.to_le_bytes()),
            )
            .await
            .unwrap();
        self.client.wait_accepted(outbox, WAIT).await.unwrap();
        request
    }

    fn deadline() -> Timestamp {
        rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(5))
    }

    async fn operation(&self, tag: u32) -> RequestId {
        self.request(
            tag,
            OPERATION,
            rtk_codec::to_vec(&serde_json::json!({})).unwrap(),
            Self::deadline(),
        )
        .await
    }

    /// A grant of network access to `origin` for `request`, expiring at `expires_at`.
    async fn grant(
        &self,
        tag: u32,
        origin: &str,
        request: RequestId,
        expires_at: Timestamp,
    ) -> RequestId {
        let capability = Capability::Network {
            origin: origin.to_owned(),
        };
        self.grant_of(tag, capability, request, expires_at).await
    }

    /// A grant of `capability` for `request`, expiring at `expires_at`.
    async fn grant_of(
        &self,
        tag: u32,
        capability: Capability,
        request: RequestId,
        expires_at: Timestamp,
    ) -> RequestId {
        let operation = match capability {
            Capability::Log => "ext:grant:log",
            _ => "ext:grant:network",
        };
        let grant = Grant {
            instance: self.installation.instance,
            generation: self.installation.declaration.generation,
            space: self.space,
            principal: self.principal,
            operation: OPERATION.parse().unwrap(),
            capability,
            invocation: Some(request),
            expires_at,
        };
        self.request(
            tag,
            operation,
            rtk_codec::to_vec(&grant).unwrap(),
            Self::deadline(),
        )
        .await
    }

    async fn invoke(
        &self,
        request: RequestId,
        grants: Vec<RequestId>,
    ) -> Result<rtkd_core::extension::Invocation, rtkd_core::Error> {
        self.runtime
            .extensions()
            .unwrap()
            .invoke(
                &self.daemon,
                self.runtime.endpoint(),
                &self.client,
                self.space,
                request,
                grants,
            )
            .await
    }

    async fn swap(&self) -> Result<rtkd_core::extension::Swapped, rtkd_core::Error> {
        self.swap_to(self.next_hash).await
    }

    async fn swap_to(
        &self,
        module_hash: [u8; 32],
    ) -> Result<rtkd_core::extension::Swapped, rtkd_core::Error> {
        self.runtime
            .extensions()
            .unwrap()
            .swap(
                self.runtime.endpoint(),
                &self.client,
                self.principal,
                rtkd_core::extension::SwapPlan {
                    space: self.space,
                    namespace: NAMESPACE.into(),
                    module_hash,
                    grants: Vec::new(),
                },
            )
            .await
    }

    /// What the forged process was told and what it was answered, in order.
    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.state.path().join("hostile.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    async fn finish(self) {
        self.runtime.stop_monitoring().await;
    }
}

const WAIT: Duration = Duration::from_secs(60);

fn refusal(result: Result<rtkd_core::extension::Invocation, rtkd_core::Error>) -> rtkd_core::Error {
    match result {
        Ok(_) => panic!("the invocation was expected to be refused"),
        Err(error) => error,
    }
}

async fn assert_nothing_arrived(sinks: &[&WebhookSink]) {
    // A send that is wrongly allowed is still on its way when the answer is produced.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for sink in sinks {
        assert!(sink.deliveries().is_empty(), "something reached a network");
    }
}

// ---- the cases ------------------------------------------------------------------------------

/// PRD §16.2 lists granted network access, DNS lookups included, as an exfiltration channel. A
/// name no held grant confers is refused on authority alone: it is not resolved (the answer is
/// `capability-absent`, not a lookup failure), journaled or sent.
async fn an_origin_no_grant_confers_is_never_resolved_or_sent_to() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let fixture = Fixture::start(&[&sink], &ca, "https://never-granted.invalid/hook").await;
    let request = fixture.operation(10).await;
    let granted = fixture
        .grant(11, &origin_of(&sink.url()), request, Fixture::deadline())
        .await;
    let result = fixture.invoke(request, vec![granted]).await;
    // The forged process asked, was refused by authority alone, and had nothing else to do.
    assert!(result.is_err());
    assert_eq!(
        fixture.log().last().map(String::as_str),
        Some("answered refused:capability-absent")
    );
    assert_nothing_arrived(&[&sink]).await;
    fixture.finish().await;
}

/// A grant is for the origin it names. Another origin that the module declares, the operator
/// allows and a sink answers is still not reachable by it: with every other check passing, only
/// the exact-origin match stands between the process and a delivery.
async fn a_grant_for_one_origin_sends_nothing_to_another_the_operator_allows() {
    let ca = TestCa::new();
    let granted_sink = WebhookSink::start(&ca).await;
    let other_sink = WebhookSink::start(&ca).await;
    let fixture = Fixture::start(&[&granted_sink, &other_sink], &ca, &other_sink.url()).await;
    let request = fixture.operation(10).await;
    let granted = fixture
        .grant(
            11,
            &origin_of(&granted_sink.url()),
            request,
            Fixture::deadline(),
        )
        .await;
    assert!(fixture.invoke(request, vec![granted]).await.is_err());
    assert_eq!(
        fixture.log().last().map(String::as_str),
        Some("answered refused:capability-absent")
    );
    assert_nothing_arrived(&[&granted_sink, &other_sink]).await;
    fixture.finish().await;
}

/// A signed request's deadline does not bound the grant it carries. A grant whose own expiry has
/// passed, inside a request that has not, is refused by the endpoint and never given to the
/// process: the process would accept it and the origin it names would be reached.
async fn a_grant_whose_own_expiry_has_passed_is_never_given_to_the_process() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let origin = origin_of(&sink.url());
    let fixture = Fixture::start(&[&sink], &ca, &sink.url()).await;

    // Control: the same grant with an unexpired expiry is given to the process and the origin it
    // names is reached, so the cases below are not refused for some other reason.
    let request = fixture.operation(10).await;
    let valid = fixture
        .grant(11, &origin, request, Fixture::deadline())
        .await;
    let _ = fixture.invoke(request, vec![valid]).await;
    assert!(fixture.log().iter().any(|line| line.starts_with("grant ")));
    sink.wait_for(1, WAIT).await;
    let told = fixture.log().len();

    let request = fixture.operation(20).await;
    let expired = fixture
        .grant(21, &origin, request, Timestamp::from_millis(1))
        .await;
    let error = refusal(fixture.invoke(request, vec![expired]).await);
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    assert!(
        error.to_string().ends_with("extension grant scope"),
        "refused by the endpoint's own check: {error}"
    );
    assert_eq!(
        fixture.log().len(),
        told,
        "the process was told nothing about the expired grant"
    );
    assert_eq!(
        sink.deliveries().len(),
        1,
        "only the control request was delivered"
    );
    fixture.finish().await;
}

/// Every effect an instance begins is recorded before it is attempted, and kept while its
/// outcome is unknown, so the record is bounded: a process that never stops asking cannot grow
/// it without limit. At the bound no further effect is attempted, and the refusal is typed. An
/// effect that finished does not count, however many there have been.
async fn an_instance_with_the_most_unfinished_effects_begins_no_more() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let fixture = Fixture::start(&[&sink], &ca, &sink.url()).await;
    let origin = origin_of(&sink.url());
    let mut tag = 100;
    async fn effect(fixture: &Fixture, origin: &str, tag: &mut u32) -> RequestId {
        *tag += 2;
        let request = fixture.operation(*tag).await;
        let granted = fixture
            .grant(*tag + 1, origin, request, Fixture::deadline())
            .await;
        let _ = fixture.invoke(request, vec![granted]).await;
        request
    }
    let attempted = |fixture: &Fixture| {
        fixture
            .log()
            .iter()
            .filter(|line| *line == "answered executed")
            .count()
    };
    // Some effects finish: the remote answers.
    for done in 1..=8 {
        effect(&fixture, &origin, &mut tag).await;
        assert_eq!(attempted(&fixture), done);
    }
    // Then the remote fails after acting, so each call's outcome stays unknown.
    sink.set_reply(rtk_testkit::Reply::Fail(503));
    let mut unknown_requests = Vec::new();
    for unknown in 1..=64 {
        unknown_requests.push(effect(&fixture, &origin, &mut tag).await);
        assert_eq!(
            attempted(&fixture),
            8 + unknown,
            "unfinished effect {unknown} was attempted although the finished ones do not count: {:?}",
            fixture.log().iter().rev().take(3).collect::<Vec<_>>()
        );
    }
    effect(&fixture, &origin, &mut tag).await;
    assert_eq!(
        fixture.log().last().map(String::as_str),
        Some("answered refused:overloaded"),
        "no 65th effect is begun while 64 are unfinished"
    );
    assert_eq!(sink.deliveries().len(), 72, "and none was sent");

    // A reconciler settles one of them. That frees its room without a swap, and no effect
    // already begun is attempted again.
    rtk_sdk::EffectRunner::new(fixture.runtime.endpoint().clone())
        .reconcile(
            &fixture.client,
            fixture.space,
            unknown_requests[0],
            rtk_proto::Resolution::Abandoned,
            String::new(),
        )
        .await
        .unwrap();
    effect(&fixture, &origin, &mut tag).await;
    assert_eq!(
        fixture.log().last().map(String::as_str),
        Some("answered executed"),
        "a settled effect leaves room for the next"
    );
    assert_eq!(
        sink.deliveries().len(),
        73,
        "exactly the new effect was sent"
    );
    effect(&fixture, &origin, &mut tag).await;
    assert_eq!(
        fixture.log().last().map(String::as_str),
        Some("answered refused:overloaded"),
        "and only that room"
    );
    fixture.finish().await;
}

/// PRD §16.4: a capability expires, and a grant states when. A grant that is valid when the
/// invocation is admitted, and is handed to the process, confers nothing once it has expired: a
/// process that waits for it to lapse before asking for its effect is refused before any lookup,
/// journal entry or send, however long the request itself stays valid.
async fn a_grant_that_expires_during_the_invocation_authorizes_no_later_effect() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let origin = origin_of(&sink.url());
    let fixture = Fixture::start_with(
        &[&sink],
        &ca,
        Script {
            destination: sink.url(),
            effect_after_ms: 12_000,
            ..Script::default()
        },
    )
    .await;

    // Control: a grant that outlasts the wait authorizes the same late effect.
    let request = fixture.operation(10).await;
    let lasting = fixture
        .grant(11, &origin, request, Fixture::deadline())
        .await;
    let _ = fixture.invoke(request, vec![lasting]).await;
    assert_eq!(
        fixture.log().last().map(String::as_str),
        Some("answered executed")
    );
    sink.wait_for(1, WAIT).await;

    let request = fixture.operation(20).await;
    let expires = fixture
        .runtime
        .endpoint()
        .now()
        .saturating_add(DurationMs::from_secs(8));
    let lapsing = fixture.grant(21, &origin, request, expires).await;
    let told = fixture.log().len();
    let _ = fixture.invoke(request, vec![lapsing]).await;
    let log = fixture.log();
    assert!(
        log[told..].iter().any(|line| line.starts_with("grant ")),
        "the grant was admitted and given to the process: {log:?}"
    );
    assert_eq!(
        log.last().map(String::as_str),
        Some("answered refused:policy-denied")
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(sink.deliveries().len(), 1, "only the control was sent");
    fixture.finish().await;
}

/// PRD §16.2(d): error strings and logs are sanitized and size-limited, and exported logs are a
/// declared destination. A completed invocation decoded from the process says whatever that
/// process chose, so the endpoint decides the export itself, from the module it verified and the
/// log grant it admitted, and sanitizes and cuts every line again.
async fn logs_leave_only_under_a_log_grant_and_as_the_endpoint_sanitized_them() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let fixture = Fixture::start_with(
        &[&sink],
        &ca,
        Script {
            destination: sink.url(),
            logs: Some(vec![
                "HOSTILE-LOG\u{7}\u{1b}[31m".to_owned(),
                "y".repeat(5000),
            ]),
            ..Script::default()
        },
    )
    .await;
    // The module declares the destination, but this invocation holds no log grant.
    let request = fixture.operation(10).await;
    fixture
        .invoke(request, Vec::new())
        .await
        .expect("the forged invocation completes");
    assert!(
        !exported().contains("HOSTILE-LOG"),
        "exported without a log grant: {}",
        exported()
    );
    // Under a log grant the same logs leave, as the endpoint sanitized and cut them.
    let request = fixture.operation(20).await;
    let grant = fixture
        .grant_of(21, Capability::Log, request, Fixture::deadline())
        .await;
    fixture
        .invoke(request, vec![grant])
        .await
        .expect("the forged invocation completes");
    let exported = exported();
    assert!(exported.contains("HOSTILE-LOG??[31m"), "{exported}");
    assert!(exported.contains(&"y".repeat(1024)), "{exported}");
    assert!(
        !exported.contains(&"y".repeat(1025)),
        "a line is cut at 1024 bytes"
    );
    assert!(sink.deliveries().is_empty());
    fixture.finish().await;
}

/// PRD §16.5 step 2: let in-flight invocations finish within a deadline, then cancel the rest,
/// and cancel outstanding asynchronous host calls (§16.3: blocking host calls can be
/// cancelled). A host call that a long invocation starts late is cancelled when the swap's drain
/// ends, not when its transport gives up. The remote here answers only after thirty seconds.
async fn a_swap_cancels_a_host_call_that_outlives_its_drain() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    sink.set_reply(rtk_testkit::Reply::Delay(Duration::from_secs(30)));
    let fixture = Fixture::start_with(
        &[&sink],
        &ca,
        Script {
            destination: sink.url(),
            effect_after_ms: 8_000,
            ..Script::default()
        },
    )
    .await;
    let request = fixture.operation(10).await;
    let granted = fixture
        .grant(11, &origin_of(&sink.url()), request, Fixture::deadline())
        .await;
    let started = std::time::Instant::now();
    let (ended, swapped) = tokio::join!(
        async {
            let _ = fixture.invoke(request, vec![granted]).await;
            started.elapsed()
        },
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            fixture.swap().await.expect("the swap completes");
            started.elapsed()
        }
    );
    // The drain ends ten seconds after the swap begins, eleven after the invocation.
    assert!(
        ended < Duration::from_secs(16),
        "the host call ran on past the drain: {ended:?}"
    );
    assert!(swapped < Duration::from_secs(16), "{swapped:?}");
    assert!(
        fixture
            .log()
            .iter()
            .any(|line| line == "answered refused:timed-out (state unknown)"),
        "{:?}",
        fixture.log()
    );
    fixture.finish().await;
}

/// What only the generation being replaced could use is retired after its requests have ended,
/// not when the swap stops waiting for them: a request that outlived the drain may still be
/// exporting to a destination that generation declared. The forged process keeps one request
/// running past the drain and answers the swap at once, so only the endpoint's own ordering
/// can make the swap wait.
async fn a_swap_returns_only_after_the_requests_of_the_old_generation_have_ended() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let fixture = Fixture::start_with(
        &[&sink],
        &ca,
        Script {
            destination: sink.url(),
            pending_ms: 14_000,
            ..Script::default()
        },
    )
    .await;
    let request = fixture.operation(10).await;
    let started = std::time::Instant::now();
    let (ended, swapped) = tokio::join!(
        async {
            let _ = fixture.invoke(request, Vec::new()).await;
            started.elapsed()
        },
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            fixture.swap().await.expect("the swap completes");
            started.elapsed()
        }
    );
    assert!(
        ended > Duration::from_secs(12),
        "the request outlived the swap's drain: {ended:?}"
    );
    assert!(
        swapped >= ended,
        "the swap ended at {swapped:?}, before the old generation's request at {ended:?}"
    );
    fixture.finish().await;
}

/// PRD §16.5: effects the old generation started are reconciled under their effect class, and
/// the swap report lists them (the ones not yet reconciled). The process keeps a report of each
/// unknown effect; once a reconciler settles it, the endpoint has the process release it, so no
/// later swap lists it and it no longer counts against the reports the process may keep.
async fn a_reconciled_effect_is_released_by_the_process_and_no_longer_reported() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    sink.set_reply(rtk_testkit::Reply::Fail(503));
    let fixture = Fixture::start(&[&sink], &ca, &sink.url()).await;
    let request = fixture.operation(10).await;
    let granted = fixture
        .grant(11, &origin_of(&sink.url()), request, Fixture::deadline())
        .await;
    let _ = fixture.invoke(request, vec![granted]).await;
    let reported = |swapped: &rtkd_core::extension::Swapped| {
        swapped
            .effects
            .iter()
            .any(|attempt| attempt.request_id == request)
    };
    let swapped = fixture.swap().await.expect("the swap completes");
    assert!(reported(&swapped), "an unknown effect is reported");

    rtk_sdk::EffectRunner::new(fixture.runtime.endpoint().clone())
        .reconcile(
            &fixture.client,
            fixture.space,
            request,
            rtk_proto::Resolution::Abandoned,
            String::new(),
        )
        .await
        .unwrap();
    let swapped = fixture
        .swap_to(fixture.first_hash)
        .await
        .expect("the swap back completes");
    assert!(
        !reported(&swapped),
        "a reconciled effect is not reported again"
    );
    assert!(
        fixture.log().iter().any(|line| line == "acknowledged"),
        "the process was told to release its report: {:?}",
        fixture.log()
    );
    fixture.finish().await;
}

/// PRD §10.2: an at-least-once operation retries an ambiguous outcome automatically, and
/// duplicates are counted. A 2xx says the sink accepted the request (§17.3): one the operation's
/// contract does not name is recorded unknown, and it is never sent again.
async fn an_accepted_response_is_never_sent_again_even_at_least_once() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let fixture = Fixture::start_with(
        &[&sink],
        &ca,
        Script {
            destination: sink.url(),
            at_least_once: true,
            ..Script::default()
        },
    )
    .await;
    let origin = origin_of(&sink.url());

    // Control: a 503 is ambiguous, and the at-least-once operation sends it again.
    sink.set_reply(rtk_testkit::Reply::Fail(503));
    let request = fixture.operation(10).await;
    let granted = fixture
        .grant(11, &origin, request, Fixture::deadline())
        .await;
    let _ = fixture.invoke(request, vec![granted]).await;
    let retried = sink.deliveries().len();
    assert!(retried > 1, "an ambiguous failure is retried: {retried}");

    // A 201 the contract (200) does not name: accepted, unknown, and sent once.
    sink.set_reply(rtk_testkit::Reply::Fail(201));
    let request = fixture.operation(20).await;
    let granted = fixture
        .grant(21, &origin, request, Fixture::deadline())
        .await;
    let _ = fixture.invoke(request, vec![granted]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        sink.deliveries().len(),
        retried + 1,
        "an accepted request is never sent again"
    );
    fixture.finish().await;
}
