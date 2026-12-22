//! A gateway that performs the whole external effect (PRD §16.2, §16.3, §16.4, §16.5, §10):
//! the sandboxed host needs no network and no journal key, and keeps what it must to report.
//! Every case runs in a confined child that can open no socket, so a guest's network call can
//! only succeed through the gateway.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod common;
use common::*;
use rtk_proto::{ArgsCommitment, AttemptRecord, OutcomeStatus};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, EffectClass, EffectId, Generation, HasOutcome, MeterAxis,
    Outcome, RegistrationId, RequestId, Timestamp,
};
use rtk_wasm::*;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;

/// What the gateway does with one effect.
enum Step {
    /// It performs the effect and reports `status` for an attempt of `request`.
    Performed {
        status: OutcomeStatus,
        output: Vec<u8>,
        request: RequestId,
    },
    /// It fails before an attempt exists.
    Fails(Outcome),
    /// The effect is being performed until `Gate::release` is called; the wait can be cancelled.
    Held(Arc<Gate>, OutcomeStatus),
    /// It blocks its thread and ignores cancellation until released: a gateway that violates
    /// its contract.
    Stuck(Arc<Stuck>),
}
struct Gate {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: tokio::sync::Notify,
    dropped: AtomicBool,
}
impl Gate {
    fn new() -> (Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
        let (tx, entered) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                entered: Mutex::new(Some(tx)),
                release: tokio::sync::Notify::new(),
                dropped: AtomicBool::new(false),
            }),
            entered,
        )
    }
}
/// Records that a wait was dropped before it finished: the connection it stands for closes.
struct Cancelled<'a>(&'a Gate, bool);
impl Drop for Cancelled<'_> {
    fn drop(&mut self) {
        if !self.1 {
            self.0.dropped.store(true, Ordering::SeqCst);
        }
    }
}
struct Stuck {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: Mutex<bool>,
    wake: std::sync::Condvar,
}

/// Answers each effect with the next scripted step.
struct Gateway {
    script: Mutex<VecDeque<Step>>,
    calls: AtomicU64,
}
impl Gateway {
    fn new(steps: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(steps.into()),
            calls: AtomicU64::new(0),
        })
    }
}
fn execution(
    attempt: u64,
    status: OutcomeStatus,
    output: Vec<u8>,
    request: RequestId,
) -> GatewayExecution {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&attempt.to_le_bytes());
    GatewayExecution {
        attempt: AttemptRecord {
            attempt_id: AttemptId::from_bytes(id),
            effect_id: EffectId::from_bytes([0; 32]),
            request_id: request,
            claim_generation: Generation(1),
            effect_class: EffectClass::E3,
            executor: DeviceId::from_bytes([5; 16]),
            time: Timestamp::UNIX_EPOCH,
            disclosure_ref: None,
            args_commitment: ArgsCommitment([0; 32]),
        },
        status,
        outcome: match status {
            OutcomeStatus::Done => None,
            OutcomeStatus::FailedDefinite => Some(Outcome::Failed),
            OutcomeStatus::Unknown => Some(Outcome::OutcomeUnknown { reason: None }),
        },
        output: Zeroizing::new(output),
    }
}
impl HostGateway for Gateway {
    fn execute<'a>(
        &'a self,
        context: &'a EffectContext,
        _: EffectRequest<'a>,
    ) -> Option<HostFuture<'a, GatewayExecution>> {
        let request = context.scope.request;
        Some(Box::pin(async move {
            // The effect begins when the host starts waiting for it, not when it is asked for.
            let attempt = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let step = self.script.lock().unwrap().pop_front().expect("scripted");
            match step {
                Step::Performed {
                    status,
                    output,
                    request,
                } => Ok(execution(attempt, status, output, request)),
                Step::Fails(outcome) => Err(Error::Refused(outcome)),
                Step::Held(gate, status) => {
                    if let Some(tx) = gate.entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let mut waiting = Cancelled(&gate, false);
                    gate.release.notified().await;
                    waiting.1 = true;
                    Ok(execution(attempt, status, Vec::new(), request))
                }
                Step::Stuck(block) => {
                    if let Some(tx) = block.entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let released = block.released.lock().unwrap();
                    let _guard = block
                        .wake
                        .wait_timeout_while(
                            released,
                            std::time::Duration::from_secs(3),
                            |released| !*released,
                        )
                        .unwrap();
                    Ok(execution(attempt, OutcomeStatus::Done, Vec::new(), request))
                }
            }
        }))
    }
    fn begin<'a>(
        &'a self,
        _: &'a EffectContext,
        _: EffectRequest<'a>,
    ) -> HostFuture<'a, JournaledAttempt> {
        unreachable!("the split path is not used when a gateway executes")
    }
    fn finish<'a>(&'a self, _: &'a JournaledAttempt, _: OutcomeStatus) -> HostFuture<'a, ()> {
        unreachable!("the split path is not used when a gateway executes")
    }
    fn use_secret<'a>(
        &'a self,
        _: &'a EffectContext,
        _: &'a SecretRequest,
        _: &'a JournaledAttempt,
    ) -> HostFuture<'a, Zeroizing<Vec<u8>>> {
        unreachable!("no credential is used")
    }
}

fn module_calling(request: &NetworkRequest) -> String {
    let bytes = rtk_codec::to_vec(request).unwrap();
    let escaped: String = bytes.iter().map(|b| format!("\\{b:02x}")).collect();
    format!(
        r#"(module
      (import "rtk" "http" (func $http (param i64 i64 i64) (result i64)))
      (import "rtk" "buffer_read" (func $read (param i64 i64 i64) (result i64)))
      (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1) (data (i32.const 0) "{escaped}")
      (func (export "run") (result i32) (local $len i64)
        i64.const 0 i64.const {} i64.const 0 call $http
        i64.const 8192 i64.const {} call $read local.set $len
        i64.const 8192 local.get $len i64.const 0 call $emit drop local.get $len i32.wrap_i64))"#,
        bytes.len(),
        request.response_limit
    )
}

/// An instance that may call `origin` through `gateway`. Nothing in this process can open a
/// connection, so there is no other way for the call to succeed.
fn instance(
    host: &dyn ExtensionHost,
    origin: &str,
    request: &NetworkRequest,
    gateway: Arc<Gateway>,
    clock: Option<Arc<rtk_env::ManualClock>>,
    budgets: Budgets,
) -> ExtensionInstance {
    let caps = [
        Capability::Network {
            origin: origin.into(),
        },
        Capability::Output,
    ];
    let mut m = manifest(caps.clone());
    m.side = Side::Broker;
    let mut services = HostServices {
        gateway: Some(gateway),
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    if let Some(clock) = clock {
        services.clock = clock;
    }
    let inst = ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(host, m, &module_calling(request)),
        isolated_placement(),
        budgets,
        services,
    )
    .unwrap();
    inst.acknowledge_declaration(inst.declaration().unwrap())
        .unwrap();
    authorize(&inst, caps);
    inst
}
fn request_to(origin: &str, response_limit: u32) -> NetworkRequest {
    NetworkRequest {
        destination: format!("{origin}/api"),
        body: b"ping".to_vec(),
        response_limit,
    }
}
async fn call(inst: &ExtensionInstance) -> Result<InvocationResult> {
    let inst = inst.clone();
    tokio::task::spawn_blocking(move || inst.invoke(scope(), InvocationInput::Empty))
        .await
        .unwrap()
}
fn hot_swap_to_empty(host: &dyn ExtensionHost, inst: &ExtensionInstance) -> SwapReport {
    let mut m = manifest([]);
    m.side = Side::Broker;
    let next = compiled(host, m, &module(&[], "i32.const 1"));
    inst.hot_swap(next, vec![], None, DurationMs::ZERO).unwrap()
}
fn performed(status: OutcomeStatus, output: &[u8]) -> Step {
    Step::Performed {
        status,
        output: output.to_vec(),
        request: scope().request,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_executing_gateway_runs_the_effect_so_the_sandbox_needs_no_network() {
    if !isolate_test("an_executing_gateway_runs_the_effect_so_the_sandbox_needs_no_network").await {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test:8443";
    let request = request_to(origin, 64);
    let build = |steps: Vec<Step>| {
        instance(
            &*host,
            origin,
            &request,
            Gateway::new(steps),
            None,
            Budgets::default(),
        )
    };

    // A completed effect hands the guest only its bounded response, tagged on the way out, and
    // leaves nothing to report or to hold.
    let done = build(vec![performed(OutcomeStatus::Done, b"pong")]);
    let out = call(&done).await.unwrap();
    assert_eq!(out.value, 4);
    assert_eq!(out.output[0].bytes.as_slice(), b"pong");
    assert_eq!(out.output[0].trust_floor, TrustFloor::External);
    assert!(hot_swap_to_empty(&*host, &done).effects.is_empty());
    assert_eq!(done.usage().unwrap().host_allocation, 0);

    // A definite failure is the effect's own typed outcome, and nothing is left to report.
    let failed = build(vec![performed(OutcomeStatus::FailedDefinite, b"")]);
    assert_eq!(
        call(&failed).await.err().unwrap().outcome(),
        Outcome::Failed
    );
    assert!(hot_swap_to_empty(&*host, &failed).effects.is_empty());

    // An effect whose outcome is unknown stays in the swap report, which a swap does not revoke.
    let unknown = build(vec![performed(OutcomeStatus::Unknown, b"")]);
    assert!(matches!(
        call(&unknown).await.err().unwrap().outcome(),
        Outcome::OutcomeUnknown { .. }
    ));
    let report = hot_swap_to_empty(&*host, &unknown);
    assert_eq!(report.effects.len(), 1);
    assert_eq!(report.effects[0].status, OutcomeStatus::Unknown);
    assert_eq!(report.effects[0].attempt.request_id, scope().request);

    // An attempt that is not this invocation's request is not believed.
    let forged = build(vec![Step::Performed {
        status: OutcomeStatus::Done,
        output: b"pong".to_vec(),
        request: RequestId::from_bytes([99; 16]),
    }]);
    assert_eq!(
        call(&forged).await.err().unwrap().outcome(),
        Outcome::PolicyDenied
    );

    // The response is bounded by what the guest asked for: more than that is never handed over.
    let oversized = instance(
        &*host,
        origin,
        &request_to(origin, 16),
        Gateway::new(vec![performed(OutcomeStatus::Done, &[7; 100])]),
        None,
        Budgets::default(),
    );
    assert_eq!(
        call(&oversized).await.err().unwrap().outcome(),
        Outcome::ExtensionBudgetExceeded {
            axis: MeterAxis::Output
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_the_host_refuses_or_cannot_afford_never_reaches_the_gateway() {
    if !isolate_test("a_call_the_host_refuses_or_cannot_afford_never_reaches_the_gateway").await {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test";
    let gateway = Gateway::new(Vec::new());
    // The guest may reach `sink.test` and nothing else: another origin, and an address written
    // as a number, are refused before the gateway is asked.
    for destination in ["https://other.test/api", "https://2130706433/api"] {
        let request = NetworkRequest {
            destination: destination.into(),
            body: Vec::new(),
            response_limit: 128,
        };
        let inst = instance(
            &*host,
            origin,
            &request,
            gateway.clone(),
            None,
            Budgets::default(),
        );
        assert!(call(&inst).await.is_err(), "{destination}");
    }
    // The external request and byte budgets are charged first, and fail closed on the same
    // typed axis, leaving the instance's neighbors unharmed.
    for bytes in [false, true] {
        let mut budgets = Budgets::default();
        if bytes {
            budgets.instance.external_bytes = 10;
        } else {
            budgets.instance.external_requests = 0;
        }
        let inst = instance(
            &*host,
            origin,
            &request_to(origin, 128),
            gateway.clone(),
            None,
            budgets,
        );
        assert_eq!(
            call(&inst).await.err().unwrap().outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::ExternalRequests
            }
        );
        let healthy = ExtensionInstance::install(
            RegistrationId::from_bytes([6; 16]),
            compiled(&*host, manifest([]), &module(&[], "i32.const 19")),
            isolated_placement(),
            Budgets::default(),
            HostServices::default(),
        )
        .unwrap();
        assert_eq!(
            healthy
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            19
        );
    }
    assert_eq!(gateway.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_swap_cancels_the_wait_for_an_effect_the_gateway_is_still_performing() {
    if !isolate_test("a_swap_cancels_the_wait_for_an_effect_the_gateway_is_still_performing").await
    {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test:8443";
    let (gate, entered) = Gate::new();
    let inst = instance(
        &*host,
        origin,
        &request_to(origin, 64),
        Gateway::new(vec![Step::Held(gate.clone(), OutcomeStatus::Unknown)]),
        None,
        Budgets::default(),
    );
    let caller = inst.clone();
    let task = tokio::task::spawn_blocking(move || caller.invoke(scope(), InvocationInput::Empty));
    entered.await.unwrap();
    let report = hot_swap_to_empty(&*host, &inst);
    // The wait was dropped, which is what closes the connection it stands for; the guest was
    // refused. The host never received an attempt for an effect still in progress, so the
    // endpoint's own record of it, not this report, is what names it after the swap.
    assert!(task.await.unwrap().is_err());
    assert!(gate.dropped.load(Ordering::SeqCst));
    assert!(report.effects.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_failure_counts_against_the_destination_window_and_the_window_resets() {
    if !isolate_test(
        "a_gateway_failure_counts_against_the_destination_window_and_the_window_resets",
    )
    .await
    {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test";
    let clock = Arc::new(rtk_env::ManualClock::new(Timestamp::UNIX_EPOCH));
    let mut budgets = Budgets::default();
    budgets.instance.external_requests = 1;
    budgets.instance.external_window = DurationMs::from_millis(10);
    let inst = instance(
        &*host,
        origin,
        &request_to(origin, 16),
        Gateway::new(vec![
            Step::Fails(Outcome::JournalUnavailable),
            Step::Fails(Outcome::JournalUnavailable),
        ]),
        Some(clock.clone()),
        budgets,
    );
    assert_eq!(
        call(&inst).await.err().unwrap().outcome(),
        Outcome::JournalUnavailable
    );
    assert_eq!(
        call(&inst).await.err().unwrap().outcome(),
        Outcome::ExtensionBudgetExceeded {
            axis: MeterAxis::ExternalRequests
        }
    );
    clock.advance(DurationMs::from_millis(10));
    assert_eq!(
        call(&inst).await.err().unwrap().outcome(),
        Outcome::JournalUnavailable
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_report_slot_is_reserved_before_the_gateway_answers() {
    if !isolate_test("a_report_slot_is_reserved_before_the_gateway_answers").await {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test";
    let (gate, entered) = Gate::new();
    let mut steps: Vec<Step> = (0..255)
        .map(|_| performed(OutcomeStatus::Unknown, b""))
        .collect();
    steps.push(Step::Held(gate.clone(), OutcomeStatus::Unknown));
    let gateway = Gateway::new(steps);
    let mut budgets = Budgets::default();
    budgets.instance.external_requests = 512;
    budgets.instance.external_bytes = 1024 * 1024;
    let inst = instance(
        &*host,
        origin,
        &request_to(origin, 16),
        gateway.clone(),
        None,
        budgets,
    );
    for _ in 0..255 {
        assert!(call(&inst).await.is_err());
    }
    let last = inst.clone();
    let pending = tokio::task::spawn_blocking(move || last.invoke(scope(), InvocationInput::Empty));
    entered.await.unwrap();
    // The slot of the 256th effect is held while the gateway is still working on it, so one more
    // is refused before it can be started.
    let excess = call(&inst).await.err().unwrap().outcome();
    gate.release.notify_one();
    assert_eq!(excess, Outcome::Overloaded);
    assert!(pending.await.unwrap().is_err());
    assert_eq!(gateway.calls.load(Ordering::SeqCst), 256);
    let report = hot_swap_to_empty(&*host, &inst);
    assert_eq!(report.effects.len(), 256);
    assert!(inst.usage().unwrap().host_allocation > 0);
    for effect in report.effects {
        inst.acknowledge_effect(effect.attempt.attempt_id).unwrap();
    }
    assert_eq!(inst.usage().unwrap().host_allocation, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_uncooperative_gateway_leaves_the_instance_closed_after_the_quiesce_timeout() {
    if !isolate_test(
        "an_uncooperative_gateway_leaves_the_instance_closed_after_the_quiesce_timeout",
    )
    .await
    {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test";
    let (tx, entered) = tokio::sync::oneshot::channel();
    let block = Arc::new(Stuck {
        entered: Mutex::new(Some(tx)),
        released: Mutex::new(false),
        wake: std::sync::Condvar::new(),
    });
    let inst = instance(
        &*host,
        origin,
        &request_to(origin, 16),
        Gateway::new(vec![Step::Stuck(block.clone())]),
        None,
        Budgets::default(),
    );
    let worker = inst.clone();
    let pending =
        tokio::task::spawn_blocking(move || worker.invoke(scope(), InvocationInput::Empty));
    entered.await.unwrap();
    let mut m = manifest([]);
    m.side = Side::Broker;
    let module = compiled(&*host, m, &module(&[], "i32.const 0"));
    let swapper = inst.clone();
    let result = tokio::task::spawn_blocking(move || {
        swapper.hot_swap(module, vec![], None, DurationMs::ZERO)
    })
    .await
    .unwrap();
    *block.released.lock().unwrap() = true;
    block.wake.notify_all();
    // A gateway that ignores cancellation ends in a bounded grace and a closed instance; the
    // supervisor ends the process.
    assert!(matches!(result, Err(Error::QuiesceTimeout)));
    assert!(matches!(
        inst.invoke(scope(), InvocationInput::Empty),
        Err(Error::Quiescing)
    ));
    assert!(pending.await.unwrap().is_err());
    assert_eq!(inst.active_invocations().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finished_effects_release_their_report_slots_without_acknowledgment() {
    if !isolate_test("finished_effects_release_their_report_slots_without_acknowledgment").await {
        return;
    }
    let host = network_host();
    let origin = "https://sink.test";
    let mut budgets = Budgets::default();
    budgets.instance.external_requests = 400;
    let gateway = Gateway::new(
        (0..300)
            .map(|_| performed(OutcomeStatus::FailedDefinite, b""))
            .collect(),
    );
    let inst = instance(
        &*host,
        origin,
        &request_to(origin, 16),
        gateway.clone(),
        None,
        budgets,
    );
    for _ in 0..300 {
        let error = call(&inst).await.err().unwrap();
        assert_eq!(error.outcome(), Outcome::Failed);
        assert_eq!(inst.usage().unwrap().host_allocation, 0);
    }
    assert_eq!(gateway.calls.load(Ordering::SeqCst), 300);
}
