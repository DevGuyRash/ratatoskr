//! A gateway that performs the whole external effect (PRD §16.2, §16.4, §16.5, §10): the
//! sandboxed host needs no network and no journal key, and keeps what it must to report.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod common;
use common::*;
use rtk_proto::{ArgsCommitment, AttemptRecord, OutcomeStatus};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, EffectClass, EffectId, Generation, HasOutcome, Outcome,
    RegistrationId, RequestId, Timestamp,
};
use rtk_wasm::*;
use std::{collections::VecDeque, sync::Mutex};
use zeroize::Zeroizing;

/// Answers each effect with the next scripted result.
struct Executor {
    script: Mutex<VecDeque<(OutcomeStatus, Vec<u8>, RequestId)>>,
}
impl HostGateway for Executor {
    fn execute<'a>(
        &'a self,
        _: &'a EffectContext,
        _: EffectRequest<'a>,
    ) -> Option<HostFuture<'a, GatewayExecution>> {
        Some(Box::pin(async move {
            let (status, output, request) = self.script.lock().unwrap().pop_front().unwrap();
            Ok(GatewayExecution {
                attempt: AttemptRecord {
                    attempt_id: AttemptId::from_bytes([status as u8 + 1; 16]),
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
            })
        }))
    }
    fn http_outcome(
        &self,
        _: &EffectContext,
        _: &NetworkRequest,
        _: &rtk_net::HttpResponse,
    ) -> OutcomeStatus {
        unreachable!("the executing gateway interprets the response itself")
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
        i64.const 8192 i64.const 64 call $read local.set $len
        i64.const 8192 local.get $len i64.const 0 call $emit drop local.get $len i32.wrap_i64))"#,
        bytes.len()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_executing_gateway_runs_the_effect_so_the_sandbox_needs_no_network() {
    if !isolate_test("an_executing_gateway_runs_the_effect_so_the_sandbox_needs_no_network").await {
        return;
    }
    let s = scope();
    let origin = "https://sink.test:8443".to_owned();
    let request = NetworkRequest {
        destination: format!("{origin}/api"),
        body: b"ping".to_vec(),
        response_limit: 64,
    };
    let script = |entries: Vec<(OutcomeStatus, Vec<u8>, RequestId)>| {
        std::sync::Arc::new(Executor {
            script: Mutex::new(entries.into()),
        })
    };
    let caps = [
        Capability::Network {
            origin: origin.clone(),
        },
        Capability::Output,
    ];
    let host = network_host();
    let build = |gateway: std::sync::Arc<Executor>| {
        let mut m = manifest(caps.clone());
        m.side = Side::Broker;
        let inst = ExtensionInstance::install(
            RegistrationId::from_bytes([4; 16]),
            compiled(&*host, m, &module_calling(&request)),
            isolated_placement(),
            Budgets::default(),
            HostServices {
                // No `network`: nothing in this process can open a connection.
                gateway: Some(gateway),
                async_runtime: Some(tokio::runtime::Handle::current()),
                ..HostServices::default()
            },
        )
        .unwrap();
        inst.acknowledge_declaration(inst.declaration().unwrap())
            .unwrap();
        authorize(&inst, caps.clone());
        inst
    };
    let call = |inst: &ExtensionInstance| {
        let inst = inst.clone();
        let scope = scope();
        async move {
            tokio::task::spawn_blocking(move || inst.invoke(scope, InvocationInput::Empty))
                .await
                .unwrap()
        }
    };

    // A completed effect hands the guest only its bounded response, tagged on the way out.
    let done = build(script(vec![(
        OutcomeStatus::Done,
        b"pong".to_vec(),
        s.request,
    )]));
    let out = call(&done).await.unwrap();
    assert_eq!(out.value, 4);
    assert_eq!(out.output[0].bytes.as_slice(), b"pong");
    assert_eq!(out.output[0].trust_floor, TrustFloor::External);

    // A definite failure is the effect's own typed outcome, and nothing is left to report.
    let failed = build(script(vec![(
        OutcomeStatus::FailedDefinite,
        vec![],
        s.request,
    )]));
    assert_eq!(
        call(&failed).await.err().unwrap().outcome(),
        Outcome::Failed
    );
    let swapped = hot_swap_to_empty(&*host, &failed);
    assert!(swapped.effects.is_empty());

    // An effect whose outcome is unknown stays in the swap report, which a swap does not revoke.
    let unknown = build(script(vec![(OutcomeStatus::Unknown, vec![], s.request)]));
    assert!(matches!(
        call(&unknown).await.err().unwrap().outcome(),
        Outcome::OutcomeUnknown { .. }
    ));
    let report = hot_swap_to_empty(&*host, &unknown);
    assert_eq!(report.effects.len(), 1);
    assert_eq!(report.effects[0].status, OutcomeStatus::Unknown);
    assert_eq!(report.effects[0].attempt.request_id, s.request);

    // An attempt that is not this invocation's request is not believed.
    let other = RequestId::from_bytes([99; 16]);
    let forged = build(script(vec![(OutcomeStatus::Done, b"pong".to_vec(), other)]));
    assert_eq!(
        call(&forged).await.err().unwrap().outcome(),
        Outcome::PolicyDenied
    );
}

fn hot_swap_to_empty(host: &dyn ExtensionHost, inst: &ExtensionInstance) -> SwapReport {
    let mut m = manifest([]);
    m.side = Side::Broker;
    let next = compiled(host, m, &module(&[], "i32.const 1"));
    inst.hot_swap(next, vec![], None, DurationMs::ZERO).unwrap()
}
