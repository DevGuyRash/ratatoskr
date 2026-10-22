//! WASM extensions through the shipped daemon and broker (PRD §16, §24 T9).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod support;
use rtk_api::{dto::*, ops};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_types::{
    DurationMs, E3Stance, EffectClass, OpClass, Outcome, PrincipalId, RequestId, SpaceId, ThreadId,
    WakeLevel,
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
