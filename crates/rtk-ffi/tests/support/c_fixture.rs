//! Only test-host provisioning. The C program owns and exercises the ABI handles.
#![cfg(target_os = "linux")]
// Reuse the SDK's public-interface fixtures rather than replicate its PKI, admission,
// sequencing, TLS or PostgreSQL decisions. No implementation-private item is accessed.
#[path = "../../../rtk-sdk/tests/common/mod.rs"]
mod common;
mod ipc;

use std::ffi::c_int;
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use rtk_ffi::{RtkResult, prepare_connector, prepare_existing, rtk_free};
use rtk_net::{Destination, Limits};
use rtk_proto::{Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, WssConnector};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_testkit::TestCa;
use serde_json::json;

/// Exact counterpart of struct fixture in client.c. All strings live through callback return.
#[repr(C)]
pub struct Fixture {
    configuration: u64,
    connector: u64,
    enrollment: *const u8,
    enrollment_len: usize,
    open_space: *const u8,
    open_space_len: usize,
    send: *const u8,
    send_len: usize,
    wss: *const u8,
    wss_len: usize,
    result_size: usize,
    result_alignment: usize,
}

type Exercise = unsafe extern "C" fn(*const Fixture) -> c_int;

/// Runs the fixture in the real C process and contains fixture panics at this test-only ABI.
///
/// # Safety
/// `exercise` must match Exercise, borrow Fixture only for the call, and never unwind.
// SAFETY: Test-only globally unique symbol with matching declaration in client.c.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_fixture_run(postgres: c_int, exercise: Exercise) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let pki = common::system_pki();
        if postgres != 0 {
            let (broker, cluster) = runtime
                .block_on(common::pg::broker(&pki))
                .expect("PostgreSQL required");
            // SAFETY: This function's caller guarantees the callback contract.
            unsafe { run(&runtime, &pki, &broker, exercise) };
            drop(broker);
            drop(cluster);
        } else {
            let broker = pki.sqlite_broker();
            // SAFETY: This function's caller guarantees the callback contract.
            unsafe { run(&runtime, &pki, &broker, exercise) };
        }
    }));
    if result.is_ok() { 0 } else { 1 }
}

/// # Safety
/// exercise must be a synchronous C callback as required by rtk_fixture_run.
unsafe fn run<P, J>(
    runtime: &tokio::runtime::Runtime,
    pki: &common::Pki,
    broker: &common::TestBroker<P, J>,
    exercise: Exercise,
) where
    P: PrimaryStore + JournalApplier + Send + Sync + 'static,
    J: JournalStore + Send + Sync + 'static,
{
    let ca = TestCa::new();
    let ipc_dir = tempfile::tempdir().unwrap();
    let ipc_path = ipc_dir.path().join("broker.sock");
    let uid = ipc_dir.path().metadata().unwrap().uid();
    let (alice, bob, b, space, port, ipc_task) = runtime.block_on(async {
        let alice = common::Member::enroll(pki, 911, PrincipalKind::Human).await;
        let bob = common::Member::enroll(pki, 912, PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let port = broker.listen_wss(&ca).await;
        let listener = rtk_ipc::UnixPeerListener::bind(&ipc_path, uid)
            .await
            .unwrap();
        let service = broker.clone();
        let ipc_task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                service.serve(ipc::Transport::new(stream), None);
            }
        });
        let make_connector = || {
            WssConnector::new(
                common::loopback_network(&ca, pki.clock.clone(), &[port]),
                Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap(),
                Limits::default(),
            )
        };
        let a = BrokerClient::start(alice.endpoint.clone(), make_connector());
        let b = BrokerClient::start(
            bob.endpoint.clone(),
            ipc::IpcConnector {
                path: ipc_path.clone(),
                uid,
            },
        );
        a.connected(common::WAIT).await.unwrap();
        b.connected(common::WAIT).await.unwrap();
        let space = common::direct_space(pki, &alice, &a, &bob).await;
        a.close().await;
        (alice, bob, b, space, port, ipc_task)
    });
    let info = runtime.block_on(alice.endpoint.space_info(space)).unwrap();
    let thread = info.main_thread;
    let incoming = bob.endpoint.clone();
    // Owned peer task: it must see the C client's actual encrypted send, then answer it.
    let peer = runtime.spawn(async move {
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut changes = incoming.changes();
            loop {
                for entry in incoming.inbox().await.unwrap() {
                    if let Ok(body) = incoming.body(entry.message).await
                        && let Payload::Text(text) = body.payload
                        && text.text == "hello from C \0 snowman ☃"
                    {
                        let reply = incoming
                            .send_text(space, thread, "hello from Rust".into())
                            .await
                            .unwrap();
                        b.wait_accepted(reply, common::WAIT).await.unwrap();
                        b.close().await;
                        return;
                    }
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("C client message arrived at SDK peer");
    });
    let configuration = prepare_existing(alice.endpoint.clone()).unwrap();
    let connector = prepare_connector(WssConnector::new(
        common::loopback_network(&ca, pki.clock.clone(), &[port]),
        Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap(),
        Limits::default(),
    ))
    .unwrap();
    let enrollment = serde_json::to_vec(
        &json!({"op":"enroll", "identity":runtime.block_on(alice.endpoint.identity()).unwrap()}),
    )
    .unwrap();
    let open_space = serde_json::to_vec(&json!({"op":"open-space", "space":space})).unwrap();
    let send = serde_json::to_vec(
        &json!({"op":"send", "space":space, "thread":thread, "text":"hello from C \0 snowman ☃"}),
    )
    .unwrap();
    let wss = serde_json::to_vec(&json!({
        "endpoint":format!("wss://127.0.0.1:{port}/v1/ws"),
        "ca":ca.cert_der().to_vec(),
        "addresses":["127.0.0.1"]
    }))
    .unwrap();
    let fixture = Fixture {
        configuration,
        connector,
        enrollment: enrollment.as_ptr(),
        enrollment_len: enrollment.len(),
        open_space: open_space.as_ptr(),
        open_space_len: open_space.len(),
        send: send.as_ptr(),
        send_len: send.len(),
        wss: wss.as_ptr(),
        wss_len: wss.len(),
        result_size: std::mem::size_of::<RtkResult>(),
        result_alignment: std::mem::align_of::<RtkResult>(),
    };
    // SAFETY: All pointed-to buffers are initialized, immutable and kept alive for the callback.
    let code = unsafe { exercise(&fixture) };
    if code != 0 {
        peer.abort();
    }
    let joined = runtime.block_on(peer);
    ipc_task.abort();
    let stopped = runtime.block_on(ipc_task).unwrap_err();
    assert!(stopped.is_cancelled());
    assert_eq!(code, 0, "C assertions");
    joined.unwrap();
    // C must have freed both supplied handles, proving the allocator/ownership round trip.
    assert_eq!(rtk_free(configuration).code, 2);
    assert_eq!(rtk_free(connector).code, 2);
    drop(bob);
    drop(alice);
    // Runtime shutdown owns and cancels the fixture broker's accept/session tasks.
}
