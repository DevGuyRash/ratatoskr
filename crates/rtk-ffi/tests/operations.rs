//! The registry's operations through the C ABI, in process and at a running daemon (PRD §17.5:
//! every surface reaches the same typed operations, with the same typed outcomes).
#![cfg(any(unix, windows))]
#[path = "support/surface.rs"]
mod surface;

use rtk_ffi::{
    RtkResult, rtk_answers_next, rtk_answers_open, rtk_client_create, rtk_client_secret,
    rtk_daemon_open, rtk_endpoint_open, rtk_free, rtk_stream_cancel,
};
use serde_json::{Value, json};
use surface::{call, outcome, read, success, value};

fn ask(client: u64, operation: &str, arguments: Value) -> RtkResult {
    call(
        client,
        json!({ "operation": operation, "arguments": arguments }),
    )
}

fn answers(client: u64, operation: &str) -> RtkResult {
    let request = serde_json::to_vec(&json!({ "operation": operation, "arguments": {} })).unwrap();
    // SAFETY: `request` is initialized, immutable and live for the synchronous call.
    unsafe { rtk_answers_open(client, request.as_ptr(), request.len()) }
}

/// What holds wherever the operations are carried out.
fn reaches_the_registry(client: u64) {
    let spaces = value(client, json!({"operation":"space.list","arguments":{}}));
    assert_eq!(spaces["operation"], "space.list");
    assert_eq!(spaces["reply"]["status"], "completed", "{spaces}");
    assert!(spaces["reply"]["result"]["items"].is_array(), "{spaces}");

    // A refusal carries the whole answer, and its outcome is the one the answer states.
    let refused = ask(
        client,
        "message.read",
        json!({"message": {"space": rtk_types::SpaceId::from_bytes([1; 16]), "seq": 1,
            "header_digest": rtk_types::HeaderDigest::from_bytes([0; 32])}}),
    );
    assert_ne!(refused.code, 0);
    let said = outcome(&refused).to_owned();
    if refused.value != 0 {
        assert_eq!(read(refused.value)["reply"]["outcome"], said.as_str());
    }
    let unknown = ask(client, "no.such.operation", json!({}));
    assert_eq!((outcome(&unknown), unknown.value), ("malformed", 0));

    // A value goes with the operations that store one, and with no other.
    let list = serde_json::to_vec(&json!({"operation":"space.list","arguments":{}})).unwrap();
    // SAFETY: Both ranges are initialized, immutable and live for the synchronous call.
    let misplaced =
        unsafe { rtk_client_secret(client, list.as_ptr(), list.len(), list.as_ptr(), list.len()) };
    assert_eq!(outcome(&misplaced), "malformed");

    assert_eq!(outcome(&answers(client, "space.list")), "malformed");
    let watch = success(answers(client, "inbox.watch"));
    let page = read(success(rtk_answers_next(watch, 30_000)));
    assert_eq!(page["operation"], "inbox.watch");
    assert_eq!(outcome(&rtk_free(client)), "overloaded");
    // Nothing arrives, so waiting ends without an answer.
    let idle = rtk_answers_next(watch, 0);
    assert_eq!((idle.code, idle.value), (0, 0));
    success(rtk_stream_cancel(watch));
    assert_eq!(outcome(&rtk_answers_next(watch, 0)), "target-unavailable");
    success(rtk_free(watch));
}

#[test]
fn an_endpoint_in_this_process_answers_the_registry_and_starts_no_program() {
    let directory = rtk_testkit::private_tempdir().unwrap();
    let path = directory.path().to_str().unwrap().as_bytes();
    // SAFETY: `path` is initialized, immutable and live for the synchronous call.
    let configuration = success(unsafe { rtk_endpoint_open(path.as_ptr(), path.len()) });
    let client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));
    reaches_the_registry(client);

    // `up` without a broker starts one as a process of `rtkd`. This program is not `rtkd`.
    let up = ask(client, "up", json!({}));
    assert_eq!(outcome(&up), "capability-absent");
    assert!(read(up.value)["reply"]["reason"].is_string());
    success(rtk_free(client));
}

#[test]
fn a_running_daemon_answers_the_registry_through_the_c_abi() {
    let directory = rtk_testkit::private_tempdir().unwrap();
    let state = directory.path().join("state");
    let address = serde_json::to_vec(&json!({ "state_dir": state })).unwrap();
    let open = || {
        // SAFETY: `address` is initialized, immutable and live for the synchronous call.
        unsafe { rtk_daemon_open(address.as_ptr(), address.len()) }
    };
    // The library starts no daemon.
    assert_ne!(open().code, 0);

    // SAFETY: No other test of this program reads or writes this variable.
    unsafe { std::env::set_var("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd")) };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let lease = runtime
        .block_on(rtk_cli::DaemonLease::start_owned(
            &state,
            rtk_cli::session::Start {
                share: true,
                person: false,
            },
        ))
        .unwrap();
    let client = success(open());
    reaches_the_registry(client);
    let up = value(client, json!({"operation":"up","arguments":{}}));
    assert_eq!(up["reply"]["status"], "completed", "{up}");
    // This client holds no endpoint of its own.
    assert_eq!(
        outcome(&call(client, json!({"op":"device"}))),
        "capability-absent"
    );
    success(rtk_free(client));
    runtime.block_on(lease.shutdown());
}
