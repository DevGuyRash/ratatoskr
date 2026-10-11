//! Untrusted UTF-8/JSON and integer handles through the public ABI.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "support/surface.rs"]
mod surface;

use proptest::prelude::*;
use rtk_ffi::*;
use rtk_proto::PrincipalKind;
use rtk_types::{HeaderDigest, MessageRef, Seq};
use serde_json::{Value, json};
use std::ffi::c_void;
use surface::{outcome, success};

unsafe extern "C" fn noop(_: *mut c_void, _: u64) {}

proptest! {
    #[test]
    fn arbitrary_input_and_invalid_handles_are_rejected_without_unwinding(bytes in prop::collection::vec(any::<u8>(), 0..8192), id in any::<u64>()) {
        // No resources are provisioned in this process; every integer is an invalid handle.
        // SAFETY: bytes owns the initialized input for the synchronous call.
        let result = unsafe { rtk_client_call(id, bytes.as_ptr(), bytes.len()) };
        prop_assert_eq!(result.code, 2);
        prop_assert_eq!(&result.outcome[..result.outcome_len as usize], b"malformed");
        prop_assert_eq!(result.value, 0);
        prop_assert_eq!(rtk_buffer_len(id).code, 2);
    }
}

#[test]
fn pointer_bounds_are_checked_before_access_and_headers_match_constants() {
    for len in [0, 1, MAX_BYTES + 1, isize::MAX as usize, usize::MAX] {
        // SAFETY: Null/zero and rejected null/oversized ranges need no readable allocation.
        assert_eq!(unsafe { rtk_client_call(0, std::ptr::null(), len) }.code, 2);
    }
    let header = include_str!("../include/rtk.h");
    assert_eq!(rtk_abi_version(), ABI_VERSION);
    assert!(header.contains(&format!("#define RTK_ABI_VERSION {ABI_VERSION}u")));
    assert!(header.contains(&format!("#define RTK_OUTCOME_BYTES {OUTCOME_BYTES}")));
    assert!(header.contains(&format!("#define RTK_MAX_BYTES {MAX_BYTES}u")));
    assert!(header.contains(&format!("#define RTK_MAX_WAIT_MS {MAX_WAIT_MS}u")));
    for outcome in rtk_api::outcomes::samples() {
        assert!(outcome.to_string().len() <= OUTCOME_BYTES);
    }
}

#[test]
fn structure_aware_requests_reach_a_provisioned_client_without_panics_or_leaks() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let pki = common::system_pki();
    let member = runtime.block_on(common::Member::enroll(&pki, 880, PrincipalKind::Human));
    let space = runtime
        .block_on(member.endpoint.create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        ))
        .unwrap();
    let configuration = prepare_existing(member.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));

    let strategy = prop_oneof![
        Just(json!({"op":"device"})),
        Just(json!({"op":"identity"})),
        Just(json!({"op":"spaces"})),
        Just(json!({"op":"inbox"})),
        Just(json!({"op":"pair"})),
        any::<u64>().prop_map(move |seq| {
            json!({
                "op":"receive",
                "message": MessageRef {
                    space,
                    seq: Seq(seq),
                    header_digest: HeaderDigest::from_bytes([0; 32]),
                }
            })
        }),
        any::<[u8; 16]>().prop_map(|id| json!({"op":"sent-ref", "id":id})),
        any::<[u8; 16]>().prop_map(|id| json!({"op":"proposal", "id":id})),
    ];
    let mut runner = proptest::test_runner::TestRunner::default();
    runner
        .run(&strategy, |request| {
            let result = surface::call(client, request);
            prop_assert_ne!(outcome(&result), "outcome-unknown");
            if result.value != 0 {
                prop_assert_eq!(rtk_free(result.value).code, 0);
            }
            Ok(())
        })
        .unwrap();

    let mut deep = Value::Null;
    for _ in 0..128 {
        deep = Value::Array(vec![deep]);
    }
    let deep_result = surface::call(client, json!({"op":"device", "nested":deep}));
    assert_eq!(outcome(&deep_result), "malformed");
    let wrong_type = surface::call(client, json!({"op":"open-space", "space":42}));
    assert_eq!(outcome(&wrong_type), "malformed");
    let valid = serde_json::to_vec(&json!({"op":"device"})).unwrap();
    // SAFETY: `valid` owns initialized immutable JSON bytes for this synchronous call.
    let valid_result = unsafe { rtk_client_call(client, valid.as_ptr(), valid.len()) };
    let valid_buffer = success(valid_result);
    success(rtk_free(valid_buffer));
    let mut oversized = valid;
    oversized.resize(MAX_BYTES + 1, b' ');
    // SAFETY: `oversized` owns initialized immutable bytes for the synchronous call.
    let oversized_result = unsafe { rtk_client_call(client, oversized.as_ptr(), oversized.len()) };
    assert_eq!(outcome(&oversized_result), "malformed");
    assert_eq!(oversized_result.code, 2);
    assert_eq!(oversized_result.value, 0);

    let stream = success(rtk_stream_create(client));
    // SAFETY: The callback is valid and the stream remains live throughout each synchronous call.
    let out_of_bounds =
        unsafe { rtk_stream_poll(stream, MAX_WAIT_MS + 1, Some(noop), std::ptr::null_mut()) };
    assert_eq!(outcome(&out_of_bounds), "malformed");
    assert_eq!(out_of_bounds.code, 2);
    assert_eq!(out_of_bounds.value, 0);
    // SAFETY: The same valid callback proves the stream remains usable after the refusal.
    let initial = unsafe { rtk_stream_poll(stream, 0, Some(noop), std::ptr::null_mut()) };
    assert_eq!(initial.code, 0);
    assert_eq!(initial.value, 1);
    success(rtk_free(stream));

    let probe = prepare_existing(member.endpoint.clone()).unwrap();
    success(rtk_free(probe));
    success(rtk_free(client));
}
