//! Admission reserves result storage before a mutation can commit.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "support/surface.rs"]
mod surface;
use rtk_ffi::*;
use rtk_proto::PrincipalKind;
use serde_json::json;
use surface::{call, outcome, read, success};

#[test]
fn a_full_handle_table_refuses_before_creating_a_space_and_recovers_after_free() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let pki = common::system_pki();
    let member = runtime.block_on(common::Member::enroll(&pki, 900, PrincipalKind::Human));
    let config = prepare_existing(member.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(config));
    success(rtk_free(config));
    let mut held = Vec::new();
    loop {
        match prepare_existing(member.endpoint.clone()) {
            Ok(handle) => held.push(handle),
            Err(rtk_types::Outcome::Overloaded) => break,
            Err(error) => panic!("unexpected provisioning failure: {error}"),
        }
    }
    let request = json!({"op":"create-space", "template":pki.template(rtk_policy::SpaceTemplate::Solo), "kind":rtk_sdk::SpaceKind::Solo});
    assert_eq!(outcome(&call(client, request.clone())), "overloaded");
    assert!(
        runtime
            .block_on(member.endpoint.spaces())
            .unwrap()
            .is_empty()
    );
    success(rtk_free(held.pop().unwrap()));
    let created = call(client, request);
    let space: rtk_types::SpaceId = serde_json::from_value(read(success(created))).unwrap();
    assert_eq!(
        runtime.block_on(member.endpoint.spaces()).unwrap(),
        vec![space]
    );
    for handle in held {
        success(rtk_free(handle));
    }
    success(rtk_free(client));
}
