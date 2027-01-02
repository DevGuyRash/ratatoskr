//! A daemon built without the optional call component (PRD §6.14, T38) answers every call
//! operation with the typed refusal, not with a review gate and not by pretending to serve.
#![cfg(not(feature = "calls"))]
use rtk_api::{OperationId, Request, dto::*};
use rtk_types::SpaceId;
use rtkd_core::{
    config::{ConfigStore, DaemonConfig},
    ops::DispatchContext,
};
use std::sync::Arc;

#[tokio::test]
async fn a_build_without_the_call_component_is_capability_absent() {
    let directory = rtk_testkit::private_tempdir().unwrap();
    let pool = Arc::new(
        rtk_crypto::ComputePool::new(
            std::num::NonZeroUsize::MIN,
            std::num::NonZeroUsize::new(4).unwrap(),
        )
        .unwrap(),
    );
    let (changes, _) = tokio::sync::watch::channel(0);
    let context = Arc::new(DispatchContext {
        endpoint: None,
        config: ConfigStore::open(
            directory.path().join("daemon.toml"),
            DaemonConfig::default(),
            pool,
        )
        .unwrap(),
        classes: ClassReport {
            construction_id: None,
            enforcement: rtk_types::EnforcementClass::X0,
            custodian: rtk_types::CustodianClass::Sc3,
            controller: rtk_types::ControllerSeparation::Cc3,
            delegate: rtk_types::DelegateClass::D2,
            basis: ClassBasis::Declared,
            unavailable: vec![],
            s2_guidance: None,
            x2_unavailable: None,
        },
        running: vec![],
        peers: vec![],
        custodian: None,
        state_dir: directory.path().to_owned(),
        embedded_broker: false,
        gateway: Default::default(),
        delegates: Default::default(),
        join_driver: Default::default(),
        changes,
        tokens: rtk_ipc::TokenRegistry::new(),
        agents: Default::default(),
        caller: None,
        lifecycle: Default::default(),
    });
    let reply = rtkd_core::ops::dispatch(
        OperationId::CallStart,
        Request::CallStart(CallStartRequest {
            space: SpaceId::from_bytes([1; 16]),
            thread: rtk_types::ThreadId::from_bytes([2; 16]),
            hidden_speaking: Some(true),
            wake: Default::default(),
            wake_targets: vec![],
        }),
        context,
    )
    .await
    .unwrap();
    assert_eq!(reply["reply"]["status"], "reported");
    assert_eq!(reply["reply"]["outcome"], "capability-absent");
}
