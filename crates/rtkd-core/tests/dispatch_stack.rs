//! The way from a request on the local API's socket to its operation leaves the operation room on
//! the stack: `rtk up` starts a broker below it, and an unoptimized daemon once had none left.
#![cfg(unix)]
use rtk_api::{LocalClient, dto::Empty, ops};
use rtkd_core::api::{ApiCaller, ApiExecutor, LocalApi};
use rtkd_core::ops::DispatchContext;
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;

/// A quarter of what a worker thread has when nobody says otherwise. Programs give theirs more
/// (`rtk_env::STACK`), which is for the operations and not for the way there.
const QUARTER: usize = 512 * 1024;

struct Daemon(Arc<DispatchContext>);
impl ApiExecutor for Daemon {
    async fn execute(
        &self,
        caller: ApiCaller,
        request: rtk_api::Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        let operation = request.operation();
        rtkd_core::ops::dispatch_with_caller(Some(caller), operation, request, self.0.clone()).await
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}

/// Too much stack ends this process with "has overflowed its stack". The operation itself is one
/// that needs none: without an endpoint it is refused at once.
#[test]
fn a_request_reaches_its_operation_on_a_quarter_of_a_worker_stack() {
    let serving = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_stack_size(QUARTER)
        .enable_all()
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("api.sock");
    let uid = nix::unistd::geteuid().as_raw();
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let pool = rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap());
    let context = Arc::new(DispatchContext {
        endpoint: None,
        config: rtkd_core::config::ConfigStore::open(
            directory.path().join("daemon.toml"),
            Default::default(),
            Arc::new(pool.unwrap()),
        )
        .unwrap(),
        classes: rtk_api::dto::ClassReport {
            construction_id: None,
            enforcement: rtk_types::EnforcementClass::X0,
            custodian: rtk_types::CustodianClass::Sc3,
            controller: rtk_types::ControllerSeparation::Cc3,
            delegate: rtk_types::DelegateClass::D2,
            basis: rtk_api::dto::ClassBasis::Declared,
            s2_guidance: None,
            x2_unavailable: None,
            unavailable: vec![],
        },
        running: vec![],
        peers: vec![],
        custodian: None,
        state_dir: directory.path().to_owned(),
        embedded_broker: false,
        gateway: Default::default(),
        delegates: Default::default(),
        join_driver: Default::default(),
        changes: watch::channel(0).0,
        tokens: tokens.clone(),
        agents: Default::default(),
        caller: None,
        lifecycle: Default::default(),
    });
    let asking = tokio::runtime::Runtime::new().unwrap();
    let server = asking
        .block_on(async {
            let _on_the_small_stack = serving.enter();
            let loopback = Default::default();
            LocalApi::bind(&socket, uid, tokens, Arc::new(Daemon(context)), &loopback).await
        })
        .unwrap();
    serving.spawn(async move { server.run(std::future::pending::<()>()).await });
    let mut client = LocalClient::new(&socket, uid);
    client.set_token(token.authorization_header());
    let reply = asking
        .block_on(client.call::<ops::AirlockList>(&Empty {}, Duration::from_secs(60)))
        .unwrap();
    let reply = format!("{reply:?}");
    assert!(reply.contains("TargetUnavailable"), "{reply}");
}
