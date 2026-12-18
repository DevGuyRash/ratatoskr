//! A running daemon API socket over one team member's endpoint, with the real call components.
#![allow(dead_code)]
use crate::common;
use rtk_api::{Operation, Request, dto::*};
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    ops::DispatchContext,
};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

struct Executor(Arc<DispatchContext>);
impl ApiExecutor for Executor {
    async fn execute(
        &self,
        caller: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch_with_caller(
            Some(caller),
            request.operation(),
            request,
            self.0.clone(),
        )
        .await
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}
pub struct Socket {
    pub client: rtk_api::LocalClient,
    pub runtime: Arc<rtkd_core::endpoint::EndpointRuntime>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<rtkd_core::Result<()>>,
    pub directory: tempfile::TempDir,
}
impl Socket {
    pub async fn start(
        member: &common::Member,
        broker: Arc<rtk_sdk::BrokerClient>,
        pki: &common::Pki,
    ) -> Self {
        Self::with_bandwidth(member, broker, pki, 160000).await
    }
    pub async fn with_bandwidth(
        member: &common::Member,
        broker: Arc<rtk_sdk::BrokerClient>,
        pki: &common::Pki,
        downlink: u64,
    ) -> Self {
        Self::provisioned(member, broker, pki, |components| {
            format!(
                "[calls]\nmeasured_downlink_bps={downlink}\ncomponent_directory={components:?}\n"
            )
        })
        .await
    }
    /// A daemon whose `[calls]` section is `calls(directory the built components are in)`.
    pub async fn provisioned(
        member: &common::Member,
        broker: Arc<rtk_sdk::BrokerClient>,
        pki: &common::Pki,
        calls: impl FnOnce(&std::path::Path) -> String,
    ) -> Self {
        let media =
            tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-calls-media"))
                .await
                .unwrap();
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-forwarder"))
            .await
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("api.sock");
        let runtime = Arc::new(
            rtkd_core::endpoint::EndpointRuntime::from_endpoint(
                member.endpoint.clone(),
                pki.release.clone(),
                pki.root.verifying_key(),
                directory.path().to_owned(),
                Some(broker),
            )
            .await
            .unwrap(),
        );
        let config =
            rtkd_core::config::DaemonConfig::from_toml(&calls(media.parent().unwrap())).unwrap();
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let (changes, _) = tokio::sync::watch::channel(0);
        let context = Arc::new(DispatchContext {
            endpoint: Some(runtime.clone()),
            config: rtkd_core::config::ConfigStore::open(
                directory.path().join("daemon.toml"),
                config,
                pki.pool.clone(),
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
            },
            running: vec![DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: directory.path().to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: Default::default(),
            caller: None,
            lifecycle: Default::default(),
        });
        let server = LocalApi::bind(
            &path,
            nix::unistd::geteuid().as_raw(),
            tokens,
            Arc::new(Executor(context)),
            &Default::default(),
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
        let mut client = rtk_api::LocalClient::new(path, nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        Self {
            client,
            runtime,
            cancel,
            task,
            directory,
        }
    }
    pub async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(input, Duration::from_secs(60))
            .await
            .unwrap()
    }
    pub async fn close(self) {
        self.runtime.stop_monitoring().await;
        self.cancel.cancel();
        self.task.await.unwrap().unwrap();
    }
}
pub fn completed<T: std::fmt::Debug>(reply: Response<T>) -> T {
    match reply.reply {
        Reply::Completed { result } => result,
        reply => panic!("required completion: {reply:?}"),
    }
}
