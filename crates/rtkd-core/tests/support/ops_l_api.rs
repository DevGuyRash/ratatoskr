#![allow(dead_code)]
use rtk_api::{LocalClient, Operation, dto::Response};
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    ops::DispatchContext,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct Executor(Arc<DispatchContext>);
impl ApiExecutor for Executor {
    async fn execute(
        &self,
        _: ApiCaller,
        request: rtk_api::Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch(request.operation(), request, self.0.clone()).await
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}

pub struct Api {
    pub client: LocalClient,
    tokens: rtk_ipc::TokenRegistry,
    socket: std::path::PathBuf,
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<rtkd_core::Result<()>>>,
}
impl Api {
    pub async fn start(
        path: &std::path::Path,
        runtime: Arc<rtkd_core::endpoint::EndpointRuntime>,
    ) -> Self {
        let pool = Arc::new(
            rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
        );
        let (changes, _) = watch::channel(0);
        let context = Arc::new(DispatchContext {
            endpoint: Some(runtime),
            config: rtkd_core::config::ConfigStore::open(
                path.join("daemon.toml"),
                Default::default(),
                pool,
            )
            .unwrap(),
            classes: rtk_api::dto::ClassReport {
                construction_id: None,
                enforcement: rtk_types::EnforcementClass::X0,
                custodian: rtk_types::CustodianClass::Sc3,
                controller: rtk_types::ControllerSeparation::Cc3,
                delegate: rtk_types::DelegateClass::D2,
                basis: rtk_api::dto::ClassBasis::Declared,
                unavailable: vec![],
            },
            running: vec![rtk_api::dto::DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: path.to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            changes,
        });
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let socket = path.join("api.sock");
        let server = LocalApi::bind(
            &socket,
            nix::unistd::geteuid().as_raw(),
            tokens.clone(),
            Arc::new(Executor(context)),
            &Default::default(),
        )
        .await
        .unwrap();
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let task = tokio::spawn(async move { server.run(cancel.cancelled()).await });
        let mut client = LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        Self {
            client,
            tokens,
            socket,
            stop,
            task: Some(task),
        }
    }
    pub fn another_client(&self) -> LocalClient {
        let token = self.tokens.mint(&mut rand_core::OsRng).unwrap();
        let mut client = LocalClient::new(&self.socket, nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        client
    }
    pub async fn call<O: Operation>(&self, request: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(request, Duration::from_secs(15))
            .await
            .unwrap()
    }
    pub async fn close(mut self) {
        self.stop.cancel();
        self.task.take().unwrap().await.unwrap().unwrap();
    }
}
impl Drop for Api {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
pub fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        rtk_api::dto::Reply::Completed { result } => result,
        reply => panic!("expected completed: {reply:?}"),
    }
}
