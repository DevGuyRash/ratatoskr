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
    async fn key_step(
        &self,
        caller: ApiCaller,
        step: rtkd_core::security_key::KeyStep,
    ) -> rtkd_core::Result<serde_json::Value> {
        self.0.key_step(caller, step).await
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}

pub struct Api {
    pub client: LocalClient,
    pub owner: rtk_ipc::BearerToken,
    context: Arc<DispatchContext>,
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
        Self::start_with_peers(path, runtime, vec![]).await
    }

    pub async fn start_with_peers(
        path: &std::path::Path,
        runtime: Arc<rtkd_core::endpoint::EndpointRuntime>,
        peers: Vec<(
            rtkd_core::process::ProcessRole,
            rtkd_core::supervisor::RoleHandle,
        )>,
    ) -> Self {
        let pool = Arc::new(
            rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
        );
        let (changes, _) = watch::channel(0);
        let tokens = rtk_ipc::TokenRegistry::new();
        let owner = tokens.mint(&mut rand_core::OsRng).unwrap();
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
                s2_guidance: None,
                x2_unavailable: None,
                unavailable: vec![],
            },
            running: vec![rtk_api::dto::DaemonRole::Endpoint],
            peers,
            custodian: None,
            state_dir: path.to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: rtkd_core::api::AgentDirectory::new(owner.id()),
            caller: None,
            lifecycle: Default::default(),
        });
        context.resume_joins().await;
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let socket = path.join("api.sock");
        let server = LocalApi::bind(
            &socket,
            nix::unistd::geteuid().as_raw(),
            tokens.clone(),
            Arc::new(Executor(context.clone())),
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
            owner: owner.authorization_header(),
            client,
            context,
            tokens,
            socket,
            stop,
            task: Some(task),
        }
    }
    /// The dispatch context the daemon's background owners run against.
    pub fn context(&self) -> Arc<DispatchContext> {
        self.context.clone()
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
        self.context.close_joins().await;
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
#[track_caller]
pub fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        rtk_api::dto::Reply::Completed { result } => result,
        reply => panic!("expected completed: {reply:?}"),
    }
}

pub async fn broker_runtime() -> (
    tempfile::TempDir,
    Arc<rtkd_core::endpoint::EndpointRuntime>,
    rtk_sdk::local_broker::LocalSequencer,
    rtk_types::SpaceId,
    rtk_sdk::SpaceInfo,
) {
    let state = tempfile::tempdir().unwrap();
    let runtime = Arc::new(
        rtkd_core::endpoint::EndpointRuntime::open(state.path())
            .await
            .unwrap(),
    );
    let (endpoint, server) = provision_broker(&state, &runtime).await;
    let (space, info) = runtime.ensure_solo().await.unwrap();
    runtime.start_remote_broker(&endpoint).await.unwrap();
    (state, runtime, server, space, info)
}

pub async fn provision_broker(
    state: &tempfile::TempDir,
    runtime: &rtkd_core::endpoint::EndpointRuntime,
) -> (String, rtk_sdk::local_broker::LocalSequencer) {
    let directory = state.path().join("broker");
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    rtk_sdk::local_broker::prepare(&directory, runtime.broker_anchor().await.unwrap(), port)
        .unwrap();
    drop(listener);
    rtk_sdk::local_broker::provision_endpoint(&directory, runtime.endpoint())
        .await
        .unwrap();
    let ca = std::fs::read(directory.join("tls.der")).unwrap();
    let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![ca.clone().into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
    )
    .unwrap();
    let server = rtk_sdk::local_broker::listen(
        &directory,
        &tls,
        None,
        Arc::new(rtk_env::SystemClock),
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
    )
    .await
    .unwrap();
    let endpoint = format!("wss://127.0.0.1:{}/v1/ws", server.local_addr().port());
    let provision = rtkd_core::endpoint::RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: endpoint.clone(),
        ca,
        broker: rtk_sdk::local_broker::key(&directory).unwrap(),
        anchor: runtime.broker_anchor().await.unwrap(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        behind_proxy: false,
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    (endpoint, server)
}
