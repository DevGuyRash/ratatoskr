//! A member's daemon as `rtkd run` serves it: its endpoint behind the real operation
//! dispatcher and the local API, over a real broker, optionally with a real custodian beside it.
#![allow(dead_code)]
use super::{sdk, world::Base};
use rtk_api::{
    Operation, Request,
    dto::{ClassBasis, ClassReport, DaemonRole, Response},
};
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    custody::CustodianPeer,
    ops::DispatchContext,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub struct Executor(pub Arc<DispatchContext>);
impl ApiExecutor for Executor {
    async fn execute(
        &self,
        _: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch(request.operation(), request, self.0.clone()).await
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}

/// The member's daemon: its endpoint behind the local API.
pub struct Daemon {
    pub client: rtk_api::LocalClient,
    pub context: Arc<DispatchContext>,
    /// Where `rtk` reaches it, and the credential it shows there.
    pub socket: std::path::PathBuf,
    pub authorization: rtk_ipc::BearerToken,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<rtkd_core::Result<()>>,
    _directory: Option<tempfile::TempDir>,
}
impl Daemon {
    pub async fn start(base: &Base) -> Self {
        Self::start_for(base, &base.alice, base.a.clone()).await
    }
    /// The daemon of `member`, whose messages reach the broker through `client`.
    pub async fn start_for(
        base: &Base,
        member: &sdk::Member,
        client: Arc<rtk_sdk::BrokerClient>,
    ) -> Self {
        Self::configured(base, member, client, "").await
    }
    /// The same, with `config` as its `daemon.toml`.
    pub async fn configured(
        base: &Base,
        member: &sdk::Member,
        client: Arc<rtk_sdk::BrokerClient>,
        config: &str,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().to_owned();
        if !config.is_empty() {
            std::fs::write(state.join("daemon.toml"), config).unwrap();
        }
        let mut daemon = Self::start_in(base, member, client, state, false, None).await;
        daemon._directory = Some(directory);
        daemon
    }
    /// The daemon of `member` in `state`. One that is `separated` stands for a system install
    /// under separate service identities (PRD §17.5), whose custodian the test runs beside it;
    /// `keys` is the key store its bridge signer lives in, when it has one.
    pub async fn start_in(
        base: &Base,
        member: &sdk::Member,
        client: Arc<rtk_sdk::BrokerClient>,
        state: std::path::PathBuf,
        separated: bool,
        keys: Option<Arc<rtk_crypto::FileKeyStore>>,
    ) -> Self {
        Self::assemble(base, member, client, state, separated, None, keys).await
    }
    /// The daemon of `member` in `state`, beside `custodian`, the one a system install runs.
    pub async fn start_installed(
        base: &Base,
        member: &sdk::Member,
        client: Arc<rtk_sdk::BrokerClient>,
        state: std::path::PathBuf,
        custodian: CustodianPeer,
        keys: Option<Arc<rtk_crypto::FileKeyStore>>,
    ) -> Self {
        Self::assemble(base, member, client, state, false, Some(custodian), keys).await
    }
    async fn assemble(
        base: &Base,
        member: &sdk::Member,
        client: Arc<rtk_sdk::BrokerClient>,
        state: std::path::PathBuf,
        separated: bool,
        custodian: Option<CustodianPeer>,
        keys: Option<Arc<rtk_crypto::FileKeyStore>>,
    ) -> Self {
        Self::start_under(
            &base.world.pki,
            member,
            client,
            state,
            separated,
            custodian,
            keys,
        )
        .await
    }
    /// The daemon of a member of `pki`, which need share no world with others.
    pub async fn start_under(
        pki: &sdk::Pki,
        member: &sdk::Member,
        client: Arc<rtk_sdk::BrokerClient>,
        state: std::path::PathBuf,
        separated: bool,
        custodian: Option<CustodianPeer>,
        keys: Option<Arc<rtk_crypto::FileKeyStore>>,
    ) -> Self {
        let installed = custodian.is_some();
        // A failing test shows the daemon's log as `RUST_LOG` selects it.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let path = state.join("api.sock");
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let (changes, _) = watch::channel(0);
        let mut runtime = rtkd_core::endpoint::EndpointRuntime::from_endpoint(
            member.endpoint.clone(),
            pki.release.clone(),
            pki.root.verifying_key(),
            state.clone(),
            Some(client),
        )
        .await
        .unwrap();
        if let Some(keys) = keys {
            runtime = runtime.with_key_store(keys);
        }
        #[cfg(target_os = "linux")]
        if let Some(CustodianPeer::Service(peer)) = &custodian {
            runtime = runtime.with_custodian(rtkd_core::custody::Separated::Service(peer.clone()));
        }
        let mut running = vec![DaemonRole::Endpoint];
        if separated || installed {
            running.push(DaemonRole::Custodian);
        }
        let context = Arc::new(DispatchContext {
            endpoint: Some(Arc::new(runtime)),
            config: {
                let path = state.join("daemon.toml");
                let active = if path.exists() {
                    rtkd_core::config::DaemonConfig::load(&path).unwrap()
                } else {
                    Default::default()
                };
                rtkd_core::config::ConfigStore::open(path, active, pki.pool.clone()).unwrap()
            },
            // An installed custodian's class is read afresh from its construction
            // (`DispatchContext::current_classes`); the daemon's own paths are mediated, as in
            // `rtkd run`.
            classes: ClassReport {
                construction_id: None,
                enforcement: if separated {
                    rtk_types::EnforcementClass::X2
                } else if installed {
                    rtk_types::EnforcementClass::X1
                } else {
                    rtk_types::EnforcementClass::X0
                },
                custodian: if separated {
                    rtk_types::CustodianClass::Sc2
                } else {
                    rtk_types::CustodianClass::Sc3
                },
                controller: rtk_types::ControllerSeparation::Cc3,
                delegate: rtk_types::DelegateClass::D2,
                basis: ClassBasis::Declared,
                unavailable: vec![],
                s2_guidance: None,
                x2_unavailable: None,
            },
            running,
            peers: vec![],
            custodian,
            state_dir: state,
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: Default::default(),
            caller: None,
            lifecycle: Default::default(),
        });
        let api = LocalApi::bind(
            &path,
            rtk_ipc::current_user_id(),
            tokens,
            Arc::new(Executor(context.clone())),
            &rtkd_core::config::LoopbackConfig::default(),
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move { api.run(stop.cancelled()).await });
        let mut client = rtk_api::LocalClient::new(path.clone(), rtk_ipc::current_user_id());
        client.set_token(token.authorization_header());
        Self {
            client,
            context,
            socket: path,
            authorization: token.authorization_header(),
            cancel,
            task,
            _directory: None,
        }
    }
    pub async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(input, Duration::from_secs(90))
            .await
            .unwrap_or_else(|error| panic!("{:?}: {error:?}", O::ID))
    }
    /// One pass of the daemon's bridge worker, which `rtkd run` repeats every few seconds.
    pub async fn worker_pass(&self) {
        rtkd_core::bridge_worker::pass(&self.context, &CancellationToken::new())
            .await
            .unwrap();
    }
    pub async fn close(self) {
        self.cancel.cancel();
        self.task.await.unwrap().unwrap();
    }
}
