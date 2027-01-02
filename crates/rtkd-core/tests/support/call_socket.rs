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
    pub authorization: rtk_ipc::BearerToken,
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
                "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps={downlink}\ncomponent_directory={components:?}\n"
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
        let directory = rtk_testkit::private_tempdir().unwrap();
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
                x2_unavailable: None,
            },
            running: vec![DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: directory.path().to_owned(),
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
        context.resume_calls().await;
        let server = LocalApi::bind(
            &path,
            rtk_ipc::current_user_id(),
            tokens,
            Arc::new(Executor(context)),
            &Default::default(),
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
        let mut client = rtk_api::LocalClient::new(path, rtk_ipc::current_user_id());
        client.set_token(token.authorization_header());
        Self {
            client,
            authorization: token.authorization_header(),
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
    /// The daemon dies: its children die with it, and it says nothing to anybody.
    pub async fn crash(self) {
        self.cancel.cancel();
        self.task.await.unwrap().unwrap();
        drop(self.runtime);
    }
}

/// One 20 ms capture frame of a clearly audible 400 Hz tone.
pub fn tone() -> Vec<i16> {
    (0..960)
        .map(|i| (12000.0 * (std::f64::consts::TAU * 400.0 * i as f64 / 48000.0).sin()) as i16)
        .collect()
}
pub fn audible(frames: &[CallAudioFrame], from: rtk_types::DeviceId) -> bool {
    frames.iter().any(|f| {
        f.sender == from
            && f.samples
                .iter()
                .map(|s| i64::from(*s) * i64::from(*s))
                .sum::<i64>()
                > 960 * 1_000_000
    })
}
/// Whether `listener` hears a clearly audible tone from `speaker` within `limit`, while `speaker`
/// keeps capturing it. Neither side needs to have media for the answer to be no.
pub async fn hears_within(
    limit: Duration,
    speaker: &Socket,
    listener: &Socket,
    request: &CallRequest,
    from: rtk_types::DeviceId,
) -> bool {
    use rtk_api::ops;
    tokio::time::timeout(limit, async {
        loop {
            let capture = CallAudioInput {
                announcement: request.announcement,
                samples: tone(),
            };
            speaker.call::<ops::CallAudioWrite>(&capture).await;
            let played = listener.call::<ops::CallAudioRead>(request).await.reply;
            if let Reply::Completed { result } = played
                && audible(&result.frames, from)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}
pub async fn hears(
    speaker: &Socket,
    listener: &Socket,
    request: &CallRequest,
    from: rtk_types::DeviceId,
) -> bool {
    hears_within(Duration::from_secs(20), speaker, listener, request, from).await
}
/// Start a call from `a`, known to B's endpoint before anything is asked of it.
pub async fn call_of(
    a: &Socket,
    t: &crate::fixture::Team,
    hidden: impl Into<Option<bool>>,
) -> CallRequest {
    let started = completed(
        a.call::<rtk_api::ops::CallStart>(&start_request(t, hidden))
            .await,
    );
    let announcement = started.call.announcement;
    common::eventually(&t.b.endpoint, || async {
        t.b.endpoint.call_session(announcement).await.is_ok()
    })
    .await;
    CallRequest { announcement }
}
pub fn start_request(
    t: &crate::fixture::Team,
    hidden: impl Into<Option<bool>>,
) -> CallStartRequest {
    CallStartRequest {
        space: t.space,
        thread: t.thread,
        hidden_speaking: hidden.into(),
        wake: Default::default(),
        wake_targets: vec![],
    }
}
/// The outcome a reply reports instead of completing.
pub fn reported<T: std::fmt::Debug>(reply: &Response<T>, expected: rtk_types::Outcome) -> bool {
    matches!(&reply.reply, Reply::Reported { outcome, .. } if *outcome == expected)
}
pub fn completed<T: std::fmt::Debug>(reply: Response<T>) -> T {
    match reply.reply {
        Reply::Completed { result } => result,
        reply => panic!("required completion: {reply:?}"),
    }
}
