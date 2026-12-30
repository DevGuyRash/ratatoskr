#![cfg(unix)]

use rtk_api::{LocalClient, dto::*, ops};
use rtk_crypto::ComputePool;
use rtk_types::Outcome;
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    config::{ConfigStore, DaemonConfig, LoopbackConfig},
    endpoint::EndpointRuntime,
    ops::DispatchContext,
};
use std::{num::NonZeroUsize, path::Path, sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct Executor {
    context: Arc<DispatchContext>,
}

impl ApiExecutor for Executor {
    async fn execute(
        &self,
        _caller: ApiCaller,
        request: rtk_api::Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch(request.operation(), request, self.context.clone()).await
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.context.changes.subscribe()
    }
}

fn classes() -> ClassReport {
    ClassReport {
        construction_id: Some("ops2-g".into()),
        enforcement: "X0".parse().expect("class"),
        custodian: "SC-3".parse().expect("class"),
        controller: "CC-3".parse().expect("class"),
        delegate: "D2".parse().expect("class"),
        basis: ClassBasis::Declared,
        s2_guidance: None,
        x2_unavailable: None,
        unavailable: Vec::new(),
    }
}

async fn local_api(
    directory: &Path,
) -> (
    LocalClient,
    CancellationToken,
    tokio::task::JoinHandle<rtkd_core::Result<()>>,
    Arc<EndpointRuntime>,
) {
    let endpoint = Arc::new(EndpointRuntime::open(directory).await.expect("endpoint"));
    let pool = Arc::new(
        ComputePool::new(
            NonZeroUsize::new(1).expect("worker"),
            NonZeroUsize::new(16).expect("queue"),
        )
        .expect("pool"),
    );
    let (changes, _) = watch::channel(0);
    let tokens = rtk_ipc::TokenRegistry::new();
    let context = Arc::new(DispatchContext {
        endpoint: Some(endpoint.clone()),
        config: ConfigStore::open(directory.join("daemon.toml"), DaemonConfig::default(), pool)
            .expect("config"),
        classes: classes(),
        running: vec![DaemonRole::Endpoint],
        peers: Vec::new(),
        custodian: None,
        state_dir: directory.to_owned(),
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
    let executor = Arc::new(Executor { context });
    let token = tokens.mint(&mut rand_core::OsRng).expect("API token");
    let socket = directory.join("rtkd.sock");
    let server = LocalApi::bind(
        &socket,
        nix::unistd::geteuid().as_raw(),
        tokens,
        executor,
        &LoopbackConfig::default(),
    )
    .await
    .expect("API bind");
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let mut client = LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
    client.set_token(token.authorization_header());
    (client, cancel, task, endpoint)
}

#[tokio::test]
async fn register_and_governance_reads_cross_the_local_api() {
    let directory = tempfile::tempdir().expect("temporary state");
    let (client, cancel, task, endpoint) = local_api(directory.path()).await;
    let (space, _) = endpoint.ensure_solo().await.expect("solo");

    let queued = client
        .call::<ops::StateWrite>(
            &StateWriteRequest {
                space,
                write: RegisterInput {
                    register: "approved".into(),
                    value: serde_json::json!(true),
                    if_seq: None,
                },
            },
            Duration::from_secs(15),
        )
        .await
        .expect("state write response");
    assert!(matches!(
        queued.reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            result: Some(StateWriteReceipt { space: queued_space, .. }),
            ..
        } if queued_space == space
    ));

    let read = client
        .call::<ops::StateRead>(
            &StateReadRequest {
                space,
                register: "approved".into(),
                after: None,
                limit: 16,
            },
            Duration::from_secs(15),
        )
        .await
        .expect("state read response");
    assert!(matches!(
        read.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            result: None,
            ..
        }
    ));

    let history = client
        .call::<ops::StateHistory>(
            &StateReadRequest {
                space,
                register: "approved".into(),
                after: None,
                limit: 16,
            },
            Duration::from_secs(15),
        )
        .await
        .expect("state history response");
    let Reply::Completed { result } = history.reply else {
        panic!("state history should be an empty page before sequencing");
    };
    assert!(result.items.is_empty());

    let roles = client
        .call::<ops::RoleList>(
            &PageRequest {
                space: Some(space),
                cursor: None,
                limit: 16,
            },
            Duration::from_secs(15),
        )
        .await
        .expect("role list response");
    let Reply::Completed { result } = roles.reply else {
        panic!("role listing should return the durable role catalogue");
    };
    assert!(result.items.is_empty(), "a fresh space has no named roles");

    let consent = client
        .call::<ops::ConsentList>(
            &ConsentRequest {
                principal: Some(endpoint.principal()),
                space: Some(space),
            },
            Duration::from_secs(15),
        )
        .await
        .expect("consent response");
    assert!(matches!(
        consent.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            result: None,
            ..
        }
    ));

    cancel.cancel();
    task.await.expect("API join").expect("API run");
}

#[tokio::test]
async fn pair_stays_at_the_build_gate_and_unknown_confirmation_is_not_completed() {
    let directory = tempfile::tempdir().expect("temporary state");
    let (client, cancel, task, _) = local_api(directory.path()).await;
    let pair = client
        .call::<ops::Pair>(&PairRequest {}, Duration::from_secs(15))
        .await
        .expect("pair response");
    assert!(matches!(
        pair.reply,
        Reply::Reported {
            outcome: Outcome::CapabilityAbsent,
            reason: Some(reason),
            ..
        } if reason == "no-vetting-record:cpace"
    ));
    let confirm = client
        .call::<ops::Confirm>(
            &ConfirmRequest {
                secret_grants: Vec::new(),
                confirmation: None,
                proposal: rtk_types::ProposalId::from_bytes([9; 16]),
            },
            Duration::from_secs(15),
        )
        .await
        .expect("confirm response");
    assert!(matches!(
        confirm.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            result: None,
            ..
        }
    ));
    cancel.cancel();
    task.await.expect("API join").expect("API run");
}
