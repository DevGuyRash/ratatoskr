#![cfg(unix)]
//! Local API coverage for the governance, diagnostics and locator dispatch families.

use rtk_api::{LocalClient, dto::*, ops};
use rtk_crypto::ComputePool;
use rtk_types::{HeaderDigest, ProposalId, Seq, Timestamp};
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    config::{ConfigStore, DaemonConfig, LoopbackConfig},
    endpoint::EndpointRuntime,
    ops::DispatchContext,
};
use std::{num::NonZeroUsize, path::Path, sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct DispatchExecutor {
    context: Arc<DispatchContext>,
}

impl ApiExecutor for DispatchExecutor {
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
        construction_id: Some("test-local-api".into()),
        enforcement: "X0".parse().expect("static class"),
        custodian: "SC-3".parse().expect("static class"),
        controller: "CC-3".parse().expect("static class"),
        delegate: "D2".parse().expect("static class"),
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
    let endpoint = Arc::new(
        EndpointRuntime::open(directory)
            .await
            .expect("persistent endpoint assembly"),
    );
    let pool = Arc::new(
        ComputePool::new(
            NonZeroUsize::new(1).expect("one worker"),
            NonZeroUsize::new(16).expect("bounded queue"),
        )
        .expect("configuration compute pool"),
    );
    let (changes, _) = watch::channel(0);
    let tokens = rtk_ipc::TokenRegistry::new();
    let context = Arc::new(DispatchContext {
        endpoint: Some(endpoint.clone()),
        config: ConfigStore::open(directory.join("daemon.toml"), DaemonConfig::default(), pool)
            .expect("configuration store"),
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
    let executor = Arc::new(DispatchExecutor { context });
    let token = tokens.mint(&mut rand_core::OsRng).expect("local API token");
    let socket = directory.join("rtkd.sock");
    let server = LocalApi::bind(
        &socket,
        nix::unistd::geteuid().as_raw(),
        tokens,
        executor,
        &LoopbackConfig::default(),
    )
    .await
    .expect("local API bind");
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let mut client = LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
    client.set_token(token.authorization_header());
    (client, cancel, task, endpoint)
}

#[tokio::test]
async fn pair_refusal_and_evidence_manifest_cross_the_local_api() {
    let directory = tempfile::tempdir().expect("temporary state");
    let (client, cancel, task, _) = local_api(directory.path()).await;

    let pair = client
        .call::<ops::Pair>(&PairRequest {}, Duration::from_secs(15))
        .await
        .expect("pair response");
    assert!(matches!(
        pair.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::CapabilityAbsent,
            reason: Some(reason),
            ..
        } if reason == "no-vetting-record:cpace"
    ));

    let evidence = client
        .call::<ops::Evidence>(&Empty {}, Duration::from_secs(15))
        .await
        .expect("evidence response");
    let Reply::Completed { result } = evidence.reply else {
        panic!("evidence must return the build manifest");
    };
    let config = client
        .call::<ops::ConfigGet>(&Empty {}, Duration::from_secs(15))
        .await
        .expect("configuration response");
    let Reply::Completed { result: config } = config.reply else {
        panic!("configuration must complete")
    };
    let digest = rtk_crypto::sha256(config.toml.as_bytes());
    assert_eq!(
        result.manifest.configuration,
        format!(
            "daemon-config-sha256:{}",
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        result.manifest.build_hash,
        rtk_crypto::sha256(&std::fs::read("/proc/self/exe").unwrap())
    );
    assert!(!result.manifest.capabilities.is_empty());
    assert!(result.manifest.signature.is_none());

    cancel.cancel();
    task.await
        .expect("local API task join")
        .expect("local API run");
}

#[tokio::test]
async fn locate_and_resolve_use_the_endpoint_locator_pipeline() {
    let directory = tempfile::tempdir().expect("temporary state");
    let (client, cancel, task, endpoint) = local_api(directory.path()).await;
    let (space, _) = endpoint.ensure_solo().await.expect("solo space");
    let target = rtk_proto::LocatorTarget {
        space,
        kind: rtk_proto::LocatorKind::Space,
        seq: Seq(0),
        header_digest: HeaderDigest::from_bytes([0; 32]),
    };

    let located = client
        .call::<ops::Locate>(
            &LocateRequest {
                target: target.clone(),
                web: false,
            },
            Duration::from_secs(15),
        )
        .await
        .expect("locate response");
    let Reply::Completed { result } = located.reply else {
        panic!("locate must complete for a visible solo space");
    };
    assert!(result.url.is_none());

    let unknown = ProposalRequest {
        proposal: ProposalId::from_bytes([9; 16]),
    };
    let proposal = client
        .call::<ops::ProposalGet>(&unknown, Duration::from_secs(15))
        .await
        .expect("proposal response");
    assert!(matches!(
        proposal.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::NotFound,
            ..
        }
    ));

    client
        .call::<ops::ConfigSet>(
            &ConfigDocument {
                toml: "broker_endpoint = \"wss://broker.example/v1/ws\"".into(),
            },
            Duration::from_secs(15),
        )
        .await
        .expect("broker endpoint configuration");
    let web_located = client
        .call::<ops::Locate>(
            &LocateRequest { target, web: true },
            Duration::from_secs(15),
        )
        .await
        .expect("web locate response");
    let Reply::Completed { result: web_result } = web_located.reply else {
        panic!("web locate must complete for a configured broker");
    };
    assert!(
        web_result
            .url
            .as_deref()
            .is_some_and(|url| url.starts_with("https://broker.example/r#"))
    );

    let resolved = client
        .call::<ops::LocatorResolve>(
            &LocatorResolveRequest {
                locator: result.locator,
            },
            Duration::from_secs(15),
        )
        .await
        .expect("locator resolve response");
    // PRD §6.12: a space locator opens the space for a member.
    let Reply::Completed {
        result: LocatorView::Space { space: opened },
    } = resolved.reply
    else {
        panic!(
            "a member's space locator opens the space: {:?}",
            resolved.reply
        );
    };
    assert_eq!(opened.space, space);

    // A bridge may have proposed it, which only the broker, now out of reach, could tell.
    let proposal = client
        .call::<ops::ProposalGet>(&unknown, Duration::from_secs(15))
        .await
        .expect("proposal response");
    let Reply::Reported {
        outcome, reason, ..
    } = proposal.reply
    else {
        panic!("no such proposal is known: {:?}", proposal.reply);
    };
    if cfg!(feature = "notify") {
        assert_eq!(outcome, rtk_types::Outcome::TargetUnavailable);
        let reason = reason.expect("why it is not known");
        assert!(reason.contains("cannot reach the broker"), "{reason}");
    } else {
        // This daemon carries no bridges.
        assert_eq!(outcome, rtk_types::Outcome::NotFound);
    }

    let controller = client
        .call::<ops::ControllerGet>(
            &PrincipalRequest {
                principal: endpoint.principal(),
            },
            Duration::from_secs(15),
        )
        .await
        .expect("controller response");
    assert!(matches!(
        controller.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::NotFound,
            ..
        }
    ));

    let andon = client
        .call::<ops::Andon>(
            &AndonRequest {
                space,
                control: rtk_proto::AndonControl::PauseDispatch,
                scope: rtk_proto::AndonScope::Space,
                raised: true,
            },
            Duration::from_secs(15),
        )
        .await
        .expect("andon response");
    assert!(matches!(
        andon.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));

    let interrupt = client
        .call::<ops::Interrupt>(
            &InterruptRequest {
                target: endpoint.principal(),
                space,
                interrupt: rtk_proto::InterruptPayload {
                    request: None,
                    reason: "test interrupt".into(),
                    deadline: Timestamp::from_millis(u64::MAX),
                },
            },
            Duration::from_secs(15),
        )
        .await
        .expect("interrupt response");
    assert!(matches!(
        interrupt.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::TargetUnavailable,
            ..
        }
    ));

    cancel.cancel();
    task.await
        .expect("local API task join")
        .expect("local API run");
}
