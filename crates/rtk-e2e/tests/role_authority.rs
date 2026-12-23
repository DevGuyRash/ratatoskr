//! PRD §12.1–§12.2 through the shipped `rtkd`, its local API and the `rtk` CLI alone: a named
//! role confers `call:start` and `call:join` on the member that holds it, a tightening removes
//! them at the next check, and replacement authority advances the space's authority generation.
//! The deployment (broker, KT bootstrap, the org's controller-placement declaration) is
//! provisioned before the daemon runs; no right is conferred outside the API.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
mod support;

use common::{Backend, Env, Stores, write_config_for};
use rtk_api::{dto::*, ops};
use rtk_crypto::KeyStore;
use rtk_types::{Confidentiality, Discoverability, DurationMs, Generation, Outcome};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use serde_json::json;
use support::{Daemon, Process, WAIT, completed};

async fn keys_released(state: &std::path::Path) {
    let directory = state.join("endpoint");
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            match rtk_crypto::FileKeyStore::open(
                &directory.join("keys.rce"),
                rtk_crypto::Unlock::MachineKey(&key),
                &machine,
            ) {
                Ok(store) => {
                    drop(store);
                    break;
                }
                Err(rtk_crypto::KeyStoreError::InUse) => tokio::task::yield_now().await,
                Err(error) => panic!("endpoint key store: {error}"),
            }
        }
    })
    .await
    .unwrap();
}

/// One daemon attached to a standalone broker, with its org's controller-placement declaration
/// recorded, which a multi-party space's creator needs (§25 F1).
async fn provisioned(env: &Env) -> (Daemon, Process, String) {
    let state = tempfile::tempdir().unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    let now = runtime.endpoint().now();
    let identity = runtime.endpoint().identity().await.unwrap();
    let anchor = runtime.broker_anchor().await.unwrap();
    drop(runtime);
    keys_released(state.path()).await;
    let key_directory = state.path().join("endpoint");
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let unlock =
        rtk_crypto::MachineKey::load_or_create(&key_directory.join("machine.key")).unwrap();
    let store = rtk_crypto::FileKeyStore::open(
        &key_directory.join("keys.rce"),
        rtk_crypto::Unlock::MachineKey(&unlock),
        &machine,
    )
    .unwrap();
    let root = store.signing_key("daemon-org-root").unwrap().unwrap();
    let separation = rtk_types::ControllerSeparation::Cc2;
    let posture = rtk_proto::Signed::sign(
        rtk_sdk::MemberPosture {
            principal: identity.credential.statement.principal_id,
            device: identity.certificate.statement.device,
            generation: Generation(1),
            at: now,
            expires: now.saturating_add(DurationMs::from_days(1)),
            declaration: rtk_policy::MemberDeclaration {
                controller_separation: separation,
                ..Default::default()
            },
            controllers: identity
                .credential
                .statement
                .controller_set
                .as_ref()
                .unwrap()
                .keys()
                .iter()
                .cloned()
                .map(|key| rtk_sdk::ControllerLocation {
                    key,
                    separation,
                    on_agent_host: false,
                })
                .collect(),
        },
        &root,
    )
    .unwrap();
    drop(root);
    drop(store);
    let broker_state = env.path("authority-broker");
    std::fs::create_dir_all(&broker_state).unwrap();
    std::fs::write(
        broker_state.join("kt-bootstrap-0.rce"),
        rtk_codec::to_vec(&rtk_kt::KtEntry {
            principal: identity.credential.statement.principal_id,
            devices: vec![identity.certificate.statement],
            custodian_keys: vec![],
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set,
            attributes: vec![],
        })
        .unwrap(),
    )
    .unwrap();
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let config = write_config_for(env, &broker_state, &Stores::main(env), &[&anchor], "");
    let (broker, address, mode) =
        Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let remote = RemoteBrokerProvision {
        endpoint: format!("wss://{address}/v1/ws"),
        ca: env.ca.cert_der().to_vec(),
        broker: broker_key,
        anchor,
        addresses: vec![address.ip()],
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&remote).unwrap(),
    )
    .unwrap();
    // The deployment hands the endpoint its org's declaration while attached to its broker,
    // before the daemon runs.
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    runtime.start_remote_broker(&remote.endpoint).await.unwrap();
    runtime.endpoint().record_posture(posture).await.unwrap();
    let client = runtime.sequencer().await.unwrap();
    client.register_endpoint_state().await.unwrap();
    client.stop().await.unwrap();
    drop(client);
    runtime.stop_monitoring().await;
    drop(runtime);
    keys_released(state.path()).await;
    let daemon = Daemon::resume(state).await;
    (daemon, broker, remote.endpoint)
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(WAIT, async {
        while !check().await {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("condition reached");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_confers_call_rights_through_the_shipped_daemon_alone() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, _broker, remote) = provisioned(&env).await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote),
                display_name: None,
            })
            .await,
    );
    let me = up.principal;
    let space = completed(
        daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                name: "calls".into(),
                template: "template.team".parse().unwrap(),
                confidentiality: Confidentiality::Sealed,
                discoverability: Discoverability::Private,
                required_capabilities: vec![],
                retention: None,
                policy: None,
                profile: CryptoProfile::Standard,
                history_policy: HistoryPolicy::None,
                archive_custodians: vec![],
                witnesses: None,
                kt_max_staleness: None,
            })
            .await,
    )
    .space;
    let ask = |operation: &str| AuthorityRequest {
        space,
        principal: me,
        operation: Some(operation.into()),
        thread: None,
    };
    let allowed = async |operation: &str| {
        completed(daemon.call::<ops::AuthorityGet>(&ask(operation)).await)
            .decision
            .unwrap()
            .allowed
    };
    // Not even the space's creator holds a call right by default.
    let refused = completed(daemon.call::<ops::AuthorityGet>(&ask("call:start")).await)
        .decision
        .unwrap();
    assert_eq!(refused.outcome, Some(Outcome::PolicyDenied));

    // `rtk role create` names the rights, the holder and the reason.
    let role = |version: u64, rights: &[&str]| {
        json!({
            "space": space,
            "role": "caller",
            "if_generation": version,
            "rights": rights,
            "constraints": [],
            "holders": [me],
            "parents": [],
            "expires": null,
            "reason": "calls for the team",
        })
        .to_string()
    };
    let (status, created) = daemon
        .cli(
            &[
                "role",
                "create",
                "--args",
                &role(0, &["call:start", "call:join"]),
            ],
            None,
        )
        .await;
    // Queued for its sequenced position: the catalogue's exit code for `durably-queued`.
    assert_eq!(status.code(), Some(8), "{created}");
    assert_eq!(created["reply"]["outcome"], "durably-queued");
    until(async || allowed("call:start").await).await;
    assert!(allowed("call:join").await);
    let (status, shown) = daemon
        .cli(
            &[
                "authority",
                "get",
                "--args",
                &serde_json::to_string(&ask("call:join")).unwrap(),
            ],
            None,
        )
        .await;
    assert!(status.success());
    assert_eq!(shown["reply"]["result"]["decision"]["allowed"], true);
    assert_eq!(shown["reply"]["result"]["roles"][0]["role"], "caller");

    // A tightening through the API takes `call:start` away at the next check.
    let edit: RoleWriteRequest = serde_json::from_str(&role(1, &["call:join"])).unwrap();
    assert!(matches!(
        daemon.call::<ops::RoleEdit>(&edit).await.reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    until(async || !allowed("call:start").await).await;
    assert!(allowed("call:join").await);

    // Replacement authority issues the next authority generation.
    let replace: RoleWriteRequest =
        serde_json::from_str(&role(2, &["call:start", "call:join"])).unwrap();
    assert!(matches!(
        daemon
            .call::<ops::RoleReplaceAuthority>(&replace)
            .await
            .reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    until(async || {
        completed(daemon.call::<ops::AuthorityGet>(&ask("call:start")).await).authority_generation
            == Generation(2)
    })
    .await;
    assert!(allowed("call:start").await);
    let shown = completed(
        daemon
            .call::<ops::RoleGet>(&RoleRequest {
                space,
                role: "caller".into(),
            })
            .await,
    );
    assert_eq!(shown.version, Generation(3));
    assert_eq!(shown.authority_generation, Generation(2));
    assert_eq!(shown.edit.unwrap().decode().unwrap().editor, me);
}
