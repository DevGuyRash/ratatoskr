//! A shipped daemon provisioned the way an operator's deployment is before `rtk up`: its org's
//! declaration, a standalone broker that trusts it, and the KT bootstrap. No right is conferred.
use crate::common::{Env, Stores, write_config_for};
use crate::support::{Daemon, Process, WAIT};
use rtk_crypto::KeyStore;
use rtk_types::{DurationMs, Generation};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};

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

/// One daemon with `config` attached to a standalone broker, with its org's controller-placement
/// declaration recorded, which a multi-party space's creator needs (§25 F1).
pub async fn provisioned(env: &Env, config: &str) -> (Daemon, Process, String) {
    let state = tempfile::tempdir().unwrap();
    std::fs::write(state.path().join("daemon.toml"), config).unwrap();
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
            issued: None,
        },
        &root,
    )
    .unwrap();
    drop(root);
    drop(store);
    let broker_state = env.path("provisioned-broker");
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
    let broker_config = write_config_for(env, &broker_state, &Stores::main(env), &[&anchor], "");
    let (broker, address, mode) =
        Process::broker(&broker_config, &env.path("captures"), None, false).await;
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
