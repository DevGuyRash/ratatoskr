//! Shipped daemons provisioned the way an operator's deployment is before `rtk up`: one org's
//! declaration of each, a standalone broker that trusts the org, and the KT bootstrap. No right is
//! conferred, and no daemon is told who the others are.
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

fn key_store(state: &std::path::Path) -> rtk_crypto::FileKeyStore {
    let directory = state.join("endpoint");
    rtk_ipc::ensure_secure_socket_dir(&directory).unwrap();
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let unlock = rtk_crypto::Unlock::MachineKey(&key);
    let file = directory.join("keys.rce");
    if file.exists() {
        rtk_crypto::FileKeyStore::open(&file, unlock, &machine).unwrap()
    } else {
        rtk_crypto::FileKeyStore::create(&file, unlock, Default::default(), &machine).unwrap()
    }
}

/// The org's controller-placement declaration for one of its daemons.
fn posture(
    identity: &rtk_sdk::Identity,
    now: rtk_types::Timestamp,
    root: &rtk_crypto::SigningKey,
) -> rtk_proto::Signed<rtk_sdk::MemberPosture> {
    let separation = rtk_types::ControllerSeparation::Cc2;
    let controllers = identity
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
        .collect();
    rtk_proto::Signed::sign(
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
            controllers,
        },
        root,
    )
    .unwrap()
}

/// One daemon with `config` attached to a standalone broker, with its org's controller-placement
/// declaration recorded, which a multi-party space's creator needs (§25 F1).
pub async fn provisioned(env: &Env, config: &str) -> (Daemon, Process, String) {
    let (mut daemons, broker, endpoint) = provisioned_org(env, &[config]).await;
    (daemons.remove(0).0, broker, endpoint)
}

/// As [`provisioned`], one daemon of the same org for each of `configs`, each with a principal of
/// its own, and the device key that principal's human confirms ceremonies with elsewhere.
pub async fn provisioned_org(
    env: &Env,
    configs: &[&str],
) -> (Vec<(Daemon, rtk_crypto::SigningKey)>, Process, String) {
    const ORG_KEYS: [&str; 3] = [
        "daemon-org-root",
        "daemon-identity-authority",
        "daemon-release-signer",
    ];
    let mut org: Option<(rtk_broker::TrustAnchor, Vec<rtk_crypto::SigningKey>)> = None;
    let mut states = Vec::new();
    let mut identities = Vec::new();
    for config in configs {
        let state = tempfile::tempdir().unwrap();
        std::fs::write(state.path().join("daemon.toml"), config).unwrap();
        if let Some((anchor, keys)) = &org {
            let store = key_store(state.path());
            for (name, key) in ORG_KEYS.iter().zip(keys) {
                store.put_signing_key(name, key).unwrap();
            }
            drop(store);
            std::fs::write(state.path().join("daemon.org"), anchor.org.as_bytes()).unwrap();
        }
        let runtime = EndpointRuntime::open(state.path()).await.unwrap();
        let now = runtime.endpoint().now();
        let identity = runtime.endpoint().identity().await.unwrap();
        let anchor = runtime.broker_anchor().await.unwrap();
        drop(runtime);
        keys_released(state.path()).await;
        let store = key_store(state.path());
        let device = store.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap();
        if org.is_none() {
            let keys = ORG_KEYS
                .iter()
                .map(|name| store.signing_key(name).unwrap().unwrap())
                .collect();
            org = Some((anchor, keys));
        }
        drop(store);
        keys_released(state.path()).await;
        let root = &org.as_ref().unwrap().1[0];
        identities.push((posture(&identity, now, root), identity, device));
        states.push(state);
    }
    let (anchor, keys) = org.expect("a daemon");
    drop(keys);
    let broker_state = env.path("provisioned-broker");
    std::fs::create_dir_all(&broker_state).unwrap();
    for (index, (_, identity, _)) in identities.iter().enumerate() {
        let credential = &identity.credential.statement;
        std::fs::write(
            broker_state.join(format!("kt-bootstrap-{index}.rce")),
            rtk_codec::to_vec(&rtk_kt::KtEntry {
                principal: credential.principal_id,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: vec![],
                credentials: vec![credential.clone()],
                controller_set: credential.controller_set.clone(),
                attributes: vec![],
            })
            .unwrap(),
        )
        .unwrap();
    }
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
    let mut daemons = Vec::new();
    for (state, (posture, _, device)) in states.into_iter().zip(identities) {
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
        daemons.push((Daemon::resume(state).await, device));
    }
    (daemons, broker, remote.endpoint)
}
