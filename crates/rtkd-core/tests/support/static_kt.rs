//! A log and two witnesses whose private keys these tests hold, so that they can publish, sign and
//! co-sign lookups themselves. Every seed here is public: only a test's own state directory may
//! pin these keys, through the same files an operator provisions. Shipped code never does.
#![allow(dead_code)]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::{
    IndependenceStatement, NoteRole, TransparencySigningKey, VrfKey, WitnessPolicy, WitnessRecord,
};
use rtk_sdk::KtTrust;
use rtkd_core::endpoint::{EndpointRuntime, PublicBootstrap, RemoteBrokerProvision};
use std::path::Path;

/// Pin [`trust`] in `dir`, which must already name a remote broker.
pub fn pin(dir: &Path) {
    std::fs::write(
        dir.join("kt-trust.rce"),
        rtk_codec::to_vec(&trust()).unwrap(),
    )
    .unwrap();
}

/// Open the endpoint of a new state directory as a member of that deployment.
pub async fn open(dir: &Path) -> EndpointRuntime {
    drop(EndpointRuntime::open(dir).await.unwrap());
    let bootstrap: PublicBootstrap =
        rtk_codec::from_slice(&std::fs::read(dir.join("endpoint-bootstrap.rce")).unwrap()).unwrap();
    let provision = RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: "wss://127.0.0.1:1/v1/ws".into(),
        ca: vec![1],
        broker: rtk_sdk::local_broker::key(&dir.join("broker")).unwrap(),
        anchor: bootstrap.anchor,
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        behind_proxy: false,
    };
    std::fs::write(
        dir.join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    pin(dir);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        // The first runtime's background work may hold the key store for a moment longer.
        match EndpointRuntime::open(dir).await {
            Ok(runtime) => return runtime,
            Err(error) => assert!(std::time::Instant::now() < deadline, "{error}"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// The key transparency of a deployment whose broker keeps the log itself, as a founder's does,
/// with two independent witnesses.
pub fn trust() -> KtTrust {
    let log =
        TransparencySigningKey::from_seed(rtk_broker::KT_KEY_NAME, NoteRole::Log, &[0x31; 32])
            .expect("static KT key name");
    let vrf = VrfKey::from_secret(&[0x32; 32]);
    let witnesses = (1..=2)
        .map(|seed| {
            let key =
                SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), KeyClass::Witness);
            WitnessRecord {
                name: format!("daemon-witness-{seed}"),
                public_key: TransparencySigningKey::from_seed(
                    format!("daemon-witness-{seed}"),
                    NoteRole::Witness,
                    &[seed; 32],
                )
                .expect("static witness key name")
                .public_key(),
                declared_operator: format!("daemon-op-{seed}"),
                declared_infrastructure: format!("daemon-infra-{seed}"),
                cosigning_endpoint: "https://127.0.0.1/unused".into(),
                independence: IndependenceStatement {
                    controlling_entity: format!("daemon-op-{seed}"),
                    administrators: vec![format!("daemon-admin-{seed}")],
                    hosting_account: format!("daemon-host-{seed}"),
                    state_backend: format!("daemon-state-{seed}"),
                    infrastructure: vec![format!("daemon-infra-{seed}")],
                },
                declaration_key: key.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&key)
            .expect("static witness declaration")
        })
        .collect();
    let host = IndependenceStatement {
        controlling_entity: "daemon-host".into(),
        administrators: vec!["daemon-host-admin".into()],
        hosting_account: "daemon-host-account".into(),
        state_backend: "daemon-host-state".into(),
        infrastructure: vec!["daemon-host-infra".into()],
    };
    KtTrust {
        origin: "rtkd/kt".into(),
        log_key: log.public_key(),
        vrf: vrf.public_key(),
        witnesses: WitnessPolicy::new(2, witnesses, host).expect("static witness policy"),
    }
}

/// Give the running monitor the same independently pinned witnesses and private
/// routes as the broker. A lookup signed only by the broker cannot satisfy them.
pub fn pin_live(
    dir: &Path,
    broker: &RemoteBrokerProvision,
    mut kt: KtTrust,
    witnesses: &rtk_broker::witnessing::JournalWitnessing,
) {
    kt.witnesses = witnesses.policy.clone();
    let witness_routes = witnesses
        .network
        .internal_destinations
        .iter()
        .map(|(origin, addresses)| {
            (
                origin.clone(),
                rtk_sdk::provision::WitnessRoute {
                    addresses: addresses.clone(),
                    ca: witnesses.network.ca[0].clone(),
                },
            )
        })
        .collect();
    let connection = rtk_sdk::provision::Connection {
        broker: broker.clone(),
        kt,
        witness_routes,
    };
    std::fs::write(dir.join("connection.toml"), connection.to_toml().unwrap()).unwrap();
    std::fs::write(
        dir.join("kt-trust.rce"),
        rtk_codec::to_vec(&connection.kt).unwrap(),
    )
    .unwrap();
}

pub async fn observe(runtime: &EndpointRuntime, source: &rtk_sdk::KtSource) {
    let endpoint = runtime.endpoint();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if endpoint
                .refresh_transparency(&source.network, &source.broker, None)
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("both independent witnesses must have signed the current log");
}
