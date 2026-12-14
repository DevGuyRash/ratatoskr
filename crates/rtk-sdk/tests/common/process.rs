//! Durable endpoint fixtures for real process crashes, using the public key-store and SDK APIs.

use std::path::Path;
use std::sync::Arc;

use rtk_crypto::KeyStore;
use rtk_proto::Signed;
use rtk_types::Timestamp;

use super::{Member, Pki, WAIT};

pub fn snapshot(member: &Member, now: Timestamp) -> tempfile::TempDir {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let unlock = rtk_crypto::MachineKey::load_or_create(&dir.path().join("machine-key")).unwrap();
    let keys = rtk_crypto::FileKeyStore::create(
        &dir.path().join("keys"),
        rtk_crypto::Unlock::MachineKey(&unlock),
        rtk_crypto::Argon2Params::default(),
        &rtk_crypto::MachineId::detect().unwrap(),
    )
    .unwrap();
    keys.put_signing_key(
        rtk_sdk::DEVICE_KEY,
        &member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    keys.put_agreement_key(
        rtk_sdk::WRAP_KEY,
        &member
            .keystore
            .agreement_key(rtk_sdk::WRAP_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    while keys.state_counter() < member.keystore.state_counter() {
        keys.advance_state_counter().unwrap();
    }
    std::fs::write(dir.path().join("endpoint.db"), member.snapshot()).unwrap();
    std::fs::write(dir.path().join("now"), rtk_codec::to_vec(&now).unwrap()).unwrap();
    dir
}

pub async fn open(dir: &Path) -> (rtk_sdk::Endpoint, Pki) {
    let now = rtk_codec::from_slice(&std::fs::read(dir.join("now")).unwrap()).unwrap();
    let pki = Pki::new(Arc::new(rtk_env::ManualClock::new(now)));
    let unlock = rtk_crypto::MachineKey::load_or_create(&dir.join("machine-key")).unwrap();
    let keys = rtk_crypto::FileKeyStore::open(
        &dir.join("keys"),
        rtk_crypto::Unlock::MachineKey(&unlock),
        &rtk_crypto::MachineId::detect().unwrap(),
    )
    .unwrap();
    let mut config = pki.config(Arc::new(rtk_crypto::MemoryKeyStore::new()), 7891);
    config.keystore = Arc::new(keys);
    config.rng = Box::new(rtk_crypto::OsRng);
    let endpoint = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(dir.join("endpoint.db")).unwrap(),
        config,
    )
    .await
    .unwrap();
    let challenge = endpoint.startup_challenge().await.unwrap();
    let local = challenge.local.statement;
    let evidence = Signed::sign(
        rtk_sdk::StartupEvidence {
            device: local.device,
            nonce: challenge.nonce,
            generation: local.generation,
            at: pki.now(),
            epochs: local
                .epochs
                .into_iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space,
                    epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        },
        &pki.broker,
    )
    .unwrap();
    endpoint
        .synchronize_startup(evidence, Vec::new())
        .await
        .unwrap();
    (endpoint, pki)
}

pub async fn child(test: &str, dir: &Path, failpoint: &str) -> std::process::Output {
    // No core dump may retain test secrets or burned content after an intentional SIGABRT.
    let mut command = tokio::process::Command::new("sh");
    command
        .args(["-c", "ulimit -c 0; exec \"$@\"", "rtk-sdk-child"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env("RTK_SDK_PROCESS_FIXTURE", dir)
        .env("RTK_SDK_PROCESS_FAILPOINT", failpoint)
        .kill_on_drop(true);
    // Process startup includes the real Argon2 keystore unlock and competes with all
    // parallel test processes. It is not a network-response deadline. Keep a bounded,
    // configurable process watchdog while preserving kill-on-drop on every timeout.
    let timeout = std::env::var("RTK_TEST_CHILD_TIMEOUT_SECS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .expect("positive child timeout seconds")
        })
        .map(std::time::Duration::from_secs)
        .unwrap_or(WAIT.saturating_mul(15));
    assert!(!timeout.is_zero(), "child timeout must be positive");
    tokio::time::timeout(timeout, command.output())
        .await
        .unwrap_or_else(|_| panic!("child {test} did not exit within {timeout:?}"))
        .unwrap_or_else(|error| panic!("could not run child {test}: {error}"))
}
