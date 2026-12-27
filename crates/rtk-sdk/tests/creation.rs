//! Device creation does not replace an existing identity or strand keys on a rolled-back init.
mod common;
use rtk_crypto::{KeyStore, MemoryKeyStore};
use rtk_env::failpoints::{self, Action};
use rtk_sdk::{DEVICE_KEY, Endpoint, WRAP_KEY};
use rtk_store::EndpointStore;
use rtk_types::{HasOutcome, Outcome};
use std::sync::Arc;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_creation_releases_only_its_uncommitted_keys() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let keys = Arc::new(MemoryKeyStore::new());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.db");
    failpoints::set("endpoint.created_keys", Action::Error);
    let failed = Endpoint::create(
        EndpointStore::open(&path).unwrap(),
        pki.config(keys.clone(), 7101),
    )
    .await;
    failpoints::remove("endpoint.created_keys");
    assert!(
        matches!(failed, Err(rtk_sdk::SdkError::Failpoint(name)) if name == "endpoint.created_keys")
    );
    assert!(keys.signing_key(DEVICE_KEY).unwrap().is_none());
    assert!(keys.agreement_key(WRAP_KEY).unwrap().is_none());
    // Normal startup resumes the empty database left by the interrupted creation.
    let endpoint = Endpoint::open_or_create(
        EndpointStore::open(&path).unwrap(),
        pki.config(keys.clone(), 7101),
    )
    .await
    .unwrap();
    assert_eq!(
        keys.signing_key(DEVICE_KEY)
            .unwrap()
            .unwrap()
            .verifying_key(),
        endpoint.device_key()
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_database_cannot_replace_a_live_devices_key() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let keys = Arc::new(MemoryKeyStore::new());
    let first = Endpoint::create(
        EndpointStore::in_memory().unwrap(),
        pki.config(keys.clone(), 7102),
    )
    .await
    .unwrap();
    let result = Endpoint::create(
        EndpointStore::in_memory().unwrap(),
        pki.config(keys.clone(), 7103),
    )
    .await;
    assert_eq!(result.err().unwrap().outcome(), Outcome::CasConflict);
    assert_eq!(
        keys.signing_key(DEVICE_KEY)
            .unwrap()
            .unwrap()
            .verifying_key(),
        first.device_key()
    );
}

fn durable_keys(dir: &std::path::Path) -> Arc<rtk_crypto::FileKeyStore> {
    let unlock = rtk_crypto::MachineKey::load_or_create(&dir.join("machine-key")).unwrap();
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let path = dir.join("keys");
    Arc::new(
        if path.exists() {
            rtk_crypto::FileKeyStore::open(&path, rtk_crypto::Unlock::MachineKey(&unlock), &machine)
        } else {
            rtk_crypto::FileKeyStore::create(
                &path,
                rtk_crypto::Unlock::MachineKey(&unlock),
                Default::default(),
                &machine,
            )
        }
        .unwrap(),
    )
}

#[tokio::test]
async fn creation_process_child() {
    let Some(dir) = std::env::var_os("RTK_SDK_PROCESS_FIXTURE") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let pki = common::system_pki();
    let keys = durable_keys(&dir);
    let point = std::env::var("RTK_SDK_PROCESS_FAILPOINT").unwrap();
    failpoints::set(&point, Action::Crash);
    Endpoint::open_or_create(
        EndpointStore::open(dir.join("endpoint.db")).unwrap(),
        durable_config(&pki, keys, 9011),
    )
    .await
    .unwrap();
    panic!("creation must reach {point}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creation_restarts_after_each_durable_boundary_without_replacing_a_published_key() {
    let _serial = SERIAL.lock().await;
    for point in [
        "endpoint.before_commit",
        "endpoint.after_commit",
        "endpoint.created_keys",
        "endpoint.initialized",
    ] {
        let dir = rtk_testkit::private_tempdir().unwrap();
        let crashed = common::process::child("creation_process_child", dir.path(), point).await;
        assert!(!crashed.status.success());
        assert!(
            String::from_utf8_lossy(&crashed.stderr)
                .contains(&format!("rtk failpoint {point}: crash"))
        );
        let pki = common::system_pki();
        let keys = durable_keys(dir.path());
        let prior = keys
            .signing_key(DEVICE_KEY)
            .unwrap()
            .map(|key| key.verifying_key());
        let path = dir.path().join("endpoint.db");
        let recovered = Endpoint::open_or_create(
            EndpointStore::open(&path).unwrap(),
            durable_config(&pki, keys.clone(), 9012),
        )
        .await
        .unwrap();
        if point == "endpoint.initialized" {
            assert_eq!(
                Some(recovered.device_key()),
                prior,
                "committed key survives its lost creation reply"
            );
        }
        let device = recovered.device();
        let public = recovered.device_key();
        drop(recovered);
        let reopened = Endpoint::open_or_create(
            EndpointStore::open(&path).unwrap(),
            durable_config(&pki, keys.clone(), 9013),
        )
        .await
        .unwrap();
        assert_eq!(reopened.device(), device);
        assert_eq!(reopened.device_key(), public);
        let missing = Endpoint::open_or_create(
            EndpointStore::in_memory().unwrap(),
            durable_config(&pki, keys.clone(), 9014),
        )
        .await;
        assert_eq!(missing.err().unwrap().outcome(), Outcome::CasConflict);
        assert_eq!(
            keys.signing_key(DEVICE_KEY)
                .unwrap()
                .unwrap()
                .verifying_key(),
            public
        );
    }
}

fn durable_config(
    pki: &common::Pki,
    keys: Arc<rtk_crypto::FileKeyStore>,
    seed: u64,
) -> rtk_sdk::EndpointConfig {
    let mut config = pki.config(Arc::new(MemoryKeyStore::new()), seed);
    config.keystore = keys;
    config
}

/// PRD §4.2/§4.6: a new schema marker is metadata, not an orphaned device or MLS state.
#[tokio::test]
async fn a_versioned_empty_store_can_initialize_and_reopen() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let keys = Arc::new(MemoryKeyStore::new());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoint.db");
    let first = Endpoint::open_or_create(
        EndpointStore::open(&path).unwrap(),
        pki.config(keys.clone(), 9021),
    )
    .await
    .unwrap();
    let device = first.device();
    let public = first.device_key();
    drop(first);
    let reopened =
        Endpoint::open_or_create(EndpointStore::open(path).unwrap(), pki.config(keys, 9022))
            .await
            .unwrap();
    assert_eq!(reopened.device(), device);
    assert_eq!(reopened.device_key(), public);
}
