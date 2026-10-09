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
    assert!(failed.is_err());
    assert!(keys.signing_key(DEVICE_KEY).unwrap().is_none());
    assert!(keys.agreement_key(WRAP_KEY).unwrap().is_none());
    let endpoint = Endpoint::create(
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
