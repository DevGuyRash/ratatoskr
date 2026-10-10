#![cfg(unix)]

use rtkd_core::endpoint::EndpointRuntime;

#[tokio::test]
async fn persistent_endpoint_bootstraps_identity_and_idempotent_solo_space() {
    let directory = tempfile::tempdir().unwrap();
    let first = EndpointRuntime::open(directory.path()).await.unwrap();
    let (space, info) = first.ensure_solo().await.unwrap();
    assert_eq!(info.space, space);
    assert_eq!(first.endpoint().spaces().await.unwrap(), vec![space]);
    let principal = first.principal();
    drop(first);

    let reopened = EndpointRuntime::open(directory.path()).await.unwrap();
    assert_eq!(reopened.principal(), principal);
    let (same_space, _) = reopened.ensure_solo().await.unwrap();
    assert_eq!(same_space, space);
}

#[tokio::test]
async fn partial_endpoint_database_replays_creation_after_a_crash_boundary() {
    let directory = tempfile::tempdir().unwrap();
    let first = EndpointRuntime::open(directory.path()).await.unwrap();
    drop(first);

    // Leave the schema and keystore in place but remove every endpoint record. This is the
    // durable state left by a process crash after key persistence and before the first commit.
    let store = rtk_store::EndpointStore::open(directory.path().join("endpoint.db")).unwrap();
    store
        .with_txn(|tx| {
            tx.execute("DELETE FROM endpoint_kv", [])
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
            Ok(())
        })
        .unwrap();

    let recovered = EndpointRuntime::open(directory.path()).await.unwrap();
    assert!(recovered.endpoint().identity().await.is_ok());
    assert!(recovered.endpoint().spaces().await.unwrap().is_empty());
}
