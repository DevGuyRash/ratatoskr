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
async fn an_empty_database_cannot_replace_an_enrolled_device_key() {
    let directory = tempfile::tempdir().unwrap();
    let first = EndpointRuntime::open(directory.path()).await.unwrap();
    let key = first.endpoint().device_key();
    let principal = first.principal();
    drop(first);
    let database = directory.path().join("endpoint.db");
    let backup = directory.path().join("saved.db");
    std::fs::rename(&database, &backup).unwrap();
    let error = EndpointRuntime::open(directory.path()).await.err().unwrap();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&error),
        rtk_types::Outcome::CasConflict
    );
    std::fs::remove_file(&database).unwrap();
    std::fs::rename(&backup, &database).unwrap();
    let reopened = EndpointRuntime::open(directory.path()).await.unwrap();
    assert_eq!(reopened.principal(), principal);
    assert_eq!(reopened.endpoint().device_key(), key);
}
