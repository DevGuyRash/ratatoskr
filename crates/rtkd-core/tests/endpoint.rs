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
