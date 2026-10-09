//! B2: real custody process, authenticated IPC and stable build-bound declarations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_is_separate_and_its_signed_conformance_survives_restart() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_rtk-gateway"));
    let principal = rtk_sdk::services::types::PrincipalId::from_bytes([93; 16]);
    let process = rtk_gateway::CustodianProcess::spawn(binary, dir.path(), principal)
        .await
        .unwrap();
    let client = process.client();
    let first = client.conformance().await.unwrap();
    assert_eq!(
        first.statement.earned,
        rtk_sdk::services::types::CustodianClass::Sc3
    );
    assert!(!first.statement.attested);
    process.shutdown().await;
    assert!(client.conformance().await.is_err());
    let process = rtk_gateway::CustodianProcess::spawn(binary, dir.path(), principal)
        .await
        .unwrap();
    let second = process.client().conformance().await.unwrap();
    assert_eq!(first, second);
    process.shutdown().await;
}
