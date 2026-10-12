#![cfg(unix)]

use rtk_api::{
    Operation,
    dto::{Reply, UpRequest},
    ops,
};
use rtk_cli::DaemonLease;
use std::time::Duration;

#[tokio::test]
async fn owned_daemon_lease_bootstraps_and_calls_up() {
    let state = tempfile::tempdir().unwrap();
    let lease = DaemonLease::start_with_binary(state.path(), rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let response = lease
        .client()
        .call(
            ops::Up::spec(),
            &serde_json::to_vec(&UpRequest {
                broker: None,
                display_name: None,
            })
            .unwrap(),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let response: rtk_api::dto::Response<rtk_api::dto::UpResult> =
        serde_json::from_slice(&response).unwrap();
    assert!(matches!(response.reply, Reply::Completed { .. }));
    lease.shutdown().await;
}
