#![cfg(unix)]
//! Supplemental public-SDK evidence for properties the offline API cannot expose: the stable
//! outbox identity behind a reported durable send. All surface behavior is tested first in the
//! real-process operation-family suites.
use rtk_types::{HasOutcome, Outcome, RequestId};
use rtkd_core::endpoint::EndpointRuntime;

#[tokio::test]
async fn a_retried_surface_submission_reuses_its_original_outbox_entry() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = EndpointRuntime::open(directory.path()).await.unwrap();
    let (space, info) = runtime.ensure_solo().await.unwrap();
    let compose = || {
        rtk_sdk::Compose::new(
            space,
            info.main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "one durable message".into(),
                supersedes: None,
            }),
        )
    };
    let key = RequestId::from_bytes([11; 16]);
    let intent = rtk_crypto::sha256(b"the entire canonical request");
    let first = runtime
        .endpoint()
        .send_idempotent(compose(), key, intent)
        .await
        .unwrap();
    let retry = runtime
        .endpoint()
        .send_idempotent(compose(), key, intent)
        .await
        .unwrap();
    assert_eq!(first, retry);
    assert_eq!(
        runtime.endpoint().outbox_status(first).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
    drop(runtime);
    let runtime = EndpointRuntime::open(directory.path()).await.unwrap();
    assert_eq!(
        runtime
            .endpoint()
            .send_idempotent(compose(), key, intent)
            .await
            .unwrap(),
        first
    );
    let conflict = runtime
        .endpoint()
        .send_idempotent(compose(), key, rtk_crypto::sha256(b"different request"))
        .await
        .unwrap_err();
    assert_eq!(conflict.outcome(), Outcome::CasConflict);
}
