#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{HeaderDigest, Outcome, Seq, SpaceId, ThreadId};
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caller_owned_blob_round_trip_is_contiguous_idempotent_and_removable() {
    let daemon = Daemon::start().await;
    let upload = TransferId([0x31; 16]);
    let first = daemon
        .call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: b"hello ".to_vec(),
            complete: false,
        })
        .await;
    assert_eq!(completed(first).size, 6);
    let retry = daemon
        .call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: b"hello ".to_vec(),
            complete: false,
        })
        .await;
    assert_eq!(completed(retry).size, 6);
    let finished = daemon
        .call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 6,
            data: b"world".to_vec(),
            complete: true,
        })
        .await;
    assert!(completed(finished).complete);
    let read = daemon
        .call::<ops::BlobRead>(&BlobReadRequest {
            upload,
            offset: 3,
            length: 5,
        })
        .await;
    assert_eq!(completed(read).data, b"lo wo");
    outcome(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload,
                offset: 0,
                data: b"different".to_vec(),
                complete: true,
            })
            .await,
        Outcome::CasConflict,
    );
    let removed = daemon
        .call::<ops::BlobRemove>(&BlobRequest { upload })
        .await;
    let _ = completed(removed);
    outcome(
        daemon
            .call::<ops::BlobRead>(&BlobReadRequest {
                upload,
                offset: 0,
                length: 1,
            })
            .await,
        Outcome::NotFound,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostic_and_message_boundaries_are_typed_over_the_local_api() {
    let daemon = Daemon::start().await;
    let missing = rtk_types::MessageRef {
        space: SpaceId::from_bytes([0x41; 16]),
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([0x42; 32]),
    };
    outcome(
        daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Message(missing),
                diagram: true,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<ops::Rehearse>(&RehearseRequest {
                scenario: String::new(),
                seed: 7,
                runs: 1,
                backend: RehearsalBackend::Sqlite,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon
            .call::<ops::MessageCrossPost>(&MessageCopyRequest {
                separate_export: false,
                sources: vec![missing],
                destination: SpaceId::from_bytes([0x43; 16]),
                thread: Some(ThreadId::from_bytes([0x44; 16])),
                idempotency_key: rtk_types::RequestId::from_bytes([0x45; 16]),
            })
            .await,
        Outcome::TargetUnavailable,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn introduction_send_checks_the_recipient_of_the_named_space() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    outcome(
        daemon
            .call::<ops::IntroductionSend>(&IntroductionRequest {
                space: up.solo.space,
                subject: up.principal,
                recipient: rtk_types::PrincipalId::from_bytes([87; 16]),
                text: "known principal introduction".into(),
            })
            .await,
        Outcome::NotVisible,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_export_and_import_use_staged_caller_owned_transfers() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let exported = completed(
        daemon
            .call::<ops::BundleExport>(&BundleExportRequest {
                spaces: vec![up.solo.space],
                after: None,
                include_outbox: true,
                cursor: None,
                qr: false,
            })
            .await,
    );
    assert!(!exported.items.is_empty());
    assert!(exported.items.iter().all(|part| part.complete));
    let imported = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest {
                uploads: exported.items.into_iter().map(|part| part.upload).collect(),
            })
            .await,
    );
    assert_eq!(imported.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qr_bundle_parts_reassemble_before_import() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let exported = completed(
        daemon
            .call::<ops::BundleExport>(&BundleExportRequest {
                spaces: vec![up.solo.space],
                after: None,
                include_outbox: false,
                cursor: None,
                qr: true,
            })
            .await,
    );
    assert!(!exported.items.is_empty());
    let imported = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest {
                uploads: exported.items.into_iter().map(|part| part.upload).collect(),
            })
            .await,
    );
    assert_eq!(imported.rejected, 0);
}
