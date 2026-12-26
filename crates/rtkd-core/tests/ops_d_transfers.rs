#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod daemon;
#[path = "support/ops_l_api.rs"]
mod support;
use rtk_api::{dto::*, ops};
use rtk_types::{Outcome, Param};
use std::{sync::Arc, time::Duration};
use support::{Api, completed};

fn upload_dir(state: &std::path::Path, upload: TransferId) -> std::path::PathBuf {
    let owner = std::fs::read_dir(state.join("transfers"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    owner.join(
        upload
            .0
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    )
}
fn refused<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(response.reply, Reply::Reported { outcome, .. } if outcome == expected),
        "expected {expected}"
    );
}

#[tokio::test]
async fn transfer_ids_are_scoped_by_authenticated_token_and_missing_resumes_are_not_found() {
    let state = tempfile::tempdir().unwrap();
    let runtime = Arc::new(
        rtkd_core::endpoint::EndpointRuntime::open(state.path())
            .await
            .unwrap(),
    );
    let api = Api::start(state.path(), runtime).await;
    let other = api.another_client();
    let upload = TransferId([14; 16]);
    let write = BlobWriteRequest {
        upload,
        offset: 0,
        data: b"owner".to_vec(),
        complete: true,
    };
    completed(api.call::<ops::BlobWrite>(&write).await);
    refused(
        other
            .call::<ops::BlobRead>(
                &BlobReadRequest {
                    upload,
                    offset: 0,
                    length: 5,
                },
                Duration::from_secs(15),
            )
            .await
            .unwrap(),
        Outcome::NotFound,
    );
    refused(
        other
            .call::<ops::BlobRemove>(&BlobRequest { upload }, Duration::from_secs(15))
            .await
            .unwrap(),
        Outcome::NotFound,
    );
    refused(
        other
            .call::<ops::BlobWrite>(
                &BlobWriteRequest {
                    offset: 5,
                    ..write.clone()
                },
                Duration::from_secs(15),
            )
            .await
            .unwrap(),
        Outcome::NotFound,
    );
    completed(
        other
            .call::<ops::BlobWrite>(
                &BlobWriteRequest {
                    data: b"other".to_vec(),
                    ..write
                },
                Duration::from_secs(15),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        completed(
            api.call::<ops::BlobRead>(&BlobReadRequest {
                upload,
                offset: 0,
                length: 5
            })
            .await
        )
        .data,
        b"owner"
    );
    assert_eq!(
        completed(
            other
                .call::<ops::BlobRead>(
                    &BlobReadRequest {
                        upload,
                        offset: 0,
                        length: 5
                    },
                    Duration::from_secs(15)
                )
                .await
                .unwrap()
        )
        .data,
        b"other"
    );
    api.close().await;
}

#[tokio::test]
async fn a_new_registry_token_cannot_inherit_an_upload_from_the_same_numeric_id() {
    let state = tempfile::tempdir().unwrap();
    let runtime = Arc::new(
        rtkd_core::endpoint::EndpointRuntime::open(state.path())
            .await
            .unwrap(),
    );
    let first = Api::start(state.path(), runtime.clone()).await;
    let upload = TransferId([22; 16]);
    completed(
        first
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload,
                offset: 0,
                data: b"first credential".to_vec(),
                complete: true,
            })
            .await,
    );
    first.close().await;
    // Both registries mint token ID 1, but their authenticated credentials differ.
    let next = Api::start(state.path(), runtime).await;
    refused(
        next.call::<ops::BlobRead>(&BlobReadRequest {
            upload,
            offset: 0,
            length: 1,
        })
        .await,
        Outcome::NotFound,
    );
    refused(
        next.call::<ops::BlobRemove>(&BlobRequest { upload }).await,
        Outcome::NotFound,
    );
    next.close().await;
}

#[tokio::test]
async fn expired_abandoned_uploads_are_swept_and_transfer_limits_are_permanent_bounds() {
    let state = tempfile::tempdir().unwrap();
    let runtime = Arc::new(
        rtkd_core::endpoint::EndpointRuntime::open(state.path())
            .await
            .unwrap(),
    );
    let api = Api::start(state.path(), runtime).await;
    let upload = TransferId([15; 16]);
    completed(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: vec![0],
            complete: false,
        })
        .await,
    );
    let directory = upload_dir(state.path(), upload);
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.join("meta")).unwrap()).unwrap();
    meta["created_at"] = 0.into();
    std::fs::write(directory.join("meta"), serde_json::to_vec(&meta).unwrap()).unwrap();
    let fresh = TransferId([16; 16]);
    completed(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload: fresh,
            offset: 0,
            data: vec![1],
            complete: false,
        })
        .await,
    );
    assert!(
        !directory.exists(),
        "an operation on another ID sweeps the abandoned upload"
    );
    let directory = upload_dir(state.path(), fresh);
    let size = 256 * 1024 * 1024 - 1u64;
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.join("meta")).unwrap()).unwrap();
    meta["size"] = size.into();
    std::fs::write(directory.join("meta"), serde_json::to_vec(&meta).unwrap()).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(directory.join("data"))
        .unwrap()
        .set_len(size)
        .unwrap();
    refused(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload: fresh,
            offset: size,
            data: vec![2, 3],
            complete: true,
        })
        .await,
        Outcome::BoundViolated {
            parameter: Param::BundleMaxSize,
        },
    );
    refused(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload: TransferId([17; 16]),
            offset: 0,
            data: vec![0, 0],
            complete: true,
        })
        .await,
        Outcome::Overloaded,
    );
    completed(
        api.call::<ops::BlobRemove>(&BlobRequest { upload: fresh })
            .await,
    );
    for index in 0..256u16 {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&index.to_be_bytes());
        completed(
            api.call::<ops::BlobWrite>(&BlobWriteRequest {
                upload: TransferId(id),
                offset: 0,
                data: vec![],
                complete: true,
            })
            .await,
        );
    }
    refused(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload: TransferId([255; 16]),
            offset: 0,
            data: vec![],
            complete: true,
        })
        .await,
        Outcome::Overloaded,
    );
    api.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_and_expired_qr_sequences_never_report_a_successful_import() {
    let daemon = daemon::Daemon::start().await;
    let up = daemon.up().await;
    let file = completed(
        daemon
            .call::<ops::BundleExport>(&BundleExportRequest {
                spaces: vec![up.solo.space],
                after: None,
                include_outbox: false,
                cursor: None,
                qr: false,
            })
            .await,
    )
    .items
    .remove(0);
    let bytes = completed(
        daemon
            .call::<ops::BlobRead>(&BlobReadRequest {
                upload: file.upload,
                offset: 0,
                length: file.size.try_into().unwrap(),
            })
            .await,
    )
    .data;
    // Cut as the export with `qr` cuts it: the space's own controls alone may take several parts.
    let parts = rtk_proto::qr_parts([19; 16], &bytes, rtk_proto::MAX_QR_PART_LEN - 128).unwrap();
    assert!(parts.len() >= 2);
    let uploads: Vec<_> = (20u8..)
        .take(parts.len())
        .map(|id| TransferId([id; 16]))
        .collect();
    completed(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload: uploads[0],
                offset: 0,
                data: parts[0].encode().unwrap(),
                complete: true,
            })
            .await,
    );
    let partial = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest {
                uploads: vec![uploads[0]],
            })
            .await,
    );
    assert_eq!((partial.accepted, partial.rejected), (0, 1));
    assert_eq!(partial.outcomes, vec![Outcome::Malformed]);
    for (upload, part) in uploads.iter().zip(&parts).skip(1) {
        completed(
            daemon
                .call::<ops::BlobWrite>(&BlobWriteRequest {
                    upload: *upload,
                    offset: 0,
                    data: part.encode().unwrap(),
                    complete: true,
                })
                .await,
        );
    }
    assert_eq!(
        completed(
            daemon
                .call::<ops::BundleImport>(&BundleImportRequest {
                    uploads: uploads.to_vec()
                })
                .await
        )
        .rejected,
        0
    );
    let age = |upload| {
        let meta_file = upload_dir(daemon.state.path(), upload).join("meta");
        let mut meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_file).unwrap()).unwrap();
        meta["created_at"] =
            (rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() - 11 * 60 * 1000).into();
        std::fs::write(&meta_file, serde_json::to_vec(&meta).unwrap()).unwrap();
    };
    // An older ordinary file must not start the QR clock.
    age(file.upload);
    let mixed = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest {
                uploads: std::iter::once(file.upload)
                    .chain(uploads.iter().copied())
                    .collect(),
            })
            .await,
    );
    assert_eq!(mixed.rejected, 0);
    // The second part was scanned first, even though it is submitted second.
    age(uploads[1]);
    let expired = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest {
                uploads: uploads.to_vec(),
            })
            .await,
    );
    assert_eq!((expired.accepted, expired.rejected), (0, 1));
    assert_eq!(
        expired.outcomes,
        vec![Outcome::BoundViolated {
            parameter: Param::BundleReassemblyTimeout
        }]
    );
    for upload in uploads {
        refused(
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
    completed(
        daemon
            .call::<ops::BlobRead>(&BlobReadRequest {
                upload: file.upload,
                offset: 0,
                length: 1,
            })
            .await,
    );
}
