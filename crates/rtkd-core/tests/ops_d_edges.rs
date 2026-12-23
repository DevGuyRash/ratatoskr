#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{Outcome, RegistrationId};
use std::{io::Write, time::Duration};
use support::{Daemon, completed, outcome, page};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_staged_chunks_serialize_and_a_completed_chunk_can_be_retried() {
    let daemon = Daemon::start().await;
    for round in 0..8u8 {
        let upload = TransferId([round + 80; 16]);
        let first = BlobWriteRequest {
            upload,
            offset: 0,
            data: b"A".to_vec(),
            complete: false,
        };
        let second = BlobWriteRequest {
            data: b"B".to_vec(),
            ..first.clone()
        };
        let (a, b) = tokio::join!(
            daemon.call::<ops::BlobWrite>(&first),
            daemon.call::<ops::BlobWrite>(&second)
        );
        let prefix = match (a.reply, b.reply) {
            (
                Reply::Completed { .. },
                Reply::Reported {
                    outcome: Outcome::CasConflict,
                    ..
                },
            ) => b"A",
            (
                Reply::Reported {
                    outcome: Outcome::CasConflict,
                    ..
                },
                Reply::Completed { .. },
            ) => b"B",
            replies => panic!("one contiguous write must win: {replies:?}"),
        };
        let finish = BlobWriteRequest {
            upload,
            offset: 1,
            data: b"tail".to_vec(),
            complete: true,
        };
        assert!(completed(daemon.call::<ops::BlobWrite>(&finish).await).complete);
        assert!(completed(daemon.call::<ops::BlobWrite>(&finish).await).complete);
        assert_eq!(
            completed(
                daemon
                    .call::<ops::BlobRead>(&BlobReadRequest {
                        upload,
                        offset: 0,
                        length: 5
                    })
                    .await
            )
            .data,
            [prefix.as_slice(), b"tail"].concat()
        );
        completed(
            daemon
                .call::<ops::BlobRemove>(&BlobRequest { upload })
                .await,
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staged_upload_resumes_from_committed_metadata_after_an_uncommitted_suffix() {
    let daemon = Daemon::start().await;
    let upload = TransferId([98; 16]);
    completed(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload,
                offset: 0,
                data: b"abc".to_vec(),
                complete: false,
            })
            .await,
    );
    // Reproduce a crash between the data fsync and metadata replacement. The data file has
    // a suffix the caller was never told had committed; the public resume offset stays 3.
    let owner = std::fs::read_dir(daemon.state.path().join("transfers"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let directory = owner.join("62".repeat(16));
    std::fs::OpenOptions::new()
        .append(true)
        .open(directory.join("data"))
        .unwrap()
        .write_all(b"uncommitted")
        .unwrap();
    completed(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload,
                offset: 3,
                data: b"def".to_vec(),
                complete: true,
            })
            .await,
    );
    assert_eq!(
        completed(
            daemon
                .call::<ops::BlobRead>(&BlobReadRequest {
                    upload,
                    offset: 0,
                    length: 6
                })
                .await
        )
        .data,
        b"abcdef"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_import_reports_bad_and_incomplete_transfers_without_losing_other_results() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let invalid = TransferId([99; 16]);
    let incomplete = TransferId([100; 16]);
    completed(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload: invalid,
                offset: 0,
                data: b"not a bundle".to_vec(),
                complete: true,
            })
            .await,
    );
    completed(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload: incomplete,
                offset: 0,
                data: vec![1],
                complete: false,
            })
            .await,
    );
    let mut uploads = vec![invalid, incomplete, TransferId([101; 16])];
    uploads.extend(
        completed(
            daemon
                .call::<ops::BundleExport>(&BundleExportRequest {
                    spaces: vec![up.solo.space],
                    after: None,
                    include_outbox: false,
                    qr: false,
                })
                .await,
        )
        .into_iter()
        .map(|transfer| transfer.upload),
    );
    let report = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest { uploads })
            .await,
    );
    assert_eq!(report.rejected, 3);
    assert_eq!(
        report.outcomes,
        [Outcome::Malformed, Outcome::PolicyDenied, Outcome::NotFound]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_import_rejects_an_incomplete_qr_sequence() {
    let daemon = Daemon::start().await;
    let upload = TransferId([102; 16]);
    let part = rtk_proto::QrPart::new([103; 16], 0, 2, b"first part".to_vec())
        .unwrap()
        .encode()
        .unwrap();
    completed(
        daemon
            .call::<ops::BlobWrite>(&BlobWriteRequest {
                upload,
                offset: 0,
                data: part,
                complete: true,
            })
            .await,
    );
    let report = completed(
        daemon
            .call::<ops::BundleImport>(&BundleImportRequest {
                uploads: vec![upload],
            })
            .await,
    );
    assert_eq!(report.accepted, 0);
    assert_eq!(report.rejected, 1);
    assert_eq!(report.outcomes, vec![Outcome::Malformed]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paging_limits_refuse_zero_and_register_reads_follow_the_current_write() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let error = daemon
        .client
        .call::<ops::MessageSearch>(
            &SearchRequest {
                space: Some(up.solo.space),
                query: "edge".into(),
                page: page(Some(up.solo.space), 0),
            },
            Duration::from_secs(15),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind, rtk_api::ErrorKind::InvalidInput);
    let read = StateReadRequest {
        space: up.solo.space,
        register: "status".into(),
        after: None,
        limit: 0,
    };
    let error = daemon
        .client
        .call::<ops::StateHistory>(&read, Duration::from_secs(15))
        .await
        .unwrap_err();
    assert_eq!(error.kind, rtk_api::ErrorKind::InvalidInput);
    for value in ["first", "second"] {
        outcome(
            daemon
                .call::<ops::StateWrite>(&StateWriteRequest {
                    space: up.solo.space,
                    write: RegisterInput {
                        register: "status".into(),
                        value: serde_json::json!(value),
                        if_seq: None,
                    },
                })
                .await,
            Outcome::DurablyQueued,
        );
    }
    let read = StateReadRequest { limit: 1, ..read };
    let current = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Reply::Completed { result } = daemon.call::<ops::StateRead>(&read).await.reply
                && result.value
                    == (ValueView::Unvalidated {
                        value: serde_json::json!("second"),
                    })
            {
                break result;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let mut watching = daemon
        .client
        .subscribe::<ops::StateWatch>(&read, Duration::from_secs(15))
        .await
        .unwrap();
    assert_eq!(
        completed(
            watching
                .next(Duration::from_secs(15))
                .await
                .unwrap()
                .unwrap()
        ),
        current
    );
    drop(watching);
    let first = completed(daemon.call::<ops::StateHistory>(&read).await);
    assert_eq!(first.items.len(), 1);
    assert!(first.next_cursor.is_some());
    let next = StateReadRequest {
        after: Some(first.items[0].seq),
        ..read
    };
    let last = completed(daemon.call::<ops::StateHistory>(&next).await);
    assert_eq!(last.items, vec![current]);
    assert!(last.next_cursor.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_search_reads_the_brokers_deliberately_listed_cards() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: Some("public directory canary".into()),
            })
            .await,
    );
    // Listing is explicit. Embedded up currently persists a display name without
    // publishing a card; use the SDK's public, authenticated publication in this fixture.
    daemon.stop();
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(daemon.state.path())
        .await
        .unwrap();
    let directory = daemon.state.path().join("broker");
    let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
    )
    .unwrap();
    let clock = std::sync::Arc::new(rtk_env::SystemClock);
    let broker = rtk_sdk::local_broker::listen(
        &directory,
        &tls,
        None,
        clock.clone(),
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
    )
    .await
    .unwrap();
    let connector =
        rtk_sdk::local_broker::connector(&directory, broker.local_addr().port(), clock).unwrap();
    let publisher = rtk_sdk::BrokerClient::start_bootstrap(runtime.endpoint().clone(), connector);
    publisher.connected(Duration::from_secs(15)).await.unwrap();
    publisher
        .publish_display_name("public directory canary".into())
        .await
        .unwrap();
    publisher.close().await;
    broker.shutdown().await;
    drop(runtime);
    daemon.restart().await;
    daemon.up().await;
    let result = completed(
        daemon
            .call::<ops::DirectorySearch>(&DirectorySearchRequest {
                direct_fetch_disclosed: true,
                query: "public directory canary".into(),
                page: page(None, 10),
            })
            .await,
    );
    assert_eq!(result.items.len(), 1);
    let card = result.items[0].card.decode().unwrap();
    assert_eq!(
        card.subject,
        rtk_proto::CardSubject::Principal(up.principal)
    );
    assert_eq!(card.name, "public directory canary");
    assert!(
        completed(
            daemon
                .call::<ops::DirectorySearch>(&DirectorySearchRequest {
                    direct_fetch_disclosed: true,
                    query: String::new(),
                    page: page(Some(up.solo.space), 10)
                })
                .await
        )
        .items
        .is_empty(),
        "a private solo space never appears in directory results"
    );
    let error = daemon
        .client
        .call::<ops::DirectorySearch>(
            &DirectorySearchRequest {
                direct_fetch_disclosed: true,
                query: String::new(),
                page: page(None, 0),
            },
            Duration::from_secs(15),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind, rtk_api::ErrorKind::InvalidInput);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_operations_follow_the_e3_gate_and_notify_uses_real_registration_state() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let registration = RegistrationId::from_bytes([102; 16]);
    let attach = |platform| BridgeAttachRequest {
        space: up.solo.space,
        principal: up.principal,
        platform,
        mode: rtk_proto::BridgeMode::Mirror,
        operator: "operator".into(),
        infrastructure: "infrastructure".into(),
        stance: rtk_types::E3Stance::AtMostOnce,
        approval: None,
        relay_certificate: None,
    };
    // A platform whose ingest/mirror evidence is not recorded stays unavailable (PRD §25 E3).
    outcome(
        daemon
            .call::<ops::BridgeAttach>(&attach(Platform::Voice))
            .await,
        Outcome::CapabilityAbsent,
    );
    outcome(
        daemon
            .call::<ops::BridgeAttach>(&attach(Platform::Matrix))
            .await,
        Outcome::CapabilityAbsent,
    );
    // The email bridge has its evidence, but a solo space cannot carry a bridge (`bridge:attach`
    // does not exist there), so no ceremony is offered for it.
    outcome(
        daemon
            .call::<ops::BridgeAttach>(&attach(Platform::Email))
            .await,
        Outcome::PolicyDenied,
    );
    outcome(
        daemon
            .call::<ops::BridgeDetach>(&RegistrationRequest { registration })
            .await,
        Outcome::NotFound,
    );
    assert!(
        completed(daemon.call::<ops::BridgeList>(&page(None, 10)).await)
            .items
            .is_empty(),
        "an unapproved attachment is not listed"
    );
    outcome(
        daemon
            .call::<ops::BridgeLink>(&BridgeLinkRequest {
                registration,
                principal: up.principal,
                platform_account: "workspace/user".into(),
                proposal: None,
                code: None,
                confirmation: None,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<ops::BridgeConfirm>(&ConfirmRequest {
                secret_grants: Vec::new(),
                proposal: rtk_types::ProposalId::from_bytes([103; 16]),
                confirmation: None,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<ops::NotifyAdd>(&NotifyAddRequest {
                platform: Platform::Email,
                destinations: vec![NotifySpace {
                    space: up.solo.space,
                    space_alias: "my space".into(),
                }],
                mentions: false,
                replies: false,
                sender_alias: false,
                choice: DigestChoice::EveryMessage,
                cadence: DigestCadence::Immediate,
                credential: None,
                target: "owner@example.test".into(),
            })
            .await,
        Outcome::PolicyDenied,
    );
    outcome(
        daemon
            .call::<ops::NotifyRemove>(&RegistrationRequest { registration })
            .await,
        Outcome::NotFound,
    );
    assert!(
        completed(daemon.call::<ops::NotifyList>(&page(None, 10)).await)
            .items
            .is_empty()
    );
}
