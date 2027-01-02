#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops::*};
use rtk_types::{DurationMs, Outcome, RequestId};
use std::time::Duration;
use support::{Daemon, completed, outcome, page};

fn send(space: rtk_types::SpaceId) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread: None,
        text: "durable offline draft".into(),
        idempotency_key: RequestId::from_bytes([17; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: Vec::new(),
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: rtk_types::WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

#[tokio::test]
async fn burn_returns_the_broker_sequence_and_erases_the_initiators_copy() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let request = send(up.solo.space);
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let search = SearchRequest {
        space: Some(up.solo.space),
        query: request.text.clone(),
        page: page(Some(up.solo.space), 10),
    };
    let message = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(message) = completed(daemon.call::<MessageSearch>(&search).await)
                .items
                .into_iter()
                .next()
            {
                break message;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the original message is sequenced");
    let target = MessageRequest {
        message: message.message,
    };
    let committed = completed(
        daemon
            .call::<Burn>(&BurnRequest {
                preserve_for_report: None,
                message: target.message,
            })
            .await,
    );
    assert!(committed.seq > message.message.seq);
    assert!(committed.generation >= rtk_types::Generation(1));
    let repeated = completed(
        daemon
            .call::<Burn>(&BurnRequest {
                preserve_for_report: None,
                message: target.message,
            })
            .await,
    );
    assert_eq!(
        repeated, committed,
        "a later authorized burn preserves the original sequence"
    );
    outcome(
        daemon.call::<MessageRead>(&target).await,
        Outcome::TargetBurned,
    );
    assert!(
        completed(daemon.call::<MessageSearch>(&search).await)
            .items
            .is_empty()
    );
    daemon.restart().await;
    daemon.up().await;
    outcome(
        daemon.call::<MessageRead>(&target).await,
        Outcome::TargetBurned,
    );
}

/// PRD §5.1: a file sent without a server stays on this device and goes out with its message once
/// the server is there.
#[tokio::test]
async fn a_file_sent_offline_goes_out_when_the_sequencer_is_there() {
    let daemon = Daemon::start().await;
    let space = completed(daemon.call::<SpaceCreate>(&support::solo()).await).space;
    let bytes = b"written on the way ".repeat(8000);
    let mut request = send(space);
    request.attachments = vec![AttachmentInput {
        source: AttachmentSource::Inline {
            data: bytes.clone(),
        },
        name: "notes.txt".into(),
        media_type: "text/plain".into(),
        expires_at: None,
        expires_after: None,
    }];
    outcome(
        daemon.call::<MessageSend>(&request).await,
        Outcome::DurablyQueued,
    );
    daemon.up().await;
    let search = SearchRequest {
        space: Some(space),
        query: request.text.clone(),
        page: page(Some(space), 10),
    };
    let message = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let found = completed(daemon.call::<MessageSearch>(&search).await).items;
            if let Some(message) = found.into_iter().next() {
                break message;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the file is uploaded and its message sent");
    assert_eq!(message.attachments[0].name, "notes.txt");
    let read = AttachmentReadRequest {
        message: message.message,
        index: 0,
        offset: 0,
        length: bytes.len() as u32,
    };
    let read = completed(daemon.call::<AttachmentRead>(&read).await);
    assert_eq!(read.data, bytes);
}

#[tokio::test]
async fn offline_send_is_idempotent_across_restart_and_inbox_stream_rereads() {
    let mut daemon = Daemon::start().await;
    // Creating a local space without `up` leaves the broker disconnected deliberately.
    let space = completed(daemon.call::<SpaceCreate>(&support::solo()).await).space;
    let other = completed(daemon.call::<SpaceCreate>(&support::solo()).await);
    let inbox = InboxRequest {
        page: page(Some(space), 10),
        wait: DurationMs::ZERO,
        mentioned: false,
        replied_to: false,
    };
    let mut stream = daemon
        .client
        .subscribe::<InboxWatch>(&inbox, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(
        completed(stream.next(Duration::from_secs(10)).await.unwrap().unwrap())
            .messages
            .is_empty()
    );
    let request = send(space);
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    // The API reports the durable local draft; no sequence or received message is invented.
    assert!(
        completed(stream.next(Duration::from_secs(10)).await.unwrap().unwrap())
            .messages
            .is_empty()
    );
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let mut changed = request.clone();
    changed.text = "changed intent".into();
    outcome(
        daemon.call::<MessageSend>(&changed).await,
        Outcome::CasConflict,
    );
    drop(stream);
    daemon.restart().await;
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    outcome(
        daemon.call::<MessageSend>(&changed).await,
        Outcome::CasConflict,
    );
    // A reopened endpoint must compare recovery evidence with its broker before new MLS
    // groups can be created. Offline drafts and retries remain durable while that gate holds.
    outcome(
        daemon.call::<SpaceCreate>(&support::solo()).await,
        Outcome::PolicyInputStale,
    );
    changed.space = other.space;
    assert!(matches!(
        daemon.call::<MessageSend>(&changed).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    assert!(
        completed(daemon.call::<Inbox>(&inbox).await)
            .messages
            .is_empty()
    );
    let wait = InboxRequest {
        wait: DurationMs::from_millis(100),
        ..inbox.clone()
    };
    let began = tokio::time::Instant::now();
    assert!(
        completed(daemon.call::<Inbox>(&wait).await)
            .messages
            .is_empty()
    );
    assert!(began.elapsed() >= Duration::from_millis(75));
    let mut malformed = inbox;
    malformed.page.cursor = Some("invalid".into());
    outcome(daemon.call::<Inbox>(&malformed).await, Outcome::Malformed);
}

#[tokio::test]
async fn authorized_reads_checkpoint_and_missing_message_outcomes_use_the_sdk() {
    let mut daemon = Daemon::start().await;
    let space = completed(daemon.call::<SpaceCreate>(&support::solo()).await).space;
    let offline_checkpoint = completed(
        daemon
            .call::<Checkpoint>(&CheckpointRequest { space })
            .await,
    )
    .checkpoint
    .decode()
    .unwrap();
    assert_eq!(offline_checkpoint.statement.space, space);
    assert_eq!(offline_checkpoint.statement.position, rtk_types::Seq(0));
    let up = daemon.up().await;
    assert_eq!(up.solo.space, space);
    let missing = rtk_types::MessageRef {
        space: up.solo.space,
        seq: rtk_types::Seq(42),
        header_digest: rtk_types::HeaderDigest::from_bytes([42; 32]),
    };
    outcome(
        daemon
            .call::<MessageRead>(&MessageRequest { message: missing })
            .await,
        Outcome::NotVisible,
    );
    outcome(
        daemon
            .call::<MessageEdit>(&MessageEditRequest {
                message: missing,
                text: "edit".into(),
                idempotency_key: RequestId::from_bytes([18; 16]),
                automatic: None,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<Ack>(&AckRequest {
                message: missing,
                acted_upon: false,
                preserve_for_report: None,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<ReactionSend>(&ReactionRequest {
                space: up.solo.space,
                reaction: rtk_proto::Reaction {
                    target: missing,
                    token: rtk_proto::ReactionToken::Agree,
                },
            })
            .await,
        Outcome::NotFound,
    );
    let search = SearchRequest {
        space: Some(up.solo.space),
        query: "nothing".into(),
        page: page(None, 10),
    };
    assert!(
        completed(daemon.call::<MessageSearch>(&search).await)
            .items
            .is_empty()
    );
    let all = SearchRequest {
        space: None,
        ..search.clone()
    };
    assert!(
        completed(daemon.call::<MessageSearch>(&all).await)
            .items
            .is_empty()
    );
    let mut invalid = search;
    invalid.page.cursor = Some("invalid".into());
    outcome(
        daemon.call::<MessageSearch>(&invalid).await,
        Outcome::Malformed,
    );
    let checkpoint = completed(
        daemon
            .call::<Checkpoint>(&CheckpointRequest {
                space: up.solo.space,
            })
            .await,
    )
    .checkpoint
    .decode()
    .unwrap();
    assert_eq!(checkpoint.statement.space, up.solo.space);
    // Publishing the space sequences the initial policy notice. What `up` journals about this
    // principal's device follows it, as every identity event does in each of its spaces (§12.9).
    let position = checkpoint.statement.position;
    assert!(position >= rtk_types::Seq(1));
    assert_eq!(checkpoint.statement.signer, up.device);
    assert_eq!(offline_checkpoint.statement.signer, up.device);
    daemon.stop();
    let sdk = rtkd_core::endpoint::EndpointRuntime::open(daemon.state.path())
        .await
        .unwrap();
    let before: Vec<_> = sdk
        .endpoint()
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.message.seq <= position)
        .collect();
    assert_eq!(
        u64::try_from(before.len()).unwrap() + 1,
        position.0,
        "the policy notice is the one position that is no message"
    );
    assert!(
        before.iter().all(|entry| {
            entry.kind == rtk_types::Kind::Control && entry.sender == up.principal
        }),
        "nothing refused or read above reached the space: {before:?}"
    );
    checkpoint.verify(&sdk.endpoint().device_key()).unwrap();
    offline_checkpoint
        .verify(&sdk.endpoint().device_key())
        .unwrap();
}

#[tokio::test]
async fn native_attachment_and_retention_controls_queue_and_incomplete_quotes_refuse() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let mut request = send(up.solo.space);
    request.attachments = vec![AttachmentInput {
        expires_after: None,
        expires_at: None,
        name: "input.txt".into(),
        media_type: "text/plain".into(),
        source: AttachmentSource::Inline {
            data: b"attachment".to_vec(),
        },
    }];
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    request.attachments.clear();
    request.idempotency_key = RequestId::from_bytes([18; 16]);
    request.quote = Some(QuoteInput {
        excerpt: rtk_proto::Excerpt::Text("quote".into()),
    });
    outcome(
        daemon.call::<MessageSend>(&request).await,
        Outcome::HeaderMismatch,
    );
    request.quote = None;
    request.retention = Some(Default::default());
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    request.idempotency_key = RequestId::from_bytes([19; 16]);
    request.retention = None;
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
}
