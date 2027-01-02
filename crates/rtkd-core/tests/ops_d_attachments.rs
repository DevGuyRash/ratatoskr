#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod support;
use rtk_api::{dto::*, ops};
use support::{Api, completed};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_blob_transport_seals_uploads_and_the_router_reads_authenticated_ranges() {
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    let client = runtime.sequencer().await.unwrap();
    let bytes: Vec<u8> = (0..3 * rtk_crypto::CHUNK_SIZE)
        .map(|index| (index % 251) as u8)
        .collect();
    let prepared = runtime
        .endpoint()
        .prepare_attachment(
            space,
            std::io::Cursor::new(bytes.clone()),
            "native.bin".into(),
            "application/octet-stream".into(),
            bytes.len() as u64,
            client.as_ref(),
        )
        .await
        .unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "native attachment".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(
        prepared
            .expire_after(rtk_types::DurationMs::from_hours(1))
            .unwrap(),
    );
    let id = runtime.endpoint().send(compose).await.unwrap();
    if let Err(error) = client
        .wait_accepted(id, std::time::Duration::from_secs(20))
        .await
    {
        panic!(
            "send {error}; status {:?}; startup {:?}; outbox {:?}",
            *client.status().borrow(),
            runtime.endpoint().startup_state(),
            runtime.endpoint().outbox_status(id).await.unwrap()
        );
    }
    let message = runtime.endpoint().sent_ref(id).await.unwrap();
    let api = Api::start(state.path(), runtime.clone()).await;
    for (offset, length) in [(0, 100), (65520, 100), (131072, 65536)] {
        let range = completed(
            api.call::<ops::AttachmentRead>(&AttachmentReadRequest {
                message,
                index: 0,
                offset,
                length,
            })
            .await,
        );
        assert_eq!(
            range.data,
            bytes[offset as usize..offset as usize + length as usize]
        );
        assert_eq!(range.complete, offset + length as u64 == bytes.len() as u64);
    }
    let response = api
        .call::<ops::AttachmentRead>(&AttachmentReadRequest {
            message,
            index: 0,
            offset: bytes.len() as u64,
            length: 1,
        })
        .await;
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::NotFound,
            ..
        }
    ));
    let mut copy = send(
        space,
        93,
        "copy",
        vec![AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: "copy.bin".into(),
            media_type: "application/octet-stream".into(),
            source: AttachmentSource::Stored { message, index: 0 },
        }],
    );
    let preview = |send: &MessageSendRequest| PreflightRequest {
        action: PreflightAction::Send(send.clone()),
        cached_only: true,
    };
    copy.attachments[0].name.push('\n');
    assert!(matches!(
        api.call::<ops::Preflight>(&preview(&copy)).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::Malformed,
            ..
        }
    ));
    copy.attachments[0].name.pop();
    copy.attachments.resize(65, copy.attachments[0].clone());
    assert!(matches!(
        api.call::<ops::Preflight>(&preview(&copy)).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::Malformed,
            ..
        }
    ));
    copy.attachments.truncate(1);
    // A copy can inherit this file's end, but cannot restart its lifetime.
    completed(api.call::<ops::Preflight>(&preview(&copy)).await);
    copy.attachments[0].expires_after = Some(rtk_types::DurationMs::from_hours(2));
    assert!(matches!(
        api.call::<ops::Preflight>(&preview(&copy)).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    assert!(matches!(
        api.call::<ops::MessageSend>(&copy).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    copy.attachments[0].expires_after = None;
    runtime.endpoint().burn_local(message).await.unwrap();
    assert!(matches!(
        api.call::<ops::Preflight>(&preview(&copy)).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::TargetBurned,
            ..
        }
    ));
    assert!(matches!(
        api.call::<ops::AttachmentRead>(&AttachmentReadRequest {
            message,
            index: 0,
            offset: 0,
            length: 1
        })
        .await
        .reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::TargetBurned,
            ..
        }
    ));
    api.close().await;
    drop(client);
    drop(runtime);
    server.shutdown().await;
}

/// A send that arrived while the daemon waited for its broker, or one that is still on its way.
fn queued<T: std::fmt::Debug>(response: Response<T>) {
    assert!(
        matches!(
            response.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: rtk_types::Outcome::DurablyQueued,
                    ..
                }
        ),
        "{:?}",
        response.reply
    );
}

fn send(
    space: rtk_types::SpaceId,
    key: u8,
    text: &str,
    attachments: Vec<AttachmentInput>,
) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread: None,
        text: text.into(),
        idempotency_key: rtk_types::RequestId::from_bytes([key; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: vec![],
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: vec![],
        attachments,
        wake: rtk_types::WakeLevel::None,
        wake_targets: vec![],
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

/// The message `text` once the sequencer has delivered it to this endpoint.
async fn delivered(api: &Api, space: rtk_types::SpaceId, text: &str) -> MessageView {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let found = completed(
                api.call::<ops::MessageSearch>(&SearchRequest {
                    space: Some(space),
                    query: text.into(),
                    page: PageRequest {
                        space: Some(space),
                        cursor: None,
                        limit: 10,
                    },
                })
                .await,
            );
            if let Some(message) = found
                .items
                .into_iter()
                .find(|m| m.text.as_deref() == Some(text))
            {
                return message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the sequencer delivers the send")
}

async fn read_all(api: &Api, message: rtk_types::MessageRef, size: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while (bytes.len() as u64) < size {
        let chunk = completed(
            api.call::<ops::AttachmentRead>(&AttachmentReadRequest {
                message,
                index: 0,
                offset: bytes.len() as u64,
                length: (size - bytes.len() as u64).min(1 << 20) as u32,
            })
            .await,
        );
        bytes.extend_from_slice(&chunk.data);
    }
    bytes
}

/// PRD §7.9 and P15: a staged upload and a stored attachment of the same space are each sent
/// under a fresh key; the stored copy names its source in its lineage, which carries the source's
/// classes, and another space's attachment is copied only by a managed cross-post.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn staged_uploads_and_same_space_stored_copies_are_sent_under_fresh_keys() {
    let (state, runtime, server, space, _) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let bytes: Vec<u8> = (0..(2 * rtk_crypto::CHUNK_SIZE + 4321))
        .map(|index| (index % 239) as u8)
        .collect();
    let upload = TransferId([5; 16]);
    for (offset, piece) in bytes.chunks(70_000).enumerate() {
        let offset = (offset * 70_000) as u64;
        completed(
            api.call::<ops::BlobWrite>(&BlobWriteRequest {
                upload,
                offset,
                data: piece.to_vec(),
                complete: offset + piece.len() as u64 == bytes.len() as u64,
            })
            .await,
        );
    }
    let staged = send(
        space,
        1,
        "staged upload",
        vec![AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: "staged.bin".into(),
            media_type: "application/octet-stream".into(),
            source: AttachmentSource::Staged { upload },
        }],
    );
    let first = api.call::<ops::MessageSend>(&staged).await;
    let original = delivered(&api, space, "staged upload").await;
    completed(api.call::<ops::BlobRemove>(&BlobRequest { upload }).await);
    let MessageSendResult::Accepted(replay) =
        completed(api.call::<ops::MessageSend>(&staged).await)
    else {
        panic!("replay was not accepted")
    };
    assert_eq!(replay.message, original.message);
    assert_eq!(replay.idempotency_key, Some(staged.idempotency_key));
    assert_eq!(replay.requested, rtk_types::WakeLevel::None);
    assert_eq!(replay.granted, rtk_types::WakeLevel::None);
    if let Reply::Completed {
        result: MessageSendResult::Accepted(result),
    } = &first.reply
    {
        assert_eq!(&replay, result);
    }
    queued(first);
    let preview = |send: &MessageSendRequest| PreflightRequest {
        action: PreflightAction::Send(send.clone()),
        cached_only: true,
    };
    assert!(
        matches!(api.call::<ops::Preflight>(&preview(&staged)).await.reply,
        Reply::Reported { outcome: rtk_types::Outcome::Unknown, reason: Some(reason), result: Some(report), .. }
            if reason.contains("reuses an existing submission") && report.snapshot.0 != [0;32] && report.recipients.is_empty())
    );
    let mut changed = staged.clone();
    changed.attachments[0].name.push('x');
    assert!(matches!(
        api.call::<ops::Preflight>(&preview(&changed)).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::CasConflict,
            ..
        }
    ));
    assert!(matches!(
        api.call::<ops::MessageSend>(&changed).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::CasConflict,
            ..
        }
    ));
    assert_eq!(original.attachments[0].name, "staged.bin");
    assert_eq!(original.attachments[0].size, bytes.len() as u64);
    assert_eq!(
        read_all(&api, original.message, bytes.len() as u64).await,
        bytes
    );

    queued(
        api.call::<ops::MessageSend>(&send(
            space,
            2,
            "stored copy",
            vec![AttachmentInput {
                expires_after: None,
                expires_at: None,
                name: "copy.bin".into(),
                media_type: "application/octet-stream".into(),
                source: AttachmentSource::Stored {
                    message: original.message,
                    index: 0,
                },
            }],
        ))
        .await,
    );
    let copy = delivered(&api, space, "stored copy").await;
    assert_eq!(copy.attachments[0].name, "copy.bin");
    assert_eq!(
        read_all(&api, copy.message, bytes.len() as u64).await,
        bytes
    );
    let source = runtime.endpoint().body(original.message).await.unwrap();
    let copied = runtime.endpoint().body(copy.message).await.unwrap();
    assert_ne!(
        source.attachments[0].ciphertext_hash, copied.attachments[0].ciphertext_hash,
        "a copy is resealed under its own key"
    );
    let lineage = completed(
        api.call::<ops::MessageLineage>(&MessageRequest {
            message: copy.message,
        })
        .await,
    )
    .decode()
    .unwrap();
    assert!(lineage.derived_from.contains(&original.message));

    // A burned source copies nothing, and says so.
    runtime.endpoint().burn_local(copy.message).await.unwrap();
    match api
        .call::<ops::MessageSend>(&send(
            space,
            4,
            "copy of a burned file",
            vec![AttachmentInput {
                expires_after: None,
                expires_at: None,
                name: "burned.bin".into(),
                media_type: "application/octet-stream".into(),
                source: AttachmentSource::Stored {
                    message: copy.message,
                    index: 0,
                },
            }],
        ))
        .await
        .reply
    {
        Reply::Reported {
            outcome: rtk_types::Outcome::TargetBurned,
            ..
        } => {}
        reply => panic!("a burned attachment is not copied: {reply:?}"),
    }

    let elsewhere = rtk_types::MessageRef {
        space: rtk_types::SpaceId::from_bytes([9; 16]),
        ..original.message
    };
    match api
        .call::<ops::MessageSend>(&send(
            space,
            3,
            "copy from another space",
            vec![AttachmentInput {
                expires_after: None,
                expires_at: None,
                name: "other.bin".into(),
                media_type: "application/octet-stream".into(),
                source: AttachmentSource::Stored {
                    message: elsewhere,
                    index: 0,
                },
            }],
        ))
        .await
        .reply
    {
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        } => {}
        reply => panic!("another space's attachment is not copied by a send: {reply:?}"),
    }
    api.close().await;
    drop(runtime);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_send_expires_one_attachment_at_the_broker_and_in_the_local_cache() {
    use rtk_sdk::BlobTransport;
    use rtk_types::{DurationMs, HasOutcome, Outcome};

    let (state, runtime, server, space, _) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let client = runtime.sequencer().await.unwrap();
    for (key, text, relative) in [(46, "keep this message", false), (47, "and this one", true)] {
        let life = DurationMs::from_secs(10);
        let deadline = runtime.endpoint().now().saturating_add(life);
        queued(
            api.call::<ops::MessageSend>(&send(
                space,
                key,
                text,
                vec![AttachmentInput {
                    expires_after: relative.then_some(life),
                    expires_at: (!relative).then_some(deadline),
                    name: "brief.txt".into(),
                    media_type: "text/plain".into(),
                    source: AttachmentSource::Inline {
                        data: b"brief".to_vec(),
                    },
                }],
            ))
            .await,
        );
        let before = delivered(&api, space, text).await;
        let ends = before.attachments[0].expires_at.unwrap();
        // A duration counts from the moment the server accepted the message.
        assert!(if relative {
            ends >= deadline
        } else {
            ends == deadline
        });
        let deadline = ends;
        assert!(!before.attachments[0].erased);
        let message = before.message;
        let hash = runtime.endpoint().body(message).await.unwrap().attachments[0].ciphertext_hash;
        client.get_for(message, hash, 0).await.unwrap();
        assert_eq!(read_all(&api, message, 5).await, b"brief");
        let remaining = deadline
            .as_millis()
            .saturating_sub(runtime.endpoint().now().as_millis());
        tokio::time::sleep(std::time::Duration::from_millis(remaining + 1)).await;
        assert_eq!(
            client
                .get_for(message, hash, 0)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        let after = delivered(&api, space, text).await;
        assert_eq!(after.message, message);
        assert_eq!(after.attachments[0].name, "brief.txt");
        assert!(after.attachments[0].erased);
        assert!(matches!(
            api.call::<ops::AttachmentRead>(&AttachmentReadRequest {
                message,
                index: 0,
                offset: 0,
                length: 5
            })
            .await
            .reply,
            Reply::Reported {
                outcome: Outcome::TargetBurned,
                ..
            }
        ));
    }
    api.close().await;
    drop(client);
    drop(runtime);
    server.shutdown().await;
}

/// PRD §8.1, §9.2: the server never claims to have deleted bytes that it may still keep. Whoever burns
/// a message with a file reads that in the answer, and later in the explanation of its receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_says_that_the_bytes_of_files_may_remain() {
    let (state, runtime, server, space, _) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let says = |lines: &[String]| {
        lines
            .iter()
            .any(|line| line.contains("deletion claim leaves out their bytes"))
    };
    for (key, text, with_file) in [(61, "a map to burn", true), (62, "only words", false)] {
        let file = AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: "map.txt".into(),
            media_type: "text/plain".into(),
            source: AttachmentSource::Inline {
                data: b"map".to_vec(),
            },
        };
        let files = if with_file { vec![file] } else { Vec::new() };
        queued(
            api.call::<ops::MessageSend>(&send(space, key, text, files))
                .await,
        );
        let message = delivered(&api, space, text).await.message;
        for question in [
            SecurityQuestion::Burn { message },
            SecurityQuestion::Disclosures { message },
        ] {
            let answer = completed(api.call::<ops::SecurityAnswer>(&question).await);
            let answer = serde_json::to_string(&answer).unwrap();
            assert_eq!(says(&[answer]), with_file, "{text}: {question:?}");
        }
        let burn = BurnRequest {
            message,
            preserve_for_report: Some(false),
        };
        let burned = completed(api.call::<ops::Burn>(&burn).await);
        let limits = burned.disclosures.unwrap().limits;
        assert_eq!(says(&limits), with_file);
        // §8.1: the three things a burn does, each with its fixed label.
        for (provision, label) in [
            ("Compliant deletion", "advisory against hostile parties."),
            ("Signed deletion claims", "Label: advisory."),
            ("Cryptographic erasure", "Label: enforced-conditional."),
        ] {
            assert!(
                limits
                    .iter()
                    .any(|line| line.starts_with(provision) && line.ends_with(label)),
                "{limits:?}"
            );
        }
        for target in [
            ExplainTarget::Message(message),
            ExplainTarget::Wake(message),
        ] {
            let request = ExplainRequest {
                target,
                diagram: false,
            };
            let explained = async || {
                let answer = completed(api.call::<ops::Explain>(&request).await);
                answer.detail.unwrap().get("files_after_deletion").cloned()
            };
            if !with_file {
                assert_eq!(explained().await, None);
                continue;
            }
            // The server's signed claim follows the answer to the burn.
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                while explained().await.is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the claim leaves out the file");
        }
    }
    api.close().await;
    drop(runtime);
    server.shutdown().await;
}
