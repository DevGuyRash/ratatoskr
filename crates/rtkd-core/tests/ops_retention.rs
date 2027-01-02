//! Retention controls exercised through the shipped daemon API (PRD §8.2–§8.7).
#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops};
use rtk_types::{DurationMs, Outcome, RequestId, RetentionClass, WakeLevel};
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_attachment_retention_and_burn_survive_restart() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let space = up.solo.space;
    let request = MessageSendRequest {
        space,
        thread: None,
        text: "retention attachment proof".into(),
        idempotency_key: RequestId::from_bytes([119; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: vec![],
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: vec![],
        attachments: vec![AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: "proof.txt".into(),
            media_type: "text/plain".into(),
            source: AttachmentSource::Inline {
                data: b"kept until burn".to_vec(),
            },
        }],
        wake: WakeLevel::None,
        wake_targets: vec![],
        retention: Some(
            RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(1))).unwrap(),
        ),
        burn: None,
        derivative_policy: None,
    };
    assert!(matches!(
        daemon.call::<ops::MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let search = SearchRequest {
        space: Some(space),
        query: request.text.clone(),
        page: support::page(Some(space), 10),
    };
    let target = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let results = completed(daemon.call::<ops::MessageSearch>(&search).await);
            if let Some(item) = results.items.first() {
                break item.message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let attachment = AttachmentReadRequest {
        message: target,
        index: 0,
        offset: 0,
        length: 15,
    };
    assert_eq!(
        completed(daemon.call::<ops::AttachmentRead>(&attachment).await).data,
        b"kept until burn"
    );
    // AT-PRE-09. A file that would end under the floor is a conflict before sending and at sending.
    for relative in [false, true] {
        let life = DurationMs::from_mins(10);
        let mut early = request.clone();
        early.text = "ends under the floor".into();
        early.idempotency_key = RequestId::from_bytes([120 + u8::from(relative); 16]);
        early.retention = Some(RetentionClass::new(DurationMs::from_hours(1), None).unwrap());
        early.attachments[0].expires_after = relative.then_some(life);
        early.attachments[0].expires_at =
            (!relative).then(|| rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(life));
        let checked = PreflightRequest {
            action: PreflightAction::Send(early.clone()),
            cached_only: false,
        };
        assert_eq!(
            completed(daemon.call::<ops::Preflight>(&checked).await).burn_conflicts,
            [Outcome::BurnConflictsRetentionFloor]
        );
        outcome(
            daemon.call::<ops::MessageSend>(&early).await,
            Outcome::BurnConflictsRetentionFloor,
        );
    }
    daemon.restart().await;
    daemon.up().await;
    assert_eq!(
        completed(daemon.call::<ops::AttachmentRead>(&attachment).await).data,
        b"kept until burn"
    );
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    )
    .items[0]
        .thread;
    let request_id = RequestId::from_bytes([123; 16]);
    completed(
        daemon
            .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: false,
                space,
                thread,
                request: request_id,
                operation: "send".into(),
                args: serde_json::json!({"text":"accepted work"}),
                capability_ref: None,
                parent_request: None,
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_mins(10)),
                wake: WakeLevel::None,
                targets: vec![],
                idempotency_key: request_id,
            })
            .await,
    );
    let claim = completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request: request_id,
                generation: None,
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    completed(
        daemon
            .call::<ops::Result>(&ResultRequest {
                reply_to: None,
                space,
                generation: claim.generation,
                result: ResultInput {
                    request: request_id,
                    status: rtk_proto::ResultStatus::Completed,
                    output: serde_json::json!({"text":"accepted result"}),
                },
            })
            .await,
    );
    let accepted = completed(
        daemon
            .call::<ops::Accept>(&AcceptRequest {
                space,
                request: request_id,
                evidence: vec![EvidenceRef::Message(target)],
            })
            .await,
    );
    assert!(accepted.accepted);
    completed(
        daemon
            .call::<ops::Burn>(&BurnRequest {
                message: target,
                preserve_for_report: None,
            })
            .await,
    );
    outcome(
        daemon.call::<ops::AttachmentRead>(&attachment).await,
        Outcome::TargetBurned,
    );
    daemon.restart().await;
    daemon.up().await;
    outcome(
        daemon.call::<ops::AttachmentRead>(&attachment).await,
        Outcome::TargetBurned,
    );
    assert!(
        completed(
            daemon
                .call::<ops::RequestGet>(&RequestRef {
                    space,
                    request: request_id
                })
                .await
        )
        .status
        .accepted
    );
    daemon.stop();
    let output = tokio::process::Command::new(&daemon.binary)
        .arg("acceptance-evidence")
        .arg("--state-dir")
        .arg(daemon.state.path())
        .arg("--space")
        .arg(space.to_string())
        .arg("--request")
        .arg(request_id.to_string())
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let evidence: rtk_sdk::AcceptanceView = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!evidence.evidence[0].available);
    assert!(
        evidence.evidence[0]
            .attestation
            .as_ref()
            .unwrap()
            .ends_with("; content no longer available.")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_burn_without_epoch_update_registers_state_before_restart() {
    let mut daemon = Daemon::start().await;
    let space = daemon.up().await.solo.space;
    let generation =
        completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await).policy_generation;
    completed(
        daemon
            .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                existing_messages: None,
                space,
                if_generation: generation,
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(1)))
                    .unwrap(),
                allowed_triggers: vec![],
                default_burn: None,
                compact_tombstones: false,
                force_mls_update: false,
                reporting: true,
                auditor: None,
            })
            .await,
    );
    let message = sent(
        &daemon,
        &text_request(space, 130, "register the deletion generation"),
    )
    .await;
    completed(
        daemon
            .call::<ops::Burn>(&BurnRequest {
                message,
                preserve_for_report: None,
            })
            .await,
    );
    daemon.restart().await;
    daemon.up().await;
    outcome(
        daemon
            .call::<ops::MessageRead>(&MessageRequest { message })
            .await,
        Outcome::TargetBurned,
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_acceptance_contract_refuses_evidence_that_expires_before_dispute_close() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let space = up.solo.space;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    );
    let generation =
        completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await).policy_generation;
    completed(
        daemon
            .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                existing_messages: None,
                space,
                if_generation: generation,
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_mins(1)))
                    .unwrap(),
                allowed_triggers: vec![],
                default_burn: None,
                compact_tombstones: false,
                force_mls_update: false,
                reporting: true,
                auditor: None,
            })
            .await,
    );
    let request = RequestSubmitRequest {
        budget_claim: None,
        role: None,
        independently_reproducible_evidence: true,
        space,
        thread: threads.items[0].thread,
        request: RequestId::from_bytes([121; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text":"evidence contract"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(1)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([122; 16]),
    };
    let preview = completed(
        daemon
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Request(request.clone()),
                cached_only: true,
            })
            .await,
    );
    assert!(
        preview
            .burn_conflicts
            .contains(&Outcome::BurnConflictsAcceptanceContract)
    );
    outcome(
        daemon.call::<ops::RequestSubmit>(&request).await,
        Outcome::BurnConflictsAcceptanceContract,
    );
    daemon.stop();
}

fn text_request(space: rtk_types::SpaceId, key: u8, text: &str) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread: None,
        text: text.into(),
        idempotency_key: RequestId::from_bytes([key; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: vec![],
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: vec![],
        attachments: vec![],
        wake: WakeLevel::None,
        wake_targets: vec![],
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

async fn sent(daemon: &Daemon, input: &MessageSendRequest) -> rtk_types::MessageRef {
    assert!(matches!(
        daemon.call::<ops::MessageSend>(input).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let search = SearchRequest {
        space: Some(input.space),
        query: input.text.clone(),
        page: support::page(Some(input.space), 10),
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if let Some(item) = completed(daemon.call::<ops::MessageSearch>(&search).await)
                .items
                .first()
            {
                return item.message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap()
}

fn preview(input: &MessageSendRequest) -> PreflightRequest {
    PreflightRequest {
        action: PreflightAction::Send(input.clone()),
        cached_only: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_and_send_respect_the_quote_authors_refusal() {
    let mut daemon = Daemon::start().await;
    let space = daemon.up().await.solo.space;
    let mut source = text_request(space, 127, "private words");
    source.derivative_policy = Some(rtk_proto::DerivativePolicy {
        quote: rtk_proto::DerivativeValue::Deny,
        ..Default::default()
    });
    let mut reply = text_request(space, 128, "reply");
    reply.reply_to = Some(sent(&daemon, &source).await);
    reply.quote = Some(QuoteInput {
        excerpt: rtk_proto::Excerpt::Text("private words".into()),
    });
    outcome(
        daemon.call::<ops::Preflight>(&preview(&reply)).await,
        Outcome::QuoteDeniedByAuthor,
    );
    outcome(
        daemon.call::<ops::MessageSend>(&reply).await,
        Outcome::QuoteDeniedByAuthor,
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_quotes_check_source_membership_and_keep_the_sources_absolute_expiry() {
    let mut daemon = Daemon::start().await;
    let space = daemon.up().await.solo.space;
    let source = text_request(space, 125, "quote source has actual words");
    let source_ref = sent(&daemon, &source).await;
    let source_at = completed(
        daemon
            .call::<ops::MessageRead>(&MessageRequest {
                message: source_ref,
            })
            .await,
    )
    .at;
    let generation =
        completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await).policy_generation;
    completed(
        daemon
            .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                existing_messages: None,
                space,
                if_generation: generation,
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(15)))
                    .unwrap(),
                allowed_triggers: vec![BurnTriggerKind::AtTime],
                default_burn: None,
                compact_tombstones: false,
                force_mls_update: false,
                reporting: true,
                auditor: None,
            })
            .await,
    );
    let mut reply = text_request(space, 126, "a reply whose lifetime cannot restart");
    reply.reply_to = Some(source_ref);
    reply.quote = Some(QuoteInput {
        excerpt: rtk_proto::Excerpt::Text("fabricated words".into()),
    });
    outcome(
        daemon.call::<ops::Preflight>(&preview(&reply)).await,
        Outcome::QuoteNotInTarget,
    );
    outcome(
        daemon.call::<ops::MessageSend>(&reply).await,
        Outcome::QuoteNotInTarget,
    );
    reply.quote = Some(QuoteInput {
        excerpt: rtk_proto::Excerpt::Text("actual words".into()),
    });
    let prediction = completed(daemon.call::<ops::Preflight>(&preview(&reply)).await);
    assert!(prediction.burn_conflicts.is_empty());
    let reply_ref = sent(&daemon, &reply).await;
    assert!(
        completed(
            daemon
                .call::<ops::MessageRead>(&MessageRequest { message: reply_ref })
                .await
        )
        .text
        .is_some()
    );
    daemon.restart().await;
    daemon.up().await;
    let expires = source_at.saturating_add(DurationMs::from_secs(15));
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if rtk_env::Clock::now(&rtk_env::SystemClock) >= expires {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    outcome(
        daemon
            .call::<ops::MessageRead>(&MessageRequest { message: reply_ref })
            .await,
        Outcome::TargetBurned,
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_reproducible_contract_survives_restart_and_checks_each_citation() {
    let mut daemon = Daemon::start().await;
    let space = daemon.up().await.solo.space;
    let mut short = text_request(space, 127, "short lived proposed acceptance evidence");
    short.retention = RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(1)));
    let short_ref = sent(&daemon, &short).await;
    let retained = sent(
        &daemon,
        &text_request(space, 128, "retained acceptance evidence"),
    )
    .await;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    )
    .items[0]
        .thread;
    let request = RequestId::from_bytes([129; 16]);
    completed(
        daemon
            .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: true,
                space,
                thread,
                request,
                operation: "send".into(),
                args: serde_json::json!({"text":"reproducible work"}),
                capability_ref: None,
                parent_request: None,
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_mins(10)),
                wake: WakeLevel::None,
                targets: vec![],
                idempotency_key: request,
            })
            .await,
    );
    let claim = completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request,
                generation: None,
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    completed(
        daemon
            .call::<ops::Result>(&ResultRequest {
                reply_to: None,
                space,
                generation: claim.generation,
                result: ResultInput {
                    request,
                    status: rtk_proto::ResultStatus::Completed,
                    output: serde_json::json!({"text":"finished"}),
                },
            })
            .await,
    );
    daemon.restart().await;
    daemon.up().await;
    outcome(
        daemon
            .call::<ops::Accept>(&AcceptRequest {
                space,
                request,
                evidence: vec![EvidenceRef::Message(short_ref)],
            })
            .await,
        Outcome::BurnConflictsAcceptanceContract,
    );
    assert!(
        !completed(
            daemon
                .call::<ops::RequestGet>(&RequestRef { space, request })
                .await
        )
        .status
        .accepted
    );
    assert!(
        completed(
            daemon
                .call::<ops::Accept>(&AcceptRequest {
                    space,
                    request,
                    evidence: vec![EvidenceRef::Message(retained)]
                })
                .await
        )
        .accepted
    );
    daemon.stop();
}
