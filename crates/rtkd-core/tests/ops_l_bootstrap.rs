#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{Outcome, RequestId};
use std::time::Duration;
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_starts_a_separate_broker_and_persists_a_real_recovery_proposal() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    assert!(up.embedded_broker);
    assert_eq!(up.solo.label, rtk_types::ConfidentialityLabel::Sealed);
    let proposal: rtk_proto::Proposal = completed(
        daemon
            .call::<ops::ProposalGet>(&ProposalRequest {
                proposal: up.recovery_proposal.unwrap(),
            })
            .await,
    )
    .proposal
    .decode()
    .unwrap();
    assert_eq!(Some(proposal.id), up.recovery_proposal);
    assert_eq!(up.recovery_note, None);
    assert_eq!(proposal.principal, up.principal);
    assert_eq!(
        proposal.class,
        rtk_proto::CeremonyClass::FirstDeviceEnrollment
    );
    assert!(matches!(
        rtk_codec::from_slice::<rtk_sdk::TypedDecision>(&proposal.decision).unwrap(),
        rtk_sdk::TypedDecision::RecoverySetup(_)
    ));
    let again = daemon.up().await;
    assert_eq!(again.recovery_proposal, up.recovery_proposal);
    assert_eq!(again.solo.space, up.solo.space);
    assert!(daemon.state.path().join("broker/authority.db").is_file());
    assert!(daemon.state.path().join("broker/evidence.db").is_file());
    assert!(daemon.state.path().join("broker/primary.db").is_file());

    assert!(matches!(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space: up.solo.space,
                thread: None,
                text: "bootstrap delivery proof".into(),
                idempotency_key: RequestId::from_bytes([94; 16]),
                reply_to: None,
                automatic: None,
                quote: None,
                mentions: vec![],
                role_mentions: Vec::new(),
                audience: Vec::new(),
                refs: vec![],
                attachments: vec![],
                wake: rtk_types::WakeLevel::None,
                wake_targets: vec![],
                retention: None,
                burn: None,
                derivative_policy: None,
            })
            .await
            .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let search = SearchRequest {
        space: Some(up.solo.space),
        query: "bootstrap delivery proof".into(),
        page: support::page(Some(up.solo.space), 10),
    };
    let delivered = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let result = completed(daemon.call::<ops::MessageSearch>(&search).await);
            if let Some(message) = result.items.into_iter().next() {
                break message;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the embedded sequencer delivers the local API send");

    let located = completed(
        daemon
            .call::<ops::Locate>(&LocateRequest {
                target: rtk_proto::LocatorTarget {
                    space: delivered.message.space,
                    kind: rtk_proto::LocatorKind::Message,
                    seq: delivered.message.seq,
                    header_digest: delivered.message.header_digest,
                },
                web: true,
            })
            .await,
    );
    assert!(
        located
            .url
            .as_deref()
            .is_some_and(|url| url.starts_with("https://127.0.0.1:"))
    );
    let resolved = completed(
        daemon
            .call::<ops::LocatorResolve>(&LocatorResolveRequest {
                locator: located.locator.clone(),
            })
            .await,
    );
    let LocatorView::Message {
        message: resolved,
        edited: None,
    } = resolved
    else {
        panic!("a message locator opens the message: {resolved:?}");
    };
    assert_eq!(resolved.message, delivered.message);
    assert_eq!(resolved.text.as_deref(), Some("bootstrap delivery proof"));
    // PRD §6.12: once the target is edited, its locator opens the latest version, marked edited.
    outcome(
        daemon
            .call::<ops::MessageEdit>(&MessageEditRequest {
                message: delivered.message,
                text: "bootstrap delivery proof, edited".into(),
                idempotency_key: RequestId::from_bytes([96; 16]),
                automatic: None,
            })
            .await,
        Outcome::DurablyQueued,
    );
    let (latest, edited) = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let LocatorView::Message {
                message,
                edited: Some(edited),
            } = completed(
                daemon
                    .call::<ops::LocatorResolve>(&LocatorResolveRequest {
                        locator: located.locator.clone(),
                    })
                    .await,
            ) {
                break (message, edited);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the edit is sequenced");
    assert_eq!(edited, delivered.message);
    assert_ne!(latest.message, delivered.message);
    assert_eq!(
        latest.text.as_deref(),
        Some("bootstrap delivery proof, edited")
    );
    // A thread locator opens the thread it names.
    let thread = completed(
        daemon
            .call::<ops::Locate>(&LocateRequest {
                target: rtk_proto::LocatorTarget {
                    space: up.solo.space,
                    kind: rtk_proto::LocatorKind::Thread,
                    seq: rtk_types::Seq(0),
                    header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
                },
                web: false,
            })
            .await,
    );
    let LocatorView::Thread { thread } = completed(
        daemon
            .call::<ops::LocatorResolve>(&LocatorResolveRequest {
                locator: thread.locator,
            })
            .await,
    ) else {
        panic!("a thread locator opens the thread");
    };
    assert_eq!(thread.space, up.solo.space);
    assert_eq!(thread.thread, resolved.thread);
    assert_eq!(thread.title, "main");

    daemon.restart().await;
    let reopened = daemon.up().await;
    assert!(reopened.embedded_broker);
    assert_eq!(reopened.principal, up.principal);
    assert_eq!(reopened.recovery_proposal, up.recovery_proposal);
    assert_eq!(reopened.solo.space, up.solo.space);
    let mut after_restart = MessageSendRequest {
        space: reopened.solo.space,
        thread: None,
        text: "fresh broker comparison releases the reopened ratchet".into(),
        idempotency_key: RequestId::from_bytes([95; 16]),
        reply_to: Some(delivered.message),
        automatic: None,
        quote: None,
        mentions: vec![],
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: vec![],
        attachments: vec![],
        wake: rtk_types::WakeLevel::None,
        wake_targets: vec![],
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    assert!(matches!(
        daemon.call::<ops::MessageSend>(&after_restart).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let second = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let result = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(reopened.solo.space),
                        query: after_restart.text.clone(),
                        page: support::page(Some(reopened.solo.space), 10),
                    })
                    .await,
            );
            if let Some(message) = result.items.into_iter().next() {
                break message;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("a restarted endpoint sends through the embedded broker");
    assert_eq!(second.reply_to, Some(delivered.message));
    after_restart.text = "a conflicting idempotency key cannot replace the message".into();
    outcome(
        daemon.call::<ops::MessageSend>(&after_restart).await,
        Outcome::CasConflict,
    );
    let persisted = completed(
        daemon
            .call::<ops::ProposalGet>(&ProposalRequest {
                proposal: up.recovery_proposal.unwrap(),
            })
            .await,
    )
    .proposal
    .decode()
    .unwrap();
    assert_eq!(proposal, persisted);
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_never_silently_ignores_a_requested_remote_broker() {
    let mut daemon = Daemon::start().await;
    outcome(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some("wss://broker.example/v1/ws".into()),
                display_name: None,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    daemon.stop();
}

#[tokio::test]
async fn solo_bootstrap_does_not_reuse_an_unrelated_direct_space() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(directory.path())
        .await
        .unwrap();
    let group = runtime
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct {
                peer: rtk_types::PrincipalId::from_bytes([96; 16]),
            },
        )
        .await
        .unwrap();
    let (solo, info) = runtime.ensure_solo().await.unwrap();
    assert_ne!(group, solo);
    assert_eq!(info.kind, rtk_sdk::SpaceKind::Solo);
    assert_eq!(runtime.ensure_solo().await.unwrap().0, solo);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_reads_are_typed_and_missing_requests_do_not_fabricate_success() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let request = RequestId::from_bytes([137; 16]);
    let response = daemon
        .call::<ops::RequestGet>(&RequestRef {
            space: up.solo.space,
            request,
        })
        .await;
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_result_honors_the_supplied_fence_and_does_not_claim_acceptance() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let space = up.solo.space;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    );
    let thread = threads.items[0].thread;
    let deadline = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_hours(1));
    let request = RequestId::from_bytes([138; 16]);
    let submitted = completed(
        daemon
            .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: false,
                space,
                thread,
                request,
                operation: "send".into(),
                args: serde_json::json!({"text":"request regression"}),
                capability_ref: None,
                parent_request: None,
                deadline,
                wake: rtk_types::WakeLevel::None,
                targets: vec![],
                idempotency_key: request,
            })
            .await,
    );
    assert_eq!(submitted.request, request);
    assert_eq!(submitted.state, RequestStateView::Submitted);
    assert!(!submitted.accepted);
    let claim = ClaimRequest {
        space,
        request,
        generation: None,
        lease: rtk_sdk::CLAIM_LEASE,
    };
    let held = completed(daemon.call::<ops::Claim>(&claim).await);
    assert_eq!(held.generation, rtk_types::Generation(1));
    let renewed = completed(daemon.call::<ops::ClaimRenew>(&claim).await);
    assert_eq!(renewed.generation, held.generation);
    assert!(renewed.expires >= held.expires);
    let mut result = ResultRequest {
        reply_to: None,
        space,
        generation: rtk_types::Generation(2),
        result: ResultInput {
            request,
            status: rtk_proto::ResultStatus::Completed,
            output: serde_json::json!({"done":true}),
        },
    };
    outcome(daemon.call::<ops::Result>(&result).await, Outcome::Fenced);
    result.generation = held.generation;
    let closed = completed(daemon.call::<ops::Result>(&result).await);
    assert_eq!(closed.state, RequestStateView::OperationallyClosed);
    assert!(closed.result.is_some());
    assert!(
        !closed.accepted,
        "a result is not requester acceptance (PRD §6.5)"
    );
    daemon.restart().await;
    daemon.up().await;
    let reopened = completed(
        daemon
            .call::<ops::RequestGet>(&RequestRef { space, request })
            .await,
    );
    assert_eq!(reopened.status, closed);
}
