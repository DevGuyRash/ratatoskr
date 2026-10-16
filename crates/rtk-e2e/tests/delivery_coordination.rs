//! PRD §6.5–6.6 and §10.1 through the real daemon's authenticated local API.
#![cfg(unix)]
mod support;
use rtk_api::{dto::*, ops};
use rtk_delivery::{CoordinationCommand, CoordinationView, FloorAction, RevealPhase};
use rtk_types::{DurationMs, Generation, Outcome, RequestId, WakeLevel};
use support::{Daemon, completed};

async fn request(
    daemon: &Daemon,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    tag: u8,
) -> RequestSubmitRequest {
    let input = RequestSubmitRequest {
        space,
        thread,
        request: RequestId::from_bytes([tag; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text":"work"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(10)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([tag.wrapping_add(1); 16]),
    };
    completed(daemon.call::<ops::RequestSubmit>(&input).await);
    input
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_acceptance_and_dispute_are_durable_and_guarded() {
    let mut daemon = Daemon::start().await;
    let space = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo
    .space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let input = request(&daemon, space, thread, 201).await;
    let reference = RequestRef {
        space,
        request: input.request,
    };
    let accept = AcceptRequest {
        space,
        request: input.request,
        evidence: vec![EvidenceRef::ArtifactHash([8; 32])],
    };
    outcome(
        daemon.call::<ops::Accept>(&accept).await,
        Outcome::PolicyDenied,
    );
    completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request: input.request,
                generation: Some(Generation(1)),
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    let closed = completed(
        daemon
            .call::<ops::Result>(&ResultRequest {
                space,
                generation: Generation(1),
                result: ResultInput {
                    request: input.request,
                    status: rtk_proto::ResultStatus::Completed,
                    output: serde_json::json!({}),
                },
            })
            .await,
    );
    assert_eq!(closed.state, RequestStateView::OperationallyClosed);
    outcome(
        daemon
            .call::<ops::Accept>(&AcceptRequest {
                evidence: vec![],
                ..accept.clone()
            })
            .await,
        Outcome::PolicyDenied,
    );
    let accepted = completed(daemon.call::<ops::Accept>(&accept).await);
    assert_eq!(accepted.state, RequestStateView::Accepted);
    assert!(accepted.accepted);
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    assert_eq!(
        completed(daemon.call::<ops::RequestGet>(&reference).await).state,
        RequestStateView::Accepted
    );
    let dispute = DisputeRequest {
        space,
        request: input.request,
        reason: "artifact differs from requested result".into(),
        evidence: vec![],
    };
    assert_eq!(
        completed(daemon.call::<ops::RequestDispute>(&dispute).await).state,
        RequestStateView::Disputed
    );
    assert_eq!(
        completed(daemon.call::<ops::RequestResolve>(&dispute).await).state,
        RequestStateView::DisputeClosed
    );
    outcome(
        daemon.call::<ops::Accept>(&accept).await,
        Outcome::PolicyDenied,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_reveal_and_floor_use_durable_machine_state() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let space = up.solo.space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let principal = daemon_public_principal(&daemon);
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let round = RequestId::from_bytes([211; 16]);
    for command in [
        CoordinationCommand::CreateRound {
            round,
            participants: [principal].into(),
            commit_deadline: now.saturating_add(DurationMs::from_mins(1)),
            reveal_deadline: now.saturating_add(DurationMs::from_mins(2)),
        },
        CoordinationCommand::Commit {
            round,
            digest: rtk_delivery::commit(b"answer", &[7; 32]),
        },
    ] {
        completed(
            daemon
                .call::<ops::CoordinationApply>(&CoordinationRequest {
                    space,
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        );
    }
    outcome(
        daemon
            .call::<ops::CoordinationApply>(&CoordinationRequest {
                space,
                command: Rce::new(&CoordinationCommand::Reveal {
                    round,
                    answer: b"wrong".to_vec(),
                    nonce: [7; 32],
                })
                .unwrap(),
            })
            .await,
        Outcome::Malformed,
    );
    completed(
        daemon
            .call::<ops::CoordinationApply>(&CoordinationRequest {
                space,
                command: Rce::new(&CoordinationCommand::Reveal {
                    round,
                    answer: b"answer".to_vec(),
                    nonce: [7; 32],
                })
                .unwrap(),
            })
            .await,
    );
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let view: CoordinationView = completed(
        daemon
            .call::<ops::CoordinationGet>(&CoordinationGetRequest { space, id: round })
            .await,
    )
    .decode()
    .unwrap();
    let CoordinationView::Round { round, .. } = view else {
        panic!("round")
    };
    assert_eq!(round.phase(), RevealPhase::Revealing);
    assert_eq!(
        round.commitments()[&principal].opening.as_deref(),
        Some(b"answer".as_slice())
    );
    completed(
        daemon
            .call::<ops::Floor>(&FloorRequest {
                space,
                action: Rce::new(&FloorAction::Enable).unwrap(),
            })
            .await,
    );
    // A non-holder cannot send, even though its ordinary role still holds `send`.
    let mut input = RequestSubmitRequest {
        space,
        thread,
        request: RequestId::from_bytes([212; 16]),
        operation: "send".into(),
        args: serde_json::json!({}),
        capability_ref: None,
        parent_request: None,
        deadline: now.saturating_add(DurationMs::from_mins(5)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([213; 16]),
    };
    outcome(
        daemon.call::<ops::RequestSubmit>(&input).await,
        Outcome::PolicyDenied,
    );
    for action in [
        FloorAction::Request,
        FloorAction::Grant {
            holder: principal,
            deadline: now.saturating_add(DurationMs::from_mins(4)),
        },
    ] {
        completed(
            daemon
                .call::<ops::Floor>(&FloorRequest {
                    space,
                    action: Rce::new(&action).unwrap(),
                })
                .await,
        );
    }
    input.idempotency_key = RequestId::from_bytes([214; 16]);
    input.request = RequestId::from_bytes([215; 16]);
    completed(daemon.call::<ops::RequestSubmit>(&input).await);
    completed(
        daemon
            .call::<ops::Floor>(&FloorRequest {
                space,
                action: Rce::new(&FloorAction::Yield).unwrap(),
            })
            .await,
    );
    input.idempotency_key = RequestId::from_bytes([216; 16]);
    input.request = RequestId::from_bytes([217; 16]);
    outcome(
        daemon.call::<ops::RequestSubmit>(&input).await,
        Outcome::PolicyDenied,
    );
}
fn daemon_public_principal(daemon: &Daemon) -> rtk_types::PrincipalId {
    let bootstrap: rtkd_core::endpoint::PublicBootstrap = rtk_codec::from_slice(
        &std::fs::read(daemon.state.path().join("endpoint-bootstrap.rce")).unwrap(),
    )
    .unwrap();
    bootstrap.identity.credential.statement.principal_id
}

fn outcome<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    let Reply::Reported { outcome, .. } = response.reply else {
        panic!("expected {expected}: {response:?}");
    };
    assert_eq!(outcome, expected);
}
