//! Durable request submission idempotency through the real daemon (PRD §10.1, §10.3).
#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{DurationMs, Kind, Outcome, RequestId, WakeLevel};
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_retries_survive_restart_and_never_create_a_second_request() {
    let mut daemon = Daemon::start().await;
    let space = daemon.up().await.solo.space;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    );
    let mut input = RequestSubmitRequest {
        budget_claim: None,
        role: None,
        independently_reproducible_evidence: false,
        space,
        thread: threads.items[0].thread,
        request: RequestId::from_bytes([161; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text": "one logical request"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(1)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([162; 16]),
    };
    let original = input.clone();
    let first = completed(daemon.call::<ops::RequestSubmit>(&input).await);
    assert_eq!(first.request, input.request);
    assert_eq!(
        completed(daemon.call::<ops::RequestSubmit>(&input).await),
        first,
        "an identical replay returns the original view"
    );
    daemon.restart().await;
    daemon.up().await;
    assert_eq!(
        completed(daemon.call::<ops::RequestSubmit>(&input).await),
        first,
        "the key and its original request survive a daemon restart"
    );
    input.request = RequestId::from_bytes([163; 16]);
    assert_eq!(
        completed(daemon.call::<ops::RequestSubmit>(&input).await),
        first,
        "a new preferred ID cannot create another request for the same intent and key"
    );
    outcome(
        daemon
            .call::<ops::RequestGet>(&RequestRef {
                space,
                request: input.request,
            })
            .await,
        Outcome::NotFound,
    );
    input.args = serde_json::json!({"text": "different arguments"});
    outcome(
        daemon.call::<ops::RequestSubmit>(&input).await,
        Outcome::CasConflict,
    );
    let mut changed = original.clone();
    changed.deadline = rtk_types::Timestamp::from_millis(0);
    outcome(
        daemon.call::<ops::RequestSubmit>(&changed).await,
        Outcome::CasConflict,
    );
    // Expiry prevents new work; it cannot turn a retry of an accepted send into a new
    // request or a fresh capability-issuance failure (§10.1).
    tokio::time::timeout(std::time::Duration::from_secs(65), async {
        loop {
            let remaining = original
                .deadline
                .saturating_since(rtk_env::Clock::now(&rtk_env::SystemClock));
            if remaining == DurationMs::ZERO {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(
                remaining.as_millis().min(1000),
            ))
            .await;
        }
    })
    .await
    .expect("the original request deadline elapses");
    assert_eq!(
        completed(daemon.call::<ops::RequestSubmit>(&original).await),
        first,
        "an identical replay still returns the original request after its deadline"
    );
    let reference = RequestRef {
        space,
        request: original.request,
    };
    let status = completed(daemon.call::<ops::RequestGet>(&reference).await).status;
    assert_eq!(status.outcome, Some(Outcome::TimedOut));
    let report = completed(
        daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Request(original.request),
                diagram: false,
            })
            .await,
    );
    assert_eq!(
        report.detail.unwrap()["request"]["final_outcome"],
        "timed-out (state unknown)"
    );
    daemon.stop();
    // The inbox excludes the sender's own requests. Reopen the stopped daemon's durable
    // history through the SDK to count the messages actually sequenced by its broker.
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(daemon.state.path())
        .await
        .unwrap();
    let history = runtime.endpoint().history(space).await.unwrap();
    assert_eq!(
        history
            .iter()
            .filter(|message| message.kind == Kind::Request)
            .count(),
        1,
        "only one request message is ever sequenced"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_wake_requires_distinct_named_members_before_it_can_bind_a_retry_key() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;
    let space = up.solo.space;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    );
    let mut input = RequestSubmitRequest {
        budget_claim: None,
        role: None,
        independently_reproducible_evidence: false,
        space,
        thread: threads.items[0].thread,
        request: RequestId::from_bytes([81; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text": "review"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(5)),
        wake: WakeLevel::Normal,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([82; 16]),
    };
    let outsider = rtk_types::PrincipalId::from_bytes([83; 16]);
    for (targets, expected) in [
        (vec![], Outcome::HeaderMismatch),
        (vec![up.principal, up.principal], Outcome::HeaderMismatch),
        (vec![up.principal, outsider], Outcome::NotAdmitted),
    ] {
        input.targets = targets;
        outcome(daemon.call::<ops::RequestSubmit>(&input).await, expected);
    }
    input.targets = vec![up.principal];
    input.wake = WakeLevel::None;
    let submitted = completed(daemon.call::<ops::RequestSubmit>(&input).await);
    assert_eq!(submitted.request, input.request);
    input.wake = WakeLevel::Normal;
    outcome(
        daemon.call::<ops::RequestSubmit>(&input).await,
        Outcome::CasConflict,
    );
}
