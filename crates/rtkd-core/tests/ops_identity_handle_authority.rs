#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops};
use rtk_types::Outcome;
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_handle_requests_share_the_authority_and_serialize_issuance() {
    let mut daemon = Daemon::start().await;
    let principal = daemon.up().await.principal;
    let request = HandleIssueRequest {
        principal,
        handle: "concurrent@local.invalid".into(),
    };
    let (a, b, c, d) = tokio::join!(
        daemon.call::<ops::HandleIssue>(&request),
        daemon.call::<ops::HandleIssue>(&request),
        daemon.call::<ops::HandleIssue>(&request),
        daemon.call::<ops::HandleIssue>(&request),
    );
    let mut issued = 0;
    for response in [a, b, c, d] {
        match response.reply {
            Reply::Completed { result } => {
                assert_eq!(result.principal, principal);
                assert_eq!(result.canonical_handle, request.handle);
                issued += 1;
            }
            Reply::Reported { outcome, .. } => assert_eq!(outcome, Outcome::HandleUnavailable),
        }
    }
    assert_eq!(issued, 1, "a handle is issued exactly once");
    daemon.restart().await;
    assert_eq!(
        completed(
            daemon
                .call::<ops::HandleResolve>(&HandleRequest {
                    handle: request.handle
                })
                .await
        )
        .principal,
        principal
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handle_requests_reach_the_journaled_authority_and_retirement_survives_restart() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let issued = completed(
        daemon
            .call::<ops::HandleIssue>(&HandleIssueRequest {
                principal: up.principal,
                handle: "Alice@local.invalid".into(),
            })
            .await,
    );
    assert_eq!(issued.canonical_handle, "alice@local.invalid");
    assert_eq!(
        completed(
            daemon
                .call::<ops::HandleResolve>(&HandleRequest {
                    handle: "ALICE@local.invalid".into()
                })
                .await
        )
        .principal,
        up.principal
    );
    outcome(
        daemon
            .call::<ops::HandleIssue>(&HandleIssueRequest {
                principal: up.principal,
                handle: "alice@local.invalid".into(),
            })
            .await,
        Outcome::HandleUnavailable,
    );
    use rtk_env::Clock;
    let deadline = rtk_env::SystemClock
        .now()
        .saturating_add(rtk_types::DurationMs::from_days(1));
    let renamed = completed(
        daemon
            .call::<ops::HandleRename>(&HandleRenameRequest {
                principal: up.principal,
                from: "alice@local.invalid".into(),
                to: "bob@local.invalid".into(),
                forward_until: Some(deadline),
                approval: None,
            })
            .await,
    );
    assert_eq!(renamed.canonical_handle, "bob@local.invalid");
    outcome(
        daemon
            .call::<ops::HandleResolve>(&HandleRequest {
                handle: "alice@local.invalid".into(),
            })
            .await,
        Outcome::HandleRetired,
    );
    outcome(
        daemon
            .call::<ops::HandleRename>(&HandleRenameRequest {
                principal: up.principal,
                from: "bob@local.invalid".into(),
                to: "аlice@local.invalid".into(),
                forward_until: None,
                approval: None,
            })
            .await,
        Outcome::HandleUnavailable,
    );
    daemon.restart().await;
    assert_eq!(
        completed(
            daemon
                .call::<ops::HandleResolve>(&HandleRequest {
                    handle: "bob@local.invalid".into()
                })
                .await
        )
        .principal,
        up.principal
    );
    let view = completed(
        daemon
            .call::<ops::SpaceGet>(&SpaceRequest {
                space: up.solo.space,
            })
            .await,
    );
    assert_eq!(view.handle_changes.len(), 1);
    assert_eq!(view.handle_changes[0].principal, up.principal);
    assert_eq!(view.handle_changes[0].from, issued.canonical_handle);
    assert_eq!(view.handle_changes[0].to, renamed.canonical_handle);
    let retired = daemon
        .call::<ops::HandleResolve>(&HandleRequest {
            handle: "alice@local.invalid".into(),
        })
        .await;
    assert!(matches!(retired.reply, Reply::Reported {
        outcome: Outcome::HandleRetired, reason: Some(reason), ..
    } if reason.contains(&up.principal.to_string()) && reason.contains(&deadline.as_millis().to_string())));
    outcome(
        daemon
            .call::<ops::HandleIssue>(&HandleIssueRequest {
                principal: up.principal,
                handle: "name@example.org".into(),
            })
            .await,
        Outcome::TargetUnavailable,
    );
}
