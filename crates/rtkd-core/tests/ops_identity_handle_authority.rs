#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops};
use rtk_types::Outcome;
use support::{Daemon, completed, outcome};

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
    let renamed = completed(
        daemon
            .call::<ops::HandleRename>(&HandleRenameRequest {
                principal: up.principal,
                from: "alice@local.invalid".into(),
                to: "bob@local.invalid".into(),
                forward_until: None,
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
            .call::<ops::HandleIssue>(&HandleIssueRequest {
                principal: up.principal,
                handle: "name@example.org".into(),
            })
            .await,
        Outcome::TargetUnavailable,
    );
}
