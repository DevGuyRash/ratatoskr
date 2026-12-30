//! Managed-daemon ownership and unverified agent self-reports (PRD §4.9, §10.1, §14.3–§14.4).
#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_delivery::{BudgetCommand, BudgetId, BudgetMode, CredentialControl};
use rtk_types::{DurationMs, Outcome, RequestId, WakeLevel};
use std::time::Duration;
use support::{Daemon, completed, outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_tokens_cannot_administer_budgets_or_force_close_even_their_own_requests() {
    let mut daemon = Daemon::start().await;
    daemon.up().await;
    let socket = daemon.state.path().join("api/rtkd.sock");
    let uid = nix::unistd::geteuid().as_raw();
    let credential = rtkd_core::api::mint_local_agent(&socket, uid, &daemon.authorization)
        .await
        .unwrap();
    let mut agent = rtk_api::LocalClient::new(socket, uid);
    agent.set_token(credential.authorization);
    outcome(
        agent
            .call::<ops::OrgRootMembers>(&PageRequest::default(), Duration::from_secs(30))
            .await
            .unwrap(),
        Outcome::PolicyDenied,
    );
    outcome(
        agent
            .call::<ops::BudgetApply>(
                &BudgetRequest {
                    command: Rce::new(&BudgetCommand::Create {
                        ledger: BudgetId([31; 16]),
                        mode: BudgetMode::Strict,
                        control: CredentialControl::Controlled,
                        ceiling: 100,
                        concurrency: 1,
                    })
                    .unwrap(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap(),
        Outcome::PolicyDenied,
    );
    let space = completed(
        agent
            .call::<ops::Up>(
                &UpRequest {
                    broker: None,
                    display_name: None,
                },
                Duration::from_secs(60),
            )
            .await
            .unwrap(),
    )
    .solo
    .space;
    let thread = completed(
        agent
            .call::<ops::ThreadList>(&support::page(Some(space), 10), Duration::from_secs(30))
            .await
            .unwrap(),
    )
    .items[0]
        .thread;
    let request = RequestId::from_bytes([32; 16]);
    completed(
        agent
            .call::<ops::RequestSubmit>(
                &RequestSubmitRequest {
                    budget_claim: None,
                    role: None,
                    independently_reproducible_evidence: false,
                    space,
                    thread,
                    request,
                    operation: "send".into(),
                    args: serde_json::json!({"text":"agent owned work"}),
                    capability_ref: None,
                    parent_request: None,
                    deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                        .saturating_add(DurationMs::from_mins(5)),
                    wake: WakeLevel::None,
                    targets: Vec::new(),
                    idempotency_key: RequestId::from_bytes([33; 16]),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap(),
    );
    outcome(
        agent
            .call::<ops::RequestForceClose>(&RequestRef { space, request }, Duration::from_secs(30))
            .await
            .unwrap(),
        Outcome::PolicyDenied,
    );
    outcome(
        agent
            .call::<ops::BudgetApply>(
                &BudgetRequest {
                    command: Rce::new(&BudgetCommand::ConfirmGenerationEnded {
                        ledger: BudgetId([34; 16]),
                        request,
                    })
                    .unwrap(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap(),
        Outcome::PolicyDenied,
    );
    // Uncontrolled spend is the agent's own unverified report, never budget configuration.
    let command = BudgetCommand::SelfReport {
        ledger: BudgetId([34; 16]),
        report: RequestId::from_bytes([35; 16]),
        amount: 41,
    };
    for _ in 0..2 {
        let view = completed(
            agent
                .call::<ops::BudgetApply>(
                    &BudgetRequest {
                        command: Rce::new(&command).unwrap(),
                    },
                    Duration::from_secs(30),
                )
                .await
                .unwrap(),
        )
        .decode()
        .unwrap();
        assert_eq!(view.self_reported_unverified, 41);
        assert!(view.advisory);
        assert_eq!(view.finite_overshoot_bound, None);
    }
    daemon.stop();
}
