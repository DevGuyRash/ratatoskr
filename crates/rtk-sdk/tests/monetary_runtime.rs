//! Durable uncontrolled-credential reporting through the public endpoint (PRD §14.3).
mod common;

use common::{Member, system_pki};
use rtk_delivery::{BudgetCommand, BudgetId, BudgetMode, CredentialControl};
use rtk_proto::PrincipalKind;

#[tokio::test]
async fn unverified_reports_above_u64_remain_advisory_and_survive_restart() {
    let pki = system_pki();
    let mut member = Member::enroll(&pki, 896, PrincipalKind::Human).await;
    let ledger = BudgetId([96; 16]);
    member
        .endpoint
        .monetary_budget(BudgetCommand::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Uncontrolled,
            ceiling: 1,
            concurrency: 1,
        })
        .await
        .unwrap();
    for report in 0..2 {
        let view = member
            .endpoint
            .monetary_budget(BudgetCommand::SelfReport {
                report: rtk_types::RequestId::from_bytes([report; 16]),
                ledger,
                amount: u64::MAX,
            })
            .await
            .unwrap();
        assert!(view.advisory);
        assert_eq!(view.finite_overshoot_bound, None);
    }
    let report = BudgetCommand::SelfReport {
        ledger,
        report: rtk_types::RequestId::from_bytes([1; 16]),
        amount: u64::MAX,
    };
    member
        .endpoint
        .monetary_budget(report.clone())
        .await
        .unwrap();
    member.reopen(&pki).await;
    member.endpoint.monetary_budget(report).await.unwrap();
    let view = member.endpoint.monetary_budget_view(ledger).await.unwrap();
    assert!(view.advisory);
    assert_eq!(view.self_reported_unverified, 2 * u128::from(u64::MAX));
    assert_eq!(view.finite_overshoot_bound, None);
}
