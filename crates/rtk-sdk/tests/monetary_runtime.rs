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

/// A fault in one ledger never stops the endpoint (PRD §14.3, §19): a ledger whose stored record
/// no longer decodes is reported and left as stored, while the endpoint opens and every other
/// ledger is recovered and served.
#[tokio::test]
async fn an_unreadable_ledger_does_not_stop_the_endpoint_from_opening() {
    let pki = system_pki();
    let mut member = Member::enroll(&pki, 897, PrincipalKind::Human).await;
    let (healthy, damaged) = (BudgetId([97; 16]), BudgetId([98; 16]));
    for ledger in [healthy, damaged] {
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
    }
    let database = rusqlite::Connection::open(&member.db).unwrap();
    database
        .busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let changed = database
        .execute(
            "UPDATE sdk_records SET value=x'00' WHERE kind='monetary-ledger' AND key=?1",
            rusqlite::params![damaged.0.to_vec()],
        )
        .unwrap();
    assert_eq!(changed, 1);
    drop(database);
    member.reopen(&pki).await;
    assert!(member.endpoint.monetary_budget_view(healthy).await.is_ok());
    assert!(member.endpoint.monetary_budget_view(damaged).await.is_err());
}
