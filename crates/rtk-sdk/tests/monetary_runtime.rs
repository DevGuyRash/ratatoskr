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

#[tokio::test]
async fn restart_charges_the_full_open_reservation_despite_neighboring_ledger_damage() {
    use rtk_delivery::{BudgetLedger, CostInput, PriceTable, defensible_maximum};
    use rtk_types::{AttemptId, EffectId, Generation};

    let pki = system_pki();
    let mut member = Member::enroll(&pki, 897, PrincipalKind::Human).await;
    let [broken, misplaced, good] = [1, 2, 3].map(|id| BudgetId([id; 16]));
    let mut ledger = BudgetLedger::new(
        good,
        BudgetMode::Strict,
        CredentialControl::Controlled,
        50,
        1,
    );
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(2),
            max_output: Some(3),
            provider_output_cap: true,
            tool_cost: Some(1),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 5,
            output_price: 7,
        }),
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    ledger
        .reserve(
            AttemptId::from_bytes([1; 16]),
            EffectId::from_bytes([2; 32]),
            cost,
            Ok(()),
            pki.now(),
        )
        .unwrap();
    // A pre-migration snapshot with one open reservation and two bad rows before it.
    let bytes = rtk_codec::to_vec(&ledger).unwrap();
    let database = rusqlite::Connection::open(&member.db).unwrap();
    for (id, value) in [
        (broken, &[0][..]),
        (misplaced, bytes.as_slice()),
        (good, bytes.as_slice()),
    ] {
        database
            .execute(
                "INSERT INTO sdk_records(kind, key, value) VALUES ('monetary-ledger', ?1, ?2)",
                rusqlite::params![id.0.as_slice(), value],
            )
            .unwrap();
    }
    drop(database);
    for _ in 0..2 {
        member.reopen(&pki).await;
        let view = member.endpoint.monetary_budget_view(good).await.unwrap();
        // 2 × 5 + 3 × 7 + 1 = 32. A second reopen must not charge twice.
        assert_eq!(
            (view.reserved, view.settled, view.disputed, view.headroom),
            (0, 32, 32, 18)
        );
        for id in [broken, misplaced] {
            assert!(member.endpoint.monetary_budget_view(id).await.is_err());
        }
    }
}

#[tokio::test]
async fn agent_cannot_sign_a_generation_stop_even_through_the_sdk() {
    use rtk_types::{HasOutcome, Outcome, RequestId};
    let pki = system_pki();
    let member = Member::enroll(&pki, 897, PrincipalKind::Agent).await;
    assert_eq!(
        member
            .endpoint
            .monetary_budget(BudgetCommand::ConfirmGenerationEnded {
                ledger: BudgetId([97; 16]),
                request: RequestId::from_bytes([1; 16]),
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[path = "common/world.rs"]
mod world;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_slice_is_debited_before_publication_and_cannot_also_be_spent_locally() {
    use rtk_types::{HasOutcome, Outcome};
    let w = world::world().await;
    let endpoint = &w.alice.endpoint;
    let first = world::bare_space(&w).await;
    let second = world::bare_space(&w).await;
    for space in [first, second] {
        common::eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor.0 > 0
        })
        .await;
    }
    let [parent, a, b] = [80, 81, 82].map(|id| BudgetId([id; 16]));
    endpoint
        .monetary_budget(BudgetCommand::Create {
            ledger: parent,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 1000,
            concurrency: 2,
        })
        .await
        .unwrap();
    let allocate = async |space, child, amount| {
        endpoint
            .allocate_space_budget(&w.client, parent, child, space, amount, 1)
            .await
    };
    let (left, right) = tokio::join!(allocate(first, a, 400), allocate(second, b, 400));
    left.unwrap();
    right.unwrap();
    assert_eq!(
        endpoint
            .monetary_budget_view(parent)
            .await
            .unwrap()
            .headroom,
        200
    );
    assert_eq!(
        endpoint
            .monetary_budget(BudgetCommand::Create {
                ledger: a,
                mode: BudgetMode::Strict,
                control: CredentialControl::Controlled,
                ceiling: 400,
                concurrency: 1,
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    for (space, child) in [(first, a), (second, b)] {
        common::eventually(endpoint, || async {
            endpoint
                .space_budget(space, child)
                .await
                .unwrap()
                .is_some_and(|s| s.ceiling == 400)
        })
        .await;
    }
    assert_eq!(
        allocate(second, b, 601).await.unwrap_err().outcome(),
        Outcome::BudgetDenied
    );
    assert_eq!(allocate(first, a, 300).await.unwrap().headroom, 300);
    assert_eq!(allocate(second, b, 500).await.unwrap().headroom, 200);
    world::shutdown(w).await;
}
