mod common;
use common::*;
use rtk_delivery::*;
use rtk_proto::Signed;
use rtk_types::*;
use std::collections::BTreeSet;
#[test]
fn settled_and_delegated_spend_still_consumes_headroom() {
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(0),
            max_output: Some(1),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 0,
            output_price: 10,
        }),
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    let mut b = BudgetLedger::new(
        budget(1),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        10,
        10,
    );
    b.reserve(a(1), effect(1), cost, Ok(()), t(0)).unwrap();
    b.settle_ambiguous(a(1)).unwrap();
    assert_eq!(
        b.reserve(a(2), effect(2), cost, Ok(()), t(1))
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
}
#[test]
fn inconsistent_budget_rebalance_is_a_local_input_error() {
    let mut parent = BudgetLedger::new(
        budget(1),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        10,
        1,
    );
    let mut child = parent.delegate_slice(budget(2), 5, 1).unwrap();
    let mut stale = child.clone();
    parent.rebalance(&mut child, 6).unwrap();
    assert_eq!(
        parent.rebalance(&mut stale, 7).unwrap_err().outcome(),
        Outcome::Malformed
    );
    assert_eq!(parent.headroom(), 4);
    assert_eq!(child.headroom(), 6);
}
#[test]
fn late_timer_does_not_extend_dispute_window() {
    let mut req = RequestLifecycle::submit(r(1), Generation(1), t(0), t(100)).unwrap();
    req.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Cancelled,
            at: t(1),
        },
        Ok(()),
    )
    .unwrap();
    req.tick(t(1).saturating_add(DurationMs::from_days(45)))
        .unwrap();
    assert_eq!(req.state(), RequestState::DisputeClosed);
}
#[test]
fn cancelled_work_cannot_be_accepted() {
    let key = signer(1);
    let mut req = RequestLifecycle::submit(r(1), Generation(1), t(0), t(100)).unwrap();
    req.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Cancelled,
            at: t(1),
        },
        Ok(()),
    )
    .unwrap();
    let acceptance = Signed::sign(
        AcceptanceStatement {
            request: r(1),
            generation: Generation(1),
            authority: p(1),
            evidence: vec![AcceptanceEvidence::ArtifactHash([1; 32])],
            at: t(2),
        },
        &key,
    )
    .unwrap();
    assert!(
        req.accept(
            acceptance,
            &key.verifying_key(),
            p(1),
            &BTreeSet::from([p(1)]),
            t(2)
        )
        .is_err()
    );
}
#[test]
fn stale_register_write_cannot_win_cas() {
    let mut r = Register::new("r");
    r.write(Seq(5), vec![1], None).unwrap();
    assert!(r.write(Seq(4), vec![2], Some(Seq(5))).is_err());
}

#[test]
fn compacted_settlements_remain_charged_when_active_rows_are_restored() {
    let new = || {
        BudgetLedger::new(
            budget(1),
            BudgetMode::Strict,
            CredentialControl::Controlled,
            10,
            1,
        )
    };
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(0),
            max_output: Some(0),
            provider_output_cap: true,
            tool_cost: Some(6),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 0,
            output_price: 0,
        }),
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    let mut active = new();
    active.reserve(a(1), effect(1), cost, Ok(()), t(0)).unwrap();
    let rows: Vec<_> = active.reservations().cloned().collect();
    let restored = new()
        .restore_compacted_settled(4)
        .unwrap()
        .restore_reservations(rows.clone())
        .unwrap();
    assert_eq!(restored.totals(), (6, 4, 0));
    assert_eq!(restored.headroom(), 0);
    assert_eq!(
        new()
            .restore_compacted_settled(5)
            .unwrap()
            .restore_reservations(rows)
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    assert_eq!(
        new().restore_compacted_settled(11).unwrap_err().outcome(),
        Outcome::BudgetDenied
    );
}
