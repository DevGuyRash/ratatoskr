//! §§7.5, 21.2. Compare advisory evaluation with execution against the same facts.
use super::{Error, Results, check, d, p, space};
use rtk_delivery::*;
use rtk_explain::{SnapshotId, preflight::*};
use rtk_policy::{
    ApprovalProfile, Boundary, InheritedConstraints, MandatoryRestrictions, OperationRegistry,
    OperationRequest, ProjectionStore, Right,
};
use rtk_types::*;
use std::collections::BTreeMap;
fn snapshot(now: Timestamp) -> std::result::Result<PolicySnapshot, Error> {
    Ok(PolicySnapshot {
        id: SnapshotId([7; 32]),
        now,
        source: SnapshotSource::CacheOnly,
        registry: OperationRegistry::core(),
        authority: AuthoritySnapshot {
            principal: p(1),
            role_rights: [Right::new("send")?].into(),
            grants: vec![],
            token: None,
            inherited: InheritedConstraints::default(),
            restrictions: MandatoryRestrictions::default(),
            member: None,
            minimums: None,
            revoked: false,
            approval_profile: ApprovalProfile {
                controller_keys: 2,
                separation: ControllerSeparation::Cc2,
                ceremony_completed: true,
                service_key: false,
            },
        },
        recipients: BTreeMap::new(),
        wake: WakeSnapshot {
            budgets: rtk_wake::WakeBudgetLedger::new(
                rtk_wake::WakeBudget::new(10, DurationMs::from_secs(60)),
                rtk_wake::WakeBudget::new(10, DurationMs::from_secs(60)),
            ),
            coalescer: rtk_wake::WakeCoalescer::new(DurationMs::from_secs(5)),
            cycles: rtk_wake::WakeCycleDetector::new(DurationMs::from_secs(60), 100, 3),
            rights: rtk_wake::WakeRights {
                ceiling: WakeLevel::Urgent,
                interrupt: true,
                multicast: true,
                targets: rtk_wake::WakeTargetScope::Any,
                sender_limit: None,
                sender_duration: None,
                borrowed: Default::default(),
                valid_from: None,
                valid_until: None,
            },
            group: None,
            role: None,
            message_seq: Some(Seq(1)),
        },
        labels: LabelSnapshot {
            inputs: super::label_input(now),
            history: rtk_labels::LabelHistory::new(),
            inventory: rtk_labels::PlaintextInventory {
                destinations: vec![],
                notify: vec![],
                members: vec![],
            },
            exported_objects: rtk_labels::ledger::ExportedObjects {
                live: BTreeMap::new(),
                historical: BTreeMap::new(),
                revoked: BTreeMap::new(),
                host_readable_disclosures: 0,
            },
        },
        combinations: rtk_labels::ConfigFacts {
            witnesses_independent: true,
            ..Default::default()
        },
        bounds: rtk_labels::Bounds::ok(),
        observations: Default::default(),
        approvals: rtk_delivery::ApprovalBook::default(),
        projections: ProjectionStore::default(),
        claims: BTreeMap::new(),
        budgets: BTreeMap::new(),
        admission_policy: None,
    })
}
fn action() -> Action {
    let mut operation = OperationRequest::new("send", vec![]);
    operation.space = Some(space());
    Action {
        operation,
        boundary: Boundary::Dispatch,
        recipients: BTreeMap::new(),
        kind: ActionKind::Operation,
        burn: None,
        effect: rtk_delivery::EffectDeclaration {
            class: Some(EffectClass::E1),
            stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            internal_transaction_dedup_fence: true,
            synchronous_durability: true,
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(30),
            retry_horizon: DurationMs::from_days(1),
            redrive_horizon: DurationMs::from_days(1),
            clock_skew: DurationMs::from_secs(10),
        },
        approval: None,
        registration: None,
        authors: vec![],
    }
}

/// AT-PRE-02. Exercise the same snapshot one hundred times before the single real use.
fn repeated(s: &PolicySnapshot, a: &Action) -> std::result::Result<PreflightReport, Error> {
    let first = evaluate(s, a);
    for _ in 1..100 {
        let next = evaluate(s, a);
        if next.snapshot_id != first.snapshot_id
            || next.decision != first.decision
            || next.effect.approval != first.effect.approval
            || next.action != first.action
            || next.burn_conflicts != first.burn_conflicts
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
    }
    Ok(first)
}

pub(super) fn preview(
    now: Timestamp,
    kind: ActionKind,
    burn: Option<BurnInput>,
) -> std::result::Result<PreflightReport, Error> {
    repeated(
        &snapshot(now)?,
        &Action {
            kind,
            burn,
            ..action()
        },
    )
}

pub(super) fn run(
    results: &mut Results,
    now: Timestamp,
    context: ApprovalContext,
    candidate: ApprovalCandidate,
) -> std::result::Result<(), Error> {
    let mut s = snapshot(now)?;
    let mut a = action();
    let digest = candidate.approval.digest()?;
    a.operation.args.clone_from(&context.args);
    a.approval = Some(ApprovalInput {
        context: context.clone(),
        candidates: vec![candidate.clone()],
        policy_context: rtk_policy::ApprovalContext {
            distinct_approvers: 0,
            approval_policy_generation: 1,
            current_policy_generation: 1,
        },
        decision_digest: [7; 32],
    });
    let checks = results.entry("H-APR-4").or_default();
    let before = repeated(&s, &a)?;
    let untouched = !s.approvals.consumed(digest);
    let plan = s.approvals.evaluate(&context, &[candidate], now)?;
    s.approvals
        .consume_e1(plan, Ok(()), now, DurationMs::ZERO)?;
    checks.push(check(
        "approval preflight consumes nothing and execution changes the next verdict",
        before.effect.approval == Decision::Allowed
            && untouched
            && s.approvals.consumed(digest)
            && evaluate(&s, &a).effect.approval == Decision::Refused(Outcome::PolicyDenied),
    ));
    let request = context.request;
    let lease = DurationMs::from_secs(30);
    let mut claim = ClaimCoordinator::new(request);
    claim.set_quorum(QuorumStatus::Established);
    s.claims.insert(request, claim);
    a.approval = None;
    a.kind = ActionKind::Claim {
        request,
        holder: d(2),
        lease,
    };
    let predicted = repeated(&s, &a)?;
    let mut claim = s.claims.remove(&request).ok_or(Error::Malformed)?;
    checks.push(check(
        "preflight leaves the claim available for its first acquisition",
        predicted.decision == Decision::Allowed
            && matches!(claim.state(), ClaimState::Unclaimed)
            && claim.acquire(d(2), now, lease)?.claim_generation == Generation(1),
    ));
    let ledger = BudgetId([2; 16]);
    let attempt = AttemptId::from_bytes([3; 16]);
    let effect = EffectId::from_bytes([4; 32]);
    let maximum = defensible_maximum(
        CostInput {
            max_input: Some(0),
            max_output: Some(9),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 1,
            output_price: 1,
        }),
        BudgetMode::Strict,
    )?
    .ok_or(Error::Malformed)?;
    a.kind = ActionKind::ReserveBudget {
        ledger,
        attempt,
        effect,
        maximum,
    };
    for capacity in [8, 9] {
        s.budgets.insert(
            ledger,
            BudgetLedger::new(
                ledger,
                BudgetMode::Strict,
                CredentialControl::Controlled,
                capacity,
                1,
            ),
        );
        let predicted = repeated(&s, &a)?;
        let mut budget = s.budgets.remove(&ledger).ok_or(Error::Malformed)?;
        let untouched = budget.reservation(attempt).is_none();
        let actual = budget.reserve(attempt, effect, maximum, Ok(()), now);
        checks.push(check(
            &format!("quota {capacity} and budget remain intact until execution"),
            untouched
                && actual.is_ok() == (capacity == 9)
                && predicted.decision
                    == actual
                        .map_or_else(|e| Decision::Refused(e.outcome()), |_| Decision::Allowed),
        ));
    }
    Ok(())
}
