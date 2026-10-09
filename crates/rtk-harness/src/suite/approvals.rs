//! Immutable approval scopes, principal thresholds and revocation at the commit boundary.
use super::{Results, check, p, refused, request, space};
use crate::Error;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_delivery::{ApprovalBook, ApprovalCandidate, ApprovalContext};
use rtk_proto::*;
use rtk_types::*;
use std::collections::BTreeSet;

pub(super) fn run(results: &mut Results, rng: &mut SeededRng, now: Timestamp) -> Result<(), Error> {
    let a = SigningKey::generate(rng, KeyClass::Device);
    let b = SigningKey::generate(rng, KeyClass::Device);
    let context = ApprovalContext {
        space: space(),
        policy_generation: Generation(1),
        op: "rehearsal.export".into(),
        args: vec![1],
        scope: ApprovalScope::Resolved(vec![(Seq(1), HeaderDigest::from_bytes([1; 32]))]),
        request: request(),
        request_generation: Generation(1),
        named_approvers: BTreeSet::from([p(1), p(2)]),
        threshold: 1,
        authority: Ok(()),
        human_required: false,
    };
    let candidate = |key: &SigningKey, principal| -> Result<ApprovalCandidate, Error> {
        Ok(ApprovalCandidate {
            approval: Signed::sign(
                Approval {
                    space_id: context.space,
                    policy_generation: context.policy_generation,
                    op_id: context.op.clone(),
                    op_digest: operation_digest(&context.op, &context.args)?,
                    args_digest: args_digest(&context.args)?,
                    scope_digest: context.scope.digest()?,
                    request_id: context.request,
                    request_generation: context.request_generation,
                    approver_principal: principal,
                    decision: ApprovalDecision::Approve,
                    not_before: now,
                    expiry: now.saturating_add(DurationMs::from_secs(60)),
                },
                key,
            )?,
            key: key.verifying_key(),
            principal,
            bridge_asserted: false,
            standing_fresh: true,
            ceremony_confirmed: false,
            separation: ControllerSeparation::Cc2,
            human: true,
        })
    };
    let one = candidate(&a, p(1))?;
    let same_principal = candidate(&b, p(1))?;
    let other = candidate(&b, p(2))?;
    let book = ApprovalBook::default();
    let original = book
        .evaluate(&context, std::slice::from_ref(&one), now)
        .is_ok();
    let mut grown = context.clone();
    grown.scope = ApprovalScope::Resolved(vec![
        (Seq(1), HeaderDigest::from_bytes([1; 32])),
        (Seq(2), HeaderDigest::from_bytes([2; 32])),
    ]);
    results.insert(
        "H-APR-1",
        vec![check(
            "new content outside immutable scope needs a new approval",
            original
                && refused(
                    book.evaluate(&grown, std::slice::from_ref(&one), now),
                    Outcome::PolicyDenied,
                ),
        )],
    );
    let mut threshold = context.clone();
    threshold.threshold = 2;
    let same = refused(
        book.evaluate(&threshold, &[one.clone(), same_principal], now),
        Outcome::PolicyDenied,
    );
    let distinct = book
        .evaluate(&threshold, &[one.clone(), other.clone()], now)
        .is_ok();
    let mut bridge = other;
    bridge.bridge_asserted = true;
    results.insert(
        "H-APR-2",
        vec![check(
            "two devices count as one principal and bridge assertions never approve",
            same && distinct
                && refused(
                    book.evaluate(&threshold, &[one.clone(), bridge], now),
                    Outcome::PolicyDenied,
                ),
        )],
    );
    let plan = book.evaluate(&context, std::slice::from_ref(&one), now)?;
    let mut before = book.clone();
    before.revoke(&one.approval, &one.key, now, DurationMs::ZERO)?;
    let denied = refused(
        before.consume_e1(plan.clone(), Ok(()), now, DurationMs::ZERO),
        Outcome::PolicyDenied,
    );
    let mut after = book.clone();
    after.consume_e1(plan, Ok(()), now, DurationMs::ZERO)?;
    let committed = after.consumed(one.approval.digest()?);
    let too_late = refused(
        after.revoke(&one.approval, &one.key, now, DurationMs::ZERO),
        Outcome::PolicyDenied,
    );
    let mut stale = one.clone();
    stale.standing_fresh = false;
    results.insert(
        "H-APR-3",
        vec![
            check(
                "revocation before commit invalidates evaluated plan",
                denied,
            ),
            check(
                "committed approval cannot be revoked retroactively",
                committed && too_late,
            ),
            check(
                "stale approver standing fails closed",
                refused(
                    book.evaluate(&context, &[stale], now),
                    Outcome::PolicyDenied,
                ),
            ),
        ],
    );
    let digest = one.approval.digest()?;
    let mut pure = true;
    for _ in 0..100 {
        pure &= book
            .evaluate(&context, std::slice::from_ref(&one), now)?
            .digests()
            .contains(&digest)
            && !book.consumed(digest);
    }
    results.insert(
        "H-APR-4",
        vec![check(
            "approval preflight uses evaluator and consumes nothing",
            pure,
        )],
    );
    Ok(())
}
