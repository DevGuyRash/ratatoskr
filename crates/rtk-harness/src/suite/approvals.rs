//! Immutable approval scopes, principal thresholds and revocation at the commit boundary.
use super::{Results, check, d, p, refused, request, space};
use crate::Error;
use rtk_crypto::{EffectKey, KeyClass, SeededRng, SigningKey};
use rtk_delivery::{ApprovalBook, ApprovalCandidate, ApprovalContext, JournalResult};
use rtk_proto::*;
use rtk_types::*;
use std::collections::BTreeSet;

pub(super) fn run(results: &mut Results, rng: &mut SeededRng, now: Timestamp) -> Result<(), Error> {
    let a = SigningKey::generate(rng, KeyClass::Device);
    let b = SigningKey::generate(rng, KeyClass::Device);
    let context = ApprovalContext {
        space: space(),
        policy_generation: Generation(1),
        op: "send".into(),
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
    let digest = one.approval.digest()?;
    let mut stale = one.clone();
    stale.standing_fresh = false;
    let checks = results.entry("H-APR-3").or_default();
    checks.push(check(
        "stale approver standing fails closed",
        refused(
            book.evaluate(&context, &[stale], now),
            Outcome::PolicyDenied,
        ),
    ));
    let key = EffectKey::generate(rng);
    for (n, class) in [
        (1, EffectClass::E1),
        (2, EffectClass::E2),
        (3, EffectClass::E3),
    ] {
        let mut before = book.clone();
        let mut after = book.clone();
        before.revoke(&one.approval, &one.key, now, DurationMs::ZERO)?;
        let denied = if class == EffectClass::E1 {
            after.consume_e1(plan.clone(), Ok(()), now, DurationMs::ZERO)?;
            before.consume_e1(plan.clone(), Ok(()), now, DurationMs::ZERO)
        } else {
            let effect_id = EffectId::from_bytes([n; 32]);
            let record = Signed::sign(
                AttemptRecord {
                    attempt_id: AttemptId::from_bytes([n; 16]),
                    effect_id,
                    request_id: context.request,
                    claim_generation: Generation(1),
                    effect_class: class,
                    executor: d(1),
                    time: now,
                    disclosure_ref: None,
                    args_commitment: ArgsCommitment(rtk_crypto::args_commitment(
                        &key,
                        &context.op,
                        &context.args,
                        &context.space,
                        &effect_id,
                    )?),
                },
                &a,
            )?;
            let event = AttemptEvent::new(record, None, plan.digests().clone())?;
            let commit = |state: &mut ApprovalBook, ack| {
                state.consume_attempt(plan.clone(), &event, ack, now, DurationMs::ZERO)
            };
            checks.push(check(
                &format!("{class:?} missing journal acknowledgment consumes nothing"),
                refused(
                    commit(&mut after, JournalResult::Unavailable),
                    Outcome::JournalUnavailable,
                ) && !after.consumed(digest),
            ));
            commit(&mut after, JournalResult::DurableApplied)?;
            commit(&mut before, JournalResult::DurableApplied)
        };
        checks.push(check(
            &format!("{class:?} revocation before commit stops execution"),
            refused(denied, Outcome::PolicyDenied) && !before.consumed(digest),
        ));
        checks.push(check(
            &format!("{class:?} committed approval cannot be revoked retroactively"),
            after.consumed(digest)
                && refused(
                    after.revoke(&one.approval, &one.key, now, DurationMs::ZERO),
                    Outcome::PolicyDenied,
                ),
        ));
    }
    let mut human = context.clone();
    human.human_required = true;
    let mut cc3 = one.clone();
    cc3.ceremony_confirmed = true;
    cc3.separation = ControllerSeparation::Cc3;
    results.entry("H-RPL-10").or_default().push(check(
        "CC-3 cannot satisfy a human-required approval",
        refused(
            book.evaluate(&human, &[cc3], now),
            Outcome::SeparationRequired,
        ),
    ));
    super::preflight::run(results, now, context, one)
}
