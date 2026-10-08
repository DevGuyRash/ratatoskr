mod common;
use common::*;
use rtk_delivery::*;
use rtk_proto::{
    Approval, ApprovalDecision, ApprovalDigest, ApprovalScope, Reaction, ReactionToken, Signed,
};
use rtk_types::*;
use std::collections::BTreeSet;
fn context() -> ApprovalContext {
    ApprovalContext {
        space: s(1),
        policy_generation: Generation(1),
        op: "op".into(),
        args: vec![1],
        scope: ApprovalScope::Resolved(vec![(Seq(1), m(1).header_digest)]),
        request: r(1),
        request_generation: Generation(1),
        named_approvers: BTreeSet::from([p(1), p(2)]),
        threshold: 2,
        authority: Ok(()),
        human_required: false,
    }
}
fn candidate(principal: PrincipalId) -> ApprovalCandidate {
    candidate_for(principal, context().scope)
}
fn candidate_for(principal: PrincipalId, scope: ApprovalScope) -> ApprovalCandidate {
    let key = signer(principal.as_bytes()[0] as u64);
    let c = context();
    let a = Approval {
        space_id: c.space,
        policy_generation: c.policy_generation,
        op_id: c.op.clone(),
        op_digest: rtk_proto::operation_digest(&c.op, &c.args).unwrap(),
        args_digest: rtk_proto::args_digest(&c.args).unwrap(),
        scope_digest: scope.digest().unwrap(),
        request_id: c.request,
        request_generation: c.request_generation,
        approver_principal: principal,
        decision: ApprovalDecision::Approve,
        not_before: t(1),
        expiry: t(100),
    };
    ApprovalCandidate {
        approval: Signed::sign(a, &key).unwrap(),
        key: key.verifying_key(),
        principal,
        bridge_asserted: false,
        standing_fresh: true,
        ceremony_confirmed: true,
        separation: ControllerSeparation::Cc1,
        human: true,
    }
}
#[test]
fn immutable_binding_signatures_named_distinct_principals_and_freshness() {
    let c = context();
    let a = candidate(p(1));
    let b = candidate(p(2));
    let book = ApprovalBook::default();
    book.evaluate(&c, &[a.clone(), b.clone()], t(2)).unwrap();
    for field in 0..8 {
        let mut c = c.clone();
        match field {
            0 => c.args.push(2),
            1 => c.space = s(2),
            2 => c.request = r(2),
            3 => c.request_generation = Generation(2),
            4 => c.policy_generation = Generation(2),
            5 => c.op = "other".into(),
            6 => c.scope = ApprovalScope::Resolved(Vec::new()),
            _ => c.authority = Err(Outcome::PolicyDenied),
        };
        assert!(book.evaluate(&c, &[a.clone(), b.clone()], t(2)).is_err());
    }
    let mut bad = b.clone();
    bad.bridge_asserted = true;
    assert!(book.evaluate(&c, &[a.clone(), bad], t(2)).is_err());
    let mut one = c.clone();
    one.threshold = 1;
    let mut stray = b.clone();
    stray.bridge_asserted = true;
    assert!(book.evaluate(&one, &[a.clone(), stray], t(2)).is_ok());
    let mut bad = b.clone();
    bad.standing_fresh = false;
    assert_eq!(
        book.evaluate(&c, &[a.clone(), bad], t(2))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut bad = b.clone();
    bad.approval.statement.args_digest = [0; 32];
    assert_eq!(
        book.evaluate(&c, &[a.clone(), bad], t(2))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(book.evaluate(&c, &[a, b], t(100)).is_err());
}
#[test]
fn two_device_signatures_count_once_but_both_are_consumed() {
    let first = candidate(p(1));
    let second_key = signer(44);
    let second = ApprovalCandidate {
        approval: Signed::sign(first.approval.statement.clone(), &second_key).unwrap(),
        key: second_key.verifying_key(),
        ..first.clone()
    };
    let digests = [
        first.approval.digest().unwrap(),
        second.approval.digest().unwrap(),
    ];
    assert_ne!(digests[0], digests[1]);
    let mut book = ApprovalBook::default();
    let mut c = context();
    assert_eq!(
        book.evaluate(&c, &[first.clone(), second.clone()], t(2))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    c.threshold = 1;
    let plan = book.evaluate(&c, &[first, second.clone()], t(2)).unwrap();
    assert_eq!(plan.digests(), &BTreeSet::from(digests));
    book.consume_e1(plan, Ok(()), t(2), DurationMs::from_millis(30))
        .unwrap();
    for digest in digests {
        assert!(book.consumed(digest));
    }
    assert_eq!(
        book.evaluate(&c, &[second], t(3)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn consumptions_race_revocations_and_are_in_same_attempt_event() {
    let candidates = [candidate(p(1)), candidate(p(2))];
    let c = context();
    let mut book = ApprovalBook::default();
    let plan = book.evaluate(&c, &candidates, t(2)).unwrap();
    let race = book.evaluate(&c, &candidates, t(2)).unwrap();
    let key = signer(1);
    let event = attempt(&key, a(1), EffectClass::E3, true, plan.digests().clone());
    assert!(
        book.consume_attempt(
            plan.clone(),
            &event,
            JournalResult::Unavailable,
            t(2),
            DurationMs::from_millis(30)
        )
        .is_err()
    );
    book.consume_attempt(
        plan,
        &event,
        JournalResult::DurableApplied,
        t(2),
        DurationMs::from_millis(30),
    )
    .unwrap();
    assert!(
        book.consume_attempt(
            race,
            &event,
            JournalResult::DurableApplied,
            t(2),
            DurationMs::from_millis(30)
        )
        .is_err()
    );
    assert!(
        book.revoke(
            &candidates[0].approval,
            &candidates[0].key,
            t(2),
            DurationMs::from_millis(30)
        )
        .is_err()
    );
    let mut book = ApprovalBook::default();
    let plan = book.evaluate(&c, &candidates, t(2)).unwrap();
    book.revoke(
        &candidates[0].approval,
        &candidates[0].key,
        t(2),
        DurationMs::from_millis(30),
    )
    .unwrap();
    assert!(
        book.consume_e1(plan, Ok(()), t(2), DurationMs::from_millis(30))
            .is_err()
    );
}
#[test]
fn revoked_approval_cannot_revive_before_its_signed_expiry() {
    let mut c = context();
    c.threshold = 1;
    let candidate = candidate(p(1));
    let skew = DurationMs::from_millis(30);
    let mut book = ApprovalBook::default();
    let plan = book
        .evaluate(&c, std::slice::from_ref(&candidate), t(2))
        .unwrap();
    let mut forged = candidate.approval.clone();
    forged.statement.expiry = t(10);
    assert_eq!(
        book.revoke(&forged, &candidate.key, t(2), skew)
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    book.revoke(&candidate.approval, &candidate.key, t(2), skew)
        .unwrap();
    book.expire(t(50), skew);
    assert_eq!(
        book.evaluate(&c, std::slice::from_ref(&candidate), t(50))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        book.consume_e1(plan, Ok(()), t(50), skew)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn human_approval_uses_ceremony_and_standing_scope_uses_reach_count() {
    let mut c = context();
    c.human_required = true;
    let a = candidate(p(1));
    let mut b = candidate(p(2));
    b.separation = ControllerSeparation::Cc3;
    assert_eq!(
        ApprovalBook::default()
            .evaluate(&c, &[a.clone(), b.clone()], t(2))
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    b.separation = ControllerSeparation::Cc1;
    b.ceremony_confirmed = false;
    assert_eq!(
        ApprovalBook::default()
            .evaluate(&c, &[a, b], t(2))
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    let scope = ApprovalScope::Standing {
        selector: "future".into(),
        reach_bound: 2,
        expiry: t(100),
    };
    let book = ApprovalBook::default();
    let digest = ApprovalDigest([9; 32]);
    assert!(book.scope_allows(digest, &scope, t(2), m(1000), true));
    assert!(!book.scope_allows(digest, &scope, t(2), m(1), false));
    assert!(!book.scope_allows(digest, &scope, t(100), m(1), true));
}

#[test]
fn ineligible_human_approval_does_not_block_a_valid_threshold() {
    let mut c = context();
    c.human_required = true;
    c.named_approvers.insert(p(3));
    let a = candidate(p(1));
    let b = candidate(p(2));
    for failure in 0..3 {
        let mut stray = candidate(p(3));
        match failure {
            0 => stray.human = false,
            1 => stray.separation = ControllerSeparation::Cc3,
            _ => stray.ceremony_confirmed = false,
        }
        let mut book = ApprovalBook::default();
        for candidates in [
            [stray.clone(), a.clone(), b.clone()],
            [a.clone(), b.clone(), stray.clone()],
        ] {
            let plan = book.evaluate(&c, &candidates, t(2)).unwrap();
            assert_eq!(plan.digests().len(), 2);
        }
        book.revoke(
            &stray.approval,
            &stray.key,
            t(2),
            DurationMs::from_millis(30),
        )
        .unwrap();
        assert_eq!(
            book.evaluate(&c, &[a.clone(), stray.clone()], t(2))
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        let mut other_op = stray;
        other_op.approval.statement.op_id = "other".into();
        other_op.approval = Signed::sign(other_op.approval.statement, &signer(3)).unwrap();
        assert_eq!(
            ApprovalBook::default()
                .evaluate(&c, &[a.clone(), other_op], t(2))
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
}
#[test]
fn standing_approval_is_consumed_by_reach_without_becoming_single_use() {
    let scope = ApprovalScope::Standing {
        selector: "future".into(),
        reach_bound: 2,
        expiry: t(100),
    };
    let mut c = context();
    c.named_approvers = BTreeSet::from([p(1)]);
    c.threshold = 1;
    c.scope = scope.clone();
    let candidate = candidate_for(p(1), scope);
    let mut book = ApprovalBook::default();
    let key = signer(1);
    for id in [a(1), a(2)] {
        let plan = book
            .evaluate(&c, std::slice::from_ref(&candidate), t(2))
            .unwrap();
        let event = attempt(&key, id, EffectClass::E3, false, plan.digests().clone());
        book.consume_attempt(
            plan,
            &event,
            JournalResult::DurableApplied,
            t(2),
            DurationMs::from_millis(30),
        )
        .unwrap();
    }
    assert!(
        book.evaluate(&c, std::slice::from_ref(&candidate), t(2))
            .is_err()
    );
}
#[test]
fn approval_state_expires_after_skew_and_reclaims_capacity() {
    let skew = DurationMs::from_millis(30);
    let mut book = ApprovalBook::default();
    let key = signer(1);
    let mut statement = candidate(p(1)).approval.statement;
    for n in 0u128..65_536 {
        statement.request_id = RequestId::from_bytes(n.to_be_bytes());
        let approval = Signed::sign(statement.clone(), &key).unwrap();
        book.revoke(&approval, &key.verifying_key(), t(1), skew)
            .unwrap();
    }
    statement.request_id = r(1);
    statement.expiry = t(200);
    let extra = Signed::sign(statement, &key).unwrap();
    assert_eq!(
        book.revoke(&extra, &key.verifying_key(), t(129), skew)
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    book.revoke(&extra, &key.verifying_key(), t(130), skew)
        .unwrap();

    let candidates = [candidate(p(1)), candidate(p(2))];
    let digest = candidates[0].approval.digest().unwrap();
    let mut book = ApprovalBook::default();
    let plan = book.evaluate(&context(), &candidates, t(2)).unwrap();
    let old_plan = plan.clone();
    book.consume_e1(plan, Ok(()), t(2), skew).unwrap();
    book.expire(t(129), skew);
    assert!(book.consumed(digest));
    book.expire(t(130), skew);
    assert!(!book.consumed(digest));
    // Eviction must not let a preflight plan outlive its signed expiry or revive its revisions.
    assert_eq!(
        book.consume_e1(old_plan, Ok(()), t(130), skew)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        book.evaluate(&context(), &candidates, t(130))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn reactions_coalesce_inherit_classes_and_never_grant_authority_or_wake() {
    let burn = BurnClass::new([BurnTrigger::OnOperationalClose]);
    let semantics = reaction_semantics(
        Confidentiality::Sealed,
        Discoverability::Listed,
        burn.clone(),
        RetentionClass::default(),
        true,
    )
    .unwrap();
    assert!(!semantics.broker_may_rank);
    assert_eq!(semantics.burn, burn);
    assert!(
        reaction_semantics(
            Confidentiality::Transparent,
            Discoverability::Listed,
            BurnClass::none(),
            RetentionClass::default(),
            true
        )
        .unwrap()
        .broker_may_rank
    );
    let mut book = ReactionBook::default();
    let reaction = Reaction {
        target: m(1),
        token: ReactionToken::Agree,
    };
    book.react(p(1), reaction.clone(), true).unwrap();
    book.react(p(1), reaction, true).unwrap();
    assert_eq!(book.count(m(1), ReactionToken::Agree), 1);
    book.burn(m(1));
    assert_eq!(book.count(m(1), ReactionToken::Agree), 0);
}

#[test]
fn progress_coalesces_without_wake_and_closes_with_request() {
    let mut claims = ClaimCoordinator::new(r(1));
    claims.set_quorum(QuorumStatus::Established);
    let claim = claims
        .acquire(d(1), t(1), DurationMs::from_secs(10))
        .unwrap();
    let mut reports = ProgressBook::default();
    for note in ["first", "second"] {
        reports
            .update(
                rtk_proto::ProgressPayload {
                    request: r(1),
                    note: note.into(),
                },
                &mut claims,
                d(1),
                claim.claim_generation,
                t(2),
            )
            .unwrap();
    }
    assert_eq!(reports.latest(r(1)).unwrap().note, "second");
    assert!(
        reports
            .update(
                rtk_proto::ProgressPayload {
                    request: r(2),
                    note: "wrong request".into()
                },
                &mut claims,
                d(1),
                claim.claim_generation,
                t(2)
            )
            .is_err()
    );
    reports.operationally_closed(r(1));
    assert!(reports.latest(r(1)).is_none());
}
