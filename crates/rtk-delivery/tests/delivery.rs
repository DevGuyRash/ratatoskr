mod common;
use common::*;
use rtk_crypto::SeededRng;
use rtk_delivery::*;
use rtk_proto::{IdempotencyKey, Signed};
use rtk_types::*;
use std::collections::BTreeSet;
#[test]
fn sequencer_deduplicates_all_scope_dimensions_fences_and_catches_up() {
    let mut seq = Sequencer::new(
        s(1),
        Generation(1),
        d(1),
        SequencerConfig {
            queue_limit: 3,
            retry_after: DurationMs::from_secs(1),
        },
    );
    seq.set_quorum(QuorumStatus::Established);
    let send = SendRequest {
        sender_device: d(1),
        space: s(1),
        request: r(1),
        idempotency_key: IdempotencyKey([1; 16]),
        generation: Generation(1),
        holder: d(1),
        header_digest: m(1).header_digest,
    };
    let proposal = seq.accept(t(1), send.clone()).unwrap();
    assert!(matches!(proposal, SequencerDecision::Accepted(a) if a.seq == Seq(1)));
    assert_eq!(seq.queue_depth(), 0);
    assert_eq!(seq.next_seq(), Seq(1));
    assert!(matches!(
        seq.accept(t(1), send.clone()).unwrap(),
        SequencerDecision::Accepted(_)
    ));
    seq.commit(send.clone(), &proposal).unwrap();
    assert!(matches!(
        seq.accept(t(2), send.clone()).unwrap(),
        SequencerDecision::Deduplicated(_)
    ));
    assert_eq!(
        seq.accept(
            t(2),
            SendRequest {
                header_digest: m(99).header_digest,
                ..send.clone()
            }
        )
        .unwrap_err()
        .outcome(),
        Outcome::HeaderMismatch
    );
    for (request, expected) in [
        (
            SendRequest {
                sender_device: d(2),
                ..send.clone()
            },
            Seq(2),
        ),
        (
            SendRequest {
                request: r(2),
                ..send.clone()
            },
            Seq(3),
        ),
    ] {
        let proposal = seq.accept(t(2), request.clone()).unwrap();
        assert!(matches!(proposal, SequencerDecision::Accepted(a) if a.seq == expected));
        seq.commit(request, &proposal).unwrap();
    }
    assert!(matches!(
        seq.accept(
            t(2),
            SendRequest {
                idempotency_key: IdempotencyKey([2; 16]),
                ..send.clone()
            }
        )
        .unwrap(),
        SequencerDecision::Overloaded { .. }
    ));
    assert!(seq.evict_expired(t(2).saturating_add(defaults::DEDUP_RETENTION)) > 0);
    assert_eq!(seq.queue_depth(), 0);
    seq.advance_generation(Generation(2), d(2)).unwrap();
    assert_eq!(
        seq.accept(t(3), send).unwrap_err().outcome(),
        Outcome::Fenced
    );
}
#[test]
fn request_deadline_ancestry_and_per_request_outcomes() {
    let root = rtk_proto::AncestryDigest::root(&s(1), &r(1));
    validate_ancestry(&s(1), &r(1), None, root, 0, true, 8).unwrap();
    assert!(validate_ancestry(&s(1), &r(1), None, root, 0, false, 8).is_err());
    let child = rtk_proto::AncestryDigest::child(&root, &r(2));
    let parent = ParentAncestry {
        request: r(1),
        digest: root,
        hop_count: 0,
    };
    assert!(validate_ancestry(&s(1), &r(2), Some(parent), child, 2, false, 8).is_err());
    validate_ancestry(&s(1), &r(2), Some(parent), child, 1, false, 8).unwrap();
    let input = RequestAdmission {
        classification: contract(EffectClass::E1, E3Stance::AtMostOnce),
        header_effect_class: Some(EffectClass::E1),
        effect_key_present: false,
        deadline: None,
        now: t(1),
        root_authorized: true,
        is_root: true,
    };
    assert_eq!(
        validate_request_admission(input).unwrap_err().outcome(),
        Outcome::Malformed
    );
    let mut book = RequestBook::default();
    book.insert(RequestLifecycle::submit(r(1), Generation(1), t(1), t(10)).unwrap())
        .unwrap();
    book.insert(RequestLifecycle::submit(r(2), Generation(1), t(1), t(20)).unwrap())
        .unwrap();
    assert_eq!(book.outcome(r(1), t(10)).unwrap(), Some(Outcome::TimedOut));
    assert_eq!(
        book.outcome(r(2), t(10)).unwrap(),
        Some(Outcome::DurablyQueued)
    );
}
#[test]
fn lifecycle_acceptance_dispute_lapse_and_exact_deadlines() {
    let mut req = RequestLifecycle::submit(r(1), Generation(1), t(1), t(10)).unwrap();
    req.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Completed,
            at: t(2),
        },
        Ok(()),
    )
    .unwrap();
    let key = signer(1);
    let acceptance = Signed::sign(
        AcceptanceStatement {
            request: r(1),
            generation: Generation(1),
            authority: p(1),
            evidence: vec![AcceptanceEvidence::ArtifactHash([1; 32])],
            at: t(3),
        },
        &key,
    )
    .unwrap();
    assert!(
        req.accept(
            acceptance.clone(),
            &key.verifying_key(),
            p(2),
            &BTreeSet::from([p(1)]),
            t(3)
        )
        .is_err()
    );
    req.accept(
        acceptance,
        &key.verifying_key(),
        p(1),
        &BTreeSet::from([p(1)]),
        t(3),
    )
    .unwrap();
    assert_eq!(req.state(), RequestState::Accepted);
    req.apply(LifecycleEvent::Dispute { at: t(4) }, Ok(()))
        .unwrap();
    req.apply(LifecycleEvent::ResolveDispute { at: t(5) }, Ok(()))
        .unwrap();
    assert!(req.terminal());
    let mut req = RequestLifecycle::submit(r(2), Generation(1), t(1), t(10)).unwrap();
    req.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::DeadLettered,
            at: t(2),
        },
        Ok(()),
    )
    .unwrap();
    req.tick(t(2).saturating_add(ACCEPTANCE_DEADLINE)).unwrap();
    assert_eq!(req.state(), RequestState::Lapsed);
    req.tick(
        t(2).saturating_add(ACCEPTANCE_DEADLINE)
            .saturating_add(DISPUTE_WINDOW),
    )
    .unwrap();
    assert_eq!(req.state(), RequestState::DisputeClosed);
}

#[test]
fn recorded_request_outcome_survives_close_and_deadline() {
    let mut req = RequestLifecycle::submit(r(9), Generation(1), t(1), t(10)).unwrap();
    req.record_outcome(Outcome::PolicyDenied).unwrap();
    req.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Completed,
            at: t(2),
        },
        Ok(()),
    )
    .unwrap();
    assert_eq!(req.outcome_at(t(2)), Some(Outcome::PolicyDenied));
    assert_eq!(req.outcome_at(t(100)), Some(Outcome::PolicyDenied));

    let mut pending = RequestLifecycle::submit(r(10), Generation(1), t(1), t(10)).unwrap();
    assert_eq!(pending.outcome_at(t(10)), Some(Outcome::TimedOut));
    assert!(pending.record_outcome(Outcome::PolicyDenied).is_ok());
    assert_eq!(pending.outcome_at(t(11)), Some(Outcome::PolicyDenied));
}
#[test]
fn claims_anycast_declines_leases_and_progress_are_fenced() {
    let mut c = ClaimCoordinator::anycast(r(1), BTreeSet::from([d(1), d(2), d(3)])).unwrap();
    c.set_quorum(QuorumStatus::Established);
    let first = c.acquire(d(1), t(0), DurationMs::from_secs(1)).unwrap();
    assert!(c.acquire(d(2), t(1), DurationMs::from_secs(1)).is_err());
    let second = c.acquire(d(2), t(1000), DurationMs::from_secs(1)).unwrap();
    assert!(second.claim_generation > first.claim_generation);
    assert_eq!(
        c.check(d(1), first.claim_generation, t(1000))
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    progress(
        &mut c,
        d(2),
        second.claim_generation,
        t(1001),
        Some(DurationMs::from_secs(2)),
    )
    .unwrap();
    assert!(progress(&mut c, d(1), first.claim_generation, t(1001), None).is_err());
    c.set_quorum(QuorumStatus::Lost);
    assert!(
        c.renew(
            d(2),
            second.claim_generation,
            t(1002),
            DurationMs::from_secs(1)
        )
        .is_err()
    );
    let mut c = ClaimCoordinator::anycast(r(1), BTreeSet::from([d(1), d(2)])).unwrap();
    c.set_quorum(QuorumStatus::Established);
    for holder in [d(1), d(2)] {
        let claim = c.acquire(holder, t(1), DurationMs::from_secs(1)).unwrap();
        c.decline(holder, claim.claim_generation, t(1)).unwrap();
    }
    assert!(c.exhausted());
    assert_eq!(
        c.acquire(d(1), t(1), DurationMs::from_secs(1))
            .unwrap_err()
            .outcome(),
        Outcome::NoWillingExecutor
    );
}
#[test]
fn retry_policy_is_deterministic_and_stops_at_poison_or_horizon() {
    let policy = RetryPolicy::webhook(100, 3).unwrap();
    let mut x = SeededRng::from_u64(1);
    let mut y = SeededRng::from_u64(1);
    for failures in 1..3 {
        assert_eq!(
            retry_after(policy, failures, t(1), t(1), &mut x).unwrap(),
            retry_after(policy, failures, t(1), t(1), &mut y).unwrap()
        );
    }
    assert!(matches!(
        retry_after(policy, 1, t(1), t(1), &mut x).unwrap(),
        RetryDecision::RetryAt(_)
    ));
    assert!(matches!(
        retry_after(policy, 2, t(1), t(1), &mut x).unwrap(),
        RetryDecision::RetryAt(_)
    ));
    assert_eq!(
        retry_after(policy, 3, t(1), t(1), &mut x).unwrap(),
        RetryDecision::Quarantine
    );
    let short = RetryPolicy {
        horizon: DurationMs::from_millis(1),
        ..policy
    };
    assert_eq!(
        retry_after(short, 1, t(2), t(1), &mut x).unwrap(),
        RetryDecision::DeadLetter
    );
}
#[test]
fn registers_cas_burn_fallback_latest_only_and_spend_limits() {
    let mut register =
        Register::with_history("plan", RegisterHistory::LatestOnly(BurnTrigger::AfterAck)).unwrap();
    register.write(Seq(1), vec![1], None).unwrap();
    register.write(Seq(2), vec![2], Some(Seq(1))).unwrap();
    assert_eq!(
        register
            .write(Seq(3), vec![3], Some(Seq(1)))
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(register.replacement_burns().count(), 1);
    register.burn(Seq(2)).unwrap();
    assert_eq!(register.current().unwrap().seq, Seq(1));
    // §6.13: the live fallback, not a burned newer historical write, is the CAS target.
    assert_eq!(
        register
            .write(Seq(3), vec![3], Some(Seq(2)))
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    register.write(Seq(3), vec![3], Some(Seq(1))).unwrap();

    let mut before = Register::new("deterministic");
    before.write(Seq(1), vec![1], None).unwrap();
    before.burn(Seq(1)).unwrap();
    assert_eq!(
        before
            .write(Seq(2), vec![2], Some(Seq(1)))
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert!(before.current().is_none());
    let mut after = Register::new("deterministic");
    after.write(Seq(1), vec![1], None).unwrap();
    after.write(Seq(2), vec![2], Some(Seq(1))).unwrap();
    after.burn(Seq(1)).unwrap();
    assert_eq!(after.current().unwrap().seq, Seq(2));

    let mut spend = SpendRegister::new(10);
    spend
        .reserve(Seq(1), Seq(0), 7, CustodianRole::Recipient)
        .unwrap();
    assert_eq!(
        spend
            .reserve(Seq(2), Seq(0), 7, CustodianRole::Recipient)
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(
        spend
            .reserve(Seq(2), Seq(1), 4, CustodianRole::Recipient)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    spend
        .reserve(Seq(2), Seq(1), 3, CustodianRole::Recipient)
        .unwrap();
    assert_eq!(spend.total(), 10);
    spend.reconcile_anchor(Seq(1));
    assert_eq!(spend.total(), 10);
    assert_eq!(spend.release_unresolved(Seq(2)).unwrap(), 3);
    assert_eq!(spend.total(), 7);
}
#[test]
fn repeated_succession_preserves_each_unresolved_spend() {
    let mut spend = SpendRegister::new(10);
    spend
        .reserve(Seq(1), Seq(0), 3, CustodianRole::Recipient)
        .unwrap();
    spend
        .reserve(Seq(2), Seq(1), 4, CustodianRole::Recipient)
        .unwrap();
    spend.reconcile_anchor(Seq(1));
    assert_eq!(spend.total(), 7);
    spend
        .reserve(Seq(2), Seq(1), 2, CustodianRole::Recipient)
        .unwrap();
    spend.reconcile_anchor(Seq(1));
    assert_eq!(spend.total(), 9);
    assert_eq!(spend.unresolved().count(), 2);
    assert_eq!(
        spend
            .reserve(Seq(2), Seq(1), 2, CustodianRole::Recipient)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(spend.release_unresolved(Seq(2)).unwrap(), 4);
    assert_eq!(spend.total(), 5);
    assert_eq!(spend.release_unresolved(Seq(2)).unwrap(), 2);
    assert_eq!(spend.total(), 3);
    assert_eq!(
        spend.release_unresolved(Seq(2)).unwrap_err().outcome(),
        Outcome::NotFound
    );
}
#[test]
fn budget_reservations_price_limits_ambiguity_and_slices() {
    let prices = Some(PriceTable {
        version: Generation(1),
        input_price: 2,
        output_price: 3,
    });
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(10),
            max_output: Some(5),
            provider_output_cap: true,
            tool_cost: Some(4),
        },
        prices,
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    assert_eq!(cost.amount(), 39);
    assert_eq!(cost.provider_output_limit(), 5);
    assert_eq!(
        defensible_maximum(
            CostInput {
                max_input: None,
                max_output: Some(5),
                provider_output_cap: false,
                tool_cost: None
            },
            prices,
            BudgetMode::Strict
        )
        .unwrap_err()
        .outcome(),
        Outcome::BudgetUnboundable
    );
    let mut root = BudgetLedger::new(
        budget(1),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        100,
        1,
    );
    let mut child = root.delegate_slice(budget(2), 60, 1).unwrap();
    let other = root.delegate_slice(budget(3), 40, 1).unwrap();
    assert!(root.delegate_slice(budget(4), 1, 1).is_err());
    child.reserve(a(1), effect(1), cost, Ok(()), t(1)).unwrap();
    assert_eq!(
        child
            .reserve(a(2), effect(2), cost, Ok(()), t(1))
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    child.settle_ambiguous(a(1)).unwrap();
    assert_eq!(child.headroom(), 21);
    assert!(root.rebalance(&mut child, 20).is_err());
    child.reconcile(a(1), 10).unwrap();
    assert_eq!(child.headroom(), 50);
    assert_eq!(other.headroom(), 40);
    let advisory = BudgetLedger::new(
        budget(9),
        BudgetMode::Strict,
        CredentialControl::Uncontrolled,
        0,
        1,
    );
    assert!(advisory.advisory());
    assert_eq!(advisory.self_reported_spend(), 0);
    let mut advisory = advisory;
    advisory.self_report(7).unwrap();
    assert_eq!(advisory.self_reported_spend(), 7);
    assert!(root.self_report(1).is_err());
}

proptest::proptest! {
 #[test]
 fn child_reservations_cannot_exceed_parent_ceiling(amounts in proptest::collection::vec(0u64..100,0..100)) {
  let mut root=BudgetLedger::new(budget(1),BudgetMode::Strict,CredentialControl::Controlled,100,100);
  let mut left=root.delegate_slice(budget(2),40,100).unwrap();let mut right=root.delegate_slice(budget(3),60,100).unwrap();
  for (i,amount) in amounts.into_iter().enumerate(){let c=defensible_maximum(CostInput{max_input:Some(0),max_output:Some(0),provider_output_cap:true,tool_cost:Some(amount)},Some(PriceTable{version:Generation(1),input_price:0,output_price:0}),BudgetMode::Strict).unwrap().unwrap();let child=if i%2==0{&mut left}else{&mut right};let _=child.reserve(a(i as u8),effect(i as u8),c,Ok(()),t(i as u64));}
  let (lr,ls,_)=left.totals();let (rr,rs,_)=right.totals();proptest::prop_assert!(lr+ls+rr+rs<=100);
 }

 #[test]
 fn retry_delay_stays_within_exponential_bound(failures in 1u32..4) {
  let policy = RetryPolicy::webhook(10, 10).unwrap();
  let mut rng = SeededRng::from_u64(99);
  let decision = retry_after(policy, failures, t(1), t(1), &mut rng).unwrap();
  if let RetryDecision::RetryAt(due) = decision {
   let exponential = policy.base.as_millis().saturating_mul(1u64 << (failures - 1));
   let bound = exponential.min(policy.cap.as_millis());
   proptest::prop_assert!(due.saturating_since(t(1)).as_millis() <= bound);
  }
 }
}

#[test]
fn locked_storage_projections_restore_dedup_scheduling_and_claim_generations() {
    let key = SendKey {
        sender_device: d(1),
        space: s(1),
        request: r(1),
        idempotency_key: IdempotencyKey([1; 16]),
    };
    let accepted = Acceptance {
        seq: Seq(9),
        generation: Generation(3),
        header_digest: m(9).header_digest,
        accepted_at: t(1),
    };
    let mut seq = Sequencer::from_stored(
        s(1),
        Generation(3),
        d(3),
        Seq(10),
        SequencerConfig::default(),
        vec![StoredAcceptance {
            key,
            accepted,
            scheduled: true,
        }],
    )
    .unwrap();
    seq.set_quorum(QuorumStatus::Established);
    assert_eq!(seq.next_seq(), Seq(10));
    assert_eq!(seq.scheduled().count(), 1);
    assert!(
        matches!(seq.accept(t(2),SendRequest{sender_device:key.sender_device,space:key.space,request:key.request,idempotency_key:key.idempotency_key,generation:Generation(3),holder:d(3),header_digest:accepted.header_digest}).unwrap(),SequencerDecision::Deduplicated(a) if a.seq==Seq(9))
    );
    let mut claims =
        ClaimCoordinator::from_stored(r(1), Generation(12), None, BTreeSet::new(), BTreeSet::new())
            .unwrap();
    claims.set_quorum(QuorumStatus::Established);
    let lease = claims
        .acquire(d(1), t(3), DurationMs::from_secs(1))
        .unwrap();
    assert_eq!(lease.claim_generation, Generation(13));
}

#[test]
fn budget_concurrency_slot_is_reusable_after_settlement() {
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
    let mut ledger = BudgetLedger::new(
        budget(1),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        100,
        1,
    );
    ledger.reserve(a(1), effect(1), cost, Ok(()), t(1)).unwrap();
    assert_eq!(ledger.headroom(), 90);
    assert_eq!(
        ledger
            .reserve(a(2), effect(2), cost, Ok(()), t(2))
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    ledger.settle(a(1), 10).unwrap();
    assert_eq!(
        ledger
            .reserve(a(2), effect(2), cost, Ok(()), t(3))
            .unwrap()
            .state,
        ReservationState::Reserved
    );
    assert_eq!(ledger.headroom(), 80);
}

#[test]
fn restored_budget_projection_keeps_ambiguous_charge() {
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(0),
            max_output: Some(0),
            provider_output_cap: true,
            tool_cost: Some(10),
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
    let mut ledger = BudgetLedger::new(
        budget(1),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        10,
        1,
    );
    ledger.reserve(a(1), effect(1), cost, Ok(()), t(1)).unwrap();
    ledger.settle_ambiguous(a(1)).unwrap();
    let restored = BudgetLedger::new(
        budget(1),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        10,
        1,
    )
    .restore_reservations(ledger.reservations().cloned().collect())
    .unwrap();
    assert_eq!(restored.headroom(), 0);
    assert_eq!(restored.totals(), (0, 10, 10));
}

#[test]
fn acceptance_tolerates_bounded_signer_skew_but_uses_sequenced_deadlines() {
    let now = t(1_000_000);
    let mut base = RequestLifecycle::submit(
        r(91),
        Generation(1),
        t(1),
        now.saturating_add(DurationMs::from_hours(1)),
    )
    .unwrap();
    base.apply(
        LifecycleEvent::OperationalClose {
            reason: CloseReason::Completed,
            at: now,
        },
        Ok(()),
    )
    .unwrap();
    let key = signer(91);
    for (at, allowed) in [
        (now.saturating_add(DurationMs::from_mins(4)), true),
        (
            now.saturating_add(DurationMs::from_mins(5))
                .saturating_add(DurationMs::from_millis(1)),
            false,
        ),
        (t(1), false),
    ] {
        let signed = Signed::sign(
            AcceptanceStatement {
                request: r(91),
                generation: Generation(1),
                authority: p(91),
                evidence: vec![AcceptanceEvidence::ArtifactHash([91; 32])],
                at,
            },
            &key,
        )
        .unwrap();
        let mut request = base.clone();
        let result = request.accept(
            signed,
            &key.verifying_key(),
            p(91),
            &BTreeSet::from([p(91)]),
            now,
        );
        assert_eq!(result.is_ok(), allowed);
        if allowed {
            assert_eq!(
                request.dispute_deadline(),
                Some(now.saturating_add(DISPUTE_WINDOW))
            );
        }
    }
}
