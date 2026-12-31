mod common;
use proptest::prelude::*;
use rtk_secrets::{CustodianId, ReleaseId, SliceId, budget::*, ledger::*};
use rtk_types::{DurationMs, HasOutcome, LineageId, Outcome, Param, Seq, Timestamp, defaults};
use std::collections::{BTreeMap, BTreeSet};

fn ledger() -> LeakageLedger {
    let mut l = LeakageLedger::new(LineageId::from_bytes([1; 16]), 128, 80, None).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l
}
#[test]
fn exact_fractional_charges_and_atomic_reservations() {
    let mut l = ledger();
    let charge = Charge::alphabet(3, 2).unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        charge,
    )
    .unwrap();
    assert_eq!(l.reserved_factor(), 6);
    let snapshot = rtk_codec::to_vec(&l).unwrap();
    let mut recovered: LeakageLedger = rtk_codec::from_slice(&snapshot).unwrap();
    assert!(
        !recovered
            .reserve(
                ReleaseId([1; 16]),
                SliceId([1; 16]),
                CustodianId([1; 32]),
                charge
            )
            .unwrap()
    );
    recovered.consume(ReleaseId([1; 16])).unwrap();
    recovered.consume(ReleaseId([1; 16])).unwrap();
    assert_eq!(recovered.spent_factor(), 6);
    assert_eq!(recovered.spent_bits(), 6f64.log2());
    assert!(
        recovered
            .reserve(
                ReleaseId([1; 16]),
                SliceId([1; 16]),
                CustodianId([1; 32]),
                Charge::bits(3).unwrap()
            )
            .is_err()
    );
}
#[test]
fn lowering_h_pauses_until_reservations_resolve_and_slices_shrink() {
    let mut l = ledger();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(10).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    l.reserve(
        ReleaseId([2; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(20).unwrap(),
    )
    .unwrap();
    l.register_non_independent(100).unwrap();
    assert_eq!(l.cap(), 20);
    assert_eq!(
        l.consume(ReleaseId([2; 16])).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::QL
        }
    );
    assert_eq!(l.status(), LedgerStatus::Paused);
    l.cancel_unobserved(ReleaseId([2; 16])).unwrap();
    // The last open reservation ends the pause, and the slice has shrunk with the cap.
    assert_eq!(l.status(), LedgerStatus::Active);
    assert_eq!(l.slice_cap(SliceId([1; 16])), Some(20));
    let (slice, owner) = (SliceId([1; 16]), CustodianId([1; 32]));
    l.can_reserve(slice, owner, Charge::bits(10).unwrap())
        .unwrap();
    assert!(
        l.can_reserve(slice, owner, Charge::bits(11).unwrap())
            .is_err()
    );
    l.revise_entropy_down(85).unwrap();
    assert_eq!(l.status(), LedgerStatus::Unavailable);
    assert_eq!(l.spent_bits(), 10.0);
    assert_eq!(l.recovery_probability(), 2f64.powi(-75));
    assert!(
        l.can_reserve(slice, owner, Charge::bits(1).unwrap())
            .is_err()
    );
}
#[test]
fn a_lowered_cap_resolves_what_was_open_and_leaves_relayed_bits_alone() {
    let (own, owner) = (SliceId([1; 16]), CustodianId([1; 32]));
    let mut l = ledger();
    l.transfer(own, owner, SliceId([2; 16]), CustodianId([2; 32]), 12)
        .unwrap();
    let small = ReleaseId([1; 16]);
    let large = ReleaseId([2; 16]);
    l.reserve(small, own, owner, Charge::bits(2).unwrap())
        .unwrap();
    l.reserve(large, own, owner, Charge::bits(20).unwrap())
        .unwrap();
    l.lower_cap(16).unwrap();
    assert_eq!(l.status(), LedgerStatus::Paused);
    l.consume(small).unwrap();
    assert!(l.consume(large).is_err());
    // Its observation is kept back; the charge takes what is left and the pause ends.
    l.settle(large).unwrap();
    assert_eq!(l.spent_bits(), 16.0);
    assert!(l.can_reserve(own, owner, Charge::bits(1).unwrap()).is_err());

    let mut l = ledger();
    l.transfer(own, owner, SliceId([2; 16]), CustodianId([2; 32]), 12)
        .unwrap();
    l.lower_cap(16).unwrap();
    assert_eq!(l.status(), LedgerStatus::Active);
    assert_eq!(l.slice_cap(SliceId([2; 16])), Some(12));
    assert_eq!(l.slice_cap(own), Some(4));
    l.lower_cap(10).unwrap();
    assert_eq!(l.status(), LedgerStatus::Paused);
}
#[test]
fn rotation_and_cap_can_never_mint_budget() {
    let mut l = ledger();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(48).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    l.register_non_independent(128).unwrap();
    assert!(l.register_non_independent(127).is_err());
    assert!(l.lower_cap(49).is_err());
    assert!(l.lower_cap(47).is_err());
    assert!(
        l.can_reserve(
            SliceId([1; 16]),
            CustodianId([1; 32]),
            Charge::bits(1).unwrap()
        )
        .is_err()
    );
}
#[test]
fn tier_l_and_zero_budget_refusals() {
    assert_eq!(import_entropy(Some(256), Some(20)), 20);
    assert_eq!(import_entropy(Some(128), None), 0);
    let mut l = LeakageLedger::new(LineageId::from_bytes([3; 16]), 20, 80, None).unwrap();
    assert_eq!(
        l.require_veiled().unwrap_err().outcome(),
        Outcome::SecretBudgetZeroVeiledRefused
    );
    // N_try = 5: five comparisons, each of one candidate, and the sixth is refused. Using them up
    // does not end them: the fifth, once admitted, is still made.
    for _ in 0..5 {
        l.candidate_comparison().unwrap();
    }
    assert!(!l.candidate_comparisons_ended());
    assert_eq!(
        l.candidate_comparison().unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::NTry
        }
    );
    assert!(l.set_candidate_limit(6).is_err());
    l.set_candidate_limit(1).unwrap();
    let mut restored: LeakageLedger =
        rtk_codec::from_slice(&rtk_codec::to_vec(&l).unwrap()).unwrap();
    assert_eq!(
        restored.candidate_comparison().unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::NTry
        }
    );
    // Ending a Tier L lineage's comparisons (a match, or a detected restore) survives its
    // snapshot and refuses the comparison its count would still allow; a Tier H lineage has none
    // to end.
    let mut ended = LeakageLedger::new(LineageId::from_bytes([4; 16]), 20, 80, None).unwrap();
    ended.candidate_comparison().unwrap();
    ended.end_candidate_comparisons();
    let mut ended: LeakageLedger =
        rtk_codec::from_slice(&rtk_codec::to_vec(&ended).unwrap()).unwrap();
    assert!(ended.candidate_comparisons_ended());
    assert!(ended.candidate_comparison().is_err());
    let mut high = LeakageLedger::new(LineageId::from_bytes([5; 16]), 128, 80, None).unwrap();
    high.end_candidate_comparisons();
    assert!(!high.candidate_comparisons_ended());
    assert!(LeakageLedger::new(l.id(), 128, 63, None).is_err());
    assert!(LeakageLedger::new(l.id(), 128, 80, Some(49)).is_err());
    assert_eq!(tier(80, 80), Tier::M);
    assert_eq!(tier(128, 80), Tier::H);
}

fn counted(mode: BudgetMode) -> CountBudget {
    CountBudget::new(
        &BudgetPolicy {
            carry: None,
            grown: None,
            mode,
            count: Some(4),
            slices: if mode == BudgetMode::Partitioned {
                vec![SliceGrant {
                    id: SliceId([1; 16]),
                    custodian: CustodianId([1; 32]),
                    size: 4,
                }]
            } else {
                vec![]
            },
        },
        BTreeSet::from([CustodianId([1; 32])]),
    )
    .unwrap()
}
/// §7.11 zero-trust table, "two-signer for large use-count top-ups": what one signature added since
/// the last addition with two never comes to more than the secret was first given.
#[test]
fn small_additions_sum_up_to_one_that_needs_a_second_signature() {
    let custodian = CustodianId([1; 32]);
    let mut budget = BudgetPolicy {
        mode: BudgetMode::Partitioned,
        count: Some(10),
        slices: vec![SliceGrant {
            id: SliceId([1; 16]),
            custodian,
            size: 10,
        }],
        carry: None,
        grown: None,
    };
    let recipients = BTreeSet::from([custodian]);
    // Added, then the uses one signature added since, and those that need a second.
    for (added, alone, seconded) in [
        (6, 6, 0),
        (4, 10, 0),
        (0, 10, 0),
        (1, 0, 1),
        (10, 10, 0),
        (11, 0, 11),
    ] {
        let before = budget.clone();
        budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), before.slices[0].size)]));
        budget.count = before.count.map(|count| count + added);
        budget.slices[0].size += added;
        budget.grown = before.grow(added).unwrap();
        let grown = budget.grown.unwrap();
        assert_eq!(
            (grown.first, grown.alone, grown.seconded),
            (10, alone, seconded)
        );
        budget.validate(&recipients).unwrap();
        budget.follows(&before).unwrap();
        if added != 0 {
            let mut hidden = budget.clone();
            hidden.grown = before.grown;
            assert!(hidden.follows(&before).is_err());
        }
    }
    budget.carry = None;
    assert!(
        budget.validate(&recipients).is_err(),
        "a fresh count adds nothing"
    );
}

#[test]
fn partitioned_transfer_exact_decrements_and_restore() {
    let mut b = counted(BudgetMode::Partitioned);
    b.spend_partitioned(CustodianId([1; 32]), SliceId([1; 16]))
        .unwrap();
    b.transfer(
        CustodianId([1; 32]),
        SliceId([1; 16]),
        SliceGrant {
            id: SliceId([2; 16]),
            custodian: CustodianId([2; 32]),
            size: 2,
        },
    )
    .unwrap();
    assert_eq!(b.remaining(CustodianId([1; 32])), Some(1));
    assert_eq!(b.remaining(CustodianId([2; 32])), Some(2));
    assert!(
        b.spend_partitioned(CustodianId([1; 32]), SliceId([2; 16]))
            .is_err()
    );
    for _ in 0..2 {
        b.spend_partitioned(CustodianId([2; 32]), SliceId([2; 16]))
            .unwrap();
    }
    assert_eq!(
        b.spend_partitioned(CustodianId([2; 32]), SliceId([2; 16]))
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    b.discard_restored_slices(CustodianId([1; 32]));
    assert_eq!(b.remaining(CustodianId([1; 32])), Some(0));
    assert!(!b.backup_allowed());
}
#[test]
fn invalid_recipient_and_nonadvancing_sequence_preserve_the_spend_register() {
    let mut p = common::policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(3),
        slices: vec![],
    };
    let mut register = SpendRegister::new(&p).unwrap();
    let recipient = CustodianId([1; 32]);
    register
        .reserve(recipient, [1; 32], None, Seq(10), 1, true)
        .unwrap();
    let before = rtk_codec::to_vec(&register).unwrap();
    for (who, seq, expected) in [
        (
            CustodianId([77; 32]),
            11,
            Outcome::SecretUseDenied { reason: None },
        ),
        (recipient, 10, Outcome::CasConflict),
        (recipient, 9, Outcome::CasConflict),
    ] {
        assert_eq!(
            register
                .reserve(who, [2; 32], Some(Seq(10)), Seq(seq), 1, true)
                .unwrap_err()
                .outcome(),
            expected
        );
        assert_eq!(rtk_codec::to_vec(&register).unwrap(), before);
    }
    register
        .reserve(recipient, [2; 32], Some(Seq(10)), Seq(11), 2, true)
        .unwrap();
    assert_eq!(register.remaining(), 0);
}

#[test]
fn sequenced_cas_last_slot_offline_and_duplicate_evidence() {
    let mut p = common::policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(4),
        slices: vec![],
    };
    let mut b = SpendRegister::new(&p).unwrap();
    assert_eq!(
        b.reserve(CustodianId([1; 32]), [1; 32], None, Seq(1), 1, false)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    let stamp = b
        .reserve(CustodianId([1; 32]), [1; 32], None, Seq(1), 4, true)
        .unwrap();
    assert_eq!(
        b.reserve(CustodianId([1; 32]), [1; 32], None, Seq(2), 1, true)
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(
        b.reserve(CustodianId([1; 32]), [1; 32], Some(Seq(1)), Seq(2), 1, true)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(b.remaining(), 0);
    let stamp = stamp.stamp();
    let mut audit = SpendAudit::default();
    audit.observe(stamp).unwrap();
    assert_eq!(
        audit.observe(stamp).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}
#[test]
fn sliding_rates_and_revocation_freshness() {
    let rate = Rate {
        count: 2,
        per: DurationMs::from_mins(1),
    };
    assert_eq!(rate.aggregate(3).unwrap().count, 6);
    // Two uses a minute and five an hour, at three custodians: 125 an hour each.
    let hourly = Rate {
        count: 5,
        per: DurationMs::from_hours(1),
    };
    assert_eq!(
        Rate::total([Some(rate), Some(hourly)], 3).unwrap(),
        Some(Rate {
            count: 375,
            per: DurationMs::from_hours(1),
        })
    );
    assert_eq!(Rate::total([Some(rate), None], 3).unwrap(), None);
    assert_eq!(Rate::total([], 3).unwrap(), None);
    let mut w = RateWindow::default();
    w.admit(rate, Timestamp::from_millis(0)).unwrap();
    w.admit(rate, Timestamp::from_millis(1)).unwrap();
    let refusal = w
        .admit(rate, Timestamp::from_millis(59_999))
        .unwrap_err()
        .outcome();
    assert_eq!(refusal.to_string(), "secret-use-denied: rate-limit");
    assert_eq!(
        "secret-use-denied: rate-limit".parse::<Outcome>().unwrap(),
        refusal
    );
    w.admit(rate, Timestamp::from_millis(60_000)).unwrap();
    // The window is full, whatever time a use names.
    assert!(w.admit(rate, Timestamp::from_millis(0)).is_err());
    // Two uses arrive in the other order: both count, and both from the later time on.
    let mut w = RateWindow::default();
    w.admit(rate, Timestamp::from_millis(5)).unwrap();
    w.admit(rate, Timestamp::from_millis(3)).unwrap();
    assert!(w.admit(rate, Timestamp::from_millis(60_004)).is_err());
    w.admit(rate, Timestamp::from_millis(60_005)).unwrap();
    check_freshness(
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(300_000),
        defaults::REVOCATION_FEED_FRESHNESS,
    )
    .unwrap();
    // The custodian's clock may be a minute behind that of the machine it serves.
    let dated = |ahead| {
        check_freshness(
            Timestamp::from_millis(ahead),
            Timestamp::UNIX_EPOCH,
            defaults::REVOCATION_FEED_FRESHNESS,
        )
    };
    dated(60_000).unwrap();
    assert_eq!(
        dated(60_001).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        check_freshness(
            Timestamp::UNIX_EPOCH,
            Timestamp::from_millis(300_001),
            defaults::REVOCATION_FEED_FRESHNESS
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyInputStale
    );
    assert!(
        check_freshness(
            Timestamp::UNIX_EPOCH,
            Timestamp::UNIX_EPOCH,
            DurationMs::from_mins(16)
        )
        .is_err()
    );
}
proptest! {
    #[test]
    fn slices_relays_and_reservations_never_overspend(ops in prop::collection::vec((0u8..3,1u32..8),1..150)) {
        let mut l=ledger();
        l.transfer(SliceId([1;16]),CustodianId([1;32]),SliceId([2;16]),CustodianId([2;32]),24).unwrap();
        let mut old_cap=l.cap();
        for (i,(which,bits)) in ops.into_iter().enumerate() {
            let c=(which%2)+1;
            let mut id=[0;16]; id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            if which==2 {
                let _=l.lower_cap(bits+24);
            } else if l.reserve(ReleaseId(id),SliceId([c;16]),CustodianId([c;32]),Charge::bits(bits).unwrap()).is_ok() {let _=l.consume(ReleaseId(id));}
            prop_assert!(l.cap()<=old_cap); old_cap=l.cap();
            prop_assert!(l.spent_factor() as u128 * l.reserved_factor() as u128 <= 1u128<<l.cap());
        }
    }
    #[test]
    fn charge_parser_rejects_untrusted_sizes(bytes in prop::collection::vec(any::<u8>(),0..100)) {
        if let Ok(c)=rtk_codec::from_slice::<Charge>(&bytes) {prop_assert!((1..=1u64<<48).contains(&c.factor()));}
    }
}

#[test]
fn malformed_ledger_snapshot_cannot_zero_counters_or_expand_caps() {
    let good = rtk_codec::to_vec(&ledger()).unwrap();
    for (field, replacement) in [(b"spent".as_slice(), 0u8), (b"cap".as_slice(), 64)] {
        let mut bytes = good.clone();
        let offset = bytes.windows(field.len()).position(|w| w == field).unwrap() + field.len();
        bytes[offset] = replacement;
        assert!(rtk_codec::from_slice::<LeakageLedger>(&bytes).is_err());
    }
}
proptest! {
    #[test]
    fn ledger_parser_preserves_security_invariants(mutations in prop::collection::vec((any::<usize>(),any::<u8>()),0..15)) {
        let mut bytes=rtk_codec::to_vec(&ledger()).unwrap();
        for (at,value) in mutations {let n=bytes.len();bytes[at%n]=value;}
        if let Ok(mut l)=rtk_codec::from_slice::<LeakageLedger>(&bytes) {
            prop_assert!(l.cap()<=48);
            prop_assert!((1..=1u64<<48).contains(&l.spent_factor()));
            let _=l.require_veiled();let _=l.candidate_comparison();
            let _=l.reserve(ReleaseId([90;16]),SliceId([1;16]),CustodianId([1;32]),Charge::bits(48).unwrap());
        }
    }
}

#[test]
fn audit_detects_overlapping_multi_use_sequenced_transfers() {
    let mut audit = SpendAudit::default();
    audit
        .observe(SpendStamp::Sequenced {
            slot: 0,
            seq: Seq(1),
            uses: 4,
        })
        .unwrap();
    assert!(
        audit
            .observe(SpendStamp::Sequenced {
                slot: 2,
                seq: Seq(2),
                uses: 3
            })
            .is_err()
    );
    assert!(audit.contradicted());
}

#[test]
fn lowering_cap_while_paused_preserves_creator_limit_and_terminality() {
    let mut l = ledger();
    l.lower_cap(12).unwrap();
    l.lower_cap(10).unwrap();
    l.register_non_independent(110).unwrap();
    assert_eq!(l.cap(), 10);
    assert_eq!(l.slice_cap(SliceId([1; 16])), Some(10));
    assert!(
        l.can_reserve(
            SliceId([1; 16]),
            CustodianId([1; 32]),
            Charge::bits(11).unwrap()
        )
        .is_err()
    );
    l.freeze().unwrap();
    l.lower_cap(8).unwrap();
    assert_eq!(l.status(), LedgerStatus::Frozen);
}

#[test]
fn veiled_at_margin_or_exhausted_cap_is_refused() {
    let margin = LeakageLedger::new(LineageId::from_bytes([1; 16]), 80, 80, None).unwrap();
    assert_eq!(margin.tier(), Tier::M);
    assert_eq!(
        margin.require_veiled().unwrap_err().outcome(),
        Outcome::SecretBudgetZeroVeiledRefused
    );
    let mut l = ledger();
    l.require_veiled().unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(48).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    assert_eq!(
        l.require_veiled().unwrap_err().outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(
        l.can_reserve(
            SliceId([1; 16]),
            CustodianId([1; 32]),
            Charge::bits(1).unwrap()
        )
        .unwrap_err()
        .outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(
        l.allocate(SliceId([2; 16]), CustodianId([2; 32]), 1)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(
        l.transfer(
            SliceId([1; 16]),
            CustodianId([1; 32]),
            SliceId([2; 16]),
            CustodianId([2; 32]),
            1
        )
        .unwrap_err()
        .outcome(),
        Outcome::SecretBudgetExhausted
    );
}

#[test]
fn repeated_partitioned_ordinal_contradicts_even_across_restored_audit() {
    let mut audit = SpendAudit::default();
    let stamp = SpendStamp::Partitioned {
        slice: SliceId([1; 16]),
        ordinal: 1,
    };
    audit.observe(stamp).unwrap();
    audit
        .observe(SpendStamp::Partitioned {
            slice: SliceId([2; 16]),
            ordinal: 1,
        })
        .unwrap();
    let mut restored: SpendAudit =
        rtk_codec::from_slice(&rtk_codec::to_vec(&audit).unwrap()).unwrap();
    assert!(restored.observe(stamp).is_err());
    assert!(restored.contradicted());
}
