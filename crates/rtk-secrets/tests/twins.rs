mod common;
use common::*;
use proptest::prelude::*;
use rtk_secrets::{ledger::*, twin::*, *};
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};
fn setup() -> (TwinGate, BTreeMap<LineageId, LeakageLedger>, TwinCharge) {
    let first = ledger();
    let mut second = LeakageLedger::new(LineageId::from_bytes([2; 16]), 128, 80, None).unwrap();
    second
        .allocate(SliceId([2; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    let pair = TwinMetadata {
        primary: first.id(),
        twin: second.id(),
        twin_version: VersionId([2; 16]),
        same_principal: true,
        same_issuer_scope: true,
        distinct_fingerprints: true,
        independent_minting: true,
    };
    let schema = ProjectionSchema {
        fields: BTreeMap::from([
            (
                "status".into(),
                FieldRule::Compared {
                    bound: CollisionBound::NearUniform { bits: 1 },
                },
            ),
            ("request_id".into(), FieldRule::Volatile),
            ("hint".into(), FieldRule::SecretDerived),
        ]),
        max_field_bytes: 256,
    };
    let gate = TwinGate::arm(pair, "acme".into(), "get".into(), principal(2), schema).unwrap();
    (
        gate,
        BTreeMap::from([(first.id(), first), (second.id(), second)]),
        TwinCharge {
            release: ReleaseId([1; 16]),
            primary_slice: SliceId([1; 16]),
            twin_slice: SliceId([2; 16]),
            custodian: CustodianId([1; 32]),
        },
    )
}
fn projection(status: &[u8]) -> Projection<'_> {
    Projection {
        fields: BTreeMap::from([
            ("status".into(), status),
            ("request_id".into(), b"variable".as_slice()),
            ("hint".into(), b"hidden".as_slice()),
        ]),
    }
}
#[test]
fn appendix_g_reads_review_miss_and_reflection_escalation() {
    let (mut g, mut ledgers, mut charge) = setup();
    let mut review = ReflectionBook::default();
    for i in 1..=100 {
        charge.release = ReleaseId([i; 16]);
        g.prepare(&charge, &mut ledgers).unwrap();
        let r = g
            .compare(
                &projection(b"ok"),
                &projection(b"ok"),
                &BTreeMap::new(),
                &charge,
                &mut ledgers,
                &mut review,
            )
            .unwrap();
        assert_eq!(
            r,
            TwinDecision::Release {
                fields: BTreeSet::from(["status".into()]),
                identifier_charge: Charge::bits(0).unwrap()
            }
        );
    }
    assert!(ledgers.values().all(|l| l.spent_bits() == 0.0));
    charge.release = ReleaseId([101; 16]);
    g.prepare(&charge, &mut ledgers).unwrap();
    assert_eq!(
        g.compare(
            &projection(b"match"),
            &projection(b"no-match"),
            &BTreeMap::new(),
            &charge,
            &mut ledgers,
            &mut review
        )
        .unwrap(),
        TwinDecision::Reissue
    );
    assert!(matches!(
        g.compare(
            &projection(b"match"),
            &projection(b"no-match"),
            &BTreeMap::new(),
            &charge,
            &mut ledgers,
            &mut review
        )
        .unwrap(),
        TwinDecision::Quarantined {
            event: ReflectionEvent::Suspected,
            ..
        }
    ));
    assert!(ledgers.values().all(|l| l.spent_bits() == 1.0));
    assert!(g.fallback());
    assert_eq!(g.dropped(), &BTreeSet::from(["status".to_owned()]));
    assert!(!review.is_quarantined("acme"));
    let independent = BTreeSet::from([principal(2), principal(3)]);
    assert_eq!(
        review.review(
            "acme",
            "status",
            Baseline::ValueRotationChanged,
            true,
            &independent
        ),
        Escalation::HumanReviewAlarm
    );
    review.record_suspected("acme", "status", principal(3));
    assert_eq!(
        review.review(
            "acme",
            "status",
            Baseline::RecurringPerKeyAlphabet,
            true,
            &independent
        ),
        Escalation::BenignDrop
    );
    assert!(!review.is_quarantined("acme"));
    assert_eq!(
        review.review(
            "acme",
            "status",
            Baseline::ValueRotationChanged,
            true,
            &independent
        ),
        Escalation::AdapterQuarantined
    );
    assert!(review.is_quarantined("acme"));
}
#[test]
fn twin_arming_and_identifier_scheme_refusals() {
    let first = LineageId::from_bytes([1; 16]);
    let mut pair = TwinMetadata {
        primary: first,
        twin: first,
        twin_version: VersionId([2; 16]),
        same_principal: true,
        same_issuer_scope: true,
        distinct_fingerprints: true,
        independent_minting: true,
    };
    assert_eq!(
        pair.validate().unwrap_err().outcome(),
        Outcome::TwinNotDistinct
    );
    pair.twin = LineageId::from_bytes([2; 16]);
    pair.independent_minting = false;
    assert_eq!(
        pair.validate().unwrap_err().outcome(),
        Outcome::TwinNotIndependent
    );
    pair.independent_minting = true;
    let (mut g, mut ls, c) = setup();
    let mut review = ReflectionBook::default();
    let invalid = Projection {
        fields: BTreeMap::new(),
    };
    assert!(
        g.compare(
            &invalid,
            &projection(b"ok"),
            &BTreeMap::new(),
            &c,
            &mut ls,
            &mut review
        )
        .is_err()
    );
    let schema = ProjectionSchema {
        fields: BTreeMap::from([
            (
                "status".into(),
                FieldRule::Compared {
                    bound: CollisionBound::NearUniform { bits: 1 },
                },
            ),
            (
                "id".into(),
                FieldRule::Identifier {
                    scheme: IdentifierScheme::UuidV4,
                    capacity: Charge::bits(2).unwrap(),
                },
            ),
        ]),
        max_field_bytes: 128,
    };
    let mut g = TwinGate::arm(pair, "acme".into(), "get".into(), principal(2), schema).unwrap();
    let a = Projection {
        fields: BTreeMap::from([
            ("status".into(), b"ok".as_slice()),
            (
                "id".into(),
                b"550e8400-e29b-41d4-a716-446655440000".as_slice(),
            ),
        ]),
    };
    let b = Projection {
        fields: BTreeMap::from([
            ("status".into(), b"ok".as_slice()),
            (
                "id".into(),
                b"550e8400-e29b-41d4-a716-446655440001".as_slice(),
            ),
        ]),
    };
    g.prepare(&c, &mut ls).unwrap();
    let result = g
        .compare(&a, &b, &BTreeMap::new(), &c, &mut ls, &mut review)
        .unwrap();
    assert!(
        matches!(result,TwinDecision::Release{identifier_charge,..} if identifier_charge.factor()==4)
    );
    assert_eq!(ls[&first].spent_bits(), 2.0);
}
proptest! {
 #[test]
 fn identifier_parser_releases_only_canonical_declared_values(
     bytes in prop_oneof![prop::collection::vec(any::<u8>(), 0..140), (0u64..2000).prop_map(|n| n.to_string().into_bytes())],
     scheme in 0u8..3,
 ) {
     let (_, mut ledgers, charge) = setup();
     let rule = match scheme {
         0 => IdentifierScheme::MonotonicInteger { maximum: 1000 },
         1 => IdentifierScheme::Timestamp { minimum: 10, maximum: 1000 },
         _ => IdentifierScheme::Recomputed,
     };
     let schema = ProjectionSchema {
         fields: BTreeMap::from([
             ("status".into(), FieldRule::Compared { bound: CollisionBound::NearUniform { bits: 1 } }),
             ("id".into(), FieldRule::Identifier { scheme: rule, capacity: Charge::bits(0).unwrap() }),
         ]),
         max_field_bytes: 128,
     };
     let mut gate = TwinGate::arm(TwinMetadata {
         primary: LineageId::from_bytes([1; 16]), twin: LineageId::from_bytes([2; 16]), twin_version: VersionId([2; 16]),
         same_principal: true, same_issuer_scope: true, distinct_fingerprints: true, independent_minting: true,
     }, "acme".into(), "get".into(), principal(2), schema).unwrap();
     gate.prepare(&charge, &mut ledgers).unwrap();
     let primary = Projection { fields: BTreeMap::from([("status".into(), b"ok".as_slice()), ("id".into(), bytes.as_slice())]) };
     let twin = Projection { fields: BTreeMap::from([("status".into(), b"ok".as_slice()), ("id".into(), b"public".as_slice())]) };
     let result = gate.compare(&primary, &twin, &BTreeMap::from([("id".into(), b"public".to_vec())]),
         &charge, &mut ledgers, &mut ReflectionBook::default());
     if bytes.len() > 128 {
         // Refused for one of the two only: a difference.
         prop_assert_eq!(result.unwrap(), TwinDecision::Reissue);
     } else {
         let TwinDecision::Release { fields, .. } = result.unwrap() else { prop_assert!(false); return Ok(()); };
         let expected = if scheme == 2 {
             bytes == b"public"
         } else {
             std::str::from_utf8(&bytes).ok().and_then(|s| s.parse::<u64>().ok())
                 .is_some_and(|n| n <= 1000 && (scheme == 0 || n >= 10) && n.to_string().as_bytes() == bytes)
         };
         prop_assert_eq!(fields.contains("id"), expected);
     }
 }
}

#[test]
fn appendix_g_ten_thousand_independent_pairs_quarantine_geometrically() {
    use rtk_crypto::rand_core::RngCore;
    let mut rng = rtk_crypto::SeededRng::from_u64(7654);
    let trials = 10_000u32;
    let mut survival = [0u32; 10];
    let mut total = 0u64;
    for _ in 0..trials {
        let x = rng.next_u64();
        let y = rng.next_u64();
        let (mut gate, mut ledgers, mut charge) = setup();
        let mut review = ReflectionBook::default();
        let mut learned = 0u32;
        for bit in 0..63 {
            charge.release = ReleaseId([bit + 1; 16]);
            gate.prepare(&charge, &mut ledgers).unwrap();
            let a = if x & (1u64 << bit) == 0 { b"0" } else { b"1" };
            let b = if y & (1u64 << bit) == 0 { b"0" } else { b"1" };
            let result = gate
                .compare(
                    &projection(a),
                    &projection(b),
                    &BTreeMap::new(),
                    &charge,
                    &mut ledgers,
                    &mut review,
                )
                .unwrap();
            if result == TwinDecision::Reissue {
                assert!(matches!(
                    gate.compare(
                        &projection(a),
                        &projection(b),
                        &BTreeMap::new(),
                        &charge,
                        &mut ledgers,
                        &mut review
                    )
                    .unwrap(),
                    TwinDecision::Quarantined { .. }
                ));
                break;
            }
            learned += 1;
        }
        total += learned as u64;
        for (i, n) in survival.iter_mut().enumerate() {
            if learned as usize > i {
                *n += 1;
            }
        }
    }
    assert!((total as f64 / trials as f64 - 1.0).abs() < 0.06);
    for (i, count) in survival.iter().enumerate() {
        let p = 2f64.powi(-((i + 1) as i32));
        let observed = *count as f64 / trials as f64;
        let tolerance = 6.0 * (p * (1.0 - p) / trials as f64).sqrt() + 1.0 / trials as f64;
        assert!(
            (observed - p).abs() < tolerance,
            "m={} observed={observed}, expected={p}",
            i + 1
        );
    }
}

#[test]
fn prepared_twin_call_survives_restart_and_refunds_only_explicit_unobserved_abort() {
    let (mut gate, mut ledgers, mut charge) = setup();
    gate.prepare(&charge, &mut ledgers).unwrap();
    assert!(ledgers.values().all(|l| l.reserved_factor() == 2));
    let bytes = rtk_codec::to_vec(&gate).unwrap();
    let mut recovered: TwinGate = rtk_codec::from_slice(&bytes).unwrap();
    assert!(recovered.prepare(&charge, &mut ledgers).is_err());
    recovered.abort_unobserved(&mut ledgers).unwrap();
    assert_eq!(recovered.completed_releases(), 1);
    assert!(ledgers.values().all(|l| l.reserved_factor() == 1));
    assert!(recovered.prepare(&charge, &mut ledgers).is_err());
    charge.release = ReleaseId([2; 16]);
    recovered.prepare(&charge, &mut ledgers).unwrap();
}

#[test]
fn exhausted_twin_alarm_budget_refuses_before_request_with_budget_outcome() {
    let (mut gate, mut ledgers, charge) = setup();
    let first = ledgers.get_mut(&LineageId::from_bytes([1; 16])).unwrap();
    first
        .reserve(
            ReleaseId([9; 16]),
            charge.primary_slice,
            charge.custodian,
            Charge::bits(48).unwrap(),
        )
        .unwrap();
    first.consume(ReleaseId([9; 16])).unwrap();
    assert_eq!(
        gate.prepare(&charge, &mut ledgers).unwrap_err().outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert!(!ledgers.values().any(LeakageLedger::has_open_reservations));
}

#[test]
fn twin_alarm_debit_and_quarantine_share_the_v_authorized_snapshot() {
    use rtk_secrets::epoch::*;
    let (mut gate, mut ledgers, charge) = setup();
    let mut reflection = ReflectionBook::default();
    let mut v = VerifierState::new(set()).unwrap();
    let mut anchor = AnchorGuard::new(AnchoredHead {
        epoch: v.epoch(),
        sequence: Seq(0),
        digest: [0; 32],
        fencing: 1,
    });
    gate.prepare(&charge, &mut ledgers).unwrap();
    let reserved = rtk_codec::to_vec(&(&gate, &ledgers, &reflection)).unwrap();
    anchor_snapshot(&mut anchor, &mut v, &reserved, 1);
    assert_eq!(
        gate.compare(
            &projection(b"yes"),
            &projection(b"no"),
            &BTreeMap::new(),
            &charge,
            &mut ledgers,
            &mut reflection
        )
        .unwrap(),
        TwinDecision::Reissue
    );
    assert!(matches!(
        gate.compare(
            &projection(b"yes"),
            &projection(b"no"),
            &BTreeMap::new(),
            &charge,
            &mut ledgers,
            &mut reflection
        )
        .unwrap(),
        TwinDecision::Quarantined { .. }
    ));
    let bytes = rtk_codec::to_vec(&(&gate, &ledgers, &reflection)).unwrap();
    anchor_snapshot(&mut anchor, &mut v, &bytes, 2);
    let (restored, charged, _): (TwinGate, BTreeMap<LineageId, LeakageLedger>, ReflectionBook) =
        rtk_codec::from_slice(&bytes).unwrap();
    assert!(restored.fallback());
    assert!(charged.values().all(|l| l.spent_bits() == 1.0));
}

#[test]
fn appendix_h_adaptive_bit_queries_stop_at_the_first_real_twin_mismatch() {
    let mut survivors = [0u32; 4];
    for primary in 0u8..16 {
        for twin in 0u8..16 {
            let (mut gate, mut ledgers, mut charge) = setup();
            let mut reflection = ReflectionBook::default();
            let mut positions = vec![0, 1, 2, 3];
            let mut last = 0;
            for (step, survived) in survivors.iter_mut().enumerate() {
                // The next requested bit depends on the released transcript. Each f
                // is deterministic in the request and the one credential it sees.
                let index = if last == 0 { 0 } else { positions.len() - 1 };
                let position = positions.remove(index);
                let a = [(primary >> position) & 1];
                let b = [(twin >> position) & 1];
                charge.release = ReleaseId([(step + 1) as u8; 16]);
                gate.prepare(&charge, &mut ledgers).unwrap();
                match gate
                    .compare(
                        &projection(&a),
                        &projection(&b),
                        &BTreeMap::new(),
                        &charge,
                        &mut ledgers,
                        &mut reflection,
                    )
                    .unwrap()
                {
                    TwinDecision::Release { fields, .. } => {
                        assert!(fields.contains("status"));
                        assert_eq!(a, b);
                        *survived += 1;
                        last = a[0];
                    }
                    TwinDecision::Reissue => {
                        assert!(matches!(
                            gate.compare(
                                &projection(&a),
                                &projection(&b),
                                &BTreeMap::new(),
                                &charge,
                                &mut ledgers,
                                &mut reflection
                            )
                            .unwrap(),
                            TwinDecision::Quarantined { .. }
                        ));
                        assert!(gate.fallback());
                        break;
                    }
                    _ => panic!("unexpected first comparison decision"),
                }
            }
        }
    }
    for (step, survivors) in survivors.into_iter().enumerate() {
        assert_eq!(
            f64::from(survivors) / 256.0,
            CollisionBound::NearUniform { bits: 1 }.successive((step + 1) as u32)
        );
    }
}

#[test]
fn biased_deterministic_projection_uses_worst_field_probability_not_uniform_headline() {
    let biased = CollisionBound::histogram(&[4, 12]).unwrap();
    let schema = ProjectionSchema {
        max_field_bytes: 16,
        fields: BTreeMap::from([
            (
                "status".into(),
                FieldRule::Compared {
                    bound: biased.clone(),
                },
            ),
            (
                "uniform".into(),
                FieldRule::Compared {
                    bound: CollisionBound::NearUniform { bits: 2 },
                },
            ),
        ]),
    };
    assert_eq!(schema.worst_bound(), Some(biased.clone()));
    assert!(matches!(
        schema.worst_bound(),
        Some(CollisionBound::Probability { .. })
    ));
    let mut released = 0u32;
    for primary in 0u8..16 {
        for twin in 0u8..16 {
            let (mut gate, mut ledgers, charge) = setup();
            let a = [u8::from(primary < 4)];
            let b = [u8::from(twin < 4)];
            gate.prepare(&charge, &mut ledgers).unwrap();
            if let TwinDecision::Release { fields, .. } = gate
                .compare(
                    &projection(&a),
                    &projection(&b),
                    &BTreeMap::new(),
                    &charge,
                    &mut ledgers,
                    &mut ReflectionBook::default(),
                )
                .unwrap()
            {
                assert!(fields.contains("status"));
                released += 1;
            }
        }
    }
    assert_eq!(f64::from(released) / 256.0, biased.probability());
    assert_eq!(biased.probability(), 0.625);
}

#[test]
fn recovery_keeps_a_mismatch_until_the_next_comparison() {
    let (mut gate, mut ledgers, mut charge) = setup();
    let mut review = ReflectionBook::default();
    let compare = |gate: &mut TwinGate,
                   charge: &TwinCharge,
                   ledgers: &mut BTreeMap<_, _>,
                   review: &mut ReflectionBook| {
        gate.prepare(charge, ledgers).unwrap();
        gate.compare(
            &projection(b"yes"),
            &projection(b"no"),
            &BTreeMap::new(),
            charge,
            ledgers,
            review,
        )
        .unwrap()
    };
    assert_eq!(
        compare(&mut gate, &charge, &mut ledgers, &mut review),
        TwinDecision::Reissue
    );
    let mut recovered: TwinGate =
        rtk_codec::from_slice(&rtk_codec::to_vec(&gate).unwrap()).unwrap();
    assert!(recovered.recover_pending(&mut ledgers).unwrap());
    charge.release = ReleaseId([2; 16]);
    assert!(matches!(
        compare(&mut recovered, &charge, &mut ledgers, &mut review),
        TwinDecision::Quarantined { .. }
    ));
    assert!(ledgers.values().all(|l| l.spent_bits() == 2.0));
}
