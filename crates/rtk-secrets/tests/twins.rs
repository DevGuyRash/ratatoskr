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
    let (mut g, mut ledgers, charge) = setup();
    let mut review = ReflectionBook::default();
    for _ in 0..100 {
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
 fn appendix_h_false_pass_matches_collision_bound(outputs in prop::collection::vec(0u8..5,1..40)){let mut counts=[0u32;5];for v in &outputs{counts[*v as usize]+=1;}let bound=CollisionBound::histogram(&counts).unwrap();let matches=outputs.iter().flat_map(|a|outputs.iter().map(move |b|(a==b) as u64)).sum::<u64>();let expected=matches as f64/(outputs.len()*outputs.len()) as f64;prop_assert!((bound.probability()-expected).abs()<1e-12);prop_assert!(bound.successive(2)<=bound.probability());}
}
