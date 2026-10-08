use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{PrincipalId, SpaceId, Timestamp, WakeLevel};

fn manifest(version: u64, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: PrincipalId::from_bytes([9; 16]),
        version,
        base_version: (version > 1).then_some(1),
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}

fn rule(
    subject: ConsentSubject,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    expiry: u64,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        ConsentAction::Wake,
        decision,
        ceiling,
        ConsentScope::Global,
        Some(Timestamp::from_millis(expiry)),
        false,
        None,
        None,
    )
    .unwrap()
}

#[test]
fn unknown_subject_and_allow_ceilings_cannot_be_removed_by_narrowing() {
    let named = ConsentSubject::Principal(PrincipalId::from_bytes([1; 16]));
    let unknown = manifest(
        1,
        vec![rule(
            ConsentSubject::Unknown,
            ConsentDecision::Allow,
            None,
            1000,
        )],
    );
    let replacement = manifest(
        2,
        vec![rule(named.clone(), ConsentDecision::Allow, None, 1000)],
    );
    assert!(validate_narrowing(&unknown, &replacement).is_err());
    let capped = manifest(
        1,
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            1000,
        )],
    );
    for replacement in [
        rule(named, ConsentDecision::Allow, Some(WakeLevel::Normal), 1000),
        ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Wake,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            ConsentScope::Space(SpaceId::from_bytes([1; 16])),
            Some(Timestamp::from_millis(1000)),
            false,
            None,
            None,
        )
        .unwrap(),
    ] {
        assert!(validate_narrowing(&capped, &manifest(2, vec![replacement])).is_err());
    }
    assert!(
        validate_narrowing(
            &capped,
            &manifest(
                2,
                vec![rule(
                    ConsentSubject::Anyone,
                    ConsentDecision::Ask,
                    Some(WakeLevel::None),
                    1000
                )]
            )
        )
        .is_ok()
    );
}

#[test]
fn shortened_allow_ceiling_lapses_to_ask() {
    let base = manifest(
        1,
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            1000,
        )],
    );
    let short = manifest(
        2,
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            100,
        )],
    );
    assert!(validate_narrowing(&base, &short).is_ok());
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(101),
            Some(&short),
            ConsentAction::Wake,
            &ConsentWorld::default(),
            PrincipalKind::Human,
            None
        ),
        ConsentResult::Ask
    );
}

#[test]
fn concurrent_tightenings_keep_both_overlapping_rules() {
    let role = ConsentSubject::Role {
        space: SpaceId::from_bytes([1; 16]),
        role: "r".into(),
    };
    let base = manifest(
        1,
        vec![
            rule(ConsentSubject::Anyone, ConsentDecision::Allow, None, 1000),
            rule(role.clone(), ConsentDecision::Allow, None, 1000),
        ],
    );
    let left = manifest(
        2,
        vec![
            base.rules[0].clone(),
            rule(role, ConsentDecision::Ask, None, 1000),
        ],
    );
    let right = manifest(
        2,
        vec![
            rule(ConsentSubject::Anyone, ConsentDecision::Ask, None, 1000),
            base.rules[1].clone(),
        ],
    );
    let merged = merge_narrowings(&base, &left, &right).unwrap();
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(1),
            Some(&merged),
            ConsentAction::Wake,
            &ConsentWorld::default(),
            PrincipalKind::Human,
            None
        ),
        ConsentResult::Ask
    );
}

use proptest::prelude::*;

fn subject(n: u8) -> ConsentSubject {
    match n % 7 {
        0 => ConsentSubject::Anyone,
        1 => ConsentSubject::Unknown,
        2 => ConsentSubject::ViaBridge,
        3 => ConsentSubject::Org(rtk_types::OrgId::from_bytes([1; 16])),
        4 => ConsentSubject::Role {
            space: SpaceId::from_bytes([1; 16]),
            role: "r".into(),
        },
        n => ConsentSubject::Principal(PrincipalId::from_bytes([n - 4; 16])),
    }
}
fn scope(n: u8) -> ConsentScope {
    match n % 3 {
        0 => ConsentScope::Global,
        1 => ConsentScope::Space(SpaceId::from_bytes([1; 16])),
        _ => ConsentScope::Thread(
            SpaceId::from_bytes([1; 16]),
            rtk_types::ThreadId::from_bytes([1; 16]),
        ),
    }
}
fn ceiling(n: u8) -> Option<WakeLevel> {
    [
        None,
        Some(WakeLevel::None),
        Some(WakeLevel::Normal),
        Some(WakeLevel::Urgent),
        Some(WakeLevel::Interrupt),
    ][usize::from(n % 5)]
}
fn generated_rule() -> impl Strategy<Value = ConsentRule> {
    (
        0u8..7,
        0u8..3,
        0u8..3,
        0u8..5,
        0u8..3,
        1u64..4,
        any::<bool>(),
    )
        .prop_map(|(s, a, d, c, sc, e, reveal)| {
            ConsentRule::new(
                subject(s),
                [
                    ConsentAction::Contact,
                    ConsentAction::Wake,
                    ConsentAction::Mention,
                ][usize::from(a)],
                [
                    ConsentDecision::Allow,
                    ConsentDecision::Ask,
                    ConsentDecision::Deny,
                ][usize::from(d)],
                ceiling(c),
                scope(sc),
                Some(Timestamp::from_millis(e * 100)),
                reveal,
                None,
                None,
            )
            .unwrap()
        })
}
fn mutation(base: &ConsentManifest, choices: &[u8]) -> ConsentManifest {
    let mut narrowed = manifest(
        2,
        base.rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let c = choices.get(i).copied().unwrap_or(0);
                let candidate = ConsentRule::new(
                    if c % 7 == 4 {
                        subject(c / 7)
                    } else {
                        r.subject().clone()
                    },
                    r.action(),
                    if c % 7 == 1 {
                        ConsentDecision::Ask
                    } else if c % 7 == 2 {
                        ConsentDecision::Deny
                    } else {
                        r.decision()
                    },
                    if c % 7 == 3 {
                        ceiling(c / 7)
                    } else {
                        r.ceiling()
                    },
                    if c % 7 == 5 { scope(c / 7) } else { r.scope() },
                    if c % 7 == 6 {
                        Some(Timestamp::from_millis(50))
                    } else {
                        r.expiry()
                    },
                    r.reveal(),
                    None,
                    None,
                )
                .unwrap();
                if validate_narrowing(
                    &manifest(1, vec![r.clone()]),
                    &manifest(2, vec![candidate.clone()]),
                )
                .is_ok()
                {
                    candidate
                } else {
                    r.clone()
                }
            })
            .collect(),
    );
    let extra = choices.last().copied().unwrap_or(0);
    if extra % 3 == 0 {
        narrowed.rules.push(
            ConsentRule::new(
                subject(extra / 3),
                [
                    ConsentAction::Contact,
                    ConsentAction::Wake,
                    ConsentAction::Mention,
                ][usize::from((extra / 3) % 3)],
                ConsentDecision::Deny,
                None,
                scope(extra / 7),
                Some(Timestamp::from_millis(150)),
                extra % 2 == 0,
                None,
                None,
            )
            .unwrap(),
        );
    }
    for index in (1..narrowed.rules.len()).rev() {
        let choice = usize::from(choices.get(index).copied().unwrap_or(0));
        narrowed.rules.swap(index, choice % (index + 1));
    }
    narrowed
}

fn evaluations(m: &ConsentManifest) -> Vec<ConsentResult> {
    let mut results = Vec::new();
    for i in 0u8..32 {
        let world = ConsentWorld {
            sender: (i % 4 != 0).then_some(PrincipalId::from_bytes([i % 4; 16])),
            unknown_sender: i % 4 == 0,
            sender_org: (i & 4 != 0).then_some(rtk_types::OrgId::from_bytes([1; 16])),
            via_bridge: i & 8 != 0,
            sender_roles: if i & 16 != 0 {
                [(SpaceId::from_bytes([1; 16]), "r".into())]
                    .into_iter()
                    .collect()
            } else {
                Default::default()
            },
            space: (i % 3 != 0).then_some(SpaceId::from_bytes([1; 16])),
            thread: (i % 3 == 2).then_some(rtk_types::ThreadId::from_bytes([1; 16])),
            ..Default::default()
        };
        for time in [0, 51, 101, 201, 301] {
            for action in [
                ConsentAction::Contact,
                ConsentAction::Wake,
                ConsentAction::Mention,
            ] {
                for kind in [PrincipalKind::Human, PrincipalKind::Agent] {
                    results.push(evaluate_private_consent(
                        Timestamp::from_millis(time),
                        Some(m),
                        action,
                        &world,
                        kind,
                        None,
                    ));
                }
            }
        }
    }
    results
}
fn subset(new: &[ConsentResult], old: &[ConsentResult]) -> bool {
    new.iter().zip(old).all(|(n, o)| match (n, o) {
        (ConsentResult::Allow { ceiling: n }, ConsentResult::Allow { ceiling: o }) => {
            o.is_none() || n.is_some_and(|n| Some(n) <= *o)
        }
        (ConsentResult::Allow { .. }, _) => false,
        _ => true,
    })
}
proptest! {
    #[test]
    fn generated_narrowings_never_expand_authority(rules in prop::collection::vec(generated_rule(), 1..6), choices in prop::collection::vec(any::<u8>(), 6)) {
        let base = manifest(1, rules);
        let narrowed = mutation(&base, &choices);
        if validate_narrowing(&base, &narrowed).is_ok() {
            prop_assert!(subset(&evaluations(&narrowed), &evaluations(&base)), "base={:?} narrowed={:?}", base, narrowed);
        }
    }
    #[test]
    fn generated_evaluation_order_is_irrelevant(rules in prop::collection::vec(generated_rule(), 1..8), rotation in any::<usize>()) {
        let mut permuted = manifest(1, rules.clone());
        let len = permuted.rules.len();
        permuted.rules.rotate_left(rotation % len);
        permuted.rules.reverse();
        prop_assert!(evaluations(&manifest(1, rules)) == evaluations(&permuted));
    }
    #[test]
    fn generated_merges_are_subsets_and_form_a_semilattice(rules in prop::collection::vec(generated_rule(), 1..6), a in prop::collection::vec(any::<u8>(), 6), b in prop::collection::vec(any::<u8>(), 6), c in prop::collection::vec(any::<u8>(), 6)) {
        let base = manifest(1, rules);
        let (left, right, third) = (mutation(&base, &a), mutation(&base, &b), mutation(&base, &c));
        // A collection of individually valid rewrites can still have an ambiguous mapping.
        // Generate another case rather than replacing all its useful mutations with no-ops.
        prop_assume!([&left, &right, &third].iter().all(|side| validate_narrowing(&base, side).is_ok()));
        // Identity-less manifests make merging partial: ambiguous matches must return CAS,
        // not an allowance or a fabricated bottom manifest. Check every successful merge's
        // subset contract; algebraic equality applies whenever both expressions are defined.
        let checked_merge = |left: &ConsentManifest, right: &ConsentManifest| {
            match merge_narrowings(&base, left, right) {
                Ok(merged) => {
                    prop_assert!(validate_narrowing(&base, &merged).is_ok(), "merged narrowing is invalid: base={:?} merged={:?}", base, merged);
                    let results = evaluations(&merged);
                    prop_assert!(subset(&results, &evaluations(left)) && subset(&results, &evaluations(right)), "base={:?} left={:?} right={:?} merged={:?}", base, left, right, merged);
                    Ok(Some(merged))
                }
                Err(error) => {
                    prop_assert_eq!(error, PolicyError::CasConflict);
                    Ok(None)
                }
            }
        };
        let merged = checked_merge(&left, &right)?;
        let reverse = checked_merge(&right, &left)?;
        prop_assert_eq!(merged.is_some(), reverse.is_some());
        if let (Some(merged), Some(reverse)) = (&merged, reverse) {
            prop_assert_eq!(evaluations(merged), evaluations(&reverse));
        }
        for side in [&left, &right, &third] {
            let idem = checked_merge(side, side)?;
            prop_assert!(idem.is_some(), "accepted narrowing must merge with itself: {:?}", side);
            prop_assert_eq!(evaluations(side), evaluations(&idem.unwrap()));
        }
        let assoc_left = match merged {
            Some(merged) => checked_merge(&merged, &third)?,
            None => None,
        };
        let assoc_right = match checked_merge(&right, &third)? {
            Some(inner) => checked_merge(&left, &inner)?,
            None => None,
        };
        if let (Some(assoc_left), Some(assoc_right)) = (assoc_left, assoc_right) {
            let assoc_left = evaluations(&assoc_left);
            let assoc_right = evaluations(&assoc_right);
            prop_assert_eq!(assoc_left, assoc_right, "associativity: {:?}, {:?}, {:?}", left, right, third);
        }
    }

    #[test]
    fn unambiguous_rule_merges_always_form_a_semilattice(changes in prop::collection::vec((0u8..5, 1u64..301, 0u8..5, 1u64..301, 0u8..5, 1u64..301), 1..4)) {
        let build = |column| manifest(if column == 0 { 1 } else { 2 }, changes.iter().enumerate().map(|(i, &(a, ae, b, be, c, ce))| {
            let (cap, expiry) = match column {
                1 => (ceiling(a), ae),
                2 => (ceiling(b), be),
                3 => (ceiling(c), ce),
                _ => (None, 300),
            };
            rule(ConsentSubject::Principal(PrincipalId::from_bytes([i as u8 + 1; 16])), ConsentDecision::Allow, cap, expiry)
        }).collect());
        let (base, left, right, third) = (build(0), build(1), build(2), build(3));
        let merged = merge_narrowings(&base, &left, &right).unwrap();
        let results = evaluations(&merged);
        prop_assert!(subset(&results, &evaluations(&left)) && subset(&results, &evaluations(&right)));
        prop_assert_eq!(&results, &evaluations(&merge_narrowings(&base, &right, &left).unwrap()));
        prop_assert_eq!(evaluations(&left), evaluations(&merge_narrowings(&base, &left, &left).unwrap()));
        let assoc_left = merge_narrowings(&base, &merged, &third).unwrap();
        let assoc_right = merge_narrowings(&base, &left, &merge_narrowings(&base, &right, &third).unwrap()).unwrap();
        prop_assert_eq!(evaluations(&assoc_left), evaluations(&assoc_right));
    }
}
