use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{HasOutcome, PrincipalId, SpaceId, Timestamp, WakeLevel};

use ConsentAction::*;
use ConsentDecision::*;
use ConsentScope::*;
use ConsentSubject::*;

fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
fn manifest(version: u64, base: Option<u64>, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: principal(9),
        version,
        base_version: base,
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}
#[allow(clippy::too_many_arguments)]
fn rule(
    subject: ConsentSubject,
    action: ConsentAction,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    scope: ConsentScope,
    expiry: Option<u64>,
    reveal: bool,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        action,
        decision,
        ceiling,
        scope,
        expiry.map(Timestamp::from_millis),
        reveal,
        None,
        None,
    )
    .unwrap()
}
fn evaluate(m: &ConsentManifest, t: u64, action: ConsentAction, w: &ConsentWorld) -> ConsentResult {
    evaluate_private_consent(
        Timestamp::from_millis(t),
        Some(m),
        action,
        w,
        PrincipalKind::Human,
        None,
    )
}
// Two narrowings of `base` that each keep every base rule and add one independent deny.
fn add_one_deny_each(
    base: &ConsentManifest,
) -> (ConsentManifest, ConsentManifest, ConsentRule, ConsentRule) {
    let d1 = rule(
        Principal(principal(1)),
        Contact,
        Deny,
        None,
        Global,
        None,
        false,
    );
    let d2 = rule(
        Principal(principal(2)),
        Contact,
        Deny,
        None,
        Global,
        None,
        false,
    );
    let side = |deny: &ConsentRule| {
        let mut x = base.clone();
        x.version = base.version + 1;
        x.base_version = Some(base.version);
        x.rules.push(deny.clone());
        x
    };
    (side(&d1), side(&d2), d1, d2)
}

// an ordinary kind-1 narrowing (add a deny with the same subject/action/scope as an existing
// allow) makes spec 10 acceptance 46 (ceilings normal/none plus denies D1/D2) fail.
#[test]
fn acceptance_46_on_a_base_with_a_same_key_deny() {
    let v1 = manifest(
        1,
        None,
        vec![
            rule(Anyone, Contact, Allow, None, Global, Some(300), false),
            rule(
                Anyone,
                Wake,
                Allow,
                Some(WakeLevel::Interrupt),
                Global,
                Some(1000),
                false,
            ),
        ],
    );
    let mut v2 = v1.clone();
    v2.version = 2;
    v2.base_version = Some(1);
    v2.rules
        .push(rule(Anyone, Contact, Deny, None, Global, Some(100), false));
    assert!(validate_narrowing(&v1, &v2).is_ok());
    let d1 = rule(
        Principal(principal(1)),
        Mention,
        Deny,
        None,
        Global,
        None,
        false,
    );
    let d2 = rule(
        Principal(principal(2)),
        Mention,
        Deny,
        None,
        Global,
        None,
        false,
    );
    let side = |ceiling, deny: &ConsentRule| {
        let mut rules = v2.rules.clone();
        rules[1] = rule(
            Anyone,
            Wake,
            Allow,
            Some(ceiling),
            Global,
            Some(1000),
            false,
        );
        rules.push(deny.clone());
        manifest(3, Some(2), rules)
    };
    let (left, right) = (side(WakeLevel::Normal, &d1), side(WakeLevel::None, &d2));
    assert!(validate_narrowing(&v2, &left).is_ok() && validate_narrowing(&v2, &right).is_ok());
    for (a, b) in [(&left, &right), (&right, &left)] {
        let merged =
            merge_narrowings(&v2, a, b).expect("acceptance 46: concurrent narrowings must merge");
        assert!(merged.rules.contains(&d1) && merged.rules.contains(&d2));
        assert_eq!(
            evaluate(&merged, 1, Wake, &ConsentWorld::default()),
            ConsentResult::Allow {
                ceiling: Some(WakeLevel::None)
            }
        );
    }
}

// the merge's own output (allow->deny on one device, shorter expiry on the other) becomes a
// base that refuses every later pair of differing concurrent narrowings.
#[test]
fn merge_output_as_base_still_merges_later_disjoint_narrowings() {
    let base = manifest(
        1,
        None,
        vec![rule(Anyone, Mention, Allow, None, Global, Some(200), false)],
    );
    let a = manifest(
        2,
        Some(1),
        vec![rule(Anyone, Mention, Deny, None, Global, Some(200), false)],
    );
    let b = manifest(
        2,
        Some(1),
        vec![rule(Anyone, Mention, Allow, None, Global, Some(50), false)],
    );
    let merged = merge_narrowings(&base, &a, &b).unwrap();
    let v3 = ConsentManifest {
        version: 3,
        base_version: Some(1),
        ..merged
    };
    let (c, d, d1, d2) = add_one_deny_each(&v3);
    assert!(validate_narrowing(&v3, &c).is_ok() && validate_narrowing(&v3, &d).is_ok());
    let later = merge_narrowings(&v3, &c, &d).expect("later disjoint narrowings must merge");
    assert!(later.rules.contains(&d1) && later.rules.contains(&d2));
}

// same, starting from allow->ask on one device and a lowered ceiling on the other.
#[test]
fn decision_plus_ceiling_merge_still_merges_later_narrowings() {
    let base = manifest(
        1,
        None,
        vec![rule(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::Interrupt),
            Global,
            Some(1000),
            false,
        )],
    );
    let a = manifest(
        2,
        Some(1),
        vec![rule(
            Anyone,
            Wake,
            Ask,
            Some(WakeLevel::Interrupt),
            Global,
            Some(1000),
            false,
        )],
    );
    let b = manifest(
        2,
        Some(1),
        vec![rule(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::Normal),
            Global,
            Some(1000),
            false,
        )],
    );
    let merged = merge_narrowings(&base, &a, &b).unwrap();
    let v3 = ConsentManifest {
        version: 3,
        base_version: Some(1),
        ..merged
    };
    let (c, d, _, _) = add_one_deny_each(&v3);
    assert!(
        merge_narrowings(&v3, &c, &d).is_ok(),
        "later disjoint narrowings must merge"
    );
}

#[test]
fn reveal_cannot_be_enabled_by_narrowing() {
    let base = manifest(
        1,
        None,
        vec![rule(
            Principal(principal(1)),
            Contact,
            Deny,
            None,
            Global,
            None,
            false,
        )],
    );
    let flipped = manifest(
        2,
        Some(1),
        vec![rule(
            Principal(principal(1)),
            Contact,
            Deny,
            None,
            Global,
            None,
            true,
        )],
    );
    let world = ConsentWorld {
        sender: Some(principal(1)),
        ..Default::default()
    };
    assert_eq!(
        evaluate(&base, 1, Contact, &world),
        ConsentResult::Deny {
            revealed_rule: None
        }
    );
    let error = validate_narrowing(&base, &flipped).unwrap_err();
    assert_eq!(error, PolicyError::NonMonotoneConsent);
    assert_eq!(error.outcome().to_string(), "policy-denied");
    assert_eq!(merge_narrowings(&base, &flipped, &flipped), Err(error));
}

#[test]
fn merge_does_not_restore_reveal_on_a_tightened_rule() {
    let base = manifest(
        1,
        None,
        vec![rule(Anyone, Contact, Allow, None, Global, Some(200), true)],
    );
    let left = manifest(
        2,
        Some(1),
        vec![rule(Anyone, Contact, Deny, None, Global, Some(200), false)],
    );
    let right = manifest(2, Some(1), base.rules.clone());
    assert!(validate_narrowing(&base, &left).is_ok());
    for (left, right) in [(&left, &right), (&right, &left)] {
        let merged = merge_narrowings(&base, left, right).unwrap();
        assert_eq!(
            evaluate(&merged, 1, Contact, &ConsentWorld::default()),
            ConsentResult::Deny {
                revealed_rule: None
            }
        );
    }
}

#[test]
fn subject_and_scope_narrowings_merge_to_their_intersection() {
    let space = SpaceId::from_bytes([1; 16]);
    let base = manifest(
        1,
        None,
        vec![rule(Anyone, Contact, Allow, None, Global, Some(200), false)],
    );
    let left = manifest(
        2,
        Some(1),
        vec![rule(
            Principal(principal(1)),
            Contact,
            Allow,
            None,
            Global,
            Some(100),
            false,
        )],
    );
    let right = manifest(
        2,
        Some(1),
        vec![rule(
            Anyone,
            Contact,
            Allow,
            None,
            Space(space),
            Some(50),
            false,
        )],
    );
    let intersection = rule(
        Principal(principal(1)),
        Contact,
        Allow,
        None,
        Space(space),
        Some(50),
        false,
    );
    assert!(validate_narrowing(&base, &left).is_ok());
    assert!(validate_narrowing(&base, &right).is_ok());
    assert!(validate_narrowing(&base, &manifest(3, Some(1), vec![intersection.clone()])).is_ok());
    for (left, right) in [(&left, &right), (&right, &left)] {
        let merged = merge_narrowings(&base, left, right).expect("the intersection is expressible");
        assert_eq!(merged.rules, vec![intersection.clone()]);
        for (sender, scope, time, expected) in [
            (1, Some(space), 50, ConsentResult::Allow { ceiling: None }),
            (2, Some(space), 50, ConsentResult::Ask),
            (1, None, 50, ConsentResult::Ask),
            (1, Some(space), 51, ConsentResult::Ask),
        ] {
            let world = ConsentWorld {
                sender: Some(principal(sender)),
                space: scope,
                ..Default::default()
            };
            assert_eq!(evaluate(&merged, time, Contact, &world), expected);
        }
    }
}

#[test]
fn narrowing_cannot_fold_distinct_or_duplicate_base_rules_into_one() {
    let global = rule(Anyone, Mention, Allow, None, Global, Some(100), false);
    let scoped = rule(
        Anyone,
        Mention,
        Allow,
        None,
        Space(SpaceId::from_bytes([1; 16])),
        Some(100),
        false,
    );
    for first in [global, scoped.clone()] {
        let base = manifest(1, None, vec![first, scoped.clone()]);
        let folded = manifest(2, Some(1), vec![scoped.clone()]);
        let error = validate_narrowing(&base, &folded).unwrap_err();
        assert_eq!(error, PolicyError::NonMonotoneConsent);
        assert_eq!(error.outcome().to_string(), "policy-denied");
        assert_eq!(merge_narrowings(&base, &folded, &folded), Err(error));
    }
}

#[test]
fn merged_ask_remains_a_valid_narrowing_of_the_original_base() {
    let base = manifest(
        1,
        None,
        vec![rule(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::Interrupt),
            Global,
            Some(200),
            false,
        )],
    );
    let left = manifest(
        2,
        Some(1),
        vec![rule(
            Anyone,
            Wake,
            Ask,
            Some(WakeLevel::Interrupt),
            Global,
            Some(200),
            false,
        )],
    );
    let right = manifest(
        2,
        Some(1),
        vec![rule(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::Normal),
            Global,
            Some(50),
            false,
        )],
    );
    let merged = merge_narrowings(&base, &left, &right).unwrap();
    assert!(validate_narrowing(&base, &merged).is_ok());
    let repeated = merge_narrowings(&base, &merged, &merged).unwrap();
    for time in [1, 50, 51, 200, 201] {
        assert_eq!(
            evaluate(&repeated, time, Wake, &ConsentWorld::default()),
            ConsentResult::Ask
        );
    }
}

#[test]
fn added_denies_do_not_consume_the_match_for_a_rewritten_allow() {
    let base = manifest(
        1,
        None,
        vec![rule(Anyone, Contact, Allow, None, Global, Some(200), false)],
    );
    let narrowed = rule(
        Principal(principal(1)),
        Contact,
        Allow,
        None,
        Global,
        Some(200),
        false,
    );
    let deny = rule(Anyone, Contact, Deny, None, Global, Some(50), false);
    for rules in [
        vec![narrowed.clone(), deny.clone()],
        vec![deny.clone(), narrowed.clone()],
    ] {
        let side = manifest(2, Some(1), rules);
        assert!(validate_narrowing(&base, &side).is_ok());
        let merged = merge_narrowings(&base, &side, &side).unwrap();
        assert!(validate_narrowing(&base, &merged).is_ok());
        assert!(merged.rules.contains(&narrowed));
        assert!(merged.rules.contains(&deny));
        for time in [1, 50, 51, 200, 201] {
            for sender in [1, 2] {
                let world = ConsentWorld {
                    sender: Some(principal(sender)),
                    ..Default::default()
                };
                assert_eq!(
                    evaluate(&merged, time, Contact, &world),
                    evaluate(&side, time, Contact, &world)
                );
            }
        }
    }
}

// spec 10 acceptance 46 on a distinct-key base, both orders.
#[test]
fn acceptance_46_combines_the_minimum_ceiling_and_both_denies() {
    let base = manifest(
        1,
        None,
        vec![rule(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::Interrupt),
            Global,
            Some(1000),
            false,
        )],
    );
    let d1 = rule(
        Principal(principal(1)),
        Contact,
        Deny,
        None,
        Global,
        None,
        false,
    );
    let d2 = rule(
        Principal(principal(2)),
        Contact,
        Deny,
        None,
        Global,
        None,
        false,
    );
    let left = manifest(
        2,
        Some(1),
        vec![
            rule(
                Anyone,
                Wake,
                Allow,
                Some(WakeLevel::Normal),
                Global,
                Some(1000),
                false,
            ),
            d1.clone(),
        ],
    );
    let right = manifest(
        2,
        Some(1),
        vec![
            rule(
                Anyone,
                Wake,
                Allow,
                Some(WakeLevel::None),
                Global,
                Some(1000),
                false,
            ),
            d2.clone(),
        ],
    );
    for (a, b) in [(&left, &right), (&right, &left)] {
        let merged = merge_narrowings(&base, a, b).unwrap();
        assert!(merged.rules.contains(&d1) && merged.rules.contains(&d2));
        assert_eq!(
            evaluate(&merged, 1, Wake, &ConsentWorld::default()),
            ConsentResult::Allow {
                ceiling: Some(WakeLevel::None)
            }
        );
    }
}

#[test]
fn overlapping_rewrites_do_not_emit_an_unmatchable_narrowing() {
    let scope = Space(SpaceId::from_bytes([1; 16]));
    let base = manifest(
        1,
        None,
        vec![
            rule(Anyone, Contact, Allow, None, scope, Some(200), true),
            rule(Anyone, Contact, Allow, None, Global, Some(200), false),
        ],
    );
    let left = manifest(
        2,
        Some(1),
        vec![
            rule(
                Principal(principal(1)),
                Contact,
                Allow,
                None,
                scope,
                Some(200),
                true,
            ),
            base.rules[1].clone(),
        ],
    );
    let right = manifest(
        2,
        Some(1),
        vec![
            base.rules[0].clone(),
            rule(Anyone, Contact, Allow, None, scope, Some(200), false),
        ],
    );
    assert!(validate_narrowing(&base, &left).is_ok());
    assert!(validate_narrowing(&base, &right).is_ok());
    for (left, right) in [(&left, &right), (&right, &left)] {
        match merge_narrowings(&base, left, right) {
            Ok(merged) => {
                assert!(validate_narrowing(&base, &merged).is_ok());
                assert!(merge_narrowings(&base, &merged, &merged).is_ok());
            }
            Err(error) => assert_eq!(error, PolicyError::CasConflict),
        }
    }
}
