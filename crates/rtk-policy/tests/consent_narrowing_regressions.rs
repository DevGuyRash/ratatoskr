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

// A dense staircase of distinct expiries requires long alternating matching paths.
// Spec 10 §3.8 kinds 4 and 5 permit each shorter, principal-specific replacement.
#[test]
fn dense_2000_rule_narrowing_is_valid_in_either_order() {
    let mut base = manifest(
        1,
        None,
        (1..=2_000u64)
            .rev()
            .map(|index| {
                rule(
                    Anyone,
                    Mention,
                    Allow,
                    None,
                    Global,
                    Some(10 * index),
                    false,
                )
            })
            .collect(),
    );
    let mut narrowed = manifest(
        2,
        Some(1),
        (1..=2_000u64)
            .map(|index| {
                rule(
                    Principal(PrincipalId::from_bytes(u128::from(index).to_be_bytes())),
                    Mention,
                    Allow,
                    None,
                    Global,
                    Some(10 * index - 5),
                    false,
                )
            })
            .collect(),
    );
    assert_eq!(validate_narrowing(&base, &narrowed), Ok(()));
    base.rules.reverse();
    narrowed.rules.reverse();
    assert_eq!(validate_narrowing(&base, &narrowed), Ok(()));
}

// Spec 10 §3.8 permits a replacement per old rule, not splitting one allow into
// both an ask and a narrower allow. This requires reassigning a multi-step pairing path.
#[test]
fn one_allow_cannot_be_split_into_an_ask_and_a_narrower_allow() {
    let base = manifest(
        1,
        None,
        vec![
            rule(Anyone, Wake, Allow, None, Global, Some(200), false),
            rule(
                Principal(principal(1)),
                Wake,
                Ask,
                None,
                Global,
                Some(200),
                false,
            ),
            rule(
                Principal(principal(1)),
                Wake,
                Ask,
                None,
                Global,
                Some(200),
                false,
            ),
        ],
    );
    let new = manifest(
        2,
        Some(1),
        vec![
            rule(
                Principal(principal(1)),
                Wake,
                Deny,
                None,
                Global,
                Some(200),
                false,
            ),
            rule(
                Principal(principal(1)),
                Wake,
                Ask,
                Some(WakeLevel::Normal),
                Global,
                Some(200),
                false,
            ),
            rule(
                Anyone,
                Wake,
                Ask,
                Some(WakeLevel::Normal),
                Global,
                Some(200),
                false,
            ),
            rule(
                Principal(principal(1)),
                Wake,
                Allow,
                Some(WakeLevel::Normal),
                Space(SpaceId::from_bytes([1; 16])),
                Some(200),
                false,
            ),
            rule(Anyone, Wake, Deny, None, Global, Some(100), false),
        ],
    );
    assert_eq!(
        validate_narrowing(&base, &new),
        Err(PolicyError::NonMonotoneConsent)
    );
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

// Spec 10 §3.8 and acceptance 46: forced pairings remain mergeable beside a temporary deny.
#[test]
fn acceptance_46_when_the_edited_allow_has_a_temporary_same_key_deny() {
    let allow = rule(
        Anyone,
        Wake,
        Allow,
        Some(WakeLevel::Interrupt),
        Global,
        Some(1000),
        false,
    );
    let temp_deny = rule(Anyone, Wake, Deny, None, Global, Some(100), false);
    let v1 = manifest(1, None, vec![allow.clone()]);
    let v2 = manifest(2, Some(1), vec![allow.clone(), temp_deny.clone()]);
    assert!(
        validate_narrowing(&v1, &v2).is_ok(),
        "kind 1: add a deny rule in any scope"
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
        3,
        Some(2),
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
            temp_deny.clone(),
            d1.clone(),
        ],
    );
    let right = manifest(
        3,
        Some(2),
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
            temp_deny.clone(),
            d2.clone(),
        ],
    );
    assert!(validate_narrowing(&v2, &left).is_ok() && validate_narrowing(&v2, &right).is_ok());
    for (a, b) in [(&left, &right), (&right, &left)] {
        let merged =
            merge_narrowings(&v2, a, b).expect("acceptance 46: concurrent narrowings must merge");
        assert!(merged.rules.contains(&d1) && merged.rules.contains(&d2));
        assert!(merged.rules.contains(&rule(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::None),
            Global,
            Some(1000),
            false
        )));
        assert!(
            merged.rules.contains(&temp_deny),
            "the temporary deny is kept through its own expiry"
        );
    }
}

#[test]
fn acceptance_46_when_the_temporary_deny_is_listed_first() {
    let allow = rule(
        Anyone,
        Wake,
        Allow,
        Some(WakeLevel::Interrupt),
        Global,
        Some(1000),
        false,
    );
    let temp_deny = rule(Anyone, Wake, Deny, None, Global, Some(100), false);
    let v2 = manifest(2, Some(1), vec![temp_deny.clone(), allow.clone()]);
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
        3,
        Some(2),
        vec![
            temp_deny.clone(),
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
        3,
        Some(2),
        vec![
            temp_deny.clone(),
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
    assert!(validate_narrowing(&v2, &left).is_ok() && validate_narrowing(&v2, &right).is_ok());
    let merged = merge_narrowings(&v2, &left, &right)
        .expect("acceptance 46: concurrent narrowings must merge");
    assert!(merged.rules.contains(&d1) && merged.rules.contains(&d2));
}

#[test]
fn edit_in_a_group_plus_an_unrelated_added_deny() {
    let allow = rule(
        Anyone,
        Wake,
        Allow,
        Some(WakeLevel::Interrupt),
        Global,
        Some(1000),
        false,
    );
    let temp_deny = rule(Anyone, Wake, Deny, None, Global, Some(100), false);
    let v2 = manifest(2, Some(1), vec![allow.clone(), temp_deny.clone()]);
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
        3,
        Some(2),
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
            temp_deny.clone(),
        ],
    );
    let right = manifest(
        3,
        Some(2),
        vec![allow.clone(), temp_deny.clone(), d2.clone()],
    );
    assert!(validate_narrowing(&v2, &left).is_ok() && validate_narrowing(&v2, &right).is_ok());
    let merged = merge_narrowings(&v2, &left, &right).expect("unrelated narrowings must merge");
    assert!(merged.rules.contains(&d2));
}

#[test]
fn merge_is_stable_when_a_narrowing_is_merged_in_again() {
    let space_wide = rule(
        Anyone,
        Mention,
        Allow,
        None,
        Space(SpaceId::from_bytes([1; 16])),
        Some(300),
        false,
    );
    let thread_rule = rule(
        Anyone,
        Mention,
        Allow,
        None,
        Thread(
            SpaceId::from_bytes([1; 16]),
            rtk_types::ThreadId::from_bytes([1; 16]),
        ),
        Some(150),
        false,
    );
    let base = manifest(1, None, vec![thread_rule.clone(), space_wide.clone()]);
    let thread = Thread(
        SpaceId::from_bytes([1; 16]),
        rtk_types::ThreadId::from_bytes([1; 16]),
    );
    let l = manifest(
        2,
        Some(1),
        vec![
            thread_rule.clone(),
            rule(
                Anyone,
                Mention,
                Allow,
                None,
                Space(SpaceId::from_bytes([1; 16])),
                Some(50),
                false,
            ),
        ],
    );
    let t = manifest(
        2,
        Some(1),
        vec![
            rule(Unknown, Mention, Allow, None, thread, Some(100), false),
            rule(Anyone, Mention, Allow, None, thread, Some(300), false),
        ],
    );
    assert!(validate_narrowing(&base, &l).is_ok());
    assert!(validate_narrowing(&base, &t).is_ok());
    let inner = merge_narrowings(&base, &l, &t);
    let again = inner
        .as_ref()
        .ok()
        .map(|inner| merge_narrowings(&base, &l, inner));
    for result in std::iter::once(&inner).chain(again.as_ref()) {
        if let Err(error) = result {
            assert_eq!(*error, PolicyError::CasConflict);
        }
    }
    // Either both succeed with the same accepted set, or the second is refused; it must not
    // succeed with a different (narrower) manifest.
    if let (Ok(inner), Some(Ok(again))) = (&inner, &again) {
        let at = |m: &ConsentManifest, t: u64| {
            let w = ConsentWorld {
                unknown_sender: true,
                space: Some(SpaceId::from_bytes([1; 16])),
                thread: Some(rtk_types::ThreadId::from_bytes([1; 16])),
                ..Default::default()
            };
            evaluate_private_consent(
                Timestamp::from_millis(t),
                Some(m),
                Mention,
                &w,
                rtk_proto::PrincipalKind::Human,
                None,
            )
        };
        for time in [0, 60, 100] {
            assert_eq!(
                at(inner, time),
                at(again, time),
                "merge(l, merge(l, t)) != merge(l, t) at {time}"
            );
        }
    }
}

#[test]
fn reference_manifest_with_a_temporary_org_block_still_merges_concurrent_narrowings() {
    let org = rtk_types::OrgId::from_bytes([1; 16]);
    let policy = AgentConsentPolicy {
        own_org: Some(org),
        ..Default::default()
    };
    let v1 = reference_agent_manifest(Timestamp::from_millis(0), principal(9), &policy).unwrap();
    let block = rule(
        Org(org),
        Contact,
        Deny,
        None,
        Global,
        Some(3_600_000),
        false,
    );
    let mut v2 = v1.clone();
    v2.version = 2;
    v2.base_version = Some(1);
    v2.rules.push(block);
    assert!(validate_narrowing(&v1, &v2).is_ok());
    let mut a = v2.clone();
    a.version = 3;
    a.base_version = Some(2);
    let allow = a.rules[0].clone();
    a.rules[0] = rule(
        allow.subject().clone(),
        allow.action(),
        Ask,
        None,
        allow.scope(),
        allow.expiry().map(|t| t.as_millis()),
        false,
    );
    let mut b = v2.clone();
    b.version = 3;
    b.base_version = Some(2);
    b.rules.push(rule(
        Principal(principal(4)),
        Contact,
        Deny,
        None,
        Global,
        None,
        false,
    ));
    assert!(validate_narrowing(&v2, &a).is_ok() && validate_narrowing(&v2, &b).is_ok());
    let merged = merge_narrowings(&v2, &a, &b);
    assert!(
        merged.is_ok(),
        "reference manifest + temporary org block: {merged:?}"
    );
}

// Spec 10 §3.8: allow-to-deny and narrower subjects remain valid beside overlapping rules.
#[test]
fn validation_does_not_depend_on_rule_order() {
    let a = rule(Anyone, Contact, Allow, None, Global, Some(300), false);
    let b = rule(
        Principal(principal(1)),
        Contact,
        Allow,
        None,
        Global,
        Some(300),
        false,
    );
    let base = manifest(1, None, vec![a.clone(), b.clone()]);
    let a2 = rule(
        Principal(principal(2)),
        Contact,
        Allow,
        None,
        Global,
        Some(300),
        false,
    );
    assert!(validate_narrowing(&base, &manifest(2, Some(1), vec![a2.clone(), b.clone()])).is_ok());
    assert!(
        validate_narrowing(&base, &manifest(2, Some(1), vec![b.clone(), a2.clone()])).is_ok(),
        "same rules, other order, rejected"
    );
}

#[test]
fn allow_to_deny_is_accepted_next_to_a_narrower_sibling() {
    let broad = rule(Anyone, Mention, Allow, None, Global, Some(100), false);
    let narrow = rule(
        Anyone,
        Mention,
        Allow,
        None,
        Space(SpaceId::from_bytes([1; 16])),
        Some(100),
        false,
    );
    let base = manifest(1, None, vec![broad.clone(), narrow.clone()]);
    let denied = rule(Anyone, Mention, Deny, None, Global, Some(100), false);
    assert!(
        validate_narrowing(&base, &manifest(2, Some(1), vec![denied, narrow])).is_ok(),
        "allow -> deny rejected"
    );
}

#[test]
fn allow_to_deny_without_a_sibling() {
    let broad = rule(Anyone, Mention, Allow, None, Global, Some(100), false);
    let base = manifest(1, None, vec![broad]);
    let denied = rule(Anyone, Mention, Deny, None, Global, Some(100), false);
    assert!(validate_narrowing(&base, &manifest(2, Some(1), vec![denied])).is_ok());
}
