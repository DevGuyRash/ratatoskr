use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{HasOutcome, PrincipalId, Timestamp, WakeLevel};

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
