use rtk_policy::{
    ConsentWorld, PolicyError, evaluate_private_consent, merge_narrowings, validate_narrowing,
};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{HasOutcome, PrincipalId, SpaceId, ThreadId, Timestamp, WakeLevel};

fn principal(value: u8) -> PrincipalId {
    PrincipalId::from_bytes([value; 16])
}

fn space(value: u8) -> SpaceId {
    SpaceId::from_bytes([value; 16])
}

fn manifest(version: u64, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: principal(9),
        version,
        base_version: (version > 1).then_some(1),
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}

fn mention_rule(
    subject: ConsentSubject,
    scope: ConsentScope,
    ceiling: Option<WakeLevel>,
    expiry: u64,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        ConsentAction::Mention,
        ConsentDecision::Allow,
        ceiling,
        scope,
        Some(Timestamp::from_millis(expiry)),
        false,
        None,
        None,
    )
    .unwrap()
}

#[test]
fn merge_keeps_tightening_when_a_rewrite_equals_another_base_rule() {
    let subject = ConsentSubject::Principal(principal(5));
    let thread = ConsentScope::Thread(space(1), ThreadId::from_bytes([1; 16]));
    let base = manifest(
        1,
        vec![
            mention_rule(subject.clone(), ConsentScope::Global, None, 100),
            mention_rule(subject.clone(), thread, None, 100),
        ],
    );
    let left = manifest(
        2,
        vec![
            mention_rule(subject.clone(), thread, None, 100),
            mention_rule(subject.clone(), thread, Some(WakeLevel::Normal), 100),
        ],
    );
    let right = manifest(2, base.rules.clone());
    assert!(validate_narrowing(&base, &left).is_ok());
    assert!(validate_narrowing(&base, &right).is_ok());

    let merged = merge_narrowings(&base, &left, &right).unwrap();
    let world = ConsentWorld {
        sender: Some(principal(5)),
        space: Some(space(1)),
        thread: Some(ThreadId::from_bytes([1; 16])),
        ..Default::default()
    };
    let left_result = evaluate_private_consent(
        Timestamp::from_millis(1),
        Some(&left),
        ConsentAction::Mention,
        &world,
        PrincipalKind::Human,
        None,
    );
    let merged_result = evaluate_private_consent(
        Timestamp::from_millis(1),
        Some(&merged),
        ConsentAction::Mention,
        &world,
        PrincipalKind::Human,
        None,
    );
    assert_eq!(left_result, merged_result);
    assert_eq!(
        merged_result,
        rtk_policy::ConsentResult::Allow {
            ceiling: Some(WakeLevel::Normal),
        }
    );
}

#[test]
fn merge_matches_duplicate_base_rules_injectively() {
    let make = |expiry| {
        ConsentRule::new(
            ConsentSubject::Unknown,
            ConsentAction::Contact,
            ConsentDecision::Allow,
            Some(WakeLevel::Urgent),
            ConsentScope::Space(space(1)),
            Some(Timestamp::from_millis(expiry)),
            false,
            None,
            None,
        )
        .unwrap()
    };
    let base = manifest(1, vec![make(200), make(200)]);
    let left = manifest(2, base.rules.clone());
    let right = manifest(2, vec![make(50), make(200)]);
    assert!(validate_narrowing(&base, &left).is_ok());
    assert!(validate_narrowing(&base, &right).is_ok());

    let merged = merge_narrowings(&base, &left, &right).unwrap();
    let world = ConsentWorld {
        unknown_sender: true,
        space: Some(space(1)),
        ..Default::default()
    };
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(100),
            Some(&right),
            ConsentAction::Contact,
            &world,
            PrincipalKind::Human,
            None,
        ),
        rtk_policy::ConsentResult::Ask
    );
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(100),
            Some(&merged),
            ConsentAction::Contact,
            &world,
            PrincipalKind::Human,
            None,
        ),
        rtk_policy::ConsentResult::Ask
    );
}

#[test]
fn merge_is_idempotent_for_rewritten_rules() {
    let make = |subject, scope| mention_rule(subject, scope, None, 100);
    let role = ConsentSubject::Role {
        space: space(1),
        role: "r".to_owned(),
    };
    let base = manifest(
        1,
        vec![
            make(ConsentSubject::Anyone, ConsentScope::Space(space(1))),
            make(ConsentSubject::Anyone, ConsentScope::Global),
        ],
    );
    let left = manifest(
        2,
        vec![
            make(ConsentSubject::Anyone, ConsentScope::Space(space(1))),
            make(role.clone(), ConsentScope::Global),
        ],
    );
    assert!(validate_narrowing(&base, &left).is_ok());

    let merged = merge_narrowings(&base, &left, &left).unwrap();
    let world = ConsentWorld {
        sender: Some(principal(3)),
        sender_roles: [(space(1), "r".to_owned())].into_iter().collect(),
        ..Default::default()
    };
    let left_result = evaluate_private_consent(
        Timestamp::from_millis(1),
        Some(&left),
        ConsentAction::Mention,
        &world,
        PrincipalKind::Human,
        None,
    );
    let merged_result = evaluate_private_consent(
        Timestamp::from_millis(1),
        Some(&merged),
        ConsentAction::Mention,
        &world,
        PrincipalKind::Human,
        None,
    );
    assert_eq!(
        left_result,
        rtk_policy::ConsentResult::Allow { ceiling: None }
    );
    assert_eq!(merged_result, left_result);
}

#[test]
fn reordered_narrowing_is_valid_and_merges_with_itself() {
    let make = |subject, scope| mention_rule(subject, scope, None, 100);
    let role = ConsentSubject::Role {
        space: space(1),
        role: "r".to_owned(),
    };
    let base = manifest(
        1,
        vec![
            make(ConsentSubject::Anyone, ConsentScope::Global),
            make(role.clone(), ConsentScope::Global),
        ],
    );
    let side = manifest(
        2,
        vec![
            make(role, ConsentScope::Global),
            make(
                ConsentSubject::Anyone,
                ConsentScope::Thread(space(1), ThreadId::from_bytes([1; 16])),
            ),
        ],
    );
    assert!(validate_narrowing(&base, &side).is_ok());
    let merged = merge_narrowings(&base, &side, &side).unwrap();
    assert_eq!(merged.rules, side.rules);
    assert_eq!(merged.base_version, Some(base.version));
    assert_eq!(merged.version, side.version + 1);
}

#[test]
fn narrowing_cannot_add_unmatched_allowances_or_asks() {
    let make = |subject, decision, ceiling, expiry| {
        ConsentRule::new(
            subject,
            ConsentAction::Contact,
            decision,
            ceiling,
            ConsentScope::Global,
            Some(Timestamp::from_millis(expiry)),
            false,
            None,
            None,
        )
        .unwrap()
    };
    let base = manifest(
        1,
        vec![make(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            None,
            200,
        )],
    );
    let right = manifest(
        2,
        vec![make(
            ConsentSubject::Principal(principal(1)),
            ConsentDecision::Allow,
            None,
            200,
        )],
    );
    let stranger = ConsentWorld {
        sender: Some(principal(2)),
        ..Default::default()
    };
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(1),
            Some(&right),
            ConsentAction::Contact,
            &stranger,
            PrincipalKind::Human,
            None,
        ),
        rtk_policy::ConsentResult::Ask
    );
    for (decision, ceiling, expiry) in [
        (ConsentDecision::Allow, Some(WakeLevel::Urgent), 50),
        (ConsentDecision::Allow, None, 50),
        (ConsentDecision::Ask, None, 200),
    ] {
        let left = manifest(
            2,
            vec![
                base.rules[0].clone(),
                make(ConsentSubject::Anyone, decision, ceiling, expiry),
            ],
        );
        assert_eq!(
            validate_narrowing(&base, &left),
            Err(PolicyError::NonMonotoneConsent)
        );
        for (left, right) in [(&left, &right), (&right, &left)] {
            let error = merge_narrowings(&base, left, right).unwrap_err();
            assert_eq!(error, PolicyError::NonMonotoneConsent);
            assert_eq!(error.outcome().to_string(), "policy-denied");
        }
    }
}

#[test]
fn different_base_expiries_with_the_same_key_are_ambiguous() {
    let make = |expiry| {
        mention_rule(
            ConsentSubject::Principal(principal(1)),
            ConsentScope::Global,
            None,
            expiry,
        )
    };
    let base = manifest(1, vec![make(100), make(200)]);
    let left = manifest(2, vec![make(100), make(50)]);
    let right = manifest(2, vec![make(50), make(200)]);
    let third = manifest(2, vec![make(100), make(100)]);
    // `left` can be read as shortening either rule, so merging it would guess an identity.
    // `right` and `third` each have one possible pairing, so they merge rule by rule.
    for side in [&left, &right, &third] {
        assert!(validate_narrowing(&base, side).is_ok());
    }
    for (left, right) in [(&left, &right), (&right, &left), (&left, &third)] {
        assert_eq!(
            merge_narrowings(&base, left, right),
            Err(PolicyError::CasConflict)
        );
    }
    let merged = merge_narrowings(&base, &right, &third).unwrap();
    assert!(merged.rules.contains(&make(50)) && merged.rules.contains(&make(100)));
}

#[test]
fn a_shorter_allow_does_not_lapse_a_concurrent_deny_early() {
    let base = manifest(
        1,
        vec![mention_rule(
            ConsentSubject::Anyone,
            ConsentScope::Global,
            None,
            200,
        )],
    );
    let left = manifest(
        2,
        vec![mention_rule(
            ConsentSubject::Anyone,
            ConsentScope::Global,
            None,
            50,
        )],
    );
    let right = manifest(
        2,
        vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Mention,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                Some(Timestamp::from_millis(200)),
                false,
                None,
                None,
            )
            .unwrap(),
        ],
    );
    let merged = merge_narrowings(&base, &left, &right).unwrap();
    for (time, expected) in [
        (
            100,
            rtk_policy::ConsentResult::Deny {
                revealed_rule: None,
            },
        ),
        (201, rtk_policy::ConsentResult::Ask),
    ] {
        assert_eq!(
            evaluate_private_consent(
                Timestamp::from_millis(time),
                Some(&merged),
                ConsentAction::Mention,
                &ConsentWorld::default(),
                PrincipalKind::Human,
                None,
            ),
            expected
        );
    }
}
