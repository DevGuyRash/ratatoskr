mod common;
use common::*;
use rtk_explain::consent::*;
use rtk_policy::{ConsentResult, ConsentWorld};
use rtk_proto::{ConsentAction, ConsentDecision, PrincipalKind};
use rtk_types::Outcome;

#[test]
fn unpublished_consent_is_unknown_and_not_a_rule_or_cause() {
    let private = publication(ConsentDecision::Deny, true);
    let view = ConsentView::evaluate(
        principal(2),
        None,
        now(),
        ConsentAction::Contact,
        &ConsentWorld::default(),
        PrincipalKind::Human,
    );
    assert_eq!(view.outcome().cloned(), Some(Outcome::Unknown));
    assert!(view.published().is_none());
    assert!(view.revealed_rule().is_none());
    assert_eq!(
        evaluate(
            now(),
            None,
            ConsentAction::Contact,
            &ConsentWorld::default(),
            PrincipalKind::Human
        ),
        ConsentResult::Unknown
    );
    let private_result = rtk_policy::evaluate_private_consent(
        now(),
        private.manifest(),
        ConsentAction::Contact,
        &ConsentWorld::default(),
        PrincipalKind::Human,
        None,
    );
    assert!(matches!(
        private_result,
        ConsentResult::Deny {
            revealed_rule: Some(_)
        }
    ));
    // Even though the real private evaluation names a denial, the published view above is
    // unknown and contains neither its manifest nor the denying rule.
    assert_eq!(serde_json::to_value(view).unwrap()["outcome"], "unknown");
}

#[test]
fn published_denials_only_reveal_when_the_rule_permits_it() {
    for reveal in [false, true] {
        let rules = publication(ConsentDecision::Deny, reveal);
        for action in [
            ConsentAction::Contact,
            ConsentAction::Wake,
            ConsentAction::Mention,
            ConsentAction::Dispatch,
        ] {
            let result = evaluate(
                now(),
                Some(&rules),
                action,
                &ConsentWorld::default(),
                PrincipalKind::Human,
            );
            let view = ConsentView::evaluate(
                principal(2),
                Some(&rules),
                now(),
                action,
                &ConsentWorld::default(),
                PrincipalKind::Human,
            );
            assert_eq!(view.outcome().cloned(), result.sender_outcome(action));
            assert_eq!(view.revealed_rule().is_some(), reveal);
            assert_eq!(view.published().unwrap().manifest(), rules.manifest());
        }
    }
}

#[test]
fn published_ask_is_a_ceremony_hold_and_private_consent_stays_unknown() {
    let rules = publication(ConsentDecision::Ask, false);
    let view = ConsentView::evaluate(
        principal(2),
        Some(&rules),
        now(),
        ConsentAction::Contact,
        &ConsentWorld::default(),
        PrincipalKind::Human,
    );
    assert_eq!(view.decision(), Some(ConsentDecision::Ask));
    assert_eq!(view.outcome(), Some(&Outcome::DeclinedByRecipientPolicy));
    assert!(view.revealed_rule().is_none());
    let mut s = snapshot();
    s.recipients.get_mut(&principal(2)).unwrap().published = Some(rules);
    let report = rtk_explain::preflight::evaluate(&s, &action());
    assert_eq!(
        report.recipients[0].consent_decision,
        Some(ConsentDecision::Ask)
    );
    s.recipients.get_mut(&principal(2)).unwrap().published = None;
    let report = rtk_explain::preflight::evaluate(&s, &action());
    assert!(report.recipients[0].consent_decision.is_none());
    assert_eq!(report.recipients[0].consent_outcome, Some(Outcome::Unknown));
}

#[test]
fn owner_listing_enumerates_allowances_and_flags_membership_growth_and_age() {
    use rtk_proto::*;
    use rtk_types::*;
    let issued_at = Timestamp::UNIX_EPOCH;
    let space = SpaceId::from_bytes([1; 16]);
    let rule = |subject, decision, expiry| {
        ConsentRule::new(
            subject,
            ConsentAction::Contact,
            decision,
            None,
            ConsentScope::Global,
            expiry,
            false,
            None,
            None,
        )
        .unwrap()
    };
    let expires = issued_at.saturating_add(DurationMs::from_days(60));
    let manifest = ConsentManifest {
        principal: principal(2),
        version: 1,
        base_version: None,
        issued_at,
        rules: vec![
            rule(
                ConsentSubject::Role {
                    space,
                    role: "responders".into(),
                },
                ConsentDecision::Allow,
                Some(expires),
            ),
            rule(
                ConsentSubject::Principal(principal(3)),
                ConsentDecision::Allow,
                Some(expires),
            ),
            rule(
                ConsentSubject::Org(OrgId::from_bytes([1; 16])),
                ConsentDecision::Allow,
                Some(expires),
            ),
            rule(
                ConsentSubject::Principal(principal(4)),
                ConsentDecision::Deny,
                Some(expires),
            ),
            rule(
                ConsentSubject::Principal(principal(5)),
                ConsentDecision::Ask,
                Some(expires),
            ),
            rule(
                ConsentSubject::Anyone,
                ConsentDecision::Allow,
                Some(issued_at),
            ),
        ],
    };
    let at_30 = issued_at.saturating_add(DurationMs::from_days(30));
    let allowances = list(&manifest, &[], at_30).unwrap();
    assert_eq!(allowances.len(), 3);
    assert_eq!(
        allowances
            .iter()
            .map(|a| a.rule.clone())
            .collect::<Vec<_>>(),
        manifest.rules[..3]
    );
    assert_eq!(
        allowances
            .iter()
            .map(|a| a.grows_with_membership)
            .collect::<Vec<_>>(),
        [true, false, true]
    );
    assert!(
        allowances
            .iter()
            .all(|a| a.older_than_30_days == Some(false))
    );
    assert!(
        list(
            &manifest,
            &[],
            at_30.saturating_add(DurationMs::from_millis(1))
        )
        .unwrap()
        .iter()
        .all(|a| a.older_than_30_days == Some(true))
    );
    assert_eq!(list(&manifest, &[], expires).unwrap().len(), 3);
    assert!(
        list(
            &manifest,
            &[],
            expires.saturating_add(DurationMs::from_millis(1))
        )
        .unwrap()
        .is_empty()
    );
    let mut world = ConsentWorld {
        sender: Some(principal(1)),
        ..Default::default()
    };
    let before = rtk_policy::evaluate_private_consent(
        at_30,
        Some(&manifest),
        ConsentAction::Contact,
        &world,
        PrincipalKind::Human,
        None,
    );
    assert!(!before.is_allow());
    world.sender_roles.insert((space, "responders".into()));
    assert!(
        rtk_policy::evaluate_private_consent(
            at_30,
            Some(&manifest),
            ConsentAction::Contact,
            &world,
            PrincipalKind::Human,
            None
        )
        .is_allow()
    );
    assert!(
        ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Contact,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None
        )
        .is_err()
    );
}

#[test]
fn owner_listing_flags_every_audience_that_can_grow_without_a_rule_change() {
    use rtk_proto::*;
    use rtk_types::*;
    let space = SpaceId::from_bytes([1; 16]);
    for (subject, scope, grows) in [
        (ConsentSubject::Anyone, ConsentScope::Global, true),
        (ConsentSubject::Anyone, ConsentScope::Space(space), true),
        (ConsentSubject::ViaBridge, ConsentScope::Global, true),
        (ConsentSubject::Unknown, ConsentScope::Global, true),
        (
            ConsentSubject::Principal(principal(3)),
            ConsentScope::Space(space),
            false,
        ),
    ] {
        let manifest = ConsentManifest {
            principal: principal(2),
            version: 1,
            base_version: None,
            issued_at: now(),
            rules: vec![
                ConsentRule::new(
                    subject,
                    ConsentAction::Contact,
                    ConsentDecision::Allow,
                    None,
                    scope,
                    Some(now().saturating_add(DurationMs::from_days(60))),
                    false,
                    None,
                    None,
                )
                .unwrap(),
            ],
        };
        let allowances = list(&manifest, &[], now()).unwrap();
        assert_eq!(allowances.len(), 1);
        assert_eq!(allowances[0].grows_with_membership, grows);
    }
}

#[test]
fn owner_listing_preserves_allowance_age_across_unchanged_manifest_versions() {
    use rtk_proto::*;
    use rtk_types::*;
    let day = |days| Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_days(days));
    let allow = |expiry| {
        ConsentRule::new(
            ConsentSubject::Principal(principal(3)),
            ConsentAction::Contact,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(expiry),
            false,
            None,
            None,
        )
        .unwrap()
    };
    let original = ConsentManifest {
        principal: principal(2),
        version: 1,
        base_version: None,
        issued_at: day(1),
        rules: vec![allow(day(120))],
    };
    let mut narrowed = original.clone();
    narrowed.version = 2;
    narrowed.base_version = Some(1);
    narrowed.issued_at = day(70);
    narrowed.rules.push(
        ConsentRule::new(
            ConsentSubject::Principal(principal(4)),
            ConsentAction::Contact,
            ConsentDecision::Deny,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .unwrap(),
    );
    let mut current = narrowed.clone();
    current.version = 3;
    current.base_version = Some(2);
    current.issued_at = day(99);
    let allowances = list(&current, &[original.clone(), narrowed.clone()], day(100)).unwrap();
    assert_eq!(allowances.len(), 1);
    assert_eq!(allowances[0].older_than_30_days, Some(true));
    assert_eq!(allowances[0].since, day(1));

    // Without the versions that carried it, a rule re-signed yesterday is of unknown age.
    let unread = list(&current, &[], day(100)).unwrap();
    assert_eq!(unread[0].older_than_30_days, None);
    let unread = list(&current, std::slice::from_ref(&original), day(100)).unwrap();
    assert_eq!(unread[0].older_than_30_days, None);

    let mut foreign = original.clone();
    foreign.principal = principal(3);
    let mut future = current.clone();
    future.version += 1;
    for invalid in [
        vec![foreign],
        vec![narrowed.clone(), original.clone()],
        vec![original.clone(), original.clone()],
        vec![current.clone()],
        vec![future],
    ] {
        assert_eq!(
            list(&current, &invalid, day(100)),
            Err(rtk_explain::Error(Outcome::Malformed))
        );
    }

    // A changed expiry is a renewed allowance; its age starts at that change.
    current.rules[0] = allow(day(150));
    assert_eq!(
        list(&current, &[original.clone(), narrowed.clone()], day(100)).unwrap()[0]
            .older_than_30_days,
        Some(false)
    );

    // Removing and then reintroducing an identical rule also starts a new allowance.
    current.rules[0] = original.rules[0].clone();
    narrowed.rules.remove(0);
    assert_eq!(
        list(&current, &[original, narrowed], day(100)).unwrap()[0].older_than_30_days,
        Some(false)
    );
}
