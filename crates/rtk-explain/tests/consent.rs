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
                None,
            ),
            rule(
                ConsentSubject::Anyone,
                ConsentDecision::Allow,
                Some(issued_at),
            ),
        ],
    };
    let at_30 = issued_at.saturating_add(DurationMs::from_days(30));
    let allowances = list(&manifest, at_30);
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
    assert!(allowances.iter().all(|a| !a.older_than_30_days));
    assert!(
        list(&manifest, at_30.saturating_add(DurationMs::from_millis(1)))
            .iter()
            .all(|a| a.older_than_30_days)
    );
    assert_eq!(list(&manifest, expires).len(), 3);
    assert!(
        list(
            &manifest,
            expires.saturating_add(DurationMs::from_millis(1))
        )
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
