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
    assert_eq!(view.outcome, Some(Outcome::Unknown));
    assert!(view.published().is_none());
    assert!(view.revealed_rule.is_none());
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
    assert!(private.manifest().is_some()); // The endpoint's private state is never passed.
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
            assert_eq!(view.outcome, result.sender_outcome(action));
            assert_eq!(view.revealed_rule.is_some(), reveal);
            assert_eq!(view.published().unwrap().manifest(), rules.manifest());
        }
    }
}
