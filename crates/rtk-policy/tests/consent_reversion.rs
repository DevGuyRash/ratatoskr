//! Reverting a compromised key's consent loosening (§4.11, P11): the result is never more
//! permissive than the manifest in force now, nor than the one in force when the suspect range
//! began, and its version moves on.
use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{PrincipalId, Timestamp, WakeLevel};

use ConsentAction::*;
use ConsentDecision::*;
use ConsentScope::*;
use ConsentSubject::*;

const EXPIRY: u64 = 1_000_000;

fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}

fn manifest(version: u64, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: principal(9),
        version,
        base_version: version.checked_sub(1),
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}

fn rule(
    subject: ConsentSubject,
    action: ConsentAction,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        action,
        decision,
        ceiling,
        Global,
        (decision == Allow).then(|| Timestamp::from_millis(EXPIRY)),
        false,
        None,
        None,
    )
    .unwrap()
}

/// Strictness of a decision: a deny is strictest, an unbounded allow the loosest.
fn rank(result: &ConsentResult) -> u8 {
    match result {
        ConsentResult::Deny { .. } => 0,
        ConsentResult::Ask => 1,
        ConsentResult::Allow {
            ceiling: Some(ceiling),
        } => 2 + *ceiling as u8,
        ConsentResult::Allow { ceiling: None } => u8::MAX,
        ConsentResult::Unknown => panic!("a private manifest always decides"),
    }
}

fn decide(manifest: &ConsentManifest, action: ConsentAction, sender: u8) -> u8 {
    rank(&evaluate_private_consent(
        Timestamp::from_millis(10),
        Some(manifest),
        action,
        &ConsentWorld {
            sender: Some(principal(sender)),
            ..Default::default()
        },
        PrincipalKind::Human,
        None,
    ))
}

/// The reversion of `current` to `floor`, checked never to be looser than either for every
/// action and a few senders.
fn reverted(current: &ConsentManifest, floor: &ConsentManifest) -> ConsentManifest {
    let result = revert_consent_to_floor(current, floor, Timestamp::from_millis(10)).unwrap();
    assert_eq!(result.version, current.version + 1);
    assert_eq!(result.base_version, Some(current.version));
    for action in [Contact, Admission, Wake, Mention, Dispatch, Observation] {
        for sender in [1, 2, 3] {
            let decision = decide(&result, action, sender);
            assert!(
                decision <= decide(current, action, sender),
                "{action:?} from {sender} is looser than the current manifest"
            );
            assert!(
                decision <= decide(floor, action, sender),
                "{action:?} from {sender} is looser than the floor"
            );
        }
    }
    result
}

#[test]
fn a_later_deny_survives_and_the_suspect_allow_is_undone() {
    let floor = manifest(1, vec![rule(Anyone, Contact, Allow, None)]);
    let loosened = rule(Anyone, Observation, Allow, None);
    let deny = rule(Principal(principal(1)), Contact, Deny, None);
    let current = manifest(
        3,
        vec![
            rule(Anyone, Contact, Allow, None),
            loosened.clone(),
            deny.clone(),
        ],
    );
    let result = reverted(&current, &floor);
    assert!(result.rules.contains(&deny));
    assert!(!result.rules.contains(&loosened));
    assert!(result.rules.contains(&rule(Anyone, Contact, Allow, None)));
}

#[test]
fn a_raised_ceiling_returns_to_the_floor_and_a_new_one_is_denied() {
    // The range raised a wake ceiling and added a mention allow under a ceiling.
    let floor = manifest(1, vec![rule(Anyone, Wake, Allow, Some(WakeLevel::Normal))]);
    let current = manifest(
        2,
        vec![
            rule(Anyone, Wake, Allow, Some(WakeLevel::Urgent)),
            rule(Anyone, Mention, Allow, Some(WakeLevel::Urgent)),
        ],
    );
    let result = reverted(&current, &floor);
    assert!(
        result
            .rules
            .contains(&rule(Anyone, Wake, Allow, Some(WakeLevel::Normal)))
    );
    assert!(result.rules.contains(&rule(Anyone, Mention, Deny, None)));
    // A ceiling the range removed returns as a deny of its domain.
    let replaced = manifest(2, vec![]);
    let result = reverted(&replaced, &floor);
    assert!(result.rules.contains(&rule(Anyone, Wake, Deny, None)));
}
