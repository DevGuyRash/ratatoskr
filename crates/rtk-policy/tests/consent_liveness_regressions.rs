use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{PrincipalId, SpaceId, ThreadId, Timestamp, WakeLevel};

use ConsentAction::*;
use ConsentDecision::*;
use ConsentScope::*;
use ConsentSubject::*;

fn p(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
fn s(n: u8) -> SpaceId {
    SpaceId::from_bytes([n; 16])
}
fn th(n: u8) -> ThreadId {
    ThreadId::from_bytes([n; 16])
}
fn m(version: u64, base: Option<u64>, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: p(9),
        version,
        base_version: base,
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}
fn r(
    subject: ConsentSubject,
    action: ConsentAction,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    scope: ConsentScope,
    expiry: Option<u64>,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        action,
        decision,
        ceiling,
        scope,
        expiry.map(Timestamp::from_millis),
        false,
        None,
        None,
    )
    .unwrap()
}
fn unrelated_deny(n: u8) -> ConsentRule {
    r(Principal(p(n)), Contact, Deny, None, Global, None)
}

// ---- R1 residual (a): a same-key allow sibling blocks a forced pairing ---------------------------

/// Spec 10 acceptance 46 verbatim on a base whose wake ceiling varies over time: urgent until 500,
/// interrupt until 1000 (two allows with the same subject, action and scope). One device lowers the
/// urgent allow to normal and adds D1; the other lowers it to none and adds D2. Each side's pairing
/// is forced: the urgent allow cannot become the interrupt one (that would raise its ceiling).
#[test]
fn acceptance_46_with_a_time_varying_ceiling() {
    let long = r(
        Anyone,
        Wake,
        Allow,
        Some(WakeLevel::Interrupt),
        Global,
        Some(1000),
    );
    let short = r(
        Anyone,
        Wake,
        Allow,
        Some(WakeLevel::Urgent),
        Global,
        Some(500),
    );
    let base = m(1, None, vec![long.clone(), short.clone()]);
    let (d1, d2) = (unrelated_deny(1), unrelated_deny(2));
    let left = m(
        2,
        Some(1),
        vec![
            long.clone(),
            r(
                Anyone,
                Wake,
                Allow,
                Some(WakeLevel::Normal),
                Global,
                Some(500),
            ),
            d1.clone(),
        ],
    );
    let right = m(
        2,
        Some(1),
        vec![
            long.clone(),
            r(
                Anyone,
                Wake,
                Allow,
                Some(WakeLevel::None),
                Global,
                Some(500),
            ),
            d2.clone(),
        ],
    );
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    for (a, b) in [(&left, &right), (&right, &left)] {
        let merged =
            merge_narrowings(&base, a, b).expect("acceptance 46: concurrent narrowings must merge");
        assert!(merged.rules.contains(&d1) && merged.rules.contains(&d2));
        assert!(merged.rules.contains(&r(
            Anyone,
            Wake,
            Allow,
            Some(WakeLevel::None),
            Global,
            Some(500)
        )));
        assert!(merged.rules.contains(&long));
    }
}

/// Two same-key allows with different expiries; one device shortens the earlier one, the other
/// caps the later one. Both pairings are forced (an allow can never take a later expiry).
#[test]
fn shortening_one_of_two_same_key_allows_merges_with_a_cap_on_the_other() {
    let early = r(Principal(p(1)), Mention, Allow, None, Global, Some(100));
    let late = r(Principal(p(1)), Mention, Allow, None, Global, Some(200));
    let base = m(1, None, vec![early.clone(), late.clone()]);
    let left = m(
        2,
        Some(1),
        vec![
            r(Principal(p(1)), Mention, Allow, None, Global, Some(90)),
            late.clone(),
        ],
    );
    let right = m(
        2,
        Some(1),
        vec![
            early.clone(),
            r(
                Principal(p(1)),
                Mention,
                Allow,
                Some(WakeLevel::Normal),
                Global,
                Some(200),
            ),
        ],
    );
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    let merged =
        merge_narrowings(&base, &left, &right).expect("forced pairings must merge (invariant 62)");
    assert!(
        merged
            .rules
            .contains(&r(Principal(p(1)), Mention, Allow, None, Global, Some(90)))
    );
    assert!(merged.rules.contains(&r(
        Principal(p(1)),
        Mention,
        Allow,
        Some(WakeLevel::Normal),
        Global,
        Some(200)
    )));
}

/// Sanity: a genuinely ambiguous edit stays refused (round 3's regression, left/right pair).
#[test]
fn genuinely_ambiguous_edit_is_still_refused() {
    let make = |e| r(Principal(p(1)), Mention, Allow, None, Global, Some(e));
    let base = m(1, None, vec![make(100), make(200)]);
    let left = m(2, Some(1), vec![make(100), make(50)]);
    let right = m(2, Some(1), vec![make(50), make(200)]);
    assert_eq!(
        merge_narrowings(&base, &left, &right),
        Err(PolicyError::CasConflict)
    );
    assert_eq!(
        merge_narrowings(&base, &right, &left),
        Err(PolicyError::CasConflict)
    );
}

// ---- R1 residual (b): the merge's greedy pairing dead-ends beside a narrower sibling -------------

/// "Allow mentions from anyone in space S1, but ask in thread T1", space allow listed first. One
/// device revokes the space allow (kind 2, allow -> deny); the other only adds an unrelated deny.
#[test]
fn revoking_a_space_allow_beside_a_thread_ask_merges_with_an_added_deny() {
    let space_allow = r(Anyone, Mention, Allow, None, Space(s(1)), Some(1_000));
    let thread_ask = r(Anyone, Mention, Ask, None, Thread(s(1), th(1)), Some(500));
    let base = m(1, None, vec![space_allow.clone(), thread_ask.clone()]);
    let revoked = r(Anyone, Mention, Deny, None, Space(s(1)), Some(1_000));
    let left = m(2, Some(1), vec![revoked.clone(), thread_ask.clone()]);
    let right = m(
        2,
        Some(1),
        vec![space_allow.clone(), thread_ask.clone(), unrelated_deny(7)],
    );
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    let merged =
        merge_narrowings(&base, &left, &right).expect("kind 2 + kind 1 must merge (invariant 62)");
    assert!(merged.rules.contains(&revoked) && merged.rules.contains(&unrelated_deny(7)));
}

/// The same revocation must merge with either ordering of the base rules (spec 10 invariant 56).
#[test]
fn same_revocation_merges_when_the_thread_ask_is_listed_first() {
    let space_allow = r(Anyone, Mention, Allow, None, Space(s(1)), Some(1_000));
    let thread_ask = r(Anyone, Mention, Ask, None, Thread(s(1), th(1)), Some(500));
    let base = m(1, None, vec![thread_ask.clone(), space_allow.clone()]);
    let revoked = r(Anyone, Mention, Deny, None, Space(s(1)), Some(1_000));
    let left = m(2, Some(1), vec![thread_ask.clone(), revoked.clone()]);
    let right = m(
        2,
        Some(1),
        vec![thread_ask.clone(), space_allow.clone(), unrelated_deny(7)],
    );
    let merged =
        merge_narrowings(&base, &left, &right).expect("kind 2 + kind 1 must merge (invariant 62)");
    assert!(merged.rules.contains(&revoked) && merged.rules.contains(&unrelated_deny(7)));
}

/// Same base; one device revokes the space allow, the other shortens it (kind 2 + kind 4).
#[test]
fn revocation_and_a_shorter_expiry_of_the_same_allow_merge() {
    let space_allow = r(Anyone, Mention, Allow, None, Space(s(1)), Some(1_000));
    let thread_ask = r(Anyone, Mention, Ask, None, Thread(s(1), th(1)), Some(500));
    let base = m(1, None, vec![space_allow.clone(), thread_ask.clone()]);
    let left = m(
        2,
        Some(1),
        vec![
            r(Anyone, Mention, Deny, None, Space(s(1)), Some(1_000)),
            thread_ask.clone(),
        ],
    );
    let right = m(
        2,
        Some(1),
        vec![
            r(Anyone, Mention, Allow, None, Space(s(1)), Some(800)),
            thread_ask.clone(),
        ],
    );
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    let merged =
        merge_narrowings(&base, &left, &right).expect("kind 2 + kind 4 must merge (invariant 62)");
    let world = ConsentWorld {
        sender: Some(p(1)),
        space: Some(s(1)),
        ..Default::default()
    };
    assert!(matches!(
        evaluate_private_consent(
            Timestamp::from_millis(10),
            Some(&merged),
            Mention,
            &world,
            PrincipalKind::Human,
            None
        ),
        ConsentResult::Deny { .. }
    ));
}

/// Round 4's o_allow_to_deny probe is now accepted by validation; merged with a concurrent
/// narrowing that only adds an unrelated deny, it must merge too.
#[test]
fn accepted_allow_to_deny_next_to_a_narrower_sibling_merges_with_an_added_deny() {
    let broad = r(Anyone, Mention, Allow, None, Global, Some(100));
    let narrow = r(Anyone, Mention, Allow, None, Space(s(1)), Some(100));
    let base = m(1, None, vec![broad.clone(), narrow.clone()]);
    let denied = r(Anyone, Mention, Deny, None, Global, Some(100));
    let left = m(2, Some(1), vec![denied.clone(), narrow.clone()]);
    let right = m(
        2,
        Some(1),
        vec![broad.clone(), narrow.clone(), unrelated_deny(7)],
    );
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    let merged =
        merge_narrowings(&base, &left, &right).expect("kind 2 + kind 1 must merge (invariant 62)");
    assert!(merged.rules.contains(&denied) && merged.rules.contains(&unrelated_deny(7)));
}

/// Two devices touch different rules of the space-allow/thread-ask base.
#[test]
fn thread_ask_to_deny_and_space_allow_to_deny_merge() {
    let space_allow = r(Anyone, Mention, Allow, None, Space(s(1)), Some(1_000));
    let thread_ask = r(Anyone, Mention, Ask, None, Thread(s(1), th(1)), Some(500));
    let base = m(1, None, vec![space_allow.clone(), thread_ask.clone()]);
    let left = m(
        2,
        Some(1),
        vec![
            space_allow.clone(),
            r(Anyone, Mention, Deny, None, Thread(s(1), th(1)), Some(500)),
        ],
    );
    let right = m(
        2,
        Some(1),
        vec![
            r(Anyone, Mention, Deny, None, Space(s(1)), Some(1_000)),
            thread_ask.clone(),
        ],
    );
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    assert!(
        merge_narrowings(&base, &left, &right).is_ok(),
        "kind 2 + kind 2 on different rules must merge"
    );
}
