use rtk_policy::{PolicyError, merge_narrowings, validate_narrowing};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
};
use rtk_types::{PrincipalId, SpaceId, ThreadId, Timestamp};

// Every pair tempts the greedy matcher to give the thread's ask to the broad allow.
// Retrying a complete coverage search for each candidate makes an unbounded lookahead cubic.
fn narrowings(
    rule_count: usize,
    decision: ConsentDecision,
) -> (ConsentManifest, ConsentManifest, ConsentManifest) {
    let make = |index: usize, scope, decision, expiry| {
        ConsentRule::new(
            ConsentSubject::Principal(PrincipalId::from_bytes((index as u128).to_be_bytes())),
            ConsentAction::Mention,
            decision,
            None,
            scope,
            Some(Timestamp::from_millis(expiry)),
            false,
            None,
            None,
        )
        .unwrap()
    };
    let space = SpaceId::from_bytes([1; 16]);
    let thread = ThreadId::from_bytes([1; 16]);
    let mut base = ConsentManifest {
        principal: PrincipalId::from_bytes([9; 16]),
        version: 1,
        base_version: None,
        rules: Vec::new(),
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let mut rules = Vec::new();
    for index in 0..rule_count {
        if index % 2 == 0 {
            base.rules.push(make(
                index / 2,
                ConsentScope::Space(space),
                ConsentDecision::Allow,
                1_000,
            ));
            rules.push(make(index / 2, ConsentScope::Space(space), decision, 1_000));
        } else {
            let ask = make(
                index / 2,
                ConsentScope::Thread(space, thread),
                ConsentDecision::Ask,
                500,
            );
            base.rules.push(ask.clone());
            rules.push(ask);
        }
    }
    let left = ConsentManifest {
        version: 2,
        base_version: Some(1),
        rules,
        ..base.clone()
    };
    let mut right = ConsentManifest {
        version: 2,
        base_version: Some(1),
        ..base.clone()
    };
    right.rules.push(make(
        rule_count,
        ConsentScope::Global,
        ConsentDecision::Deny,
        1_000,
    ));
    (base, left, right)
}

#[test]
fn unrelated_rules_do_not_count_toward_the_lookahead_bound() {
    // Every pair is its own group of candidate pairs, so each dead end is repaired locally.
    for count in [64, 65, 500] {
        let (base, left, right) = narrowings(count, ConsentDecision::Deny);
        for (left, right) in [(&left, &right), (&right, &left)] {
            let merged = merge_narrowings(&base, left, right).expect("forced pairings must merge");
            assert!(validate_narrowing(&base, &merged).is_ok());
        }
    }
    // Added denies that no base rule could have produced do not join a group either.
    let (base, mut left, right) = narrowings(2, ConsentDecision::Deny);
    left.rules.resize(65, right.rules.last().unwrap().clone());
    assert!(merge_narrowings(&base, &left, &right).is_ok());
}

#[test]
fn dead_end_lookahead_is_bounded_per_group() {
    // A broad allow joins every pair into one group: 2 * pairs + 1 base rules.
    for (pairs, merges) in [(31, true), (32, false)] {
        let (mut base, mut left, mut right) = narrowings(2 * pairs, ConsentDecision::Deny);
        let broad = ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Mention,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(Timestamp::from_millis(1_000)),
            false,
            None,
            None,
        )
        .unwrap();
        for manifest in [&mut base, &mut left, &mut right] {
            manifest.rules.insert(0, broad.clone());
        }
        assert!(validate_narrowing(&base, &left).is_ok());
        let result = merge_narrowings(&base, &left, &right);
        if merges {
            assert!(result.is_ok(), "a dead end in a 63-rule group must merge");
        } else {
            assert_eq!(result, Err(PolicyError::CasConflict));
        }
    }
}
