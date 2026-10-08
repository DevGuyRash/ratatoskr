use rtk_policy::{PolicyError, merge_narrowings, validate_narrowing};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
};
use rtk_types::{PrincipalId, SpaceId, ThreadId, Timestamp};
use std::time::{Duration, Instant};

// Every pair tempts the greedy matcher to give the thread's ask to the broad allow.
// Retrying a complete coverage search for each pair makes unbounded lookahead cubic.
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
fn dead_end_lookahead_has_a_fixed_rule_limit() {
    for (count, merges) in [(64, true), (65, false)] {
        let (base, left, right) = narrowings(count, ConsentDecision::Deny);
        assert!(validate_narrowing(&base, &left).is_ok());
        assert!(validate_narrowing(&base, &right).is_ok());
        for (left, right) in [(&left, &right), (&right, &left)] {
            let result = merge_narrowings(&base, left, right);
            if merges {
                assert!(result.is_ok(), "small forced pairing must merge");
            } else {
                assert!(matches!(result, Err(PolicyError::CasConflict)));
            }
        }
    }
    // Extra denies count toward the search bound, even when the base is small.
    let (base, mut left, right) = narrowings(2, ConsentDecision::Deny);
    left.rules.resize(65, right.rules.last().unwrap().clone());
    assert!(validate_narrowing(&base, &left).is_ok());
    assert!(matches!(
        merge_narrowings(&base, &left, &right),
        Err(PolicyError::CasConflict)
    ));
}

#[test]
fn large_greedy_pairings_do_not_pay_for_lookahead() {
    let (base, left, right) = narrowings(128, ConsentDecision::Ask);
    let merged = merge_narrowings(&base, &left, &right)
        .expect("the search limit is not a manifest size limit");
    assert!(validate_narrowing(&base, &merged).is_ok());
}

#[test]
fn crafted_2000_rule_dead_ends_finish_under_a_second() {
    let (base, left, right) = narrowings(2_000, ConsentDecision::Deny);
    let started = Instant::now();
    let result = merge_narrowings(&base, &left, &right);
    let elapsed = started.elapsed();
    eprintln!("2,000-rule dead-end merge: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(1),
        "dead-end lookahead took {elapsed:?}"
    );
    assert!(matches!(result, Err(PolicyError::CasConflict)));
}
