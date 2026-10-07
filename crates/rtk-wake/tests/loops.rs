use rtk_types::{DurationMs, Outcome, PrincipalId, Timestamp};
use rtk_wake::*;
use std::collections::BTreeSet;
fn p(n: u128) -> PrincipalId {
    PrincipalId::from_bytes(n.to_le_bytes())
}
fn t(n: u64) -> Timestamp {
    Timestamp::from_millis(n)
}

#[test]
fn ordinary_request_and_reply_do_not_quarantine_participants() {
    let mut cycles = WakeCycleDetector::default();
    assert_eq!(
        cycles.record_edge(t(1), p(1), p(2)).unwrap(),
        CycleDecision::Allowed
    );
    assert_eq!(
        cycles.record_edge(t(2), p(2), p(1)).unwrap(),
        CycleDecision::Allowed
    );
    assert_eq!(
        cycles.record_edge(t(3), p(1), p(2)).unwrap(),
        CycleDecision::Allowed
    );
    assert_eq!(
        cycles.record_edge(t(4), p(2), p(1)).unwrap(),
        CycleDecision::Quarantine(BTreeSet::from([p(1), p(2)]))
    );
    assert!(!cycles.is_quarantined(p(3)));
}

#[test]
fn expired_quorum_cannot_be_resurrected() {
    let mut quorum = QuorumWake::new(2, [p(1), p(2)], t(10)).unwrap();
    quorum.record_receipt(t(1), p(1));
    assert_eq!(quorum.outcome(t(10)), Some(Outcome::ExpiredUnmet));
    assert!(!quorum.record_claim(t(11), p(2)));
    assert_eq!(quorum.outcome(t(11)), Some(Outcome::ExpiredUnmet));
}

#[test]
fn cycle_window_expires_and_released_participants_start_clean() {
    let mut cycles = WakeCycleDetector::new(DurationMs::from_millis(10), 8);
    for (now, from, to) in [(0, 1, 2), (1, 2, 1), (10, 1, 2), (11, 2, 1)] {
        assert_eq!(
            cycles.record_edge(t(now), p(from), p(to)),
            Ok(CycleDecision::Allowed)
        );
    }
    assert_eq!(
        cycles.record_edge(t(12), p(1), p(2)),
        Ok(CycleDecision::Allowed)
    );
    assert_eq!(
        cycles.record_edge(t(13), p(2), p(1)),
        Ok(CycleDecision::Quarantine(BTreeSet::from([p(1), p(2)])))
    );
    cycles.release(p(1));
    cycles.release(p(2));
    assert!(!cycles.is_quarantined(p(1)));
    assert_eq!(
        cycles.record_edge(t(14), p(1), p(2)),
        Ok(CycleDecision::Allowed)
    );
    assert_eq!(
        cycles.record_edge(t(15), p(2), p(1)),
        Ok(CycleDecision::Allowed)
    );
}

#[test]
fn graph_cap_fails_closed_and_expired_edges_free_capacity() {
    let mut cycles = WakeCycleDetector::new(DurationMs::from_millis(10), 2);
    assert_eq!(
        cycles.record_edge(t(0), p(1), p(2)),
        Ok(CycleDecision::Allowed)
    );
    assert_eq!(
        cycles.record_edge(t(0), p(2), p(3)),
        Ok(CycleDecision::Allowed)
    );
    assert_eq!(
        cycles.record_edge(t(0), p(3), p(4)),
        Err(WakeError::Overloaded)
    );
    assert_eq!(
        cycles.record_edge(t(10), p(3), p(4)),
        Ok(CycleDecision::Allowed)
    );
}

#[test]
fn wide_dag_and_long_chain_do_not_enumerate_paths_or_recurse() {
    let mut cycles = WakeCycleDetector::new(DurationMs::from_secs(60), 8192);
    // The old recursion explored 2^28 failed paths for this acyclic graph.
    for layer in 0..28 {
        for left in 0..2 {
            for right in 0..2 {
                for _ in 0..2 {
                    assert_eq!(
                        cycles.record_edge(t(1), p(2 * layer + left), p(2 * (layer + 1) + right)),
                        Ok(CycleDecision::Allowed)
                    );
                }
            }
        }
    }
    for _ in 0..2 {
        assert_eq!(
            cycles.record_edge(t(1), p(10_000), p(0)),
            Ok(CycleDecision::Allowed)
        );
    }
    // A deep path is safe without consuming call-stack space.
    let mut chain = WakeCycleDetector::new(DurationMs::from_secs(60), 4096);
    for node in 0..2048 {
        for _ in 0..2 {
            assert_eq!(
                chain.record_edge(t(1), p(node), p(node + 1)),
                Ok(CycleDecision::Allowed)
            );
        }
    }
    assert_eq!(
        chain.record_edge(t(1), p(2048), p(0)),
        Ok(CycleDecision::Allowed)
    );
    let CycleDecision::Quarantine(participants) = chain.record_edge(t(1), p(2048), p(0)).unwrap()
    else {
        panic!("repeated chain must close a cycle")
    };
    assert_eq!(participants.len(), 2049);
}

#[test]
fn quorum_counts_distinct_principals_before_deadline_and_latches_fired() {
    let mut quorum = QuorumWake::new(2, [p(1), p(2)], t(10)).unwrap();
    assert!(!quorum.record_receipt(t(1), p(3)));
    assert!(quorum.record_receipt(t(1), p(1)));
    assert!(!quorum.record_claim(t(2), p(1)));
    assert_eq!(quorum.outcome(t(3)), None);
    assert!(quorum.record_claim(t(9), p(2)));
    assert_eq!(quorum.outcome(t(10)), Some(Outcome::Fired));
    assert_eq!(quorum.outcome(t(100)), Some(Outcome::Fired));
    let mut expired = QuorumWake::new(1, [p(1)], t(10)).unwrap();
    assert!(!expired.record_receipt(t(10), p(1)));
    assert_eq!(expired.outcome(t(10)), Some(Outcome::ExpiredUnmet));
    assert!(
        !expired.record_receipt(t(1), p(1)),
        "even a regressed clock cannot reopen a terminal quorum"
    );
}

#[test]
fn authenticated_hops_and_derived_reply_depth_are_bounded() {
    assert_eq!(validate_hop_count(None, 0, 8), Ok(()));
    assert_eq!(validate_hop_count(Some(7), 8, 8), Ok(()));
    for (parent, hop, maximum) in [
        (Some(8), 9, 8),
        (Some(1), 3, 8),
        (None, 1, 8),
        (Some(u32::MAX), u32::MAX, u32::MAX),
    ] {
        assert_eq!(
            validate_hop_count(parent, hop, maximum),
            Err(WakeError::InvalidAncestry)
        );
    }
    let max_depth = rtk_types::defaults::MAX_AUTO_REPLY_DEPTH;
    assert_eq!(check_auto_reply_depth(1, Some(7), max_depth), Ok(()));
    assert_eq!(
        check_auto_reply_depth(1, Some(8), max_depth),
        Err(WakeError::ReplyDepthLimit)
    );
    assert_eq!(
        check_auto_reply_depth(8, None, max_depth),
        Err(WakeError::ReplyDepthLimit)
    );
}
