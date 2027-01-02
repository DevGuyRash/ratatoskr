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
    for (now, from, to) in [(0, 1, 2), (15_000, 2, 1), (30_000, 1, 2), (45_000, 2, 1)] {
        assert_eq!(
            cycles.record_edge(t(now), p(from), p(to)),
            Ok(CycleDecision::Allowed)
        );
    }
    assert!(!cycles.is_quarantined(p(1)));
    assert!(!cycles.is_quarantined(p(2)));
}

#[test]
fn self_wakes_do_not_quarantine_or_consume_graph_capacity() {
    let mut cycles = WakeCycleDetector::new(DurationMs::from_secs(60), 1, 2);
    for now in 0..20 {
        assert_eq!(
            cycles.record_edge(t(now), p(1), p(1)),
            Ok(CycleDecision::Allowed)
        );
    }
    assert!(!cycles.is_quarantined(p(1)));
    assert_eq!(
        cycles.record_edge(t(20), p(2), p(3)),
        Ok(CycleDecision::Allowed)
    );
}

#[test]
fn sustained_slow_cycles_reach_the_default_threshold() {
    let mut cycles = WakeCycleDetector::default();
    let repeats = rtk_types::defaults::MAX_AUTO_REPLY_DEPTH;
    for hop in 0..2 * repeats {
        let (from, to) = if hop % 2 == 0 { (1, 2) } else { (2, 1) };
        let expected = if hop + 1 == 2 * repeats {
            CycleDecision::Quarantine(BTreeSet::from([p(1), p(2)]))
        } else {
            CycleDecision::Allowed
        };
        assert_eq!(
            cycles.record_edge(t(hop * 35_000), p(from), p(to)),
            Ok(expected)
        );
    }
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
    let mut cycles = WakeCycleDetector::new(DurationMs::from_millis(10), 8, 2);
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
    let mut cycles = WakeCycleDetector::new(DurationMs::from_millis(10), 2, 2);
    assert_eq!(
        cycles.record_edge(t(0), p(1), p(2)),
        Ok(CycleDecision::Allowed)
    );
    assert_eq!(
        cycles.record_edge(t(0), p(2), p(3)),
        Ok(CycleDecision::Allowed)
    );
    assert!(cycles.can_track(t(0), p(1), p(2)));
    assert!(!cycles.can_track(t(0), p(3), p(4)));
    assert!(cycles.can_track(t(10), p(3), p(4)));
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
    let mut cycles = WakeCycleDetector::new(DurationMs::from_secs(60), 8192, 2);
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
    let mut chain = WakeCycleDetector::new(DurationMs::from_secs(60), 4096, 2);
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

#[test]
fn a_longer_loop_stays_stopped_while_its_participants_still_try() {
    let mut cycles = WakeCycleDetector::new(DurationMs::from_millis(10), 8, 1);
    for (from, to) in [(1, 2), (2, 3), (3, 1)] {
        cycles.record_edge(t(1), p(from), p(to)).unwrap();
    }
    // Neither somebody outside the loop nor a participant's wake to them keeps it going.
    assert!(cycles.attempt(t(9), p(4), p(1)).is_empty());
    assert!(cycles.attempt(t(9), p(2), p(4)).is_empty());
    assert!(cycles.attempt(t(10), p(1), p(2)).is_empty());
    assert_eq!(cycles.attempt(t(11), p(4), p(1)), [p(3)]);
    assert!(cycles.is_quarantined(p(1)) && cycles.is_quarantined(p(2)));
    assert_eq!(cycles.attempt(t(20), p(1), p(2)), [p(1), p(2)]);
    assert!(!cycles.is_quarantined(p(1)));
}

#[test]
fn device_quiet_time_is_pair_specific_and_includes_either_direction() {
    let mut cycles = WakeCycleDetector::new(DurationMs::from_millis(10), 8, 1);
    for peer in [p(2), p(3)] {
        cycles.record_edge(t(1), p(1), peer).unwrap();
        cycles.record_edge(t(1), peer, p(1)).unwrap();
    }
    cycles.record_edge(t(9), p(1), p(2)).unwrap();
    cycles.record_edge(t(10), p(4), p(1)).unwrap();
    assert_eq!(cycles.release_quiet(t(11)), [p(3)]);
    assert!(cycles.is_quarantined(p(1)));
    assert_eq!(cycles.release_quiet(t(19)), [p(1), p(2)]);
    assert!(!cycles.is_quarantined(p(1)));
    assert_eq!(
        cycles.record_edge(t(19), p(2), p(1)),
        Ok(CycleDecision::Allowed)
    );
}
