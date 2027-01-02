//! When a request's closure fires its burns, from the sequenced state changes alone (PRD §6.5,
//! §8.4).
use rtk_proto::StateChange::{self, *};
use rtk_retention::request::{Author, RequestParties, RequestTimeline};
use rtk_types::{
    BurnTrigger::{OnDisputeClose, OnOperationalClose},
    DeviceId, Generation, HeaderDigest, PrincipalId, Timestamp, defaults,
};

const DAY: u64 = 86_400_000;

fn timeline(changes: &[(StateChange, u64)]) -> RequestTimeline {
    let mut timeline = RequestTimeline::default();
    for (index, (change, at)) in changes.iter().enumerate() {
        timeline.record(
            *change,
            HeaderDigest::from_bytes([index as u8 + 1; 32]),
            Timestamp::from_millis(*at),
        );
    }
    timeline
}

fn at(changes: &[(StateChange, u64)], trigger: rtk_types::BurnTrigger) -> Option<u64> {
    timeline(changes)
        .closes_at(trigger)
        .unwrap()
        .map(|at| at.as_millis())
}

#[test]
fn the_operational_close_fires_at_the_first_word_of_it() {
    assert_eq!(at(&[], OnOperationalClose), None);
    assert_eq!(at(&[(Claim, 1), (Renew, 2)], OnOperationalClose), None);
    for change in [Complete, Cancel, DeadLetter] {
        assert_eq!(at(&[(Claim, 1), (change, 5)], OnOperationalClose), Some(5));
    }
}

#[test]
fn a_dispute_closes_after_its_window_and_never_while_it_is_open() {
    let window = defaults::DISPUTE_WINDOW.as_millis();
    let lapse = defaults::ACCEPTANCE_DEADLINE.as_millis();
    assert_eq!(
        at(&[(Complete, 0)], OnDisputeClose),
        Some(lapse + window),
        "never accepted: it lapses first"
    );
    assert_eq!(
        at(&[(Complete, 0), (Accept, DAY)], OnDisputeClose),
        Some(DAY + window)
    );
    let disputed = [(Complete, 0), (Accept, DAY), (Dispute, 2 * DAY)];
    assert_eq!(at(&disputed, OnDisputeClose), None);
    assert_eq!(at(&disputed, OnOperationalClose), Some(0));
    let mut resolved = disputed.to_vec();
    resolved.push((ResolveDispute, 40 * DAY));
    assert_eq!(at(&resolved, OnDisputeClose), Some(40 * DAY));
    resolved.push((Dispute, 41 * DAY));
    assert_eq!(at(&resolved, OnDisputeClose), None);
    // A request that was redriven and closes again starts over.
    assert_eq!(
        at(
            &[(DeadLetter, 0), (Complete, 50 * DAY), (Accept, 51 * DAY)],
            OnDisputeClose
        ),
        Some(51 * DAY + window)
    );
}

#[test]
fn a_request_that_states_its_windows_closes_by_them_also_after_a_redrive() {
    let windows = rtk_types::ClosingWindows {
        acceptance: rtk_types::DurationMs::from_days(1),
        dispute: rtk_types::DurationMs::from_days(2),
    };
    let mut timeline = RequestTimeline::submitted(Some(Submit(windows))).unwrap();
    for (n, change, day) in [(1, DeadLetter, 0), (2, Complete, 10)] {
        let digest = HeaderDigest::from_bytes([n; 32]);
        timeline.record(change, digest, Timestamp::from_millis(day * DAY));
        assert_eq!(
            timeline.closes_at(OnDisputeClose).unwrap(),
            Some(Timestamp::from_millis((day + 3) * DAY))
        );
    }
}

const REQUESTER: u8 = 1;
const WORKER: u8 = 2;
const STRANGER: u8 = 3;
const LEASE: u64 = 60_000;

fn author(n: u8) -> Author {
    Author {
        device: DeviceId::from_bytes([n; 16]),
        principal: PrincipalId::from_bytes([n; 16]),
        may_claim: n != STRANGER,
    }
}

/// What counts, of statements by `(who, change, generation, time)` in order.
fn counted(statements: &[(u8, StateChange, u64, u64)]) -> Vec<bool> {
    let mut parties = RequestParties::new(author(REQUESTER));
    statements
        .iter()
        .map(|(who, change, generation, at)| {
            parties.take(
                *change,
                author(*who),
                Generation(*generation),
                Timestamp::from_millis(*at),
            )
        })
        .collect()
}

/// PRD §6.5, §8.6, §12.4: nobody but its parties changes a request's state for others.
#[test]
fn a_change_counts_only_from_whom_it_belongs_to() {
    let claim = (
        WORKER,
        ClaimFor(rtk_types::DurationMs::from_millis(LEASE)),
        1,
        10,
    );
    for change in [
        Complete,
        Cancel,
        DeadLetter,
        Accept,
        ResolveDispute,
        Renew,
        Decline,
    ] {
        assert_eq!(
            counted(&[claim, (STRANGER, change, 1, 20)]),
            [true, false],
            "{change:?} by a stranger"
        );
    }
    for change in [Complete, Cancel, DeadLetter] {
        assert_eq!(counted(&[claim, (WORKER, change, 1, 20)]), [true, true]);
        assert_eq!(
            counted(&[claim, (WORKER, change, 2, 20)]),
            [true, false],
            "{change:?} at another generation"
        );
        assert_eq!(
            counted(&[claim, (WORKER, change, 1, 10 + LEASE)]),
            [true, false],
            "{change:?} after the lease"
        );
    }
    for change in [Cancel, Accept, ResolveDispute] {
        assert_eq!(counted(&[claim, (REQUESTER, change, 0, 20)]), [true, true]);
    }
    for change in [Accept, ResolveDispute] {
        assert_eq!(counted(&[claim, (WORKER, change, 1, 20)]), [true, false]);
    }
    assert_eq!(counted(&[(REQUESTER, Complete, 0, 20)]), [false]);
    assert_eq!(counted(&[(STRANGER, Dispute, 0, 20)]), [true]);
}

#[test]
fn a_claim_counts_while_no_other_runs_and_the_request_is_open() {
    let lease = ClaimFor(rtk_types::DurationMs::from_millis(LEASE));
    assert_eq!(counted(&[(STRANGER, lease, 1, 10)]), [false]);
    assert_eq!(
        counted(&[(WORKER, lease, 1, 10), (REQUESTER, lease, 2, 20)]),
        [true, false]
    );
    assert_eq!(
        counted(&[(WORKER, lease, 1, 10), (REQUESTER, lease, 2, 10 + LEASE)]),
        [true, true]
    );
    assert_eq!(
        counted(&[
            (WORKER, lease, 1, 10),
            (WORKER, Decline, 1, 20),
            (REQUESTER, lease, 2, 30),
            (WORKER, Complete, 1, 40),
        ]),
        [true, true, true, false]
    );
    assert_eq!(
        counted(&[
            (WORKER, lease, 1, 10),
            (WORKER, Complete, 1, 20),
            (REQUESTER, lease, 2, 10 + LEASE),
        ]),
        [true, true, false]
    );
}

#[test]
fn a_sealed_appointment_only_opens_for_the_current_party_and_request() {
    let space = rtk_types::SpaceId::from_bytes([15; 16]);
    let request = rtk_types::RequestId::from_bytes([34; 16]);
    let mut parties = RequestParties::new(author(REQUESTER));
    let opening = [9; 16];
    let commitment =
        rtk_retention::request::appointment(space, request, author(WORKER).principal, opening)
            .unwrap();
    let mut take = |id, who, change| {
        parties
            .take_in(
                (space, id),
                change,
                author(who),
                Generation(0),
                Timestamp::from_millis(21),
            )
            .unwrap()
    };
    take(request, STRANGER, Appoint(commitment));
    assert!(!take(request, WORKER, AppointedResolve(opening)));
    take(request, REQUESTER, Appoint(commitment));
    assert!(!take(request, STRANGER, AppointedAccept(opening)));
    assert!(!take(
        rtk_types::RequestId::from_bytes([35; 16]),
        WORKER,
        AppointedAccept(opening)
    ));
    assert!(take(request, WORKER, AppointedAccept(opening)));
    take(request, REQUESTER, Appoint([0; 32]));
    assert!(!take(request, WORKER, AppointedResolve(opening)));
}

#[test]
fn a_sequenced_replacement_claim_converges_even_before_revocation_news() {
    let target = (
        rtk_types::SpaceId::from_bytes([8; 16]),
        rtk_types::RequestId::from_bytes([9; 16]),
    );
    let mut current = RequestParties::new(author(REQUESTER));
    let lease = ClaimFor(rtk_types::DurationMs::from_millis(LEASE));
    assert!(
        current
            .take_in(
                target,
                lease,
                author(WORKER),
                Generation(1),
                Timestamp::from_millis(10)
            )
            .unwrap()
    );
    let mut behind = current;
    current.release();
    for state in [&mut current, &mut behind] {
        assert!(
            state
                .take_in(
                    target,
                    lease,
                    author(REQUESTER),
                    Generation(2),
                    Timestamp::from_millis(20)
                )
                .unwrap()
        );
        assert!(
            !state
                .take_in(
                    target,
                    Complete,
                    author(WORKER),
                    Generation(1),
                    Timestamp::from_millis(30)
                )
                .unwrap()
        );
    }
    assert_eq!(current, behind);
}

#[test]
fn another_close_cannot_settle_an_open_dispute() {
    for close in [Complete, Cancel, DeadLetter] {
        let mut changes = vec![(DeadLetter, 0), (Dispute, DAY), (close, 2 * DAY)];
        assert_eq!(at(&changes, OnDisputeClose), None);
        changes.push((ResolveDispute, 3 * DAY));
        assert_eq!(at(&changes, OnDisputeClose), Some(3 * DAY));
    }
}
