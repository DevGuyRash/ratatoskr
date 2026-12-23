//! When a request's closure fires its burns, from the sequenced state changes alone (PRD §6.5,
//! §8.4).
use rtk_proto::StateChange::{self, *};
use rtk_retention::request::RequestTimeline;
use rtk_types::{
    BurnTrigger::{OnDisputeClose, OnOperationalClose},
    HeaderDigest, Timestamp, defaults,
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
