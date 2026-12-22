mod common;
use common::*;
use rtk_delivery::*;
use rtk_types::*;

fn stopped() -> Cancellation {
    let mut cancellation = Cancellation::new(
        r(1),
        vec![
            CleanupStep {
                request: r(2),
                deadline: t(10),
                completed_at: None,
            },
            CleanupStep {
                request: r(3),
                deadline: t(20),
                completed_at: None,
            },
        ],
    );
    cancellation.acknowledge().unwrap();
    cancellation.stop().unwrap();
    cancellation
}

#[test]
fn hanging_cleanup_times_out_at_its_deadline_and_force_close_keeps_it_undone() {
    let mut cancellation = stopped();
    cancellation.record_unknown_attempt(a(1)).unwrap();
    assert_eq!(
        cancellation.cleanup(t(9)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(cancellation.expired_cleanup(t(9)).count(), 0);
    assert_eq!(
        cancellation
            .expired_cleanup(t(10))
            .map(|s| s.request)
            .collect::<Vec<_>>(),
        vec![r(2)]
    );
    assert_eq!(
        cancellation
            .cleanup(t(10))
            .unwrap_err()
            .outcome()
            .to_string(),
        "timed-out (state unknown)"
    );
    assert_eq!(cancellation.state(), CancellationState::Stopped);
    cancellation.complete_cleanup(r(3), t(19)).unwrap();
    let record = cancellation.force_close(Ok(()), t(21)).unwrap();
    assert_eq!(record.outstanding_cleanup, vec![r(2)]);
    assert!(record.completed_late.is_empty());
    assert!(record.unknown_attempts.contains(&a(1)));
    assert_eq!(cancellation.state(), CancellationState::ForceClosed);
    assert_eq!(
        cancellation
            .complete_cleanup(r(2), t(21))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn timely_cleanup_can_finish_later_without_retiming_completed_steps() {
    let mut cancellation = stopped();
    cancellation.complete_cleanup(r(2), t(9)).unwrap();
    cancellation.complete_cleanup(r(3), t(19)).unwrap();
    assert_eq!(cancellation.expired_cleanup(t(30)).count(), 0);
    cancellation.complete_cleanup(r(2), t(30)).unwrap();
    cancellation.cleanup(t(30)).unwrap();
    assert_eq!(cancellation.state(), CancellationState::CleanedUp);
    assert_eq!(
        cancellation.cleanup(t(31)).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn late_cleanup_is_recorded_without_claiming_timely_completion() {
    for (completed_at, finish_other) in [(t(10), false), (t(10), true), (t(11), true)] {
        let mut cancellation = stopped();
        cancellation.record_unknown_attempt(a(1)).unwrap();
        assert_eq!(
            cancellation
                .complete_cleanup(r(2), completed_at)
                .unwrap_err()
                .outcome(),
            Outcome::TimedOut
        );
        assert_eq!(cancellation.expired_cleanup(t(11)).count(), 0);
        // Neither a later report nor a backdated duplicate may erase the missed deadline.
        for replay in [t(9), t(12)] {
            assert_eq!(
                cancellation
                    .complete_cleanup(r(2), replay)
                    .unwrap_err()
                    .outcome(),
                Outcome::TimedOut
            );
        }
        if finish_other {
            cancellation.complete_cleanup(r(3), t(19)).unwrap();
        }
        assert_eq!(
            cancellation.cleanup(t(21)).unwrap_err().outcome(),
            Outcome::TimedOut
        );
        let record = cancellation.force_close(Ok(()), t(21)).unwrap();
        assert_eq!(
            record.outstanding_cleanup,
            if finish_other { vec![] } else { vec![r(3)] }
        );
        assert_eq!(record.completed_late, [(r(2), completed_at)].into());
        assert!(record.unknown_attempts.contains(&a(1)));
    }
}

#[test]
fn propagated_child_deadlines_are_reported_independently() {
    let mut tree = CancellationTree::default();
    tree.add(r(1), None).unwrap();
    tree.add(r(2), Some(r(1))).unwrap();
    tree.cancel(r(1), Ok(())).unwrap();
    tree.add_cleanup(
        r(2),
        CleanupStep {
            request: r(3),
            deadline: t(10),
            completed_at: None,
        },
    )
    .unwrap();
    let parent = tree.cancellation_mut(r(1)).unwrap();
    parent.acknowledge().unwrap();
    parent.stop().unwrap();
    parent.cleanup(t(10)).unwrap();
    let child = tree.cancellation_mut(r(2)).unwrap();
    child.acknowledge().unwrap();
    child.stop().unwrap();
    assert_eq!(
        child.cleanup(t(10)).unwrap_err().outcome(),
        Outcome::TimedOut
    );
    assert_eq!(
        child
            .force_close(Ok(()), t(11))
            .unwrap()
            .outstanding_cleanup,
        vec![r(3)]
    );
}
