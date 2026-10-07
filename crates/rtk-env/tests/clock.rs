//! Clocks: the manual clock moves only when told and is shared by its clones; the system
//! clock reads real wall time.

use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_types::{DurationMs, Timestamp};
use std::time::{SystemTime, UNIX_EPOCH};

fn elapsed_ms(clock: &dyn Clock, since: Timestamp) -> u64 {
    clock.now().saturating_since(since).as_millis()
}

#[test]
fn manual_clock_clones_share_one_time() {
    let clock = ManualClock::new(Timestamp::from_millis(1_000));
    let seen_by_code_under_test = clock.clone();
    assert_eq!(seen_by_code_under_test.now(), Timestamp::from_millis(1_000));

    assert_eq!(
        clock.advance(DurationMs::from_secs(5)),
        Timestamp::from_millis(6_000)
    );
    assert_eq!(
        elapsed_ms(&seen_by_code_under_test, Timestamp::from_millis(1_000)),
        5_000
    );

    clock.set(Timestamp::from_millis(500));
    assert_eq!(
        seen_by_code_under_test.now(),
        Timestamp::from_millis(500),
        "skew can move time back"
    );
}

#[test]
fn manual_clock_saturates_instead_of_wrapping() {
    let clock = ManualClock::new(Timestamp::from_millis(u64::MAX - 1));
    assert_eq!(
        clock.advance(DurationMs::from_days(1)),
        Timestamp::from_millis(u64::MAX)
    );
}

#[test]
fn manual_clock_advances_are_not_lost_under_concurrency() {
    let clock = ManualClock::new(Timestamp::UNIX_EPOCH);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let clock = clock.clone();
            scope.spawn(move || {
                for _ in 0..1_000 {
                    clock.advance(DurationMs::from_millis(1));
                }
            });
        }
    });
    assert_eq!(clock.now(), Timestamp::from_millis(8_000));
}

#[test]
fn system_clock_reads_wall_time() {
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let now = SystemClock.now().as_millis();
    let after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!(
        before <= now && now <= after,
        "{before} <= {now} <= {after}"
    );
}
