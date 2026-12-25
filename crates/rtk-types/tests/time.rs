//! Time arithmetic never wraps: overflow is `None` or saturates, as each method says.

use rtk_types::{DurationMs, Timestamp};

#[test]
fn durations_convert_units_and_saturate() {
    assert_eq!(DurationMs::from_secs(2).as_millis(), 2_000);
    assert_eq!(DurationMs::from_mins(1), DurationMs::from_secs(60));
    assert_eq!(DurationMs::from_hours(1), DurationMs::from_mins(60));
    assert_eq!(DurationMs::from_days(1), DurationMs::from_hours(24));
    assert_eq!(DurationMs::from_days(u64::MAX).as_millis(), u64::MAX);
    assert_eq!(
        DurationMs::from_millis(u64::MAX).checked_add(DurationMs::from_millis(1)),
        None
    );
    assert_eq!(
        DurationMs::from_millis(5).saturating_sub(DurationMs::from_millis(9)),
        DurationMs::ZERO
    );
    assert_eq!(
        DurationMs::from_millis(3).checked_mul(4),
        Some(DurationMs::from_millis(12))
    );
}

#[test]
fn timestamps_measure_elapsed_time_without_wrapping() {
    let t = Timestamp::from_millis(1_000);
    let later = t.saturating_add(DurationMs::from_secs(2));
    assert_eq!(later.as_millis(), 3_000);
    assert_eq!(later.checked_since(t), Some(DurationMs::from_secs(2)));
    assert_eq!(t.checked_since(later), None);
    assert_eq!(t.saturating_since(later), DurationMs::ZERO);
    assert_eq!(t.checked_sub(DurationMs::from_secs(2)), None);
    assert_eq!(
        Timestamp::from_millis(u64::MAX).checked_add(DurationMs::from_millis(1)),
        None
    );
    assert_eq!(serde_json::to_string(&t).unwrap(), "1000");
}

#[test]
fn a_timestamp_reads_as_a_date_across_leap_days_and_centuries() {
    for (ms, text) in [
        (0, "1970-01-01T00:00:00.000Z"),
        (951_782_400_000, "2000-02-29T00:00:00.000Z"),
        (4_107_542_399_999, "2100-02-28T23:59:59.999Z"),
        (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
        (1_791_454_001_123, "2026-10-08T10:06:41.123Z"),
    ] {
        assert_eq!(Timestamp::from_millis(ms).rfc3339(), text);
    }
    assert!(!Timestamp::from_millis(u64::MAX).rfc3339().is_empty());
}

/// §3.9: revocations count for five minutes, and one minute ahead of the clock that judges them is
/// as far as the clocks of two machines may differ.
#[test]
fn a_date_counts_from_a_minute_ahead_to_the_end_of_its_bound() {
    let now = Timestamp::from_millis(1_700_000_000_000);
    let five = DurationMs::from_mins(5);
    for (ahead, fresh) in [
        (60_001, false),
        (60_000, true),
        (1, true),
        (0, true),
        (-300_000, true),
        (-300_001, false),
    ] {
        let at = Timestamp::from_millis(now.as_millis().checked_add_signed(ahead).unwrap());
        assert_eq!(at.is_fresh(now, five), fresh, "{ahead} ms ahead");
    }
}
