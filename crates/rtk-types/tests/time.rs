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
