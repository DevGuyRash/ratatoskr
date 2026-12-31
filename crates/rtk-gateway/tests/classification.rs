//! A1's statuses never claim knowledge the examination did not supply.
use rtk_gateway::classification::{Assistant, Classification, Examination};
use rtk_sdk::services::types::{DurationMs, EnforcementClass, ReachClass, Timestamp};
#[test]
fn unexamined_failure_pass_expiry_and_demotion_preserve_the_construction_floor() {
    for assistant in Assistant::ALL {
        assert_eq!(
            serde_json::to_value(&assistant).unwrap(),
            assistant.name(),
            "a published record and the address name it alike"
        );
        let mut record = Classification::unexamined(assistant);
        assert_eq!(
            record.reach.display(Timestamp::UNIX_EPOCH),
            "not yet examined"
        );
        assert_eq!(
            record.wake.display(Timestamp::UNIX_EPOCH),
            "not yet examined"
        );
        assert_eq!(
            record.enforcement.display(Timestamp::UNIX_EPOCH),
            "not yet examined"
        );
        assert!(!record.permits_delegate(Timestamp::UNIX_EPOCH));
        let floor = record.floor();
        assert_eq!(floor.reach, ReachClass::R0);
        assert_eq!(floor.enforcement, EnforcementClass::X0);
        assert!(!floor.wake_registered);
        record
            .record(
                ReachClass::R1,
                Timestamp::UNIX_EPOCH,
                [1; 32],
                "synthetic test envelope".into(),
                "synthetic suite".into(),
                "synthetic wake probe".into(),
                false,
            )
            .unwrap();
        assert_eq!(
            record.reach.display(Timestamp::UNIX_EPOCH),
            "not shown (1970-01-01T00:00:00Z)"
        );
        assert!(!record.permits_delegate(Timestamp::UNIX_EPOCH));
        record
            .record(
                ReachClass::R1,
                Timestamp::UNIX_EPOCH,
                [1; 32],
                "synthetic test envelope".into(),
                "synthetic suite".into(),
                "synthetic wake probe".into(),
                true,
            )
            .unwrap();
        assert_eq!(
            record.reach.display(Timestamp::UNIX_EPOCH),
            "R1 (1970-01-01T00:00:00Z)"
        );
        assert!(record.permits_delegate(Timestamp::UNIX_EPOCH));
        assert!(
            !record
                .permits_delegate(Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_days(30)))
        );
        // Read on the thirtieth day, the same record no longer looks like something that counts.
        let lapsed = Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_days(30));
        assert_eq!(
            record.status(lapsed),
            "R1 (1970-01-01T00:00:00Z), lapsed 1970-01-31T00:00:00Z, does not count until it passes again"
        );
        record.demote(Timestamp::from_millis(1));
        assert!(
            record
                .status(Timestamp::from_millis(2))
                .starts_with("back to R0 since 1970-01-01T00:00:00")
        );
        assert!(!record.permits_delegate(Timestamp::from_millis(2)));
        assert!(
            matches!(record.reach, Examination::Passed { .. }),
            "historical evidence survives demotion; current construction is floored"
        );
    }
}
