//! Five-level envelope tightening (PRD §8.2–§8.4), independent numerical examples.
use rtk_retention::policy::{AcceptanceContract, Ceiling, Envelope, tighten_retention};
use rtk_types::{DurationMs as D, Generation, HasOutcome, Outcome, RetentionClass, Timestamp};
#[test]
fn an_inner_level_can_only_raise_the_floor_or_shorten_the_ceiling() {
    let outer = RetentionClass::new(D::from_secs(10), Some(D::from_secs(100))).unwrap();
    let inner = RetentionClass::new(D::from_secs(20), Some(D::from_secs(80))).unwrap();
    let result = tighten_retention(outer, inner).unwrap();
    assert_eq!(result.floor(), D::from_secs(20));
    assert_eq!(result.ceiling(), Some(D::from_secs(80)));
    assert_eq!(
        tighten_retention(result, RetentionClass::new(D::ZERO, None).unwrap()).unwrap(),
        result
    );
    let conflicting = RetentionClass::new(D::from_secs(101), None).unwrap();
    assert_eq!(
        tighten_retention(outer, conflicting).unwrap_err().outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    let now = Timestamp::from_millis(1_000_000);
    let contract = AcceptanceContract::c1(now.saturating_add(D::from_mins(1)));
    let envelope = Envelope::new(
        D::ZERO,
        Ceiling::Finite(D::from_mins(1)),
        false,
        Generation(1),
    )
    .unwrap();
    assert_eq!(
        contract
            .check(&envelope, &Default::default(), now)
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsAcceptanceContract
    );
}

#[test]
fn a_later_hold_raises_the_old_ceiling() {
    let sent = RetentionClass::new(D::ZERO, Some(D::from_secs(5))).unwrap();
    let hold = RetentionClass::new(D::from_secs(10), Some(D::from_secs(10))).unwrap();
    let effective = rtk_retention::policy::live_retention(hold, sent).unwrap();
    assert_eq!(effective.floor(), D::from_secs(10));
    assert_eq!(effective.ceiling(), Some(D::from_secs(10)));
}

#[test]
fn cited_attachment_must_last_through_dispute_close_even_under_a_longer_live_policy() {
    let sent = Timestamp::UNIX_EPOCH;
    // Acceptance on day two and a thirty-day dispute window. The message lasts sixty days.
    let contract = AcceptanceContract {
        independently_reproducible: true,
        request_deadline: sent.saturating_add(D::from_days(2)),
        acceptance_deadline: D::ZERO,
        dispute_window: D::from_days(30),
    };
    let end = sent.saturating_add(D::from_days(32));
    let mut envelope = Envelope::new(
        D::ZERO,
        Ceiling::Finite(D::from_days(90)),
        false,
        Generation(2),
    )
    .unwrap();
    let current = envelope.retention;
    for (at, allowed) in [
        (end.checked_sub(D::from_millis(1)).unwrap(), false),
        (end, true),
    ] {
        let signed = RetentionClass::new(D::ZERO, Some(D::from_days(60)))
            .unwrap()
            .with_attachment_deadline(Some(at));
        envelope.retention = rtk_retention::policy::live_retention(current, signed).unwrap();
        let verdict = contract.check(&envelope, &Default::default(), sent);
        if allowed {
            verdict.unwrap();
        } else {
            assert_eq!(
                verdict.unwrap_err().outcome(),
                Outcome::BurnConflictsAcceptanceContract
            );
        }
    }
}

#[test]
fn attachment_holds_apply_in_time_order_and_never_restart_an_ended_file() {
    use rtk_retention::policy::AttachmentFloors;
    let at = Timestamp::from_millis;
    let mut changes = AttachmentFloors::default();
    changes.record(at(1499), D::from_millis(800));
    changes.record(at(1799), D::from_millis(1000));
    changes.record(at(2000), D::from_millis(3000));
    assert_eq!(changes.lifetime(at(1000), at(1499), D::ZERO).0, at(1499));
    assert_eq!(changes.lifetime(at(1000), at(1500), D::ZERO).0, at(2000));
    assert_eq!(changes.lifetime(at(1000), at(2100), D::ZERO).0, at(4000));
    changes.record(at(2101), D::ZERO);
    assert_eq!(changes.lifetime(at(1000), at(2100), D::ZERO).0, at(2101));
}

#[test]
fn ordinary_files_follow_live_holds_but_never_reopen_after_the_ceiling() {
    use rtk_retention::policy::AttachmentFloors;
    let at = Timestamp::from_millis;
    let mut changes = AttachmentFloors::default();
    let class = RetentionClass::new(D::from_millis(200), Some(D::from_millis(2000))).unwrap();
    let lifetime = |changes: &AttachmentFloors| changes.ordinary_lifetime(at(1000), class, None);
    changes.publish(
        at(900),
        RetentionClass::new(D::from_millis(300), Some(D::from_millis(1200))).unwrap(),
    );
    assert_eq!(lifetime(&changes), (at(2200), at(1300)));
    changes.record(at(1400), D::from_millis(800));
    assert_eq!(lifetime(&changes), (at(2200), at(1800)));
    changes.record(at(1700), D::from_millis(1100));
    assert_eq!(
        changes.ordinary_lifetime(at(1000), class, Some(at(1500))),
        (at(2100), at(2100))
    );
    changes.record(at(2200), D::from_millis(5000));
    assert_eq!(lifetime(&changes), (at(2200), at(2100)));
}

#[test]
fn file_use_rounding_fits_the_floor_and_ceiling() {
    use rtk_retention::policy::attachment_use_time;
    let at = Timestamp::from_millis;
    let floor = D::from_millis(1000);
    let limited = RetentionClass::new(floor, Some(D::from_millis(1010))).unwrap();
    assert_eq!(attachment_use_time(at(12), floor, limited), at(22));
    assert_eq!(attachment_use_time(at(98), floor, limited), at(100));
    assert_eq!(attachment_use_time(at(100), floor, limited), at(100));
    assert_eq!(attachment_use_time(at(12), D::ZERO, limited), at(12));
    assert_eq!(
        attachment_use_time(at(12), D::from_days(1), RetentionClass::default()),
        at(3_600_000)
    );
}
