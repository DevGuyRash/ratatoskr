//! PRD §25 C1 and Appendix I: the configurable registry preserves the independent §3.9 bounds.
use rtk_types::defaults::{BoundKind, DefaultValue};
use rtk_types::{DurationMs, OperationalDefaults, Outcome, Param};
use std::collections::BTreeSet;
#[test]
fn typed_settings_cover_every_fixed_operational_registry_value() {
    let settings = OperationalDefaults::default();
    settings.validate().unwrap();
    let values = settings.values();
    let actual: BTreeSet<_> = values.iter().map(|(p, _)| *p).collect();
    let expected: BTreeSet<_> = Param::ALL
        .iter()
        .copied()
        .filter(|p| {
            p.spec().kind == BoundKind::Operational
                && matches!(p.spec().default, DefaultValue::Value(_))
        })
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), values.len());
    for (parameter, value) in values {
        assert_eq!(Some(value), parameter.default_value());
    }
    assert_eq!(settings.ledger_detail_retention, DurationMs::from_days(90));
    assert_eq!(settings.bundle_max_items, 100_000);
    assert_eq!(settings.unverified_depth_auto_replies.count, 4);
    assert_eq!(
        settings.unverified_depth_auto_replies.per,
        DurationMs::from_hours(24)
    );
}
#[test]
fn configured_units_and_stated_lifetime_and_ingest_maxima_are_preserved() {
    let mut settings = OperationalDefaults {
        airlock_window: DurationMs::from_secs(30),
        ledger_detail_retention: DurationMs::from_days(1),
        ..Default::default()
    };
    settings.validate().unwrap();
    for (parameter, maximum) in [
        (Param::LinkL0Lifetime, DurationMs::from_days(365)),
        (Param::LinkL1Lifetime, DurationMs::from_days(30)),
        (Param::LinkL2Lifetime, DurationMs::from_days(30)),
        (Param::LinkL3Lifetime, DurationMs::from_hours(24)),
        (Param::TicketLifetime, DurationMs::from_days(7)),
    ] {
        let mut changed = settings.clone();
        let value = maximum.saturating_add(DurationMs::from_millis(1));
        match parameter {
            Param::LinkL0Lifetime => changed.link_l0_lifetime = value,
            Param::LinkL1Lifetime => changed.link_l1_lifetime = value,
            Param::LinkL2Lifetime => changed.link_l2_lifetime = value,
            Param::LinkL3Lifetime => changed.link_l3_lifetime = value,
            Param::TicketLifetime => changed.ticket_lifetime = value,
            _ => unreachable!(),
        }
        assert_eq!(
            changed.validate(),
            Err(Outcome::BoundViolated { parameter })
        );
    }
    settings.ingest_body_max_size = 25 * 1024 * 1024;
    settings.validate().unwrap();
    settings.ingest_body_max_size += 1;
    assert_eq!(
        settings.validate(),
        Err(Outcome::BoundViolated {
            parameter: Param::IngestBodyMaxSize
        })
    );
    assert!(
        serde_json::from_value::<OperationalDefaults>(serde_json::json!({"airlock-window":"30s"}))
            .is_err()
    );
    assert!(
        serde_json::from_value::<OperationalDefaults>(serde_json::json!({"unknown-knob":1}))
            .is_err()
    );
}
