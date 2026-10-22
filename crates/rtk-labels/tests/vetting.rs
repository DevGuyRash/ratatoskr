//! PRD §22.4: a current record names the exact release, features, date, scope and reviewer.
use rtk_labels::VettingRecord;
use rtk_types::{HasOutcome, Outcome, Timestamp};
use std::collections::BTreeSet;
fn record() -> VettingRecord {
    VettingRecord {
        component: "example-runtime".into(),
        release: "1.2.3".into(),
        enabled_features: vec!["fuel".into(), "memory-limits".into()],
        review_scope: "sandbox interpreter and host boundary".into(),
        reviewer: "Independent security reviewer, published record 47".into(),
        reviewed_at: Timestamp::from_millis(100),
        open_findings: vec!["Documentation finding remains open".into()],
        update_policy: "Re-review release and enabled-feature changes".into(),
    }
}
#[test]
fn vetting_matches_running_release_features_reviewer_and_date_and_keeps_findings() {
    let expected = BTreeSet::from(["fuel".into(), "memory-limits".into()]);
    let current = record();
    VettingRecord::require(
        "example-runtime",
        "1.2.3",
        &expected,
        Timestamp::from_millis(101),
        Some(&current),
    )
    .unwrap();
    assert_eq!(
        current.open_findings.len(),
        1,
        "vetted names a record, not an absence of findings"
    );
    for (component, release, features, now) in [
        ("other-runtime", "1.2.3", expected.clone(), 101),
        ("example-runtime", "1.2.4", expected.clone(), 101),
        (
            "example-runtime",
            "1.2.3",
            BTreeSet::from(["fuel".into()]),
            101,
        ),
        ("example-runtime", "1.2.3", expected.clone(), 99),
    ] {
        assert_eq!(
            VettingRecord::require(
                component,
                release,
                &features,
                Timestamp::from_millis(now),
                Some(&current)
            )
            .unwrap_err()
            .outcome(),
            Outcome::CapabilityAbsent
        );
    }
    for blank in ["", "  ", "reviewer\nspoof"] {
        let mut changed = current.clone();
        changed.reviewer = blank.into();
        assert!(
            VettingRecord::require(
                "example-runtime",
                "1.2.3",
                &expected,
                Timestamp::from_millis(101),
                Some(&changed)
            )
            .is_err()
        );
    }
    let mut duplicates = current.clone();
    duplicates.enabled_features.push("fuel".into());
    assert!(
        VettingRecord::require(
            "example-runtime",
            "1.2.3",
            &expected,
            Timestamp::from_millis(101),
            Some(&duplicates)
        )
        .is_err()
    );
    assert!(
        VettingRecord::require(
            "example-runtime",
            "1.2.3",
            &expected,
            Timestamp::from_millis(101),
            None
        )
        .is_err()
    );
}
