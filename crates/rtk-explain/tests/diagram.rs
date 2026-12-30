mod common;
use common::*;
use proptest::prelude::*;
use rtk_explain::{SnapshotId, diagram::mermaid, explain::*};
use rtk_types::*;
fn report(text: String) -> ExplainReport {
    let mut snapshot = snapshot();
    snapshot
        .labels
        .inventory
        .destinations
        .push(rtk_labels::inventory::DestinationCount {
            stale: false,
            destination: text,
            members: 1,
        });
    assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::Object,
        &Item::Device(DeviceReport {
            declared: None,
            enforcement_scope: None,
            events: vec![],
            id: DeviceId::from_bytes([1; 16]),
            principal: principal(1),
            revoked_at: None,
        }),
        &Trace {
            labels: Some(LabelTrace::evaluate(&snapshot)),
            ..Default::default()
        },
    )
    .unwrap()
}
#[test]
fn diagram_is_local_deterministic_and_derived_from_the_filtered_trace() {
    let report = report("a declared sink".into());
    let first = mermaid(&report).unwrap();
    assert_eq!(first, mermaid(&report).unwrap());
    assert!(first.starts_with("flowchart TD\n"));
    assert!(first.contains("a declared sink"));
    assert!(first.contains("snapshot_id"));
    assert!(first.contains("history"));
    assert!(!first.contains("click "));
}

#[test]
fn large_traces_and_labels_fit_default_mermaid_limits_with_visible_omissions() {
    let item = Item::Device(DeviceReport {
        declared: None,
        enforcement_scope: None,
        events: vec![],
        id: DeviceId::from_bytes([1; 16]),
        principal: principal(1),
        revoked_at: None,
    });
    let large = assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::Object,
        &item,
        &Trace {
            lifecycle: (0..1_000)
                .map(|_| LifecycleEvent {
                    stage: Stage::Delivered,
                    at: now(),
                    outcome: None,
                })
                .collect(),
            ..Default::default()
        },
    )
    .unwrap();
    let source = mermaid(&large).unwrap();
    assert!(source.matches(" --- ").count() <= 500);
    assert!(source.len() <= 50_000);
    assert!(source.contains("omitted"));
    assert_eq!(source, mermaid(&large).unwrap());
    let source = mermaid(&report("😈\"<>".repeat(50_000))).unwrap();
    assert!(source.len() <= 50_000);
    assert!(source.contains("truncated"));
}
proptest! {
    #[test]
    fn arbitrary_labels_cannot_inject_mermaid_statements(text in ".{0,256}") {
        let report = report(format!("{text}\"]\nclick n0 href \"https://bad.example\"\n%%{{init:{{}}}}%%<script>"));
        let source = mermaid(&report).unwrap();
        prop_assert_eq!(&source, &mermaid(&report).unwrap());
        for line in source.lines().skip(1) {
            prop_assert!(line.starts_with("  n"));
            if line.contains("[\"") {
                prop_assert!(line.ends_with("\"]"));
                prop_assert_eq!(line.matches('"').count(), 2);
                prop_assert!(!line.contains('<'));
                prop_assert!(!line.contains('>'));
                prop_assert!(!line.contains('%'));
            } else { prop_assert!(line.contains(" --- n")); }
        }
    }
}
