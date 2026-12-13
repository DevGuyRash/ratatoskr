use proptest::prelude::*;
use rtk_harness::coverage::{combination_report, covering_array};
use rtk_labels::evidence::{EvidenceManifest, NAMED_GROUPS, ResultTarget};
#[test]
fn covering_array_reaches_every_registered_parameter_pair_without_claiming_execution() {
    let report = combination_report([1; 32], 17).unwrap();
    assert_eq!(report.manifest.pairs.len(), 771);
    for pair in &report.manifest.pairs {
        assert!(
            report
                .planned_rows
                .iter()
                .any(|row| row.get(&pair.first) == Some(&pair.first_class)
                    && row.get(&pair.second) == Some(&pair.second_class))
        );
        if pair.covered {
            assert!(
                report.observed_capabilities.contains(&pair.first)
                    && report.observed_capabilities.contains(&pair.second)
            );
        }
    }
    assert_eq!(
        report.manifest.pairs.iter().filter(|p| p.covered).count(),
        26
    );
    assert!(report.manifest.pairs.iter().any(|p| !p.covered));
    assert_eq!(report.manifest.groups.len(), NAMED_GROUPS.len());
    assert_eq!(NAMED_GROUPS.len(), 21);
    assert_eq!(
        report
            .manifest
            .groups
            .iter()
            .filter(|g| g.covered)
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        [
            "NG-01", "NG-03", "NG-04", "NG-05", "NG-07", "NG-08", "NG-09", "NG-10", "NG-11",
            "NG-12", "NG-13", "NG-14", "NG-15", "NG-16", "NG-17", "NG-20"
        ]
    );
    assert_eq!(
        report
            .manifest
            .pairs
            .iter()
            .filter(|p| p.covered)
            .map(|p| (p.first.as_str(), p.second.as_str()))
            .collect::<std::collections::BTreeSet<_>>(),
        [
            ("journal.authority.first", "journal.evidence"),
            ("journal.authority.first", "secret.budget.partitioned"),
            ("journal.evidence", "secret.budget.partitioned"),
            ("bridge.notify.fixed", "space.direct"),
            ("consent.bridge-opt-in", "core.security-bounds"),
            ("consent.bridge-opt-in", "core.typed-outcomes"),
            ("core.admission-validation", "core.security-bounds"),
            ("core.admission-validation", "core.typed-outcomes"),
            ("core.security-bounds", "core.typed-outcomes"),
            ("core.security-bounds", "space.direct"),
            ("core.security-bounds", "space.bridged-pair"),
            ("core.typed-outcomes", "space.direct"),
            ("core.typed-outcomes", "space.bridged-pair"),
            ("core.admission-validation", "space.direct"),
            ("core.admission-validation", "space.bridged-pair"),
            ("secret.budget.partitioned", "secret.budget.sequenced"),
            ("link.l0", "reach.r0"),
            ("link.l1", "reach.r2"),
            ("link.l2", "reach.r2"),
            ("link.l3", "reach.r1"),
        ]
        .into()
    );
    let admission: std::collections::BTreeSet<_> = report
        .manifest
        .pairs
        .iter()
        .filter(|pair| pair.covered && pair.first.as_str() == "core.admission-validation")
        .map(|pair| {
            (
                pair.first_class.as_str(),
                pair.second.as_str(),
                pair.second_class.as_str(),
            )
        })
        .collect();
    assert_eq!(
        admission,
        [
            ("native", "core.security-bounds", "default"),
            ("native", "core.typed-outcomes", "default"),
            ("host-trusting", "core.security-bounds", "default"),
            ("host-trusting", "core.typed-outcomes", "default"),
            ("native", "space.direct", "default"),
            ("native", "space.bridged-pair", "default"),
            ("host-trusting", "space.direct", "default"),
            ("host-trusting", "space.bridged-pair", "default"),
        ]
        .into()
    );
    let records = &report.manifest.results;
    for record in records {
        let ResultTarget::Pair {
            first,
            first_class,
            second,
            ..
        } = &record.run().target
        else {
            continue;
        };
        let source: &str = match first.as_str() {
            "consent.bridge-opt-in" => &format!("H-RPL-14/bridge/{first_class}"),
            "core.admission-validation" | "core.security-bounds" | "core.typed-outcomes" => {
                let path = record.run().case.strip_prefix("combination/").unwrap();
                let (source, _) = path.split_once("/seed/").unwrap();
                if matches!(source, "H-RPL-14/bridge/fresh" | "H-RPL-14/bridge/stale") {
                    assert_eq!(first.as_str(), "core.security-bounds");
                    assert_eq!(second.as_str(), "core.typed-outcomes");
                } else {
                    let (space, client) = source
                        .strip_prefix("H-ADM-7/")
                        .unwrap()
                        .split_once('/')
                        .unwrap();
                    assert!(matches!(space, "direct" | "bridged-pair"));
                    assert!(matches!(client, "native" | "host-trusting"));
                    if let Some(lock) = second.as_str().strip_prefix("space.") {
                        assert_eq!(lock, space);
                    }
                    if first.as_str() == "core.admission-validation" {
                        assert_eq!(first_class, client);
                    }
                }
                source
            }
            "bridge.notify.fixed" => "H-LNK-9/NG-16",
            "secret.budget.partitioned" => "H-SEC-8/NG-13",
            "link.l0" => "H-RCH-1/L0",
            "link.l1" => "H-RCH-1/L1",
            "link.l2" => "H-RCH-1/L2",
            "link.l3" => "H-RCH-1/L3",
            _ => "canonical/PB3/after-append/evidence-lost",
        };
        let prefix = format!("combination/{source}/seed/17");
        assert_eq!(record.run().case, format!("{prefix}/pair/{first}/{second}"));
        for id in [first, second] {
            assert!(
                records
                    .iter()
                    .any(|r| r.run().case == format!("{prefix}/capability/{id}")
                        && r.run().target == ResultTarget::Capability(id.clone()))
            );
        }
    }
    assert!(report.manifest.signature.is_none());
    assert!(!report.observed_capabilities.is_empty());
    for id in &report.observed_capabilities {
        assert!(
            report.manifest.capabilities[id]
                .statuses
                .contains(&rtk_types::EvidenceStatus::Rehearsed)
        );
    }
    let error = report.manifest.validate().unwrap_err();
    assert_eq!(error.outcome, rtk_types::Outcome::PolicyDenied);
    assert_eq!(error.reason, "evidence manifest is not signed");
    assert_eq!(
        covering_array(&report.manifest.parameter_partitions).unwrap(),
        report.planned_rows
    );
}
proptest! {
    #[test]
    fn pairwise_rows_are_complete_for_unequal_class_counts(counts in prop::collection::vec(1usize..5,1..12)){
        let manifest=EvidenceManifest::new([0;32],"test");
        let partitions=manifest.parameter_partitions.keys().zip(&counts).map(|(id,n)|(id.clone(),(0..*n).map(|i|format!("class-{i}")).collect::<Vec<_>>())).collect::<std::collections::BTreeMap<_,_>>();
        let rows=covering_array(&partitions).unwrap();let axes=partitions.iter().collect::<Vec<_>>();
        for (i,(a,classes)) in axes.iter().enumerate(){for (b,other) in axes.iter().skip(i+1){for av in *classes{for bv in *other{prop_assert!(rows.iter().any(|row|row.get(*a)==Some(av)&&row.get(*b)==Some(bv)));}}}}
    }
}

#[test]
fn plans_do_not_grant_evidence_to_unobserved_capabilities() {
    let report = combination_report([9; 32], 3).unwrap();
    for name in ["store.postgres.fenced", "core.signature-binding"] {
        let id = rtk_types::capabilities::lookup(name)
            .unwrap()
            .capability_id();
        assert!(!report.observed_capabilities.contains(&id), "{name}");
    }
    let canonical = rtk_harness::canonical_scenario();
    assert_eq!(
        canonical.evidence,
        rtk_types::EvidenceStatus::ImplementedUnproven
    );
}
