use proptest::prelude::*;
use rtk_harness::coverage::{combination_report, covering_array};
use rtk_labels::evidence::{EvidenceManifest, NAMED_GROUPS, ResultTarget};
#[test]
fn covering_array_reaches_every_registered_parameter_pair_without_claiming_execution() {
    let report = combination_report([1; 32], 17).unwrap();
    // 41 classes, excluding six same-capability SC pairs and three other same-axis pairs.
    assert_eq!(report.manifest.pairs.len(), 41 * 40 / 2 - 9);
    assert!(report.manifest.pairs.iter().any(|p| {
        p.first.as_str() == "ceremony.cli"
            && p.second.as_str() == "identity.device-code"
            && !p.covered
    }));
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
        41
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
            ("core.typed-outcomes", "link.l0"),
            ("core.typed-outcomes", "link.l1"),
            ("core.typed-outcomes", "link.l2"),
            ("core.typed-outcomes", "link.l3"),
            ("core.typed-outcomes", "reach.r0"),
            ("core.typed-outcomes", "reach.r1"),
            ("core.typed-outcomes", "reach.r2"),
            ("link.l0", "reach.r0"),
            ("link.l0", "reach.r1"),
            ("link.l0", "reach.r2"),
            ("link.l1", "reach.r0"),
            ("link.l1", "reach.r1"),
            ("link.l1", "reach.r2"),
            ("link.l2", "reach.r0"),
            ("link.l2", "reach.r1"),
            ("link.l2", "reach.r2"),
            ("link.l3", "reach.r0"),
            ("link.l3", "reach.r1"),
            ("link.l3", "reach.r2"),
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
    let admissions = [
        ("direct", "native"),
        ("direct", "host-trusting"),
        ("bridged-pair", "native"),
        ("bridged-pair", "host-trusting"),
    ];
    for pair in report.manifest.pairs.iter().filter(|pair| pair.covered) {
        let (first, second) = (&pair.first, &pair.second);
        let sources: Vec<String> = match first.as_str() {
            "core.typed-outcomes" if second.as_str().starts_with("link.") => ["R0", "R1", "R2"]
                .map(|r| format!("H-RCH-1/creation/{}/{r}", pair.second_class))
                .to_vec(),
            "core.typed-outcomes" if second.as_str().starts_with("reach.") => {
                ["L0", "L1", "L2", "L3"]
                    .map(|l| format!("H-RCH-1/creation/{l}/{}", pair.second_class))
                    .to_vec()
            }
            "consent.bridge-opt-in" => vec![format!("H-RPL-14/bridge/{}", pair.first_class)],
            "core.admission-validation" | "core.security-bounds" | "core.typed-outcomes" => {
                let mut sources = Vec::new();
                for (space, client) in admissions {
                    if first.as_str() == "core.admission-validation" && pair.first_class != client {
                        continue;
                    }
                    if second
                        .as_str()
                        .strip_prefix("space.")
                        .is_some_and(|lock| lock != space)
                    {
                        continue;
                    }
                    sources.push(format!("H-ADM-7/{space}/{client}"));
                }
                if first.as_str() == "core.security-bounds"
                    && second.as_str() == "core.typed-outcomes"
                {
                    sources.extend([
                        "H-RPL-14/bridge/fresh".into(),
                        "H-RPL-14/bridge/stale".into(),
                    ]);
                }
                sources
            }
            "bridge.notify.fixed" => vec!["H-LNK-9/NG-16".into()],
            "secret.budget.partitioned" => vec!["H-SEC-8/NG-13".into()],
            "link.l0" | "link.l1" | "link.l2" | "link.l3" => {
                let (l, r) = (pair.first_class.as_str(), pair.second_class.as_str());
                let mut sources = vec![format!("H-RCH-1/creation/{l}/{r}")];
                if matches!((l, r), ("L0", "R0") | ("L1" | "L2", "R2") | ("L3", "R1")) {
                    sources.push(format!("H-RCH-1/{l}"));
                }
                sources
            }
            _ => vec!["canonical/PB3/after-append/evidence-lost".into()],
        };
        let target = ResultTarget::Pair {
            first: first.clone(),
            first_class: pair.first_class.clone(),
            second: second.clone(),
            second_class: pair.second_class.clone(),
        };
        let mut actual: Vec<_> = records
            .iter()
            .filter(|r| r.run().target == target)
            .map(|r| r.run().case.clone())
            .collect();
        let mut expected = Vec::new();
        for source in sources {
            let prefix = format!("combination/{source}/seed/17");
            expected.push(format!("{prefix}/pair/{first}/{second}"));
            for id in [first, second] {
                assert!(
                    records
                        .iter()
                        .any(|r| r.run().case == format!("{prefix}/capability/{id}")
                            && r.run().target == ResultTarget::Capability(id.clone()))
                );
            }
        }
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
    }
    // A single failed link preparation invalidates the cell, even when
    // another reader of that level has a passing end-to-end record.
    let mut failed = records
        .iter()
        .find(|r| {
            r.run().case == "combination/H-RCH-1/creation/L0/R2/seed/17/pair/link.l0/reach.r2"
        })
        .unwrap()
        .run()
        .clone();
    failed.outcome = rtk_labels::evidence::RunOutcome::Failed;
    let mut changed = records.to_vec();
    changed.push(
        rtk_labels::evidence::ResultRecord::from_artifact(
            "rerun/L0/R2",
            &rtk_codec::to_vec(&failed).unwrap(),
        )
        .unwrap(),
    );
    let manifest =
        EvidenceManifest::from_results([1; 32], report.manifest.configuration.clone(), changed)
            .unwrap();
    assert!(
        manifest.pairs.iter().any(|p| p.first.as_str() == "link.l0"
            && p.second.as_str() == "reach.r2"
            && !p.covered)
    );
    assert_eq!(manifest.pairs.iter().filter(|p| p.covered).count(), 40);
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
