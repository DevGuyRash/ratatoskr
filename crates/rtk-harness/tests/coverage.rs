#[path = "../../rtk-sdk/tests/common/archive.rs"]
mod archive;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../examples/support/mod.rs"]
mod support;
use proptest::prelude::*;
use rtk_harness::coverage::{combination_report, covering_array};
use rtk_labels::evidence::{EvidenceManifest, NAMED_GROUPS, ResultTarget};
#[test]
fn signed_requirements_cover_each_pair_without_granting_implementation_status() {
    let (report, postgres) = support::run([1; 32], 17).unwrap();
    // Exclude six same-capability SC pairs, three platform pairs and three other same-axis pairs.
    assert_eq!(report.manifest.pairs.len(), 79 * 78 / 2 - 12);
    for class in ["chat", "email", "phone"] {
        assert!(report.manifest.pairs.iter().any(|pair| {
            pair.first.as_str() == "bridge.platforms/1"
                && pair.first_class == class
                && pair.second.as_str() == "consent.bridge-opt-in"
                && pair.second_class == "stale"
                && pair.covered
        }));
    }
    assert!(report.manifest.pairs.iter().any(|p| {
        p.first.as_str() == "ceremony.cli"
            && p.second.as_str() == "identity.device-code"
            && p.covered
    }));
    for pair in &report.manifest.pairs {
        assert!(
            report
                .planned_rows
                .iter()
                .any(|row| row.get(&pair.first) == Some(&pair.first_class)
                    && row.get(&pair.second) == Some(&pair.second_class))
        );
        let needs_pg = pair.first.as_str() == "store.postgres.fenced"
            || pair.second.as_str() == "store.postgres.fenced";
        assert_eq!(pair.covered, postgres || !needs_pg, "{pair:?}");
    }
    let plan = EvidenceManifest::new([1; 32], report.manifest.configuration.clone());
    assert!(plan.pairs.iter().all(|p| !p.covered));
    for id in report.manifest.parameter_partitions.keys() {
        assert_eq!(
            report.observed_capabilities.contains(id),
            postgres || id.as_str() != "store.postgres.fenced"
        );
        assert!(!report.manifest.capabilities[id].meets_requirement());
    }
    assert_eq!(report.manifest.groups.len(), NAMED_GROUPS.len());
    assert_eq!(NAMED_GROUPS.len(), 21);
    for group in &report.manifest.groups {
        assert_eq!(
            group.covered,
            postgres || group.id != "NG-19",
            "{}",
            group.id
        );
    }
    let mut classes = std::collections::BTreeSet::new();
    for os in ["Linux", "MacOs", "Windows"] {
        for arch in ["x86-64", "AArch64"] {
            for install in ["User", "System", "Container"] {
                for sc in 1..=3 {
                    for x in 0..=2 {
                        for cc in 1..=3 {
                            classes.insert(format!("combination/NG-21/seed/17/simulated/{os}/{arch}/{install}/SC-{sc}/X{x}/CC-{cc}"));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(classes.len(), 486);
    for record in &report.manifest.results {
        if let ResultTarget::Group(id) = &record.run().target {
            match id.as_str() {
                "NG-21" => assert!(classes.remove(&record.run().case), "{}", record.run().case),
                "NG-02" => assert_eq!(
                    record.run().case,
                    "combination/NG-02/seed/17/sqlite-archive-burn-rotation-restore"
                ),
                "NG-19" => assert_eq!(
                    record.run().case,
                    "combination/NG-19/seed/17/postgres-promotion-duplicate-writers"
                ),
                _ => {}
            }
        }
    }
    assert!(classes.is_empty());
    check_observations(&report.manifest, postgres);
    let records = &report.manifest.results;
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
    assert_eq!(
        manifest.pairs.iter().filter(|p| p.covered).count(),
        report.manifest.pairs.iter().filter(|p| p.covered).count() - 1
    );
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
type Axis<'a> = (&'a str, &'a str);

// Independent list of the inputs that met in each fixture. An axis never
// implies a combination with an input from a different fixture.
fn expected_paths(mut row: impl FnMut(&str, &[Axis<'_>])) {
    let outcome = ("core.typed-outcomes", "default");
    let bounds = ("core.security-bounds", "default");
    let signed = ("core.signature-binding", "default");
    let handle = ("core.secret-handle-gate", "default");
    let controllers = ("controller.set", "default");
    let fresh = ("consent.manifest", "fresh");
    let locator = ("locator", "default");
    let partitioned = ("secret.budget.partitioned", "partitioned");
    let sequenced = ("secret.budget.sequenced", "sequenced");
    row(
        "canonical/PB3/after-append/evidence-lost",
        &[
            ("journal.evidence", "default"),
            ("journal.authority.first", "default"),
            partitioned,
        ],
    );
    row("H-SEC-8/NG-13", &[partitioned, sequenced]);
    row("H-SEC-8/carry", &[("secret.s1", "default"), outcome]);
    row(
        "H-ADV-1/winners",
        &[
            ("register", "default"),
            ("core.verification-states", "default"),
            sequenced,
            signed,
            outcome,
        ],
    );
    row("H-ADV-4/ping", &[("webhook.ping", "default"), outcome]);
    row(
        "H-LNK-9/NG-16",
        &[
            ("bridge.notify.fixed", "notify"),
            ("space.direct", "default"),
        ],
    );
    row(
        "H-LNK-10/mail",
        &[("bridge.email.relay-sealed.hp", "relay-sealed"), outcome],
    );
    row("H-RPL-7/locator", &[locator, outcome]);
    let [l0, l1, l2, l3] = [
        ("link.l0", "L0"),
        ("link.l1", "L1"),
        ("link.l2", "L2"),
        ("link.l3", "L3"),
    ];
    let [r0, r1, r2] = [("reach.r0", "R0"), ("reach.r1", "R1"), ("reach.r2", "R2")];
    for (link, reader) in [(l0, r0), (l1, r2), (l2, r2), (l3, r1)] {
        row(&format!("H-RCH-1/{}", link.1), &[link, reader]);
    }
    for link in [l0, l1, l2, l3] {
        for reader in [r0, r1, r2] {
            row(
                &format!("H-RCH-1/creation/{}/{}", link.1, reader.1),
                &[link, reader, outcome],
            );
        }
    }
    for age in ["fresh", "stale"] {
        row(
            &format!("H-RPL-14/bridge/{age}"),
            &[("consent.bridge-opt-in", age), bounds, outcome],
        );
    }
    for (lock, owner) in [
        ("direct", ("space.direct", "default")),
        ("bridged-pair", ("space.bridged-pair", "default")),
    ] {
        for client in ["native", "host-trusting"] {
            let admission = ("core.admission-validation", client);
            row(
                &format!("H-ADM-7/{lock}/{client}"),
                &[admission, owner, bounds, outcome],
            );
            let base = format!("H-ADM-7/{lock}/{client}");
            for age in ["fresh", "stale"] {
                row(
                    &format!("{base}/mirror/{age}"),
                    &[
                        admission,
                        owner,
                        signed,
                        controllers,
                        ("consent.manifest", age),
                        ("consent.bridge-opt-in", age),
                        bounds,
                        outcome,
                    ],
                );
            }
            for (link, reader) in [(l1, r2), (l2, r2), (l3, r1), (l3, r2)] {
                row(
                    &format!("{base}/{}/{}/fresh", link.1, reader.1),
                    &[
                        admission,
                        owner,
                        signed,
                        controllers,
                        fresh,
                        locator,
                        link,
                        reader,
                        outcome,
                    ],
                );
            }
        }
    }
    for link in [l1, l2, l3] {
        row(&format!("H-SEC-11/{}", link.1), &[link, handle, outcome]);
    }
    for (scenario, form) in [
        ("H-SEC-3", "secret.s2.contained"),
        ("H-SEC-5", "secret.s2.bound"),
    ] {
        for sc in ["SC-1", "SC-2", "SC-3"] {
            row(
                &format!("H-ADM-7/delivery/{form}/{sc}"),
                &[controllers, fresh, (form, sc), outcome],
            );
        }
        row(
            &format!("{scenario}/{form}/SC-3"),
            &[(form, "SC-3"), handle, outcome],
        );
        for budget in [partitioned, sequenced] {
            for sc in ["SC-1", "SC-2"] {
                row(
                    &format!("{scenario}/{form}/{sc}/{}", budget.1),
                    &[(form, sc), budget, handle, outcome],
                );
            }
        }
    }
}

fn check_observations(manifest: &EvidenceManifest, postgres: bool) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut expected = BTreeMap::new();
    expected_paths(|source, inputs| {
        let mut axes = inputs.to_vec();
        axes.sort();
        let case = format!("combination/{source}/seed/17");
        for (i, &(first, a)) in axes.iter().enumerate() {
            expected.insert(
                format!("{case}/capability/{first}"),
                ResultTarget::Capability(first.parse().unwrap()),
            );
            for &(second, b) in &axes[i + 1..] {
                let target = ResultTarget::Pair {
                    first: first.parse().unwrap(),
                    first_class: a.into(),
                    second: second.parse().unwrap(),
                    second_class: b.into(),
                };
                assert!(
                    expected
                        .insert(format!("{case}/pair/{first}/{second}"), target)
                        .is_none()
                );
            }
        }
    });
    let cells = expected
        .values()
        .filter(|t| matches!(t, ResultTarget::Pair { .. }))
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(cells.len(), 183);
    for p in &manifest.pairs {
        if !postgres
            && (p.first.as_str() == "store.postgres.fenced"
                || p.second.as_str() == "store.postgres.fenced")
        {
            continue;
        }
        let pair = ResultTarget::Pair {
            first: p.first.clone(),
            first_class: p.first_class.clone(),
            second: p.second.clone(),
            second_class: p.second_class.clone(),
        };
        let case = format!(
            "combination/joint/{}/{}/{}/{}/seed/17",
            p.first, p.first_class, p.second, p.second_class
        );
        for id in [&p.first, &p.second] {
            assert!(
                expected
                    .insert(
                        format!("{case}/capability/{id}"),
                        ResultTarget::Capability(id.clone())
                    )
                    .is_none()
            );
        }
        assert!(
            expected
                .insert(format!("{case}/pair/{}/{}", p.first, p.second), pair)
                .is_none()
        );
    }
    for record in &manifest.results {
        let run = record.run();
        assert_eq!(
            run.outcome,
            rtk_labels::evidence::RunOutcome::Passed,
            "{}",
            run.case
        );
        if !matches!(run.target, ResultTarget::Group(_)) {
            assert_eq!(
                expected.remove(&run.case).as_ref(),
                Some(&run.target),
                "{}",
                run.case
            );
        }
    }
    assert!(expected.is_empty(), "missing {:?}", expected.keys().next());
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
fn canonical_rehearsal_does_not_upgrade_implementation_status() {
    support::on_coverage_stack(|| {
        let limited = combination_report([9; 32], 3)?;
        assert_eq!(
            limited.manifest.pairs.iter().filter(|p| p.covered).count(),
            183
        );
        assert!(
            limited
                .manifest
                .pairs
                .iter()
                .filter(|p| p.first.as_str() == "call.sframe"
                    || p.second.as_str() == "store.postgres.fenced")
                .all(|p| !p.covered)
        );
        let canonical = rtk_harness::canonical_scenario();
        assert_eq!(
            canonical.evidence,
            rtk_types::EvidenceStatus::ImplementedUnproven
        );
        Ok(())
    })
    .unwrap();
}
