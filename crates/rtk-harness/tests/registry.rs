use rtk_harness::{Coverage, StoreModel, run_scenarios, scenario_registry};
use rtk_types::EvidenceStatus;
#[test]
fn every_scenario_has_execution_results_or_explicit_missing_owners() {
    for backend in StoreModel::ALL {
        let report = run_scenarios(19, backend).unwrap();
        assert_eq!(report.len(), scenario_registry().len());
        assert!(
            report
                .iter()
                .filter(|r| r.coverage == Coverage::Rehearsed)
                .count()
                >= 15
        );
        for result in report {
            assert!(
                result.checks.iter().all(|(_, ok)| *ok),
                "{} {:?}",
                result.id,
                result.checks
            );
            match result.coverage {
                Coverage::Rehearsed => {
                    assert!(result.missing.is_empty());
                    assert_eq!(result.evidence, EvidenceStatus::Rehearsed);
                    assert!(!result.checks.is_empty());
                }
                Coverage::Partial | Coverage::NotRun => {
                    assert!(!result.missing.is_empty());
                    assert_ne!(result.evidence, EvidenceStatus::Rehearsed);
                }
            }
        }
    }
}

#[test]
fn merged_retention_and_approval_machines_execute_their_standing_regressions() {
    for seed in [0, 1, 29, u64::MAX] {
        for model in StoreModel::ALL {
            let report = run_scenarios(seed, model).unwrap();
            for id in [
                "H-ADV-2", "H-RPL-1", "H-RPL-2", "H-RPL-3", "H-RPL-4", "H-RPL-5", "H-APR-1",
                "H-APR-2",
            ] {
                let result = report.iter().find(|r| r.id == id).unwrap();
                assert_eq!(
                    result.coverage,
                    Coverage::Rehearsed,
                    "{id}: {:?}",
                    result.missing
                );
                assert!(
                    result.checks.iter().all(|(_, passed)| *passed),
                    "{id}: {:?}",
                    result.checks
                );
                assert!(!result.checks.is_empty());
            }
        }
    }
}

#[test]
fn merged_outbound_federation_and_kt_machines_are_executed() {
    let report = run_scenarios(23, StoreModel::Sqlite).unwrap();
    for id in [
        "H-EFF-5", "H-EFF-6", "H-EFF-7", "H-LNK-8", "H-LNK-9", "H-FED-1", "H-ADM-9", "H-ADV-9",
    ] {
        let result = report.iter().find(|r| r.id == id).unwrap();
        assert_ne!(result.coverage, Coverage::NotRun, "{id}");
        assert!(
            result.checks.iter().all(|(_, ok)| *ok),
            "{id}: {:?}",
            result.checks
        );
    }
}
