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

