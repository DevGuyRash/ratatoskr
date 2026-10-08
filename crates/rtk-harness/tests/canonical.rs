use rtk_harness::{
    StoreModel, canonical_scenario, canonical_scenario_with_seed, run_seeds, scenario_registry,
};
use rtk_types::EvidenceStatus;
#[test]
fn canonical_scenario_passes_both_model_backends() {
    for backend in StoreModel::ALL {
        let report = canonical_scenario(backend);
        assert!(report.passed, "{backend:?}: {:?}", report.failures);
        assert_eq!(report.evidence, EvidenceStatus::Rehearsed);
        assert_eq!(report.secret_spent, report.secret_budget);
        assert_eq!(
            report.trace_digest,
            canonical_scenario(backend).trace_digest
        );
    }
}
#[test]
fn seeds_are_parallel_and_reproducible() {
    let one = run_seeds([1, 2, 3]);
    let two = run_seeds([3, 1, 2]);
    assert_eq!(one, two);
    assert!(one.iter().all(|r| r.passed));
    assert_eq!(
        canonical_scenario_with_seed(StoreModel::Sqlite, 7),
        canonical_scenario_with_seed(StoreModel::Sqlite, 7)
    );
}
#[test]
fn standing_registry_is_stable_and_contains_meta_case() {
    assert!(scenario_registry().contains(&"H-META-1"));
    assert!(scenario_registry().contains(&"H-CNT-1"));
    assert!(scenario_registry().contains(&"H-SEC-11"));
    assert!(scenario_registry().contains(&"H-FED-4"));
}
