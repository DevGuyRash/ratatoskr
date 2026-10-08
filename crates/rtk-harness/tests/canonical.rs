use rtk_harness::{
    ExternalFake, FaultSchedule, PersistenceBoundary, RestoreVariant, StoreModel,
    canonical_scenario, check_case_trace, run_case, run_seeds, scenario_registry,
};
use rtk_types::{E3Stance, EvidenceStatus};
#[test]
fn canonical_whole_path_matrix_drives_both_stores_and_all_crashes() {
    let sqlite = canonical_scenario(StoreModel::Sqlite);
    assert!(
        sqlite.passed,
        "{:?}; failed criteria: {:?}",
        sqlite.failures,
        sqlite
            .cases
            .iter()
            .flat_map(|c| c.criteria.iter().filter(|(_, ok)| !**ok))
            .collect::<Vec<_>>()
    );
    assert_eq!(sqlite.evidence, EvidenceStatus::Rehearsed);
    assert_eq!(sqlite.cases.len(), 60);
    let pg = canonical_scenario(StoreModel::PostgreSql);
    assert!(pg.passed, "{:?}", pg.failures);
    assert_eq!(sqlite.trace_digest, pg.trace_digest);
    assert_eq!(sqlite.cases, pg.cases);
    for case in &sqlite.cases {
        assert_eq!(case.e1_commits, 1);
        assert!(case.budget_spent <= case.budget_total);
        assert_eq!(
            case.effects[0].observed_duplicates,
            case.effects[0].external_effects.saturating_sub(1)
        );
        if case.schedule.external == ExternalFake::Conforming {
            assert_eq!(case.effects[0].external_effects, 1);
        }
        let e3 = &case.effects[1];
        if case.schedule.stance == E3Stance::AtMostOnce {
            assert_eq!(
                e3.external_effects,
                u64::from(case.schedule.boundary != PersistenceBoundary::Pb2)
            );
        }
        if case.schedule.restore == RestoreVariant::EvidenceJournalLost {
            assert!(
                case.effects
                    .iter()
                    .all(|e| e.outcome == "outcome-unknown: evidence-gap")
            );
            assert!(e3.handed_to_reconciler);
        }
        assert!(case.effects.iter().all(|e| e.same_ext_key));
        assert!(case.captures.iter().any(|c| c.sink == "custodian-relay"));
        assert!(case.trace.iter().any(|r| r.machine == "delivery.effect"));
        check_case_trace(case).unwrap();
    }
}
#[test]
fn seed_replay_preserves_full_faulted_transcript_and_detects_divergence() {
    let spec = FaultSchedule::for_seed(127);
    let a = run_case(StoreModel::Sqlite, u64::MAX, spec).unwrap();
    assert!(a.passed(), "{:?}", a.criteria);
    let b = run_case(StoreModel::PostgreSql, u64::MAX, spec).unwrap();
    assert_eq!(a, b);
    let mut changed = a.clone();
    let last = changed.trace.last_mut().unwrap();
    last.decision.push(0);
    assert!(check_case_trace(&changed).is_err());
    assert_eq!(a, run_case(StoreModel::Sqlite, u64::MAX, spec).unwrap());
}
#[test]
fn thousands_of_parallel_seeds_are_reproducible_and_joined() {
    let reports = run_seeds(0..1024).unwrap();
    assert_eq!(reports.len(), 2048);
    for report in &reports {
        assert!(
            report.passed,
            "seed={} {:?} {:?}",
            report.seed,
            report.failures,
            report.cases.iter().map(|c| &c.criteria).collect::<Vec<_>>()
        );
    }
    for seed in [0, 1, 7, 31, 63, 127, 255, 511, 1023] {
        let sequential = run_seeds([seed]).unwrap();
        assert_eq!(
            &reports[seed as usize * 2..seed as usize * 2 + 2],
            sequential.as_slice()
        );
    }
    assert!(run_seeds([]).unwrap().is_empty());
}
#[test]
fn catalogue_matches_every_normative_scenario_id() {
    let spec = include_str!("../../../context/spec/16-diagnostics-harness.md");
    let expected: std::collections::BTreeSet<_> = spec
        .lines()
        .filter_map(|line| {
            line.strip_prefix("- **H-")
                .and_then(|line| line.split("**").next())
                .map(|id| format!("H-{id}"))
        })
        .collect();
    let actual: std::collections::BTreeSet<_> =
        scenario_registry().iter().map(|s| s.to_string()).collect();
    assert_eq!(expected, actual);
    assert_eq!(actual.len(), scenario_registry().len());
}
