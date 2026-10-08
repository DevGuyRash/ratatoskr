//! A separate default test binary keeps the process-global failpoint out of parallel seeds.
use rtk_env::failpoints::{self, Action};
use rtk_harness::{CaseReport, FaultSchedule, PersistenceBoundary, RestoreVariant, run_case};

#[test]
fn a_saved_failed_case_replays_with_its_recorded_seed_and_schedule() {
    let schedule = FaultSchedule {
        boundary: PersistenceBoundary::Pb3,
        broker: rtk_harness::store::CommitFault::None,
        restore: RestoreVariant::None,
        ..FaultSchedule::for_seed(19)
    };
    let baseline = run_case(19, schedule).unwrap();
    assert!(baseline.passed(), "{:?}", baseline.criteria);

    failpoints::set("journal.after_domain_write", Action::Error);
    let failed = run_case(19, schedule).unwrap();
    assert!(!failed.passed());
    assert_eq!(
        failed.criteria.get("driver completed every transition"),
        Some(&false)
    );
    assert!(failed.captures.iter().any(|c| c.sink == "driver-failure"
        && rtk_codec::from_slice::<String>(&c.bytes).unwrap() == "journal-unavailable"));

    let saved = tempfile::NamedTempFile::new().unwrap();
    let encoded = serde_json::to_vec(&failed).unwrap();
    std::fs::write(saved.path(), &encoded).unwrap();
    let recorded: CaseReport =
        serde_json::from_slice(&std::fs::read(saved.path()).unwrap()).unwrap();
    let replayed = run_case(recorded.seed, recorded.schedule).unwrap();
    failpoints::remove("journal.after_domain_write");
    assert!(!replayed.passed());
    assert_eq!(replayed, recorded);
    assert_eq!(serde_json::to_vec(&replayed).unwrap(), encoded);
    assert_eq!(
        run_case(recorded.seed, recorded.schedule).unwrap(),
        baseline
    );
}
