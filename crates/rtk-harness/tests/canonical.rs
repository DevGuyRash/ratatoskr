use rtk_harness::{
    ExternalFake, FaultSchedule, PersistenceBoundary, RestoreVariant, canonical_scenario,
    check_case_trace, run_case, run_seeds, scenario_registry,
};
use rtk_types::{E3Stance, EvidenceStatus, HasOutcome, Outcome};

#[test]
fn confirmed_e3_outcomes_survive_completion_and_recovery() {
    for boundary in [
        PersistenceBoundary::Pb1,
        PersistenceBoundary::Pb4,
        PersistenceBoundary::Pb5,
    ] {
        for restore in [RestoreVariant::None, RestoreVariant::JournalsIntact] {
            let case = run_case(
                0,
                FaultSchedule {
                    boundary,
                    stance: E3Stance::AtMostOnce,
                    restore,
                    ..FaultSchedule::for_seed(0)
                },
            )
            .unwrap();
            for name in [
                "acknowledged done outcome has a done machine state",
                "E3 confirmed outcome survives takeover",
            ] {
                assert_eq!(case.criteria.get(name), Some(&true), "{boundary:?}: {name}");
            }
            assert_eq!(case.effects[1].outcome, "confirmed-done");
            assert!(!case.effects[1].handed_to_reconciler);
            assert!(case.passed(), "{:?}", case.criteria);
        }
    }
}

#[test]
fn at_least_once_lost_response_is_counted_before_retry() {
    let case = run_case(
        2,
        FaultSchedule {
            stance: E3Stance::AtLeastOnce,
            restore: RestoreVariant::None,
            ..FaultSchedule::for_seed(2)
        },
    )
    .unwrap();
    for name in [
        "at-least-once lost response counts a possible duplicate",
        "at-least-once lost response retries with the same key",
    ] {
        assert_eq!(
            case.criteria.get(name),
            Some(&true),
            "{name}: {:?}",
            case.criteria
        );
    }
    assert!(case.passed(), "{:?}", case.criteria);
}

#[test]
fn fault_criteria_read_persisted_requests_results_and_restored_dedup() {
    let case = run_case(
        3,
        FaultSchedule {
            boundary: PersistenceBoundary::Pb3,
            stance: E3Stance::AtLeastOnce,
            external: ExternalFake::NonConforming,
            restore: RestoreVariant::JournalsIntact,
            broker: rtk_harness::store::CommitFault::AfterApply,
            network: rtk_harness::network::NetworkFaults::ALL,
        },
    )
    .unwrap();
    for name in [
        "authority crash stops service",
        "dropped ack is not success",
        "request batch delivered exactly once per endpoint",
        "external duplicates counted and reported",
        "E1 survives modeled broker backup",
        "evidence journal fault stops acknowledgment",
    ] {
        assert_eq!(
            case.criteria.get(name),
            Some(&true),
            "{name}: {:?}",
            case.criteria
        );
    }
    for sink in [
        "persisted-request-batch",
        "persisted-effect-results",
        "restored-e1-retry",
    ] {
        assert!(
            case.captures.iter().any(|c| c.sink == sink),
            "missing {sink}"
        );
    }
    assert!(case.passed(), "{:?}", case.criteria);
}
#[test]
fn canonical_whole_path_matrix_drives_real_store_and_all_crashes() {
    check_matrix(canonical_scenario());
}

#[path = "../../rtk-store-pg/tests/support/mod.rs"]
mod tls;

struct Postgres {
    admin: deadpool_postgres::Pool,
    primary: deadpool_postgres::Pool,
}

impl Postgres {
    // The test owns a temporary cluster. Close all primary connections before
    // copying a database so no connection or cached statement crosses rollback.
    fn commands(&self, runtime: &tokio::runtime::Runtime, commands: &[&str]) {
        drop(self.primary.retain(|_, _| false));
        runtime.block_on(async {
            let admin = self.admin.get().await.unwrap();
            for sql in commands {
                admin.batch_execute(sql).await.unwrap();
            }
        });
    }
}

impl rtk_harness::store::PrimaryFixture for Postgres {
    type Primary = rtk_store_pg::PostgresPrimaryStore;
    type Snapshot = ();

    fn open(&self, runtime: &tokio::runtime::Runtime) -> Result<Self::Primary, rtk_harness::Error> {
        self.commands(
            runtime,
            &[
                "DROP DATABASE IF EXISTS canonical_live",
                "DROP DATABASE IF EXISTS canonical_backup",
                "CREATE DATABASE canonical_live",
            ],
        );
        Ok(runtime.block_on(Self::Primary::from_pool(self.primary.clone()))?)
    }

    fn backup(&self, runtime: &tokio::runtime::Runtime) -> Result<(), rtk_harness::Error> {
        self.commands(
            runtime,
            &["CREATE DATABASE canonical_backup TEMPLATE canonical_live"],
        );
        Ok(())
    }

    fn restore(&self, runtime: &tokio::runtime::Runtime, _: &()) -> Result<(), rtk_harness::Error> {
        self.commands(
            runtime,
            &[
                "DROP DATABASE canonical_live",
                "CREATE DATABASE canonical_live TEMPLATE canonical_backup",
            ],
        );
        Ok(())
    }
}

#[test]
fn canonical_whole_path_matrix_on_postgresql() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut cluster = match runtime.block_on(rtk_testkit::PgCluster::start()) {
        Ok(cluster) => cluster,
        Err(skip) => {
            skip.report();
            return;
        }
    };
    let pools = runtime.block_on(tls::TlsPools::configure(&mut cluster));
    let files = rtk_harness::file_scenario_on(
        0,
        Postgres {
            admin: pools.pool(cluster.config("postgres"), 1),
            primary: pools.pool(cluster.config("canonical_live"), 4),
        },
    )
    .unwrap();
    assert_eq!(files.len(), 6);
    assert!(files.iter().all(|(_, ok)| *ok), "{files:?}");
    let report = rtk_harness::scenario::canonical_scenario_on(0, || {
        Ok(Postgres {
            admin: pools.pool(cluster.config("postgres"), 1),
            primary: pools.pool(cluster.config("canonical_live"), 4),
        })
    });
    check_matrix(report);
}

fn check_matrix(report: rtk_harness::Report) {
    for c in report.cases.iter().filter(|c| !c.passed()) {
        eprintln!(
            "{:?}: {:?}",
            c.schedule,
            c.captures
                .iter()
                .filter(|c| c.sink == "driver-failure")
                .map(|c| rtk_codec::from_slice::<String>(&c.bytes))
                .collect::<Vec<_>>()
        );
    }
    assert!(
        report.passed,
        "{:?}; failed criteria: {:?}",
        report.failures,
        report
            .cases
            .iter()
            .flat_map(|c| c.criteria.iter().filter(|(_, ok)| !**ok))
            .collect::<Vec<_>>()
    );
    assert_eq!(report.evidence, EvidenceStatus::ImplementedUnproven);
    assert!(report.cases.iter().all(|c| {
        c.missing
            .iter()
            .any(|gap| gap.contains("first green run") && gap.contains("bound-use"))
    }));
    assert_eq!(report.cases.len(), 56);
    for case in &report.cases {
        assert_eq!(case.e1_commits, 1);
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
        assert!(case.trace.iter().any(|r| r.machine == "delivery.effect"));
        check_case_trace(case).unwrap();
    }
}

#[test]
fn restore_cases_require_a_completed_external_call_and_keep_attempt_copies() {
    let schedule = FaultSchedule {
        boundary: PersistenceBoundary::Pb2,
        restore: RestoreVariant::EvidenceJournalLost,
        stance: E3Stance::AtMostOnce,
        ..FaultSchedule::for_seed(0)
    };
    assert_eq!(
        run_case(0, schedule).unwrap_err().outcome(),
        Outcome::Malformed
    );
    let case = run_case(
        0,
        FaultSchedule {
            boundary: PersistenceBoundary::Pb3,
            ..schedule
        },
    )
    .unwrap();
    assert!(case.passed(), "{:?}", case.criteria);
    assert_eq!(case.effects[1].external_effects, 1);
    assert!(case.captures.iter().any(|c| c.sink == "local-attempt-log"));
    assert!(
        case.captures
            .iter()
            .any(|c| c.sink == "sealed-attempt-copy")
    );
}
#[test]
fn seed_replay_preserves_full_faulted_transcript_and_detects_divergence() {
    let spec = FaultSchedule::for_seed(127);
    let a = run_case(u64::MAX, spec).unwrap();
    assert!(a.passed(), "{:?}", a.criteria);
    let b = run_case(u64::MAX, spec).unwrap();
    assert_eq!(a, b);
    let mut changed = a.clone();
    let last = changed.trace.last_mut().unwrap();
    last.decision.push(0);
    assert!(check_case_trace(&changed).is_err());
    changed.trace.pop();
    assert!(check_case_trace(&changed).is_err());
    assert_eq!(a, run_case(u64::MAX, spec).unwrap());
}
#[test]
fn thousands_of_parallel_seeds_are_reproducible_and_joined() {
    let reports = run_seeds(0..1024).unwrap();
    assert_eq!(reports.len(), 1024);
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
            &reports[seed as usize..seed as usize + 1],
            sequential.as_slice()
        );
    }
    assert!(
        reports.iter().any(|report| report.cases.iter().any(|case| {
            case.schedule.network.reorder
                && case
                    .captures
                    .iter()
                    .filter(|c| c.sink == "request-delivery-order")
                    .any(|capture| {
                        let (submitted, delivered): (
                            [rtk_types::RequestId; 3],
                            Vec<rtk_types::RequestId>,
                        ) = rtk_codec::from_slice(&capture.bytes).unwrap();
                        delivered.as_slice() != submitted
                    })
        })),
        "canonical reordering must change actual request arrival order"
    );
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

#[test]
fn canonical_criteria_observe_recovery_fences_and_machine_accounting() {
    for restore in [
        RestoreVariant::JournalsIntact,
        RestoreVariant::EvidenceJournalLost,
    ] {
        let case = run_case(
            9,
            FaultSchedule {
                boundary: PersistenceBoundary::Pb3,
                restore,
                stance: E3Stance::AtMostOnce,
                external: ExternalFake::Conforming,
                ..FaultSchedule::for_seed(9)
            },
        )
        .unwrap();
        for name in [
            "restore decision matches scheduled journal loss",
            "machine duplicate counters account for external effects",
            "E2 lookup precedes retry",
            "current holder cannot restart ambiguous E3",
        ] {
            assert_eq!(
                case.criteria.get(name),
                Some(&true),
                "{name}: {:?}",
                case.criteria
            );
        }
        if restore == RestoreVariant::EvidenceJournalLost {
            assert_eq!(
                case.criteria.get("evidence policy blocks fresh attempts"),
                Some(&true)
            );
        }
    }
}

#[test]
fn machine_fences_and_regressed_records_are_observable_criteria() {
    let case = run_case(
        4,
        FaultSchedule {
            boundary: PersistenceBoundary::Pb3,
            restore: RestoreVariant::JournalsIntact,
            stance: E3Stance::AtMostOnce,
            ..FaultSchedule::for_seed(4)
        },
    )
    .unwrap();
    for name in [
        "stale executor cannot prepare",
        "non-holder at current generation cannot prepare",
        "stale executor cannot record outcome",
        "expired executor cannot prepare",
        "revoked executor cannot prepare",
        "late partitioned call becomes outcome-unknown",
        "broker regression blocks new effects",
        "accepted messages survive or report broker-record-regressed",
    ] {
        assert_eq!(case.criteria.get(name), Some(&true), "{name}");
    }
}

#[test]
fn a_single_lost_request_is_retried_among_delivered_and_duplicated_peers() {
    use rtk_harness::network::{NetworkEvent, NetworkFaults};
    let case = run_case(
        18,
        FaultSchedule {
            network: NetworkFaults::ALL,
            restore: RestoreVariant::None,
            ..FaultSchedule::for_seed(18)
        },
    )
    .unwrap();
    let first = case.captures.iter().find(|c| c.sink == "network").unwrap();
    let events: Vec<NetworkEvent> = rtk_codec::from_slice(&first.bytes).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, NetworkEvent::Dropped(_)))
            .count(),
        1
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, NetworkEvent::Delivered(_)))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, NetworkEvent::Duplicated(_)))
    );
    assert!(case.passed(), "{:?}", case.criteria);
}

#[test]
fn explain_reads_post_restore_journals_and_keeps_endpoint_attempts() {
    for restore in [
        RestoreVariant::JournalsIntact,
        RestoreVariant::EvidenceJournalLost,
    ] {
        let case = run_case(
            4,
            FaultSchedule {
                boundary: PersistenceBoundary::Pb3,
                stance: E3Stance::AtLeastOnce,
                external: ExternalFake::NonConforming,
                restore,
                ..FaultSchedule::for_seed(4)
            },
        )
        .unwrap();
        assert!(case.passed(), "{:?}", case.criteria);
        let reports: Vec<serde_json::Value> = case
            .captures
            .iter()
            .filter(|c| c.sink == "explain-json")
            .map(|c| serde_json::from_slice(&c.bytes).unwrap())
            .collect();
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0]["trace"]["attempts"], serde_json::json!([]));
        assert_eq!(
            reports[0]["detail"]["request"]["state"],
            "OperationallyClosed"
        );
        assert_eq!(reports[0]["trace"]["lifecycle"][0]["stage"], "acknowledged");
        assert_eq!(
            reports[0]["trace"]["lifecycle"].as_array().unwrap().len(),
            1
        );
        for (report, effect) in reports[1..].iter().zip(&case.effects) {
            let detail = &report["detail"]["request"];
            assert_eq!(detail["id"], serde_json::json!(effect.request));
            assert_eq!(report["trace"]["authority"][0]["position"], 1);
            let attempts = report["trace"]["attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), 2);
            assert_eq!(attempts[0]["duplicates"], 0);
            assert_eq!(attempts[1]["duplicates"], 1);
            if restore == RestoreVariant::EvidenceJournalLost {
                assert_eq!(detail["final_outcome"], "outcome-unknown: evidence-gap");
                assert_eq!(attempts[1]["recovery"], "outcome-unknown: evidence-gap");
                assert!(attempts[1]["outcome"].is_null());
            } else {
                assert!(detail["final_outcome"].is_null());
                assert_eq!(attempts[1]["outcome"]["status"], "done");
            }
        }
        for sink in ["explain-diagram", "explain-text"] {
            let outputs: Vec<_> = case
                .captures
                .iter()
                .filter(|c| c.sink == sink)
                .map(|c| std::str::from_utf8(&c.bytes).unwrap())
                .collect();
            assert_eq!(outputs.len(), 3);
            assert!(outputs.iter().all(|s| s.contains("revocation")));
            assert_eq!(
                outputs
                    .iter()
                    .filter(|s| s.contains("evidence-gap"))
                    .count(),
                if restore == RestoreVariant::EvidenceJournalLost {
                    2
                } else {
                    0
                }
            );
        }
    }
}

#[test]
fn takeover_debits_separate_slices_and_restore_cannot_refund_calls() {
    for (boundary, external, expected) in [
        (
            PersistenceBoundary::Pb1,
            ExternalFake::Conforming,
            [1_u64, 2],
        ),
        (PersistenceBoundary::Pb3, ExternalFake::Conforming, [2, 1]),
        (
            PersistenceBoundary::Pb3,
            ExternalFake::NonConforming,
            [2, 2],
        ),
        (
            PersistenceBoundary::Pb5,
            ExternalFake::NonConforming,
            [2, 1],
        ),
    ] {
        for restore in [
            RestoreVariant::None,
            RestoreVariant::JournalsIntact,
            RestoreVariant::EvidenceJournalLost,
        ] {
            let case = run_case(
                31,
                FaultSchedule {
                    boundary,
                    external,
                    restore,
                    ..FaultSchedule::for_seed(31)
                },
            )
            .unwrap();
            assert!(case.passed(), "{:?}", case.criteria);
            assert_eq!(
                case.criteria
                    .get("takeover reloads committed custodian stamps"),
                Some(&true)
            );
            if restore != RestoreVariant::None {
                assert_eq!(
                    case.criteria
                        .get("broker restore preserves committed custodian stamps"),
                    Some(&true)
                );
            }
            let balance = case
                .captures
                .iter()
                .find(|c| c.sink == "custodian-balances")
                .unwrap();
            let (spent, remaining): ([u64; 2], Option<u64>) =
                rtk_codec::from_slice(&balance.bytes).unwrap();
            assert_eq!(spent, expected);
            assert_eq!(remaining, Some(4 - expected.iter().sum::<u64>()));
            assert_eq!(
                case.captures
                    .iter()
                    .filter(|c| c.sink == "model-context")
                    .count(),
                2
            );
            let calls: Vec<_> = case
                .captures
                .iter()
                .filter(|c| c.sink == "bound-http-projection")
                .collect();
            assert_eq!(calls.len() as u64, expected.iter().sum::<u64>());
            assert_eq!(
                calls
                    .iter()
                    .filter(|c| c.bytes == br#"{"applied":true}"#)
                    .count() as u64,
                case.effects[0].calls
            );
            assert_eq!(
                case.criteria
                    .get("canary absent from model, journal, ledger, trace and explain"),
                Some(&true)
            );
        }
    }
}

#[test]
fn a_marker_in_rendered_explain_output_fails_the_capture_scan() {
    let marker = b"public-rehearsal-fixture";
    let canary = rtk_harness::secrets::Canary::from_bytes(marker.to_vec()).unwrap();
    let mut case = run_case(8, FaultSchedule::for_seed(8)).unwrap();
    assert!(canary.captures_clean(&case.captures));
    case.captures
        .iter_mut()
        .find(|c| c.sink == "explain-diagram")
        .unwrap()
        .bytes
        .extend_from_slice(marker);
    assert!(!canary.captures_clean(&case.captures));
}
