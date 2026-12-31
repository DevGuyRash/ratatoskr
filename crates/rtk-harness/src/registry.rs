//! Permanent §21.2 scenario catalogue and explicit coverage.
pub const SCENARIO_IDS: &[&str] = &[
    "H-CNT-1", "H-CNT-2", "H-CNT-3", "H-CNT-4", "H-ADV-1", "H-ADV-2", "H-ADV-3", "H-ADV-4",
    "H-ADV-5", "H-ADV-6", "H-ADV-7", "H-ADV-8", "H-ADV-9", "H-RACE-1", "H-RACE-2", "H-RACE-3",
    "H-RACE-4", "H-RACE-5", "H-RACE-6", "H-RACE-7", "H-RACE-8", "H-RACE-9", "H-REST-1", "H-REST-2",
    "H-REST-3", "H-REST-4", "H-REST-5", "H-REST-6", "H-REST-7", "H-ADM-1", "H-ADM-2", "H-ADM-3",
    "H-ADM-4", "H-ADM-5", "H-ADM-6", "H-ADM-7", "H-ADM-8", "H-ADM-9", "H-ADM-10", "H-SEC-1",
    "H-SEC-2", "H-SEC-3", "H-SEC-4", "H-SEC-5", "H-SEC-6", "H-SEC-7", "H-SEC-8", "H-SEC-9",
    "H-SEC-10", "H-SEC-11", "H-EFF-1", "H-EFF-2", "H-EFF-3", "H-EFF-4", "H-EFF-5", "H-EFF-6",
    "H-EFF-7", "H-EFF-8", "H-RPL-1", "H-RPL-2", "H-RPL-3", "H-RPL-4", "H-RPL-5", "H-RPL-6",
    "H-RPL-7", "H-RPL-8", "H-RPL-9", "H-RPL-10", "H-RPL-11", "H-RPL-12", "H-RPL-13", "H-RPL-14",
    "H-RPL-15", "H-RPL-16", "H-RPL-17", "H-LNK-1", "H-LNK-2", "H-LNK-3", "H-LNK-4", "H-LNK-5",
    "H-LNK-6", "H-LNK-7", "H-LNK-8", "H-LNK-9", "H-LNK-10", "H-OFF-1", "H-OFF-2", "H-OFF-3",
    "H-OFF-4", "H-APR-1", "H-APR-2", "H-APR-3", "H-APR-4", "H-RCH-1", "H-RCH-2", "H-RCH-3",
    "H-RCH-4", "H-FED-1", "H-FED-2", "H-FED-3", "H-FED-4", "H-META-1",
];

pub fn scenario_registry() -> &'static [&'static str] {
    SCENARIO_IDS
}

use crate::{Error, PersistenceBoundary, RestoreVariant, store::CommitFault};
use rtk_types::E3Stance;
use rtk_types::EvidenceStatus;
use serde::{Deserialize, Serialize};
/// Missing prerequisites are coverage gaps, not product capability gates or passing tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Coverage {
    Rehearsed,
    Partial,
    NotRun,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: String,
    pub coverage: Coverage,
    pub evidence: EvidenceStatus,
    pub checks: Vec<(String, bool)>,
    pub missing: Vec<String>,
}
/// Run the permanent catalogue. Missing, extra or empty scenarios fail the meta check.
pub fn run_scenarios(seed: u64) -> Result<Vec<ScenarioResult>, Error> {
    // The catalogue drives nested service futures on a current-thread runtime.
    // Give libtest and CLI callers the same stack regardless of their own thread.
    std::thread::Builder::new()
        .name("standing-rehearsal".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || catalogue(seed))
        .map_err(|_| Error::Worker)?
        .join()
        .map_err(|_| Error::Worker)?
}

/// The catalogue for each of `seeds`, side by side (PRD §15.1), with the results in the order of
/// `seeds`. Each runs whole services, so at most eight run at once.
pub fn run_catalogues(seeds: &[u64]) -> Result<Vec<Vec<ScenarioResult>>, Error> {
    crate::scenario::in_parallel(seeds, crate::scenario::cpus().min(8), run_scenarios)?
        .into_iter()
        .collect()
}

fn catalogue(seed: u64) -> Result<Vec<ScenarioResult>, Error> {
    let mut results = crate::suite::run(seed)?;
    use CommitFault::{AfterAppend, AfterApply, BeforeAppend, DuringApply};
    use E3Stance::{AtLeastOnce, AtMostOnce};
    use PersistenceBoundary::{Pb1, Pb2, Pb3, Pb4, Pb5};
    use RestoreVariant::{EvidenceJournalLost, JournalsIntact};

    // One run per executor boundary also covers all broker faults and both restore outcomes
    // for each stance. PB2 at-most-once has no external effect to restore.
    for (boundary, broker, stance, restore) in [
        (Pb1, BeforeAppend, AtMostOnce, JournalsIntact),
        (Pb2, DuringApply, AtMostOnce, RestoreVariant::None),
        (Pb3, AfterAppend, AtMostOnce, EvidenceJournalLost),
        (Pb4, AfterApply, AtLeastOnce, JournalsIntact),
        (Pb5, BeforeAppend, AtLeastOnce, EvidenceJournalLost),
    ] {
        let case = crate::run_case(
            seed,
            crate::FaultSchedule {
                boundary,
                broker,
                stance,
                restore,
                external: crate::ExternalFake::Conforming,
                network: crate::network::NetworkFaults::ALL,
            },
        )?;
        let observed = |name: &str| case.criteria.get(name) == Some(&true);
        let replayed = match broker {
            BeforeAppend => observed("uncommitted revocation not replayed"),
            AfterAppend | DuringApply => observed("authority journal PB-B"),
            AfterApply => observed("revocation in force after every crash"),
            CommitFault::None => false,
        };
        results.entry("H-CNT-1").or_default().push((
            format!(
                "{boundary:?}, {broker:?}: replay committed authority and evidence before service"
            ),
            case.passed()
                && replayed
                && observed("authority crash stops service")
                && observed("evidence journal crash replays committed writes")
                && observed("revocation in force after every crash")
                && case.e1_commits == 1,
        ));
        if restore != RestoreVariant::None {
            results.entry("H-REST-2").or_default().push((
                format!("{stance:?}, {restore:?}: no second E3 call on restore"),
                case.passed()
                    && observed(
                        "restore starts after an acknowledged E3 attempt and external effect",
                    )
                    && observed("restore decision matches scheduled journal loss")
                    && observed("E3 never executes again after broker restore")
                    && (restore == JournalsIntact
                        || observed("evidence gap reports exact outcomes")),
            ));
        }
        if boundary != Pb3 {
            continue;
        }
        for (id, names) in [
            (
                "H-RACE-4",
                vec![
                    "stale E1 writer fenced",
                    "stale attempt append fenced",
                    "stale executor cannot record outcome",
                ],
            ),
            (
                "H-RACE-3",
                vec![
                    "late partitioned call becomes outcome-unknown",
                    "stale executor cannot prepare",
                ],
            ),
            (
                "H-REST-3",
                vec![
                    "broker regression blocks new effects",
                    "accepted messages survive or report broker-record-regressed",
                ],
            ),
            (
                "H-REST-2",
                vec![
                    "E3 never executes again after broker restore",
                    "evidence gap reports exact outcomes",
                    "restore lists every affected request",
                    "restore decision matches scheduled journal loss",
                ],
            ),
            (
                "H-ADV-7",
                vec!["broker arguments resist keyless enumeration"],
            ),
            (
                "H-REST-7",
                vec![
                    "stale E1 writer fenced",
                    "stale attempt append fenced",
                    "sequencer decisions match durable messages",
                ],
            ),
            (
                "H-CNT-1",
                vec![
                    "authority journal PB-B",
                    "revocation in force after every crash",
                ],
            ),
        ] {
            results.entry(id).or_default().extend(
                names
                    .into_iter()
                    .map(|name| (name.to_owned(), observed(name))),
            );
        }
    }
    let expected: std::collections::BTreeSet<_> = SCENARIO_IDS.iter().copied().collect();
    let exact = expected.len() == SCENARIO_IDS.len()
        && expected.contains("H-META-1")
        && results.len() + 1 == expected.len()
        && results
            .keys()
            .all(|id| *id != "H-META-1" && expected.contains(id));
    let executed = expected.iter().filter(|id| **id != "H-META-1").all(|id| {
        results.get(id).is_some_and(|checks| {
            !checks.is_empty() && checks.iter().all(|(name, _)| !name.is_empty())
        })
    });
    results.insert(
        "H-META-1",
        vec![
            (
                "every registered regression has executed checks".into(),
                executed,
            ),
            (
                "no duplicate, missing or unregistered scenario IDs".into(),
                exact,
            ),
        ],
    );
    Ok(SCENARIO_IDS
        .iter()
        .map(|&id| ScenarioResult::from_checks(id, results.remove(id).unwrap_or_default()))
        .collect())
}

impl ScenarioResult {
    fn from_checks(id: &str, checks: Vec<(String, bool)>) -> Self {
        let missing: Vec<_> = if checks.is_empty() {
            vec!["No executable checks ran".into()]
        } else {
            checks
                .iter()
                .filter(|(_, ok)| !*ok)
                .map(|(name, _)| format!("Failed check: {name}"))
                .collect()
        };
        let (coverage, evidence) = if checks.is_empty() {
            (Coverage::NotRun, EvidenceStatus::Unimplemented)
        } else if missing.is_empty() {
            (Coverage::Rehearsed, EvidenceStatus::Rehearsed)
        } else {
            (Coverage::Partial, EvidenceStatus::ImplementedUnproven)
        };
        Self {
            id: id.into(),
            checks,
            missing,
            coverage,
            evidence,
        }
    }
    /// A surface can add further evidence, never replace a failed or missing prerequisite.
    pub fn record_check(&mut self, name: String, passed: bool) {
        if !passed {
            self.coverage = Coverage::Partial;
            self.evidence = EvidenceStatus::ImplementedUnproven;
            self.missing.push(format!("Failed check: {name}"));
        }
        self.checks.push((name, passed));
    }
}
