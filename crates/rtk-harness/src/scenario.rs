//! Seeded §21.3 executions and a bounded, joined std-thread seed runner.
use crate::{Error, canonical, network::NetworkFaults, store::CommitFault};
use rtk_env::TraceRecord;
use rtk_types::{E3Stance, EffectClass, EffectId, EvidenceStatus, Outcome, RequestId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceBoundary {
    Pb1,
    Pb2,
    Pb3,
    Pb4,
    Pb5,
}
impl PersistenceBoundary {
    pub const ALL: [Self; 5] = [Self::Pb1, Self::Pb2, Self::Pb3, Self::Pb4, Self::Pb5];
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreVariant {
    None,
    JournalsIntact,
    EvidenceJournalLost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalFake {
    Conforming,
    NonConforming,
}
/// A finite schedule, stored with every run so failures can be replayed verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultSchedule {
    pub boundary: PersistenceBoundary,
    pub broker: CommitFault,
    pub restore: RestoreVariant,
    pub external: ExternalFake,
    pub stance: E3Stance,
    pub network: NetworkFaults,
}
impl FaultSchedule {
    /// Sampling is stable for the full u64 seed domain, including MAX.
    pub fn for_seed(seed: u64) -> Self {
        let mut schedule = Self {
            boundary: PersistenceBoundary::ALL[(seed % 5) as usize],
            broker: [
                CommitFault::BeforeAppend,
                CommitFault::AfterAppend,
                CommitFault::DuringApply,
                CommitFault::AfterApply,
            ][((seed / 5) % 4) as usize],
            restore: [
                RestoreVariant::None,
                RestoreVariant::JournalsIntact,
                RestoreVariant::EvidenceJournalLost,
            ][((seed / 20) % 3) as usize],
            external: if seed & 1 == 0 {
                ExternalFake::Conforming
            } else {
                ExternalFake::NonConforming
            },
            stance: if seed & 2 == 0 {
                E3Stance::AtMostOnce
            } else {
                E3Stance::AtLeastOnce
            },
            network: NetworkFaults {
                delay: seed & 4 != 0,
                drop: seed & 8 != 0,
                reorder: seed & 16 != 0,
                duplicate: seed & 32 != 0,
                partition: seed & 64 != 0,
            },
        };
        // PB2 at-most-once intentionally loses work: no external call happened, so it
        // cannot satisfy the older-backup restore experiment's required starting point.
        if !schedule.valid_restore_point() {
            schedule.restore = RestoreVariant::None;
        }
        schedule
    }
    pub(crate) fn valid_restore_point(self) -> bool {
        self.restore == RestoreVariant::None
            || self.boundary != PersistenceBoundary::Pb2
            || self.stance != E3Stance::AtMostOnce
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectReport {
    pub effect: EffectId,
    pub request: RequestId,
    pub class: EffectClass,
    pub calls: u64,
    pub external_effects: u64,
    pub observed_duplicates: u64,
    pub possible_duplicates: u64,
    /// A confirmed coarse status or the exact uncertainty/refusal string.
    pub outcome: String,
    pub same_ext_key: bool,
    pub handed_to_reconciler: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub sink: String,
    pub bytes: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseReport {
    pub seed: u64,
    pub schedule: FaultSchedule,
    pub evidence: EvidenceStatus,
    pub criteria: BTreeMap<String, bool>,
    pub e1_commits: usize,
    pub effects: Vec<EffectReport>,
    /// Unexecuted whole-scenario obligations; these prevent full rehearsed evidence.
    pub missing: Vec<String>,
    pub trace: Vec<TraceRecord>,
    pub captures: Vec<Capture>,
    pub trace_digest: [u8; 32],
}
impl CaseReport {
    pub fn passed(&self) -> bool {
        !self.criteria.is_empty() && self.criteria.values().all(|pass| *pass)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunFailure {
    pub seed: u64,
    pub schedule: FaultSchedule,
    pub outcome: Outcome,
    pub context: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub seed: u64,
    pub evidence: EvidenceStatus,
    pub passed: bool,
    pub cases: Vec<CaseReport>,
    pub failures: Vec<RunFailure>,
    pub trace_digest: [u8; 32],
}
fn report<B: crate::store::PrimaryFixture>(
    seed: u64,
    schedules: impl IntoIterator<Item = FaultSchedule>,
    mut fresh: impl FnMut() -> Result<B, Error>,
) -> Report {
    use rtk_types::HasOutcome;
    let mut cases = Vec::new();
    let mut failures = Vec::new();
    let mut digest = rtk_crypto::sha256(b"rtk.canonical.report/1");
    for schedule in schedules {
        match fresh().and_then(|db| canonical::run_on(seed, schedule, db)) {
            Ok(case) => {
                digest =
                    rtk_crypto::sha256(&[digest.as_slice(), case.trace_digest.as_slice()].concat());
                cases.push(case);
            }
            Err(e) => failures.push(RunFailure {
                seed,
                schedule,
                outcome: e.outcome(),
                context: e.to_string(),
            }),
        }
    }
    let passed = failures.is_empty() && !cases.is_empty() && cases.iter().all(CaseReport::passed);
    Report {
        seed,
        evidence: if passed && cases.iter().all(|case| case.missing.is_empty()) {
            EvidenceStatus::Rehearsed
        } else {
            EvidenceStatus::ImplementedUnproven
        },
        passed,
        cases,
        failures,
        trace_digest: digest,
    }
}
/// Boundary × stance × provider matrix, plus both restore variants whenever an E3 call occurred.
/// PB2 at-most-once is rehearsed without restore: its surfaced lost work is the intended tradeoff.
/// These runs exercise real SQLite transactions with simulated executor/network faults.
pub fn canonical_scenario() -> Report {
    canonical_scenario_with_seed(0)
}
pub fn canonical_scenario_with_seed(seed: u64) -> Report {
    canonical_scenario_on(seed, canonical::sqlite)
}

/// Run the same §21.3 matrix with a fresh primary for each schedule.
pub fn canonical_scenario_on<B: crate::store::PrimaryFixture>(
    seed: u64,
    fresh: impl FnMut() -> Result<B, Error>,
) -> Report {
    let mut schedules = Vec::new();
    for boundary in PersistenceBoundary::ALL {
        for stance in [E3Stance::AtMostOnce, E3Stance::AtLeastOnce] {
            for external in [ExternalFake::Conforming, ExternalFake::NonConforming] {
                for restore in [
                    RestoreVariant::None,
                    RestoreVariant::JournalsIntact,
                    RestoreVariant::EvidenceJournalLost,
                ] {
                    let schedule = FaultSchedule {
                        boundary,
                        stance,
                        external,
                        restore,
                        broker: [
                            CommitFault::BeforeAppend,
                            CommitFault::AfterAppend,
                            CommitFault::DuringApply,
                            CommitFault::AfterApply,
                        ][schedules.len() % 4],
                        network: [
                            NetworkFaults::default(),
                            NetworkFaults {
                                delay: true,
                                ..Default::default()
                            },
                            NetworkFaults {
                                drop: true,
                                ..Default::default()
                            },
                            NetworkFaults {
                                reorder: true,
                                ..Default::default()
                            },
                            NetworkFaults {
                                duplicate: true,
                                ..Default::default()
                            },
                            NetworkFaults {
                                partition: true,
                                ..Default::default()
                            },
                            NetworkFaults::ALL,
                        ][schedules.len() % 7],
                    };
                    if schedule.valid_restore_point() {
                        schedules.push(schedule);
                    }
                }
            }
        }
    }
    report(seed, schedules, fresh)
}
/// Execute one saved schedule, retaining all recorded inputs and observations.
pub fn run_case(seed: u64, schedule: FaultSchedule) -> Result<CaseReport, Error> {
    canonical::run(seed, schedule)
}
/// Reconstruct only private fixture material from the saved seed, then replay recorded machine
/// inputs (including changed/divergent decisions); this does not replace the trace with a new run.
pub fn check_case_trace(case: &CaseReport) -> Result<crate::TraceCheck, Error> {
    canonical::check_case(case)
}

/// Thousands of independent sampled schedules, in parallel and returned in input-seed order.
/// `canonical_scenario` separately runs the exhaustive boundary matrix.
pub fn run_seeds(seeds: impl IntoIterator<Item = u64>) -> Result<Vec<Report>, Error> {
    let seeds: Vec<_> = seeds.into_iter().collect();
    in_parallel(&seeds, cpus().min(32), |seed| {
        report(seed, [FaultSchedule::for_seed(seed)], canonical::sqlite)
    })
}

/// What a worker may put on its stack. The catalogue drives nested service futures on a
/// current-thread runtime, so callers get the same room whatever their own thread has.
const WORKER_STACK: usize = 16 * 1024 * 1024;

pub(crate) fn cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// `run` once for each seed on at most `workers` threads, with the results in the order of `seeds`
/// (PRD §15.1: many seeds run in parallel, and each is deterministic).
pub(crate) fn in_parallel<T: Send>(
    seeds: &[u64],
    workers: usize,
    run: impl Fn(u64) -> T + Sync,
) -> Result<Vec<T>, Error> {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut failed = false;
        for _ in 0..workers.min(seeds.len()) {
            let (next, run) = (&next, &run);
            match std::thread::Builder::new()
                .name("rtk-rehearse".into())
                .stack_size(WORKER_STACK)
                .spawn_scoped(scope, move || {
                    let mut completed = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(seed) = seeds.get(index).copied() else {
                            break;
                        };
                        completed.push((index, run(seed)));
                    }
                    completed
                }) {
                Ok(h) => handles.push(h),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        let mut completed = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(reports) => completed.extend(reports),
                Err(_) => failed = true,
            }
        }
        if failed {
            return Err(Error::Worker);
        }
        completed.sort_by_key(|(index, _)| *index);
        Ok(completed.into_iter().map(|(_, made)| made).collect())
    })
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    /// The first seed ends only once the second has begun, so one after the other never ends well.
    #[test]
    fn seeds_run_beside_each_other_and_answer_in_their_order() {
        let (begun, others) = mpsc::channel();
        let others = std::sync::Mutex::new(others);
        let met = super::in_parallel(&[7, 3], 2, |seed| {
            if seed == 3 {
                begun.send(()).unwrap();
                return (seed, true);
            }
            let waiting = others.lock().unwrap();
            (seed, waiting.recv_timeout(Duration::from_secs(30)).is_ok())
        });
        assert_eq!(met.unwrap(), [(7, true), (3, true)]);
    }
}
