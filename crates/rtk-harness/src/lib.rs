//! Deterministic rehearsal models and trace checking for PRD §15.4, §19 and §21.2–21.4.
//!
//! [`canonical_scenario`] runs the executor-crash and broker-restore matrix for one
//! [`StoreModel`]. [`run_seeds`] samples finite fault schedules on SQLite using bounded,
//! joined threads. [`Report`] and [`CaseReport`] retain seeds, schedules, criteria, typed
//! outcomes and replayable observations; passing simulations have `rehearsed` evidence only.
//!
//! [`check_trace`] accepts `rtk_env::TraceRecord`s with the [`trace::Input`] schema and
//! independently replays their decisions. [`ReplaySecrets`] supplies authorized private
//! effect material out of band. [`check_case_trace`] regenerates that material for fixtures.
//! [`run_scenarios`] reports execution and explicit gaps for every permanent H-* scenario;
//! [`coverage`] plans parameter pairs without treating planned rows as executed evidence.
//!
//! Storage uses the production SQLite backend and rtk-store commit/replay functions, with
//! per-run independent journal faults. Real process/OS faults, PostgreSQL, custodian adapters
//! and unavailable identity/policy/service assemblies still require their owners and `rtk-e2e`.
#![forbid(unsafe_code)]

mod error;
pub mod network;
pub mod store;
pub use error::{Error, TraceFailure};

pub mod secrets;
pub mod trace;
pub use trace::{ReplaySecrets, TraceCheck, check_trace};

pub mod scenario;
pub use scenario::{
    Capture, CaseReport, EffectReport, ExternalFake, FaultSchedule, PersistenceBoundary, Report,
    RestoreVariant, RunFailure, canonical_scenario, canonical_scenario_with_seed, check_case_trace,
    run_case, run_seeds,
};
pub use store::StoreModel;

mod canonical;
pub mod registry;
mod suite;
pub use registry::{Coverage, ScenarioResult, run_scenarios};
pub use registry::{SCENARIO_IDS, scenario_registry};
pub mod coverage;
