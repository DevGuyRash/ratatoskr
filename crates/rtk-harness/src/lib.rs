//! Dev: standing rehearsal harness and trace checker.
//!
//! PRD: §15.4, §21.2, §21.3.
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
