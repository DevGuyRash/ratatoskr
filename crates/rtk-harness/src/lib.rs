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
    ExternalFake, PersistenceBoundary, Report, RestoreVariant, SCENARIO_IDS, canonical_scenario,
    canonical_scenario_with_seed, run_seeds, scenario_registry,
};
pub use store::StoreModel;
