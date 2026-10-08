//! Services: the sealed-secret custodian and its bound-use adapters.
//!
//! PRD: §7.11 (sealed secrets: envelopes, custodian key, handle, use policy, MRA classes, twin
//! gating, cells, quantitative opacity, CI-1′–CI-5, R-CONT/R-IND′, budgets, `secret.use`,
//! relay, lifecycle), §10.6 (secret use and exchange boundaries), §14.3 (credential proxy),
//! §15.1 (custodian concurrency), §17.5 (credential routing, adapter priority, remote
//! custodian), §22.3 and §22.8 (adapter evidence, typed secrets and adapters), §24 T35, §25 E1
//! and F2, Appendices F and G.
#![forbid(unsafe_code)]

mod accept;
pub mod adapter;
pub mod cells;
mod commit;
pub mod conformance;
mod custodian;
mod entropy;
mod envelope;
mod error;
pub mod ingest;
pub mod keys;
pub mod lifecycle;
mod net;
pub mod protocol;
mod relay;
pub mod scrub;
pub mod serve;
mod state;
mod store;
#[cfg(feature = "postgres")]
mod store_pg;
mod twin;
mod usepath;
mod value;

pub use cells::{CellBackend, TCellStatus};
pub use conformance::{ConformanceInput, ConformanceStatement};
pub use custodian::{Custodian, CustodianConfig};
pub use envelope::{LeakGrant, PolicyBundle};
pub use error::{Error, Result};
pub use lifecycle::Explanation;
pub use net::NetworkConfig;
pub use state::{CellAttestationRecord, CellKind, LedgerEvent, UseLedgerEntry};
pub use store::StoreConfig;
