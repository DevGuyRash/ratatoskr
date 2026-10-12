//! Separate SDK-only reference gateway (PRD §4.9, §10.6, §17.2/17.4, A1, B2, D2,
//! Appendix I). Encryption ends at its declared operator; delegates remain GD/R1/X0.
#![forbid(unsafe_code)]
pub mod classification;
mod declaration;
mod error;
pub use declaration::Declaration;
pub use error::{Error, Result};

mod auth;
pub use auth::{AuthStore, Authenticated, DelegateRegistration, parse_authorization};

mod server;
pub use server::{Gateway, parse_rpc};

mod custodian;
pub use custodian::{CustodianClient, CustodianProcess, run_custodian};

mod l3;

pub mod launch;

mod inventory;

mod management;
