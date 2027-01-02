//! Separate SDK-only reference gateway (PRD §4.9, §10.6, §17.2/17.4, A1, B2, D2,
//! Appendix I). Encryption ends at its declared operator; delegates remain GD/R1/X0.
//!
//! [`setup`] brings it into service, [`launch`] serves it, and [`control`] is its operator's way
//! to it while it runs.
#![forbid(unsafe_code)]
pub mod classification;
mod declaration;
mod error;
pub use declaration::Declaration;
pub use error::{Error, Result};

mod auth;
pub use auth::{
    AuthStore, Authenticated, DelegateRegistration, DelegateService, parse_authorization,
};

mod contract;
mod cursor;
mod server;
pub use server::{Gateway, parse_rpc};

pub mod control;
mod session;
pub mod setup;

mod custodian;
pub use custodian::{CustodianClient, CustodianProcess, run_custodian};

mod l3;

pub mod launch;

mod oauth;
pub use oauth::OAuthClient;

mod inventory;

mod management;

#[cfg(windows)]
pub mod windows_service;
