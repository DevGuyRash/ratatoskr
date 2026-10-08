//! Daemon processes and truthful platform reports (PRD §5.1, §7.11, §12.5–12.9, §17.5, §20.1).
//!
//! Call [`sandbox::reexec_entry`] first in a synchronous binary `main`, before creating Tokio.
//! Role implementations are injected through [`supervisor::run_child`]; this crate never loads
//! endpoint, custodian or broker state. API/SDK/custodian assembly is Part B.
#![forbid(unsafe_code)]

pub mod ceremony;
pub mod config;
mod error;
pub mod forms;
pub mod frontend;
#[cfg(feature = "lan")]
pub mod lan;
pub mod platform;
pub mod process;
pub mod sandbox;
pub mod service;
pub mod supervisor;
pub use error::{Error, Result};
