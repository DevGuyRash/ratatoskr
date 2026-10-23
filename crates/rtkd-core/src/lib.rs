//! Daemon processes and truthful platform reports (PRD §5.1, §7.11, §12.5–12.9, §17.5, §20.1).
//!
//! Call [`sandbox::reexec_entry`] first in a synchronous binary `main`, before creating Tokio.
//! [`api::LocalApi`] owns HTTP transport; its executor supplies domain operations.
//! [`supervisor::run_child`] owns role bodies; [`custody::run`] opens custodian state only in
//! that child. Endpoint enrollment and broker-control assembly remain separate integration seams.
#![forbid(unsafe_code)]

#[cfg(unix)]
pub mod api;
#[cfg(all(unix, feature = "notify"))]
pub mod bridge_role;
#[cfg(all(unix, feature = "notify"))]
pub mod bridge_worker;
pub mod ceremony;
pub mod config;
#[cfg(unix)]
pub mod custody;
#[cfg(target_os = "linux")]
pub(crate) mod descriptor;
#[cfg(unix)]
pub mod endpoint;
mod error;
pub mod forms;
pub mod frontend;
#[cfg(unix)]
mod identity_authority;
#[cfg(feature = "lan")]
pub mod lan;
#[cfg(unix)]
pub mod monitoring;
#[cfg(all(unix, feature = "notify"))]
pub mod notify_worker;
#[cfg(unix)]
pub mod ops;
pub mod platform;
pub mod process;
#[cfg(unix)]
pub mod release;
#[cfg(unix)]
pub mod roles;
pub mod sandbox;
#[cfg(unix)]
pub mod secret_confirmation;
#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
pub(crate) mod secret_proxy;
#[cfg(unix)]
pub(crate) mod secret_run;
#[cfg(unix)]
pub(crate) mod secret_state;
pub mod service;
pub mod supervisor;
pub use error::{Error, Result};

#[cfg(unix)]
pub mod ingest_http;

#[cfg(unix)]
mod label_runtime;
#[cfg(unix)]
pub use label_runtime::wait_for_label_maintenance_tick;
