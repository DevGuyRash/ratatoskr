//! WASM extension contracts and runtimes (PRD §16, §6.1, §6.4; architecture tier 3).
//!
//! Public entry points: [`ExtensionHost`], [`WasmiHost`], [`select_runtime`],
//! [`ExtensionPackage`], [`CompiledExtension`], [`ExtensionInstance`], [`Budgets`],
//! [`GrantAuthority`]/[`Grant`], [`Declaration`], [`InvocationScope`],
//! [`InvocationInput`] and [`ipc`].
//! [`HostGateway`] is the existing effect-runner/custodian assembly boundary.
//! The crate README specifies the guest ABI and supervisor obligations.
//!
//! Modules are signed and pinned, capabilities are separately granted, and every
//! invocation is metered and isolated from failed state updates. No WASI or ambient
//! filesystem, credential, socket or process access is linked into a guest.
#![forbid(unsafe_code)]
mod broker;
mod checkpoint;
mod error;
mod handles;
mod manifest;
mod meter;
pub use broker::{
    BROKER_BUDGET_WINDOW, BrokerDecision, BrokerMetadataHost, BrokerOptions, BrokerPolicy,
};
pub use checkpoint::InstanceCheckpoint;
pub use error::{Error, Invalid, Result};
use handles::{Handle, HandleTable, Resource};
pub use manifest::*;
pub use meter::{Budget, Budgets, Usage};

mod host;
mod instance;
mod runtime;
mod services;
mod wasmi_runtime;
#[cfg(feature = "wasmtime")]
mod wasmtime_runtime;
pub use instance::*;
pub use rtk_types::MeterAxis;
#[cfg(feature = "wasmtime")]
pub use runtime::WasmtimeHost;
pub use runtime::{CompiledExtension, ExtensionHost, Runtime, WasmiHost, select_runtime};
pub use services::*;

pub mod ipc;
