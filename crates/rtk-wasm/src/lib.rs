//! WASM extension contracts and runtimes (PRD §16, §6.1, §6.4; architecture tier 3).
//!
//! Modules are signed and pinned, capabilities are separately granted, and every
//! invocation is metered and isolated from failed state updates. No WASI or ambient
//! filesystem, credential, socket or process access is linked into a guest.
#![forbid(unsafe_code)]
mod error;
mod handles;
mod manifest;
mod meter;
pub use error::{Error, Invalid, Result};
pub use handles::{Handle, HandleTable, Resource};
pub use manifest::*;
pub use meter::{Budget, Budgets, Usage};

