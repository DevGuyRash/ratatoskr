//! Dev: standing rehearsal harness and trace checker.
//!
//! PRD: §15.4, §21.2, §21.3.
#![forbid(unsafe_code)]

mod error;
pub mod network;
pub mod store;
pub use error::{Error, TraceFailure};
