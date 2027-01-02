//! Bridges and recipient-owned notify senders (§6.11, §17.6, decisions E3/E4).
//!
//! The endpoint constructs notices and filters mirror payloads before handing anything to
//! a bridge process. Platform credentials are handles; the credential transport is supplied
//! by the custodian assembler. External effects use the SDK's journal-first EffectRunner,
//! with authorization from rtk-delivery and author consent from rtk-policy.
#![forbid(unsafe_code)]

pub mod attach;
pub mod bridge;
#[cfg(all(any(unix, windows), feature = "custodian-http"))]
pub mod callback;
pub mod dialogue;
pub mod digest;
#[cfg(feature = "email")]
pub mod email;
mod error;
pub mod identity;
pub mod inbound;
pub mod ingest;
pub mod media;
pub mod mirror;
pub use rtk_links::notify as notice;
pub mod outbound;
pub mod platform;
pub mod principal;
pub mod registration;
mod routing;
pub mod sender;
pub mod service;
pub mod start;
pub mod store;
mod threads;
pub mod trace;
#[cfg(all(any(unix, windows), feature = "custodian-http"))]
pub mod transport;
pub mod updates;
#[cfg(feature = "voice")]
pub mod voice;

pub use error::{Error, Result};
pub use platform::Platform;
