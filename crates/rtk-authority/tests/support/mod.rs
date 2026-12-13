//! §4.2. Authority integration fixtures.
#![allow(dead_code)]
mod fixture;
#[cfg(feature = "openpgp")]
pub mod openpgp;
pub mod pg_tls;
pub use fixture::*;
