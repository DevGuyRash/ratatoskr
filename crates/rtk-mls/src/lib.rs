//! Ratatoskr's OpenMLS wrapper (§7.1–7.4, §7.9, §4.3, §6.11, §6.14, §23.4).
//!
//! Use [`Provider`] over an [`MlsKv`] implemented by an endpoint-store transaction. [`Group`]
//! is a space ID, not a cached secret-bearing MlsGroup: each call reloads from storage, so a
//! rollback or processing error cannot leave a mutated in-memory ratchet alive. Roll back
//! the entire caller transaction on any error; never publish outputs before it commits.
//!
//! [`Group::process`] returns plaintext with verified header AAD or an opaque [`StagedCommit`].
//! Merge verifies signed join consents, then runs the SDK's admission/policy callback before epoch advancement.
//! [`VerifiedJoinConsent`] gates the sole Welcome producer, [`Group::add_member`]. On the
//! receiving side [`Group::join`] rechecks consent before decrypting or consuming a KeyPackage.
//!
//! Crypto is adopted RustCrypto/OpenMLS. HPKE encapsulation and upstream lifetime validation
//! still use OS entropy/time; this tier-2 adapter is outside the deterministic harness domain.
//! Ratatoskr lifetimes are created and checked with injected [`rtk_types::Timestamp`] values.
//! This composition has evidence status `unreviewed`; passing tests are not independent review.
#![forbid(unsafe_code)]
mod error;
mod group;
mod history;
mod identity;
mod policy;
mod profile;
mod provider;
mod replacement;
mod storage;
pub use error::Error;
pub use group::*;
pub use history::*;
pub use identity::{
    DeviceSigner, KEY_PACKAGE_LIFETIME, KeyPackage, Validation, VerifiedJoinConsent,
};
pub use openmls_rust_crypto::RustCrypto;
pub use policy::{GroupPolicy, MembershipLock, REQUIREMENTS_EXTENSION};
pub use profile::{ApprovedProfiles, Profile, ProfileRegistry, SuiteApproval, suite_of};
pub use provider::{InjectedRand, Provider};
pub use replacement::{ReplacementLink, ReplacementMessage};
pub use storage::{KvError, KvStorage, MlsKv};
#[cfg(feature = "test-support")]
pub use storage::{MemoryKv, MemoryTransaction};
