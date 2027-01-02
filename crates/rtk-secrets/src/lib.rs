//! Deterministic sealed-secret decisions (PRD §7.11, §3.9, A3, C2, D3, D4, F2,
//! and Appendices G/H). No secret value type, I/O, clock, or ambient randomness.
//!
//! Mutations describe sequenced state transitions. The custodian must persist the entire
//! successful transition in its anchored transaction **before** performing the returned
//! action. A failed persistence attempt must not publish the mutated state or its effects.
//! State snapshots are for the custodian's sealed, rollback-protected store, never endpoint
//! backups. All input evidence is supplied by the corresponding trusted adapter/driver.
//!
//! Start with [`policy::PolicyCredential`], [`passport::PassportBook`] and
//! [`machine::UseState`]. [`ledger`], [`release`] and [`twin`] account observations;
//! [`registry`] and [`issuance`] preserve lineage and authority history; [`epoch`] gates
//! commits; [`custody`] enforces capability floors; [`labels`] renders the shared handle.
//! The crate README specifies atomic persistence, replay, adapter and driver obligations.
#![forbid(unsafe_code)]

pub mod budget;
pub mod custody;
pub mod epoch;
mod error;
mod ids;
pub mod ledger;
pub mod machine;
pub mod passport;
pub mod policy;

pub use error::{Error, Result};
pub use ids::*;

pub mod release;
pub mod sealed_register;
pub mod trace;
pub mod twin;

pub mod issuance;
pub mod labels;
pub mod registry;
