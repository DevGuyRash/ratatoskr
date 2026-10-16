//! Privilege-separated witness service (PRD §7.6, §17.5; spec 05 §7.6).
#![cfg(unix)]

mod witness;
pub use witness::{WitnessConfiguration, WitnessLogRegistration, witness, witness_public_key};
