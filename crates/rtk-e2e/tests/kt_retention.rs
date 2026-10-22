//! Real daemon, custodian and TLS witness processes (PRD §7.6, §8.2–§8.6, §19).
#![cfg(unix)]
#[path = "../../rtkd-core/tests/ops_retention.rs"]
mod retention;
#[path = "../../rtkd/tests/witness.rs"]
mod witness;
