//! PRD §15.4, §17.4–17.6, §19 and §21.3–21.4 through actual executable boundaries.
#![cfg(unix)]
// Reuse the service owners' PKI and wire-client fixtures, never their scenario assertions.
#[path = "support/churn.rs"]
mod churn;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/gateway.rs"]
mod gateway;
#[path = "support/journals.rs"]
mod journals;
#[path = "support/release.rs"]
mod release;
#[path = "support/scale.rs"]
mod scale;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
mod support;
#[path = "support/workloads.rs"]
mod workloads;

#[path = "support/broker_pki.rs"]
mod pki;
use pki::broker_pki;
