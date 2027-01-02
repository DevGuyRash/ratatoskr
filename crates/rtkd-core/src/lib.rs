//! Daemon processes and truthful platform reports (PRD §5.1, §7.11, §12.5–12.9, §17.5, §20.1).
//!
//! Call [`sandbox::reexec_entry`] first in a synchronous binary `main`, before creating Tokio.
//! [`api::LocalApi`] owns HTTP transport; its executor supplies domain operations.
//! [`supervisor::run_child`] owns role bodies; [`custody::run`] opens custodian state only in
//! that child. Endpoint enrollment and broker-control assembly remain separate integration seams.
#![forbid(unsafe_code)]
// The types of the API's event streams are nested too deeply for the default of 128.
#![recursion_limit = "256"]

#[cfg(any(unix, windows))]
pub mod agent;
#[cfg(all(any(unix, windows), feature = "notify"))]
pub mod agent_services;
#[cfg(any(unix, windows))]
pub mod api;
#[cfg(any(unix, windows))]
pub mod appeal;
#[cfg(any(unix, windows))]
mod authority_backup;
#[cfg(any(unix, windows))]
pub(crate) mod bound_use;
#[cfg(all(any(unix, windows), feature = "notify"))]
mod bridge_callback;
#[cfg(all(any(unix, windows), feature = "notify"))]
pub mod bridge_role;
#[cfg(all(any(unix, windows), feature = "notify"))]
pub mod bridge_worker;
pub mod ceremony;
pub mod config;
#[cfg(any(unix, windows))]
pub mod connection;
#[cfg(any(unix, windows))]
pub mod consent;
mod contradictions;
#[cfg(any(unix, windows))]
pub mod custody;
#[cfg(any(unix, windows))]
pub mod delegates;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) mod descriptor;
#[cfg(any(unix, windows))]
mod device_handover;
#[cfg(any(unix, windows))]
pub mod endpoint;
mod error;
#[cfg(any(unix, windows))]
pub mod extension;
#[cfg(any(unix, windows))]
mod external_signing;
#[cfg(any(unix, windows))]
pub mod first_device;
pub mod forms;
#[cfg(any(unix, windows))]
pub mod founded_root;
pub mod frontend;
#[cfg(any(unix, windows))]
pub mod identity;
#[cfg(any(unix, windows))]
mod identity_authority;
#[cfg(any(unix, windows))]
pub mod inbound_https;
pub mod kept_small;
pub mod lan;
#[cfg(any(unix, windows))]
pub mod link_duties;
#[cfg(any(unix, windows))]
pub mod monitoring;
#[cfg(all(any(unix, windows), feature = "notify"))]
pub mod notify_worker;
#[cfg(any(unix, windows))]
mod oidc;
#[cfg(any(unix, windows))]
pub mod operator_files;
#[cfg(any(unix, windows))]
pub mod ops;
#[cfg(any(unix, windows))]
pub mod org_operator;
pub mod org_root;
/// Only FreeBSD's custodian uses it. It is built and tested on Linux too.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub mod outside;
mod parent_ticket;
#[cfg(any(unix, windows))]
pub mod partners;
#[cfg(all(unix, feature = "voice"))]
mod phone;
pub mod platform;
pub mod process;
#[cfg(any(unix, windows))]
mod provider;
#[cfg(any(
    all(any(unix, windows), feature = "notify"),
    all(any(unix, windows), feature = "egress-proxy")
))]
pub(crate) mod provider_budget;
#[cfg(any(unix, windows))]
pub(crate) mod reconciler;
#[cfg(any(unix, windows))]
pub mod recovery;
#[cfg(any(unix, windows))]
pub mod recovery_key;
#[cfg(any(unix, windows))]
pub mod release;
pub mod release_desk;
#[cfg(any(unix, windows))]
pub mod renewal;
#[cfg(any(unix, windows))]
pub mod roles;
pub mod sandbox;
#[cfg(any(unix, windows))]
pub mod second_device;
#[cfg(any(unix, windows))]
pub mod secret_confirmation;
#[cfg(any(unix, windows))]
pub(crate) mod secret_ends;
#[cfg(all(any(unix, windows), feature = "egress-proxy"))]
pub(crate) mod secret_proxy;
#[cfg(any(unix, windows))]
pub(crate) mod secret_reception;
#[cfg(any(unix, windows))]
pub(crate) mod secret_register;
#[cfg(any(unix, windows))]
pub(crate) mod secret_run;
#[cfg(any(unix, windows))]
pub(crate) mod secret_state;
#[cfg(all(any(unix, windows), feature = "notify"))]
pub(crate) mod secret_use;
#[cfg(any(unix, windows))]
pub mod security_key;
#[cfg(any(unix, windows))]
pub mod server;
pub mod service;
pub mod succession;
pub mod supervisor;
#[cfg(any(unix, windows))]
mod templates;
#[cfg(any(unix, windows))]
pub mod user_service;
#[cfg(all(any(unix, windows), feature = "notify"))]
pub mod webhooks;
pub use error::{Error, Result};
pub use rtk_sdk::provision::Connection;

#[cfg(any(unix, windows))]
pub mod ingest_http;

#[cfg(any(unix, windows))]
mod label_runtime;
#[cfg(any(unix, windows))]
pub use label_runtime::wait_for_label_maintenance_tick;

#[cfg(all(any(unix, windows), feature = "calls"))]
pub mod calls;
/// Read and validate independently installed KT pins (§7.6) for native clients and daemons.
pub fn read_trust_bundle(
    path: &std::path::Path,
) -> std::result::Result<rtk_sdk::KtTrust, rtk_types::Outcome> {
    use rtk_types::Outcome;
    use std::io::Read;
    let mut bytes = Vec::new();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| Outcome::PolicyInputStale)?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(Outcome::Malformed);
    }
    file.take(rtk_codec::Limits::DEFAULT.max_size as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Outcome::PolicyInputStale)?;
    decode_trust_bundle(&bytes)
}

/// [`read_trust_bundle`] for a caller that already read the bytes.
fn decode_trust_bundle(bytes: &[u8]) -> std::result::Result<rtk_sdk::KtTrust, rtk_types::Outcome> {
    use rtk_types::Outcome;
    let trust: rtk_sdk::KtTrust = rtk_codec::from_slice(bytes).map_err(|_| Outcome::Malformed)?;
    rtk_kt::LogHead::empty(trust.origin.clone()).map_err(|_| Outcome::Malformed)?;
    rtk_kt::VrfPublicKey::from_bytes(trust.vrf.to_bytes()).map_err(|_| Outcome::Malformed)?;
    // An operator's log that nobody else watches is pinned on purpose: the person who connected
    // was told that it has no independent witness (`rtk connect`, §7.6).
    if trust.witnesses.is_member_operated() {
        trust.witnesses.validate_log()
    } else {
        trust.witnesses.validate_pins()
    }
    .map_err(|_| Outcome::PolicyDenied)?;
    if trust
        .witnesses
        .witnesses
        .iter()
        .any(|w| w.public_key.to_bytes() == trust.log_key.to_bytes())
    {
        return Err(Outcome::PolicyDenied);
    }
    Ok(trust)
}
