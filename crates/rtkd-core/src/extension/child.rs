//! The `rtkd ext-host` role: one sandboxed extension instance (PRD §16.6; spec 12 §16.6).
//!
//! The child holds no device key, custodian key, MLS state or database: its only link to the
//! endpoint is the authenticated supervisor stream, and it confines itself to that before it
//! says it is ready or receives any plaintext.
use super::catalog::{EndpointProvision, FILE};
use super::read_provision;
use crate::{Error, Result, supervisor::RoleContext};
use rtk_types::{HasOutcome, Outcome};
use rtk_wasm::{HostServices, IsolatedProcess};
use std::sync::Arc;

/// Run the extension protocol until the supervisor stops it. Where the key-access filter
/// cannot be built the role refuses `capability-absent` rather than run unconfined (§17.5).
pub async fn ext_host(mut context: RoleContext) -> Result<()> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(Error::absent("extension process isolation"));
    }
    let directory = context
        .state_directory
        .clone()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "extension state directory"))?;
    // Everything this process reads from disk is read now: the filter below forbids opening
    // files for the rest of its life.
    let provision = read_provision::<EndpointProvision>(&directory.join(FILE))?
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "extension provision"))?;
    let host: Arc<dyn rtk_wasm::ExtensionHost> = Arc::from(
        provision
            .runtime
            .host()
            .map_err(|error| Error::refused(error.outcome(), "extension runtime"))?,
    );
    let isolated = IsolatedProcess::from_authenticated_supervisor(&context.channel)
        .map_err(|error| Error::refused(error.outcome(), "extension process isolation"))?;
    context.ready()?;
    let services = HostServices {
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..Default::default()
    };
    tokio::select! {
        biased;
        result = rtk_wasm::ipc::run_host_loop(
            context.channel,
            context.tokens,
            host,
            provision.signer,
            services,
            isolated,
        ) => result.map_err(|error| Error::refused(error.outcome(), "extension host")),
        _ = context.cancellation.cancelled() => Ok(()),
    }
}
