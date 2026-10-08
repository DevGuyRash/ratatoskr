//! Services: member adapter tiers B-F.
//!
//! PRD: §11.6, §11.7, §17.1, §17.2, and decision A1/E2.
//!
//! The crate owns the adapter edges around an already validated Ratatoskr endpoint. Tier B
//! writes only the documented local hook/notify configuration, Tier C is available only from a
//! signed digest-and-envelope listing, Tier D launches validated dormant runs through a daemon
//! seam, Tier E publishes polling tool data, and Tier F writes verified messages to a sidecar
//! owned drop. The core wake and classification decisions remain in `rtk-wake` and `rtk-types`.
#![forbid(unsafe_code)]

pub mod activation;
mod error;
pub mod file_drop;
pub mod hooks;
pub mod profile;
pub mod pty;
pub mod skills;

pub use error::{AdapterError, TierCFallbackReason};
pub use profile::AdapterProfile;

/// Shared handle-only presentation for model-facing adapter outputs.
fn render_payload(message: &rtk_proto::DispatchableMessage) -> Result<String, AdapterError> {
    match message.payload() {
        rtk_proto::DispatchPayload::Secret(handle) => Ok(format!("secret handle: {}", handle.id())),
        rtk_proto::DispatchPayload::Content(rtk_proto::Payload::Text(text)) => {
            Ok(text.text.clone())
        }
        rtk_proto::DispatchPayload::Content(payload) => serde_json::to_string(payload)
            .map_err(|_| AdapterError::InvalidInput("dispatch payload")),
    }
}
