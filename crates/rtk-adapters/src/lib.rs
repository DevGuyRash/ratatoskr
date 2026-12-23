//! Services: member adapter tiers B-F.
//!
//! PRD: §11.6, §11.7, §17.1, §17.2 and decision E2.
//!
//! File drop and activation consume the endpoint's dispatch typestate. Tier B installs context
//! hooks; Tier C verifies release-log qualification through `rtk-kt`. Tier E
//! installs a polling skill without wake claims. See the crate README for owned-row status.
#![forbid(unsafe_code)]

pub mod activation;
pub mod briefing;
mod error;
pub mod file_drop;
pub mod hooks;
pub mod profile;
pub mod pty;
pub mod skills;

pub use error::AdapterError;
pub use profile::AdapterProfile;

/// Shared handle-only presentation for model-facing adapter outputs.
fn render_payload(message: &rtk_proto::DispatchableMessage) -> Result<String, AdapterError> {
    match message.payload() {
        rtk_proto::DispatchPayload::Secret(handle) => Ok(format!("secret handle: {}", handle.id())),
        rtk_proto::DispatchPayload::Content(rtk_proto::Payload::Text(text)) => {
            Ok(text.text.clone())
        }
        rtk_proto::DispatchPayload::Content(
            payload @ (rtk_proto::Payload::Progress(_)
            | rtk_proto::Payload::Notice(_)
            | rtk_proto::Payload::DefectReport(_)),
        ) => serde_json::to_string(payload)
            .map_err(|_| AdapterError::InvalidInput("dispatch payload")),
        // Control and opaque domain records belong to their endpoint state machines. A domain
        // renderer must interpret RCE payloads before they can become model-facing content.
        rtk_proto::DispatchPayload::Content(_) => Err(AdapterError::CapabilityAbsent(
            "model-facing renderer for this message kind",
        )),
    }
}
