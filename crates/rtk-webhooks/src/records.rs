//! Sealed, RCE-encoded webhook control bodies owned by §17.3.
use crate::{Error, Result, event::EventId, registration::Config};
use rtk_proto::ControlPayload;
use rtk_types::{MessageRef, Outcome, RegistrationId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct Declared {
    pub registration: Config,
    pub approval_text: String,
    pub internal_exception: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLettered {
    pub registration: RegistrationId,
    pub event: EventId,
    pub at: Timestamp,
    pub possible_duplicates: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub event: EventId,
    pub message: Option<MessageRef>,
    pub reason: Outcome,
}
pub(crate) fn control(name: &str, value: &impl Serialize) -> Result<ControlPayload> {
    Ok(ControlPayload::Domain {
        name: name.into(),
        body: rtk_codec::to_vec(value).map_err(|_| Error::malformed("webhook control body"))?,
    })
}
impl Skipped {
    pub fn control(&self) -> Result<ControlPayload> {
        control("webhook-skipped", self)
    }
}
