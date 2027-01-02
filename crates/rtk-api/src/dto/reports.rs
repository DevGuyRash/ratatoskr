//! Who receives a space's reports, and what a moderator reads of one (PRD §9.4).
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Offer this device to a space's members as the recipient of their reports (§9.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportOfferRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// How long this device keeps a report readable.
    #[schemars(with = "Via<DurationMs>")]
    pub retention: DurationMs,
    /// When the offer ends.
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
    /// Whether the communication host operates this moderator or the machine it runs on: each
    /// report is then a disclosure the host can read, and marks the space for good.
    #[serde(default)]
    pub host_operated: bool,
    /// Who may receive reports onward from this moderator, if anyone.
    pub onward_policy: String,
}

/// Declare who receives a space's reports, or turn reporting off.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportDeclareRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// A member who offered to receive reports; `null` turns reporting off.
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub moderator: Option<PrincipalId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ReportingState {
    Off,
    /// The space's policy wants reports, and nobody is declared to receive them.
    NoModerator,
    On,
}

/// Where reporting stands in a space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportingView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub state: ReportingState,
    pub moderator: Option<ReportRecipientView>,
    /// Who offered to receive reports.
    pub offers: Vec<ReportRecipientView>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportRecipientView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    pub host_operated: bool,
    /// Who may receive reports onward from this moderator, if anyone.
    pub onward_policy: String,
    #[schemars(with = "Via<DurationMs>")]
    pub retention: DurationMs,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
}

/// A sealed copy this device keeps of a message, for its moderator alone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportPreserved {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    /// Until when it can be reported.
    #[schemars(with = "Via<Timestamp>")]
    pub until: Timestamp,
}

/// A report this device received as the moderator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportSummary {
    #[schemars(with = "Via<MessageRef>")]
    pub report: MessageRef,
    #[schemars(with = "Via<PrincipalId>")]
    pub reporter: PrincipalId,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
}

/// A report, every message in it verified on its own.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportView {
    pub summary: ReportSummary,
    /// The reporter's own words: a claim, not evidence.
    pub reason: String,
    pub messages: Vec<ReportedMessageView>,
    /// What a report cannot do and does not show.
    pub limits: String,
}

/// How the moderator verified acceptance of this message (§9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ReportEvidence {
    TagChecked,
    FormerServerSignedDeliveryTagNotRechecked,
}

/// One message of a report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportedMessageView {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    /// It was given to show what surrounded the reported messages, not reported itself.
    pub context: bool,
    /// Whether its sender's signature, the broker's acceptance and its content were proved.
    pub verified: bool,
    pub evidence: Option<ReportEvidence>,
    /// The device that sent it, once verified.
    #[schemars(with = "Option<Via<DeviceId>>")]
    pub sender_device: Option<DeviceId>,
    /// What it says, once verified; absent when what was sent is not a readable message.
    pub content: Option<MessageView>,
    /// The use policy as reported, without the capability token or envelopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_policy: Option<serde_json::Value>,
    /// Why it was not verified. Nothing in it can be held against anybody.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub refused: Option<Outcome>,
}
