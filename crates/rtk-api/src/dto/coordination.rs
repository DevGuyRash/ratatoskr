//! Local API coordination operations (PRD §6.5–6.6, §6.13, §10.1 and §14).
use super::*;
use crate::schema::Via;
use rtk_types::{Generation, MessageRef, Outcome, RequestId, Seq, SpaceId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A send that did not leave, for its author to send again or to drop (§10.1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutboxRedriveRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// The key the caller sent it with, or the one `daemon.status` lists it under.
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CoordinationRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub command: Rce<rtk_delivery::CoordinationCommand>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CoordinationGetRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub id: RequestId,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaitForRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub dependencies: Vec<MessageRef>,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandlingReportRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub failure: Option<Outcome>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FloorRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub action: Rce<rtk_delivery::FloorAction>,
}

/// Summarize selected source messages at a declared member endpoint (§6.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SummaryRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_types::ThreadId>")]
    pub thread: rtk_types::ThreadId,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub sources: Vec<MessageRef>,
    pub text: String,
}

/// Publish the caller's current in-group derivative-consent projection (§12.9).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DerivativeConsentRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_proto::DerivativeValue>")]
    pub value: rtk_proto::DerivativeValue,
}

/// The published decision, and what it means for what its author writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DerivativeConsentView {
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    #[serde(default)]
    pub explanation: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SafetyRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub command: Rce<rtk_delivery::SafetyCommand>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SafetyGetRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Option<Via<RequestId>>")]
    pub request: Option<RequestId>,
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub interrupt: Option<MessageRef>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConstraintAddRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub additional: Rce<rtk_policy::InheritedConstraints>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DerivedTextRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_types::ThreadId>")]
    pub thread: rtk_types::ThreadId,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub sources: Vec<MessageRef>,
    pub text: String,
}

/// Administrative local monetary-ledger decision (PRD §14.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BudgetRequest {
    pub command: Rce<rtk_delivery::BudgetCommand>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BudgetGetRequest {
    pub ledger: Rce<rtk_delivery::BudgetId>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BudgetBindingRequest {
    pub ledger: Rce<rtk_delivery::BudgetId>,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
}
