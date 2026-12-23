//! Directory listings (PRD §13.1, §13.9): nothing is listed until its controller lists it.
use super::Rce;
use crate::schema::Via;
use rtk_types::{CapabilityId, Discoverability, PrincipalId, Timestamp, WakeTier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The card fields a controller edits. An absent field keeps what the card says; an empty
/// string removes the gateway or hides the handle.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CardEdit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Vec<Via<CapabilityId>>>")]
    pub capabilities: Option<Vec<CapabilityId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_operations: Option<Vec<String>>,
    /// Declared policy, never a live state; availability changes at most once an hour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepts_introductions: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<WakeTier>>")]
    pub wake_tier: Option<WakeTier>,
    /// The HTTPS origin of the gateway this principal operates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// The principal's own handle, shown only when given here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

/// Whose listing: the caller's principal, or an agent of the daemon the caller owns.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ListingRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
}

/// List or edit a card.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ListingEditRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    pub card: CardEdit,
}

/// Who could find it: listed means the card is in the directory exactly as shown here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ListingView {
    #[schemars(with = "Via<Discoverability>")]
    pub visibility: Discoverability,
    #[schemars(
        description = "Canonical RCE artifact: Card. The public card while listed; otherwise the last one published."
    )]
    pub card: Option<Rce<rtk_proto::Card>>,
    /// When the declared availability may next change.
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub availability_editable_at: Option<Timestamp>,
}
