//! Directory listings (PRD §13.1, §13.9): nothing is listed until its controller lists it.
use super::Rce;
use crate::schema::Via;
use rtk_types::{CapabilityId, Discoverability, PrincipalId, SpaceId, Timestamp, WakeTier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The card fields that are edited. An absent field keeps what the card says; an empty string
/// removes the gateway or hides the handle. A space's name, join mode, admission key, label and
/// egress summary follow from the space, and it declares no availability or handle.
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

/// Whose listing: a space of the caller's, the caller's own principal, or an agent of the daemon
/// the caller owns.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ListingRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
}

/// List or edit a card.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ListingEditRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    pub card: CardEdit,
    /// For a transparent space that is not listed yet: the caller was told that what is said in it
    /// from then on is public. Without it the listing is refused and says so.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub goes_public: bool,
}

/// Who could find it: listed means the card is in the directory exactly as shown here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ListingView {
    #[schemars(with = "Via<Discoverability>")]
    pub visibility: Discoverability,
    #[schemars(
        description = "Canonical RCE artifact: Card. The public card while listed; otherwise the last one published. A space just listed has none until its members share an admission key."
    )]
    pub card: Option<Rce<rtk_proto::Card>>,
    /// When the declared availability may next change.
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub availability_editable_at: Option<Timestamp>,
}

/// Quiet hours as members see them: whole hours of the day in UTC that cover them, from the first
/// up to but not including the second. Two equal hours are the whole day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclaredQuietHours {
    #[schemars(range(max = 23))]
    pub from: u8,
    #[schemars(range(max = 23))]
    pub until: u8,
}

/// Declare what only members of shared spaces see. The whole declaration is replaced.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AvailabilityRequest {
    /// An agent of the daemon the caller owns; left out, the caller's own principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    /// The principal can be started for a wake: a static capability, never a live state.
    pub dormant_capable: bool,
    /// Show members the quiet hours set with `wake.set-quiet-hours`, and keep them current.
    #[serde(default)]
    pub show_quiet_hours: bool,
}

/// What a member declares to those it shares a space with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AvailabilityView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub dormant_capable: bool,
    /// Left out unless the member chose to show them.
    pub quiet_hours: Option<DeclaredQuietHours>,
    #[schemars(with = "Via<Timestamp>")]
    pub declared_at: Timestamp,
}
