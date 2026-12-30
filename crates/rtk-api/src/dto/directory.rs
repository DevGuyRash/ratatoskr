//! Directory listings (PRD §13.1, §13.9): nothing is listed until its controller lists it.
use super::Rce;
use crate::schema::Via;
use rtk_types::{CapabilityId, Discoverability, PrincipalId, SpaceId, Timestamp, WakeTier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Self-declared confidentiality and outbound paths. No private space inventory is published.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CardDisclosure {
    #[schemars(with = "Via<rtk_types::ConfidentialityLabel>")]
    pub label: rtk_types::ConfidentialityLabel,
    pub history: String,
    pub bridges: Vec<DeclaredBridge>,
    pub webhooks: u32,
    pub notify_registrations: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclaredBridge {
    pub platform: String,
    #[schemars(with = "Via<rtk_proto::BridgeMode>")]
    pub mode: rtk_proto::BridgeMode,
}

// Serde calls this only for a supplied key. Keep explicit null through typed
// clients and forwarding so the SDK can distinguish withdrawal from omission.
fn declaration<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(input).map(Some)
}

/// Set wake_tier, declared_enforcement, declared_reach or declared_disclosure to null to withdraw it.
/// The card fields that are edited. An absent field keeps what the card says; an empty string
/// removes the gateway or hides the handle. A space's name, join mode, admission key, label and
/// egress summary follow from the space, and it declares no availability or handle.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CardEdit {
    #[serde(
        default,
        deserialize_with = "declaration",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<CardDisclosure>")]
    pub declared_disclosure: Option<Option<CardDisclosure>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Vec<Via<CapabilityId>>>")]
    pub capabilities: Option<Vec<CapabilityId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_operations: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "declaration",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<Via<WakeTier>>")]
    pub wake_tier: Option<Option<WakeTier>>,
    /// Controller claim only. Does not grant authority or prove confinement.
    #[serde(
        default,
        deserialize_with = "declaration",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<Via<rtk_types::EnforcementClass>>")]
    pub declared_enforcement: Option<Option<rtk_types::EnforcementClass>>,
    /// Controller claim about where the endpoint lives.
    #[serde(
        default,
        deserialize_with = "declaration",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<Via<rtk_types::ReachClass>>")]
    pub declared_reach: Option<Option<rtk_types::ReachClass>>,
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

/// Listing policy and card. The operator can suppress a listed card.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ListingView {
    #[schemars(with = "Via<Discoverability>")]
    pub visibility: Discoverability,
    #[schemars(
        description = "Canonical RCE artifact: Card. The most recent card, including while suppressed or unlisted. A space just listed has none until its members share an admission key."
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
    /// Omit to withhold the introduction preference from members too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepts_introductions: Option<bool>,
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
    /// Omit to withhold the introduction preference from members too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepts_introductions: Option<bool>,
    /// Left out unless the member chose to show them.
    pub quiet_hours: Option<DeclaredQuietHours>,
    #[schemars(with = "Via<Timestamp>")]
    pub declared_at: Timestamp,
}
