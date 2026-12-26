//! Directory cards (§13.1): the signed entry a Listed space or principal publishes. Nothing is
//! listed by default; search covers card fields only. The plaintext entry carries only the wake
//! tier class of the declared availability; quiet hours and the dormant-capable declaration stay
//! in the sealed in-space projection.

use rtk_crypto::{StatementClass, X25519Public};
use rtk_types::{CapabilityId, ConfidentialityLabel, PrincipalId, SpaceId, Timestamp, WakeTier};
use serde::{Deserialize, Serialize};

use crate::sign::{Statement, classes};

// Keep the original bytes (and signatures) for fields formerly always supplied.
// An absent declaration omits the key. A present one has no Option tag.
mod present {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::Error as _};

    pub fn serialize<T: Serialize, S: Serializer>(
        value: &Option<T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .as_ref()
            .ok_or_else(|| S::Error::custom("missing card field"))?
            .serialize(serializer)
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<T>, D::Error> {
        T::deserialize(deserializer).map(Some)
    }
}

/// What the card describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CardSubject {
    /// A Listed space.
    Space(SpaceId),
    /// A Listed principal.
    Principal(PrincipalId),
}

/// How a Listed sealed space admits (§13.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JoinMode {
    /// A holder of `admit` or `invite` approves each join request; the default for Listed.
    RequestToJoin,
    /// Joining needs an invite; join requests are not accepted.
    InviteOnly,
    /// An admission agent (itself a member) admits; never a default.
    AutoAdmit,
}

/// A bridge's mode (§17.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BridgeMode {
    /// Notify: fixed-schema notices, no keys.
    Notify,
    /// Mirror.
    Mirror,
    /// Relay-sealed.
    RelaySealed,
}

/// A bridge in the egress summary, by mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardBridge {
    /// The platform.
    pub platform: String,
    /// The mode.
    pub mode: BridgeMode,
}

/// The card's egress summary: where content leaves, bridges by mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressSummary {
    /// Bridges, by platform and mode.
    pub bridges: Vec<CardBridge>,
    /// Egress webhook registrations.
    pub webhooks: u32,
    /// Notify registrations.
    pub notify_registrations: u32,
}

/// The availability the directory entry shows: declared policy, never measured state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardAvailability {
    /// Whether introductions are accepted.
    pub accepts_introductions: bool,
    /// No claim when the controller has not selected a tier.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "present")]
    pub wake_tier: Option<WakeTier>,
    /// Controller declarations (§17), never evidence of confinement or key custody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_enforcement: Option<rtk_types::EnforcementClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_reach: Option<rtk_types::ReachClass>,
}

/// A directory card, signed by a device of the space's owner or of the principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    /// What it describes.
    pub subject: CardSubject,
    /// The card's version; availability changes at most once an hour.
    pub version: u64,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Capabilities.
    pub capabilities: Vec<CapabilityId>,
    /// Accepted operations.
    pub accepted_operations: Vec<String>,
    /// How admission is decided.
    pub join_mode: Option<JoinMode>,
    /// The HPKE key join requests are sealed to.
    pub admission_key: Option<X25519Public>,
    /// The confidentiality label.
    /// Required for spaces. A principal may have no declaration.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "present")]
    pub label: Option<ConfidentialityLabel>,
    /// The label history line.
    pub label_history: String,
    /// The owner.
    pub owner: PrincipalId,
    /// The egress summary.
    /// Required for spaces. A principal may have no declaration.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "present")]
    pub egress: Option<EgressSummary>,
    /// The declared availability.
    pub availability: Option<CardAvailability>,
    /// The gateway it operates, if any.
    pub gateway: Option<String>,
    /// Its handle, only when it has one and chose to show it.
    pub handle: Option<String>,
    /// When it was signed.
    pub issued_at: Timestamp,
}

impl Statement for Card {
    fn statement_class(&self) -> StatementClass {
        classes::CARD
    }
}
