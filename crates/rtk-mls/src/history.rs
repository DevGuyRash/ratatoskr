use crate::{Error, Profile};
use rtk_proto::PublicHeader;
use rtk_types::{DurationMs, Kind, MessageRef, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Endpoint retention hooks (§7.3, §7.9). None of these retain MLS epoch secrets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HistoryPolicy {
    #[default]
    None,
    Archive {
        custodians: BTreeSet<PrincipalId>,
        retention: DurationMs,
    },
    ReShare,
}
impl HistoryPolicy {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if let Self::Archive {
            custodians,
            retention,
        } = self
            && (custodians.is_empty() || custodians.len() > 256 || *retention == DurationMs::ZERO)
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
    /// Show at configuration and on every join, using the authenticated policy.
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "New members see no history from before they joined.",
            Self::Archive { .. } => {
                "Archive custodians retain content for new members. Forward secrecy is weaker."
            }
            Self::ReShare => {
                "A member may re-encrypt selected permitted messages with provenance. Secrets require relay under their own policy."
            }
        }
    }
    /// Archive eligibility at send time. Actual per-message wrapping, deletion, and rotation
    /// are endpoint/archive operations; a later burn or shorter ceiling requires deletion.
    pub fn archive_allowed(&self, header: &PublicHeader) -> bool {
        matches!(self, Self::Archive {retention,..}
            if header.kind != Kind::Secret && header.burn_class.triggers.is_none()
            && header.retention_class.ceiling().is_none_or(|ceiling| ceiling >= *retention))
    }
    /// No secret can take the re-share path. The caller supplies the author's fresh derivative
    /// consent decision and must also enforce burn and retention before reading the source.
    pub fn check_reshare(
        &self,
        header: &PublicHeader,
        derivative_allowed: bool,
    ) -> Result<(), Error> {
        if *self != Self::ReShare || header.kind == Kind::Secret || !derivative_allowed {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
    /// History backup is always opt-in; burn-class messages and secret envelopes are excluded.
    pub fn backup_allowed(header: &PublicHeader, opted_in: bool) -> bool {
        opted_in && header.kind != Kind::Secret && header.burn_class.triggers.is_none()
    }
}
/// Sealed provenance attached by the SDK when re-encrypting an eligible selection. No
/// derivation gives a newcomer keys to old epochs, even with Archive or ReShare enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReshareProvenance {
    pub source: MessageRef,
    pub source_profile: Profile,
    pub reshared_by: PrincipalId,
}
/// The history view preserves these ranges when a replacement group is linked. An upgrade
/// never changes an old range's profile or protects already-captured ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRange {
    pub space: SpaceId,
    pub first: Seq,
    pub last: Seq,
    pub profile: Profile,
}

pub const FORWARD_SECRECY_CONDITION: &str = "Forward secrecy requires every recipient device to delete the message keys and past epoch secrets.";
pub const PCS_CONDITION: &str = "Healing starts after the compromised device updates or is removed and the attacker loses access. Scheduled updates do not heal a device that stays compromised.";
pub const ENVELOPE_LIFETIME: &str = "Secret envelopes are not forward-secret by epoch; their custodian key can open them until it is destroyed or rotated.";
