use crate::Error;
use rtk_proto::PublicHeader;
use rtk_types::{DurationMs, Kind, Outcome, PrincipalId};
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
    pub fn weaker_forward_secrecy(&self) -> bool {
        matches!(self, Self::Archive { .. })
    }
    /// Archive eligibility at send time. Actual per-message wrapping, deletion, and rotation
    /// are endpoint/archive operations; a later burn or shorter ceiling requires deletion.
    pub fn archive_allowed(&self, header: &PublicHeader) -> bool {
        matches!(self, Self::Archive {retention,..}
            if header.kind != Kind::Secret && header.burn_class.triggers.is_none()
            && header.retention_class.ceiling().is_none_or(|ceiling| ceiling >= *retention))
    }
    /// MLS history eligibility only. The SDK must enforce the author's fresh signed consent,
    /// source visibility, burn and retention before reading or re-encrypting source history.
    pub fn check_reshare(&self, header: &PublicHeader) -> Result<(), Error> {
        if *self != Self::ReShare || header.kind == Kind::Secret {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
}
