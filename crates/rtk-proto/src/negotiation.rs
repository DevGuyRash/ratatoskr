//! Capability negotiation (§23.4): offers and selections by stable identifier, never by product
//! version.
//!
//! Both sides sign the offers and the selection as part of the session transcript (see
//! [`crate::session`]), bound to the session's proof of possession, so a broker that alters or
//! replays an offer breaks the session. Mandatory-security capabilities cannot be negotiated
//! away; withdrawn identifiers are refused wherever they appear; a missing requirement is
//! `unsupported-requirement:<id>`, a missing optional capability `capability-absent` at the point
//! of use. Nothing is ever substituted.

use std::collections::BTreeSet;

use rtk_types::capabilities::{self, CapabilityDef};
use rtk_types::{CapabilityId, CapabilityKind, Outcome};
use serde::{Deserialize, Serialize};

use crate::ProtoError;

/// The capability identifiers one side offers in a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityOffer {
    /// Executable digest for manifest lookup (§23.2), covered by both
    /// transcript signatures. Never proof of a capability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_build: Option<[u8; 32]>,
    /// The offered identifiers.
    pub ids: BTreeSet<CapabilityId>,
}

impl CapabilityOffer {
    /// This endpoint's own offer. Every identifier must be registered and active: a withdrawn
    /// one is refused (`capability-withdrawn:<id>`), and an unregistered one, which includes
    /// every gated capability, is never offered (`unsupported-requirement:<id>`).
    pub fn local(ids: impl IntoIterator<Item = CapabilityId>) -> Result<Self, ProtoError> {
        let ids: BTreeSet<CapabilityId> = ids.into_iter().collect();
        for id in &ids {
            capabilities::check_required(id).map_err(ProtoError::Refused)?;
        }
        Ok(CapabilityOffer {
            ids,
            evidence_build: None,
        })
    }
}

/// The identifiers a session selected: what both sides offered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySelection {
    /// The selected identifiers.
    pub ids: BTreeSet<CapabilityId>,
}

impl CapabilitySelection {
    /// Whether `id` was selected.
    pub fn contains(&self, id: &CapabilityId) -> bool {
        self.ids.contains(id)
    }

    /// Use an optional capability: `capability-withdrawn:<id>` when it is withdrawn, and
    /// `capability-absent` when the session did not select it or this build's registry does not
    /// know it (a selection never legitimately names an identifier outside the registry).
    pub fn require_optional(&self, id: &CapabilityId) -> Result<(), ProtoError> {
        match capabilities::lookup(id.as_str()) {
            Some(def) if def.is_withdrawn() => {
                Err(ProtoError::Refused(Outcome::CapabilityWithdrawn {
                    id: id.clone(),
                }))
            }
            Some(_) if self.ids.contains(id) => Ok(()),
            _ => Err(ProtoError::Refused(Outcome::CapabilityAbsent)),
        }
    }
}

/// The active mandatory-security capabilities every broker and endpoint must support.
pub fn mandatory() -> impl Iterator<Item = &'static CapabilityDef> {
    capabilities::all()
        .filter(|def| def.kind() == CapabilityKind::MandatorySecurity && !def.is_withdrawn())
}

/// Negotiate a session's selection from the local offer and the peer's.
///
/// Refused with `capability-withdrawn:<id>` when either side offers a withdrawn identifier, and
/// with `unsupported-requirement:<id>` when either side lacks a mandatory-security capability.
/// Otherwise the selection is every registered, active identifier both sides offered;
/// identifiers the local registry does not know are not selected.
pub fn negotiate(
    local: &CapabilityOffer,
    peer: &CapabilityOffer,
) -> Result<CapabilitySelection, ProtoError> {
    for id in local.ids.iter().chain(&peer.ids) {
        if let Some(def) = capabilities::lookup(id.as_str())
            && def.is_withdrawn()
        {
            return Err(ProtoError::Refused(Outcome::CapabilityWithdrawn {
                id: id.clone(),
            }));
        }
    }
    for def in mandatory() {
        let id = def.capability_id();
        if !local.ids.contains(&id) || !peer.ids.contains(&id) {
            return Err(ProtoError::Refused(Outcome::UnsupportedRequirement { id }));
        }
    }
    let ids = local
        .ids
        .intersection(&peer.ids)
        .filter(|id| capabilities::check_required(id).is_ok())
        .cloned()
        .collect();
    Ok(CapabilitySelection { ids })
}

/// §23.2: neither a signed support claim nor a release record supplied by the peer
/// identifies the running process. Without independent build and configuration
/// evidence, the proven set is empty. Preserve the registry's withdrawal refusal.
pub fn check_unattested<'a>(
    required_proven: impl IntoIterator<Item = &'a CapabilityId>,
) -> Result<(), ProtoError> {
    check_requirements(&BTreeSet::new(), required_proven)
}

/// Check a space's required capabilities (from its MLS GroupContext extension) against what an
/// endpoint supports: the first unmet one is `unsupported-requirement:<id>` (a withdrawn one
/// `capability-withdrawn:<id>`), and the endpoint cannot join.
pub fn check_requirements<'a>(
    supported: &BTreeSet<CapabilityId>,
    required: impl IntoIterator<Item = &'a CapabilityId>,
) -> Result<(), ProtoError> {
    for id in required {
        capabilities::check_required(id).map_err(ProtoError::Refused)?;
        if !supported.contains(id) {
            return Err(ProtoError::Refused(Outcome::UnsupportedRequirement {
                id: id.clone(),
            }));
        }
    }
    Ok(())
}
