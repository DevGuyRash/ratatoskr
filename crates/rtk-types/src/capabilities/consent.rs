//! Per-principal consent (§12.9).

use super::CapabilityDef;
use super::CapabilityKind::Optional;
use crate::defaults::Param;

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "consent.manifest",
        kind: Optional,
        semantics: "Signed consent manifests applied at the delivery boundary and, where held fresh, at other endpoints' export boundaries (§12.9).",
        bounds: &[Param::ConsentFreshness],
        withdrawn: false,
    },
    CapabilityDef {
        id: "consent.bridge-opt-in",
        kind: Optional,
        semantics: "An author's platform-specific opt-in that bridge mirroring and relay-sealing require, evaluated against a fresh consent projection (§12.9, §17.6).",
        bounds: &[Param::ConsentFreshness],
        withdrawn: false,
    },
    CapabilityDef {
        id: "reporting.franking",
        kind: Optional,
        semantics: "Authenticated reporting by message franking when reporting is enabled (§9.4).",
        bounds: &[],
        withdrawn: false,
    },
];
