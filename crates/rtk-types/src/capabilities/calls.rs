//! Calls (§6.14, §25 B4).

use super::CapabilityDef;
use super::CapabilityKind::SpaceRequired;

pub(super) const ENTRIES: &[CapabilityDef] = &[CapabilityDef {
    id: "call.sframe",
    kind: SpaceRequired,
    semantics: "Calls whose media is SFrame-encrypted under keys from the space's MLS exporter, always through a forwarder that never holds media keys (§6.14, §25 B4).",
    bounds: &[],
    withdrawn: false,
}];
