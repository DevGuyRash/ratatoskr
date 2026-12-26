//! Space features a space's policy can require (§6.11–§6.15).

use super::CapabilityDef;
use super::CapabilityKind::{Optional, SpaceRequired};

/// The requirement that makes a space transparent. Its MLS group requires it from its creation
/// or never does.
pub const SPACE_TRANSPARENT: &str = "space.transparent";

/// Negotiated delivery of a recipient's signed wake coalescing decision (§11.5).
pub const WAKE_JOIN: &str = "wake.join";

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: WAKE_JOIN,
        kind: Optional,
        semantics: "A joined delivery carries the broker's signed wake decision for this message and recipient (§11.5).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "space.direct",
        kind: SpaceRequired,
        semantics: "A direct space whose membership is locked to exactly two principals, each device with key custody principal-held (§6.11).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "space.bridged-pair",
        kind: SpaceRequired,
        semantics: "A bridged pair space locked to a bridge, the platform user it represents, and one counterpart; never called direct (§6.11).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: SPACE_TRANSPARENT,
        kind: SpaceRequired,
        semantics: "A transparent space: every message but control, checkpoint and secret travels in the clear, signed by its device over its space, MLS epoch and header; fixed when the group is created and never added or removed (§6.2).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "locator",
        kind: SpaceRequired,
        semantics: "Sealed locators that resolve only for those who can already see the target and give everyone else the uniform not-visible (§6.12).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "register",
        kind: SpaceRequired,
        semantics: "Registers: named sealed values whose latest valid sequenced write is current, with conditional writes reporting cas-conflict (§6.13).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "template.team",
        kind: Optional,
        semantics: "The built-in team space template (§6.15).",
        bounds: &[],
        withdrawn: false,
    },
];
