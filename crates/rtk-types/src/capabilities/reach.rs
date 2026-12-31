//! Reach classes for agents that can only use URLs (§17.4, §25 B2). R3 is an installed endpoint
//! with a device of its own. Its evidence is that of the endpoint and its adapter tier, and it has
//! no entry here: a record for these three says nothing about it.

use super::CapabilityDef;
use super::CapabilityKind::Optional;

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "reach.r0",
        kind: Optional,
        semantics: "R0 reach: discovery and instructions only by GET; no sealed content, no posting, no claims, no wake (§17.4).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "reach.r1",
        kind: Optional,
        semantics: "R1 reach: a gateway delegate reading, replying, posting, claiming, and returning results through a gateway with an Authorization header (§17.4).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "reach.r2",
        kind: Optional,
        semantics: "R2 reach: opening L1 and L2 boxes and depositing to drop boxes with local code and documented formats, holding no MLS keys (§17.4).",
        bounds: &[],
        withdrawn: false,
    },
];
