//! Shareable link levels (§13.5).

use super::CapabilityDef;
use super::CapabilityKind::Optional;
use crate::defaults::Param;

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "link.l0",
        kind: Optional,
        semantics: "L0 handle links: a non-secret identifier that returns instructions and metadata by GET and grants nothing (§13.5).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "link.l1",
        kind: Optional,
        semantics: "L1 sealed-box links: an age box on the broker whose key travels only in the URL fragment (§13.5).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "link.l2",
        kind: Optional,
        semantics: "L2 sealed-box links with an inner passphrase layer; the passphrase never leaves the client (§13.4, §13.5).",
        bounds: &[
            Param::PassphraseEntropy,
            Param::Argon2idMemory,
            Param::Argon2idPasses,
        ],
        withdrawn: false,
    },
    CapabilityDef {
        id: "link.l3",
        kind: Optional,
        semantics: "L3 gateway-served links: plaintext only through a gateway, to a caller presenting the generated 128-bit credential in the Authorization header (§13.5, §25 D2).",
        bounds: &[],
        withdrawn: false,
    },
];
