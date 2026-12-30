//! Storage and operational recovery (§19, §21.4, §25 C3).

use super::CapabilityDef;
use super::CapabilityKind::Optional;

/// Live primary durability, distinct from the PostgreSQL fencing mechanism.
pub const STORE_E1: &str = "store.e1";

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "store.postgres.fenced",
        kind: Optional,
        semantics: "PostgreSQL primary storage under the §19 fencing construction: the sequencer lease row locked first and every sequenced write checked against it (§19, §25 C3).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: STORE_E1,
        kind: Optional,
        semantics: "The primary currently supports transactional internal effects with E1 durability. Each E1 operation rechecks availability at execution (§10.2, §19).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "store.restore",
        kind: Optional,
        semantics: "Restoration from backup including loss of the independent journal (§19).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "store.succession",
        kind: Optional,
        semantics: "Sequencer succession with minority fencing and majority takeover (§18.3).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "identity.recovery",
        kind: Optional,
        semantics: "Recovery after loss of every device (§4.6).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "tls.renewal",
        kind: Optional,
        semantics: "Certificate renewal failure, replacement and restart (§4.9).",
        bounds: &[],
        withdrawn: false,
    },
];
