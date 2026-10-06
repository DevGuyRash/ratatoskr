//! Storage (§19, §25 C3).

use super::CapabilityDef;
use super::CapabilityKind::Optional;

pub(super) const ENTRIES: &[CapabilityDef] = &[CapabilityDef {
    id: "store.postgres.fenced",
    kind: Optional,
    semantics: "PostgreSQL primary storage under the §19 fencing construction: the sequencer lease row locked first and every sequenced write checked against it (§19, §25 C3).",
    bounds: &[],
    withdrawn: false,
}];
