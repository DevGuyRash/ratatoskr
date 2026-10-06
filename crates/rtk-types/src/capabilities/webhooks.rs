//! Webhooks (§17.3).

use super::CapabilityDef;
use super::CapabilityKind::Optional;
use crate::defaults::Param;

pub(super) const ENTRIES: &[CapabilityDef] = &[CapabilityDef {
    id: "webhook.ping",
    kind: Optional,
    semantics: "Ping webhooks: content-free event metadata in the §17.3 fields, E3 duplicate-tolerant, deduplicated by event ID (§17.3).",
    bounds: &[Param::DedupRetention],
    withdrawn: false,
}];
