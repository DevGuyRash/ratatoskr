//! CLI and ceremony surfaces (§17.2, §20.1).

use super::CapabilityDef;
use super::CapabilityKind::Optional;

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "cli.json.inbox",
        kind: Optional,
        semantics: "The JSON schema of `rtk inbox --json` output (§17.2).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "ceremony.cli",
        kind: Optional,
        semantics: "Ceremony decisions through the CLI: a machine path proposes and returns ceremony-required with a proposal ID; only a ceremony channel completes (§20.1).",
        bounds: &[],
        withdrawn: false,
    },
];
