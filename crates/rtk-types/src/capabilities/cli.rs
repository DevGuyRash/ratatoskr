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
    CapabilityDef {
        id: "ceremony.frontend",
        kind: Optional,
        semantics: "Separate frontend confirmations require a reviewed build and a usability evaluation of its wording and flows (§20.1).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "identity.device-code",
        kind: Optional,
        semantics: "Headless device-code enrollment with separate human approval (§4.2). Codes have 40 bits and expire after 10 minutes. Each requester may start five per minute and hold five pending.",
        bounds: &[],
        withdrawn: false,
    },
];
