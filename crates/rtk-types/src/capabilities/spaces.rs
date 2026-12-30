//! Space features a space's policy can require (§6.11–§6.15).

use super::CapabilityDef;
use super::CapabilityKind::{Optional, SpaceRequired};

/// The requirement that makes a space transparent. Its MLS group requires it from its creation
/// or never does.
pub const SPACE_TRANSPARENT: &str = "space.transparent";

/// Negotiated delivery of a recipient's signed wake coalescing decision (§11.5).
pub const WAKE_JOIN: &str = "wake.join";
/// Protected file submissions and deliveries (§7.9).
pub const FILE_USE: &str = "rtk.cap.file-use/1";

/// A group locked to a bridge and its recorded parties (§6.11).
pub const SPACE_BRIDGED_PAIR: &str = "space.bridged-pair";

/// The shared control semantics of every SDK space, including note-to-self (§23.4).
/// Additions and semantic changes require a fresh identifier and control inventory.
pub const SPACE_CONTROLS: &str = "space.controls/2";

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: FILE_USE,
        kind: Optional,
        semantics: "Ordered commitments, signed padded HPKE instructions for up to 64 files and message-scoped reads (§7.9).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "space.controls/1",
        kind: SpaceRequired,
        semantics: "Members agree on the first shared space and device control vocabulary and its application rules, with call controls conditional on call.sframe (§23.4).",
        bounds: &[],
        withdrawn: true,
    },
    CapabilityDef {
        id: SPACE_CONTROLS,
        kind: SpaceRequired,
        semantics: "Admission checks the signed minimum and current confidentiality before the Add. A service without a named operator cannot establish independence. Shared space controls include irreversible time limits on a signed range of existing chat messages, sealed local rename notices and introduction preferences, conditional projection burns, request closure snapshots and sealed appointments, require invite for restored device readmission, distinguish checkpoints across proven returns, and include proof of a foreign principal's home organization, admission-bound bridge departures, checkpoint-checked sender positions and links at admission with bridge activity retained across device changes, signed authority departures scoped to a principal or one device, device-key-bound secret offers, signed acceptance, transport key replacement, direct consent to a per-generation delivery alias and maker-signed gift standing bound to the carrier device and sealed policy, creator-authorized relay, recipient refusal notices, the signed deployment declaration for replay of human reconciliation decisions, the original roles, enrollment and eligible servers for bridged succession and sealed E2 extension calls with their remaining send allowance, with call controls conditional on call.sframe. A control that may take something from somebody counts only if its signed header says so, and a member names the controls it went on without and takes copies of them. Repairs follow deletion of the original subject to the retention floor, and each archive reply uses a separate receiving key discarded on import or retry. A revocation ends every grant of the same capability, a grant ends with the device key it stands under, a refused first derivative decision keeps its generation, and a workflow step begins by what every member holds (§4.6, §6.6, §7.7, §12.2, §12.9, §23.4).",
        bounds: &[],
        withdrawn: false,
    },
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
        id: SPACE_BRIDGED_PAIR,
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
