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
        semantics: "Members intersect up to four signed copy restrictions per device in log order (16 KiB per projection, no allows), bind each to its request ID and recover them or missing policy pages separately from history. The author or, after departure, the admitting device can attest that an inherited gap contained no narrowing. Self-removal requests carry a deadline capped by the space policy. Empty consent markers order local allowances without revealing rules. Controller-signed thread releases name one position, signed projection digest, space and policy generation and accompany the restriction on admission. A sealed role revision, authority snapshot or grant withdrawal requires journal-first sequencing. A proxied post carries its send proof and an online request can carry a session presentation. Shared controls include signed attempt and intent pairs for standalone disclosures including host service enrollment and host-terminated ingest, per-registration notify declarations and withdrawals, and source-audience copies of outbound disclosure attempts and results. Admission checks the signed minimum and current confidentiality before the Add. Admission key distributions include signed receiving keys. Holders can seal up to eight pending join requests per control to the new admission key. After an admission with archive history, earlier locator keys travel in batches of up to 128. A service without a named operator cannot establish independence. Shared space controls include irreversible time limits on a signed range of existing chat messages, sealed local rename notices and introduction preferences, summaries by named summarizer agents, admin safety notices and standing notices in sealed welcomes, the offered key window and retry horizon for downgraded egress webhooks, conditional projection burns, register comparison positions at admission, request closure snapshots and sealed appointments, require invite for restored device readmission, distinguish checkpoints across proven returns, and include proof of a foreign principal's home organization, admission-bound bridge departures, a bridge-announced invitation target after a platform account links without changing pair membership, checkpoint-checked sender positions and links at admission with bridge activity retained across device changes, signed authority departures scoped to a principal or one device, device-key-bound secret offers held for controller answers when consent requires it, signed acceptance, transport key replacement, direct consent to a per-generation delivery alias and maker-signed gift standing bound to the carrier device and sealed policy, creator-authorized relay, comparison of signed use ordinals and winning reservations, recipient refusal notices, the signed deployment declaration for replay of human reconciliation decisions, the original roles, enrollment and eligible servers for bridged succession and sealed E2 extension calls with their remaining send allowance, with call controls conditional on call.sframe. An approval withdrawal has a signed change marker. Spending an approval requires a check through the latest withdrawal. A signed subscription change names the thread and whether the sender follows it. Only explicitly named principals report mention decisions. A recipient may seal a disclosed denial rule to the mentioning device (§6.8). A control that may take something from somebody counts only if its signed header says so, and a member names the controls it went on without and takes copies of them. Non-membership control frames carry a detached device signature over the header digest and ciphertext hash. Members share sealed openings of sequencer-pinned custody grants and account for later controls in journal order. Grants bind the succession plan and membership lock. A space policy can allow linked accounts to wake mentioned members within their own rights. Checkpoints compare burn prefixes. Handoffs identify withheld controls by sender device and can request recovery at a specific position. Copies include request decisions and can cross verified key renewals. Bridge opt-ins bind the preceding consent decision. Repairs follow deletion of the original subject to the retention floor, and each archive reply uses a separate receiving key discarded on import or retry. Each wake counts against signed role limits and also against the borrowed right when one is needed. Private device controls carry consent narrowings, signed reissues, mention pull withdrawals and acknowledged quiet hours. Derivative retries identify their base generation and bridge edits name their changes per attachment and thread. Reproducible acceptance carries citation retention terms. A revocation ends every grant of the same capability, a grant ends with the device key it stands under, a refused first derivative decision keeps its generation, and a workflow step begins by what every member holds (§4.6, §6.6, §7.7, §11.3, §12.2, §12.9, §23.4).",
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
        semantics: "A transparent space: every message but control, checkpoint, state and secret travels in the clear, signed by its device over its space, MLS epoch and header; fixed when the group is created and never added or removed (§6.2).",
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
