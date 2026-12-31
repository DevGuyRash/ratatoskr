//! Bridges (§17.6).

use super::CapabilityDef;
use super::CapabilityKind::Optional;

/// The platforms a member's build knows, each with its effect stance. A member that does not know a
/// platform refuses an attachment to it that the others accept, so a new platform, or another
/// stance of one, comes with a new identifier.
pub const BRIDGE_PLATFORMS: &str = "bridge.platforms/1";

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: BRIDGE_PLATFORMS,
        kind: Optional,
        semantics: "Members judge an attachment to email, slack, github, discord, sms, teams, voice, matrix or telegram alike, each with the effect stance its declared class gives it (§10.6, §17.6).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "bridge.notify.fixed",
        kind: Optional,
        semantics: "Notify bridges: a keyless delivery service receiving fixed-schema notices from a principal's own endpoint, ledgered per notice (§17.6).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "bridge.email.relay-sealed.hp",
        kind: Optional,
        semantics: "Relay-sealed email with mandatory header protection: OpenPGP or S/MIME ciphertext to mail providers, plaintext to the bridge operator (§17.6).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "bridge.notify",
        kind: Optional,
        semantics: "Withdrawn: the earlier notify semantics, superseded by bridge.notify.fixed (§23.4).",
        bounds: &[],
        withdrawn: true,
    },
    CapabilityDef {
        id: "bridge.email.relay-sealed",
        kind: Optional,
        semantics: "Withdrawn: the earlier relay-sealed email semantics, superseded by bridge.email.relay-sealed.hp (§23.4).",
        bounds: &[],
        withdrawn: true,
    },
];
