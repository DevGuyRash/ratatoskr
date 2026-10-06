//! Bridges (§17.6).

use super::CapabilityDef;
use super::CapabilityKind::Optional;

pub(super) const ENTRIES: &[CapabilityDef] = &[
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
