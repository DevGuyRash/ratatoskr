//! Protocol-specific interoperability evidence (§21.4, §23.2). These identifiers
//! track obligations independently of which sessions use the protocol.
use super::{CapabilityDef, CapabilityKind};

macro_rules! protocol {
    ($name:literal) => {
        CapabilityDef {
            id: concat!("interop.", $name),
            kind: CapabilityKind::Optional,
            semantics: concat!(
                "Interoperability with every independent implementation of ",
                $name,
                " (§21.4)."
            ),
            bounds: &[],
            withdrawn: false,
        }
    };
}
pub(super) const ENTRIES: &[CapabilityDef] = &[
    protocol!("mls"),
    protocol!("tls"),
    protocol!("webauthn"),
    protocol!("biscuit"),
    protocol!("kt"),
    protocol!("age"),
    protocol!("standard-webhooks"),
    protocol!("openpgp-hp"),
    protocol!("ssh-signatures"),
    protocol!("opaque"),
    protocol!("sframe"),
    protocol!("ohttp"),
];
