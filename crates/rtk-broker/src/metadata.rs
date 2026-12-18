//! Broker-side extensions see only headers and metadata (PRD §16.1; spec 12 §16.1).
//!
//! This is the broker's whole interface to a policy extension. The runtime that executes the
//! module lives in `rtk-wasm`, a later tier, so the broker defines the narrow trait and the
//! daemon assembler supplies the implementation. No ciphertext, plaintext, storage handle or
//! byte buffer crosses the boundary: the only input is the message's public header.
use rtk_proto::PublicHeader;
use rtk_types::Outcome;

/// An operator-installed policy over the public header of each message submitted to a space.
pub trait MetadataExtension: Send + Sync {
    /// Decide whether the broker may sequence this message. The refusal is the broker's own
    /// typed outcome and is returned before any sequencing write.
    fn admit(&self, header: &PublicHeader) -> Result<(), Outcome>;
}
