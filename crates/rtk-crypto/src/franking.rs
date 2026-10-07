//! Message franking (§9.4): an adopted committing construction, HMAC-SHA-256 keyed by a fresh
//! per-message franking key, as in deployed message franking. Its MLS integration carries
//! evidence status `unreviewed` until reviewed (§22.3), so the reporting claim is never labeled
//! enforced on the strength of this module alone.
//!
//! - Sender: `content_commitment = HMAC(k_f, "ratatoskr.franking" ‖ header ‖ plaintext)`, with
//!   `k_f` random per message and carried inside the sealed body. `header` is the canonical
//!   header *without* `content_commitment` (and without its signature), so the commitment is not
//!   circular.
//! - Broker: `t = HMAC(broker_key, "ratatoskr.franking-tag" ‖ commitment ‖ sender ‖ space ‖
//!   epoch ‖ seq)`, issued in the delivery annotation.
//! - Moderator: checks the opening and the tag.
//!
//! HMAC-SHA-256 is collision resistant in its whole input including the key, so a commitment
//! opens to at most one `(k_f, header, plaintext)` (no "invisible salamanders"), and a random
//! 256-bit `k_f` makes it hiding, so equal low-entropy plaintexts never yield equal commitments.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::hash::hmac_parts;
use crate::{CryptoError, Rng};

const COMMIT_TAG: &[u8] = b"ratatoskr.franking";
const TAG_TAG: &[u8] = b"ratatoskr.franking-tag";

/// The sender's per-message franking key `k_f`. Carried in the sealed body and revealed in a
/// report; zeroized on drop; no `Debug` or serialization.
pub struct FrankingKey(Zeroizing<[u8; 32]>);

impl FrankingKey {
    /// A fresh franking key.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(bytes.as_mut());
        FrankingKey(bytes)
    }

    /// Rebuild from the bytes in a sealed body or a report.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        FrankingKey(Zeroizing::new(bytes))
    }

    /// The raw key, for placing in the sealed body or a report.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The broker's franking MAC key. Zeroized on drop; no `Debug` or serialization.
pub struct BrokerFrankingKey(Zeroizing<[u8; 32]>);

impl BrokerFrankingKey {
    /// A fresh broker key.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(bytes.as_mut());
        BrokerFrankingKey(bytes)
    }

    /// Rebuild from stored bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        BrokerFrankingKey(Zeroizing::new(bytes))
    }
}

/// `content_commitment`, carried in the sender-signed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentCommitment(pub [u8; 32]);

/// The broker tag `t`, carried in the delivery annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FrankingTag(pub [u8; 32]);

/// What the broker binds a commitment to when it accepts a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrankingContext<'a> {
    /// Canonical bytes of the sender device ID.
    pub sender: &'a [u8],
    /// Canonical bytes of the space ID.
    pub space: &'a [u8],
    /// The MLS epoch.
    pub epoch: u64,
    /// The sequence number the broker assigned.
    pub seq: u64,
}

/// The sender's commitment to `header_for_commitment ‖ plaintext` under `key`.
pub fn commit(
    key: &FrankingKey,
    header_for_commitment: &[u8],
    plaintext: &[u8],
) -> ContentCommitment {
    let mut framed =
        Vec::with_capacity(COMMIT_TAG.len() + header_for_commitment.len() + plaintext.len() + 12);
    rtk_codec::write_bytes(&mut framed, COMMIT_TAG);
    rtk_codec::write_bytes(&mut framed, header_for_commitment);
    rtk_codec::write_bytes(&mut framed, plaintext);
    ContentCommitment(hmac_parts(key.expose_secret(), &[&framed]))
}

/// Check that `(key, header_for_commitment, plaintext)` opens `commitment`.
pub fn verify_opening(
    commitment: &ContentCommitment,
    key: &FrankingKey,
    header_for_commitment: &[u8],
    plaintext: &[u8],
) -> Result<(), CryptoError> {
    let expected = commit(key, header_for_commitment, plaintext);
    if bool::from(expected.0.ct_eq(&commitment.0)) {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed)
    }
}

fn tag_input(commitment: &ContentCommitment, context: &FrankingContext<'_>) -> Vec<u8> {
    let mut framed =
        Vec::with_capacity(TAG_TAG.len() + 32 + context.sender.len() + context.space.len() + 32);
    rtk_codec::write_bytes(&mut framed, TAG_TAG);
    rtk_codec::write_bytes(&mut framed, &commitment.0);
    rtk_codec::write_bytes(&mut framed, context.sender);
    rtk_codec::write_bytes(&mut framed, context.space);
    rtk_codec::write_uvarint(&mut framed, context.epoch);
    rtk_codec::write_uvarint(&mut framed, context.seq);
    framed
}

/// The broker's tag over an accepted commitment and its delivery context.
pub fn broker_tag(
    key: &BrokerFrankingKey,
    commitment: &ContentCommitment,
    context: &FrankingContext<'_>,
) -> FrankingTag {
    FrankingTag(hmac_parts(&key.0[..], &[&tag_input(commitment, context)]))
}

/// Check a reported tag against the commitment and the context the report claims.
pub fn verify_broker_tag(
    key: &BrokerFrankingKey,
    commitment: &ContentCommitment,
    context: &FrankingContext<'_>,
    tag: &FrankingTag,
) -> Result<(), CryptoError> {
    let expected = broker_tag(key, commitment, context);
    if bool::from(expected.0.ct_eq(&tag.0)) {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed)
    }
}
