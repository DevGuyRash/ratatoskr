//! Effect identity derivations (§10.3), a Ratatoskr composition over adopted SHA-256 and
//! HMAC-SHA-256 that carries evidence status `unreviewed` until reviewed (§22.3).
//!
//! - `effect_id = H("ratatoskr.effect" ‖ space ‖ request_id ‖ step_id)`
//! - `ext_key = HMAC(effect_key, "ratatoskr.ext" ‖ effect_id ‖ attempt_epoch)`
//! - `args_commitment = HMAC(effect_key, "ratatoskr.args" ‖ canonical(op, args, target, effect_id))`
//!
//! Every `‖` is RCE framing: byte strings are length-prefixed and integers are varints, so no
//! two different inputs produce the same hashed or MACed bytes. `canonical` is RCE. A space, a
//! request and an effect identifier enter as their raw bytes.

use rtk_types::{EffectId, RequestId, SpaceId};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::hash::{hmac_parts, sha256};
use crate::{CryptoError, Rng};

const EFFECT_TAG: &[u8] = b"ratatoskr.effect";
const EXT_TAG: &[u8] = b"ratatoskr.ext";
const ARGS_TAG: &[u8] = b"ratatoskr.args";

/// The random 256-bit `effect_key` carried in the sealed body of every request with an E2 or E3
/// operation. Zeroized on drop; no `Debug`, `Display` or serialization.
pub struct EffectKey(Zeroizing<[u8; 32]>);

impl EffectKey {
    /// A fresh `effect_key`.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(bytes.as_mut());
        EffectKey(bytes)
    }

    /// Rebuild from the 32 bytes carried in a request's sealed body.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        EffectKey(Zeroizing::new(bytes))
    }

    /// The raw key, for placing in the sealed body.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// `effect_id`: names the logical effect, independent of device, claim generation and attempt.
///
/// `step_id` is the canonical byte form of the step identifier.
pub fn effect_id(space: &SpaceId, request_id: &RequestId, step_id: &[u8]) -> EffectId {
    let space = space.as_bytes();
    let request_id = request_id.as_bytes();
    let mut input =
        Vec::with_capacity(EFFECT_TAG.len() + space.len() + request_id.len() + step_id.len() + 8);
    for part in [EFFECT_TAG, space, request_id, step_id] {
        rtk_codec::write_bytes(&mut input, part);
    }
    EffectId::from_bytes(sha256(&input))
}

/// `ext_key`: the external idempotency key every executor derives identically for one logical
/// effect and `attempt_epoch`.
pub fn ext_key(effect_key: &EffectKey, effect_id: &EffectId, attempt_epoch: u64) -> [u8; 32] {
    let mut input = Vec::with_capacity(EXT_TAG.len() + 32 + 12);
    rtk_codec::write_bytes(&mut input, EXT_TAG);
    rtk_codec::write_bytes(&mut input, effect_id.as_bytes());
    rtk_codec::write_uvarint(&mut input, attempt_epoch);
    hmac_parts(effect_key.expose_secret(), &[&input])
}

/// `args_commitment`: the keyed 32-byte commitment to an operation's arguments stored in the
/// attempt record. It is a PRF output, so a party without `effect_key` cannot test guesses.
pub fn args_commitment<A, T>(
    effect_key: &EffectKey,
    op: &str,
    args: &A,
    target: &T,
    effect_id: &EffectId,
) -> Result<[u8; 32], CryptoError>
where
    A: Serialize + ?Sized,
    T: Serialize + ?Sized,
{
    let mut input = Vec::new();
    rtk_codec::write_bytes(&mut input, ARGS_TAG);
    input.extend_from_slice(&rtk_codec::to_vec(&(
        op,
        args,
        target,
        &effect_id.as_bytes()[..],
    ))?);
    Ok(hmac_parts(effect_key.expose_secret(), &[&input]))
}
