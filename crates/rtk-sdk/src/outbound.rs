//! Stable outbound identities (§10.6) carried inside the sender-signed request arguments.
use crate::{Result, SdkError};
use rtk_types::{EffectId, Generation, MessageRef, Outcome, RegistrationId, RequestId, SpaceId};
use serde::{Deserialize, Serialize};

const PREFIX: &[u8] = b"\0ratatoskr.outbound/1\0";
const IDENTITY: &str = "outbound-identity";

/// Names one bridge/webhook post or notify digest across attempts, claims and redrives.
/// `generation` is the platform configuration generation, never the executor's claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEvent {
    pub registration: RegistrationId,
    pub message: MessageRef,
    pub generation: Generation,
}
impl OutboundEvent {
    /// Decode the bounded envelope after the endpoint has authenticated the request.
    pub fn decode_arguments(bytes: &[u8]) -> Result<(Self, zeroize::Zeroizing<Vec<u8>>)> {
        if bytes.len() > rtk_proto::MAX_FRAME_LEN / 2 {
            return Err(Outcome::Malformed.into());
        }
        let bytes = bytes
            .strip_prefix(PREFIX)
            .ok_or(SdkError::Outcome(Outcome::Malformed))?;
        let (event, payload): (Self, serde_bytes::ByteBuf) = rtk_codec::from_slice(bytes)?;
        Ok((event, zeroize::Zeroizing::new(payload.into_vec())))
    }
    /// Pass these bytes as `RequestSpec.args`. The complete envelope remains the arguments
    /// the external system receives and the attempt commitment authenticates.
    pub fn arguments(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = PREFIX.to_vec();
        bytes.extend(rtk_codec::to_vec(&(
            self,
            serde_bytes::Bytes::new(payload),
        ))?);
        if bytes.len() > rtk_proto::MAX_FRAME_LEN / 2 {
            return Err(Outcome::Overloaded.into());
        }
        Ok(bytes)
    }
    pub fn effect_id(&self, request: RequestId) -> Result<EffectId> {
        Ok(rtk_delivery::outbound_event_id(
            self.registration,
            self.message,
            request,
            self.generation,
        )?)
    }
}

pub(crate) fn record(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
    args: &[u8],
) -> Result<()> {
    if let Some(bytes) = args.strip_prefix(PREFIX) {
        let (event, _): (OutboundEvent, serde_bytes::ByteBuf) = rtk_codec::from_slice(bytes)?;
        if event.message.space != space {
            return Err(Outcome::TargetMismatch.into());
        }
        tx.put(IDENTITY, &crate::request::key(space, request), &event)?;
    }
    Ok(())
}

pub(crate) fn effect_id(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<EffectId> {
    match tx.get::<OutboundEvent>(IDENTITY, &crate::request::key(space, request))? {
        Some(event) if event.message.space == space => event.effect_id(request),
        Some(_) => Err(SdkError::Outcome(Outcome::TargetMismatch)),
        None => Ok(rtk_crypto::effect_id(&space, &request, b"")),
    }
}
