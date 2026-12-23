//! The bounded SDP that participants and the starter trade as sealed call controls (PRD §6.14,
//! §25 B4), and what an offer must be for a call to admit it.
use crate::{
    Error,
    machine::{Call, SendProfile},
    media::{MAX_SDP_BYTES, validate_offer},
};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Sdp(String);
impl Sdp {
    pub fn new(value: String) -> Result<Self, Error> {
        if value.is_empty() || value.len() > MAX_SDP_BYTES || value.contains('\0') {
            return Err(Error::Malformed);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl<'de> Deserialize<'de> for Sdp {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(de)?).map_err(serde::de::Error::custom)
    }
}

/// The send profile of an offer made for `call` at `epoch`, for [`Call::join_reserved`]: an
/// offer made before a membership change was made with keys the call has left.
pub fn offer_profile(call: &Call, epoch: u64, offer: &Sdp) -> Result<SendProfile, Error> {
    call.require_active()?;
    if epoch != call.epoch() {
        return Err(Error::EpochStale);
    }
    validate_offer(offer.as_str(), call.cap(), call.mode())
}
