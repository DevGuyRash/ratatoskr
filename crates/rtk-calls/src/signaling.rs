//! Bounded `call.sframe` frame bodies (architecture §4.3). Carry these through
//! authenticated broker/HTTPS signaling. They contain no authority, Call snapshot,
//! device signing key or SFrame key; the broker obtains the device from its session.
use crate::{
    Error,
    machine::{Call, CallId, SendProfile},
    media::{MAX_SDP_BYTES, validate_offer},
};
use rtk_proto::{Frame, FrameBody};
use rtk_types::SpaceId;
use serde::{Deserialize, Deserializer, Serialize};
use std::net::SocketAddr;

/// Allows SDP plus fixed context fields, never an unbounded generic frame body.
pub const MAX_SIGNAL_BODY_BYTES: usize = MAX_SDP_BYTES + 1024;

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub call: CallId,
    pub space: SpaceId,
    pub epoch: u64,
    pub sdp: Sdp,
}
impl FrameBody for Offer {
    const CAP: &'static str = "call.sframe";
    const OP: &'static str = "call.offer";
}
impl Offer {
    pub fn from_frame(frame: &Frame) -> Result<Self, Error> {
        check_size(frame)?;
        frame.open().map_err(|_| Error::Malformed)
    }
    /// Use before Call::join, with the authenticated space snapshot and session
    /// device. Persist that admission before passing the offer to the forwarder.
    pub fn profile(&self, call: &Call) -> Result<SendProfile, Error> {
        call.require_active()?;
        check_context(
            self.call,
            self.space,
            self.epoch,
            call.id(),
            call.space(),
            call.epoch(),
        )?;
        validate_offer(self.sdp.as_str(), call.cap(), call.mode())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub call: CallId,
    pub space: SpaceId,
    pub epoch: u64,
    pub forwarder: SocketAddr,
    pub sdp: Sdp,
}
impl FrameBody for Answer {
    const CAP: &'static str = "call.sframe";
    const OP: &'static str = "call.answer";
}
impl Answer {
    pub fn from_frame(frame: &Frame) -> Result<Self, Error> {
        check_size(frame)?;
        frame.open().map_err(|_| Error::Malformed)
    }
}
fn check_size(frame: &Frame) -> Result<(), Error> {
    if frame.body.len() > MAX_SIGNAL_BODY_BYTES {
        Err(Error::Malformed)
    } else {
        Ok(())
    }
}
pub(crate) fn check_context(
    call: CallId,
    space: SpaceId,
    epoch: u64,
    expected_call: CallId,
    expected_space: SpaceId,
    expected_epoch: u64,
) -> Result<(), Error> {
    if call != expected_call || space != expected_space {
        return Err(Error::PolicyDenied);
    }
    if epoch != expected_epoch {
        return Err(Error::EpochStale);
    }
    Ok(())
}
