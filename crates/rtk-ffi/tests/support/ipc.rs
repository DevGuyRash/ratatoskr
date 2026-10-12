//! Real kernel-authenticated Unix transport for the C process's SDK peer.
use futures::{SinkExt, StreamExt};
use rtk_proto::{Frame, FrameTransport, TransportError};
use rtk_sdk::Connector;
use rtk_types::HasOutcome;
use std::path::PathBuf;
use tokio::net::UnixStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub struct Transport(Framed<UnixStream, LengthDelimitedCodec>);
impl Transport {
    pub fn new(stream: UnixStream) -> Self {
        Self(
            LengthDelimitedCodec::builder()
                .max_frame_length(rtk_ipc::MAX_FRAME_SIZE)
                .new_framed(stream),
        )
    }
}
impl FrameTransport for Transport {
    fn max_frame_len(&self) -> usize {
        rtk_ipc::MAX_FRAME_SIZE
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.0
            .send(frame.encode()?.into())
            .await
            .map_err(|_| TransportError::Closed)
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        // Framed retains a partially read length/payload when this future is cancelled.
        let bytes = self
            .0
            .next()
            .await
            .ok_or(TransportError::Closed)?
            .map_err(|_| TransportError::Closed)?;
        Ok(Frame::decode(&bytes, self.max_frame_len())?)
    }
}
pub struct IpcConnector {
    pub path: PathBuf,
    pub uid: u32,
}
impl Connector for IpcConnector {
    type Transport = Transport;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let stream = UnixStream::connect(&self.path)
            .await
            .map_err(|_| rtk_sdk::SdkError::Outcome(rtk_types::Outcome::TargetUnavailable))?;
        let peer = rtk_ipc::peer_credentials(&stream)
            .map_err(|e| rtk_sdk::SdkError::Outcome(e.outcome()))?;
        if peer.uid != self.uid {
            return Err(rtk_types::Outcome::PolicyDenied.into());
        }
        // The SDK's device/session proof authenticates the member after the kernel UID gate.
        Ok((Transport::new(stream), None))
    }
}
