//! A server that keeps from one client what the controls of one device say (PRD §3.6): it hands over
//! their headers alone.
use std::sync::{Arc, Mutex};

use rtk_proto::{Deliver, Frame, FrameTransport, TransportError};
use rtk_sdk::Connector;
use rtk_types::{DeviceId, Kind};

/// Whose controls the client does not get for now.
pub type Withheld = Arc<Mutex<Option<DeviceId>>>;

/// The connection of that client.
pub struct Withholding<C> {
    pub inner: C,
    pub of: Withheld,
}
impl<C: Connector> Connector for Withholding<C> {
    type Transport = Withholding<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        let of = self.of.clone();
        Ok((Withholding { inner, of }, exporter))
    }
}
impl<T: FrameTransport> FrameTransport for Withholding<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.inner.send(frame).await
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        let mut frame = self.inner.recv().await?;
        if let Ok(mut deliver) = frame.open::<Deliver>() {
            let header = &deliver.header.statement;
            if header.kind == Kind::Control
                && Some(header.sender_device) == *self.of.lock().unwrap()
            {
                deliver.mls.clear();
                frame.body = rtk_codec::to_vec(&deliver).unwrap();
            }
        }
        Ok(frame)
    }
}
