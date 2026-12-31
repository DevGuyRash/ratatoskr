//! Make C client teardown wake every broker I/O wait before joining the SDK driver.
//! Authentication, protocol decisions, retry and persistence remain in rtk-sdk.
use rtk_proto::{Frame, FrameTransport, TransportError};
use rtk_sdk::{BrokerClient, Connector, Endpoint, Result};
use rtk_types::Outcome;
use std::sync::Arc;
use tokio::sync::watch;

pub(crate) struct Driver {
    client: Arc<BrokerClient>,
    stop: watch::Sender<bool>,
}

impl Driver {
    pub(crate) fn start<C: Connector>(endpoint: Endpoint, connector: C) -> Self {
        let (stop, receiver) = watch::channel(false);
        let client = Arc::new(BrokerClient::start(
            endpoint,
            ClosingConnector {
                inner: connector,
                stop: receiver,
            },
        ));
        Self { client, stop }
    }
    pub(crate) fn client(&self) -> &Arc<BrokerClient> {
        &self.client
    }
    pub(crate) fn flush(&self) {
        self.client.flush();
    }
    pub(crate) async fn close(self) {
        self.stop.send_replace(true);
        // Refused only when the driver has ended already.
        let _ = self.client.stop().await;
    }
}

// The flag only changes false -> true. Dropping its sole sender also stops I/O.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    if !*stop.borrow() {
        let _ = stop.changed().await;
    }
}

struct ClosingConnector<C> {
    inner: C,
    stop: watch::Receiver<bool>,
}
impl<C: Connector> Connector for ClosingConnector<C> {
    type Transport = ClosingTransport<C::Transport>;
    async fn connect(&mut self) -> Result<(Self::Transport, Option<[u8; 32]>)> {
        if *self.stop.borrow() {
            return Err(Outcome::TargetUnavailable.into());
        }
        tokio::select! {
            biased;
            _ = stopped(&mut self.stop) => Err(Outcome::TargetUnavailable.into()),
            result = self.inner.connect() => {
                let (inner, exporter) = result?;
                Ok((ClosingTransport { inner, stop: self.stop.clone() }, exporter))
            }
        }
    }
}

struct ClosingTransport<T> {
    inner: T,
    stop: watch::Receiver<bool>,
}
impl<T: FrameTransport> FrameTransport for ClosingTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> std::result::Result<(), TransportError> {
        if *self.stop.borrow() {
            return Err(TransportError::Closed);
        }
        // FrameTransport requires cancellation-safe send/recv. On shutdown the connection
        // is discarded; the SDK's durable outbox retains unacknowledged sends and their IDs.
        tokio::select! {
            biased;
            _ = stopped(&mut self.stop) => Err(TransportError::Closed),
            result = self.inner.send(frame) => result,
        }
    }
    async fn recv(&mut self) -> std::result::Result<Frame, TransportError> {
        if *self.stop.borrow() {
            return Err(TransportError::Closed);
        }
        tokio::select! {
            biased;
            _ = stopped(&mut self.stop) => Err(TransportError::Closed),
            result = self.inner.recv() => result,
        }
    }
}
