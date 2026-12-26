//! The control connection of one component (PRD §6.14, §25 B4): local IPC between a daemon and its
//! child, or TLS between a starter's daemon and a forwarder that somebody else runs. The frames
//! are the same on both.
use crate::Error;
use rtk_ipc::{AuthenticatedStream, MAX_FRAME_SIZE};
use rtk_types::DurationMs;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::server::TlsStream;

/// How long a daemon waits for somebody else's forwarder: for the connection, and for the answer
/// to each command.
const ANSWER: DurationMs = DurationMs::from_secs(3);

/// The bounds of one command to somebody else's forwarder, with its answer.
pub(crate) fn limits() -> rtk_net::Limits {
    // A frame and its length.
    let bytes = MAX_FRAME_SIZE + 4;
    rtk_net::Limits {
        absolute: ANSWER,
        connect_tls: ANSWER,
        request_bytes: bytes,
        response_bytes: bytes,
        ..Default::default()
    }
}

pub(crate) enum Link {
    Local(AuthenticatedStream),
    /// The daemon's end of the connection to somebody else's forwarder.
    Forwarder(Box<rtk_net::Connection>),
    /// The forwarder's end of that connection.
    Starter(Box<TlsStream<TcpStream>>),
}
impl Link {
    /// Cancelling this may leave a partial frame: discard the connection then.
    pub(crate) async fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        match self {
            Self::Local(stream) => stream.send(frame).await?,
            Self::Forwarder(stream) => {
                // The command and its answer share one deadline.
                stream
                    .begin_operation(limits(), rtk_net::SendProgress::default())
                    .map_err(|_| Error::Unreachable)?;
                write(stream, frame).await?;
            }
            Self::Starter(stream) => write(stream, frame).await?,
        }
        Ok(())
    }
    /// Cancelling this after the first byte loses the framing: discard the connection then.
    pub(crate) async fn recv(&mut self) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Self::Local(stream) => stream.recv().await?,
            Self::Forwarder(stream) => rtk_ipc::read_frame(stream, MAX_FRAME_SIZE).await?,
            Self::Starter(stream) => rtk_ipc::read_frame(stream, MAX_FRAME_SIZE).await?,
        })
    }
}

/// TLS holds back what the socket does not take at once until it is flushed.
pub(crate) async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &[u8],
) -> Result<(), Error> {
    rtk_ipc::write_frame(stream, frame, MAX_FRAME_SIZE).await?;
    Ok(stream.flush().await?)
}
