//! The WSS binding (§5): frames as binary WebSocket messages over a connection `rtk-net` dials
//! through its validated destination policy and TLS 1.3 configuration (private-CA pinning,
//! no 0-RTT). After establishment, outbound messages carry the signed batch directly; the
//! `SessionBatch` frame is only the client's transport-independent envelope. Endpoints only
//! dial out. The connector exports the TLS keying material the
//! session proof binds on native direct TLS (§4.9).

use rtk_net::{Destination, Limits, Network, SendProgress, WebSocket, WebSocketMessage};
use rtk_proto::{Frame, FrameTransport, MAX_FRAME_LEN, ProtoError, TransportError};

use crate::client::{Connector, SessionBatch};
use crate::error::Result;
use crate::https::{Fallback, Previous};

/// The RFC 8446 exporter label of the session's channel binding.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-ratatoskr-session";

/// A broker transport, preferring a binary WebSocket.
pub struct WssTransport {
    binding: Binding,
    unclosed: Option<Previous>,
    max_frame_len: usize,
}

enum Binding {
    Socket(Box<WebSocket>),
    Https(Box<Fallback>),
}

impl FrameTransport for WssTransport {
    fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// Sends one binary message. The client never drops a pending send, so a partially
    /// flushed message is not left behind.
    async fn send(&mut self, frame: Frame) -> std::result::Result<(), TransportError> {
        if let Some(previous) = &self.unclosed
            && !frame.is::<rtk_proto::ClientHello>()
        {
            previous.require_expired()?;
            self.unclosed = None;
        }
        let socket = match &mut self.binding {
            Binding::Socket(socket) => socket,
            Binding::Https(http) => return http.send(frame).await,
        };
        let bytes = if SessionBatch::is(&frame) {
            frame.body
        } else {
            frame.encode()?
        };
        if bytes.len() > self.max_frame_len {
            return Err(ProtoError::FrameTooLarge {
                len: bytes.len(),
                limit: self.max_frame_len,
            }
            .into());
        }
        socket
            .send(
                WebSocketMessage::Binary(bytes.into()),
                SendProgress::default(),
            )
            .await
            .map_err(|_| TransportError::Closed)
    }

    async fn recv(&mut self) -> std::result::Result<Frame, TransportError> {
        let socket = match &mut self.binding {
            Binding::Socket(socket) => socket,
            Binding::Https(http) => return http.recv().await,
        };
        loop {
            match socket.receive().await {
                Ok(Some(WebSocketMessage::Binary(bytes))) => {
                    return Ok(Frame::decode(&bytes, self.max_frame_len)?);
                }
                Ok(Some(WebSocketMessage::Ping(_) | WebSocketMessage::Pong(_))) => continue,
                Ok(Some(WebSocketMessage::Text(_))) => {
                    return Err(ProtoError::Invalid("text frame on a binary binding").into());
                }
                Ok(Some(_)) | Ok(None) | Err(_) => return Err(TransportError::Closed),
            }
        }
    }
}

/// Dials the broker's WSS endpoint.
pub struct WssConnector {
    network: Network,
    destination: Destination,
    limits: Limits,
    previous: Option<Previous>,
    required_proven: Vec<rtk_types::CapabilityId>,
    behind_proxy: bool,
}

impl WssConnector {
    /// The broker's operator says that a reverse proxy ends TLS in front of it. The exporter would
    /// bind to the proxy alone, so the proof is made without it (§4.9). Take this from what the
    /// operator provisioned and never from the connection itself: whoever sits in the middle would
    /// say the same.
    #[must_use]
    pub fn behind_proxy(mut self, behind_proxy: bool) -> Self {
        self.behind_proxy = behind_proxy;
        self
    }

    /// Refresh routing to the same provisioned destination without losing the
    /// previous HTTPS session's cleanup obligation or the evidence policy.
    pub fn replace_network(&mut self, network: Network) {
        self.network = network;
    }

    /// Require broker build evidence before BrokerClient authenticates, on WSS
    /// and HTTPS fallback alike. Neither transport provides attestation today,
    /// so a nonempty requirement refuses the session (§23.2).
    #[must_use]
    pub fn require_proven(mut self, id: rtk_types::CapabilityId) -> Self {
        self.required_proven.push(id);
        self
    }

    /// The HTTPS listener to authorize alongside a broker WSS destination. Both must
    /// independently pass the supplied network policy.
    pub fn https_destination(ws: &Destination) -> Result<Destination> {
        let authority = ws
            .origin()
            .as_str()
            .strip_prefix("wss://")
            .ok_or(crate::SdkError::Invalid("broker scheme"))?;
        Ok(Destination::parse(&format!("https://{authority}/"))?)
    }

    /// A connector to `destination` (a `wss://` URL) through `network`. WebSocket operations
    /// and ordinary HTTPS requests use `limits.absolute`. SSE uses [`Limits::event_stream`]
    /// and a separate idle deadline between chunks, including keep-alives.
    pub fn new(network: Network, destination: Destination, limits: Limits) -> Self {
        WssConnector {
            previous: None,
            required_proven: Vec::new(),
            behind_proxy: false,
            network,
            destination,
            limits: Limits {
                request_bytes: limits.request_bytes.min(MAX_FRAME_LEN),
                response_bytes: limits.response_bytes.min(MAX_FRAME_LEN),
                ..limits
            },
        }
    }
}

impl Connector for WssConnector {
    type Transport = WssTransport;

    fn required_proven(&self) -> &[rtk_types::CapabilityId] {
        &self.required_proven
    }

    async fn connect(&mut self) -> Result<(WssTransport, Option<[u8; 32]>)> {
        // If cleanup failed, allow either binding to send hello, but gate proof
        // on the previous session's expiry. A failed hello retains cleanup.
        let unclosed = match &self.previous {
            Some(previous) if previous.close(&self.network, self.limits).await.is_err() => {
                Some(previous.clone())
            }
            _ => {
                self.previous = None;
                None
            }
        };
        let mut exporter = [0u8; 32];
        let binding = match self
            .network
            .connect_websocket(
                self.destination.clone(),
                self.limits,
                SendProgress::default(),
            )
            .await
        {
            Ok(socket) => {
                socket.export_keying_material(&mut exporter, EXPORTER_LABEL, None)?;
                Binding::Socket(Box::new(socket))
            }
            Err(error)
                if error.first_byte_written
                    && matches!(
                        error.kind,
                        rtk_net::ErrorKind::Transport | rtk_net::ErrorKind::Deadline
                    ) =>
            {
                let (http, previous) = Fallback::connect(
                    self.network.clone(),
                    self.destination.clone(),
                    self.limits,
                    &mut exporter,
                    unclosed.clone(),
                )
                .await?;
                self.previous = Some(previous);
                Binding::Https(Box::new(http))
            }
            Err(error) => return Err(error.into()),
        };
        Ok((
            WssTransport {
                binding,
                unclosed,
                max_frame_len: self.limits.response_bytes,
            },
            (!self.behind_proxy).then_some(exporter),
        ))
    }
}
