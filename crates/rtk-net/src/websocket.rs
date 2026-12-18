use crate::{
    Connection, Destination, Limits, Network, Origin, Protocol, SendProgress,
    error::{Error, ErrorKind, Result},
    http_client::{MAX_HEADER_BYTES, USER_AGENT},
    transport::request_size_error,
};
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        self,
        client::IntoClientRequest,
        protocol::{Message, WebSocketConfig},
    },
};

/// Tungstenite clears the available read buffer before each read. Size it for
/// one TLS record. Frames and messages can span reads up to their own limits.
pub const WEBSOCKET_READ_BUFFER_BYTES: usize = 16 * 1024;

/// Adopted RFC 6455 framing over the same policy-checked TLS connection as HTTP/mail.
pub struct WebSocket {
    socket: WebSocketStream<Connection>,
    limits: Limits,
}
impl Network {
    pub async fn connect_websocket(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<WebSocket> {
        if destination.protocol() != Protocol::Wss {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        let (_, connect) = limits.deadlines()?;
        let mut stream = self
            .connect(destination.clone(), connect, connect, progress.clone())
            .await?;
        stream.read_remaining = Some(MAX_HEADER_BYTES);
        let mut request = destination
            .url()
            .into_client_request()
            .map_err(|_| Error::new(ErrorKind::InvalidRequest))?;
        request.headers_mut().insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static(USER_AGENT),
        );
        let config = WebSocketConfig::default()
            .read_buffer_size(WEBSOCKET_READ_BUFFER_BYTES)
            .max_message_size(Some(limits.response_bytes))
            .max_frame_size(Some(limits.response_bytes));
        let (socket, _) = tokio::time::timeout_at(
            connect,
            tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
        )
        .await
        .map_err(|_| Error::new(ErrorKind::Deadline).with_progress(progress.first_byte_written()))?
        .map_err(|error| {
            let kind = match error {
                tungstenite::Error::Http(ref response) if response.status().is_redirection() => {
                    ErrorKind::Redirect
                }
                tungstenite::Error::Capacity(_) => ErrorKind::ResponseTooLarge,
                _ => {
                    return crate::http_client::transport_error(&error)
                        .with_progress(progress.first_byte_written());
                }
            };
            Error::new(kind).with_progress(progress.first_byte_written())
        })?;
        Ok(WebSocket { socket, limits })
    }
}
impl WebSocket {
    pub fn internal_exception(&self) -> Option<&Origin> {
        self.socket.get_ref().internal_exception()
    }
    pub fn peer_addr(&self) -> std::net::SocketAddr {
        self.socket.get_ref().peer_addr()
    }
    /// Native session proof-of-possession channel binding on the WSS connection.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<()> {
        self.socket
            .get_ref()
            .export_keying_material(output, label, context)
    }
    fn begin(&mut self, progress: SendProgress) -> Result<()> {
        // The separate frame parser enforces payload size. The stream also caps wire
        // overhead, so excessive fragmentation/control frames cannot evade the budget.
        let mut limits = self.limits;
        limits.request_bytes = limits.request_bytes.saturating_add(MAX_HEADER_BYTES);
        limits.response_bytes = limits.response_bytes.saturating_add(MAX_HEADER_BYTES);
        self.socket.get_mut().begin_operation(limits, progress)
    }
    pub async fn send(&mut self, message: Message, progress: SendProgress) -> Result<()> {
        if message.len() > self.limits.request_bytes {
            return Err(request_size_error(self.limits));
        }
        self.begin(progress)?;
        self.socket
            .send(message)
            .await
            .map_err(|_| self.socket.get_ref().error())
    }
    pub async fn receive(&mut self) -> Result<Option<Message>> {
        self.begin(SendProgress::default())?;
        match self.socket.next().await {
            Some(Ok(message)) => Ok(Some(message)),
            Some(Err(tungstenite::Error::Capacity(_))) => {
                Err(Error::new(ErrorKind::ResponseTooLarge))
            }
            Some(Err(_)) => Err(self.socket.get_ref().error()),
            None => Ok(None),
        }
    }
    pub async fn close(&mut self) -> Result<()> {
        self.begin(SendProgress::default())?;
        self.socket
            .close(None)
            .await
            .map_err(|_| self.socket.get_ref().error())
    }
}
