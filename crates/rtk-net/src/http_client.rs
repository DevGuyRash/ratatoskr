use crate::{
    Connection, Destination, Limits, Network, Origin, Protocol, SendProgress,
    error::{Error, ErrorKind, Result},
    transport::request_size_error,
};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::time::{Duration, Instant, timeout_at};
use zeroize::Zeroizing;

pub const USER_AGENT: &str = "Ratatoskr/0.1";
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Byte-oriented HTTP request. No Debug/Serialize because headers and bodies can
/// carry custodial credentials. Body storage is erased after the last transport reference.
pub struct HttpRequest {
    pub destination: Destination,
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
}
impl HttpRequest {
    pub fn new(method: Method, destination: Destination, body: Zeroizing<Vec<u8>>) -> Self {
        Self {
            destination,
            method,
            headers: HeaderMap::new(),
            body,
        }
    }
    pub(crate) fn check(&self, limits: Limits) -> Result<()> {
        if self.destination.protocol() != Protocol::Https {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        if self.body.len() > limits.request_bytes {
            return Err(request_size_error(limits));
        }
        let size: usize = self
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 4)
            .sum();
        if size > MAX_HEADER_BYTES {
            // The fixed header safety cap is not a PRD body-size parameter.
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        // Never permit authority overrides, framing ambiguity, proxies, upgrade, or
        // client-IP forwarding. Dedicated WS and OHTTP APIs construct their own headers.
        if self.headers.keys().any(|key| {
            matches!(
                key.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "upgrade"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "forwarded"
                    | "x-forwarded-for"
                    | "x-real-ip"
            )
        }) || matches!(self.method, Method::CONNECT | Method::TRACE)
        {
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        Ok(())
    }
}

/// A fully bounded response. The HTTP status is an acknowledgment/refusal only;
/// the delivery owner interprets it using its effect contract.
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
    pub first_byte_written: bool,
    pub internal_exception: Option<Origin>,
}

impl Network {
    /// §17.3. Apply the same no-redirect rule before reading any HTTP response body.
    pub fn check_response_status(status: StatusCode) -> Result<()> {
        if status.is_redirection() {
            return Err(Error::new(ErrorKind::Redirect));
        }
        Ok(())
    }

    /// One effect-bearing HTTP attempt over a tracked, pinned connection. There are
    /// no redirects, connection-pool reuse, transparent retries, or background tasks.
    /// Keep `progress` to classify cancellation after the future has been dropped.
    pub async fn send(
        &self,
        request: HttpRequest,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<HttpResponse> {
        request.check(limits)?;
        self.connect_https(request.destination.clone(), limits, progress)
            .await?
            .send_http(request, limits)
            .await
    }

    /// Establish HTTPS before constructing a native channel-bound request (§4.9).
    /// The caller can export keying material, then consume this same connection with
    /// `Connection::send_http`. The original attempt deadline continues throughout.
    pub async fn connect_https(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        if destination.protocol() != Protocol::Https {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        let (deadline, connect) = limits.deadlines()?;
        self.connect(destination, deadline, connect, progress).await
    }
}

impl Connection {
    /// Send one request over this connection. Origin changes are refused before any
    /// request bytes leave; dropping this future closes the connection.
    pub async fn send_http(self, request: HttpRequest, limits: Limits) -> Result<HttpResponse> {
        self.receive_http(request, limits, None).await
    }

    /// Stream a successful event-stream response with a 35-second idle limit.
    /// Dial with [`Limits::event_stream`] for the broker stream lifetime. The
    /// caller drives this future alongside the receiver. Dropping it closes
    /// the connection, including when the receiver is applying backpressure (§5).
    pub async fn receive_events(
        self,
        request: HttpRequest,
        limits: Limits,
        chunks: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        self.receive_http(request, limits, Some(chunks))
            .await
            .map(|_| ())
    }

    async fn receive_http(
        self,
        request: HttpRequest,
        limits: Limits,
        events: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    ) -> Result<HttpResponse> {
        request.check(limits)?;
        limits.deadlines()?;
        if request.destination.origin() != &self.origin {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        let progress = self.progress();
        let deadline = self.deadline.deadline();
        let exception = self.internal_exception().cloned();
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(MAX_HEADER_BYTES);
        let (mut sender, driver) = builder
            .handshake::<_, Full<Bytes>>(TokioIo::new(self))
            .await
            .map_err(|_| Error::new(ErrorKind::Transport))?;
        let mut uri = request.destination.url.path().to_owned();
        if let Some(query) = request.destination.url.query() {
            uri.push('?');
            uri.push_str(query);
        }
        let mut outgoing = http::Request::builder()
            .method(request.method)
            .uri(uri)
            .body(Full::new(Bytes::from_owner(request.body)))
            .map_err(|_| Error::new(ErrorKind::InvalidRequest))?;
        *outgoing.headers_mut() = request.headers;
        outgoing.headers_mut().insert(
            header::HOST,
            request
                .destination
                .authority()
                .parse()
                .map_err(|_| Error::new(ErrorKind::InvalidRequest))?,
        );
        outgoing.headers_mut().insert(
            header::USER_AGENT,
            header::HeaderValue::from_static(USER_AGENT),
        );
        outgoing.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
        // Allow one missed 15-second broker heartbeat plus scheduling slack.
        // Only nonempty body data (including SSE comments) renews this timer.
        // The outer deadline also bounds a blocked consumer.
        let next_deadline = || {
            if events.is_some() {
                deadline.min(Instant::now() + Duration::from_secs(35))
            } else {
                deadline
            }
        };
        let operation = async {
            let response = timeout_at(next_deadline(), sender.send_request(outgoing))
                .await
                .map_err(|_| Error::new(ErrorKind::Deadline))?
                .map_err(|error| transport_error(&error))?;
            let (parts, mut incoming) = response.into_parts();
            progress.received(parts.status.as_u16());
            let body_result = async {
                Network::check_response_status(parts.status)?;
                if parts
                    .headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_some_and(|n| n > limits.response_bytes as u64)
                {
                    return Err(Error::new(ErrorKind::ResponseTooLarge));
                }
                if events.is_some()
                    && (parts.status != StatusCode::OK
                        || parts
                            .headers
                            .get(header::CONTENT_TYPE)
                            .is_none_or(|v| v != "text/event-stream"))
                {
                    return Err(Error::new(ErrorKind::Transport));
                }
                let mut remaining = limits.response_bytes;
                let mut body = Zeroizing::new(Vec::new());
                let mut read_by = next_deadline();
                while let Some(frame) = timeout_at(read_by, incoming.frame())
                    .await
                    .map_err(|_| Error::new(ErrorKind::Deadline))?
                {
                    let frame = frame.map_err(|error| transport_error(&error))?;
                    if let Ok(chunk) = frame.into_data() {
                        if chunk.len() > remaining {
                            return Err(Error::new(ErrorKind::ResponseTooLarge));
                        }
                        remaining -= chunk.len();
                        if let Some(events) = &events {
                            if chunk.is_empty() {
                                continue;
                            }
                            read_by = next_deadline();
                            timeout_at(read_by, events.send(chunk.to_vec()))
                                .await
                                .map_err(|_| Error::new(ErrorKind::Deadline))?
                                .map_err(|_| Error::new(ErrorKind::Transport))?;
                        } else {
                            body.extend_from_slice(&chunk);
                        }
                    }
                }
                Ok(body)
            }
            .await;
            let body = body_result.map_err(|mut err| {
                err.response_status = Some(parts.status.as_u16());
                err
            })?;
            Ok(HttpResponse {
                status: parts.status,
                headers: parts.headers,
                body,
                first_byte_written: progress.first_byte_written(),
                internal_exception: exception,
            })
        };
        // Poll the protocol driver and operation together. Dropping either tears down
        // the connection; no detached task can continue sending after a timeout.
        let run = async {
            tokio::pin!(driver, operation);
            tokio::select! {
                result = &mut operation => result,
                _ = &mut driver => operation.await,
            }
        };
        timeout_at(deadline, run)
            .await
            .unwrap_or_else(|_| Err(Error::new(ErrorKind::Deadline)))
            .map_err(|mut err| {
                err.response_status = progress.response_status();
                err.with_progress(progress.first_byte_written())
            })
    }
}

pub(crate) fn transport_error(error: &(dyn std::error::Error + 'static)) -> Error {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<Error>() {
            return error.clone();
        }
        if let Some(error) = error
            .downcast_ref::<std::io::Error>()
            .and_then(|error| error.get_ref())
            .and_then(|error| error.downcast_ref::<Error>())
        {
            return error.clone();
        }
        current = error.source();
    }
    Error::new(ErrorKind::Transport)
}
