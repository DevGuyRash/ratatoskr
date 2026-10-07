use crate::{
    Destination, Limits, Network, Origin, Protocol, SendProgress,
    dns::PinnedResolver,
    error::{Error, ErrorKind, Result},
    transport::request_size_error,
};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::time::timeout_at;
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
            return Err(Error::new(ErrorKind::RequestTooLarge));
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
/// callers interpret it with `http_disposition` and their own effect contract.
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
    pub first_byte_written: bool,
    pub internal_exception: Option<Origin>,
}

impl Network {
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
        let (deadline, connect_deadline) = limits.deadlines()?;
        let connection = self
            .connect(
                request.destination.clone(),
                deadline,
                connect_deadline,
                progress.clone(),
            )
            .await?;
        let exception = connection.internal_exception().cloned();
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(MAX_HEADER_BYTES);
        let (mut sender, driver) = builder
            .handshake::<_, Full<Bytes>>(TokioIo::new(connection))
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
        let operation = async {
            let response = sender
                .send_request(outgoing)
                .await
                .map_err(|error| transport_error(&error))?;
            let (parts, mut incoming) = response.into_parts();
            progress.received(parts.status.as_u16());
            let body_result = async {
                if parts.status.is_redirection() {
                    return Err(Error::new(ErrorKind::Redirect));
                }
                if parts
                    .headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_some_and(|n| n > limits.response_bytes as u64)
                {
                    return Err(Error::new(ErrorKind::ResponseTooLarge));
                }
                let mut body = Zeroizing::new(Vec::new());
                while let Some(frame) = incoming.frame().await {
                    let frame = frame.map_err(|error| transport_error(&error))?;
                    if let Ok(chunk) = frame.into_data() {
                        if chunk.len() > limits.response_bytes.saturating_sub(body.len()) {
                            return Err(Error::new(ErrorKind::ResponseTooLarge));
                        }
                        body.extend_from_slice(&chunk);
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

    /// Reqwest path for read-only HTTPS GETs. Its resolver returns exactly one pinned
    /// address, redirects/proxies/retries are disabled, and each fetch gets a new client.
    /// Opaque errors are conservatively `possibly_sent`; use `send` for E2/E3 work.
    pub async fn fetch(&self, destination: Destination, limits: Limits) -> Result<HttpResponse> {
        if destination.protocol() != Protocol::Https {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        let (deadline, connect_deadline) = limits.deadlines()?;
        let pinned = self.resolve(destination, connect_deadline).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .http1_only()
            .http1_max_headers(64)
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .user_agent(USER_AGENT)
            .dns_resolver(PinnedResolver {
                host: pinned.destination.host().to_owned(),
                address: pinned.address,
            })
            .tls_backend_preconfigured((*self.tls.config).clone())
            .connect_timeout(
                connect_deadline.saturating_duration_since(tokio::time::Instant::now()),
            )
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
        let run = async {
            let mut response = client
                .get(pinned.destination.url.clone())
                .send()
                .await
                .map_err(|err| {
                    let mut result = Error::new(if err.is_connect() {
                        ErrorKind::Connect
                    } else {
                        ErrorKind::Transport
                    });
                    result.possibly_sent = !err.is_connect();
                    result
                })?;
            let status = response.status();
            let headers = response.headers().clone();
            let read = async {
                if status.is_redirection() {
                    return Err(Error::new(ErrorKind::Redirect));
                }
                if response
                    .content_length()
                    .is_some_and(|n| n > limits.response_bytes as u64)
                {
                    return Err(Error::new(ErrorKind::ResponseTooLarge));
                }
                let mut body = Zeroizing::new(Vec::new());
                while let Some(chunk) = response
                    .chunk()
                    .await
                    .map_err(|_| Error::new(ErrorKind::Transport))?
                {
                    if chunk.len() > limits.response_bytes.saturating_sub(body.len()) {
                        return Err(Error::new(ErrorKind::ResponseTooLarge));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(body)
            }
            .await;
            let body = read.map_err(|mut err| {
                err.response_status = Some(status.as_u16());
                err.with_progress(true)
            })?;
            Ok(HttpResponse {
                status,
                headers,
                body,
                first_byte_written: true,
                internal_exception: pinned.internal_exception,
            })
        };
        timeout_at(deadline, run).await.map_err(|_| {
            let mut err = Error::new(ErrorKind::Deadline);
            err.possibly_sent = true;
            err
        })?
    }
}

fn transport_error(error: &(dyn std::error::Error + 'static)) -> Error {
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
