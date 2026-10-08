//! HTTP/1.1 on a Unix socket. Each exchange owns and drives its hyper connection;
//! there are no background tasks, automatic retries, redirects or TCP fallbacks.
use crate::{
    ApiError, ErrorKind, Operation, OperationSpec, Request, SseDecoder, SseEvent, StreamOperation,
    dto::{MAX_JSON_BYTES, Reply, Response},
};
use bytes::Bytes;
use http::{HeaderValue, Request as HttpRequest, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Incoming,
    client::conn::http1::{self, Connection},
};
use hyper_util::rt::TokioIo;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::VecDeque,
    marker::PhantomData,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

type Driver = Connection<TokioIo<UnixStream>, Full<Bytes>>;

/// Reusable endpoint address and optional per-client credential. No `Debug`, `Display`
/// or serialization is implemented. Each call gets a separate owned Unix connection.
pub struct LocalClient {
    socket: PathBuf,
    expected_server_uid: u32,
    token: Option<Zeroizing<String>>,
}

impl LocalClient {
    /// `expected_server_uid` must come from trusted installation configuration.
    /// The server authenticates the client's peer UID and per-client token separately.
    pub fn new(socket: impl AsRef<Path>, expected_server_uid: u32) -> Self {
        Self {
            socket: socket.as_ref().to_owned(),
            expected_server_uid,
            token: None,
        }
    }

    /// Install an already-issued per-client bearer value (without the `Bearer ` prefix).
    /// Storage is zeroizing; temporary HTTP header copies are sensitive, never logged.
    pub fn set_token(&mut self, token: Zeroizing<String>) -> Result<(), ApiError> {
        if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ApiError::new(ErrorKind::InvalidInput));
        }
        self.token = Some(token);
        Ok(())
    }

    /// Execute a typed unary operation with an absolute budget for the whole exchange.
    /// Dropping this future drops its socket. Cancellation after submission does not
    /// cancel remote effects: reconcile by the request's identity before retrying.
    pub async fn call<O: Operation>(
        &self,
        args: &O::Request,
        deadline: Duration,
    ) -> Result<Response<O::Result>, ApiError> {
        let bytes = arguments(O::spec(), args)?;
        if let Some(outcome) = O::spec().build_refusal() {
            return O::response(Reply::refused(outcome)?);
        }
        let bytes = self.unary(O::spec(), bytes, deadline).await?;
        serde_json::from_slice(&bytes).map_err(|_| invalid_response())
    }

    /// Dynamic equivalent for MCP/CLI dispatch; returns the same validated envelope.
    pub async fn execute(&self, request: &Request, deadline: Duration) -> Result<Value, ApiError> {
        let spec = request.operation().spec();
        let bytes = request.arguments_json()?;
        if let Some(outcome) = spec.build_refusal() {
            return Ok(
                serde_json::json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"reported","outcome":outcome,"result":null,"proposal_id":null,"retry_after":null}}),
            );
        }
        let bytes = self.unary(spec, bytes, deadline).await?;
        serde_json::from_slice(&bytes).map_err(|_| invalid_response())
    }

    async fn unary(
        &self,
        spec: &'static OperationSpec,
        bytes: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, ApiError> {
        if spec.streaming {
            return Err(ApiError::new(ErrorKind::InvalidInput));
        }
        timed(deadline, async {
            let (response, driver) = self.start(spec, bytes, false).await?;
            check_content_type(&response, "application/json")?;
            let read = async {
                let bytes = collect(response.into_body()).await?;
                spec.validate_response(&bytes)
                    .map_err(|_| invalid_response())?;
                Ok(bytes)
            };
            tokio::pin!(read);
            let Some(mut driver) = driver else {
                return read.await;
            };
            tokio::select! {
                biased;
                result = &mut read => result,
                result = &mut driver => {
                    // A clean close may have just queued the final HTTP body frame.
                    result.map_err(|_| ApiError::new(ErrorKind::Transport))?;
                    read.await
                }
            }
        })
        .await
    }

    /// Open a typed stream. Each subsequent `next` has its own absolute wait budget.
    pub async fn subscribe<O: StreamOperation>(
        &self,
        args: &O::Request,
        deadline: Duration,
    ) -> Result<LocalStream<O::Result>, ApiError> {
        self.stream(O::spec(), arguments(O::spec(), args)?, deadline)
            .await
    }

    /// Dynamic stream dispatch for a registry-driven surface.
    pub async fn subscribe_request(
        &self,
        request: &Request,
        deadline: Duration,
    ) -> Result<LocalStream<Value>, ApiError> {
        self.stream(
            request.operation().spec(),
            request.arguments_json()?,
            deadline,
        )
        .await
    }

    async fn stream<T>(
        &self,
        spec: &'static OperationSpec,
        bytes: Vec<u8>,
        deadline: Duration,
    ) -> Result<LocalStream<T>, ApiError> {
        if !spec.streaming {
            return Err(ApiError::new(ErrorKind::InvalidInput));
        }
        timed(deadline, async {
            let (response, driver) = self.start(spec, bytes, true).await?;
            check_content_type(&response, "text/event-stream")?;
            Ok(LocalStream {
                spec,
                connection: Some((response.into_body(), driver)),
                decoder: SseDecoder::new(),
                pending: VecDeque::new(),
                marker: PhantomData,
            })
        })
        .await
    }

    async fn start(
        &self,
        spec: &'static OperationSpec,
        bytes: Vec<u8>,
        stream: bool,
    ) -> Result<(hyper::Response<Incoming>, Option<Driver>), ApiError> {
        let socket = UnixStream::connect(&self.socket)
            .await
            .map_err(|_| ApiError::new(ErrorKind::Connect))?;
        let peer = socket
            .peer_cred()
            .map_err(|_| ApiError::new(ErrorKind::Authentication))?;
        if peer.uid() != self.expected_server_uid {
            return Err(ApiError::new(ErrorKind::Authentication));
        }
        let (mut sender, mut driver) = http1::handshake(TokioIo::new(socket))
            .await
            .map_err(|_| ApiError::new(ErrorKind::Transport))?;
        let mut request = HttpRequest::builder()
            .method("POST")
            .uri(spec.path())
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::ACCEPT,
                if stream {
                    "text/event-stream"
                } else {
                    "application/json"
                },
            )
            .body(Full::new(Bytes::from(bytes)))
            .map_err(|_| ApiError::new(ErrorKind::InvalidInput))?;
        if let Some(token) = &self.token {
            let value = Zeroizing::new(format!("Bearer {}", token.as_str()));
            let mut header = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| ApiError::new(ErrorKind::InvalidInput))?;
            header.set_sensitive(true);
            request.headers_mut().insert(header::AUTHORIZATION, header);
        }
        let send = sender.send_request(request);
        tokio::pin!(send);
        let mut finished = false;
        let response = tokio::select! {
            biased;
            result = &mut send => result.map_err(|_| ApiError::new(ErrorKind::Transport))?,
            result = &mut driver => {
                result.map_err(|_| ApiError::new(ErrorKind::Transport))?;
                finished = true;
                // HTTP Connection: close can finish the driver in the same poll
                // that enqueues a complete response. Drain that response once.
                send.await.map_err(|_| ApiError::new(ErrorKind::Transport))?
            }
        };
        let status = response.status();
        if status != http::StatusCode::OK {
            let kind = if matches!(status.as_u16(), 401 | 403) {
                ErrorKind::Authentication
            } else {
                ErrorKind::HttpStatus
            };
            return Err(ApiError {
                kind,
                status: Some(status.as_u16()),
            });
        }
        Ok((response, if finished { None } else { Some(driver) }))
    }
}

/// One owned SSE connection. Dropping it closes the socket immediately. No tasks are
/// spawned or detached. `next` is cancellation-safe: framing state stays in this value.
/// An explicit end event closes it; errors and deadlines also close it permanently.
pub struct LocalStream<T> {
    spec: &'static OperationSpec,
    connection: Option<(Incoming, Option<Driver>)>,
    decoder: SseDecoder,
    pending: VecDeque<SseEvent>,
    marker: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> LocalStream<T> {
    pub async fn next(&mut self, deadline: Duration) -> Result<Option<Response<T>>, ApiError> {
        let result = timed(deadline, self.read_next()).await;
        if result.is_err() {
            self.connection = None;
            self.pending.clear();
        }
        result
    }

    async fn read_next(&mut self) -> Result<Option<Response<T>>, ApiError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                match event.event.as_str() {
                    "response" => {
                        self.spec
                            .validate_response(event.data.as_bytes())
                            .map_err(|_| invalid_response())?;
                        return serde_json::from_str(&event.data)
                            .map(Some)
                            .map_err(|_| invalid_response());
                    }
                    "end" if event.data.trim() == "{}" && self.pending.is_empty() => {
                        self.connection = None;
                        return Ok(None);
                    }
                    _ => return Err(invalid_response()),
                }
            }
            let Some((body, driver)) = self.connection.as_mut() else {
                return Ok(None);
            };
            let frame = if let Some(active) = driver.as_mut() {
                tokio::select! {
                    biased;
                    frame = body.frame() => frame,
                    result = active => {
                        *driver = None;
                        result.map_err(|_| ApiError::new(ErrorKind::Transport))?;
                        body.frame().await
                    }
                }
            } else {
                body.frame().await
            }
            .ok_or_else(|| ApiError::new(ErrorKind::Transport))?
            .map_err(|_| ApiError::new(ErrorKind::Transport))?;
            if let Ok(data) = frame.into_data() {
                self.pending.extend(self.decoder.push(&data)?);
            }
        }
    }
}

fn arguments<T: Serialize>(spec: &OperationSpec, args: &T) -> Result<Vec<u8>, ApiError> {
    let bytes = serde_json::to_vec(args).map_err(|_| ApiError::new(ErrorKind::InvalidInput))?;
    spec.decode_request(&bytes)?;
    Ok(bytes)
}

async fn timed<T>(
    deadline: Duration,
    future: impl std::future::Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    tokio::time::timeout(deadline, future)
        .await
        .map_err(|_| ApiError::new(ErrorKind::Timeout))?
}

fn invalid_response() -> ApiError {
    ApiError::new(ErrorKind::InvalidResponse)
}

fn check_content_type(
    response: &hyper::Response<Incoming>,
    expected: &str,
) -> Result<(), ApiError> {
    let valid = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(expected));
    if valid && !response.headers().contains_key(header::CONTENT_ENCODING) {
        Ok(())
    } else {
        Err(invalid_response())
    }
}

async fn collect(mut body: Incoming) -> Result<Vec<u8>, ApiError> {
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ApiError::new(ErrorKind::Transport))?;
        if let Ok(data) = frame.into_data() {
            if data.len() > MAX_JSON_BYTES.saturating_sub(bytes.len()) {
                return Err(invalid_response());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes)
}
