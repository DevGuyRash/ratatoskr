//! HTTP/1.1 + JSON and SSE over credential-checked Unix IPC (§17.5, §4.9).
//!
//! This module owns transport, authentication, bounds and response-contract validation. The
//! executor owns domain decisions. It receives the registry's exhaustive typed request, never
//! unparsed JSON. One owned connection task per peer; streams do not spawn producer tasks.
use crate::{
    Error, Result,
    config::{LoopbackConfig, LoopbackDecision},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use futures::stream;
use http::{HeaderMap, StatusCode, header};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rtk_api::{OperationId, dto::MAX_JSON_BYTES};
use rtk_ipc::{LoopbackHttpGuard, TokenId, TokenRegistry, UnixPeerListener};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use std::{
    future::Future,
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

const MAX_CONNECTIONS: usize = 64;
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
const STREAM_HEARTBEAT: Duration = Duration::from_secs(10);

/// Authorized local account and per-client token. Unix peers are kernel-checked; loopback
/// requests use the account authorized by the token, without claiming a TCP peer's OS UID.
/// Token identity scopes caller-owned resources and is never a principal assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiCaller {
    pub uid: u32,
    pub token: TokenId,
    /// Browser code provenance, in addition to the enrolled device's own class. An executor
    /// must not weaken a host-trusting device classification when this field is absent.
    pub frontend: Option<crate::frontend::FrontendClass>,
}

tokio::task_local! {
    /// Authenticated caller retained across an executor's asynchronous operation.
    pub(crate) static CALLER: ApiCaller;
    pub(crate) static TRANSFER_SCOPE: [u8; 32];
}

/// Bootstrap the first local client's token over an inherited private pipe. Both the caller
/// and daemon use the same fresh 32-byte seed; neither puts it in argv or TOML. Additional
/// clients can be minted by the embedding application through its retained TokenRegistry.
pub fn bootstrap_token(
    seed: zeroize::Zeroizing<[u8; 32]>,
) -> Result<(TokenRegistry, rtk_ipc::ClientToken)> {
    crate::supervisor::token_from_entropy(seed)
}

/// The surface-to-domain seam. Implementations use the SDK and domain crates; the server never
/// substitutes a transport success for an operation outcome. Changes wake SSE readers, which
/// execute their authorized read again. A closed change feed ends the stream explicitly.
pub trait ApiExecutor: Send + Sync + 'static {
    fn execute(
        &self,
        caller: ApiCaller,
        request: rtk_api::Request,
    ) -> impl Future<Output = Result<Value>> + Send;
    fn changes(&self) -> watch::Receiver<u64>;
}

struct Shared<E> {
    executor: Arc<E>,
    tokens: TokenRegistry,
    shutdown: CancellationToken,
    uid: u32,
}
struct Connection<E> {
    shared: Arc<Shared<E>>,
    guard: Option<Arc<LoopbackHttpGuard>>,
}
impl<E> Clone for Connection<E> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            guard: self.guard.clone(),
        }
    }
}

/// A bound local service. `run` owns every connection and waits for shutdown completion. The
/// optional TCP listener is created only when the validated configuration explicitly enables it.
pub struct LocalApi<E> {
    local: UnixPeerListener,
    socket: PathBuf,
    socket_inode: (u64, u64),
    loopback: Option<(TcpListener, Arc<LoopbackHttpGuard>)>,
    loopback_label: &'static str,
    shared: Arc<Shared<E>>,
}
impl<E: ApiExecutor> LocalApi<E> {
    pub async fn bind(
        socket: impl AsRef<FsPath>,
        expected_uid: u32,
        tokens: TokenRegistry,
        executor: Arc<E>,
        loopback: &LoopbackConfig,
    ) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let decision = loopback.decision(tokens.clone())?;
        let loopback_label = decision.label();
        let tcp = match decision {
            LoopbackDecision::Enabled(guard) => {
                Some((TcpListener::bind(loopback.address).await?, Arc::new(guard)))
            }
            LoopbackDecision::Disabled => None,
        };
        let socket = socket.as_ref().to_path_buf();
        let local = UnixPeerListener::bind(&socket, expected_uid).await?;
        let metadata = std::fs::symlink_metadata(&socket)?;
        Ok(Self {
            local,
            socket,
            socket_inode: (metadata.dev(), metadata.ino()),
            loopback: tcp,
            loopback_label,
            shared: Arc::new(Shared {
                executor,
                tokens,
                shutdown: CancellationToken::new(),
                uid: expected_uid,
            }),
        })
    }
    pub fn loopback_addr(&self) -> Result<Option<SocketAddr>> {
        self.loopback
            .as_ref()
            .map(|(listener, _)| listener.local_addr().map_err(Error::from))
            .transpose()
    }
    pub fn loopback_label(&self) -> &'static str {
        self.loopback_label
    }
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let mut tasks = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            // accept/join_next are cancellation-safe; no partially parsed message is reused.
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if result.is_err() {
                        self.shared.shutdown.cancel();
                        tasks.shutdown().await;
                        return Err(Error::refused(Outcome::Failed, "local API connection task"));
                    }
                },
                accepted = self.local.accept(), if tasks.len() < MAX_CONNECTIONS => {
                    match accepted {
                        Ok((socket, _peer)) => {
                            tasks.spawn(connection(socket, Connection { shared: self.shared.clone(), guard: None }));
                        }
                        Err(rtk_ipc::IpcError::PeerUidMismatch { .. } | rtk_ipc::IpcError::PeerCredentials(_)) => {},
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                },
                accepted = async { match &self.loopback { Some((listener, guard)) => listener.accept().await.map(|(socket, _)| (socket, guard.clone())), None => std::future::pending().await } }, if tasks.len() < MAX_CONNECTIONS => {
                    match accepted {
                        Ok((socket, guard)) => { tasks.spawn(connection(socket, Connection { shared: self.shared.clone(), guard: Some(guard) })); },
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                }
            }
        }
        self.shared.shutdown.cancel();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}
impl<E> Drop for LocalApi<E> {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        self.shared.shutdown.cancel();
        // Do not remove a replacement installed at this path after our listener was bound.
        if std::fs::symlink_metadata(&self.socket)
            .is_ok_and(|m| (m.dev(), m.ino()) == self.socket_inode)
        {
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}

async fn connection<
    E: ApiExecutor,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    socket: S,
    state: Connection<E>,
) {
    let shutdown = state.shared.shutdown.clone();
    let router = Router::new()
        .route("/openapi.json", get(document::<E>))
        .route("/v1/operations/{operation}", post(operation::<E>))
        .with_state(state);
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(32 * 1024)
        .max_headers(64);
    let served = builder.serve_connection(TokioIo::new(socket), TowerToHyperService::new(router));
    tokio::pin!(served);
    tokio::select! {
        _ = &mut served => {},
        _ = shutdown.cancelled() => {
            served.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut served).await;
        }
    }
}

fn one_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> std::result::Result<Option<&'a str>, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    first
        .map(|value| value.to_str().map_err(|_| StatusCode::BAD_REQUEST))
        .transpose()
}
fn authorize<E>(
    state: &Connection<E>,
    headers: &HeaderMap,
) -> std::result::Result<(ApiCaller, [u8; 32]), StatusCode> {
    let authorization = one_header(headers, "authorization")?;
    if let Some(guard) = &state.guard {
        guard
            .check(
                authorization,
                one_header(headers, "host")?,
                one_header(headers, "origin")?,
            )
            .map_err(|error| match error {
                rtk_ipc::IpcError::HostRejected | rtk_ipc::IpcError::InvalidLoopbackHost => {
                    StatusCode::MISDIRECTED_REQUEST
                }
                rtk_ipc::IpcError::OriginRejected => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            })?;
    }
    let token = state
        .shared
        .tokens
        .verify_authorization(authorization.ok_or(StatusCode::UNAUTHORIZED)?)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let frontend = match one_header(headers, "origin")? {
        None => None,
        Some(origin) => {
            let source = match &state.guard {
                Some(guard) if origin == format!("http://{}", guard.expected_host()) => {
                    crate::frontend::FrontendSource::SignedLocalBundle(
                        guard
                            .expected_host()
                            .parse()
                            .map_err(|_| StatusCode::BAD_REQUEST)?,
                    )
                }
                _ => crate::frontend::FrontendSource::HostOrigin,
            };
            Some(crate::frontend::classify_frontend(source).map_err(|_| StatusCode::FORBIDDEN)?)
        }
    };
    let caller = ApiCaller {
        uid: state.shared.uid,
        token,
        frontend,
    };
    // The token's registry ID may be reused after a restart. Bind staging to the actual
    // authenticated credential without retaining it; scheme capitalization is immaterial.
    let credential = authorization
        .ok_or(StatusCode::UNAUTHORIZED)?
        .get(7..)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded = zeroize::Zeroizing::new(
        [caller.uid.to_be_bytes().as_slice(), credential.as_bytes()].concat(),
    );
    let scope = rtk_crypto::sha256(&encoded);
    Ok((caller, scope))
}
async fn document<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    if let Err(status) = authorize(&state, request.headers()) {
        return status.into_response();
    }
    json_response(rtk_api::openapi())
}

/// Construct a validated reported response without replacing the exact outcome string. A
/// ceremony refusal must name its proposal; an overload must name a retry delay.
pub fn reported(
    operation: OperationId,
    outcome: Outcome,
    proposal: Option<rtk_types::ProposalId>,
    reason: Option<&str>,
) -> Result<Value> {
    let value = serde_json::json!({
        "operation": operation, "schema": operation.spec().schema_id(),
        "reply": { "status": "reported", "outcome": outcome,
            "result": null, "proposal_id": proposal,
            "retry_after": if outcome == Outcome::Overloaded { Some(rtk_types::DurationMs::from_millis(100)) } else { None },
            "reason": reason }
    });
    validate(operation, &value)?;
    Ok(value)
}
pub fn completed<T: serde::Serialize>(operation: OperationId, result: T) -> Result<Value> {
    let result =
        serde_json::to_value(result).map_err(|_| Error::malformed("API result serialization"))?;
    let value = serde_json::json!({ "operation": operation, "schema": operation.spec().schema_id(), "reply": { "status": "completed", "result": result } });
    validate(operation, &value)?;
    Ok(value)
}
fn validate(operation: OperationId, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::malformed("API response"))?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(Error::malformed("API response size"));
    }
    operation
        .spec()
        .validate_response(&bytes)
        .map_err(|_| Error::malformed("API response contract"))
}
fn json_response(value: Value) -> Response {
    match serde_json::to_vec(&value) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn execute<E: ApiExecutor>(
    state: &Connection<E>,
    caller: (ApiCaller, [u8; 32]),
    request: rtk_api::Request,
) -> Result<Value> {
    let id = request.operation();
    let (caller, scope) = caller;
    let result = tokio::time::timeout(
        REQUEST_DEADLINE,
        CALLER.scope(
            caller,
            TRANSFER_SCOPE.scope(scope, state.shared.executor.execute(caller, request)),
        ),
    )
    .await;
    let value = match result {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => reported(id, error.outcome(), None, None)?,
        Err(_) => reported(id, Outcome::TimedOut, None, None)?,
    };
    validate(id, &value)?;
    Ok(value)
}
async fn operation<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let caller = match authorize(&state, request.headers()) {
        Ok(caller) => caller,
        Err(status) => return status.into_response(),
    };
    let spec = match rtk_api::operation(&name) {
        Ok(spec) => spec,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let watch = spec.streaming
        && request
            .headers()
            .get(header::ACCEPT)
            .is_some_and(|accept| accept == "text/event-stream");
    if request
        .headers()
        .get(header::CONTENT_TYPE)
        .is_none_or(|value| {
            value.to_str().ok().is_none_or(|value| {
                value
                    .split(';')
                    .next()
                    .is_none_or(|v| v.trim() != "application/json")
            })
        })
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let bytes = match tokio::time::timeout(
        REQUEST_DEADLINE,
        to_bytes(request.into_body(), MAX_JSON_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let request = match spec.decode_request(&bytes) {
        Ok(request) => request,
        Err(error) if matches!(error.outcome(), Outcome::BoundViolated { .. }) => {
            return match reported(spec.id, error.outcome(), None, None) {
                Ok(value) => json_response(value),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
        }
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    // A token may have been revoked while a slow client was uploading its body.
    if !state.shared.tokens.is_active(caller.0.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let changes = state.shared.executor.changes();
    let value = match execute(&state, caller, request).await {
        Ok(value) => value,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !watch {
        return json_response(value);
    }
    let events = stream::unfold(
        (state, changes, Some(value), bytes, caller, false),
        move |(state, mut changes, initial, arguments, caller, ended)| async move {
            if ended {
                return None;
            }
            let value = if let Some(value) = initial {
                Ok(Some(value))
            } else {
                tokio::select! {
                    _ = state.shared.shutdown.cancelled() => Ok(None),
                    changed = changes.changed() => {
                        if changed.is_err() { Ok(None) } else if state.shared.tokens.is_active(caller.0.token) {
                            match spec.decode_request(&arguments) {
                                Ok(request) => execute(&state, caller, request).await.map(Some),
                                Err(_) => Err(Error::malformed("SSE request contract")),
                            }
                        } else { Ok(None) }
                    },
                    _ = tokio::time::sleep(STREAM_HEARTBEAT) => {
                        if state.shared.tokens.is_active(caller.0.token) {
                            return Some((Ok::<_, Error>(Bytes::from_static(b": keepalive\n\n")), (state, changes, None, arguments, caller, false)));
                        }
                        Ok(None)
                    }
                }
            };
            let (event, ended) = match value {
                Ok(Some(value)) => (sse_frame(value), false),
                Ok(None) => (Ok(Bytes::from_static(rtk_api::SSE_END.as_bytes())), true),
                Err(error) => (Err(error), true),
            };
            Some((event, (state, changes, None, arguments, caller, ended)))
        },
    );
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(events),
    )
        .into_response()
}

fn sse_frame(value: Value) -> Result<Bytes> {
    let response: rtk_api::dto::Response<Value> =
        serde_json::from_value(value).map_err(|_| Error::malformed("SSE response contract"))?;
    rtk_api::encode_sse_response(&response)
        .map(Bytes::from)
        .map_err(|_| Error::malformed("SSE event bounds or contract"))
}
