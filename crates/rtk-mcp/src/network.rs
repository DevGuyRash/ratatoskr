//! PRD §§4.8, 17.2 and 17.5. Streamable HTTP, legacy HTTP+SSE
//! and WebSocket bindings. All network transports share one grant and dispatcher.
use super::{
    Access, CURRENT, MAX_RPC_BYTES, McpServer, RpcRequest, access::Scope, shutdown_signal,
};
use bytes::Bytes;
use futures::{SinkExt, StreamExt, stream};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{
    BodyExt, Full, LengthLimitError, Limited, StreamBody, combinators::UnsyncBoxBody,
};
use hyper::{
    body::{Frame, Incoming},
    server::conn::http1,
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rtk_crypto::{OsRng, rand_core::RngCore};
use rtk_env::{Clock, SystemClock};
use rtk_net::tls::TlsIdentity;
use serde_json::{Value, json};
use std::{
    collections::HashMap, convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Mutex, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::server::create_response_with_body,
        protocol::{Role, WebSocketConfig},
    },
};
use zeroize::Zeroizing;

type Body = UnsyncBoxBody<Bytes, Infallible>;
type Reply = Response<Body>;
const METADATA: &str = "/.well-known/oauth-protected-resource/mcp";
const MAX_CONNECTIONS: usize = 64;
const INPUT_TIMEOUT: Duration = Duration::from_secs(10);

/// The OAuth credential is never forwarded to the local API. Without explicit
/// scopes, network access is restricted to discovery and protocol operations.
pub struct Network {
    server: McpServer,
    access: Access,
    sessions: Mutex<HashMap<String, LegacySession>>,
}

struct LegacySession {
    opening: Arc<Scope>,
    tx: mpsc::Sender<(RpcRequest, McpServer)>,
}

impl Network {
    pub fn new(server: McpServer, access: Access) -> Self {
        Self {
            server,
            access,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn scoped(&self, scope: Arc<Scope>) -> McpServer {
        let mut server = self.server.clone();
        server.scope = Some(scope);
        server
    }

    pub async fn serve(self, listener: TcpListener, tls: Option<TlsIdentity>) -> io::Result<()> {
        let address = listener.local_addr()?;
        if self.access.remote().is_none() {
            require_loopback(address)?;
        } else if tls.is_none() {
            return Err(io::Error::other("OAuth resource servers require HTTPS"));
        }
        let tls = tls
            .map(|id| {
                rtk_net::tls::server_config(&id, None, Arc::new(SystemClock))
                    .map(TlsAcceptor::from)
                    .map_err(io::Error::other)
            })
            .transpose()?;
        let edge = Arc::new(self);
        let mut tasks = JoinSet::new();
        let stop = shutdown_signal();
        tokio::pin!(stop);
        let result = loop {
            tokio::select! {
                _ = &mut stop => break Ok(()),
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = listener.accept() => {
                    let (socket, _) = match accepted {
                        Ok(value) => value,
                        Err(e) if rtk_net::retryable_accept(&e) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                        Err(e) => break Err(e),
                    };
                    if tasks.len() >= MAX_CONNECTIONS { continue; }
                    let edge = edge.clone();
                    let tls = tls.clone();
                    tasks.spawn(async move {
                        if let Some(tls) = tls {
                            if let Ok(Ok(stream)) = timeout(INPUT_TIMEOUT, tls.accept(socket)).await {
                                edge.connection(stream, address, true).await;
                            }
                        } else {
                            edge.connection(socket, address, false).await;
                        }
                    });
                },
            }
        };
        tasks.shutdown().await;
        result
    }

    async fn connection<S>(self: Arc<Self>, socket: S, address: SocketAddr, secure: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (upgrade, mut upgraded) = mpsc::channel(1);
        let edge = self.clone();
        let service = service_fn(move |request| {
            let edge = edge.clone();
            let upgrade = upgrade.clone();
            async move {
                let mut reply = edge.request(request, address, secure, upgrade).await;
                reply.headers_mut().insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("no-store"),
                );
                if secure {
                    rtk_net::tls::insert_hsts(reply.headers_mut());
                }
                Ok::<_, Infallible>(reply)
            }
        });
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(INPUT_TIMEOUT)
            .max_buf_size(32 * 1024);
        let connection = builder
            .serve_connection(TokioIo::new(socket), service)
            .with_upgrades();
        let _ = timeout(Duration::from_secs(1800), async {
            if connection.await.is_ok()
                && let Ok((upgrade, scope)) = upgraded.try_recv()
                && let Ok(socket) = upgrade.await
            {
                self.websocket(socket, scope).await;
            }
        })
        .await;
    }

    fn challenge(&self, status: StatusCode) -> Reply {
        let mut reply = empty(status);
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            let mut fields = Vec::new();
            if let Some((resource, _)) = self.access.remote() {
                fields.push(format!(
                    r#"resource_metadata="{}{METADATA}""#,
                    resource.origin().ascii_serialization()
                ));
            }
            if status == StatusCode::FORBIDDEN {
                fields.push(r#"error="insufficient_scope""#.to_owned());
                let scopes = self
                    .access
                    .tools
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                if !scopes.is_empty() {
                    fields.push(format!(r#"scope="{scopes}""#));
                }
            }
            let challenge = if fields.is_empty() {
                "Bearer".to_owned()
            } else {
                format!("Bearer {}", fields.join(", "))
            };
            if let Ok(value) = header::HeaderValue::from_str(&challenge) {
                reply.headers_mut().insert(header::WWW_AUTHENTICATE, value);
            }
        }
        reply
    }

    async fn request(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        address: SocketAddr,
        secure: bool,
        upgrade: mpsc::Sender<(OnUpgrade, Arc<Scope>)>,
    ) -> Reply {
        let path = request.uri().path();
        let headers = request.headers();
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");
        let remote = self.access.remote();
        let host_ok = match remote {
            Some((url, _)) => {
                secure
                    && host.eq_ignore_ascii_case(
                        &url[url::Position::BeforeHost..url::Position::AfterPort],
                    )
            }
            None => host == address.to_string() || host == format!("localhost:{}", address.port()),
        };
        let origin_ok = match remote {
            Some((url, _)) => headers
                .get_all(header::ORIGIN)
                .iter()
                .all(|o| o.as_bytes() == url.origin().ascii_serialization().as_bytes()),
            None => !headers.contains_key(header::ORIGIN),
        };
        if !host_ok
            || !origin_ok
            || headers.get_all(header::HOST).iter().count() != 1
            || headers.get_all(header::ORIGIN).iter().count() > 1
        {
            return empty(StatusCode::FORBIDDEN);
        }
        if path == METADATA
            && request.method() == Method::GET
            && let Some((resource, issuer)) = remote
        {
            return json_reply(
                json!({"resource":resource.as_str(), "authorization_servers":[issuer],
                "scopes_supported":self.access.tools,"bearer_methods_supported":["header"]}),
            );
        }
        let method = match path {
            "/mcp" | "/" | "/messages" => Method::POST,
            "/sse" | "/ws" => Method::GET,
            _ => return empty(StatusCode::NOT_FOUND),
        };
        if request.method() != method {
            let mut reply = empty(StatusCode::METHOD_NOT_ALLOWED);
            reply.headers_mut().insert(
                header::ALLOW,
                if method == Method::POST {
                    header::HeaderValue::from_static("POST")
                } else {
                    header::HeaderValue::from_static("GET")
                },
            );
            return reply;
        }
        let scope = match self.access.authenticate(headers, path == "/ws").await {
            Ok(scope) => scope,
            Err(status) => return self.challenge(status),
        };
        if path == "/ws" {
            let Ok(mut response) = create_response_with_body(&request, || body(Bytes::new()))
            else {
                return empty(StatusCode::BAD_REQUEST);
            };
            if headers.contains_key(header::SEC_WEBSOCKET_PROTOCOL) {
                let mcp = headers
                    .get_all(header::SEC_WEBSOCKET_PROTOCOL)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|v| v.split(',').any(|p| p.trim() == "mcp"));
                if !mcp {
                    return empty(StatusCode::BAD_REQUEST);
                }
                response.headers_mut().insert(
                    header::SEC_WEBSOCKET_PROTOCOL,
                    header::HeaderValue::from_static("mcp"),
                );
            }
            if upgrade
                .try_send((hyper::upgrade::on(&mut request), scope))
                .is_err()
            {
                return empty(StatusCode::SERVICE_UNAVAILABLE);
            }
            return response;
        }
        if path == "/sse" {
            return self.open_events(scope).await;
        }
        if headers.get(header::CONTENT_TYPE).is_some_and(|h| {
            !h.to_str()
                .ok()
                .and_then(|s| s.split(';').next())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        if headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .is_some_and(|n| n > MAX_RPC_BYTES as u64)
        {
            return empty(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let (parts, incoming) = request.into_parts();
        let bytes = match timeout(
            INPUT_TIMEOUT,
            Limited::new(incoming, MAX_RPC_BYTES).collect(),
        )
        .await
        {
            Ok(Ok(value)) => value.to_bytes(),
            Ok(Err(e)) if e.is::<LengthLimitError>() => {
                return empty(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Ok(Err(_)) => return empty(StatusCode::BAD_REQUEST),
            Err(_) => return empty(StatusCode::REQUEST_TIMEOUT),
        };
        if scope.expires.is_some_and(|end| end <= SystemClock.now()) {
            return empty(StatusCode::UNAUTHORIZED);
        }
        let request = match super::parse_request(&bytes) {
            Ok(rpc) => rpc,
            Err(message) => {
                return json_error(StatusCode::BAD_REQUEST, super::parse_error(message));
            }
        };
        drop(bytes);
        if let Some(reply) = check_metadata(&parts.headers, &request) {
            return reply;
        }
        if request.method == "tools/call"
            && !scope.tools.is_empty()
            && !request.params["name"]
                .as_str()
                .is_some_and(|name| scope.permits(name))
        {
            return self.challenge(StatusCode::FORBIDDEN);
        }
        if parts.uri.path() == "/messages" {
            let Some(id) = parts
                .uri
                .query()
                .and_then(|q| q.strip_prefix("session_id="))
            else {
                return empty(StatusCode::BAD_REQUEST);
            };
            let sessions = self.sessions.lock().await;
            let Some(session) = sessions
                .get(id)
                .filter(|session| session.opening.binding == scope.binding)
            else {
                return empty(StatusCode::NOT_FOUND);
            };
            let Ok(narrowed) = session.opening.narrowed(&scope) else {
                return self.challenge(StatusCode::FORBIDDEN);
            };
            return empty(
                match session.tx.try_send((request, self.scoped(narrowed))) {
                    Ok(()) => StatusCode::ACCEPTED,
                    Err(mpsc::error::TrySendError::Full(_)) => StatusCode::TOO_MANY_REQUESTS,
                    Err(mpsc::error::TrySendError::Closed(_)) => StatusCode::NOT_FOUND,
                },
            );
        }
        let wants_events = parts
            .headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|mime| {
                mime.split(';')
                    .next()
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/event-stream"))
            });
        let server = self.scoped(scope.clone());
        if wants_events && request.id.is_some() {
            return events(server.messages(Ok(request)).map(Ok), None);
        }
        match server.respond(Ok(request), None).await {
            Some(value) => json_reply(value),
            None => empty(StatusCode::ACCEPTED),
        }
    }

    async fn open_events(self: Arc<Self>, scope: Arc<Scope>) -> Reply {
        let mut id = [0u8; 24];
        if OsRng.try_fill_bytes(&mut id).is_err() {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        }
        let id = data_encoding::HEXLOWER.encode(&id);
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, session| !session.tx.is_closed());
        if sessions.len() >= MAX_CONNECTIONS / 2 {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        }
        let (tx, rx) = mpsc::channel(8);
        sessions.insert(
            id.clone(),
            LegacySession {
                opening: scope.clone(),
                tx,
            },
        );
        drop(sessions);
        let incoming = stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|message| (Ok(Ok(message)), rx))
        });
        let replies = McpServer::dialogue(incoming, Some(scope.remaining()));
        events(replies, Some(id))
    }

    async fn websocket(&self, socket: hyper::upgrade::Upgraded, scope: Arc<Scope>) {
        let config = WebSocketConfig::default()
            .read_buffer_size(rtk_net::WEBSOCKET_READ_BUFFER_BYTES)
            .max_frame_size(Some(MAX_RPC_BYTES))
            .max_message_size(Some(MAX_RPC_BYTES));
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(socket), Role::Server, Some(config))
                .await;
        let (mut writer, reader) = socket.split();
        let lifetime = scope.remaining();
        let server = self.scoped(scope);
        let input = reader
            .take_while(|m| {
                std::future::ready(matches!(
                    m,
                    Ok(Message::Text(_) | Message::Ping(_) | Message::Pong(_))
                ))
            })
            .filter_map(move |message| {
                std::future::ready(match message {
                    Ok(Message::Text(text)) => Some(Ok(
                        super::parse_request(text.as_bytes()).map(|rpc| (rpc, server.clone()))
                    )),
                    _ => None,
                })
            });
        let replies = McpServer::dialogue(input, Some(lifetime));
        tokio::pin!(replies);
        while let Some(Ok(reply)) = replies.next().await {
            if writer
                .send(Message::Text(reply.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = writer.close().await;
    }
}

fn events(
    replies: impl futures::Stream<Item = io::Result<Value>> + Send + 'static,
    id: Option<String>,
) -> Reply {
    let endpoint = id.map(|id| {
        Bytes::from(format!(
            "event: endpoint\ndata: /messages?session_id={id}\n\n"
        ))
    });
    let stream = stream::iter(endpoint)
        .chain(replies.filter_map(|value| std::future::ready(value.ok().map(|v| event(&v)))))
        .map(|bytes| Ok::<_, Infallible>(Frame::data(bytes)));
    let mut response = Response::new(StreamBody::new(stream).boxed_unsync());
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/event-stream"),
    );
    response
}

fn check_metadata(headers: &http::HeaderMap, rpc: &RpcRequest) -> Option<Reply> {
    let field = |name: &str| headers.get(name).and_then(|h| h.to_str().ok());
    let version = field("mcp-protocol-version");
    if let Some(v) = version.or(rpc.version())
        && !super::supported(v)
    {
        return Some(json_error(
            StatusCode::BAD_REQUEST,
            super::unsupported(rpc.id.clone(), v),
        ));
    }
    if let Some(error) = rpc.invalid_metadata() {
        return Some(json_error(StatusCode::BAD_REQUEST, error));
    }
    let modern = version == Some(CURRENT) || rpc.version() == Some(CURRENT);
    let mismatch = |name: &str, value: Option<&str>| {
        let Some(header) = field(name) else {
            return modern || headers.contains_key(name);
        };
        if headers.get_all(name).iter().count() != 1 {
            return true;
        }
        if name == "mcp-name"
            && let Some(encoded) = header
                .strip_prefix("=?base64?")
                .and_then(|v| v.strip_suffix("?="))
        {
            return !data_encoding::BASE64
                .decode(encoded.as_bytes())
                .is_ok_and(|v| Some(v.as_slice()) == value.map(str::as_bytes));
        }
        Some(header) != value
    };
    if (modern || rpc.version().is_some()) && mismatch("mcp-protocol-version", rpc.version())
        || headers.contains_key("mcp-protocol-version") && version.is_none()
        || mismatch("mcp-method", Some(&rpc.method))
        || rpc.method == "tools/call" && mismatch("mcp-name", rpc.params["name"].as_str())
    {
        return Some(json_error(
            StatusCode::BAD_REQUEST,
            super::rpc_error(rpc.id.clone(), -32020, "Header mismatch"),
        ));
    }
    if modern
        && !matches!(
            rpc.method.as_str(),
            "server/discover" | "ping" | "tools/list" | "tools/call"
        )
        && rpc.id.is_some()
    {
        return Some(json_error(
            StatusCode::NOT_FOUND,
            super::rpc_error(rpc.id.clone(), -32601, "method not found"),
        ));
    }
    None
}

fn json_error(code: StatusCode, value: Value) -> Reply {
    let mut reply = json_reply(value);
    *reply.status_mut() = code;
    reply
}

fn event(value: &Value) -> Bytes {
    Bytes::from(format!("event: message\ndata: {value}\n\n"))
}

fn body(bytes: Bytes) -> Body {
    Full::new(bytes).boxed_unsync()
}

fn empty(code: StatusCode) -> Reply {
    let mut reply = Response::new(body(Bytes::new()));
    *reply.status_mut() = code;
    reply
}

fn json_reply(value: Value) -> Reply {
    let mut reply = Response::new(body(Bytes::from(value.to_string())));
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    reply
}

fn require_loopback(listen: SocketAddr) -> io::Result<()> {
    if !listen.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTP MCP must listen on a loopback address",
        ));
    }
    Ok(())
}

pub async fn bind_http(listen: SocketAddr) -> io::Result<TcpListener> {
    require_loopback(listen)?;
    TcpListener::bind(listen).await
}

/// Compatibility entry point for discovery-only listeners.
pub async fn run_http(
    listener: TcpListener,
    oauth_token: Option<Zeroizing<String>>,
) -> io::Result<()> {
    let token = oauth_token.ok_or_else(|| io::Error::other("missing MCP OAuth token"))?;
    Network::new(McpServer::new(None), Access::local(token, vec![], None)?)
        .serve(listener, None)
        .await
}
