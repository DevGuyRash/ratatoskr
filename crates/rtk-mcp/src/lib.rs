//! MCP adapter over the `rtk-api` operation catalogue (PRD §4.8, §17.2 and §17.5).
//!
//! The server implements the bounded JSON-RPC MCP transport at the edge and forwards each tool
//! call through the same local API contract as `rtk`. It does not evaluate rights, attenuation,
//! OAuth scopes or domain state; those decisions remain in the daemon and custodian.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{Method, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rtk_api::operation_for_tool;
use rtk_cli::{
    DaemonLease, SurfaceClient, SurfaceError, authorization_from_environment,
    daemon_state_for_socket, expected_uid_from_environment, reported, socket_from_environment,
};
use rtk_types::{HasOutcome, Outcome};
use serde_json::{Value, json};
use std::{convert::Infallible, path::Path, sync::OnceLock, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use zeroize::Zeroizing;

const MAX_RPC_BYTES: usize = rtk_api::dto::MAX_JSON_BYTES;

/// A JSON-RPC request/notification accepted by the MCP edge.
#[derive(Clone, Debug)]
struct RpcRequest {
    id: Option<Value>,
    method: String,
    params: Value,
}

/// MCP server state. `client` is optional so tool discovery remains useful while a daemon is
/// down; a call then returns the same typed `target-unavailable` envelope as the CLI.
#[derive(Clone)]
pub struct McpServer {
    client: Option<SurfaceClient>,
}

impl McpServer {
    pub fn new(client: Option<SurfaceClient>) -> Self {
        Self { client }
    }

    /// Handle one JSON-RPC message. Notifications intentionally produce no response.
    pub async fn handle(&self, message: &[u8]) -> Option<Value> {
        self.handle_with_progress(message, async |_| Ok(())).await
    }

    /// Deliver MCP progress notifications for a client's explicit progress token. Streaming tool
    /// responses also remain in the final bounded result, including partial data on timeout.
    pub async fn handle_with_progress<F>(&self, message: &[u8], mut progress: F) -> Option<Value>
    where
        F: AsyncFnMut(Value) -> Result<(), SurfaceError>,
    {
        let request = match parse_request(message) {
            Ok(request) => request,
            Err(error) => return Some(rpc_error(None, -32_700, error)),
        };
        request.id.as_ref()?;
        let id = request.id.clone();
        let result = match request.method.as_str() {
            "initialize" => Ok(initialize_result()),
            "notifications/initialized" => return None,
            "ping" => Ok(json!({})),
            "tools/list" => Ok(tools_result()),
            "tools/call" => self.call_tool(&request.params, &mut progress).await,
            _ => Err((-32_601, "method not found".to_owned())),
        };
        Some(match result {
            Ok(result) => rpc_result(id, result),
            Err((code, message)) => rpc_error(id, code, message),
        })
    }

    async fn call_tool<F>(&self, params: &Value, progress: &mut F) -> Result<Value, (i64, String)>
    where
        F: AsyncFnMut(Value) -> Result<(), SurfaceError>,
    {
        let (spec, bytes) = tool_arguments(params)?;
        if let Err(error) = spec.decode_request(&bytes) {
            let value = reported(spec.id, error.outcome(), Some("tool arguments"));
            return Ok(tool_result(value));
        }
        let value = if let Some(outcome) = spec.build_refusal() {
            reported(spec.id, outcome, spec.build_refusal_reason())
        } else {
            match &self.client {
                Some(client) if spec.streaming => {
                    let mut values = Vec::new();
                    let mut size = 0_usize;
                    let token = params
                        .get("_meta")
                        .and_then(|meta| meta.get("progressToken"))
                        .filter(|token| token.is_string() || token.is_number());
                    let result = tokio::time::timeout(Duration::from_secs(60), client
                        .call_stream_to(spec, &bytes, Duration::from_secs(60), async |body| {
                            if body.len() > MAX_RPC_BYTES.saturating_sub(size) {
                                return Err(SurfaceError::OutcomeUnknown);
                            }
                            size += body.len();
                            let value: Value = serde_json::from_slice(body)
                                .map_err(|_| SurfaceError::OutcomeUnknown)?;
                            if let Some(token) = token {
                                progress(json!({
                                    "jsonrpc": "2.0", "method": "notifications/progress",
                                    "params": {"progressToken": token, "progress": values.len() + 1,
                                        "message": serde_json::to_string(&value).map_err(|_| SurfaceError::OutcomeUnknown)?}
                                })).await?;
                            }
                            values.push(value);
                            Ok(())
                        }))
                        .await.unwrap_or(Err(SurfaceError::TimedOut));
                    match result {
                        Ok(()) => return Ok(tool_results(values)),
                        Err(error) if !values.is_empty() => {
                            values.push(reported(spec.id, error.outcome(), Some("local stream")));
                            return Ok(tool_results(values));
                        }
                        Err(error) => reported(spec.id, error.outcome(), Some("local client")),
                    }
                }
                Some(client) => match client.call(spec, &bytes, Duration::from_secs(60)).await {
                    Ok(bytes) => serde_json::from_slice(&bytes)
                        .map_err(|_| (-32_700, "invalid daemon response".to_owned()))?,
                    Err(error) => reported(spec.id, error.outcome(), Some("local client")),
                },
                None => reported(
                    spec.id,
                    Outcome::PolicyDenied,
                    Some("local API token is not configured"),
                ),
            }
        };
        Ok(tool_result(value))
    }
}

fn tool_arguments(
    params: &Value,
) -> Result<(&'static rtk_api::OperationSpec, Vec<u8>), (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32_602, "tools/call requires a tool name".to_owned()))?;
    let spec = operation_for_tool(name).map_err(|_| (-32_602, "unknown tool".to_owned()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return Err((-32_602, "tool arguments must be an object".to_owned()));
    }
    let bytes = serde_json::to_vec(&arguments)
        .map_err(|_| (-32_602, "invalid tool arguments".to_owned()))?;
    Ok((spec, bytes))
}

fn handle_http(message: &[u8]) -> Option<Value> {
    let request = match parse_request(message) {
        Ok(request) => request,
        Err(error) => return Some(rpc_error(None, -32_700, error)),
    };
    request.id.as_ref()?;
    let result = match request.method.as_str() {
        "initialize" => Ok(initialize_result()),
        "notifications/initialized" => return None,
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools_result()),
        "tools/call" => tool_arguments(&request.params).map(|(spec, bytes)| {
            let value = match spec.decode_request(&bytes) {
                Err(error) => reported(spec.id, error.outcome(), Some("tool arguments")),
                Ok(_) => reported(
                    spec.id,
                    Outcome::CapabilityAbsent,
                    Some("MCP capability attenuation is unavailable"),
                ),
            };
            tool_result(value)
        }),
        _ => Err((-32_601, "method not found".to_owned())),
    };
    Some(match result {
        Ok(result) => rpc_result(request.id, result),
        Err((code, message)) => rpc_error(request.id, code, message),
    })
}

fn parse_request(bytes: &[u8]) -> Result<RpcRequest, String> {
    if bytes.len() > MAX_RPC_BYTES {
        return Err("message too large".to_owned());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "invalid JSON".to_owned())?;
    let object = value
        .as_object()
        .ok_or_else(|| "request must be an object".to_owned())?;
    let jsonrpc = object.get("jsonrpc").and_then(Value::as_str);
    if jsonrpc != Some("2.0") {
        return Err("jsonrpc must be 2.0".to_owned());
    }
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| "method is required".to_owned())?;
    let id = object.get("id").cloned();
    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    Ok(RpcRequest {
        id,
        method: method.to_owned(),
        params,
    })
}

fn rpc_result(id: Option<Value>, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn rpc_error(id: Option<Value>, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message.into()}})
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": "2025-06-18",
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "rtk-mcp", "version": env!("CARGO_PKG_VERSION")},
    })
}

fn tools_result() -> Value {
    static TOOLS: OnceLock<Value> = OnceLock::new();
    TOOLS
        .get_or_init(|| json!({"tools": rtk_api::mcp_tools()}))
        .clone()
}

fn tool_result(value: Value) -> Value {
    let is_error = value
        .get("reply")
        .and_then(|reply| reply.get("outcome"))
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<Outcome>().ok())
        .is_some_and(|outcome| {
            let code = rtk_api::outcomes::exit_code(&outcome);
            code != 0 && code != 8
        });
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": value,
        "isError": is_error,
    })
}

fn tool_results(values: Vec<Value>) -> Value {
    let is_error = values.last().is_some_and(|value| {
        value
            .get("reply")
            .and_then(|reply| reply.get("outcome"))
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<Outcome>().ok())
            .is_some_and(|outcome| {
                let code = rtk_api::outcomes::exit_code(&outcome);
                code != 0 && code != 8
            })
    });
    let content = values
        .iter()
        .map(|value| {
            json!({
                "type": "text",
                "text": serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned())
            })
        })
        .collect::<Vec<_>>();
    json!({
        "content": content,
        "structuredContent": {"responses": values},
        "isError": is_error,
    })
}

/// Run the stdio adapter with one JSON-RPC message per line.
pub async fn run_stdio(server: McpServer) -> std::io::Result<()> {
    let input = BufReader::new(tokio::io::stdin());
    let mut input = input;
    let mut output = tokio::io::BufWriter::new(tokio::io::stdout());
    loop {
        let line = tokio::select! {
            line = read_bounded_line(&mut input) => line?,
            _ = shutdown_signal() => break,
        };
        let Some(line) = line else { break };
        let response = match line {
            Ok(line) => tokio::select! {
                response = server.handle_with_progress(&line, async |progress| {
                    write_stdio_message(&mut output, &progress).await.map_err(|_| SurfaceError::OutcomeUnknown)
                }) => response,
                _ = shutdown_signal() => break,
            },
            Err(error) => Some(rpc_error(None, -32_700, error)),
        };
        if let Some(response) = response {
            tokio::select! {
                written = write_stdio_message(&mut output, &response) => written?,
                _ = shutdown_signal() => break,
            }
        }
    }
    Ok(())
}

async fn write_stdio_message(
    output: &mut tokio::io::BufWriter<tokio::io::Stdout>,
    value: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    output.write_all(&body).await?;
    output.write_all(b"\n").await?;
    output.flush().await
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut interrupt) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        else {
            return;
        };
        let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            return;
        };
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await;
    }
}

/// Bind the HTTP MCP edge on a loopback address. OAuth is checked before JSON parsing; local API
/// peer credentials and its bearer token remain a separate, mandatory hop.
pub async fn bind_http(listen: std::net::SocketAddr) -> std::io::Result<TcpListener> {
    if !listen.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "HTTP MCP must listen on a loopback address",
        ));
    }
    TcpListener::bind(listen).await
}

/// Run the HTTP MCP edge on an already bound listener. Keeping the listener as an input lets the
/// process boundary and its per-connection failure behavior be exercised without another bind.
pub async fn run_http(
    listener: TcpListener,
    oauth_token: Option<Zeroizing<String>>,
) -> std::io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "HTTP MCP must listen on a loopback address",
        ));
    }
    let host = listener.local_addr()?.to_string();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_result) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if tasks.len() >= 64 {
                    // Keep accepting at the listener while the bounded connection set is full.
                    // Dropping the newest socket avoids turning 64 slow peers into listener-wide
                    // backpressure; each accepted connection is still subject to its own header
                    // and absolute deadlines below.
                    continue;
                }
                let token = oauth_token.clone();
                let host = host.clone();
                tasks.spawn(async move {
                    serve_http_connection(stream, token, host).await
                });
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = shutdown_signal() => break,
        }
    }
    tasks.shutdown().await;
    Ok(())
}

async fn serve_http_connection(
    stream: TcpStream,
    oauth_token: Option<Zeroizing<String>>,
    expected_host: String,
) -> std::io::Result<()> {
    let service = service_fn(move |request: Request<Incoming>| {
        let token = oauth_token.clone();
        let expected_host = expected_host.clone();
        async move { Ok::<_, Infallible>(http_request(request, token, &expected_host).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(32 * 1024);
    match tokio::time::timeout(
        Duration::from_secs(30),
        builder.serve_connection(TokioIo::new(stream), service),
    )
    .await
    {
        Ok(Ok(())) | Err(_) => Ok(()),
        Ok(Err(error)) => Err(std::io::Error::other(error)),
    }
}

async fn http_request(
    request: Request<Incoming>,
    oauth_token: Option<Zeroizing<String>>,
    expected_host: &str,
) -> http::Response<Full<Bytes>> {
    if !matches!(request.uri().path(), "/" | "/mcp") {
        return http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    let host_ok = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected_host);
    if !host_ok || request.headers().contains_key(header::ORIGIN) {
        return http::Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    if request.method() != Method::POST {
        return http::Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "POST")
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    let authorized = match (
        oauth_token.as_ref(),
        request.headers().get(header::AUTHORIZATION),
    ) {
        (Some(expected), Some(actual)) => {
            constant_time_equal(actual.as_bytes(), expected.as_bytes())
        }
        _ => false,
    };
    if !authorized {
        return http::Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::WWW_AUTHENTICATE, "Bearer")
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > MAX_RPC_BYTES)
    {
        return http::Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    let mut body = Vec::new();
    let mut incoming = Limited::new(request.into_body(), MAX_RPC_BYTES);
    while let Some(frame) = incoming.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(error) if error.downcast_ref::<LengthLimitError>().is_some() => {
                return http::Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Full::new(Bytes::new()))
                    .expect("static HTTP response");
            }
            Err(_) => {
                return http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::new()))
                    .expect("static HTTP response");
            }
        };
        if let Ok(data) = frame.into_data() {
            if data.len() > MAX_RPC_BYTES.saturating_sub(body.len()) {
                return http::Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Full::new(Bytes::new()))
                    .expect("static HTTP response");
            }
            body.extend_from_slice(&data);
        }
    }
    let body = Bytes::from(body);
    let response = handle_http(&body);
    match response {
        Some(value) => match serde_json::to_vec(&value) {
            Ok(bytes) => http::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(bytes)))
                .expect("static HTTP response"),
            Err(_) => http::Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::new()))
                .expect("static HTTP response"),
        },
        None => http::Response::builder()
            .status(StatusCode::ACCEPTED)
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response"),
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        difference |= (left.get(index).copied().unwrap_or_default() as usize)
            ^ right.get(index).copied().unwrap_or_default() as usize;
    }
    difference == 0
}

async fn read_bounded_line<R>(reader: &mut R) -> std::io::Result<Option<Result<Vec<u8>, String>>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    let mut too_large = false;
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            if line.is_empty() && !too_large {
                return Ok(None);
            }
            break;
        }
        if let Some(newline) = buffer.iter().position(|byte| *byte == b'\n') {
            if !too_large {
                let content_len = line.len().saturating_add(newline);
                if content_len > MAX_RPC_BYTES {
                    too_large = true;
                } else {
                    line.extend_from_slice(&buffer[..newline]);
                }
            }
            reader.consume(newline + 1);
            break;
        }
        if !too_large {
            let remaining = MAX_RPC_BYTES.saturating_sub(line.len());
            if buffer.len() > remaining {
                too_large = true;
            } else {
                line.extend_from_slice(buffer);
            }
        }
        let consumed = buffer.len();
        reader.consume(consumed);
    }
    if too_large {
        return Ok(Some(Err("message too large".to_owned())));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(Ok(line)))
}

/// Build the local client used by the binary. Tool discovery remains available without it.
pub async fn configured_server(
    state_dir: Option<&Path>,
    start_daemon: bool,
) -> Result<(McpServer, Option<DaemonLease>), SurfaceError> {
    let socket = socket_from_environment(state_dir);
    if let Some(token) = authorization_from_environment() {
        return Ok((
            McpServer::new(Some(SurfaceClient::new(
                socket,
                expected_uid_from_environment(),
                token.as_str().to_owned(),
            ))),
            None,
        ));
    }
    if start_daemon {
        let explicit_socket = std::env::var_os("RTK_API_SOCKET").is_some();
        let state = daemon_state_for_socket(&socket, state_dir, explicit_socket)?;
        let lease = DaemonLease::start(state).await?;
        let client = lease.client().clone();
        return Ok((McpServer::new(Some(client)), Some(lease)));
    }
    Ok((McpServer::new(None), None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn start_http() -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener");
        let address = listener.local_addr().expect("test address");
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await?;
                tokio::spawn(async move {
                    let _ = serve_http_connection(
                        stream,
                        Some(Zeroizing::new("Bearer test".to_owned())),
                        address.to_string(),
                    )
                    .await;
                });
            }
            #[allow(unreachable_code)]
            Ok(())
        });
        (address, task)
    }

    async fn request(address: std::net::SocketAddr, bytes: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).await.expect("HTTP connection");
        let _ = stream.write_all(bytes).await;
        let _ = stream.shutdown().await;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("HTTP response");
        response
    }

    async fn http_request(
        address: std::net::SocketAddr,
        method: Method,
        path: &str,
        host: &str,
        authorization: Option<&str>,
        body: Vec<u8>,
    ) -> hyper::Response<Incoming> {
        let stream = TcpStream::connect(address).await.expect("HTTP connection");
        let (mut sender, driver) = http1::handshake(TokioIo::new(stream))
            .await
            .expect("HTTP handshake");
        tokio::spawn(async move {
            let _ = driver.await;
        });
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", host);
        if let Some(authorization) = authorization {
            builder = builder.header(header::AUTHORIZATION, authorization);
        }
        sender
            .send_request(
                builder
                    .body(Full::new(Bytes::from(body)))
                    .expect("HTTP request"),
            )
            .await
            .expect("HTTP response")
    }

    #[tokio::test]
    async fn http_auth_method_and_garbage_connections_are_bounded() {
        assert!(constant_time_equal(b"Bearer test", b"Bearer test"));
        assert!(!constant_time_equal(b"Bearer test", b"Bearer other"));
        let (address, task) = start_http().await;
        let host = address.to_string();
        let unauthorized =
            http_request(address, Method::POST, "/mcp", &host, None, b"{}".to_vec()).await;
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let _ = unauthorized.into_body().collect().await;
        let method = http_request(address, Method::GET, "/mcp", &host, None, Vec::new()).await;
        assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(method.headers().get(header::ALLOW).unwrap(), "POST");
        let missing =
            http_request(address, Method::POST, "/missing", &host, None, Vec::new()).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let _ = missing.into_body().collect().await;
        let wrong_host = http_request(
            address,
            Method::POST,
            "/mcp",
            "localhost",
            Some("Bearer test"),
            b"{}".to_vec(),
        )
        .await;
        assert!(
            wrong_host.status() == StatusCode::FORBIDDEN,
            "wrong-host response: {}",
            wrong_host.status()
        );
        let origin = {
            let stream = TcpStream::connect(address).await.expect("HTTP connection");
            let (mut sender, driver) = http1::handshake(TokioIo::new(stream))
                .await
                .expect("HTTP handshake");
            tokio::spawn(async move {
                let _ = driver.await;
            });
            sender
                .send_request(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/mcp")
                        .header("Host", &host)
                        .header(header::ORIGIN, "https://example.invalid")
                        .header(header::AUTHORIZATION, "Bearer test")
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .expect("HTTP request"),
                )
                .await
                .expect("HTTP response")
        };
        assert_eq!(origin.status(), StatusCode::FORBIDDEN);
        let _ = origin.into_body().collect().await;
        let garbage = request(address, b"GARBAGE\r\n\r\n").await;
        assert!(String::from_utf8_lossy(&garbage).starts_with("HTTP/1.1 400"));
        let valid = http_request(
            address,
            Method::POST,
            "/mcp",
            &host,
            Some("Bearer test"),
            br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#.to_vec(),
        )
        .await;
        assert_eq!(valid.status(), StatusCode::OK);
        let call = http_request(
            address,
            Method::POST,
            "/mcp",
            &host,
            Some("Bearer test"),
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"daemon_status","arguments":{}}}"#.to_vec(),
        )
        .await;
        assert_eq!(call.status(), StatusCode::OK);
        let call_body = call.into_body().collect().await.unwrap().to_bytes();
        let call: Value = serde_json::from_slice(&call_body).unwrap();
        assert_eq!(
            call["result"]["structuredContent"]["reply"]["outcome"],
            "capability-absent"
        );
        task.abort();
    }

    #[tokio::test]
    async fn run_http_keeps_accepting_after_a_connection_error() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener");
        let address = listener.local_addr().expect("test address");
        let task = tokio::spawn(run_http(
            listener,
            Some(Zeroizing::new("Bearer test".to_owned())),
        ));
        let garbage = request(address, b"GARBAGE\r\n\r\n").await;
        assert!(String::from_utf8_lossy(&garbage).starts_with("HTTP/1.1 400"));
        assert!(!task.is_finished());
        let valid = http_request(
            address,
            Method::POST,
            "/mcp",
            &address.to_string(),
            Some("Bearer test"),
            br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#.to_vec(),
        )
        .await;
        assert_eq!(valid.status(), StatusCode::OK);
        task.abort();
    }

    #[tokio::test]
    async fn http_rejects_oversized_messages_before_dispatch() {
        let (address, task) = start_http().await;
        let body = vec![b'x'; MAX_RPC_BYTES + 1];
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test\r\nContent-Length: {}\r\n\r\n",
            address,
            body.len()
        );
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&body);
        let response = request(address, &bytes).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 413"));
        task.abort();
    }

    #[test]
    fn streaming_tool_results_keep_each_response_and_pending_is_not_an_error() {
        let values = vec![
            reported(
                rtk_api::OperationId::StateWatch,
                Outcome::DurablyQueued,
                None,
            ),
            json!({
                "operation": "state.watch",
                "schema": "cli.json.state.watch/2",
                "reply": {"status": "completed", "result": {}}
            }),
        ];
        let result = tool_results(values);
        assert_eq!(result["content"].as_array().unwrap().len(), 2);
        assert_eq!(
            result["structuredContent"]["responses"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(result["isError"], false);
    }
}
