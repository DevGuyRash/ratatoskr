//! MCP adapter over the `rtk-api` operation catalogue (PRD §4.8, §17.2 and §17.5).
//!
//! The server implements the bounded JSON-RPC MCP transport at the edge and forwards each tool
//! call through the same local API contract as `rtk`. It does not evaluate rights, attenuation,
//! OAuth scopes or domain state; those decisions remain in the daemon and custodian.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{Method, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rtk_api::operation_for_tool;
use rtk_cli::{
    DaemonLease, SurfaceClient, SurfaceError, authorization_from_environment,
    expected_uid_from_environment, reported, socket_from_environment,
};
use rtk_types::{HasOutcome, Outcome};
use serde_json::{Value, json};
use std::{convert::Infallible, path::Path, time::Duration};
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
            "tools/call" => self.call_tool(&request.params).await,
            _ => Err((-32_601, "method not found".to_owned())),
        };
        Some(match result {
            Ok(result) => rpc_result(id, result),
            Err((code, message)) => rpc_error(id, code, message),
        })
    }

    async fn call_tool(&self, params: &Value) -> Result<Value, (i64, String)> {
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
        if let Err(error) = spec.decode_request(&bytes) {
            let value = reported(spec.id, error.outcome(), Some("tool arguments"));
            return Ok(tool_result(value));
        }
        let value = if let Some(outcome) = spec.build_refusal() {
            reported(spec.id, outcome, spec.build_refusal_reason())
        } else {
            match &self.client {
                Some(client) => match client.call(spec, &bytes, Duration::from_secs(60)).await {
                    Ok(bytes) => serde_json::from_slice(&bytes)
                        .map_err(|_| (-32_700, "invalid daemon response".to_owned()))?,
                    Err(error) => reported(spec.id, error.outcome(), Some("local API exchange")),
                },
                None => reported(
                    spec.id,
                    Outcome::TargetUnavailable,
                    Some("local API token is not configured"),
                ),
            }
        };
        Ok(tool_result(value))
    }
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
    json!({"tools": rtk_api::mcp_tools()})
}

fn tool_result(value: Value) -> Value {
    let is_error = value
        .get("reply")
        .and_then(|reply| reply.get("outcome"))
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<Outcome>().ok())
        .is_some_and(|outcome| rtk_api::outcomes::exit_code(&outcome) != 0);
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": value,
        "isError": is_error,
    })
}

/// Run the stdio adapter with one JSON-RPC message per line.
pub async fn run_stdio(server: McpServer) -> std::io::Result<()> {
    let input = BufReader::new(tokio::io::stdin());
    let mut lines = input.lines();
    let mut output = tokio::io::BufWriter::new(tokio::io::stdout());
    while let Some(line) = lines.next_line().await? {
        if let Some(response) = server.handle(line.as_bytes()).await {
            let bytes = serde_json::to_vec(&response).map_err(std::io::Error::other)?;
            output.write_all(&bytes).await?;
            output.write_all(b"\n").await?;
            output.flush().await?;
        }
    }
    Ok(())
}

/// Run the HTTP MCP edge. OAuth is checked before JSON parsing; local API peer credentials and
/// its bearer token remain a separate, mandatory hop.
pub async fn run_http(
    server: McpServer,
    listen: std::net::SocketAddr,
    oauth_token: Option<Zeroizing<String>>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => { result.map_err(std::io::Error::other)??; }
            accepted = listener.accept(), if tasks.len() < 64 => {
                let (stream, _) = accepted?;
                let server = server.clone();
                let token = oauth_token.clone();
                tasks.spawn(async move { serve_http_connection(stream, server, token).await });
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    tasks.shutdown().await;
    Ok(())
}

async fn serve_http_connection(
    stream: TcpStream,
    server: McpServer,
    oauth_token: Option<Zeroizing<String>>,
) -> std::io::Result<()> {
    let service = service_fn(move |request: Request<Incoming>| {
        let server = server.clone();
        let token = oauth_token.clone();
        async move { Ok::<_, Infallible>(http_request(request, server, token).await) }
    });
    http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await
        .map_err(std::io::Error::other)
}

async fn http_request(
    request: Request<Incoming>,
    server: McpServer,
    oauth_token: Option<Zeroizing<String>>,
) -> http::Response<Full<Bytes>> {
    if request.method() != Method::POST || !matches!(request.uri().path(), "/" | "/mcp") {
        return http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    let authorized = match (
        oauth_token.as_ref(),
        request.headers().get(header::AUTHORIZATION),
    ) {
        (Some(expected), Some(actual)) => actual
            .to_str()
            .ok()
            .is_some_and(|actual| actual == expected.as_str()),
        _ => false,
    };
    if !authorized {
        return http::Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::WWW_AUTHENTICATE, "Bearer")
            .body(Full::new(Bytes::new()))
            .expect("static HTTP response");
    }
    let body = match request.into_body().collect().await {
        Ok(body) => {
            let body = body.to_bytes();
            if body.len() <= MAX_RPC_BYTES {
                body
            } else {
                return http::Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Full::new(Bytes::new()))
                    .expect("static HTTP response");
            }
        }
        _ => {
            return http::Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(Full::new(Bytes::new()))
                .expect("static HTTP response");
        }
    };
    let response = server.handle(&body).await;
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
        let state = state_dir.map(Path::to_owned).unwrap_or_else(|| {
            socket
                .parent()
                .and_then(Path::parent)
                .map(Path::to_owned)
                .unwrap_or_else(|| Path::new(".ratatoskr").to_owned())
        });
        let lease = DaemonLease::start(state).await?;
        let client = lease.client().clone();
        return Ok((McpServer::new(Some(client)), Some(lease)));
    }
    Ok((McpServer::new(None), None))
}
