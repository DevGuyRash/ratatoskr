//! MCP adapter over the `rtk-api` operation catalogue (PRD §4.8, §17.2 and §17.5).
//!
//! The server implements the bounded JSON-RPC MCP transport at the edge and forwards each tool
//! call through the same local API contract as `rtk`. Network calls require an additional
//! short-lived tool capability. Domain rights remain with the daemon and custodian.
#![forbid(unsafe_code)]

mod access;
mod dialogue;
pub use access::Access;
mod network;
use access::Scope;
use futures::{FutureExt, StreamExt};
pub use network::{Network, bind_http, run_http};
use rtk_api::operation_for_tool;
use rtk_cli::{
    DaemonLease, SurfaceClient, SurfaceError, daemon_state_for_socket, reported,
    socket_from_environment,
};
use rtk_types::{HasOutcome, Outcome};
use serde_json::{Value, json};
use std::sync::Arc;
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

const MAX_RPC_BYTES: usize = rtk_api::dto::MAX_JSON_BYTES;

/// A JSON-RPC request/notification accepted by the MCP edge.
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
    /// Where to find the daemon again when it is gone.
    installation: Option<Arc<Installation>>,
    scope: Option<Arc<Scope>>,
}

/// An installation whose daemon this server uses or runs. The daemon can end with the program
/// that started it, and its credentials end with it.
struct Installation {
    state: PathBuf,
    agent: Option<String>,
    current: tokio::sync::Mutex<Current>,
}

struct Current {
    client: SurfaceClient,
    /// Counts the daemons this server has used.
    generation: u64,
    lease: Option<DaemonLease>,
}

impl Installation {
    async fn connect(
        state: &Path,
        agent: Option<&str>,
    ) -> Result<(SurfaceClient, Option<DaemonLease>), SurfaceError> {
        let agent = agent.map(|name| rtk_cli::session::Agent {
            name,
            create: false,
            ticket: None,
        });
        rtk_cli::session::connect(
            state,
            agent,
            Some(rtk_cli::session::Start {
                share: true,
                person: false,
            }),
        )
        .await
    }

    async fn client(&self) -> (SurfaceClient, u64) {
        let current = self.current.lock().await;
        (current.client.clone(), current.generation)
    }

    /// A client of the daemon that runs now, once the one of `generation` answers no more.
    async fn again(&self, generation: u64) -> Result<SurfaceClient, SurfaceError> {
        let mut current = self.current.lock().await;
        if current.generation == generation {
            let (client, lease) = Self::connect(&self.state, self.agent.as_deref()).await?;
            current.client = client;
            current.generation += 1;
            if lease.is_some() {
                current.lease = lease;
            }
        }
        Ok(current.client.clone())
    }
}

impl McpServer {
    pub fn new(client: Option<SurfaceClient>) -> Self {
        Self {
            client,
            installation: None,
            scope: None,
        }
    }

    /// End the daemon this server started, if it did.
    pub async fn close(&self) {
        if let Some(installation) = &self.installation
            && let Some(lease) = installation.current.lock().await.lease.take()
        {
            lease.shutdown().await;
        }
    }

    /// Use the local API once. A daemon that is gone, or that no longer knows this credential,
    /// has done nothing with the request, which then goes to the installation's next daemon.
    async fn reach<T, F>(
        &self,
        client: &SurfaceClient,
        attempt: impl Fn(SurfaceClient) -> F,
    ) -> Result<T, SurfaceError>
    where
        F: Future<Output = Result<T, SurfaceError>>,
    {
        let Some(installation) = &self.installation else {
            return attempt(client.clone()).await;
        };
        let scoped = |found: SurfaceClient| found.scoped_like(client);
        let (current, generation) = installation.client().await;
        match attempt(scoped(current)).await {
            Err(SurfaceError::TargetUnavailable | SurfaceError::Authentication) => {
                attempt(scoped(installation.again(generation).await?)).await
            }
            result => result,
        }
    }

    /// Handle one JSON-RPC message. Notifications intentionally produce no response.
    pub async fn handle(&self, message: &[u8]) -> Option<Value> {
        self.clone().respond(parse_request(message), None).await
    }

    /// Deliver MCP progress notifications for a client's explicit progress token. Streaming tool
    /// responses also remain in the final bounded result, including partial data on timeout.
    pub async fn handle_with_progress<F>(&self, message: &[u8], mut progress: F) -> Option<Value>
    where
        F: AsyncFnMut(Value) -> Result<(), SurfaceError>,
    {
        let messages = self.messages(parse_request(message));
        tokio::pin!(messages);
        while let Some(value) = messages.next().await {
            if value.get("method").is_none() {
                return Some(value);
            }
            if progress(value).await.is_err() {
                return None;
            }
        }
        None
    }

    /// Keep the producer inside the response stream. Dropping the stream cancels
    /// the local API exchange, even while the client is waiting for more data.
    fn messages(
        &self,
        message: Result<RpcRequest, String>,
    ) -> impl futures::Stream<Item = Value> + Send + 'static + use<> {
        let server = self.clone();
        let (tx, mut rx) = mpsc::channel(1);
        let mut driver = Box::pin(
            async move {
                if let Some(reply) = server.respond(message, Some(&tx)).await {
                    let _ = tx.send(reply).await;
                }
            }
            .fuse(),
        );
        futures::stream::poll_fn(move |cx| {
            let _ = driver.as_mut().poll(cx);
            rx.poll_recv(cx)
        })
    }

    async fn respond(
        mut self,
        message: Result<RpcRequest, String>,
        progress: Option<&mpsc::Sender<Value>>,
    ) -> Option<Value> {
        let request = match message {
            Ok(request) => request,
            Err(error) => return Some(parse_error(error)),
        };
        request.id.as_ref()?;
        let modern = request.version() == Some(CURRENT);
        if let Some(version) = request.version()
            && !supported(version)
        {
            return Some(unsupported(request.id.clone(), version));
        }
        if let Some(error) = request.invalid_metadata() {
            return Some(error);
        }
        let id = request.id.clone();
        if matches!(request.method.as_str(), "tools/call" | "tools/list")
            && let Some(scope) = &self.scope
        {
            let Ok(current) = scope.current().await else {
                return Some(rpc_error(id, -32003, "authorization unavailable"));
            };
            if let Some(expiry) = current.expires {
                self.client = self.client.as_ref().map(|client| client.for_mcp(expiry));
            }
            self.scope = Some(current);
        }
        let result = match request.method.as_str() {
            "initialize" if !modern => Ok(initialize_result(&request.params)),
            "server/discover" => Ok(json!({
                "resultType":"complete", "supportedVersions":supported_versions(),
                "capabilities":{"tools":{}},
                "_meta":{"io.modelcontextprotocol/serverInfo":server_info()}
            })),
            "notifications/initialized" => return None,
            "ping" => Ok(json!({})),
            "tools/list" => {
                let mut catalogue = tools_result();
                if let Some(scope) = &self.scope
                    && !scope.tools.is_empty()
                    && let Some(tools) = catalogue["tools"].as_array_mut()
                {
                    tools.retain(|tool| {
                        tool["name"]
                            .as_str()
                            .is_some_and(|name| scope.tools.contains(name))
                    });
                }
                Ok(catalogue)
            }
            "tools/call" => self.call_tool(&request.params, progress).await,
            _ => Err((-32_601, "method not found".to_owned())),
        };
        Some(match result {
            Ok(mut result) => {
                if modern && result.is_object() {
                    result["resultType"] = json!("complete");
                }
                rpc_result(id, result)
            }
            Err((code, message)) => rpc_error(id, code, message),
        })
    }

    async fn call_tool(
        &self,
        params: &Value,
        progress: Option<&mpsc::Sender<Value>>,
    ) -> Result<Value, (i64, String)> {
        use rtk_env::log::{self, Context, Step};
        let (spec, bytes) = tool_arguments(params).inspect_err(|_| {
            log::note!(
                Refused,
                Step::Tool,
                "tool arguments must match the operation schema",
                outcome = Outcome::Malformed
            )
        })?;
        rtk_api::operation_context(spec.id, Context::incoming(None))
            .scope(async {
                let span = log::Span::begin(Step::Tool, Some(Duration::from_secs(60)));
                let result = self.run_tool(params, progress, spec, bytes).await;
                let outcome = match &result {
                    Err((-32003, _)) => Some(Outcome::PolicyDenied),
                    Err(_) => Some(Outcome::Malformed),
                    Ok(value) => value["structuredContent"]["reply"]["outcome"]
                        .as_str()
                        .and_then(|s| s.parse().ok()),
                };
                if let Some(reason) = &outcome {
                    log::note!(
                        Refused,
                        Step::Tool,
                        "tool operation returned a refusal",
                        outcome = reason
                    );
                }
                span.finish(outcome.as_ref());
                result
            })
            .await
    }

    async fn run_tool(
        &self,
        params: &Value,
        progress: Option<&mpsc::Sender<Value>>,
        spec: &'static rtk_api::OperationSpec,
        bytes: Vec<u8>,
    ) -> Result<Value, (i64, String)> {
        if let Some(scope) = &self.scope
            && !scope.tools.is_empty()
            && !scope.permits(&spec.mcp_name())
        {
            return Err((-32003, "insufficient scope".into()));
        }
        if let Err(error) = spec.decode_request(&bytes) {
            let help = spec.argument_help(&bytes);
            let value = reported(spec.id, error.outcome(), Some(&help));
            return Ok(tool_result(value));
        }
        let value = if let Some(outcome) = spec.build_refusal() {
            reported(spec.id, outcome, spec.build_refusal_reason())
        } else if self.scope.as_ref().is_some_and(|s| s.tools.is_empty()) {
            reported(
                spec.id,
                Outcome::CapabilityAbsent,
                Some("MCP tool delegation is disabled"),
            )
        } else {
            let bytes = bytes.as_slice();
            match &self.client {
                Some(client) if spec.streaming => {
                    let mut values = Vec::new();
                    let mut size = 0_usize;
                    let token = params
                        .get("_meta")
                        .and_then(|meta| meta.get("progressToken"))
                        .filter(|token| token.is_string() || token.is_number());
                    let deadline = Duration::from_secs(60);
                    let result = tokio::time::timeout(deadline, async {
                        let mut stream = self
                            .reach(client, |client| async move {
                                client.open_stream(spec, bytes, deadline).await
                            })
                            .await?;
                        while let Some(body) = stream.next_response().await? {
                            if body.len() > MAX_RPC_BYTES.saturating_sub(size) {
                                return Err(SurfaceError::OutcomeUnknown);
                            }
                            size += body.len();
                            let value: Value = serde_json::from_slice(&body)
                                .map_err(|_| SurfaceError::OutcomeUnknown)?;
                            if let (Some(token), Some(writer)) = (token, progress) {
                                writer.send(json!({
                                    "jsonrpc": "2.0", "method": "notifications/progress",
                                    "params": {"progressToken": token, "progress": values.len() + 1,
                                        "message": value.to_string()}
                                })).await.map_err(|_| SurfaceError::OutcomeUnknown)?;
                            }
                            values.push(value);
                        }
                        Ok(())
                    })
                    .await
                    .unwrap_or(Err(SurfaceError::TimedOut));
                    match result {
                        Ok(()) => return Ok(tool_results(values)),
                        Err(error) if !values.is_empty() => {
                            values.push(reported(spec.id, error.outcome(), Some("local stream")));
                            return Ok(tool_results(values));
                        }
                        Err(error) => reported(spec.id, error.outcome(), Some("local client")),
                    }
                }
                Some(client) => match self
                    .reach(client, |client| async move {
                        client
                            .call(
                                spec,
                                bytes,
                                rtk_cli::call_deadline(spec.id, Duration::from_secs(60)),
                            )
                            .await
                    })
                    .await
                {
                    Ok(bytes) => serde_json::from_slice(&bytes)
                        .map_err(|_| (-32_700, "invalid daemon response".to_owned()))?,
                    Err(error) => reported(spec.id, error.outcome(), Some("local client")),
                },
                None => reported(
                    spec.id,
                    Outcome::PolicyDenied,
                    Some(
                        "no daemon to ask: start this server with --start-daemon to use the installation of this account, or set RTK_API_SOCKET and RTK_API_TOKEN",
                    ),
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

fn parse_request(bytes: &[u8]) -> Result<RpcRequest, String> {
    if bytes.len() > MAX_RPC_BYTES {
        return Err("message too large".to_owned());
    }
    let mut value: Value = serde_json::from_slice(bytes).map_err(|_| "invalid JSON".to_owned())?;
    rtk_api::exact_numbers(bytes)
        .map_err(|_| "a number cannot be held exactly; send it as a string".to_owned())?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| "request must be an object".to_owned())?;
    let jsonrpc = object.get("jsonrpc").and_then(Value::as_str);
    if jsonrpc != Some("2.0") {
        return Err("jsonrpc must be 2.0".to_owned());
    }
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| "method is required".to_owned())?
        .to_owned();
    let id = object.remove("id");
    if id
        .as_ref()
        .is_some_and(|id| !(id.is_string() || id.is_i64() || id.is_u64()))
    {
        return Err("invalid request ID".to_owned());
    }
    let params = object.remove("params").unwrap_or_else(|| json!({}));
    Ok(RpcRequest { id, method, params })
}

fn parse_error(error: String) -> Value {
    rpc_error(
        None,
        if error == "invalid JSON" {
            -32700
        } else {
            -32600
        },
        error,
    )
}

fn rpc_result(id: Option<Value>, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn rpc_error(id: Option<Value>, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message.into()}})
}

const CURRENT: &str = "2026-07-28";
const LEGACY_VERSIONS: &[&str] = &["2024-11-05", "2025-06-18", "2025-11-25"];

impl RpcRequest {
    fn invalid_metadata(&self) -> Option<Value> {
        let meta = &self.params["_meta"];
        let capabilities = meta.get("io.modelcontextprotocol/clientCapabilities");
        let modern = self.version() == Some(CURRENT)
            || self.method == "server/discover"
            || capabilities.is_some();
        (modern
            && self.id.is_some()
            && (self.version().is_none() || !capabilities.is_some_and(Value::is_object)))
        .then(|| {
            rpc_error(
                self.id.clone(),
                -32602,
                "invalid protocol version or client capabilities",
            )
        })
    }

    fn version(&self) -> Option<&str> {
        self.params["_meta"]["io.modelcontextprotocol/protocolVersion"].as_str()
    }
}

fn supported(version: &str) -> bool {
    version == CURRENT || LEGACY_VERSIONS.contains(&version)
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(CURRENT)
        .chain(LEGACY_VERSIONS.iter().rev().copied())
        .collect()
}

fn unsupported(id: Option<Value>, version: &str) -> Value {
    let mut error = rpc_error(id, -32022, "Unsupported protocol version");
    error["error"]["data"] = json!({"supported":supported_versions(), "requested":version});
    error
}

fn server_info() -> Value {
    json!({"name":"rtk-mcp","evidence":rtk_env::evidence_reference(),"version":env!("CARGO_PKG_VERSION")})
}

fn initialize_result(params: &Value) -> Value {
    let version = params["protocolVersion"]
        .as_str()
        .filter(|v| LEGACY_VERSIONS.contains(v))
        .unwrap_or("2025-06-18");
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": server_info(),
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
    let input =
        futures::stream::try_unfold(BufReader::new(tokio::io::stdin()), |mut input| async move {
            Ok(read_bounded_line(&mut input)
                .await?
                .map(|line| (line.and_then(|line| parse_request(&line)), input)))
        });
    let input = input.map(move |line| line.map(|rpc| rpc.map(|request| (request, server.clone()))));
    let replies = McpServer::dialogue(input, None);
    tokio::pin!(replies);
    let mut output = tokio::io::BufWriter::new(tokio::io::stdout());
    tokio::select! {
        result = async {
            while let Some(value) = replies.next().await {
                write_stdio_message(&mut output, &value?).await?;
            }
            Ok(())
        } => result,
        _ = shutdown_signal() => Ok(()),
    }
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
        let _ = tokio::signal::ctrl_c().await;
    }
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
    agent: Option<&str>,
    start_daemon: bool,
) -> Result<McpServer, SurfaceError> {
    let socket = socket_from_environment(state_dir);
    if let Some(client) = SurfaceClient::from_environment(&socket)? {
        if agent.is_some() {
            return Err(SurfaceError::TwoAgents);
        }
        return Ok(McpServer::new(Some(client)));
    }
    if start_daemon {
        let explicit_socket = std::env::var_os("RTK_API_SOCKET").is_some();
        let state = daemon_state_for_socket(&socket, state_dir, explicit_socket)?;
        let (client, lease) = Installation::connect(&state, agent).await?;
        let mut server = McpServer::new(Some(client.clone()));
        server.installation = Some(Arc::new(Installation {
            state,
            agent: agent.map(str::to_owned),
            current: tokio::sync::Mutex::new(Current {
                client,
                generation: 0,
                lease,
            }),
        }));
        return Ok(server);
    }
    Ok(McpServer::new(None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use access::constant_time_equal;
    use bytes::Bytes;
    use http::{Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1;
    use hyper::{Method, body::Incoming};
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use zeroize::Zeroizing;

    async fn start_http() -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener");
        let address = listener.local_addr().expect("test address");
        let task = tokio::spawn(run_http(
            listener,
            Some(Zeroizing::new("Bearer test".to_owned())),
        ));
        (address, task)
    }

    async fn request(address: std::net::SocketAddr, bytes: &[u8]) -> Vec<u8> {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut stream = TcpStream::connect(address).await.expect("HTTP connection");
            stream.write_all(bytes).await.expect("HTTP request");
            let mut response = Vec::new();
            BufReader::new(stream)
                .read_until(b'\n', &mut response)
                .await
                .expect("HTTP status line");
            assert!(response.ends_with(b"\r\n"));
            response
        })
        .await
        .expect("HTTP exchange deadline")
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
        let size = MAX_RPC_BYTES + 1;
        let head =
            format!("POST /mcp HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer test\r\n");
        // A declared oversize request must be refused before the body is sent.
        let declared = format!("{head}Expect: 100-continue\r\nContent-Length: {size}\r\n\r\n");
        let response = request(address, declared.as_bytes()).await;
        assert!(response.starts_with(b"HTTP/1.1 413 "));

        // Without a length header the server has to enforce the limit as it reads.
        let mut streamed =
            format!("{head}Transfer-Encoding: chunked\r\n\r\n{size:x}\r\n").into_bytes();
        streamed.resize(streamed.len() + size, b'x');
        let response = request(address, &streamed).await;
        assert!(response.starts_with(b"HTTP/1.1 413 "));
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
