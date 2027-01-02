//! The `rtk` command surface for PRD §17.2, §17.5, §20.1 and §23.4.
//!
//! The command layer only translates user syntax into the single `rtk-api` catalogue. It does
//! not evaluate policy or reinterpret domain outcomes. The bounded Unix transport below is
//! shared with `rtk-mcp`; all operation responses are validated by the catalogue before they
//! reach a caller.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{HeaderValue, Request as HttpRequest, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rtk_api::{Operation, OperationId, OperationSpec, SseDecoder};
use rtk_types::{HasOutcome, Outcome, Param};
use rtkd_core::delegates::{DelegateCredential, DelegateRoute, DelegateSigner};
use rtkd_core::supervisor::START_PATIENCE;
#[cfg(unix)]
use std::os::fd::AsFd;
use std::{
    io::{self, IsTerminal as _},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
};
use zeroize::Zeroizing;

const MAX_SECRET_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_STDIN_TOKEN_BYTES: usize = 4096;

/// Both CLI and MCP must allow the daemon to finish a secret use and send its reply.
pub fn call_deadline(operation: OperationId, requested: Duration) -> Duration {
    rtkd_core::api::secret_deadline(operation).map_or(requested, |limit| {
        requested.max(limit + Duration::from_secs(5))
    })
}

#[cfg(unix)]
struct TerminalEchoGuard {
    stdin: io::Stdin,
    original: nix::sys::termios::Termios,
}

#[cfg(unix)]
impl TerminalEchoGuard {
    fn disable() -> Result<Self, SurfaceError> {
        use nix::sys::termios::{self, LocalFlags, SetArg};
        let stdin = io::stdin();
        let original = termios::tcgetattr(&stdin).map_err(|_| SurfaceError::Malformed)?;
        let mut hidden = original.clone();
        hidden.local_flags.remove(LocalFlags::ECHO);
        termios::tcsetattr(&stdin, SetArg::TCSANOW, &hidden)
            .map_err(|_| SurfaceError::Malformed)?;
        Ok(Self { stdin, original })
    }
}

#[cfg(unix)]
impl Drop for TerminalEchoGuard {
    fn drop(&mut self) {
        let _ = nix::sys::termios::tcsetattr(
            &self.stdin,
            nix::sys::termios::SetArg::TCSANOW,
            &self.original,
        );
    }
}

/// The Windows console returns to its former mode when this ends.
#[cfg(windows)]
struct TerminalEchoGuard {
    original: u32,
}

#[cfg(windows)]
impl TerminalEchoGuard {
    fn disable() -> Result<Self, SurfaceError> {
        use winapi_util::{HandleRef, console};
        /// `ENABLE_ECHO_INPUT`. Line input stays on, so a mistyped key can still be taken back.
        const ECHO: u32 = 0x0004;
        let original = console::mode(HandleRef::stdin()).map_err(|_| SurfaceError::Malformed)?;
        console::set_mode(HandleRef::stdin(), original & !ECHO)
            .map_err(|_| SurfaceError::Malformed)?;
        Ok(Self { original })
    }
}

#[cfg(windows)]
impl Drop for TerminalEchoGuard {
    fn drop(&mut self) {
        let _ = winapi_util::console::set_mode(winapi_util::HandleRef::stdin(), self.original);
    }
}

pub(crate) struct DriverTask(pub(crate) Option<tokio::task::JoinHandle<()>>);

impl Drop for DriverTask {
    fn drop(&mut self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }
}

/// Native link opening state kept out of the local API request body. The fragment remains in
/// this process until the box has been fetched and its provenance has been verified online.
pub(crate) struct NativeOpen {
    pub url: rtk_links::urls::OpenUrl,
    pub redeem: bool,
    pub passphrase: Option<rtk_crypto::Passphrase>,
}

/// A deposit this process seals to a drop box before the daemon posts it.
pub(crate) struct Deposit {
    pub url: Zeroizing<String>,
    pub passphrase: Option<Zeroizing<Vec<u8>>>,
    pub content: Zeroizing<Vec<u8>>,
}

mod adapter;
mod backup_code;
pub mod command;
mod computer;
mod connect;
mod delegate;
mod invite_link;
mod link;
pub mod session;
mod ticket;
mod transfer;
pub mod workspace;

/// Errors at the surface transport boundary. A response received from the daemon is never
/// converted into one of these values; only an absent, malformed or unauthenticated exchange is.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SurfaceError {
    #[error("malformed local API request")]
    Malformed,
    #[error(
        "say what opens the backup: --key-file FILE, which `rtkd recovery open-backup` writes with your recovery code, --passphrase-file FILE or --passkey FILE"
    )]
    NoBackupKey,
    #[error("backup passkey: {1}")]
    BackupPasskey(Outcome, String),
    #[error("capability is unavailable in this build")]
    CapabilityAbsent,
    #[error("local API bound violated")]
    BoundViolated(Param),
    #[error("local API target unavailable")]
    TargetUnavailable,
    #[error("local API authentication rejected")]
    Authentication,
    #[error("local API exchange has an unknown result")]
    OutcomeUnknown,
    #[error("local API deadline elapsed")]
    TimedOut,
    #[error("use a new private state directory owned only by your user in a non-elevated session")]
    PrivateState,
    #[error("local API startup failed")]
    Startup,
    #[error("the daemon ended while it started{}", .0.as_ref().map(|why| format!(": {why}")).unwrap_or_default())]
    DaemonEnded(Option<String>),
    #[error(
        "the daemon this command started ended before it answered; what it wrote is above. Your request may have been carried out, so look before you repeat it. `rtk up` can always be repeated and goes on where it stopped. If it ends again, run `rtk daemon run` in a second terminal and repeat the command: what the daemon writes there is what a defect report needs"
    )]
    DaemonDied,
    #[error(
        "the daemon stopped before it answered. Your request may have been carried out, so look before you repeat it. What the daemon wrote last is in the terminal that runs `rtk daemon run`, or in the log of the service if you installed one (on Linux `journalctl --user`). Start it again with `rtk daemon run`"
    )]
    DaemonStopped,
    #[error(
        "no daemon answers at the socket this command uses (`--socket`, `RTK_API_SOCKET` or `--service`), so nothing was carried out. Start it with `rtk daemon run` in a second terminal, with the `--state-dir` of that installation if it has one of its own, or start its service if you installed one (`sudo systemctl start rtkd-run` for that of the whole machine). Then repeat the command"
    )]
    DaemonAway,
    #[error("the configured credential already names the agent this command acts as")]
    TwoAgents,
    #[error(
        "no daemon is running for this state directory: add --start-daemon, or keep one running with `rtk daemon run`"
    )]
    NoDaemon,
    #[error("this installation has no agent of that name: add one with `rtk up --agent NAME`")]
    NoAgent,
    #[error(
        "the organization, which somebody else runs, did not let this installation add an agent: repeat the command, or ask its operator for an invitation (`rtk enroll --issue-ticket`), then run `rtk up --agent NAME --ticket @INVITATION`"
    )]
    NotFounder,
    /// The daemon's words about directories that keep an agent from being reached or added.
    #[error("{0}")]
    AgentsOff(String),
    /// The authority refused to give the parent a ticket for a named agent.
    #[error("{1}")]
    AgentRefused(Outcome, String),
    #[error(
        "the organization did not accept this invitation: it works once and lapses, so ask its operator for a new one"
    )]
    Invitation,
    #[error(
        "the organization did not answer: repeat the same command here with the same invitation, which stays good for this machine"
    )]
    Unanswered,
}

impl HasOutcome for SurfaceError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::BackupPasskey(outcome, _) | Self::AgentRefused(outcome, _) => outcome.clone(),
            Self::Malformed | Self::TwoAgents | Self::NoBackupKey => Outcome::Malformed,
            Self::CapabilityAbsent => Outcome::CapabilityAbsent,
            Self::BoundViolated(parameter) => Outcome::BoundViolated {
                parameter: *parameter,
            },
            Self::TargetUnavailable
            | Self::DaemonAway
            | Self::Startup
            | Self::DaemonEnded(_)
            | Self::Unanswered
            | Self::AgentsOff(_) => Outcome::TargetUnavailable,
            Self::Authentication | Self::PrivateState | Self::NoDaemon => Outcome::PolicyDenied,
            Self::NoAgent => Outcome::NotFound,
            Self::NotFounder | Self::Invitation => Outcome::NotAdmitted,
            Self::OutcomeUnknown | Self::DaemonDied | Self::DaemonStopped => {
                Outcome::OutcomeUnknown { reason: None }
            }
            Self::TimedOut => Outcome::TimedOut,
        }
    }
}

/// A bounded, authenticated local-API client that accepts the encoded bearer header at the
/// process boundary. The token remains zeroizing and is never formatted in diagnostics.
#[derive(Clone)]
pub struct SurfaceClient {
    route: Route,
    authorization: Zeroizing<String>,
    mcp_expiry: Option<rtk_types::Timestamp>,
    /// A delegate signs every request with its own key (PRD §12.5).
    signer: Option<Arc<DelegateSigner>>,
}

/// How a client reaches the daemon.
#[derive(Clone)]
enum Route {
    /// Its socket or pipe, served by this user.
    Socket { path: PathBuf, uid: u32 },
    /// A loopback listener, for a confined program that cannot open a socket.
    Loopback(std::net::SocketAddr),
}

impl SurfaceClient {
    /// Construct a client from an already encoded `Authorization` value.
    pub fn new(
        socket: impl AsRef<Path>,
        expected_uid: u32,
        authorization: impl Into<String>,
    ) -> Self {
        Self::at(
            Route::Socket {
                path: socket.as_ref().to_owned(),
                uid: expected_uid,
            },
            authorization,
        )
    }

    fn at(route: Route, authorization: impl Into<String>) -> Self {
        Self {
            route,
            authorization: Zeroizing::new(authorization.into()),
            mcp_expiry: None,
            signer: None,
        }
    }

    /// The daemon's socket and the user that serves it, for what only its own clients may ask.
    pub(crate) fn socket(&self) -> Result<(&Path, u32), SurfaceError> {
        match &self.route {
            Route::Socket { path, uid } => Ok((path, *uid)),
            Route::Loopback(_) => Err(SurfaceError::Authentication),
        }
    }

    /// The client of the delegate whose credential is in the private file at `path`.
    pub fn for_delegate(path: &Path) -> Result<Self, SurfaceError> {
        let credential =
            DelegateCredential::read(path).map_err(|_| SurfaceError::Authentication)?;
        let signer = credential
            .signer()
            .map_err(|_| SurfaceError::Authentication)?;
        let route = match &credential.route {
            DelegateRoute::Socket(path) => Route::Socket {
                path: path.clone(),
                uid: rtk_ipc::current_user_id(),
            },
            DelegateRoute::Loopback(address) => Route::Loopback(*address),
        };
        let mut client = Self::at(route, credential.authorization());
        client.signer = Some(Arc::new(signer));
        Ok(client)
    }

    /// The client the environment describes, if it does: a delegate's credential file, or an API
    /// token for the daemon at `socket` or at the loopback address `RTK_API_LOOPBACK` names. A
    /// delegate never falls back to a token it may have inherited from its parent.
    pub fn from_environment(socket: &Path) -> Result<Option<Self>, SurfaceError> {
        if let Some(path) = std::env::var_os(rtkd_core::delegates::CREDENTIAL_ENV) {
            return Self::for_delegate(Path::new(&path)).map(Some);
        }
        let Some(authorization) = authorization_from_environment() else {
            return Ok(None);
        };
        let route = match std::env::var_os("RTK_API_LOOPBACK") {
            Some(address) => Route::Loopback(
                address
                    .to_str()
                    .and_then(|address| address.parse::<std::net::SocketAddr>().ok())
                    .filter(|address| address.ip().is_loopback())
                    .ok_or(SurfaceError::Malformed)?,
            ),
            None => Route::Socket {
                path: socket.to_owned(),
                uid: expected_uid_from_environment(),
            },
        };
        Ok(Some(Self::at(route, authorization.as_str())))
    }

    /// Network MCP may exchange this client's identity for one scoped call.
    /// A daemon that does not implement the exchange must never see a fallback call.
    pub fn for_mcp(&self, expires: rtk_types::Timestamp) -> Self {
        let mut scoped = self.clone();
        scoped.mcp_expiry = Some(expires);
        scoped
    }

    /// This client under the same call scope as `other`.
    pub fn scoped_like(mut self, other: &Self) -> Self {
        self.mcp_expiry = other.mcp_expiry;
        self
    }

    async fn exchange(
        sender: &mut http1::SendRequest<Full<Bytes>>,
        authorization: HeaderValue,
        spec: &'static OperationSpec,
        arguments: &[u8],
        expires: rtk_types::Timestamp,
    ) -> Result<HeaderValue, SurfaceError> {
        use rtkd_core::api::mcp::{Holder, MAX_HEADER, PREFIX};
        let (holder, payload) = Holder::prepare(arguments, expires);
        let request = HttpRequest::post(format!("{PREFIX}/{}", spec.id.as_str()))
            .header(header::HOST, "localhost")
            .header(header::AUTHORIZATION, authorization)
            .body(Full::new(Bytes::from(payload)))
            .map_err(|_| SurfaceError::Malformed)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| SurfaceError::TargetUnavailable)?;
        match response.status() {
            http::StatusCode::OK => {}
            http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN => {
                return Err(SurfaceError::Authentication);
            }
            http::StatusCode::NOT_FOUND | http::StatusCode::METHOD_NOT_ALLOWED => {
                return Err(SurfaceError::CapabilityAbsent);
            }
            _ => return Err(SurfaceError::TargetUnavailable),
        }
        let mut body = response.into_body();
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(frame) = body.frame().await {
            let data = frame
                .map_err(|_| SurfaceError::Authentication)?
                .into_data()
                .map_err(|_| SurfaceError::Authentication)?;
            if bytes.len() + data.len() > MAX_HEADER {
                return Err(SurfaceError::Authentication);
            }
            bytes.extend_from_slice(&data);
        }
        holder.present(bytes).ok_or(SurfaceError::Authentication)
    }

    async fn request_sender(
        &self,
        spec: &'static OperationSpec,
        arguments: &[u8],
        accept: &'static str,
    ) -> Result<
        (
            http1::SendRequest<Full<Bytes>>,
            DriverTask,
            HttpRequest<Full<Bytes>>,
        ),
        SurfaceError,
    > {
        let (mut sender, driver_task, host) = match &self.route {
            Route::Socket { path, uid } => {
                let socket = rtk_ipc::connect_stream(path)
                    .await
                    .map_err(|_| SurfaceError::TargetUnavailable)?;
                let peer =
                    rtk_ipc::peer_credentials(&socket).map_err(|_| SurfaceError::Authentication)?;
                if peer.uid != *uid {
                    return Err(SurfaceError::Authentication);
                }
                let (sender, driver) = handshake(socket).await?;
                (sender, driver, HeaderValue::from_static("localhost"))
            }
            Route::Loopback(address) => {
                let socket = tokio::net::TcpStream::connect(address)
                    .await
                    .map_err(|_| SurfaceError::TargetUnavailable)?;
                let (sender, driver) = handshake(socket).await?;
                let host = HeaderValue::from_str(&address.to_string())
                    .map_err(|_| SurfaceError::Malformed)?;
                (sender, driver, host)
            }
        };
        let mut authorization =
            HeaderValue::from_str(&self.authorization).map_err(|_| SurfaceError::Authentication)?;
        authorization.set_sensitive(true);
        if let Some(expires) = self.mcp_expiry {
            authorization =
                Self::exchange(&mut sender, authorization, spec, arguments, expires).await?;
            sender
                .ready()
                .await
                .map_err(|_| SurfaceError::TargetUnavailable)?;
        }
        let mut request = HttpRequest::builder()
            .method("POST")
            .uri(spec.path())
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, accept)
            .header(header::AUTHORIZATION, authorization)
            .body(Full::new(Bytes::copy_from_slice(arguments)))
            .map_err(|_| SurfaceError::Malformed)?;
        rtk_api::local_header(request.headers_mut());
        if let Some(signer) = &self.signer {
            signer
                .sign(&spec.path(), request.headers_mut(), arguments)
                .map_err(|_| SurfaceError::Authentication)?;
        }
        Ok((sender, driver_task, request))
    }

    /// Execute one catalogue operation and validate its complete response envelope.
    pub async fn call(
        &self,
        spec: &'static OperationSpec,
        arguments: &[u8],
        deadline: Duration,
    ) -> Result<Vec<u8>, SurfaceError> {
        use rtk_env::log::{Context, Step, observe};
        rtk_api::operation_context(spec.id, Context::client())
            .scope(observe(Step::Client, Some(deadline), async {
                match spec.decode_request(arguments) {
                    Ok(_) => {}
                    Err(error) => {
                        return match error.outcome() {
                            Outcome::BoundViolated { parameter } => {
                                Err(SurfaceError::BoundViolated(parameter))
                            }
                            _ => Err(SurfaceError::Malformed),
                        };
                    }
                }
                if let Some(outcome) = spec.build_refusal() {
                    let value = serde_json::json!({
                        "operation": spec.id,
                        "schema": spec.schema_id(),
                        "reply": {
                            "status": "reported",
                            "outcome": outcome,
                            "result": null,
                            "proposal_id": null,
                            "retry_after": null,
                            "reason": spec.build_refusal_reason(),
                        }
                    });
                    let bytes =
                        serde_json::to_vec(&value).map_err(|_| SurfaceError::OutcomeUnknown)?;
                    spec.validate_response(&bytes)
                        .map_err(|_| SurfaceError::OutcomeUnknown)?;
                    return Ok(bytes);
                }

                let exchange = async {
                    let (mut sender, driver_task, request) = self
                        .request_sender(spec, arguments, "application/json")
                        .await?;

                    let response = sender
                        .send_request(request)
                        .await
                        .map_err(|_| SurfaceError::OutcomeUnknown)?;
                    let status = response.status();
                    if status != http::StatusCode::OK {
                        return Err(match status.as_u16() {
                            400 | 413 => SurfaceError::Malformed,
                            401 | 403 => SurfaceError::Authentication,
                            _ => SurfaceError::OutcomeUnknown,
                        });
                    }
                    let mut body = Vec::new();
                    let mut incoming = response.into_body();
                    while let Some(frame) = incoming.frame().await {
                        let frame = frame.map_err(|_| SurfaceError::OutcomeUnknown)?;
                        if let Ok(data) = frame.into_data() {
                            if data.len() > rtk_api::dto::MAX_JSON_BYTES.saturating_sub(body.len())
                            {
                                return Err(SurfaceError::OutcomeUnknown);
                            }
                            body.extend_from_slice(&data);
                        }
                    }
                    spec.validate_response(&body)
                        .map_err(|_| SurfaceError::OutcomeUnknown)?;
                    // The response body is complete while HTTP keep-alive may remain open. Dropping the
                    // owned driver task aborts the connection cleanly; it must not wait for peer close.
                    drop(driver_task);
                    Ok(body)
                };
                tokio::time::timeout(deadline, exchange)
                    .await
                    .map_err(|_| SurfaceError::TimedOut)?
            }))
            .await
    }

    /// Execute a streaming operation and deliver each validated response before waiting for the
    /// next event. `deadline` bounds setup and each idle interval; a live stream therefore keeps
    /// already delivered responses when the caller's idle deadline expires.
    pub async fn call_stream_to<F>(
        &self,
        spec: &'static OperationSpec,
        arguments: &[u8],
        deadline: Duration,
        mut on_response: F,
    ) -> Result<(), SurfaceError>
    where
        F: AsyncFnMut(&[u8]) -> Result<(), SurfaceError>,
    {
        if !spec.streaming || spec.build_refusal().is_some() {
            let body = self.call(spec, arguments, deadline).await?;
            return on_response(&body).await;
        }
        let mut stream = self.open_stream(spec, arguments, deadline).await?;
        while let Some(body) = stream.next_response().await? {
            on_response(&body).await?;
        }
        Ok(())
    }

    /// A pull-based view of the same validated stream for transports that apply backpressure.
    pub async fn open_stream(
        &self,
        spec: &'static OperationSpec,
        arguments: &[u8],
        deadline: Duration,
    ) -> Result<SurfaceStream, SurfaceError> {
        use rtk_env::log::{Context, Step, observe};
        rtk_api::operation_context(spec.id, Context::client())
            .scope(observe(Step::Stream, Some(deadline), async {
                if !spec.streaming || spec.build_refusal().is_some() {
                    return Err(SurfaceError::Malformed);
                }
                spec.decode_request(arguments)
                    .map_err(|error| match error.outcome() {
                        Outcome::BoundViolated { parameter } => {
                            SurfaceError::BoundViolated(parameter)
                        }
                        _ => SurfaceError::Malformed,
                    })?;
                let (response, driver_task) = tokio::time::timeout(deadline, async {
                    let (mut sender, driver_task, request) = self
                        .request_sender(spec, arguments, "text/event-stream")
                        .await?;
                    let response = sender
                        .send_request(request)
                        .await
                        .map_err(|_| SurfaceError::OutcomeUnknown)?;
                    if response.status() != http::StatusCode::OK {
                        return Err(match response.status().as_u16() {
                            400 | 413 => SurfaceError::Malformed,
                            401 | 403 => SurfaceError::Authentication,
                            _ => SurfaceError::OutcomeUnknown,
                        });
                    }
                    let content_type = response
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default();
                    if !content_type.starts_with("text/event-stream") {
                        return Err(SurfaceError::OutcomeUnknown);
                    }
                    Ok::<_, SurfaceError>((response, driver_task))
                })
                .await
                .map_err(|_| SurfaceError::TimedOut)??;
                Ok(SurfaceStream {
                    _driver: driver_task,
                    body: response.into_body(),
                    decoder: SseDecoder::new(),
                    pending: Vec::new().into_iter(),
                    spec,
                    deadline,
                    done: false,
                })
            }))
            .await
    }
}

async fn handshake<S>(
    socket: S,
) -> Result<(http1::SendRequest<Full<Bytes>>, DriverTask), SurfaceError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, driver) = http1::handshake(TokioIo::new(socket))
        .await
        .map_err(|_| SurfaceError::OutcomeUnknown)?;
    let driver = tokio::spawn(async move {
        let _ = driver.await;
    });
    Ok((sender, DriverTask(Some(driver))))
}

/// Owns the private connection until its end event or cancellation by the caller.
pub struct SurfaceStream {
    _driver: DriverTask,
    body: hyper::body::Incoming,
    decoder: SseDecoder,
    pending: std::vec::IntoIter<rtk_api::SseEvent>,
    spec: &'static OperationSpec,
    deadline: Duration,
    done: bool,
}

impl SurfaceStream {
    pub async fn next_response(&mut self) -> Result<Option<Vec<u8>>, SurfaceError> {
        while !self.done {
            if let Some(event) = self.pending.next() {
                match event.event.as_str() {
                    "response" => {
                        self.spec
                            .validate_response(event.data.as_bytes())
                            .map_err(|_| SurfaceError::OutcomeUnknown)?;
                        return Ok(Some(event.data.into_bytes()));
                    }
                    "end" if event.data.trim() == "{}" && self.pending.len() == 0 => {
                        self.done = true;
                        return Ok(None);
                    }
                    _ => return Err(SurfaceError::OutcomeUnknown),
                }
            }
            let frame = tokio::time::timeout(self.deadline, self.body.frame())
                .await
                .map_err(|_| SurfaceError::TimedOut)?
                .ok_or(SurfaceError::OutcomeUnknown)?
                .map_err(|_| SurfaceError::OutcomeUnknown)?;
            if let Ok(data) = frame.into_data() {
                self.pending = self
                    .decoder
                    .push(&data)
                    .map_err(|_| SurfaceError::OutcomeUnknown)?
                    .into_iter();
            }
        }
        Ok(None)
    }
}

/// Resolve a configured API socket using the documented environment seam. The daemon's client
/// token is intentionally accepted only as an already encoded bearer header, never as a CLI
/// argument or a value printed by this crate.
pub fn socket_from_environment(state_dir: Option<&Path>) -> PathBuf {
    if let Some(socket) = std::env::var_os("RTK_API_SOCKET") {
        return PathBuf::from(socket);
    }
    let state = state_dir
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("RTK_STATE_DIR").map(PathBuf::from))
        .unwrap_or_else(default_state_dir);
    state.join("api").join("rtkd.sock")
}

/// Read a short-lived bearer value from the environment without ever including it in an error.
pub fn authorization_from_environment() -> Option<Zeroizing<String>> {
    std::env::var_os("RTK_API_TOKEN")
        .map(|value| Zeroizing::new(value.to_string_lossy().into_owned()))
}

/// The expected daemon UID is configuration, not a principal assertion. `RTK_SERVER_UID` is used
/// for a dedicated service account; otherwise it defaults to the current account on Unix and to
/// zero on targets without Unix peer credentials.
pub fn expected_uid_from_environment() -> u32 {
    if let Some(uid) = std::env::var_os("RTK_SERVER_UID") {
        // An invalid configured identity must never fall back to trusting this account.
        return uid
            .to_str()
            .and_then(|text| text.parse::<u32>().ok())
            .unwrap_or(u32::MAX);
    }
    #[cfg(unix)]
    {
        nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

pub(crate) fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(root).join("Ratatoskr");
    }
    if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(path).join("ratatoskr");
    }
    if let Some(path) = std::env::var_os("HOME") {
        return PathBuf::from(path)
            .join(".local")
            .join("state")
            .join("ratatoskr");
    }
    PathBuf::from(".ratatoskr")
}

/// Resolve the state directory used by an owned daemon. Arbitrary socket paths are not supported
/// because the daemon lease always publishes its API at `<state>/api/rtkd.sock`.
pub fn daemon_state_for_socket(
    socket: &Path,
    state_dir: Option<&Path>,
    explicit_socket: bool,
) -> Result<PathBuf, SurfaceError> {
    if let Some(state_dir) = state_dir {
        let expected = state_dir.join("api").join("rtkd.sock");
        return (socket == expected)
            .then(|| state_dir.to_owned())
            .ok_or(SurfaceError::CapabilityAbsent);
    }
    let layout_state = socket
        .file_name()
        .filter(|name| *name == "rtkd.sock")
        .and_then(|_| socket.parent())
        .filter(|api| api.file_name().is_some_and(|name| name == "api"))
        .and_then(Path::parent)
        .map(Path::to_owned);
    if let Some(state) = layout_state {
        return Ok(state);
    }
    if explicit_socket {
        Err(SurfaceError::CapabilityAbsent)
    } else {
        Ok(default_state_dir())
    }
}

/// An owned daemon started by a surface for an isolated user install or test session.
pub struct DaemonLease {
    child: Child,
    client: SurfaceClient,
}

impl DaemonLease {
    /// Start `rtkd run` with a fresh bootstrap token delivered over stdin. The child is killed
    /// automatically if the owning surface is dropped before `shutdown` is awaited.
    pub async fn start(state_dir: impl AsRef<Path>) -> Result<Self, SurfaceError> {
        Self::start_owned(state_dir, session::Start::default()).await
    }

    /// As [`Self::start`], started as `start` says.
    pub async fn start_owned(
        state_dir: impl AsRef<Path>,
        start: session::Start,
    ) -> Result<Self, SurfaceError> {
        Self::spawn(state_dir.as_ref(), &daemon_binary(), start).await
    }

    /// Start an owned daemon using an explicit executable path.
    pub async fn start_with_binary(
        state_dir: impl AsRef<Path>,
        binary: impl AsRef<Path>,
    ) -> Result<Self, SurfaceError> {
        Self::spawn(
            state_dir.as_ref(),
            binary.as_ref(),
            session::Start::default(),
        )
        .await
    }

    async fn spawn(
        state_dir: &Path,
        binary: &Path,
        start: session::Start,
    ) -> Result<Self, SurfaceError> {
        let mut stop = Stop::listen().map_err(|_| SurfaceError::Startup)?;
        let state_dir = state_dir.to_owned();
        #[cfg(windows)]
        rtk_crypto::private_fs::directory(&state_dir).map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                SurfaceError::PrivateState
            } else {
                SurfaceError::Startup
            }
        })?;
        #[cfg(unix)]
        std::fs::create_dir_all(&state_dir).map_err(|_| SurfaceError::Startup)?;
        let mut seed = Zeroizing::new([0_u8; 32]);
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *seed)
            .map_err(|_| SurfaceError::Startup)?;
        let (_, token) =
            rtkd_core::api::bootstrap_token(seed.clone()).map_err(|_| SurfaceError::Startup)?;
        let authorization = token.authorization_header().as_str().to_owned();
        let mut child = Command::new(binary)
            .envs(rtk_env::log::child_env())
            .env_remove("RTK_MCP_OAUTH_TOKEN")
            .env_remove("RTK_MCP_INTROSPECTION_AUTHORIZATION")
            .args(["run", "--state-dir"])
            .arg(&state_dir)
            .args(["--token-stdin", "--resume-embedded"])
            .args(start.share.then_some("--share-token"))
            .args(start.person.then_some("--person"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| SurfaceError::Startup)?;
        // Nothing is written there but why it ended.
        let why = child.stdout.take();
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&*seed)
                .await
                .map_err(|_| SurfaceError::Startup)?;
        } else {
            return Err(SurfaceError::Startup);
        }
        let socket = state_dir.join("api").join("rtkd.sock");
        let client = SurfaceClient::new(&socket, rtk_ipc::current_user_id(), authorization);
        let deadline = tokio::time::Instant::now() + START_PATIENCE;
        let startup = async {
            loop {
                if child
                    .try_wait()
                    .map_err(|_| SurfaceError::Startup)?
                    .is_some()
                {
                    return Err(SurfaceError::DaemonEnded(last_words(why).await));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(SurfaceError::TimedOut);
                }
                let probe = client
                    .call(
                        rtk_api::ops::DaemonStatus::spec(),
                        b"{}",
                        Duration::from_millis(250),
                    )
                    .await;
                if probe.is_ok() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        let ready = tokio::select! {
            ready = patiently("The daemon is starting", startup) => ready,
            () = stop.asked() => Err(SurfaceError::Startup),
        };
        if let Err(error) = ready {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(error);
        }
        Ok(Self { child, client })
    }

    pub fn client(&self) -> &SurfaceClient {
        &self.client
    }

    /// Wait until the daemon ends by itself.
    async fn ended(&mut self) {
        let _ = self.child.wait().await;
    }

    pub async fn shutdown(mut self) {
        let grace = Duration::from_secs(5);
        let stopped = tokio::time::timeout(grace, async {
            let _ = self
                .client
                .call(
                    rtk_api::ops::DaemonStop::spec(),
                    br#"{"role":"endpoint"}"#,
                    grace,
                )
                .await;
            self.child.wait().await
        })
        .await;
        if !matches!(stopped, Ok(Ok(_))) {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
    }
}

/// Why a daemon that has ended did not start, by what it left in `output`. What it started may still
/// hold that open, so this does not wait for its end.
async fn last_words(output: Option<tokio::process::ChildStdout>) -> Option<String> {
    let mut words = Vec::new();
    let mut output = output?.take(4096);
    let _ = tokio::time::timeout(Duration::from_secs(1), output.read_to_end(&mut words)).await;
    let words = String::from_utf8_lossy(&words).trim().to_owned();
    (!words.is_empty()).then_some(words)
}

/// Ctrl-C, and on Unix SIGTERM. From the first [`Stop::listen`] on, neither ends this process by
/// itself any more: one that nobody listens to is lost. So whoever starts a daemon listens from
/// before that until its end.
pub(crate) struct Stop {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
}

impl Stop {
    pub(crate) fn listen() -> io::Result<Self> {
        #[cfg(unix)]
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            #[cfg(unix)]
            interrupt: signal(SignalKind::interrupt())?,
            #[cfg(unix)]
            terminate: signal(SignalKind::terminate())?,
            #[cfg(windows)]
            interrupt: tokio::signal::windows::ctrl_c()?,
        })
    }

    /// Until this program is asked to end, since it began to listen.
    pub(crate) async fn asked(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
        #[cfg(windows)]
        self.interrupt.recv().await;
    }
}

/// Say on stderr what is waited for when it takes longer than anybody expects of a command, and
/// again every minute.
pub(crate) async fn patiently<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
    tokio::pin!(wait);
    let begun = tokio::time::Instant::now();
    let mut next = begun + Duration::from_secs(10);
    loop {
        tokio::select! {
            biased;
            done = &mut wait => return done,
            () = tokio::time::sleep_until(next) => {
                let seconds = begun.elapsed().as_secs();
                eprintln!("{what}, for {seconds} s now. A slow or busy computer takes longer; it is still at work.");
                next += Duration::from_secs(60);
            }
        }
    }
}

pub(crate) fn daemon_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("RTKD_BIN") {
        return PathBuf::from(path);
    }
    if let Ok(current) = std::env::current_exe() {
        let binary = format!("rtkd{}", std::env::consts::EXE_SUFFIX);
        let mut directory = current.parent();
        for _ in 0..2 {
            if let Some(parent) = directory {
                let sibling = parent.join(&binary);
                if sibling.is_file() {
                    return sibling;
                }
                directory = parent.parent();
            }
        }
    }
    PathBuf::from(format!("rtkd{}", std::env::consts::EXE_SUFFIX))
}

/// A parsed command invocation. This is public so the MCP adapter can use exactly the same
/// operation-name and argument validation path without duplicating command semantics.
pub struct Invocation {
    pub operation: OperationId,
    pub arguments: Vec<u8>,
    pub secret_value: Option<Zeroizing<Vec<u8>>>,
    /// A secret this process made, shown with the answer that says it is in custody.
    pub(crate) shown_once: Option<Zeroizing<String>>,
    pub generated_idempotency_key: Option<rtk_types::RequestId>,
    pub(crate) trust_bundle: Option<PathBuf>,
    pub(crate) native_open: Option<NativeOpen>,
    pub(crate) native_public_open: Option<rtk_net::Destination>,
    pub(crate) deposit: Option<Deposit>,
    pub(crate) ticket: Option<ticket::Pending>,
    pub(crate) decision: Option<session::Decision>,
    pub(crate) uploads: Vec<transfer::Upload>,
    pub(crate) passphrase: Option<rtk_crypto::Passphrase>,
    /// The terms of `rtk invite SPACE --link`, told again with the link's URL.
    pub(crate) invited: Option<invite_link::Told>,
    pub(crate) direct_notify: Option<(rtk_api::dto::Platform, String, rtk_types::SecretHandleId)>,
    pub(crate) bundle_output: Option<PathBuf>,
    pub(crate) replace_backup: Option<PathBuf>,
    /// The program of a delegate this command stays with until it has ended.
    pub(crate) delegate_program: Option<Vec<String>>,
}

impl Invocation {
    pub fn new(operation: OperationId, arguments: Vec<u8>) -> Self {
        Self {
            operation,
            arguments,
            secret_value: None,
            shown_once: None,
            generated_idempotency_key: None,
            trust_bundle: None,
            native_open: None,
            native_public_open: None,
            deposit: None,
            ticket: None,
            decision: None,
            uploads: Vec::new(),
            passphrase: None,
            invited: None,
            direct_notify: None,
            bundle_output: None,
            replace_backup: None,
            delegate_program: None,
        }
    }
}

/// Build a validated JSON response envelope for a transport or parser outcome.
pub fn reported(
    operation: OperationId,
    outcome: Outcome,
    reason: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "operation": operation,
        "schema": operation.spec().schema_id(),
        "reply": {
            "status": "reported",
            "outcome": outcome,
            "result": null,
            "proposal_id": null,
            "retry_after": null,
            "reason": reason,
        }
    })
}

/// Read a bounded JSON object from a `--args` value. File indirection uses `@path` and is read
/// only for caller-owned request data; secrets have their separate stdin/file path below.
pub fn json_arguments(value: Option<&str>) -> Result<Vec<u8>, SurfaceError> {
    let bytes = match value {
        None => b"{}".to_vec(),
        Some(value) if value.starts_with('@') => {
            let path = value.strip_prefix('@').ok_or(SurfaceError::Malformed)?;
            std::fs::read(path).map_err(|_| SurfaceError::Malformed)?
        }
        Some(value) => value.as_bytes().to_vec(),
    };
    if bytes.len() > rtk_api::dto::MAX_JSON_BYTES {
        return Err(SurfaceError::Malformed);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| SurfaceError::Malformed)?;
    if !value.is_object() {
        return Err(SurfaceError::Malformed);
    }
    Ok(bytes)
}

/// What a backup holds of each space and why it holds no more, or what came back of it (§7.9).
pub(crate) fn backup_contents(result: &serde_json::Value) -> Option<String> {
    use rtk_api::dto::{BackupOmission, BackupSpaceView};
    let spaces: Vec<BackupSpaceView> =
        serde_json::from_value(result.get("spaces")?.clone()).ok()?;
    let restored = result.get("contacts").is_some();
    let mut text = String::from(if restored {
        "Restored from the backup, by space (`rtk backup read` shows it):"
    } else {
        "In this backup, by space:"
    });
    for space in spaces {
        // A name is another member's words: nothing in it may act on a terminal.
        let name: String = space.name.chars().filter(|c| !c.is_control()).collect();
        let id = serde_json::to_value(space.space).ok()?;
        text.push_str(&format!(
            "\n  {name} {}: {} message(s)",
            id.as_str().unwrap_or_default(),
            space.messages
        ));
        for omitted in space.omitted {
            let why = match omitted.reason {
                BackupOmission::NotRequested => "their history was not asked for (--with-history)",
                BackupOmission::BurnClass => "they carry a burn class",
                BackupOmission::Secret => "they are secrets",
                BackupOmission::Gone => "burned, expired or not held here",
                BackupOmission::NotMember => "you no longer read in this space",
                BackupOmission::SizeLimit => "past what one backup takes",
                BackupOmission::NotRestored => {
                    "expired, burned since or not as their author signed"
                }
            };
            text.push_str(&format!("; {} left out: {why}", omitted.messages));
        }
    }
    Some(text)
}

/// Render a validated API value for a human caller. JSON callers receive the original envelope.
pub fn render(value: &serde_json::Value, json_mode: bool) -> String {
    if json_mode {
        return serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    }
    let Some(reply) = value.get("reply") else {
        return serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    };
    if reply.get("status").and_then(serde_json::Value::as_str) == Some("reported") {
        let outcome = reply
            .get("outcome")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("outcome-unknown");
        let reason = reply.get("reason").and_then(serde_json::Value::as_str);
        let mut rendered = match reason {
            Some(reason) => format!("{outcome}: {reason}"),
            None => outcome.to_owned(),
        };
        if let Some(proposal_id) = reply.get("proposal_id").filter(|value| !value.is_null()) {
            // Below a text of several lines, whose last one may be a code to type.
            let apart = if rendered.contains('\n') { '\n' } else { ' ' };
            rendered.push(apart);
            rendered.push_str(&format!("proposal_id={proposal_id}"));
        }
        if let Some(retry_after) = reply.get("retry_after").filter(|value| !value.is_null()) {
            rendered.push_str(&format!(" retry_after={retry_after}"));
        }
        if value["operation"] == OperationId::StateWrite.as_str()
            && let Ok(receipt) =
                serde_json::from_value::<rtk_api::dto::StateWriteReceipt>(reply["result"].clone())
            && let Ok(args) = serde_json::to_string(&receipt)
        {
            rendered.push_str(&format!("\nrtk state result --args '{args}'"));
        }
        if value["operation"] == OperationId::Enroll.as_str()
            && let Some(claim) = reply["result"]["claim"].as_str()
            && let Some(next) = reply["result"]["next"].as_str()
        {
            rendered.push_str(&format!("\nclaim: {claim}\n{next}"));
        }
        return rendered;
    }
    reply.get("result").map_or_else(
        || "completed".to_owned(),
        |result| {
            let decoded = if value["operation"] == OperationId::SecretGet.as_str()
                || value["operation"] == OperationId::SecretList.as_str()
            {
                Some(display_handles(result.clone()))
            } else {
                None
            };
            let result = decoded.as_ref().unwrap_or(result);
            let text =
                serde_json::to_string_pretty(result).unwrap_or_else(|_| "completed".to_owned());
            let above = proposal_text(result)
                .or_else(|| call_media_note(result).map(str::to_owned))
                // A new backup's contents were read before its file was written.
                .or_else(|| result.get("contacts").and_then(|_| backup_contents(result)));
            // Under a long answer, where a terminal ends.
            let below = identity_note(result)
                .or_else(|| {
                    if value["operation"] != OperationId::Checkpoint.as_str() {
                        return None;
                    }
                    let result: rtk_api::dto::CheckpointResult = serde_json::from_value(result.clone()).ok()?;
                    let head = result.checkpoint.decode().ok()?.statement;
                    Some(format!("Compare space {} at epoch {} over a separate trusted channel.\nSafety number {}", head.space, head.epoch, head.safety_number().ok()?))
                })
                .or_else(|| invitation_note(result).map(str::to_owned))
                .or_else(|| refusals_note(result))
                .or_else(|| {
                    [
                        OperationId::SecretGet,
                        OperationId::SecretList,
                        OperationId::SecretRevoke,
                    ]
                    .iter()
                    .any(|op| value["operation"] == op.as_str())
                    .then(|| rtk_types::SECRET_END_NOTICE.to_owned())
                });
            [above, Some(text), below]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("\n")
        },
    )
}

/// Decode public handles for terminal readers. The JSON API retains its canonical artifact.
fn display_handles(mut page: serde_json::Value) -> serde_json::Value {
    let show = |view: &mut serde_json::Value| {
        if let Ok(secret) = serde_json::from_value::<rtk_api::dto::SecretView>(view.clone())
            && let Ok(handle) = secret.handle.decode()
            && let Ok(fields) = serde_json::to_value(handle)
        {
            view["handle"] = fields;
        }
    };
    if let Some(items) = page
        .get_mut("items")
        .and_then(serde_json::Value::as_array_mut)
    {
        items.iter_mut().for_each(show);
    } else {
        show(&mut page);
    }
    page
}

/// PRD §20.1: a proposal is shown in the fixed wording of its decision, which the confirming
/// device renders again and signs. A secret's decision is rendered on that device only.
fn proposal_text(result: &serde_json::Value) -> Option<String> {
    let proposal = serde_json::from_value::<rtk_api::dto::Rce<rtk_proto::Proposal>>(
        result.get("proposal")?.clone(),
    )
    .ok()?
    .decode()
    .ok()?;
    Some(rtk_sdk::render_proposal(&proposal).ok()?.text)
}

/// What somebody needs of the answer to `rtk up`: the ID that others reach this identity by, and
/// what is in force for it.
fn identity_note(result: &serde_json::Value) -> Option<String> {
    let principal = result.get("principal")?.as_str()?;
    let consent = result.pointer("/consent/explanation")?.as_str()?;
    Some(format!("{consent}\nYour ID: {principal}"))
}

/// An invitation that nobody has answered yet looks like one that failed.
fn invitation_note(result: &serde_json::Value) -> Option<&'static str> {
    let waits = result.get("recipient").is_some()
        && result.get("accepted")? == &serde_json::json!(false)
        && result.get("outcome")?.is_null();
    waits.then_some(
        "The invitation is on its way. Nothing tells whether they were asked or have not answered. `rtk airlock list` shows when they joined.",
    )
}

/// A run that used its secret completes, and its tool may not say that it was refused in between.
fn refusals_note(result: &serde_json::Value) -> Option<String> {
    let refusals: Vec<_> = result
        .get("refusals")?
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    (!refusals.is_empty()).then(|| {
        format!(
            "The tool used the secret, and other requests of it for the secret were refused: {}",
            refusals.join(", ")
        )
    })
}

/// PRD §6.14: until a call's media has a §22.4 review record, every human-facing view of the
/// call says it is unproven. The call views carry the machine-readable status as `assurance`,
/// directly, under `call` or in the discovery page.
fn call_media_note(result: &serde_json::Value) -> Option<&'static str> {
    std::iter::once(result)
        .chain(result.get("call"))
        .chain(
            result
                .get("items")
                .and_then(|items| items.as_array())
                .into_iter()
                .flatten()
                .filter(|item| item.get("announcement").is_some()),
        )
        .any(|item| {
            matches!(
                item.get("assurance").and_then(|s| s.as_str()),
                Some("unimplemented" | "implemented-unproven" | "unreviewed")
            )
        })
        .then_some("call media is unproven in this build")
}

/// Find the exit code belonging to a response envelope. Unknown future outcomes remain code 6.
pub fn response_exit_code(value: &serde_json::Value) -> i32 {
    let outcome = value
        .get("reply")
        .and_then(|reply| reply.get("outcome"))
        .and_then(|outcome| {
            outcome
                .as_str()
                .and_then(|text| text.parse::<Outcome>().ok())
        });
    match outcome {
        Some(outcome) => rtk_api::outcomes::exit_code(&outcome) as i32,
        None if value
            .get("reply")
            .and_then(|reply| reply.get("outcome"))
            .is_some() =>
        {
            6
        }
        None => 0,
    }
}

/// Read a secret value from a caller-owned file or stdin. It is bounded before allocation grows.
pub fn read_secret_value(file: Option<&Path>) -> Result<Zeroizing<Vec<u8>>, SurfaceError> {
    read_secret_value_with_capacity(file, None)
}

pub(crate) fn read_secret_value_with_capacity(
    file: Option<&Path>,
    expected_len: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, SurfaceError> {
    if expected_len.is_some_and(|length| length > MAX_SECRET_BYTES) {
        return Err(SurfaceError::Malformed);
    }
    if file.is_none() && io::stdin().is_terminal() {
        #[cfg(any(unix, windows))]
        {
            let _echo = TerminalEchoGuard::disable()?;
            let mut input = stdin_file()?;
            let value = read_terminal_value(&mut input, expected_len)?;
            // A Windows console hands other characters over in its own code page, so what custody
            // kept would differ from what was typed. A pipe or a file carries them unchanged.
            if cfg!(windows) && !value.is_ascii() {
                return Err(SurfaceError::Malformed);
            }
            return Ok(value);
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(SurfaceError::Malformed);
        }
    }
    let capacity = expected_len.unwrap_or(MAX_SECRET_BYTES);
    if let Some(file) = file {
        let mut input = std::fs::File::open(file).map_err(|_| SurfaceError::Malformed)?;
        read_bounded_value(&mut input, capacity)
    } else {
        #[cfg(any(unix, windows))]
        {
            let mut input = stdin_file()?;
            read_bounded_value(&mut input, capacity)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(SurfaceError::Malformed)
        }
    }
}

#[cfg(unix)]
fn stdin_file() -> Result<std::fs::File, SurfaceError> {
    io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .map_err(|_| SurfaceError::Malformed)
}

#[cfg(windows)]
fn stdin_file() -> Result<std::fs::File, SurfaceError> {
    use std::os::windows::io::AsHandle;
    io::stdin()
        .as_handle()
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .map_err(|_| SurfaceError::Malformed)
}

pub(crate) fn read_stdin_line(capacity: usize) -> Result<Zeroizing<Vec<u8>>, SurfaceError> {
    #[cfg(any(unix, windows))]
    {
        let _echo = io::stdin()
            .is_terminal()
            .then(TerminalEchoGuard::disable)
            .transpose()?;
        read_terminal_value(&mut stdin_file()?, Some(capacity))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = capacity;
        Err(SurfaceError::Malformed)
    }
}

fn read_bounded_value<R: io::Read>(
    reader: &mut R,
    capacity: usize,
) -> Result<Zeroizing<Vec<u8>>, SurfaceError> {
    let mut value = Zeroizing::new(Vec::with_capacity(capacity));
    let mut chunk = Zeroizing::new([0_u8; 8192]);
    loop {
        let read = reader
            .read(&mut *chunk)
            .map_err(|_| SurfaceError::Malformed)?;
        if read == 0 {
            break;
        }
        if read > capacity.saturating_sub(value.len()) {
            return Err(SurfaceError::Malformed);
        }
        value.extend_from_slice(&chunk[..read]);
    }
    Ok(value)
}

#[cfg(any(unix, windows))]
fn read_terminal_value<R: io::Read>(
    reader: &mut R,
    capacity: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, SurfaceError> {
    let limit = capacity.unwrap_or(MAX_SECRET_BYTES);
    // One more for the carriage return that ends a line on Windows.
    let mut value = Zeroizing::new(Vec::with_capacity(limit + 1));
    let mut byte = Zeroizing::new([0_u8; 1]);
    loop {
        let read = reader
            .read(&mut *byte)
            .map_err(|_| SurfaceError::Malformed)?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        if value.len() > limit {
            return Err(SurfaceError::Malformed);
        }
        value.push(byte[0]);
    }
    if value.last() == Some(&b'\r') {
        value.pop();
    }
    if value.len() > limit {
        return Err(SurfaceError::Malformed);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Windows console ends a line with both characters, also after a value of full length.
    #[test]
    fn a_typed_value_ends_at_either_kind_of_line() {
        for ending in ["\n", "\r\n", ""] {
            let line = format!("abcd{ending}");
            let read = |limit| read_terminal_value(&mut line.as_bytes(), Some(limit));
            assert_eq!(read(4).unwrap().as_slice(), b"abcd");
            assert!(read(3).is_err());
        }
    }

    #[test]
    fn human_report_keeps_proposal_and_retry_fields() {
        let value = serde_json::json!({
            "reply": {
                "status": "reported",
                "outcome": "ceremony-required",
                "proposal_id": "proposal:aaaaaaaaaaaaaaaaaaaaaaaaaa",
                "retry_after": 30,
                "reason": "approval"
            }
        });
        let text = render(&value, false);
        assert!(text.contains("proposal_id=\"proposal:aaaaaaaaaaaaaaaaaaaaaaaaaa\""));
        assert!(text.contains("retry_after=30"));
    }

    fn completed(result: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"reply": {"status": "completed", "result": result}})
    }

    #[test]
    fn human_run_output_says_what_was_refused_in_between() {
        let mut run = serde_json::json!({"exit": 0, "output": "done"});
        let silent = render(&completed(run.clone()), false);
        assert_eq!(silent, serde_json::to_string_pretty(&run).unwrap());
        run["refusals"] = serde_json::json!(["policy-input-stale", "secret-use-denied"]);
        let text = render(&completed(run), false);
        let last = text.lines().last().unwrap();
        assert!(last.ends_with("were refused: policy-input-stale, secret-use-denied"));
    }

    #[test]
    fn human_call_output_says_the_media_is_unproven() {
        // A call view, and the media status that holds one.
        let view = serde_json::json!({"active": true, "assurance": "unreviewed"});
        let status = serde_json::json!({"connected": true, "call": view});
        let page = serde_json::json!({"items": [
            {"announcement": {}, "assurance": "reviewed"},
            {"announcement": {}, "assurance": "unreviewed"},
        ]});
        for result in [view, status, page] {
            let text = render(&completed(result.clone()), false);
            assert!(text.starts_with("call media is unproven in this build\n"));
            // The state itself follows, unchanged.
            assert!(text.ends_with(&serde_json::to_string_pretty(&result).unwrap()));
        }
        // The machine-readable envelope keeps the status and gains nothing.
        let envelope = completed(serde_json::json!({"active": true, "assurance": "unreviewed"}));
        assert_eq!(
            render(&envelope, true),
            serde_json::to_string(&envelope).unwrap()
        );
        // Other results, and a status that has a review record behind it, are left alone.
        for result in [
            serde_json::json!({"active": true}),
            serde_json::json!({"assurance": "reviewed"}),
        ] {
            let text = render(&completed(result.clone()), false);
            assert_eq!(text, serde_json::to_string_pretty(&result).unwrap());
        }
    }

    #[test]
    fn owned_daemon_rejects_arbitrary_socket_layout() {
        let error = daemon_state_for_socket(Path::new("/tmp/custom.sock"), None, true)
            .expect_err("custom socket must not be silently ignored");
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    }

    #[test]
    fn secret_reader_rejects_length_overruns_without_accepting_partial_input() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("value");
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            read_secret_value_with_capacity(Some(&path), Some(3))
                .unwrap()
                .as_slice(),
            b"abc"
        );
        std::fs::write(&path, b"abcd").unwrap();
        assert!(matches!(
            read_secret_value_with_capacity(Some(&path), Some(3)),
            Err(SurfaceError::Malformed)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn streaming_surface_client_reads_each_sse_response_until_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = tempfile::tempdir().unwrap();
        let socket_path = directory.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let response = rtk_api::ops::StateWatch::response(rtk_api::dto::Reply::Completed {
            result: rtk_api::dto::StateValue {
                unseen_base: false,
                space: rtk_types::SpaceId::from_bytes([1; 16]),
                register: "status".to_owned(),
                seq: rtk_types::Seq(1),
                author: rtk_types::PrincipalId::from_bytes([2; 16]),
                value: rtk_api::dto::ValueView::Unvalidated {
                    value: "ready".into(),
                },
            },
        })
        .unwrap();
        let json = serde_json::to_string(&response).unwrap();
        let body = format!("event: response\ndata: {json}\n\nevent: end\ndata: {{}}\n\n");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
        });
        let client =
            SurfaceClient::new(&socket_path, nix::unistd::geteuid().as_raw(), "Bearer test");
        let request = rtk_api::dto::StateReadRequest {
            space: rtk_types::SpaceId::from_bytes([1; 16]),
            register: "status".to_owned(),
            after: None,
            limit: 1,
        };
        let mut responses = Vec::new();
        client
            .call_stream_to(
                rtk_api::ops::StateWatch::spec(),
                &serde_json::to_vec(&request).unwrap(),
                Duration::from_secs(2),
                async |response| {
                    responses.push(response.to_owned());
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(responses.len(), 1);
        let _: rtk_api::dto::Response<rtk_api::dto::StateValue> =
            serde_json::from_slice(&responses[0]).unwrap();
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn streaming_surface_client_delivers_before_idle_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = tempfile::tempdir().unwrap();
        let socket_path = directory.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let response = rtk_api::ops::StateWatch::response(rtk_api::dto::Reply::Completed {
            result: rtk_api::dto::StateValue {
                unseen_base: false,
                space: rtk_types::SpaceId::from_bytes([3; 16]),
                register: "status".to_owned(),
                seq: rtk_types::Seq(2),
                author: rtk_types::PrincipalId::from_bytes([4; 16]),
                value: rtk_api::dto::ValueView::Unvalidated {
                    value: "live".into(),
                },
            },
        })
        .unwrap();
        let body = format!(
            "event: response\ndata: {}\n\n",
            serde_json::to_string(&response).unwrap()
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                .await
                .unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let client =
            SurfaceClient::new(&socket_path, nix::unistd::geteuid().as_raw(), "Bearer test");
        let request = rtk_api::dto::StateReadRequest {
            space: rtk_types::SpaceId::from_bytes([3; 16]),
            register: "status".to_owned(),
            after: None,
            limit: 1,
        };
        let mut responses = Vec::new();
        let result = client
            .call_stream_to(
                rtk_api::ops::StateWatch::spec(),
                &serde_json::to_vec(&request).unwrap(),
                Duration::from_millis(50),
                async |body| {
                    responses.push(body.to_owned());
                    Ok(())
                },
            )
            .await;
        assert_eq!(result.unwrap_err(), SurfaceError::TimedOut);
        assert_eq!(responses.len(), 1);
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn surface_client_rejects_an_unexpected_daemon_uid() {
        let directory = tempfile::tempdir().unwrap();
        let unary_path = directory.path().join("unary.sock");
        let unary_listener = tokio::net::UnixListener::bind(&unary_path).unwrap();
        let unary_server = tokio::spawn(async move {
            let _ = unary_listener.accept().await.unwrap();
        });
        let unary = SurfaceClient::new(
            &unary_path,
            nix::unistd::geteuid().as_raw().saturating_add(1),
            "Bearer test",
        );
        assert_eq!(
            unary
                .call(
                    rtk_api::ops::DaemonStatus::spec(),
                    b"{}",
                    Duration::from_secs(1),
                )
                .await
                .unwrap_err(),
            SurfaceError::Authentication
        );
        unary_server.await.unwrap();

        let stream_path = directory.path().join("stream.sock");
        let stream_listener = tokio::net::UnixListener::bind(&stream_path).unwrap();
        let stream_server = tokio::spawn(async move {
            let _ = stream_listener.accept().await.unwrap();
        });
        let streaming = SurfaceClient::new(
            &stream_path,
            nix::unistd::geteuid().as_raw().saturating_add(1),
            "Bearer test",
        );
        let request = rtk_api::dto::StateReadRequest {
            space: rtk_types::SpaceId::from_bytes([5; 16]),
            register: "status".to_owned(),
            after: None,
            limit: 1,
        };
        assert_eq!(
            streaming
                .call_stream_to(
                    rtk_api::ops::StateWatch::spec(),
                    &serde_json::to_vec(&request).unwrap(),
                    Duration::from_secs(1),
                    async |_| panic!("an unauthenticated stream cannot emit a response"),
                )
                .await
                .unwrap_err(),
            SurfaceError::Authentication
        );
        stream_server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stream_cannot_publish_a_response_after_its_end_event() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let value = reported(OperationId::StateWatch, Outcome::NotFound, None);
        let body = format!("event: end\ndata: {{}}\n\nevent: response\ndata: {value}\n\n");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
        });
        let client = SurfaceClient::new(&path, nix::unistd::geteuid().as_raw(), "Bearer test");
        let mut seen = 0;
        let result = client.call_stream_to(rtk_api::ops::StateWatch::spec(),
            br#"{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1}"#,
            Duration::from_secs(30), async |_| { seen += 1; Ok(()) }).await;
        assert_eq!(result, Err(SurfaceError::OutcomeUnknown));
        assert_eq!(seen, 0);
        server.await.unwrap();
    }
}
