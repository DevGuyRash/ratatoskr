//! The network bindings (§5, §4.9): one TLS 1.3 listener (rustls through `rtk-net`'s recorded
//! server profile: no TLS 1.2, no 0-RTT, no session tickets) serving
//!
//! - **WSS** at `/v1/ws` (primary): session establishment frames, then session-key-signed frame
//!   batches in, streaming deliveries out;
//! - **HTTPS**: `POST /v1/session/hello` and `/v1/session/prove`; `POST /v1/frames` for
//!   request/response; `GET /v1/poll` (long-poll) and `GET /v1/events` (server-sent events) as
//!   the fallback for networks that block WebSockets. Every authenticated HTTPS request carries
//!   an `rtk-proof` header: the session-key-signed proof over method, path, body hash, timestamp
//!   and nonce;
//! - `POST /v1/recovery`: what a device without a session may say about a recovery of its principal
//!   ([`RecoveryAppeal`](crate::wire::RecoveryAppeal)), signed with its device key;
//! - unauthenticated reads: `GET /v1/journals` (what it sees of its own journals, signed),
//!   `GET /v1/operator-statement` (and its release-log inclusion,
//!   `GET /v1/operator-statement/inclusion`), `GET /v1/directory?q=`, and the KT reads
//!   (`POST /v1/kt/lookup`, `GET /v1/kt/checkpoint`, `GET /v1/kt/consistency`,
//!   `GET /v1/kt/key-changes`).
//!
//! Channel binding (§4.9): on native direct TLS a session proof signs the connection's TLS
//! exporter value; a browser (a request carrying an allowed `Origin`, answered with CORS headers)
//! has no exporter and must hold a `host-trusting` device certificate; behind the configured
//! TLS-terminating proxy, which must present a client certificate from the proxy CA, proofs carry
//! no exporter and no forwarded binding value is accepted. A disallowed `Origin` is refused before
//! any session exists.
//!
//! Every HTTP response carries HSTS. Every unknown path and every identifier that does not
//! exist, is private, or may not be seen gets the same 404 response (§13.9). Edge hardening
//! (ID-4.9-EDGE): a bounded number of connections, a TLS-handshake and header deadline, bounded
//! frames and bodies, an idle timeout, and a write deadline after which a slow client is
//! dropped; one connection's failure never touches another's.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper_util::rt::{TokioIo, TokioTimer};
use rtk_env::log::{Step, note};
use rtk_kt::{LogHead, LookupIdentifier, LookupResult};
use rtk_proto::{
    ClientHello, Frame, FrameBatch, HttpRequestProof, SessionProve, Signed, caps, ops as core_ops,
};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::Outcome;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_util::task::AbortOnDropHandle;

use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::hub::Liveness;
use crate::lanes::{Lanes, Placed};
use crate::limits::Subject;
use crate::router::LinkAnswer;
use crate::router::Router;
use crate::session::{
    ChannelBinding, Session, Sessions, close_frame, decode_body, decode_frame, dispatch,
    ready_frame, refusal,
};

type Body = UnsyncBoxBody<Bytes, Infallible>;
type Incoming = UnsyncBoxBody<Bytes, hyper::Error>;

// One relay aggregates many anonymous clients while keeping every configured rate bound.
const RELAY_RATE_MULTIPLIER: u32 = 50;

/// The TLS exporter label binding a session proof to its connection (§4.9).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-ratatoskr-session";
/// The header carrying an HTTPS request's proof of possession.
pub const PROOF_HEADER: &str = "rtk-proof";

/// Everything a connection needs.
pub(crate) struct Server<P, J> {
    pub(crate) shared: Arc<Shared<P, J>>,
    pub(crate) sessions: Arc<Sessions>,
    pub(crate) router: Arc<Router>,
    pub(crate) tls: rtk_net::tls::ServerTls,
    #[cfg(feature = "ohttp")]
    pub(crate) oblivious_gateways: Vec<Arc<rtk_net::oblivious::Gateway>>,
    pub(crate) relay_lookups: std::collections::BTreeMap<IpAddr, crate::config::Rate>,
    pub(crate) allowed_origins: Vec<String>,
    pub(crate) behind_proxy: bool,
    /// Whether this broker dates its KT checkpoints with its own co-signer (§5.1, §7.6).
    pub(crate) member_operated_log: bool,
    pub(crate) links: Option<Arc<dyn crate::router::LinkService>>,
    pub(crate) statement: Bytes,
}

impl<P, J> Server<P, J> {
    /// The binding a session established over this request gets.
    fn binding(&self, browser: bool, exporter: [u8; 32]) -> ChannelBinding {
        if browser {
            ChannelBinding::Browser
        } else if self.behind_proxy {
            ChannelBinding::Proxied
        } else {
            ChannelBinding::Exporter(exporter)
        }
    }
}

/// What keeps a listener from taking connections, logged when it begins and when it has been over
/// for a while: anybody can connect as often as they like, and a log of each refusal would push out
/// everything else.
#[derive(Default)]
pub(crate) struct Door {
    failing: Trouble,
    full: Trouble,
}

#[derive(Default)]
struct Trouble {
    last: Option<Instant>,
    noted: bool,
}

impl Trouble {
    /// Whether it began or ended with what was `seen` now.
    fn turned(&mut self, seen: bool, now: Instant) -> bool {
        const OVER: Duration = Duration::from_secs(60);
        if seen {
            self.last = Some(now);
        }
        let lasts = self
            .last
            .is_some_and(|last| now.duration_since(last) < OVER);
        std::mem::replace(&mut self.noted, lasts) != lasts
    }
}

impl Door {
    pub(crate) fn accepted<T>(&mut self, accepted: std::io::Result<T>) -> Option<T> {
        let error = accepted.as_ref().err();
        if self.failing.turned(error.is_some(), Instant::now()) {
            note!(
                Change,
                Step::Listener,
                "connections cannot be accepted",
                from = !self.failing.noted,
                to = self.failing.noted,
                os_error = error.and_then(std::io::Error::raw_os_error)
            );
        }
        accepted.ok()
    }

    pub(crate) fn full(&mut self, full: bool) {
        if self.full.turned(full, Instant::now()) {
            note!(
                Change,
                Step::Listener,
                "connections refused at the limit",
                from = !self.full.noted,
                to = self.full.noted
            );
        }
    }
}

/// Accept connections until the broker shuts down.
pub(crate) async fn serve<P, J>(server: Arc<Server<P, J>>, listener: rtk_ipc::Listening)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = server.shared.clone();
    let permits = Arc::new(Semaphore::new(shared.limits.max_connections));
    let mut door = Door::default();
    loop {
        let accepted = tokio::select! {
            accepted = listener.socket.accept() => accepted,
            () = shared.cancel.cancelled() => break,
        };
        let Some((tcp, peer)) = door.accepted(accepted) else {
            continue;
        };
        let permit = permits.clone().try_acquire_owned().ok();
        door.full(permit.is_none());
        let Some(permit) = permit else {
            // At the connection bound: refuse at once rather than queue.
            drop(tcp);
            continue;
        };
        let server = server.clone();
        shared.tracker.spawn(async move {
            if let Err(error) = connection(server, tcp, peer, permit).await {
                note!(
                    Debug,
                    Step::Network,
                    "connection ended",
                    outcome = rtk_types::HasOutcome::outcome(&error),
                    development_detail = rtk_env::log::causes(&error)
                );
            }
        });
    }
}

/// What a request knows of the connection it arrived on.
#[derive(Clone)]
struct Conn {
    ip: IpAddr,
    exporter: [u8; 32],
    /// The connection's place under the connection bound. An upgrade hands it to the WebSocket
    /// session it starts, which keeps it for its whole life (the HTTP connection ends there).
    permit: Arc<std::sync::Mutex<Option<OwnedSemaphorePermit>>>,
}

async fn connection<P, J>(
    server: Arc<Server<P, J>>,
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let _ = tcp.set_nodelay(true);
    let deadline = Duration::from_millis(server.shared.limits.handshake_timeout_ms);
    let config = server
        .tls
        .current()
        .ok_or(BrokerError::Failed("TLS certificate expired"))?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let shared = server.shared.clone();
    let tls = tokio::select! {
        tls = tokio::time::timeout(deadline, acceptor.accept(tcp)) => tls
            .map_err(|_| BrokerError::Failed("TLS handshake deadline"))?
            .map_err(|_| BrokerError::Failed("TLS handshake"))?,
        () = shared.cancel.cancelled() => return Ok(()),
    };
    let mut exporter = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut exporter, EXPORTER_LABEL, None)
        .map_err(|_| BrokerError::Failed("TLS exporter"))?;
    let conn = Conn {
        ip: peer.ip().to_canonical(),
        exporter,
        permit: Arc::new(std::sync::Mutex::new(Some(permit))),
    };
    let service = hyper::service::service_fn(move |request| {
        let server = server.clone();
        let conn = conn.clone();
        async move {
            Ok::<_, Infallible>(
                route(
                    server,
                    request.map(|body: hyper::body::Incoming| body.boxed_unsync()),
                    conn,
                )
                .await,
            )
        }
    });
    let server_limits = shared.limits;
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(deadline)
        .keep_alive(true)
        .max_buf_size(64 * 1024);
    let connection = http
        .serve_connection(
            TokioIo::new(WriteDeadline::new(
                tls,
                Duration::from_millis(server_limits.write_timeout_ms),
            )),
            service,
        )
        .with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        result = connection.as_mut() => {
            result.map_err(|_| BrokerError::Failed("HTTP connection"))?;
        }
        () = shared.cancel.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
    Ok(())
}

/// A connection whose writes must make progress within a deadline: a reader that stops reading
/// fails the pending write (`TimedOut`), which ends the connection, instead of holding it and
/// its task forever. It covers every response body (long-polls, event streams) and the
/// WebSocket an upgrade hands on.
struct WriteDeadline<T> {
    io: T,
    deadline: Duration,
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<T> WriteDeadline<T> {
    fn new(io: T, deadline: Duration) -> Self {
        Self {
            io,
            deadline,
            stalled: None,
        }
    }

    /// A write is pending: fail it once it has been pending for the whole deadline.
    fn stall<R>(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<R>> {
        let deadline = self.deadline;
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(deadline)));
        match timer.as_mut().poll(cx) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the reader stopped reading",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    /// Run one write-side poll, timing a pending one against the deadline.
    fn write_side<R>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        poll: impl FnOnce(&mut T, &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<R>>,
    ) -> std::task::Poll<std::io::Result<R>> {
        match poll(&mut self.io, cx) {
            std::task::Poll::Ready(result) => {
                self.stalled = None;
                std::task::Poll::Ready(result)
            }
            std::task::Poll::Pending => self.stall(cx),
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteDeadline<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteDeadline<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.get_mut()
            .write_side(cx, |io, cx| std::pin::Pin::new(io).poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.get_mut().write_side(cx, |io, cx| {
            std::pin::Pin::new(io).poll_write_vectored(cx, bufs)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut()
            .write_side(cx, |io, cx| std::pin::Pin::new(io).poll_flush(cx))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut()
            .write_side(cx, |io, cx| std::pin::Pin::new(io).poll_shutdown(cx))
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Body> {
    let mut response = Response::new(Full::new(body).boxed_unsync());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Include refusals and malformed requests. All unknown paths share the same response.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex"));
    rtk_net::tls::insert_hsts(headers);
    response
}

/// The one response for every identifier that does not exist, is private, or may not be seen
/// (§13.9): identical status, headers and body.
pub(crate) fn not_found() -> Response<Body> {
    respond(
        StatusCode::NOT_FOUND,
        "text/plain",
        Bytes::from_static(b"not-found"),
    )
}

fn unauthorized() -> Response<Body> {
    respond(
        StatusCode::UNAUTHORIZED,
        "text/plain",
        Bytes::from_static(b"signature-invalid"),
    )
}

fn frames_response(frames: &[Frame]) -> Response<Body> {
    match rtk_codec::to_vec(frames) {
        Ok(bytes) => respond(
            StatusCode::OK,
            "application/vnd.ratatoskr.frames",
            bytes.into(),
        ),
        Err(_) => respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain",
            Bytes::from_static(b"failed"),
        ),
    }
}

fn frame_response(frame: &Frame) -> Response<Body> {
    match frame.encode() {
        Ok(bytes) => respond(
            StatusCode::OK,
            "application/vnd.ratatoskr.frame",
            bytes.into(),
        ),
        Err(_) => respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain",
            Bytes::from_static(b"failed"),
        ),
    }
}

/// Why a request body was not read: it is too large, or it never arrived whole (nothing came within
/// the idle deadline, the upload broke off or was no valid body, or the broker is shutting down).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyRefused {
    TooLarge,
    Stalled,
}

impl BodyRefused {
    /// The answer: `413 malformed` or `408 timed-out`. The connection then closes, since the
    /// rest of the body was never read.
    fn response(self) -> Response<Body> {
        let (status, body): (StatusCode, &'static [u8]) = match self {
            BodyRefused::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, b"malformed"),
            BodyRefused::Stalled => (StatusCode::REQUEST_TIMEOUT, b"timed-out"),
        };
        closing(respond(status, "text/plain", Bytes::from_static(body)))
    }
}

/// `response`, closing the connection after it.
fn closing(mut response: Response<Body>) -> Response<Body> {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// Read a request body of at most `limit` bytes, each part arriving within the idle deadline of
/// the one before: a client that declares a body and withholds it holds its connection no
/// longer than that, and never past shutdown.
async fn read_body<P, J>(
    shared: &Shared<P, J>,
    body: Incoming,
    limit: usize,
) -> Result<Bytes, BodyRefused> {
    let mut collected = bytes::BytesMut::new();
    read_parts(shared, body, limit, |data| {
        collected.extend_from_slice(&data)
    })
    .await?;
    Ok(collected.freeze())
}

async fn read_parts<P, J>(
    shared: &Shared<P, J>,
    body: Incoming,
    limit: usize,
    mut append: impl FnMut(Bytes),
) -> Result<(), BodyRefused> {
    let idle = Duration::from_millis(shared.limits.idle_timeout_ms);
    let mut body = Limited::new(body, limit);
    loop {
        let frame = tokio::select! {
            frame = tokio::time::timeout(idle, body.frame()) => {
                frame.map_err(|_| BodyRefused::Stalled)?
            }
            () = shared.cancel.cancelled() => return Err(BodyRefused::Stalled),
        };
        match frame {
            None => return Ok(()),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    append(data);
                }
            }
            Some(Err(error)) if error.is::<http_body_util::LengthLimitError>() => {
                return Err(BodyRefused::TooLarge);
            }
            Some(Err(_)) => return Err(BodyRefused::Stalled),
        }
    }
}

async fn route<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    conn: Conn,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let started = tokio::time::Instant::now();
    let response = route_inner(server, request, conn).await;
    if response.status() == StatusCode::NOT_FOUND {
        crate::session::hold_refusal(started + crate::session::NOT_FOUND_FLOOR).await;
    }
    response
}

async fn route_inner<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    conn: Conn,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (ip, exporter) = (conn.ip, conn.exporter);
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    let session_path = matches!(
        path.as_str(),
        "/v1/ws"
            | "/v1/session/hello"
            | "/v1/session/prove"
            | "/v1/frames"
            | "/v1/poll"
            | "/v1/events"
    );
    #[cfg(feature = "ohttp")]
    if method == Method::POST && path == "/v1/ohttp" {
        return oblivious(server, request, conn).await;
    }
    if path == "/v1/enrollment/device-code" {
        return device_code(&server, request, ip).await;
    }
    if method == Method::POST && path == "/v1/recovery" {
        return recovery_appeal(&server, request, ip).await;
    }
    if method == Method::POST && path == "/v1/enrollment/request" {
        return enrollment_request(&server, request, ip).await;
    }
    if method == Method::POST
        && let Some(registration) = path.strip_prefix("/ratatoskr-ingest/")
    {
        return ingest(&server, registration, request, ip).await;
    }
    if !session_path {
        return public_read(server, request, ip, false).await;
    }
    // A browser names its origin; only allowed origins may open or use sessions (§4.9).
    let origin = match request.headers().get(header::ORIGIN) {
        None => None,
        Some(origin) => match origin.to_str() {
            Ok(text) if server.allowed_origins.iter().any(|a| a == text) => Some(origin.clone()),
            _ => {
                return respond(
                    StatusCode::FORBIDDEN,
                    "text/plain",
                    Bytes::from_static(b"policy-denied"),
                );
            }
        },
    };
    let browser = origin.is_some();
    let mut response = match (method, path.as_str()) {
        (Method::OPTIONS, _) if browser => preflight(),
        // A browser cannot add an arbitrary header to a WebSocket handshake.
        (Method::GET, "/v1/ws")
            if browser
                && request
                    .headers()
                    .get(header::SEC_WEBSOCKET_PROTOCOL)
                    .is_none_or(|v| v != "rtk.host-trusting.v1") =>
        {
            browser_notice()
        }
        (Method::POST, "/v1/session/hello" | "/v1/session/prove")
            if browser
                && request
                    .headers()
                    .get("rtk-browser-notice")
                    .is_none_or(|v| v != "host-trusting") =>
        {
            browser_notice()
        }
        // Real-runtime transport faults (§15.4), before any session state changes.
        (Method::GET, "/v1/ws") if rtk_env::failpoint!("broker.block_upgrade").is_err() => {
            not_found()
        }
        (Method::GET, "/v1/poll") if rtk_env::failpoint!("broker.block_poll").is_err() => {
            not_found()
        }
        (Method::POST, "/v1/session/hello")
            if rtk_env::failpoint!("broker.block_hello").is_err() =>
        {
            not_found()
        }
        (Method::GET, "/v1/ws") => websocket(server, request, &conn),
        (Method::POST, "/v1/session/hello") => session_hello(server, request).await,
        (Method::POST, "/v1/session/prove") => {
            let binding = server.binding(browser, exporter);
            session_prove(server, request, ip, binding).await
        }
        (Method::POST, "/v1/frames")
            if rtk_env::failpoint!("broker.block_frames").is_err()
                || (request.uri().query().is_none()
                    && rtk_env::failpoint!("broker.block_cleanup").is_err()) =>
        {
            not_found()
        }
        (Method::POST, "/v1/frames") => frames(server, request).await,
        (Method::GET, "/v1/poll") => poll(server, request).await,
        (Method::GET, "/v1/events") => events(server, request).await,
        _ => not_found(),
    };
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(header::VARY, HeaderValue::from_static("origin"));
    }
    response
}

fn browser_notice() -> Response<Body> {
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "browser session awaits host-trusting notice acknowledgement"
    );
    respond(StatusCode::PRECONDITION_REQUIRED,"text/plain",Bytes::from_static(b"Host-trusting browser. Whoever serves this page can change its code and read or change sealed content. Display this before connecting. Then use RTK-Browser-Notice: host-trusting or the WebSocket protocol rtk.host-trusting.v1."))
}

/// The CORS preflight answer for an allowed browser origin.
fn preflight() -> Response<Body> {
    let mut response = respond(StatusCode::NO_CONTENT, "text/plain", Bytes::new());
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type, rtk-proof, rtk-browser-notice"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    response
}

async fn session_hello<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let limit = server.shared.limits.max_frame_bytes;
    let body = match read_body(&server.shared, request.into_body(), limit).await {
        Ok(body) => body,
        Err(refused) => return refused.response(),
    };
    let result: BrokerResult<Frame> = async {
        let hello = decode_frame(&body, limit)?.open::<ClientHello>()?;
        let challenge = server.sessions.hello(&server.shared, hello).await?;
        Ok(Frame::wrap(0, &challenge)?)
    }
    .await;
    match result {
        Ok(frame) => frame_response(&frame),
        Err(error) => frame_response(&refusal(&error)),
    }
}

async fn session_prove<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    ip: IpAddr,
    binding: ChannelBinding,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let limit = server.shared.limits.max_frame_bytes;
    let body = match read_body(&server.shared, request.into_body(), limit).await {
        Ok(body) => body,
        Err(refused) => return refused.response(),
    };
    let prove = match decode_frame(&body, limit).and_then(|frame| Ok(frame.open::<SessionProve>()?))
    {
        Ok(prove) => prove,
        Err(error) => return frame_response(&refusal(&error)),
    };
    let idle = Duration::from_millis(server.shared.limits.long_poll_ms);
    match server
        .sessions
        .prove(&server.shared, prove, ip, binding, Liveness::https(idle))
        .await
        .and_then(|session| ready_frame(&session))
    {
        Ok(frame) => frame_response(&frame),
        Err(error) => frame_response(&refusal(&error)),
    }
}

/// The session behind an HTTPS request, after checking its proof of possession: refused
/// `signature-invalid`, or `overloaded` with a retry delay when the session's replay memory is
/// full (see [`unauthenticated`]).
async fn authenticate<P, J>(
    server: &Server<P, J>,
    parts: &http::request::Parts,
    body: Bytes,
) -> BrokerResult<Arc<Session>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = &server.shared;
    let invalid = || BrokerError::refused(Outcome::SignatureInvalid);
    let proof = parts
        .headers
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 4_096)
        .and_then(|value| data_encoding::BASE64URL_NOPAD.decode(value.as_bytes()).ok())
        .and_then(|bytes| decode_body::<Signed<HttpRequestProof>>(&bytes).ok())
        .ok_or_else(invalid)?;
    let now = shared.now();
    let session = server
        .sessions
        .get(proof.statement.session, now)
        .ok_or_else(invalid)?;
    let path = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let verifier = session.clone();
    let clock = shared.clock.clone();
    let method = parts.method.clone();
    let limits = shared.limits;
    crate::space::run_compute(shared, move || {
        verifier.verify_request(
            &proof,
            method.as_str(),
            &path,
            &body,
            clock.as_ref(),
            &limits,
        )
    })
    .await?;
    if session.ended(shared.now()).is_some() {
        return Err(invalid());
    }
    session.liveness.heard();
    Ok(session)
}

/// The answer to a request that failed [`authenticate`].
fn unauthenticated(error: BrokerError) -> Response<Body> {
    match error {
        BrokerError::Overloaded { retry_after } => {
            overloaded(StatusCode::TOO_MANY_REQUESTS, retry_after)
        }
        _ => unauthorized(),
    }
}

/// An `overloaded` answer with its retry delay in `Retry-After` (whole seconds, at least one).
fn overloaded(status: StatusCode, retry_after: rtk_types::DurationMs) -> Response<Body> {
    let mut response = respond(status, "text/plain", Bytes::from_static(b"overloaded"));
    let seconds = retry_after.as_millis().div_ceil(1_000).max(1);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

async fn frames<P, J>(server: Arc<Server<P, J>>, request: Request<Incoming>) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (parts, body) = request.into_parts();
    let body = match read_body(&server.shared, body, server.shared.limits.max_body_bytes).await {
        Ok(body) => body,
        Err(refused) => return refused.response(),
    };
    let session = match authenticate(&server, &parts, body.clone()).await {
        Ok(session) => session,
        Err(error) => return unauthenticated(error),
    };
    let Ok(requests) = decode_body::<Vec<Frame>>(&body) else {
        return frames_response(&[refusal(&BrokerError::refused(Outcome::Malformed))]);
    };
    if requests.len() > 256 {
        return frames_response(&[refusal(&BrokerError::refused(Outcome::Malformed))]);
    }
    // Each frame is held to the frame limit that bounds a WSS message, before anything is
    // dispatched: the body limit bounds only the whole request.
    let max_frame = server.shared.limits.max_frame_bytes;
    if requests
        .iter()
        .any(|frame| frame.encode().map_or(true, |bytes| bytes.len() > max_frame))
    {
        return respond(
            StatusCode::PAYLOAD_TOO_LARGE,
            "text/plain",
            Bytes::from_static(b"malformed"),
        );
    }
    // The responses are held until the batch ends, so their total is bounded too: once a
    // response body's worth is collected, the remaining requests are not run and are answered
    // `overloaded` (the client sends them again), never amplified into an unbounded response.
    let budget = server.shared.limits.max_body_bytes;
    let retry_after = rtk_types::DurationMs::from_millis(server.shared.limits.retry_after_ms);
    let mut size = 0usize;
    // The signed opt-in selects the return path only. Recovery suppresses
    // the live channel, so keep its cursor answers in the POST.
    let live = server.shared.journals.mode() != crate::journal::ServingMode::FailClosed
        && query_value(&parts.uri, "live") == Some("1");
    let mut responses = Vec::new();
    for frame in requests {
        // A request in the batch after the session ended (a `session.close` earlier in the
        // batch, a revocation, expiry) is not run: the batch stops with the close.
        if let Some(reason) = session.ended(server.shared.now()) {
            responses.extend(close_frame(reason));
            break;
        }
        if size >= budget {
            let mut answer = refusal(&BrokerError::Overloaded { retry_after });
            answer.corr = frame.corr;
            responses.push(answer);
            continue;
        }
        let answers = match crate::lanes::HttpLanes::place(&server, &session, frame, live).await {
            Placed::Here(frame) => {
                dispatch(
                    &server.shared,
                    &server.sessions,
                    &server.router,
                    &session,
                    frame,
                    None,
                    None,
                )
                .await
            }
            Placed::Waits => continue,
            Placed::Answer(answers) => answers,
        };
        for response in answers {
            size = size.saturating_add(response.body.len());
            responses.push(response);
        }
    }
    frames_response(&responses)
}

fn query_value<'a>(uri: &'a http::Uri, key: &str) -> Option<&'a str> {
    uri.query()?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

async fn poll<P, J>(server: Arc<Server<P, J>>, request: Request<Incoming>) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (parts, _) = request.into_parts();
    let session = match authenticate(&server, &parts, Bytes::new()).await {
        Ok(session) => session,
        Err(error) => return unauthenticated(error),
    };
    let shared = server.shared.clone();
    let wait = query_value(&parts.uri, "wait_ms")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(shared.limits.long_poll_ms)
        .min(shared.limits.long_poll_ms);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait);
    let page = shared.limits.catch_up_page;
    let _open = session.liveness.stream();
    let mut delivery_changed = session.delivery_changed.subscribe();
    loop {
        let frames = match session.ready_frames(&shared, page).await {
            Ok(frames) => frames,
            Err(error) => return frames_response(&[refusal(&error)]),
        };
        if !frames.is_empty() {
            return frames_response(&frames);
        }
        if let Some(reason) = session.closer.reason() {
            return frames_response(&close_frame(reason).into_iter().collect::<Vec<_>>());
        }
        let pending = session.delivery_pending().await;
        tokio::select! {
            () = tokio::time::sleep(crate::session::DELIVERY_RETRY), if pending => {}
            _ = delivery_changed.changed() => {}
            live = session.next_live(), if !pending => match live {
                Some(live) => session.absorb(live).await,
                None => return frames_response(&[]),
            },
            () = tokio::time::sleep_until(deadline) => return frames_response(&[]),
            () = session.closer.closed() => {}
            () = shared.cancel.cancelled() => return frames_response(&[]),
        }
    }
}

async fn events<P, J>(server: Arc<Server<P, J>>, request: Request<Incoming>) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (parts, _) = request.into_parts();
    let session = match authenticate(&server, &parts, Bytes::new()).await {
        Ok(session) => session,
        Err(error) => return unauthenticated(error),
    };
    let shared = server.shared.clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(shared.limits.catch_up_page);
    let pump_shared = shared.clone();
    shared.tracker.spawn(async move {
        let shared = pump_shared;
        let page = shared.limits.catch_up_page;
        let keepalive = Duration::from_secs(15);
        let mut next_keepalive = tokio::time::Instant::now() + keepalive;
        let write = Duration::from_millis(shared.limits.write_timeout_ms);
        // A reader that stops reading fills the stream's channel: past the write deadline it is
        // dropped like any slow client, and shutdown never waits on it.
        let push = |chunk: Bytes| {
            let tx = &tx;
            let cancel = &shared.cancel;
            async move {
                tokio::select! {
                    sent = tokio::time::timeout(write, tx.send(chunk)) => matches!(sent, Ok(Ok(()))),
                    () = cancel.cancelled() => false,
                }
            }
        };
        let event = |frame: &Frame| {
            frame.encode().ok().map(|bytes| {
                Bytes::from(format!(
                    "data: {}\n\n",
                    data_encoding::BASE64URL_NOPAD.encode(&bytes)
                ))
            })
        };
        let _open = session.liveness.stream();
        let mut delivery_changed = session.delivery_changed.subscribe();
        loop {
            let frames = match session.ready_frames(&shared, page).await {
                Ok(frames) => frames,
                Err(error) => vec![refusal(&error)],
            };
            for frame in &frames {
                let Some(chunk) = event(frame) else { continue };
                if !push(chunk).await {
                    return;
                }
            }
            if let Some(reason) = session.closer.reason() {
                if let Some(chunk) = close_frame(reason).as_ref().and_then(event) {
                    push(chunk).await;
                }
                return;
            }
            if !frames.is_empty() { continue; }
            let pending = session.delivery_pending().await;
            tokio::select! {
                () = tokio::time::sleep(crate::session::DELIVERY_RETRY), if pending => {}
                _ = delivery_changed.changed() => {}
                live = session.next_live(), if !pending => match live {
                    Some(live) => session.absorb(live).await,
                    None => return,
                },
                () = tokio::time::sleep_until(next_keepalive) => {
                    if !push(Bytes::from_static(b": keep-alive\n\n")).await {
                        return;
                    }
                    next_keepalive = tokio::time::Instant::now() + keepalive;
                }
                () = session.closer.closed() => {}
                () = shared.cancel.cancelled() => return,
                () = tx.closed() => return,
            }
        }
    });
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|chunk| (Ok::<_, Infallible>(hyper::body::Frame::data(chunk)), rx))
    });
    let mut response = Response::new(StreamBody::new(stream).boxed_unsync());
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    rtk_net::tls::insert_hsts(headers);
    response
}

/// A Listed transparent space's feed (§17.5): `/v1/feeds/<space>.atom` or `.json`.
async fn feed<P, J>(
    server: Arc<Server<P, J>>,
    path: &str,
    ip: IpAddr,
    relayed: bool,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let name = &path["/v1/feeds/".len()..];
    let Some((hex, format)) = name.split_once('.') else {
        return not_found();
    };
    let space = data_encoding::HEXLOWER
        .decode(hex.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .map(rtk_types::SpaceId::from_bytes);
    let (Some(space), "atom" | "json") = (space, format) else {
        return not_found();
    };
    let shared = &server.shared;
    let aggregate = relayed && server.relay_lookups.contains_key(&ip);
    let rate = shared.rates.feeds;
    let rate = crate::config::Rate {
        count: rate
            .count
            .saturating_mul(if aggregate { RELAY_RATE_MULTIPLIER } else { 1 }),
        ..rate
    };
    if !shared.limiter.allow(
        if aggregate { "ohttp-feed" } else { "feed" },
        &[(Subject::Address(ip), rate)],
        shared.now(),
    ) {
        return respond(
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            Bytes::from_static(b"overloaded"),
        );
    }
    let feed = match crate::posts::feed(shared, space).await {
        Ok(feed) => feed,
        Err(crate::BrokerError::Overloaded { .. }) => {
            return respond(
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                Bytes::from_static(b"overloaded"),
            );
        }
        Err(_) => return not_found(),
    };
    if format == "atom" {
        respond(
            StatusCode::OK,
            "application/atom+xml; charset=utf-8",
            Bytes::from(crate::feed::atom(space, &feed)),
        )
    } else {
        respond(
            StatusCode::OK,
            "application/feed+json",
            Bytes::from(crate::feed::json_feed(space, &feed)),
        )
    }
}

async fn directory<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    ip: IpAddr,
    relayed: bool,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = &server.shared;
    let aggregate = relayed && server.relay_lookups.contains_key(&ip);
    let rate = shared.rates.directory_searches;
    let rate = crate::config::Rate {
        count: rate
            .count
            .saturating_mul(if aggregate { RELAY_RATE_MULTIPLIER } else { 1 }),
        ..rate
    };
    if !shared.limiter.allow(
        if aggregate {
            "ohttp-directory-search"
        } else {
            "directory-search"
        },
        &[(Subject::Address(ip), rate)],
        shared.now(),
    ) {
        return respond(
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            Bytes::from_static(b"overloaded"),
        );
    }
    let query = query_value(request.uri(), "q").unwrap_or("");
    if query.len() > 256 {
        return not_found();
    }
    let query = percent_decode(query);
    let from = match query_value(request.uri(), "from").map(str::parse) {
        None => 0,
        Some(Ok(from)) => from,
        Some(Err(_)) => return not_found(),
    };
    let mut cards = shared.directory.search(&query, from);
    if let Some(policy) = &shared.metadata {
        policy.rank(&mut cards).await;
    }
    match rtk_codec::to_vec(&cards) {
        Ok(bytes) => respond(
            StatusCode::OK,
            "application/vnd.ratatoskr.cards",
            bytes.into(),
        ),
        Err(_) => not_found(),
    }
}

/// Shared handlers: the OHTTP gateway cannot route an inner request into a session.
async fn public_read<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    ip: IpAddr,
    relayed: bool,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    if server.shared.journals.mode() == crate::journal::ServingMode::FailClosed
        && (path.starts_with("/l/") || path.starts_with("/v1/feeds/") || path == "/v1/directory")
    {
        return closing(respond(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            Bytes::from(server.shared.journals.restore_refusal().to_string()),
        ));
    }
    // One address budget covers all public reads of the authority log.
    if matches!(
        (&method, path.as_str()),
        (&Method::POST, "/v1/kt/lookup")
            | (
                &Method::GET,
                "/v1/kt/checkpoint"
                    | "/v1/kt/consistency"
                    | crate::KEY_CHANGES
                    | "/v1/operator-statement/consistency"
            )
    ) {
        let shared = &server.shared;
        // Only an operator-declared transport peer gets an aggregate KT allowance.
        // OHTTP by itself says nothing about how many people share this address.
        let declared = server.relay_lookups.get(&ip).filter(|_| relayed);
        let (bucket, rate, refusal) = match declared {
            Some(&rate) if shared.rates.lookups.count != 0 => {
                ("ohttp-kt-lookup", rate, rtk_net::fetch::KT_RELAY_LIMIT)
            }
            _ => (
                "kt-lookup",
                shared.rates.lookups,
                rtk_net::fetch::KT_ADDRESS_LIMIT,
            ),
        };
        if !shared
            .limiter
            .allow(bucket, &[(Subject::Address(ip), rate)], shared.now())
        {
            return respond(
                StatusCode::TOO_MANY_REQUESTS,
                "text/plain",
                Bytes::from_static(refusal),
            );
        }
    }
    match (method, path.as_str()) {
        (Method::GET, "/v1/status") => {
            let (status, label, e1) =
                match server.shared.journals.primary.primary_durability().await {
                    Ok(d) => (StatusCode::OK, d.label(), d.supports_e1()),
                    Err(_) => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "primary durability unknown",
                        false,
                    ),
                };
            let body = serde_json::json!({"primary_durability": label, "e1": e1});
            respond(status, "application/json", Bytes::from(body.to_string()))
        }
        (Method::GET, crate::config::PARTNER_LIST_PATH) => {
            use tokio::io::AsyncReadExt;
            let path = server
                .shared
                .state_directory
                .join(crate::config::PUBLIC_PARTNERS);
            let Ok(file) = tokio::fs::File::open(path).await else {
                return not_found();
            };
            let mut body = Vec::new();
            let limit = crate::config::MAX_PARTNER_LIST;
            if file
                .take(limit as u64 + 1)
                .read_to_end(&mut body)
                .await
                .is_err()
                || body.len() > limit
            {
                return not_found();
            }
            respond(
                StatusCode::OK,
                "application/vnd.ratatoskr.partner-orgs",
                Bytes::from(body),
            )
        }
        // Signed, so that a member can keep it as what this server said of itself then.
        (Method::GET, "/v1/journals") => {
            let report = crate::journal_report::report(
                &server.shared.journals,
                server.shared.journals.mode(),
                &server.shared.bounds,
                server.shared.now(),
            )
            .await;
            let signed = Signed::sign(report, server.shared.keys.signing());
            match signed.map(|signed| rtk_codec::to_vec(&signed)) {
                Ok(Ok(bytes)) => respond(
                    StatusCode::OK,
                    "application/vnd.ratatoskr.journal-report",
                    Bytes::from(bytes),
                ),
                _ => respond(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "text/plain",
                    Bytes::from_static(b"journal report"),
                ),
            }
        }
        (Method::GET, path @ ("/v1/operator-statement" | "/v1/operator-statement/inclusion")) => {
            let Some(proof) = server.shared.operator.proof() else {
                return respond(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    Bytes::from_static(b"operator statement awaiting witnesses"),
                );
            };
            if path.ends_with("/inclusion") {
                respond(
                    StatusCode::OK,
                    "application/vnd.ratatoskr.operator-inclusion",
                    proof,
                )
            } else {
                respond(
                    StatusCode::OK,
                    "application/vnd.ratatoskr.operator-statement",
                    server.statement.clone(),
                )
            }
        }
        // What it said before (§3.8), for a monitor that was away.
        (Method::GET, "/v1/operator-statement/earlier") => {
            let Some(after) =
                query_value(request.uri(), "after").and_then(|v| v.parse::<u64>().ok())
            else {
                return not_found();
            };
            match rtk_codec::to_vec(server.shared.operator.earlier(after)) {
                Ok(body) => respond(StatusCode::OK, "application/octet-stream", body.into()),
                Err(_) => not_found(),
            }
        }
        (Method::GET, "/v1/operator-statement/consistency") => {
            kt_consistency(server, request).await
        }
        (Method::GET, "/v1/directory") => directory(server, request, ip, relayed).await,
        (Method::POST, "/v1/kt/lookup") => kt_lookup(server, request).await,
        (Method::POST, crate::projection::PATH) => projection(server, request, ip).await,
        (Method::GET, "/v1/kt/checkpoint") => kt_checkpoint(server).await,
        (Method::GET, "/v1/kt/consistency") => kt_consistency(server, request).await,
        (Method::GET, crate::KEY_CHANGES) => key_changes(server).await,
        (Method::GET, path) if path.starts_with("/v1/feeds/") => {
            feed(server, path, ip, relayed).await
        }
        (Method::GET | Method::POST, path) if path.starts_with("/l/") => {
            link(server, request, ip, relayed).await
        }
        (Method::GET, path) if path == "/r" || path.starts_with("/r/") => locator_page(),
        _ => not_found(),
    }
}
#[cfg(feature = "ohttp")]
async fn oblivious<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    conn: Conn,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Bound unauthenticated HPKE work before submitting it to the sequencer's pool.
    // Envelope work has its own budget; disabling links must not disable other relayed reads.
    let rate = server.shared.rates.oblivious_requests;
    if !server.shared.limiter.allow(
        "ohttp",
        &[(
            Subject::Address(conn.ip),
            crate::config::Rate {
                count: if server.relay_lookups.contains_key(&conn.ip) {
                    rate.count.saturating_mul(RELAY_RATE_MULTIPLIER)
                } else {
                    rate.count
                },
                per_ms: rate.per_ms,
            },
        )],
        server.shared.now(),
    ) {
        return respond(
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            Bytes::from_static(b"overloaded"),
        );
    }
    if request
        .headers()
        .get(header::CONTENT_TYPE)
        .is_none_or(|value| value != "message/ohttp-req")
    {
        return not_found();
    }
    let Ok(body) = read_body(&server.shared, request.into_body(), 1024 * 1024).await else {
        return not_found();
    };
    let shared = server.shared.clone();
    let now = shared.now();
    let gateways = server.oblivious_gateways.clone();
    let Ok(decoded) = shared.journals.compute().submit(move || {
        gateways
            .iter()
            .find_map(|gateway| gateway.decapsulate_public_request(&body, now).ok())
    }) else {
        return respond(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            Bytes::from_static(b"overloaded"),
        );
    };
    let Ok(Some((inner, response))) = decoded.await else {
        return not_found();
    };
    let body = http_body_util::Full::new(Bytes::from_owner(inner.body))
        .map_err(|never| match never {})
        .boxed_unsync();
    let Ok(inner) = Request::builder()
        .method(inner.method)
        .uri(inner.destination.url())
        .body(body)
    else {
        return not_found();
    };
    let inner = public_read(server, inner, conn.ip, true).await;
    let status = inner.status();
    let guide = inner.headers().get(rtk_net::fetch::LINK_GUIDE).cloned();
    let Ok(body) =
        http_body_util::Limited::new(inner.into_body(), rtk_net::oblivious::MAX_RESPONSE_BYTES)
            .collect()
            .await
    else {
        return unanswered();
    };
    let body = body.to_bytes();
    let Ok(encoded) = shared
        .journals
        .compute()
        .submit(move || response.encapsulate_with_link_guide(status, &body, guide.as_ref()))
    else {
        return unanswered();
    };
    match encoded.await {
        Ok(Ok(body)) => respond(StatusCode::OK, "message/ohttp-res", body.into()),
        _ => unanswered(),
    }
}

/// The relayed request was carried out and its answer cannot be sealed: neither a refusal nor a
/// reason to believe that nothing happened.
#[cfg(feature = "ohttp")]
fn unanswered() -> Response<Body> {
    respond(
        StatusCode::INTERNAL_SERVER_ERROR,
        "text/plain",
        Bytes::from_static(b"outcome-unknown"),
    )
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let escaped = (byte == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match (byte, escaped) {
            (_, Some(decoded)) => {
                out.push(decoded);
                i += 3;
            }
            (b'+', None) => {
                out.push(b' ');
                i += 1;
            }
            (other, None) => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a device without a session may say about a recovery of its principal (§4.6).
async fn recovery_appeal<P, J>(
    server: &Server<P, J>,
    request: Request<Incoming>,
    ip: IpAddr,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = &server.shared;
    if !shared.limiter.allow(
        "recovery-appeal",
        &[(Subject::Address(ip), shared.rates.lookups)],
        shared.now(),
    ) {
        return closing(overloaded(
            StatusCode::TOO_MANY_REQUESTS,
            rtk_types::DurationMs::from_millis(shared.rates.lookups.per_ms),
        ));
    }
    let Ok(body) = read_body(shared, request.into_body(), 4_096).await else {
        return closing(not_found());
    };
    let Ok(appeal) = decode_body::<crate::wire::RecoveryAppeal>(&body) else {
        return not_found();
    };
    use crate::wire::RecoveryAppeal;
    let changed = match &appeal {
        RecoveryAppeal::Read(_) => None,
        RecoveryAppeal::Object(veto) => Some(veto.statement.principal),
        RecoveryAppeal::Remove { removal, .. } => Some(removal.statement.principal),
    };
    let answered = crate::identity::appeal(shared, appeal).await;
    if let (Some(principal), Ok(_)) = (changed, &answered) {
        crate::identity::followed(shared, None, principal).await;
    }
    match answered {
        Ok(entries) => match rtk_codec::to_vec(&entries) {
            Ok(bytes) => respond(StatusCode::OK, "application/octet-stream", bytes.into()),
            Err(_) => not_found(),
        },
        // Which principals are here, and which of them recover, is nobody else's business.
        Err(BrokerError::Refused(Outcome::NotAdmitted)) => not_found(),
        // Told only to a device that could have objected.
        Err(BrokerError::Refused(Outcome::PolicyInputStale)) => respond(
            StatusCode::GONE,
            "text/plain",
            Bytes::from_static(b"expired"),
        ),
        Err(error) => enrollment_failure(error),
    }
}

fn enrollment_failure(error: BrokerError) -> Response<Body> {
    match error {
        BrokerError::Overloaded { retry_after } => {
            overloaded(StatusCode::TOO_MANY_REQUESTS, retry_after)
        }
        BrokerError::Refused(Outcome::CasConflict) => respond(
            StatusCode::CONFLICT,
            "text/plain",
            Bytes::from_static(b"cas-conflict"),
        ),
        _ => respond(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            Bytes::from_static(b"target-unavailable"),
        ),
    }
}

/// A provider's delivery to a host-terminated ingest registration (§17.3 I-2).
async fn ingest<P, J>(
    server: &Server<P, J>,
    registration: &str,
    request: Request<Incoming>,
    ip: IpAddr,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = &server.shared;
    let Ok(id) = registration.parse::<rtk_types::RegistrationId>() else {
        return closing(not_found());
    };
    let later = rtk_types::DurationMs::from_secs(30);
    if shared.journals.mode() != crate::ServingMode::Serving {
        return closing(overloaded(StatusCode::SERVICE_UNAVAILABLE, later));
    }
    if !shared.limiter.allow(
        "ingest",
        &[(Subject::Address(ip), shared.rates.lookups)],
        shared.now(),
    ) {
        return closing(overloaded(StatusCode::TOO_MANY_REQUESTS, later));
    }
    let (parts, body) = request.into_parts();
    // A sender that declares large events says how long this one is, and only a few of them are held
    // at once. Any other body keeps to what every request may bring.
    let usual = shared.limits.max_body_bytes;
    let length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse().ok())
        .unwrap_or(usual);
    let mut large = None;
    let limit = if length <= usual {
        usual
    } else {
        match crate::ingest_hook::largest(shared, id).await {
            Ok(most) if length as u64 <= most => {}
            Ok(_) => return closing(BodyRefused::TooLarge.response()),
            Err(_) => return closing(not_found()),
        }
        large = shared.member_hooks.large_events.try_acquire().ok();
        if large.is_none() {
            return closing(overloaded(StatusCode::SERVICE_UNAVAILABLE, later));
        }
        length
    };
    let mut event = zeroize::Zeroizing::new(Vec::new());
    if let Err(refused) =
        read_parts(shared, body, limit, |data| event.extend_from_slice(&data)).await
    {
        return refused.response();
    }
    let received = crate::ingest_hook::receive(shared, id, &parts.headers, event).await;
    drop(large);
    match received {
        Ok(()) => respond(
            StatusCode::OK,
            "text/plain",
            Bytes::from_static(b"accepted"),
        ),
        Err(error) => {
            let outcome = rtk_types::HasOutcome::outcome(&error);
            note!(
                Refused,
                Step::Delivery,
                "host-terminated ingest not accepted",
                registration = id,
                outcome
            );
            match outcome {
                Outcome::NotFound => not_found(),
                Outcome::SignatureInvalid => unauthorized(),
                Outcome::Malformed => respond(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    Bytes::from_static(b"malformed"),
                ),
                Outcome::BoundViolated { .. } => BodyRefused::TooLarge.response(),
                Outcome::PolicyInputStale => respond(
                    StatusCode::FORBIDDEN,
                    "text/plain",
                    Bytes::from_static(b"policy-input-stale"),
                ),
                // Not stored: the sender should try again.
                _ => overloaded(StatusCode::SERVICE_UNAVAILABLE, later),
            }
        }
    }
}

/// Relay a request of a device without an identity to its org's authority and answer with what
/// that says (§4.2, §4.6). An org this broker does not serve is not found.
async fn enrollment_request<P, J>(
    server: &Server<P, J>,
    request: Request<Incoming>,
    ip: IpAddr,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = &server.shared;
    if request.uri().query().is_some()
        || request.headers().contains_key(header::ORIGIN)
        || shared.journals.mode() != crate::ServingMode::Serving
    {
        return closing(not_found());
    }
    if !shared.limiter.allow(
        "enrollment",
        &[(Subject::Address(ip), shared.rates.sessions)],
        shared.now(),
    ) {
        return closing(overloaded(
            StatusCode::TOO_MANY_REQUESTS,
            rtk_types::DurationMs::from_millis(shared.rates.sessions.per_ms),
        ));
    }
    let limit = crate::enrollment_relay::MAX_BODY + 1024;
    let body = match read_body(shared, request.into_body(), limit).await {
        Ok(body) => body,
        Err(error) => return error.response(),
    };
    let Ok(post) = crate::wire::decode::<crate::wire::EnrollmentPost>(&body) else {
        return closing(not_found());
    };
    if shared.anchor(post.org).is_none() || post.body.len() > crate::enrollment_relay::MAX_BODY {
        return closing(not_found());
    }
    let wait_ms = shared.limits.long_poll_ms;
    let waited = tokio::time::timeout(
        Duration::from_millis(wait_ms),
        shared
            .enrollment_relay
            .post(&shared.leases, &shared.keys, post, wait_ms),
    );
    tokio::select! {
        () = shared.cancel.cancelled() => closing(not_found()),
        answer = waited => match answer {
            Ok(Ok(answer)) => respond(
                StatusCode::OK,
                "application/octet-stream",
                Bytes::from(answer),
            ),
            Ok(Err(error)) => enrollment_failure(error),
            // The authority is not attached now. Nothing was decided; the device may ask again.
            _ => enrollment_failure(BrokerError::refused(Outcome::TargetUnavailable)),
        },
    }
}

/// Grow only with bytes received. Wipe each old allocation before releasing it.
#[derive(Default)]
struct EnrollmentBody(zeroize::Zeroizing<Vec<u8>>);
impl EnrollmentBody {
    fn append(&mut self, data: &[u8]) {
        let need = self.0.len() + data.len();
        if need > self.0.capacity() {
            let mut next =
                zeroize::Zeroizing::new(Vec::with_capacity(need.max(self.0.capacity() * 2)));
            next.extend_from_slice(&self.0);
            self.0 = next;
        }
        self.0.extend_from_slice(data);
    }
}

async fn device_code<P, J>(
    server: &Server<P, J>,
    request: Request<Incoming>,
    ip: IpAddr,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = &server.shared;
    let Some(service) = &shared.enrollment else {
        return closing(not_found());
    };
    if server.behind_proxy
        || request.method() != Method::POST
        || request.uri().query().is_some()
        || request.headers().contains_key(header::ORIGIN)
        || request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_none_or(|v| v != "application/octet-stream")
        || shared.journals.mode() != crate::ServingMode::Serving
    {
        return closing(not_found());
    }
    if !shared.limiter.allow(
        "device-code",
        &[(Subject::Address(ip), shared.rates.lookups)],
        shared.now(),
    ) {
        return closing(overloaded(
            StatusCode::TOO_MANY_REQUESTS,
            rtk_types::DurationMs::from_millis(shared.rates.lookups.per_ms),
        ));
    }
    // The proof carries a one-use bearer. Wipe on every exit.
    // A backup upload shares the pinned authority transport (§4.11). Leave room for
    // the request kind and the broker-supplied quota identity in the 1 MiB IPC frame.
    let announced = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(crate::ENROLLMENT_REQUEST_BYTES);
    let limit = shared
        .limits
        .max_body_bytes
        .min((1 << 20) - 33)
        .min(announced);
    let mut body = EnrollmentBody::default();
    if let Err(error) = read_parts(shared, request.into_body(), limit, |data| {
        use zeroize::Zeroize;
        body.append(&data);
        if let Ok(mut exclusive) = data.try_into_mut() {
            exclusive.as_mut().zeroize();
        }
    })
    .await
    {
        return error.response();
    }
    let reply = tokio::select! {
        () = shared.cancel.cancelled() => return closing(not_found()),
        reply = exchanged(shared, service, ip, Bytes::from_owner(body.0)) => match reply {
            Ok(reply) => reply,
            Err(error) => return enrollment_failure(error),
        },
    };
    if let Some(status) = reply.status
        && let Err(error) = crate::authority::principal_status(
            shared,
            &server.sessions,
            crate::wire::PrincipalStatusSubmit { status },
        )
        .await
    {
        return enrollment_failure(error);
    }
    if let Some(listing) = reply.admission {
        match crate::kt::list(shared, listing).await {
            Ok(()) => {}
            Err(BrokerError::Refused(Outcome::NotAdmitted)) => return not_found(),
            Err(error) => return enrollment_failure(error),
        }
    }
    respond(
        StatusCode::OK,
        "application/octet-stream",
        Bytes::from_owner(reply.body),
    )
}

/// The authority's answer to an enrollment step, once it has read what the answer rests on: a
/// recovery by a code that its owner replaced a moment ago is refused (§4.6).
async fn exchanged<P, J>(
    shared: &Arc<Shared<P, J>>,
    service: &Arc<dyn crate::DeviceCodeService>,
    ip: IpAddr,
    step: Bytes,
) -> crate::BrokerResult<crate::DeviceCodeReply>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let reply = service.exchange(ip, step.clone()).await?;
    let Some(principal) = reply.unread else {
        return Ok(reply);
    };
    crate::identity::follow(shared, None, principal).await?;
    let reply = service.exchange(ip, step).await?;
    match reply.unread {
        None => Ok(reply),
        Some(_) => Err(BrokerError::refused(Outcome::TargetUnavailable)),
    }
}

async fn kt_lookup<P, J>(server: Arc<Server<P, J>>, request: Request<Incoming>) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = server.shared.clone();
    let Ok(body) = read_body(&shared, request.into_body(), 4_096).await else {
        return closing(not_found());
    };
    let Ok(identifier) = decode_body::<LookupIdentifier>(&body) else {
        return not_found();
    };
    // Process tests can withhold one public lookup without taking down
    // the home service or changing its directory (§§4.3, 15.4).
    #[cfg(feature = "test-clock")]
    if let LookupIdentifier::Principal(id) = &identifier
        && rtk_env::failpoint!(&format!(
            "kt.unavailable.{}",
            data_encoding::HEXLOWER.encode(id.as_bytes())
        ))
        .is_err()
    {
        return not_found();
    }
    // A prefix or malformed handle isn't an exact lookup. Only a failure
    // to answer a valid query should report an unavailable log.
    if identifier.alpha().is_err() {
        return not_found();
    }
    // A handle of a domain a peer hosts resolves through that peer's KT, by exact match
    // (§18.1); its answer passes through unchanged and the client verifies it.
    let content = "application/vnd.ratatoskr.kt-lookup";
    if let LookupIdentifier::Handle(handle) = &identifier
        && let Some(federation) = &shared.federation
    {
        match federation.kt_home(handle) {
            Ok(Some(peer)) => return kt_answer(federation.lookup(peer, identifier).await, content),
            Err(error) => return kt_answer(Err(error), content),
            Ok(None) => {}
        }
    }
    kt_answer(home_lookup(&shared, identifier).await, content)
}

/// A peer asks the same log as a client attached directly to this broker (§18.1).
pub(crate) async fn home_lookup<P, J>(
    shared: &Arc<Shared<P, J>>,
    identifier: LookupIdentifier,
) -> crate::BrokerResult<Option<Vec<u8>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    if let Some(service) = &shared.enrollment {
        return service
            .transparency(crate::TransparencyQuery::Lookup(identifier))
            .await;
    }
    crate::kt::refresh(shared).await?;
    let kt = shared.kt.clone();
    crate::space::run_compute(shared, move || {
        kt.require_complete()?;
        match kt.lookup(identifier.clone())? {
            LookupResult::Found(found) => Ok(Some(rtk_codec::to_vec(&*found)?)),
            LookupResult::NotFound => Ok(None),
        }
    })
    .await
}

/// Whether an original was deleted, for a server that asks on behalf of its readers (§8.8).
async fn projection<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    ip: IpAddr,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = server.shared.clone();
    // One address asks for a whole organization.
    let mut rate = shared.rates.lookups;
    rate.count = rate.count.saturating_mul(shared.rates.org_multiplier);
    let checks = [(Subject::Address(ip), rate)];
    if !shared.limiter.allow("projection", &checks, shared.now()) {
        return closing(respond(
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            Bytes::from_static(b"overloaded"),
        ));
    }
    let limit = crate::projection::MAX_QUESTION;
    let body = match read_body(&shared, request.into_body(), limit).await {
        Ok(body) => body,
        Err(refused) => return refused.response(),
    };
    let Ok(query) = decode_body::<crate::wire::CheckProjection>(&body) else {
        return not_found();
    };
    let answer = crate::projection::public(&shared, &query)
        .await
        .and_then(|status| {
            status
                .map(|status| crate::wire::encode(&status))
                .transpose()
        });
    match answer {
        Ok(Some(bytes)) => respond(
            StatusCode::OK,
            "application/vnd.ratatoskr.projection",
            bytes.into(),
        ),
        Ok(None) => not_found(),
        Err(_) => respond(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            Bytes::from_static(b"target-unavailable"),
        ),
    }
}

fn kt_answer(
    result: crate::BrokerResult<Option<Vec<u8>>>,
    content: &'static str,
) -> Response<Body> {
    match result {
        Ok(Some(bytes)) => respond(StatusCode::OK, content, bytes.into()),
        Ok(None) => not_found(),
        Err(_) => respond(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            Bytes::from_static(b"transparency log unavailable"),
        ),
    }
}

/// The page every web-form locator opens (§6.12): `https://<home-broker>/r#<locator>` keeps the
/// whole locator in the fragment, which a browser never sends, so this one static page is the
/// same bytes for every locator. It carries no script (a script could read the fragment) and
/// loads nothing; the locator is resolved locally.
const LOCATOR_PAGE: &[u8] = b"<!doctype html>\n\
<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"referrer\" content=\"no-referrer\"><title>Ratatoskr locator</title></head>\n\
<body><h1>Open this locator with Ratatoskr</h1>\n\
<p>This link points to a message in a Ratatoskr space. The part after the <code>#</code> is the \
sealed locator; your browser did not send it to this server, and only members of the space can \
open it.</p>\n\
<p>Open it on one of your enrolled devices: run <code>rtk open</code> with the whole link, or \
open the link in your Ratatoskr app.</p>\n\
</body></html>\n";

/// The static locator page, byte-identical for every request under `/r`.
fn locator_page() -> Response<Body> {
    let mut response = respond(
        StatusCode::OK,
        "text/html; charset=utf-8",
        Bytes::from_static(LOCATOR_PAGE),
    );
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'"),
    );
    response
}

/// The longest link ID served.
const MAX_LINK_ID: usize = 128;

/// Whether `ip` is a loopback, private or link-local address (§13.8: the broker records only a
/// coarse class of a fetcher's address).
fn is_private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// One budget for queueing, actor startup and fenced storage (§13.4).
pub(crate) const LINK_LOOKUP: Duration = Duration::from_millis(250);

/// A link fetch, `GET` or `POST` on `/l/<id>` (§13.4), answered by the link service in the
/// links worker pool. The broker owns the URL rules (a short URL-safe ID; no query, since a
/// link URL never carries a credential), the per-address rate limit, the response headers
/// (`Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, `Cache-Control: no-store`; never
/// a redirect) and the uniform not-found for every link that is unknown, expired, revoked or
/// already redeemed, or when no link service runs.
async fn link<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
    ip: IpAddr,
    relayed: bool,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = server.shared.clone();
    let Some(service) = server.links.clone() else {
        return not_found();
    };
    let id = request.uri().path()["/l/".len()..].to_owned();
    if request.uri().query().is_some()
        || id.is_empty()
        || id.len() > MAX_LINK_ID
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return not_found();
    }
    let aggregate = relayed && server.relay_lookups.contains_key(&ip);
    let rate = shared.rates.link_fetches;
    let rate = crate::config::Rate {
        count: rate
            .count
            .saturating_mul(if aggregate { RELAY_RATE_MULTIPLIER } else { 1 }),
        ..rate
    };
    if !shared.limiter.allow(
        if aggregate { "ohttp-links" } else { "links" },
        &[(Subject::Address(ip), rate)],
        shared.now(),
    ) {
        return respond(
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            Bytes::from_static(b"overloaded"),
        );
    }
    let post = request.method() == Method::POST;
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let client = if relayed {
        crate::router::AddressClass::Oblivious
    } else if is_private_address(ip) {
        crate::router::AddressClass::Private
    } else {
        crate::router::AddressClass::Public
    };
    let body = if post {
        match read_body(&shared, request.into_body(), shared.limits.max_body_bytes).await {
            Ok(body) => body,
            Err(BodyRefused::TooLarge) => return closing(not_found()),
            // Nobody looked at anything yet, so this is no word on the link, whatever its ID.
            Err(BodyRefused::Stalled) => {
                return closing(overloaded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
                ));
            }
        }
    } else {
        Bytes::new()
    };
    let posted = !body.is_empty();
    let fetch = crate::router::LinkRequest {
        post,
        id: id.clone(),
        accept,
        body,
        authorization,
        client,
        authority: crate::context::authority(&shared),
    };
    // The share of the pool is each address's own for each link: nobody without the link's
    // credential can use up what its holder needs, or tell from it that a link is in use.
    let place = format!("{ip}/{id}");
    // A stalled link service, or an answer that is long in coming, never holds the request past
    // shutdown. What a `POST` brought may have been taken by then.
    let deadline = tokio::time::Instant::now() + LINK_LOOKUP;
    let job = shared.pools.get(crate::pool::PoolClass::Links).run_before(
        place.as_bytes(),
        Some(deadline),
        service.serve(fetch),
    );
    let mut answer = tokio::select! {
        answer = async {
            if post {
                // Only the service knows when it handed off an irreversible POST.
                job.await
            } else {
                tokio::time::timeout_at(deadline, job).await.unwrap_or(Ok(LinkAnswer::NotFound))
            }
        } => answer,
        () = shared.cancel.cancelled() => Ok(match posted {
            true => service.interrupted(),
            false => LinkAnswer::NotFound,
        }),
    };
    if matches!(answer, Ok(LinkAnswer::NotFound | LinkAnswer::Busy)) {
        crate::session::hold_refusal(deadline).await;
    }
    while let Ok(LinkAnswer::Later {
        answer: later,
        meanwhile,
    }) = answer
    {
        answer = Ok(tokio::select! {
            answer = later => answer,
            () = shared.cancel.cancelled() => LinkAnswer::Served(meanwhile),
        });
    }
    let guide = match &answer {
        Ok(LinkAnswer::Object(_, guide)) => Some(guide.clone()),
        _ => None,
    };
    match answer {
        Ok(LinkAnswer::NotAcceptable) => {
            respond(StatusCode::NOT_ACCEPTABLE, "text/plain", Bytes::new())
        }
        Ok(LinkAnswer::Served(answer) | LinkAnswer::Object(answer, _)) => {
            let Ok(content_type) = HeaderValue::from_str(&answer.content_type) else {
                return not_found();
            };
            let mut response = respond(StatusCode::OK, "application/octet-stream", answer.body);
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, content_type);
            if let Some(guide) = guide {
                headers.insert(rtk_net::fetch::LINK_GUIDE, guide);
            }
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                ),
            );
            response
        }
        // An error is the pool's: the service was not asked.
        Ok(LinkAnswer::Busy) | Err(_) => overloaded(
            StatusCode::SERVICE_UNAVAILABLE,
            rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
        ),
        Ok(LinkAnswer::NotFound | LinkAnswer::Later { .. }) => not_found(),
    }
}

async fn kt_checkpoint<P, J>(server: Arc<Server<P, J>>) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = server.shared.clone();
    let content = "text/plain; charset=utf-8";
    let remote = if let Some(service) = &shared.enrollment {
        match service
            .transparency(crate::TransparencyQuery::Checkpoint)
            .await
        {
            Ok(Some(bytes)) => Some(bytes),
            _ => {
                return kt_answer(
                    Err(BrokerError::refused(Outcome::TargetUnavailable)),
                    content,
                );
            }
        }
    } else {
        None
    };
    if remote.is_none()
        && let Err(error) = crate::kt::refresh(&shared).await
    {
        return kt_answer(Err(error), content);
    }
    let kt = shared.kt.clone();
    let keys = shared.keys.clone();
    let member_operated = server.member_operated_log;
    let now = shared.now();
    let note = crate::space::run_compute(&shared, move || {
        let note = if let Some(bytes) = &remote {
            rtk_kt::CheckpointNote::from_note(bytes.clone())?
        } else {
            kt.require_complete()?;
            kt.checkpoint(keys.kt_log())?
        };
        if !member_operated {
            return Ok(note);
        }
        let host = keys.kt_host();
        let dated = rtk_kt::Cosignature::sign(host, &note, now)?;
        Ok(note.with_signature(dated.to_note_signature(&host.public_key()))?)
    })
    .await;
    kt_answer(note.map(|note| Some(note.as_bytes().to_vec())), content)
}

/// The signed changes of this server's keys, for whoever pins an older one (§7.6). They prove
/// themselves and hold nothing but public keys.
async fn key_changes<P, J>(server: Arc<Server<P, J>>) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = server.shared.clone();
    if let Err(error) = crate::kt::refresh(&shared).await {
        return kt_answer(Err(error), "application/octet-stream");
    }
    let news = crate::KeyNews::of(&shared);
    kt_answer(
        news.map(|news| (!news.is_empty()).then_some(news)),
        "application/octet-stream",
    )
}

async fn kt_consistency<P, J>(
    server: Arc<Server<P, J>>,
    request: Request<Incoming>,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let size = query_value(request.uri(), "size").and_then(|v| v.parse::<u64>().ok());
    let root = query_value(request.uri(), "root")
        .and_then(|v| data_encoding::HEXLOWER.decode(v.as_bytes()).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    let (Some(size), Some(root)) = (size, root) else {
        return not_found();
    };
    let shared = &server.shared;
    if request.uri().path() == "/v1/operator-statement/consistency" {
        let Some(local) = &shared.operator.local else {
            return kt_answer(
                Ok(shared.operator.consistency.get(&size).cloned()),
                "application/octet-stream",
            );
        };
        let old = LogHead {
            origin: local.inclusion.origin.clone(),
            size,
            root,
        };
        return kt_answer(Ok(local.consistency(&old).ok()), "application/octet-stream");
    }
    if let Some(service) = &shared.enrollment {
        return kt_answer(
            service
                .transparency(crate::TransparencyQuery::Consistency { size, root })
                .await,
            "application/octet-stream",
        );
    }
    if let Err(error) = crate::kt::refresh(shared)
        .await
        .and_then(|()| shared.kt.require_complete())
    {
        return kt_answer(Err(error), "application/octet-stream");
    }
    let old = LogHead {
        origin: shared.kt.head().origin,
        size,
        root,
    };
    match shared.kt.consistency(&old) {
        Ok(proof) => respond(StatusCode::OK, "application/octet-stream", proof.into()),
        Err(_) => not_found(),
    }
}

/// Accept a WebSocket upgrade. A browser (`Origin` present) must come from an allowed origin.
fn websocket<P, J>(
    server: Arc<Server<P, J>>,
    mut request: Request<Incoming>,
    conn: &Conn,
) -> Response<Body>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let headers = request.headers();
    let upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let version = headers
        .get(header::SEC_WEBSOCKET_VERSION)
        .is_some_and(|v| v.as_bytes() == b"13");
    let Some(key) = headers.get(header::SEC_WEBSOCKET_KEY).cloned() else {
        return not_found();
    };
    if !upgrade || !version {
        return not_found();
    }
    // The route allowed any `Origin` present: a browser, which has no TLS exporter to bind.
    let binding = server.binding(headers.contains_key(header::ORIGIN), conn.exporter);
    // The WebSocket session keeps the connection's place under the connection bound.
    let Some(permit) = conn.permit.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return not_found();
    };
    let upgraded = hyper::upgrade::on(&mut request);
    let (shared, ip) = (server.shared.clone(), conn.ip);
    shared.tracker.spawn(async move {
        let _permit = permit;
        let deadline = Duration::from_millis(server.shared.limits.handshake_timeout_ms);
        let upgraded = tokio::select! {
            upgraded = tokio::time::timeout(deadline, upgraded) => upgraded,
            () = server.shared.cancel.cancelled() => return,
        };
        let Ok(Ok(upgraded)) = upgraded else {
            return;
        };
        let limits = server.shared.limits;
        let config = WebSocketConfig::default()
            .read_buffer_size(rtk_net::WEBSOCKET_READ_BUFFER_BYTES)
            .max_message_size(Some(limits.max_frame_bytes))
            .max_frame_size(Some(limits.max_frame_bytes));
        let ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        if let Err(error) = ws_session(server, ws, ip, binding).await {
            note!(
                Debug,
                Step::Session,
                "websocket session ended",
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
        }
    });
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    let mut response = Response::new(Full::new(Bytes::new()).boxed_unsync());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    if binding == ChannelBinding::Browser {
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("rtk.host-trusting.v1"),
        );
    }
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(accept) = HeaderValue::from_str(&accept) {
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    }
    rtk_net::tls::insert_hsts(headers);
    response
}

async fn ws_send<S>(
    ws: &mut WebSocketStream<S>,
    frame: &Frame,
    timeout: Duration,
) -> BrokerResult<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let bytes = frame.encode()?;
    if frame.op == core_ops::SESSION_READY {
        rtk_env::failpoint!("broker.write_session_ready")
            .map_err(|_| BrokerError::Failed("websocket write"))?;
    }
    tokio::time::timeout(timeout, ws.send(Message::Binary(bytes.into())))
        .await
        .map_err(|_| BrokerError::Failed("slow client"))?
        .map_err(|_| BrokerError::Failed("websocket write"))
}

/// Publication precedes the ready write. Its deadline, cancellation or a write
/// failure must release the same registration as a connection that reached service.
struct WssRegistration<'a, P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    server: &'a Server<P, J>,
    session: Arc<Session>,
}

impl<P, J> Drop for WssRegistration<'_, P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn drop(&mut self) {
        // An actor may still own the session after its request lane has gone away.
        self.server.sessions.end(&self.server.shared, &self.session);
        // A test waits here for the end of a session that lost its transport.
        let _ = rtk_env::failpoint!("broker.wss_ended");
    }
}

/// One WSS session: establishment frames, then signed batches in and deliveries out.
async fn ws_session<P, J, S>(
    server: Arc<Server<P, J>>,
    mut ws: WebSocketStream<S>,
    ip: IpAddr,
    binding: ChannelBinding,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let shared = server.shared.clone();
    let limits = shared.limits;
    let write_timeout = Duration::from_millis(limits.write_timeout_ms);
    // Liveness probes from the hub (§4.4) arrive here and are answered by pongs.
    let (probes, mut probe_rx) = tokio::sync::mpsc::channel(4);
    // Establishment: hello and prove within the handshake deadline.
    let handshake = Duration::from_millis(limits.handshake_timeout_ms);
    let establish = tokio::time::timeout(handshake, async {
        loop {
            let Some(Ok(message)) = ws.next().await else {
                return Err(BrokerError::Failed("closed during establishment"));
            };
            let Message::Binary(bytes) = message else {
                continue;
            };
            let frame = decode_frame(&bytes, limits.max_frame_bytes)?;
            if frame.cap.as_str() != caps::SIGNATURE_BINDING {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            match frame.op.as_str() {
                core_ops::SESSION_HELLO => {
                    let reply: BrokerResult<Frame> = async {
                        let hello = frame.open::<ClientHello>()?;
                        let challenge = server.sessions.hello(&shared, hello).await?;
                        Ok(Frame::wrap(frame.corr, &challenge)?)
                    }
                    .await;
                    let reply = reply.unwrap_or_else(|error| refusal(&error));
                    ws_send(&mut ws, &reply, write_timeout).await?;
                }
                core_ops::SESSION_PROVE => {
                    let liveness = Liveness::wss(probes.clone());
                    let proved = match frame.open::<SessionProve>() {
                        Ok(prove) => {
                            server
                                .sessions
                                .prove(&shared, prove, ip, binding, liveness)
                                .await
                        }
                        Err(error) => Err(error.into()),
                    };
                    match proved {
                        Ok(session) => {
                            let registered = WssRegistration {
                                server: &server,
                                session,
                            };
                            let mut ready = ready_frame(&registered.session)?;
                            ready.corr = frame.corr;
                            ws_send(&mut ws, &ready, write_timeout).await?;
                            return Ok(registered);
                        }
                        Err(error) => {
                            let mut refused = refusal(&error);
                            refused.corr = frame.corr;
                            ws_send(&mut ws, &refused, write_timeout).await?;
                            return Err(error);
                        }
                    }
                }
                _ => return Err(BrokerError::refused(Outcome::Malformed)),
            }
        }
    });
    let registered = tokio::select! {
        session = establish => session
            .map_err(|_| BrokerError::Failed("session establishment deadline"))??,
        () = shared.cancel.cancelled() => return Ok(()),
    };
    drop(probes);
    let result = ws_serve(&server, &mut ws, &registered.session, &mut probe_rx).await;
    let reason = registered.session.closer.reason();
    drop(registered);
    if let Some(reason) = reason
        && let Some(frame) = close_frame(reason)
    {
        let _ = ws_send(&mut ws, &frame, write_timeout).await;
    }
    let _ = tokio::time::timeout(write_timeout, ws.close(None)).await;
    result
}

/// Liveness probes waiting for the client's pong.
type Probes = Vec<tokio::sync::oneshot::Sender<()>>;

async fn ws_serve<P, J, S>(
    server: &Arc<Server<P, J>>,
    ws: &mut WebSocketStream<S>,
    session: &Arc<Session>,
    probe_rx: &mut tokio::sync::mpsc::Receiver<tokio::sync::oneshot::Sender<()>>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let shared = server.shared.clone();
    let limits = shared.limits;
    let write_timeout = Duration::from_millis(limits.write_timeout_ms);
    let idle = Duration::from_millis(limits.idle_timeout_ms);
    let mut last_heard = tokio::time::Instant::now();
    let mut probes: Probes = Vec::new();
    let mut lanes = Lanes::default();
    // Keep a partially consumed page across socket and request wins, even
    // when delivery is waiting for a space actor.
    let mut delivery = next_page(&shared, session);
    loop {
        if let Some(reason) = session.ended(shared.now()) {
            if reason == Outcome::Fenced {
                let last = last_answers(server, ws, session, &mut lanes);
                let _ = tokio::time::timeout(LAST_ANSWERS, last).await;
            }
            return Ok(());
        }
        let expires_in =
            Duration::from_millis(session.expires.saturating_since(shared.now()).as_millis());
        tokio::select! {
            message = ws.next() => {
                let Some(message) = message else { return Ok(()) };
                last_heard = tokio::time::Instant::now();
                handle_message(server, ws, session, message, &mut probes, &mut lanes).await?;
            }
            Some(answers) = lanes.answers(server, session) => {
                for answer in answers? {
                    ws_send(ws, &answer, write_timeout).await?;
                }
            }
            page = &mut delivery => {
                let page = page.map_err(|_| BrokerError::Failed("a delivery's task"))?;
                let Some(frames) = page? else { return Ok(()) };
                for frame in frames {
                    ws_send(ws, &frame, write_timeout).await?;
                }
                delivery = next_page(&shared, session);
            }
            Some(probe) = probe_rx.recv() => {
                ping(ws, &mut probes, probe, write_timeout).await?;
            }
            // Judged at the top of the loop.
            () = session.closer.closed() => {}
            () = tokio::time::sleep_until(last_heard + idle) => {
                return Err(BrokerError::Failed("idle timeout"));
            }
            () = tokio::time::sleep(expires_in) => {
                session.closer.close(Outcome::TimedOut);
                return Ok(());
            }
            () = shared.cancel.cancelled() => return Ok(()),
        }
    }
}

/// How long a connection whose space went to another sequencer waits for answers it still owes.
const LAST_ANSWERS: Duration = Duration::from_secs(1);

/// A session closed as `fenced` lost no right: its space goes on elsewhere. What was asked before
/// is answered, so that a refusal does not look like an unknown outcome.
async fn last_answers<P, J, S>(
    server: &Arc<Server<P, J>>,
    ws: &mut WebSocketStream<S>,
    session: &Arc<Session>,
    lanes: &mut Lanes,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    while let Some(answers) = lanes.answers(server, session).await {
        for answer in answers? {
            ws_send(ws, &answer, LAST_ANSWERS).await?;
        }
    }
    Ok(())
}

type Page = BrokerResult<Option<Vec<Frame>>>;

/// Only the connection ending cancels a delivery in progress. It goes on in a task of its own while
/// the connection reads, writes or answers a request: it can hold the store's only writer, which the
/// request may be waiting for.
fn next_page<P, J>(shared: &Arc<Shared<P, J>>, session: &Arc<Session>) -> AbortOnDropHandle<Page>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (owner, session) = (shared.clone(), session.clone());
    let page = async move { wait_for_page(&owner, &session).await };
    AbortOnDropHandle::new(shared.tracker.spawn(page))
}

async fn wait_for_page<P, J>(shared: &Arc<Shared<P, J>>, session: &Session) -> Page
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut delivery_changed = session.delivery_changed.subscribe();
    loop {
        delivery_changed.borrow_and_update();
        // Ask whether the device still has standing only when there is something to send.
        let mut pending = session.delivery_pending().await;
        if pending {
            let frames = session
                .ready_frames(shared, shared.limits.catch_up_page)
                .await?;
            if !frames.is_empty() {
                return Ok(Some(frames));
            }
            pending = session.delivery_pending().await;
        }
        tokio::select! {
            _ = delivery_changed.changed() => {}
            () = tokio::time::sleep(crate::session::DELIVERY_RETRY), if pending => {}
            live = session.next_live(), if !pending => {
                let Some(live) = live else { return Ok(None) };
                session.absorb(live).await;
            }
        }
    }
}

/// Probe the client: a WebSocket ping it must answer with a pong.
async fn ping<S>(
    ws: &mut WebSocketStream<S>,
    probes: &mut Probes,
    probe: tokio::sync::oneshot::Sender<()>,
    timeout: Duration,
) -> BrokerResult<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    probes.push(probe);
    tokio::time::timeout(timeout, ws.send(Message::Ping(Bytes::from_static(b"rtk"))))
        .await
        .map_err(|_| BrokerError::Failed("slow client"))?
        .map_err(|_| BrokerError::Failed("websocket write"))
}

async fn handle_message<P, J, S>(
    server: &Arc<Server<P, J>>,
    ws: &mut WebSocketStream<S>,
    session: &Arc<Session>,
    message: Result<Message, tokio_tungstenite::tungstenite::Error>,
    probes: &mut Probes,
    lanes: &mut Lanes,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let shared = &server.shared;
    let write_timeout = Duration::from_millis(shared.limits.write_timeout_ms);
    let message = message.map_err(|_| BrokerError::Failed("websocket read"))?;
    match message {
        Message::Binary(bytes) => {
            let batch: Signed<FrameBatch> = match decode_body(&bytes) {
                Ok(batch) => batch,
                Err(error) => {
                    ws_send(ws, &refusal(&error), write_timeout).await?;
                    return Err(error);
                }
            };
            let frames = match session.verify_batch(shared, batch).await {
                Ok(frames) => frames,
                Err(error) => {
                    // An unsigned, mis-signed or replayed batch ends the session (§4.9).
                    ws_send(ws, &refusal(&error), write_timeout).await?;
                    return Err(error);
                }
            };
            if frames.len() > 256 {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            for frame in frames {
                // Nothing in the batch runs once the session ended (closed by the client,
                // revoked, expired); the connection then closes with the reason.
                if session.ended(shared.now()).is_some() {
                    return Ok(());
                }
                let responses = match lanes.place(server, session, frame) {
                    Placed::Here(frame) => {
                        dispatch(
                            shared,
                            &server.sessions,
                            &server.router,
                            session,
                            frame,
                            None,
                            None,
                        )
                        .await
                    }
                    Placed::Waits => Vec::new(),
                    Placed::Answer(answers) => answers,
                };
                for response in responses {
                    ws_send(ws, &response, write_timeout).await?;
                }
            }
            Ok(())
        }
        Message::Ping(payload) => {
            tokio::time::timeout(write_timeout, ws.send(Message::Pong(payload)))
                .await
                .map_err(|_| BrokerError::Failed("slow client"))?
                .map_err(|_| BrokerError::Failed("websocket write"))
        }
        Message::Pong(_) => {
            for probe in probes.drain(..) {
                let _ = probe.send(());
            }
            Ok(())
        }
        Message::Frame(_) => Ok(()),
        Message::Text(_) => Err(BrokerError::refused(Outcome::Malformed)),
        Message::Close(_) => {
            session.closer.close(Outcome::Failed);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn enrollment_storage_follows_received_bytes() {
        let mut body = super::EnrollmentBody::default();
        assert_eq!(body.0.capacity(), 0);
        body.append(&[7; 16]);
        assert!(body.0.capacity() <= 32);
        body.append(&[8; 4096]);
        assert_eq!(body.0.len(), 4112);
        assert_eq!(&body.0[..16], &[7; 16]);
        assert_eq!(&body.0[16..], &[8; 4096]);
    }

    #[test]
    fn a_closed_door_is_noted_once_however_often_it_is_tried() {
        let start = std::time::Instant::now();
        let at = |seconds| start + std::time::Duration::from_secs(seconds);
        let mut door = super::Trouble::default();
        assert!(!door.turned(false, at(0)));
        assert!(door.turned(true, at(1)));
        for second in 2..50 {
            assert!(!door.turned(second % 2 == 0, at(second)));
        }
        assert!(!door.turned(false, at(107)));
        assert!(door.turned(false, at(108)));
        assert!(!door.turned(false, at(109)));
    }
}
